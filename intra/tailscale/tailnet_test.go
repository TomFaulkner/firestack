// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tailscale

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/proxy"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// These tests run the engine in a small tailnet inside the test process: Tailscale's own
// test control server and DERP relay, and one more node ("peer") that can be an exit node.
// Nothing leaves the machine. The engine uses its fixed ports, so they run one by one.

const (
	tailnetDomain = "tailnet.test"
	// An address nobody has. Only the exit node "reaches" it: it answers for every address.
	remoteAddr = "192.0.2.10:80"
)

var exitRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

type testTailnet struct {
	url     string
	control *testcontrol.Server
	peer    *tsnet.Server
	peerIP  netip.Addr
	peerKey key.NodePublic

	mu   sync.Mutex
	hold chan struct{} // while set, the control server does not answer
}

func newTailnet(t *testing.T, dns *tailcfg.DNSConfig) *testTailnet {
	t.Helper()
	netns.SetEnabled(false) // as in Tailscale's own tests: it needs root
	t.Cleanup(func() { netns.SetEnabled(true) })
	if dns == nil {
		dns = &tailcfg.DNSConfig{}
	}
	dns.Proxied = true
	tn := &testTailnet{}
	tn.control = &testcontrol.Server{
		DERPMap:            integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		DNSConfig:          dns,
		MagicDNSDomain:     tailnetDomain,
		AllOnline:          true,
		Logf:               logger.Discard,
		MaybeRejectRequest: tn.maybeHold,
	}
	tn.control.HTTPTestServer = httptest.NewServer(tn.control)
	tn.url = tn.control.HTTPTestServer.URL
	t.Cleanup(tn.control.HTTPTestServer.Close)
	t.Cleanup(tn.control.HTTPTestServer.CloseClientConnections)
	t.Cleanup(tn.release)

	tn.peer = &tsnet.Server{
		Dir: t.TempDir(), Store: new(mem.Store), Ephemeral: true, Hostname: "peer", ControlURL: tn.url,
		Logf: logger.Discard, UserLogf: logger.Discard,
	}
	t.Cleanup(func() { tn.peer.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := tn.peer.Up(ctx)
	if err != nil {
		t.Fatalf("peer: %v", err)
	}
	tn.peerIP, tn.peerKey = st.TailscaleIPs[0], st.Self.PublicKey
	tn.peer.RegisterFallbackTCPHandler(func(_, _ netip.AddrPort) (func(net.Conn), bool) {
		return func(c net.Conn) { serveLines(c, "peer") }, true
	})
	return tn
}

func (tn *testTailnet) maybeHold(r *http.Request) (int, string, string) {
	tn.mu.Lock()
	hold := tn.hold
	tn.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}
	return 0, "", ""
}

func (tn *testTailnet) pause() {
	tn.mu.Lock()
	defer tn.mu.Unlock()
	tn.hold = make(chan struct{})
}

func (tn *testTailnet) release() {
	tn.mu.Lock()
	defer tn.mu.Unlock()
	if tn.hold != nil {
		close(tn.hold)
		tn.hold = nil
	}
}

// offerExitNode makes the peer an exit node.
func (tn *testTailnet) offerExitNode(t *testing.T) {
	t.Helper()
	lc, err := tn.peer.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	p := &ipn.MaskedPrefs{AdvertiseRoutesSet: true}
	p.AdvertiseRoutes = exitRoutes
	if _, err := lc.EditPrefs(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	tn.control.SetSubnetRoutes(tn.peerKey, exitRoutes)
}

type testCallback struct {
	mu    sync.Mutex
	urls  []string
	state int
	wait  chan struct{} // while set, OnStateChange does not return
}

func (c *testCallback) OnError(string) {}
func (c *testCallback) OnStateChange(s int) {
	c.mu.Lock()
	c.state = s
	wait := c.wait
	c.mu.Unlock()
	if wait != nil {
		<-wait
	}
}
func (c *testCallback) OnBrowseToURL(u string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.urls = append(c.urls, u)
}
func (c *testCallback) GetInterfacesAsJson() string {
	return `[{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":[{"ip":"127.0.0.1","prefixLen":8}]}]`
}

func (c *testCallback) loginURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.urls) == 0 {
		return ""
	}
	return c.urls[len(c.urls)-1]
}

// startEngine starts an engine that joins the tailnet; it may not be connected yet.
func (tn *testTailnet) startEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := NewEngine(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { within(t, 30*time.Second, "Stop", e.Stop) })
	if err := e.Start("phone", tn.url, "unused-key"); err != nil {
		t.Fatal(err)
	}
	return e
}

func (tn *testTailnet) connectedEngine(t *testing.T) *Engine {
	t.Helper()
	e := tn.startEngine(t)
	tn.waitConnected(t, e)
	return e
}

func (tn *testTailnet) waitConnected(t *testing.T, e *Engine) {
	t.Helper()
	eventually(t, 30*time.Second, func() error {
		if s := e.CurrentState(); s != StateRunning {
			return fmt.Errorf("state %d", s)
		}
		if _, ok := e.lb.PeerForIP(tn.peerIP); !ok {
			return errors.New("the peer is not known yet")
		}
		return nil
	})
}

func eventually(t *testing.T, d time.Duration, f func() error) {
	t.Helper()
	var err error
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if err = f(); err == nil {
			return
		}
	}
	t.Fatalf("not within %v: %v", d, err)
}

func within(t *testing.T, d time.Duration, what string, f func()) bool {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		t.Errorf("%s did not return within %v", what, d)
		return false
	}
}

// serveLines answers every line with its own name. It says bye and closes the connection
// when the client is done or says quit.
func serveLines(c net.Conn, name string) {
	defer c.Close()
	for s := bufio.NewScanner(c); s.Scan() && s.Text() != "quit"; {
		fmt.Fprintf(c, "%s: %s\n", name, s.Text())
	}
	fmt.Fprintf(c, "%s: bye\n", name)
}

// directServer is a server on this machine's plain network.
func directServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveLines(c, "direct")
		}
	}()
	return ln.Addr().String()
}

// dial connects through the engine's SOCKS5 server.
func dial(t *testing.T, e *Engine, addr string) (net.Conn, error) {
	t.Helper()
	u, err := url.Parse(e.Socks5ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	d, err := proxy.FromURL(u, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return d.Dial("tcp", addr)
}

func say(c net.Conn, line string) (string, error) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		return "", err
	}
	s, err := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(s), err
}

// ask opens a connection, says hello and returns the answer: "direct: hello" or "peer: hello".
func ask(t *testing.T, e *Engine, addr string) (string, error) {
	t.Helper()
	c, err := dial(t, e, addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	return say(c, "hello")
}

func wantAnswer(t *testing.T, e *Engine, addr, want string) {
	t.Helper()
	eventually(t, 15*time.Second, func() error {
		if got, err := ask(t, e, addr); err != nil || got != want {
			return fmt.Errorf("%s answered %q, %v; want %q", addr, got, err, want)
		}
		return nil
	})
}

// query asks the engine's DNS server for the IPv4 address of name.
func query(t *testing.T, name string, wait time.Duration) (dnsmessage.RCode, []netip.Addr, error) {
	t.Helper()
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 4711, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", DNSAddr)
	if err != nil {
		return 0, nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write(b); err != nil {
		return 0, nil, err
	}
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	var m dnsmessage.Message
	if err := m.Unpack(buf[:n]); err != nil {
		return 0, nil, err
	}
	if m.ID != q.ID {
		return 0, nil, fmt.Errorf("answer to query %d", m.ID)
	}
	var ips []netip.Addr
	for _, a := range m.Answers {
		if r, ok := a.Body.(*dnsmessage.AResource); ok {
			ips = append(ips, netip.AddrFrom4(r.A))
		}
	}
	return m.RCode, ips, nil
}

func TestTailnetBasics(t *testing.T) {
	tn := newTailnet(t, nil)
	e := tn.connectedEngine(t)
	direct := directServer(t)

	wantAnswer(t, e, netip.AddrPortFrom(tn.peerIP, 7070).String(), "peer: hello")
	wantAnswer(t, e, direct, "direct: hello")

	rcode, ips, err := query(t, "peer."+tailnetDomain+".", 5*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0] != tn.peerIP {
		t.Errorf("MagicDNS: %v %v %v, want %v", rcode, ips, err, tn.peerIP)
	}
}

func TestExitNode(t *testing.T) {
	tn := newTailnet(t, nil)
	tn.offerExitNode(t)
	e := tn.connectedEngine(t)
	direct := directServer(t)
	for _, sel := range []string{tn.peerIP.String(), "peer", "peer." + tailnetDomain} {
		if err := e.SetExitNode(sel); err != nil {
			t.Fatal(err)
		}
		wantAnswer(t, e, remoteAddr, "peer: hello")
		if err := e.SetExitNode(""); err != nil {
			t.Fatal(err)
		}
		wantAnswer(t, e, direct, "direct: hello")
	}
}

// While an exit node is chosen, nothing may take the plain network instead.
func TestExitNodeMissing(t *testing.T) {
	tn := newTailnet(t, nil) // the peer is no exit node
	e := tn.connectedEngine(t)
	direct := directServer(t)
	for _, sel := range []string{"no-such-node", "100.64.99.99", AutoAnyExitNode} {
		if err := e.SetExitNode(sel); err != nil {
			t.Fatal(err)
		}
		for range 5 {
			if got, err := ask(t, e, direct); err == nil {
				t.Errorf("exit node %q: got through without it: %q", sel, got)
				break
			}
		}
		wantAnswer(t, e, netip.AddrPortFrom(tn.peerIP, 7070).String(), "peer: hello") // the tailnet itself stays
	}
	if err := e.SetExitNode(""); err != nil {
		t.Fatal(err)
	}
	wantAnswer(t, e, direct, "direct: hello")
}

// A question for a DNS server tells the plain network where the user is going.
func TestExitNodeMissingNames(t *testing.T) {
	for _, magicDNS := range []bool{true, false} {
		t.Run(fmt.Sprintf("MagicDNS=%v", magicDNS), func(t *testing.T) { testExitNodeMissingNames(t, magicDNS) })
	}
}

func testExitNodeMissingNames(t *testing.T, magicDNS bool) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var mu sync.Mutex
	var asked []string
	note := func(name string) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, name)
	}
	go serveDNS(pc, "", [4]byte{192, 0, 2, 55}, note)
	tn := newTailnet(t, nil)
	tn.control.SetDNSConfig(&tailcfg.DNSConfig{Proxied: magicDNS, Resolvers: []*dnstype.Resolver{{Addr: pc.LocalAddr().String()}}})
	e := tn.connectedEngine(t)
	if err := e.SetCorpDNS(true); err != nil {
		t.Fatal(err)
	}
	e.dialer.SetUserDialResolver(func(_ context.Context, _, host string, _ uint16) ([]netip.AddrPort, error) {
		note(host)
		return nil, errors.New("only a test")
	})
	eventually(t, 10*time.Second, func() error {
		rcode, ips, err := query(t, "www.example.org.", 2*time.Second)
		if err != nil || len(ips) != 1 {
			return fmt.Errorf("without an exit node: %v %v %v", rcode, ips, err)
		}
		return nil
	})
	for _, sel := range []string{"no-such-node", "100.64.99.99", AutoAnyExitNode} {
		if err := e.SetExitNode(sel); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		asked = nil
		mu.Unlock()
		for _, name := range []string{"secret.example.org", "nobody." + tailnetDomain} {
			query(t, name+".", time.Second)
			ask(t, e, name+":80")
		}
		mu.Lock()
		if len(asked) > 0 {
			t.Errorf("exit node %q: asked the plain network for %q", sel, asked)
		}
		mu.Unlock()
		if _, ips, err := query(t, "peer."+tailnetDomain+".", 5*time.Second); err != nil || len(ips) != 1 || ips[0] != tn.peerIP {
			t.Errorf("exit node %q: the peer's name: %v %v", sel, ips, err)
		}
		if magicDNS {
			wantAnswer(t, e, "peer."+tailnetDomain+":7070", "peer: hello")
		}
	}

	// a device with a network behind it is no exit node, whatever network that is
	if err := errors.Join(e.SetExitNode("no-such-node"), e.SetAcceptRoutes(true)); err != nil {
		t.Fatal(err)
	}
	node := tn.control.Node(tn.peerKey).Clone()
	node.AllowedIPs = append(append([]netip.Prefix{}, node.Addresses...), netip.MustParsePrefix("192.0.2.0/24"))
	tn.control.AddRawMapResponse(e.lb.Status().Self.PublicKey, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{node}})
	eventually(t, 5*time.Second, func() error {
		if _, ok := e.lb.PeerForIP(netip.MustParseAddr("192.0.2.1")); !ok {
			return errors.New("no route to the peer's network")
		}
		return nil
	})
	mu.Lock()
	asked = nil
	mu.Unlock()
	query(t, "secret.example.org.", time.Second)
	mu.Lock()
	defer mu.Unlock()
	if len(asked) > 0 {
		t.Errorf("with a subnet route: asked the plain network for %q", asked)
	}
}

// A device that is set up again gets a new ID. For a while the tailnet has it twice.
func TestExitNodeRegisteredAgain(t *testing.T) {
	tn := newTailnet(t, nil)
	tn.offerExitNode(t)
	e := tn.connectedEngine(t)
	self := e.lb.Status().Self.PublicKey
	now := tn.control.Node(tn.peerKey).Clone()
	now.AllowedIPs = append(append([]netip.Prefix{}, now.Addresses...), exitRoutes...)
	old := now.Clone()
	addr := netip.MustParsePrefix("100.99.99.99/32")
	old.ID, old.StableID, old.Key = 4242, "OLD", key.NewNode().Public()
	old.Name = "peer-old." + tailnetDomain + "."
	old.Addresses, old.AllowedIPs = []netip.Prefix{addr}, append([]netip.Prefix{addr}, exitRoutes...)
	send := func(peers int, m *tailcfg.MapResponse) {
		t.Helper()
		if !tn.control.AddRawMapResponse(self, m) {
			t.Fatal("not sent")
		}
		eventually(t, 5*time.Second, func() error {
			if n := len(e.lb.Status().Peer); n != peers {
				return fmt.Errorf("%d peers, want %d", n, peers)
			}
			return nil
		})
	}
	exitNode := func(want tailcfg.StableNodeID) {
		t.Helper()
		eventually(t, 5*time.Second, func() error {
			if id := e.lb.Prefs().ExitNodeID(); id != want {
				return fmt.Errorf("exit node %q, want %q", id, want)
			}
			return nil
		})
	}
	// a device with the same name that is no exit node
	plain := old.Clone()
	plain.ID, plain.StableID, plain.Key = 4243, "A", key.NewNode().Public()
	plain.Name = "peer-plain." + tailnetDomain + "."
	plain.Addresses = []netip.Prefix{netip.MustParsePrefix("100.99.99.98/32")}
	plain.AllowedIPs = plain.Addresses
	send(0, &tailcfg.MapResponse{PeersRemoved: []tailcfg.NodeID{now.ID}})
	send(2, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{old, plain}})
	for range 20 {
		if err := e.SetExitNode("peer"); err != nil {
			t.Fatal(err)
		}
		if id := e.lb.Prefs().ExitNodeID(); id != "OLD" {
			t.Fatalf("exit node %q, want OLD", id)
		}
	}
	send(1, &tailcfg.MapResponse{PeersRemoved: []tailcfg.NodeID{plain.ID}})
	send(2, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{now}})
	time.Sleep(500 * time.Millisecond)
	exitNode("OLD") // both have the name: no reason to change
	send(1, &tailcfg.MapResponse{PeersRemoved: []tailcfg.NodeID{old.ID}})
	exitNode(now.StableID)
	wantAnswer(t, e, remoteAddr, "peer: hello")
}

func TestNotificationsAfterASlowCallback(t *testing.T) {
	tn := newTailnet(t, nil)
	cb := &testCallback{}
	e, err := NewEngine(t.TempDir(), cb)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if err := e.Start("phone", tn.url, "unused-key"); err != nil {
		t.Fatal(err)
	}
	tn.waitConnected(t, e)
	wait := make(chan struct{})
	cb.mu.Lock()
	cb.wait = wait
	cb.mu.Unlock()
	running := ipn.Running
	for range 300 {
		e.lb.DebugNotify(ipn.Notify{State: &running})
	}
	cb.mu.Lock()
	cb.wait = nil
	cb.mu.Unlock()
	close(wait)
	time.Sleep(500 * time.Millisecond)
	if _, err := e.lb.EditPrefs(&ipn.MaskedPrefs{WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, func() error {
		cb.mu.Lock()
		defer cb.mu.Unlock()
		if cb.state != StateStopped {
			return fmt.Errorf("the app was last told state %d", cb.state)
		}
		return nil
	})
}

// The app sets the exit node right after Start. Its name means nothing before the engine
// knows the tailnet, and until then nothing may leave.
func TestExitNodeSetBeforeConnected(t *testing.T) {
	tn := newTailnet(t, nil)
	tn.offerExitNode(t)
	direct := directServer(t)
	tn.pause()
	e := tn.startEngine(t)
	if err := e.SetExitNode("peer"); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if got, err := ask(t, e, direct); err == nil {
			t.Errorf("got through before the engine was connected: %q", got)
			break
		}
	}
	tn.release()
	tn.waitConnected(t, e)
	wantAnswer(t, e, remoteAddr, "peer: hello")
}

func TestExitNodeChangeEndsConnections(t *testing.T) {
	tn := newTailnet(t, nil)
	tn.offerExitNode(t)
	e := tn.connectedEngine(t)
	open := func(addr, want string) net.Conn {
		t.Helper()
		c, err := dial(t, e, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if got, err := say(c, "hello"); err != nil || got != want {
			t.Fatalf("%q, %v; want %q", got, err, want)
		}
		return c
	}
	direct := directServer(t)
	old := open(direct, "direct: hello")
	if err := e.SetExitNode("peer"); err != nil {
		t.Fatal(err)
	}
	if got, err := say(old, "still here"); err == nil {
		t.Errorf("a connection from before still goes out without the exit node: %q", got)
	}
	wantAnswer(t, e, remoteAddr, "peer: hello")
	kept := open(remoteAddr, "peer: hello")
	if err := e.SetExitNode("peer"); err != nil {
		t.Fatal(err)
	}
	if got, err := say(kept, "again"); err != nil || got != "peer: again" {
		t.Errorf("the same choice again ended a connection: %q, %v", got, err)
	}
}

func TestLogoutWithoutServer(t *testing.T) {
	tn := newTailnet(t, nil)
	defer tn.release()
	e := tn.connectedEngine(t)
	tn.pause()
	result := make(chan error, 1)
	go func() { result <- e.Logout() }()
	time.Sleep(500 * time.Millisecond)
	within(t, 3*time.Second, "CurrentState during Logout", func() { e.CurrentState() })
	select {
	case err := <-result:
		if err == nil {
			t.Error("logged out without the server")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Logout did not return within 20s")
	}
	e.Stop()

	tn.release()
	e = tn.connectedEngine(t)
	tn.pause()
	go func() { result <- e.Logout() }()
	time.Sleep(500 * time.Millisecond)
	select {
	case err := <-result:
		t.Fatalf("Logout was over before Stop: %v", err)
	default:
	}
	within(t, 5*time.Second, "Stop during Logout", e.Stop)
	within(t, 5*time.Second, "Logout after Stop", func() { <-result })
}

// The sender for TestUDPRelayServesOneClient, in a process of its own.
func TestHelperSendUDP(t *testing.T) {
	to := os.Getenv("SEND_UDP_TO")
	if to == "" {
		t.Skip("only for another test")
	}
	c, err := net.Dial("udp", to)
	if err != nil {
		t.Fatal(err)
	}
	c.Write(socksDatagram(netip.MustParseAddrPort(os.Getenv("SEND_UDP_TARGET")), "from another process"))
}

func socksDatagram(to netip.AddrPort, data string) []byte {
	ip := to.Addr().As4()
	b := append([]byte{0, 0, 0, 1}, ip[:]...)
	return append(binary.BigEndian.AppendUint16(b, to.Port()), data...)
}

// SOCKS5 has no password for UDP, and on a phone every app can send to loopback.
func TestUDPRelayServesOneClient(t *testing.T) {
	tn := newTailnet(t, nil)
	e := tn.connectedEngine(t)
	target := netip.AddrPortFrom(tn.peerIP, 9999)
	pc, err := tn.peer.ListenPacket("udp", target.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	got := make(chan string, 16)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			got <- string(buf[:n])
			pc.WriteTo(buf[:n], from)
		}
	}()

	associate := func() string {
		t.Helper()
		u, _ := url.Parse(e.Socks5ProxyURL())
		pass, _ := u.User.Password()
		c, err := net.Dial("tcp", u.Host)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		step := func(out []byte, n int) []byte {
			t.Helper()
			in := make([]byte, n)
			c.Write(out)
			if _, err := io.ReadFull(c, in); err != nil {
				t.Fatal(err)
			}
			return in
		}
		step([]byte{5, 1, 2}, 2)
		auth := append([]byte{1, byte(len(u.User.Username()))}, u.User.Username()...)
		if r := step(append(append(auth, byte(len(pass))), pass...), 2); r[1] != 0 {
			t.Fatal("password refused")
		}
		r := step([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}, 10)
		if r[1] != 0 {
			t.Fatalf("associate: %v", r)
		}
		c.SetDeadline(time.Time{})
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[4:8])), binary.BigEndian.Uint16(r[8:])).String()
	}
	intrude := func(relay string) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSendUDP$")
		cmd.Env = append(os.Environ(), "SEND_UDP_TO="+relay, "SEND_UDP_TARGET="+target.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	expect := func(want string) {
		t.Helper()
		for {
			select {
			case s := <-got:
				if s == want {
					return
				}
				t.Errorf("the peer received %q", s)
			case <-time.After(5 * time.Second):
				t.Errorf("the peer did not receive %q", want)
				return
			}
		}
	}

	for _, first := range []string{"client", "intruder"} {
		relay := associate()
		c, err := net.Dial("udp", relay)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if first == "intruder" {
			intrude(relay)
			time.Sleep(300 * time.Millisecond)
		}
		c.Write(socksDatagram(target, "one"))
		expect("one")
		intrude(relay)
		time.Sleep(300 * time.Millisecond)
		c.Write(socksDatagram(target, "two"))
		expect("two")
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1500)
		if n, err := c.Read(buf); err != nil || !bytes.HasSuffix(buf[:n], []byte("one")) {
			t.Errorf("the client got %q, %v back", buf[:n], err)
		}
	}
}

// engine.log is attached to bug reports.
func TestEngineLogIsPrivate(t *testing.T) {
	tn := newTailnet(t, nil)
	tn.control.RequireAuth = true
	dir, cb := t.TempDir(), &testCallback{}
	e, err := NewEngine(dir, cb)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if err := e.Start("phone", tn.url, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.LoginInteractive(); err != nil {
		t.Fatal(err)
	}
	eventually(t, 20*time.Second, func() error {
		if cb.loginURL() == "" {
			return errors.New("no login link")
		}
		return nil
	})
	login, _ := url.Parse(cb.loginURL())
	if !tn.control.CompleteAuth(cb.loginURL()) {
		t.Fatal("login link not accepted")
	}
	tn.waitConnected(t, e)

	direct := directServer(t)
	wantAnswer(t, e, direct, "direct: hello")
	wantAnswer(t, e, netip.AddrPortFrom(tn.peerIP, 7070).String(), "peer: hello")
	if c, err := dial(t, e, "127.0.0.1:1"); err == nil {
		c.Close()
	}
	// the control server can send a link later, too
	later := "https://login.example.test/a/later"
	tn.control.AddRawMapResponse(e.lb.Status().Self.PublicKey, &tailcfg.MapResponse{PopBrowserURL: later})
	eventually(t, 10*time.Second, func() error {
		if u := cb.loginURL(); u != later {
			return fmt.Errorf("the app has the link %q", u)
		}
		return nil
	})
	// anybody on the device can send nonsense to the DNS port; Tailscale logs it in hex
	nonsense := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("hidden.example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	if q, err := nonsense.Pack(); err != nil {
		t.Fatal(err)
	} else if c, err := net.Dial("udp", DNSAddr); err != nil {
		t.Fatal(err)
	} else {
		c.Write(q)
		c.Close()
	}
	log.Print("a line from another component")
	time.Sleep(300 * time.Millisecond)

	b, err := os.ReadFile(filepath.Join(dir, "logs", "engine.log"))
	if err != nil || !bytes.Contains(b, []byte("ts-engine: started")) {
		t.Fatalf("the log has not even the engine's own lines: %v", err)
	}
	for what, s := range map[string]string{
		"a destination":            direct,
		"a refused destination":    "127.0.0.1:1 ",
		"a tailnet destination":    tn.peerIP.String() + ":7070",
		"the login link":           login.Path,
		"the second link":          "a/later",
		"the account":              "@fake-control",
		"a broken DNS query":       hex.EncodeToString([]byte("hidden")),
		"records for the server":   "JSON]",
		"lines of other packages ": "another component",
	} {
		for _, l := range bytes.Split(b, []byte("\n")) {
			if bytes.Contains(append(l[:len(l):len(l)], ' '), []byte(s)) {
				t.Errorf("engine.log has %s: %.160s", what, l)
				break
			}
		}
	}
}

// startDNS runs a DNS server on the peer; it knows one name and stays silent for others.
func (tn *testTailnet) startDNS(t *testing.T, name string, ip [4]byte) {
	t.Helper()
	pc, err := tn.peer.ListenPacket("udp", netip.AddrPortFrom(tn.peerIP, 53).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go serveDNS(pc, name, ip, func(string) {})
}

// serveDNS answers questions for name with ip, or all questions if name is "".
func serveDNS(pc net.PacketConn, name string, ip [4]byte, note func(name string)) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var m dnsmessage.Message
		if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
			continue
		}
		note(m.Questions[0].Name.String())
		if name != "" && m.Questions[0].Name.String() != name {
			continue
		}
		m.Response, m.Additionals = true, nil
		if m.Questions[0].Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: ip},
			}}
		}
		if b, err := m.Pack(); err == nil {
			pc.WriteTo(b, from)
		}
	}
}

// A company's DNS server is often reachable through the tailnet only.
func TestSplitDNSThroughTheTailnet(t *testing.T) {
	tn := newTailnet(t, &tailcfg.DNSConfig{
		ExtraRecords: []tailcfg.DNSRecord{{Name: "extra.corp.test.", Value: "192.0.2.77"}},
	})
	tn.control.SetDNSConfig(&tailcfg.DNSConfig{
		Proxied:      true,
		Routes:       map[string][]*dnstype.Resolver{"corp.test.": {{Addr: tn.peerIP.String()}}},
		ExtraRecords: []tailcfg.DNSRecord{{Name: "extra.corp.test.", Value: "192.0.2.77"}},
	})
	tn.startDNS(t, "intranet.corp.test.", [4]byte{192, 0, 2, 99})
	e := tn.connectedEngine(t)
	if err := e.SetCorpDNS(true); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]netip.Addr{
		"intranet.corp.test.":         netip.MustParseAddr("192.0.2.99"),
		"extra.corp.test.":            netip.MustParseAddr("192.0.2.77"),
		"peer." + tailnetDomain + ".": tn.peerIP,
	} {
		rcode, ips, err := query(t, name, 8*time.Second)
		if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0] != want {
			t.Errorf("%s: %v %v %v, want %v", name, rcode, ips, err, want)
		}
	}
	start := time.Now()
	rcode, _, err := query(t, "silent.corp.test.", 20*time.Second)
	if err != nil || rcode != dnsmessage.RCodeServerFailure {
		t.Errorf("no answer from the server: %v %v after %v, want SERVFAIL", rcode, err, time.Since(start))
	}
}

func TestStopLeavesNothingBehind(t *testing.T) {
	tn := newTailnet(t, nil)
	dir := t.TempDir()
	round := func() int {
		t.Helper()
		e, err := NewEngine(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Start("phone", tn.url, "unused-key"); err != nil {
			t.Fatal(err)
		}
		tn.waitConnected(t, e)
		e.Stop()
		n := runtime.NumGoroutine()
		for range 50 { // until the number settles
			time.Sleep(100 * time.Millisecond)
			n = min(n, runtime.NumGoroutine())
		}
		return n
	}
	first := round() // some goroutines are started once per process
	round()
	round()
	if last := round(); last > first+2 {
		t.Errorf("%d goroutines after the first round, %d three rounds later", first, last)
	}
}

// Some clients end their request with a FIN and then wait for the answer. And for some
// answers, the server's FIN is the only sign that they are complete.
func TestHalfClose(t *testing.T) {
	tn := newTailnet(t, nil)
	e := tn.connectedEngine(t)
	for name, addr := range map[string]string{
		"direct": directServer(t),
		"peer":   netip.AddrPortFrom(tn.peerIP, 7070).String(),
	} {
		for _, first := range []string{"client", "server"} {
			c, err := dial(t, e, addr)
			if err != nil {
				t.Fatal(err)
			}
			if first == "client" {
				err = closeWrite(c)
			} else {
				_, err = io.WriteString(c, "quit\n")
			}
			if err != nil {
				t.Fatal(err)
			}
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, err := io.ReadAll(c)
			if err != nil || string(b) != name+": bye\n" {
				t.Errorf("%s, the %s ends first: got %q, %v", name, first, b, err)
			}
			c.Close()
		}
	}
}

func closeWrite(c net.Conn) error {
	if p, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = p.NetConn() // golang.org/x/net/proxy returns its own type around the connection
	}
	return c.(interface{ CloseWrite() error }).CloseWrite()
}

// An engine that was stopped can still look for interfaces while the next one is created.
// Only the race detector sees the difference.
func TestInterfacesWhileCreating(t *testing.T) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				netmon.GetInterfaceList()
			}
		}
	})
	e, err := NewEngine(t.TempDir(), &testCallback{})
	close(done)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	e.Stop()
}
