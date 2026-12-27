// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build linux

package tailscale

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOwnUDPSocket(t *testing.T) {
	shared := func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) })
	}
	for _, c := range []struct {
		name, network, addr string
		control             func(string, string, syscall.RawConn) error
		want                bool
	}{
		{"loopback", "udp4", "127.0.0.1:0", nil, true},
		{"all addresses", "udp4", "0.0.0.0:0", nil, true},
		{"all addresses, both families", "udp", "[::]:0", nil, true},
		{"IPv6 only", "udp6", "[::]:0", nil, false}, // 127.0.0.1 with this port is free for others
		{"shared port", "udp4", "127.0.0.1:0", shared, false},
	} {
		lc := net.ListenConfig{Control: c.control}
		pc, err := lc.ListenPacket(context.Background(), c.network, c.addr)
		if err != nil {
			t.Logf("%s: %v", c.name, err) // no IPv6 here
			continue
		}
		port := pc.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		from := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port))
		if got := ownUDPSocket(from); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		pc.Close()
		if ownUDPSocket(from) {
			t.Errorf("%s: still ours after Close", c.name)
		}
	}
	if ownUDPSocket(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}) {
		t.Error("an address elsewhere counts as ours")
	}
}
