// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build linux

package tailscale

import (
	"net"
	"net/netip"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// ownUDPSocket reports whether a socket of this process sends from addr. The
// only legitimate client of the SOCKS5 server, firestack's tunnel, runs in the
// same process. Apps cannot look up the owner of a port on Android, but they
// can look at their own sockets.
func ownUDPSocket(addr net.Addr) bool {
	want, err := netip.ParseAddrPort(addr.String())
	if err != nil || !want.Addr().Unmap().IsLoopback() {
		return false
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return false
	}
	for _, d := range fds {
		fd, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		if typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || typ != unix.SOCK_DGRAM {
			continue
		}
		sa, err := unix.Getsockname(fd)
		if err != nil {
			continue
		}
		var ip netip.Addr
		var port int
		switch a := sa.(type) {
		case *unix.SockaddrInet4:
			ip, port = netip.AddrFrom4(a.Addr), a.Port
		case *unix.SockaddrInet6:
			ip, port = netip.AddrFrom16(a.Addr).Unmap(), a.Port
		default:
			continue
		}
		// a socket on all addresses keeps others from using its port, too
		if port != int(want.Port()) || ip != want.Addr().Unmap() && !ip.IsUnspecified() {
			continue
		}
		// ...unless it shares the port, or is for IPv6 only and addr is not
		if isSet(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR) ||
			ip.Is6() && want.Addr().Unmap().Is4() && isSet(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY) {
			continue
		}
		return true
	}
	return false
}

func isSet(fd, level, opt int) bool {
	v, err := unix.GetsockoptInt(fd, level, opt)
	return err != nil || v != 0
}
