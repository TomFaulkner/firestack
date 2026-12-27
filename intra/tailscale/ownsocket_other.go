// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build !linux

package tailscale

import "net"

// ownUDPSocket cannot tell who sends here, and lets the first sender in.
func ownUDPSocket(net.Addr) bool { return true }
