// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tailscale

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestErrReason(t *testing.T) {
	to := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 443}
	for want, err := range map[string]error{
		"no route to host":  &net.OpError{Op: "connect", Net: "tcp", Addr: to, Err: errors.New("no route to host")},
		"refused":           &net.OpError{Op: "dial", Net: "tcp", Addr: to, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
		"name not resolved": &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "secret.example.org"}},
		"other error":       fmt.Errorf("something about %v", to),
	} {
		if got := errReason(fmt.Errorf("dial %v: %w", to, err)); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestFailuresDoNotFillTheLog(t *testing.T) {
	var b bytes.Buffer
	defer elog.SetOutput(elog.Writer())
	elog.SetOutput(&b)
	for range 1000 {
		failLogf("ts-test: %s", "refused")
	}
	if n := bytes.Count(b.Bytes(), []byte("\n")); n < 5 || n > 100 {
		t.Errorf("%d lines for 1000 failures", n)
	}
}
