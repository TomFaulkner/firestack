// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tailscale

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"tailscale.com/types/logger"
)

// elog is the engine's own logger. The default one belongs to the whole
// process: with its output set to engine.log, the lines of all other packages
// would land there, and intra/log sets it to something else on Android.
var elog = log.New(privateFilter{os.Stderr}, "", log.LstdFlags)

// privateLines are parts of log lines by Tailscale that name both ends of a
// connection, a DNS query, the user's account, or have the login link: whoever
// opens that decides about the account this device joins.
var privateLines = [][]byte{
	[]byte("open-conn-track:"), []byte("Accept: "), []byte("Drop: "), []byte("[v1] "), []byte("[v2] "),
	[]byte("closing system connection"), []byte("AuthURL is "), []byte("Received auth URL"),
	[]byte("control says to open URL"), []byte("active login: "), []byte("parseQuery("),
}

// privateFilter leaves out private lines. A log.Logger writes line by line.
type privateFilter struct{ w io.Writer }

func (f privateFilter) Write(line []byte) (int, error) {
	for _, p := range privateLines {
		if bytes.Contains(line, p) {
			return len(line), nil
		}
	}
	return f.w.Write(line)
}

// backendLogf takes the log of Tailscale's packages, without the verbose
// lines, as Tailscale's own clients do, and without the records for its server.
func backendLogf(format string, args ...any) {
	for _, p := range []string{"[v1]", "[v2]", "[v\x00JSON]"} {
		if strings.Contains(format, p) { // there can be the package's name in front
			return
		}
	}
	elog.Printf(format, args...)
}

// failLogf is for failures that apps can cause as often as they like. Without
// a limit they would push everything else out of the log.
var failLogf = logger.RateLimitedFn(elog.Printf, time.Second, 20, 8)

// errReason describes err without the address or name that it is about.
func errReason(err error) string {
	var ne net.Error
	var dns *net.DNSError
	var op *net.OpError
	switch {
	case errors.Is(err, errNoExitNode):
		return err.Error()
	case errors.As(err, &dns):
		return "name not resolved"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &op) && op.Err != nil:
		return op.Err.Error() // the addresses are in op itself
	default:
		return "other error"
	}
}
