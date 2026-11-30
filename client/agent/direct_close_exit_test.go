// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/nfltr/link/pathswitch"
)

// TestPSConnCloseThenExitAcknowledgesThePeersEnd (lane CATRELIABLE, nfltr
// TestCatParity "cat pipe 64 MiB, direct=on: exit 6", pipe TestRoundTrip
// 2026-11-29): an end whose Close returns and whose process exits at once
// (nfltr-pipe listen, a one-shot serve) still acknowledges the END its
// peer sent with the ACK of this end's END: the peer's Close returns nil.
// crypto/tls's close_notify ends both programs' reads above the session,
// so a peer's END comes only with its Close, and Close returned once its
// own END was acknowledged, its ACK of the peer's END still queued; the
// exit dropped it and the peer's Close failed "the peer did not
// acknowledge the stream's end".
func TestPSConnCloseThenExitAcknowledgesThePeersEnd(t *testing.T) {
	for i := range 50 {
		sc, cc := net.Pipe()
		cfg := pathswitch.Config{Detach: time.Second}
		srv := newPSConn(pathswitch.Server(pathStream{Conn: sc}, PathRelayed, cfg), sc)
		cli := newPSConn(pathswitch.Client(pathStream{Conn: cc}, PathRelayed, cfg), cc)
		go func() {
			_, _ = srv.Write(make([]byte, 256<<10))
			_ = srv.Close()
			_ = sc.Close() // the serving process exits
		}()
		if b, err := io.ReadAll(io.LimitReader(cli, 256<<10)); err != nil || len(b) != 256<<10 {
			t.Fatalf("run %d: client read %d bytes, %v", i, len(b), err)
		}
		if err := cli.Close(); err != nil {
			t.Fatalf("run %d: the client's Close: %v", i, err)
		}
	}
}
