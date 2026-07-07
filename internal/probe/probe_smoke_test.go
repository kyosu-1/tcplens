//go:build integration

package probe

import (
	"net"
	"os"
	"testing"
	"time"
)

// Requires root and a BTF-enabled kernel: sudo go test -tags integration ./internal/probe/
func TestLoadAttachAndObserveLoopback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	p, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer p.Close()
	if w := p.Warnings(); len(w) > 0 {
		t.Logf("warnings: %v", w)
	}

	// Generate traffic: loopback echo of 100KB.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 32*1024)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				c.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 100*1024)
	go conn.Write(payload)
	got := make([]byte, len(payload))
	if _, err := readFull(conn, got); err != nil {
		t.Fatal(err)
	}

	time.Sleep(200 * time.Millisecond)
	s, err := p.Sample(time.Now())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	found := false
	var connKey uint64
	for key, st := range s.Stats {
		if st.RPort == port && st.TxBytes >= 100*1024 {
			found = true
			connKey = key
			if st.PID == 0 || st.Comm == "" {
				t.Errorf("pid/comm not captured: %+v", st)
			}
		}
	}
	if !found {
		t.Fatalf("no conn to port %d with >=100KB tx found in %d entries", port, len(s.Stats))
	}

	// The ring-buffer event pipeline is otherwise unconsumed by anything in
	// this codebase; assert here that it actually delivers correlated
	// open/close events for our connection, so the decode seam is exercised.
	events := p.Events()

	openEv, ok := waitForEvent(events, connKey, EventConnOpen, 2*time.Second)
	if !ok {
		t.Fatalf("no EventConnOpen for key %d observed within timeout", connKey)
	}
	if openEv.HandshakeNs == 0 || openEv.HandshakeNs >= 1e9 {
		t.Errorf("open event HandshakeNs = %d, want >0 and <1e9", openEv.HandshakeNs)
	}

	conn.Close()
	ln.Close()

	// Generous timeout: close-side teardown (FIN/ACK, socket state
	// transition, ring buffer delivery) can take longer than the open path.
	if _, ok := waitForEvent(events, connKey, EventConnClose, 5*time.Second); !ok {
		t.Errorf("no EventConnClose for key %d observed within timeout", connKey)
	}
}

// waitForEvent drains ch, discarding non-matching events, until an event
// with the given key and type arrives or timeout elapses.
func waitForEvent(ch <-chan Event, key uint64, evType uint32, timeout time.Duration) (Event, bool) {
	deadline := time.After(timeout)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return Event{}, false
			}
			if ev.Key == key && ev.Type == evType {
				return ev, true
			}
		case <-deadline:
			return Event{}, false
		}
	}
}

func readFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
