//go:build integration

// End-to-end tests: real kernel, real traffic, assertions on --json output.
// Run inside the VM: make integration   (requires root)
package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type jsonLine struct {
	Comm      string  `json:"comm"`
	PID       uint32  `json:"pid"`
	Local     string  `json:"local"`
	Remote    string  `json:"remote"`
	RTTUs     int64   `json:"rtt_us"`
	Retrans   uint32  `json:"retrans"`
	TxBytes   uint64  `json:"tx_bytes"`
	RxBytes   uint64  `json:"rx_bytes"`
	TxRateBps float64 `json:"tx_rate_bps"`
}

func binPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs("../tcplens")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("tcplens binary not found at %s — run `make build` first", p)
	}
	return p
}

// startSink starts a TCP server that discards everything sent to it.
func startSink(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	return ln
}

func runTcplens(t *testing.T, dur time.Duration) (<-chan jsonLine, *exec.Cmd) {
	t.Helper()
	cmd := exec.Command(binPath(t), "--json", "--interval", "500ms",
		"--duration", dur.String())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan jsonLine, 1024)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			var l jsonLine
			if json.Unmarshal(sc.Bytes(), &l) == nil {
				lines <- l
			}
		}
	}()
	return lines, cmd
}

func TestKnownTransferIsReported(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	ln := startSink(t)
	defer ln.Close()
	port := fmt.Sprintf(":%d", ln.Addr().(*net.TCPAddr).Port)

	lines, cmd := runTcplens(t, 5*time.Second)
	time.Sleep(1 * time.Second) // let hooks attach and first tick pass

	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	const want = 1 << 20 // 1 MiB
	if _, err := conn.Write(make([]byte, want)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1 * time.Second) // keep conn open across a tick
	conn.Close()

	found := false
	for l := range lines {
		if strings.HasSuffix(l.Remote, port) && l.TxBytes >= want {
			found = true
			if l.PID == 0 || l.Comm == "" {
				t.Errorf("pid/comm missing: %+v", l)
			}
			if l.RTTUs <= 0 {
				t.Errorf("rtt not measured: %+v", l)
			}
		}
	}
	cmd.Wait()
	if !found {
		t.Fatalf("no line with remote %s and tx_bytes >= %d", port, want)
	}
}

func TestRetransmitsAreCounted(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	// Inject 25% loss on loopback to force retransmits.
	if out, err := exec.Command("tc", "qdisc", "add", "dev", "lo",
		"root", "netem", "loss", "25%").CombinedOutput(); err != nil {
		t.Skipf("tc netem unavailable: %v %s", err, out)
	}
	defer exec.Command("tc", "qdisc", "del", "dev", "lo", "root").Run()

	ln := startSink(t)
	defer ln.Close()
	port := fmt.Sprintf(":%d", ln.Addr().(*net.TCPAddr).Port)

	lines, cmd := runTcplens(t, 8*time.Second)
	time.Sleep(1 * time.Second)

	conn, err := net.DialTimeout("tcp4", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write(make([]byte, 4<<20)) // 4 MiB through 25% loss
	time.Sleep(1 * time.Second)
	conn.Close()

	var maxRetrans uint32
	for l := range lines {
		if strings.HasSuffix(l.Remote, port) && l.Retrans > maxRetrans {
			maxRetrans = l.Retrans
		}
	}
	cmd.Wait()
	if maxRetrans == 0 {
		t.Error("expected retransmits under 25% loss, got 0")
	}
}
