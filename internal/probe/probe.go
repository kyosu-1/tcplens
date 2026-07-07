// Package probe loads and attaches the tcplens eBPF programs and
// translates kernel map contents into collector types.
package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/kyosu-1/tcplens/internal/collector"
)

const (
	EventConnOpen  = 1
	EventConnClose = 2
)

type Event struct {
	Key         uint64
	Type        uint32
	HandshakeNs uint64
}

type Probe struct {
	objs     tcplensObjects
	links    []link.Link
	reader   *ringbuf.Reader
	events   chan Event
	warnings []string
}

// Load loads the eBPF objects and attaches all hooks. Individual hook
// failures (e.g. symbol missing on this kernel) degrade gracefully and
// are reported via Warnings(); Load errors only if nothing attached.
func Load() (*Probe, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	p := &Probe{events: make(chan Event, 256)}
	if err := loadTcplensObjects(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects (verifier): %w", err)
	}

	attach := func(name string, fn func() (link.Link, error)) {
		l, err := fn()
		if err != nil {
			p.warnings = append(p.warnings, fmt.Sprintf("%s: attach failed: %v", name, err))
			return
		}
		p.links = append(p.links, l)
	}

	attach("sock:inet_sock_set_state", func() (link.Link, error) {
		return link.Tracepoint("sock", "inet_sock_set_state", p.objs.HandleSetState, nil)
	})
	attach("tcp:tcp_retransmit_skb", func() (link.Link, error) {
		return link.Tracepoint("tcp", "tcp_retransmit_skb", p.objs.HandleRetransmit, nil)
	})
	attach("kprobe/tcp_sendmsg", func() (link.Link, error) {
		return link.Kprobe("tcp_sendmsg", p.objs.HandleTcpSendmsg, nil)
	})
	attach("kprobe/tcp_cleanup_rbuf", func() (link.Link, error) {
		return link.Kprobe("tcp_cleanup_rbuf", p.objs.HandleTcpCleanupRbuf, nil)
	})

	if len(p.links) == 0 {
		p.objs.Close()
		return nil, errors.New("no eBPF hooks could be attached: " + fmt.Sprint(p.warnings))
	}

	rd, err := ringbuf.NewReader(p.objs.Events)
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("open ring buffer: %w", err)
	}
	p.reader = rd
	go p.readEvents()
	return p, nil
}

func (p *Probe) Warnings() []string { return p.warnings }

func (p *Probe) readEvents() {
	defer close(p.events)
	for {
		rec, err := p.reader.Read()
		if err != nil {
			return // reader closed
		}
		var ev tcplensConnEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &ev); err != nil {
			continue
		}
		select {
		case p.events <- Event{Key: ev.Key, Type: ev.Type, HandshakeNs: ev.HandshakeNs}:
		default: // UI is slow; drop rather than block the reader
		}
	}
}

func (p *Probe) Events() <-chan Event { return p.events }

// Sample reads the whole conn_stats map plus the dropped counter.
func (p *Probe) Sample(now time.Time) (collector.Sample, error) {
	stats := make(map[uint64]collector.RawStats)
	var key uint64
	var val tcplensConnStats
	it := p.objs.ConnStatsMap.Iterate()
	for it.Next(&key, &val) {
		stats[key] = collector.RawStats{
			Family:      val.Family,
			LPort:       val.Lport,
			RPort:       val.Rport,
			LAddr:       val.Laddr,
			RAddr:       val.Raddr,
			TxBytes:     val.TxBytes,
			RxBytes:     val.RxBytes,
			HandshakeNs: val.HandshakeNs,
			Retrans:     val.Retrans,
			SrttUs:      val.SrttUs,
			PID:         val.Pid,
			State:       val.State,
			Comm:        commString(val.Comm),
		}
	}
	if err := it.Err(); err != nil {
		return collector.Sample{}, fmt.Errorf("iterate conn_stats: %w", err)
	}

	var dropped uint64
	zero := uint32(0)
	_ = p.objs.Dropped.Lookup(&zero, &dropped) // best-effort

	return collector.Sample{When: now, Stats: stats, Dropped: dropped}, nil
}

func (p *Probe) Close() {
	if p.reader != nil {
		p.reader.Close()
	}
	for _, l := range p.links {
		l.Close()
	}
	p.objs.Close()
}

// commString converts the kernel's task comm bytes to a string, sanitizing
// anything outside printable ASCII. comm is attacker-controlled (a process
// can set it via PR_SET_NAME to arbitrary bytes, including terminal escape
// sequences) and is later rendered directly in the TUI, so non-printable
// bytes must not reach the terminal unescaped.
func commString(c [16]int8) string {
	b := make([]byte, 0, len(c))
	for _, ch := range c {
		if ch == 0 {
			break
		}
		v := byte(ch)
		if v < 0x20 || v > 0x7e {
			v = '?'
		}
		b = append(b, v)
	}
	return string(b)
}
