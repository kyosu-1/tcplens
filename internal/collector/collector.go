package collector

import (
	"fmt"
	"net/netip"
	"sort"
	"time"
)

const afInet = 2 // AF_INET; anything else with data is treated as IPv6

// tcpStates maps kernel TCP state numbers (include/net/tcp_states.h).
var tcpStates = map[uint16]string{
	1: "ESTAB", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_W1", 5: "FIN_W2",
	6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK",
	10: "LISTEN", 11: "CLOSING", 12: "NEW_SYN_RECV",
}

type prevCounters struct {
	tx, rx uint64
}

// Collector turns successive Samples into display Snapshots by
// computing per-connection rates from counter deltas.
type Collector struct {
	prev     map[uint64]prevCounters
	prevWhen time.Time
}

func New() *Collector {
	return &Collector{prev: map[uint64]prevCounters{}}
}

func (c *Collector) Apply(s Sample) Snapshot {
	dt := s.When.Sub(c.prevWhen).Seconds()
	rows := make([]Row, 0, len(s.Stats))
	next := make(map[uint64]prevCounters, len(s.Stats))

	for key, st := range s.Stats {
		next[key] = prevCounters{tx: st.TxBytes, rx: st.RxBytes}
		var txRate, rxRate float64
		if p, ok := c.prev[key]; ok && dt > 0 && st.TxBytes >= p.tx && st.RxBytes >= p.rx {
			txRate = float64(st.TxBytes-p.tx) / dt
			rxRate = float64(st.RxBytes-p.rx) / dt
		}
		rows = append(rows, Row{
			Key:       key,
			PID:       st.PID,
			Comm:      st.Comm,
			Local:     addrPort(st.Family, st.LAddr, st.LPort),
			Remote:    addrPort(st.Family, st.RAddr, st.RPort),
			State:     stateName(st.State),
			RTT:       time.Duration(st.SrttUs) * time.Microsecond,
			Handshake: time.Duration(st.HandshakeNs) * time.Nanosecond,
			Retrans:   st.Retrans,
			TxBytes:   st.TxBytes,
			RxBytes:   st.RxBytes,
			TxRate:    txRate,
			RxRate:    rxRate,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Key < rows[j].Key })

	c.prev = next
	c.prevWhen = s.When
	return Snapshot{When: s.When, Rows: rows, Dropped: s.Dropped, Tracking: len(s.Stats)}
}

func stateName(s uint16) string {
	if n, ok := tcpStates[s]; ok {
		return n
	}
	return fmt.Sprintf("ST_%d", s)
}

func addrPort(family uint16, addr [16]byte, port uint16) string {
	var ip netip.Addr
	if family == afInet {
		ip = netip.AddrFrom4([4]byte(addr[:4]))
	} else {
		ip = netip.AddrFrom16(addr)
	}
	return netip.AddrPortFrom(ip, port).String()
}
