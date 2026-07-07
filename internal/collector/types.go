package collector

import "time"

// RawStats is one connection's cumulative counters as read from the
// kernel-side conn_stats map. Field layout mirrors struct conn_stats in
// bpf/tcplens.h but this package must not import the probe package.
type RawStats struct {
	Family      uint16
	LPort       uint16
	RPort       uint16
	LAddr       [16]byte
	RAddr       [16]byte
	TxBytes     uint64
	RxBytes     uint64
	HandshakeNs uint64
	Retrans     uint32
	SrttUs      uint32
	PID         uint32
	State       uint16
	Comm        string
}

// Sample is one poll of the kernel maps.
type Sample struct {
	When    time.Time
	Stats   map[uint64]RawStats
	Dropped uint64
}

// Row is one connection prepared for display.
type Row struct {
	Key       uint64
	PID       uint32
	Comm      string
	Local     string
	Remote    string
	State     string
	RTT       time.Duration
	Handshake time.Duration
	Retrans   uint32
	TxBytes   uint64
	RxBytes   uint64
	TxRate    float64 // bytes/sec
	RxRate    float64 // bytes/sec
}

// Snapshot is what the UI / JSON writer consumes each tick.
type Snapshot struct {
	When     time.Time
	Rows     []Row
	Dropped  uint64
	Tracking int
}
