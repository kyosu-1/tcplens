// Package jsonout emits one NDJSON line per connection per tick (--json mode).
package jsonout

import (
	"encoding/json"
	"io"
	"time"

	"github.com/kyosu-1/tcplens/internal/collector"
)

type line struct {
	TS          string  `json:"ts"`
	PID         uint32  `json:"pid"`
	Comm        string  `json:"comm"`
	Local       string  `json:"local"`
	Remote      string  `json:"remote"`
	State       string  `json:"state"`
	RTTUs       int64   `json:"rtt_us"`
	HandshakeUs int64   `json:"handshake_us"`
	Retrans     uint32  `json:"retrans"`
	TxBytes     uint64  `json:"tx_bytes"`
	RxBytes     uint64  `json:"rx_bytes"`
	TxRateBps   float64 `json:"tx_rate_bps"`
	RxRateBps   float64 `json:"rx_rate_bps"`
}

func Write(w io.Writer, snap collector.Snapshot) error {
	enc := json.NewEncoder(w)
	ts := snap.When.UTC().Format(time.RFC3339Nano)
	for _, r := range snap.Rows {
		l := line{
			TS: ts, PID: r.PID, Comm: r.Comm, Local: r.Local, Remote: r.Remote,
			State: r.State, RTTUs: r.RTT.Microseconds(),
			HandshakeUs: r.Handshake.Microseconds(), Retrans: r.Retrans,
			TxBytes: r.TxBytes, RxBytes: r.RxBytes,
			TxRateBps: r.TxRate, RxRateBps: r.RxRate,
		}
		if err := enc.Encode(l); err != nil {
			return err
		}
	}
	return nil
}
