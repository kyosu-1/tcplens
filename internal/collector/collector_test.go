package collector

import (
	"testing"
	"time"
)

var t0 = time.Unix(1000, 0)

func sampleAt(when time.Time, stats map[uint64]RawStats) Sample {
	return Sample{When: when, Stats: stats}
}

func TestFirstSampleHasZeroRates(t *testing.T) {
	c := New()
	snap := c.Apply(sampleAt(t0, map[uint64]RawStats{
		1: {TxBytes: 1000, RxBytes: 2000},
	}))
	if len(snap.Rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(snap.Rows))
	}
	if snap.Rows[0].TxRate != 0 || snap.Rows[0].RxRate != 0 {
		t.Errorf("first sample rates = %v/%v, want 0/0", snap.Rows[0].TxRate, snap.Rows[0].RxRate)
	}
}

func TestRatesFromDelta(t *testing.T) {
	c := New()
	c.Apply(sampleAt(t0, map[uint64]RawStats{1: {TxBytes: 1000, RxBytes: 0}}))
	snap := c.Apply(sampleAt(t0.Add(2*time.Second), map[uint64]RawStats{
		1: {TxBytes: 5000, RxBytes: 1000},
	}))
	if got := snap.Rows[0].TxRate; got != 2000 {
		t.Errorf("TxRate = %v, want 2000", got)
	}
	if got := snap.Rows[0].RxRate; got != 500 {
		t.Errorf("RxRate = %v, want 500", got)
	}
}

func TestNewConnInSecondSampleHasZeroRate(t *testing.T) {
	c := New()
	c.Apply(sampleAt(t0, map[uint64]RawStats{1: {TxBytes: 100}}))
	snap := c.Apply(sampleAt(t0.Add(time.Second), map[uint64]RawStats{
		1: {TxBytes: 100},
		2: {TxBytes: 9999},
	}))
	for _, r := range snap.Rows {
		if r.Key == 2 && r.TxRate != 0 {
			t.Errorf("new conn TxRate = %v, want 0", r.TxRate)
		}
	}
}

func TestCounterResetTreatedAsNewConn(t *testing.T) {
	c := New()
	c.Apply(sampleAt(t0, map[uint64]RawStats{1: {TxBytes: 5000, RxBytes: 5000}}))
	snap := c.Apply(sampleAt(t0.Add(time.Second), map[uint64]RawStats{
		1: {TxBytes: 100, RxBytes: 100},
	}))
	if got := snap.Rows[0].TxRate; got != 0 {
		t.Errorf("TxRate = %v, want 0 (counter reset should be treated as new conn)", got)
	}
	if got := snap.Rows[0].RxRate; got != 0 {
		t.Errorf("RxRate = %v, want 0 (counter reset should be treated as new conn)", got)
	}
}

func TestClosedConnDisappears(t *testing.T) {
	c := New()
	c.Apply(sampleAt(t0, map[uint64]RawStats{1: {}, 2: {}}))
	snap := c.Apply(sampleAt(t0.Add(time.Second), map[uint64]RawStats{1: {}}))
	if len(snap.Rows) != 1 || snap.Rows[0].Key != 1 {
		t.Errorf("rows = %+v, want only key 1", snap.Rows)
	}
}

func TestUnitConversions(t *testing.T) {
	c := New()
	snap := c.Apply(sampleAt(t0, map[uint64]RawStats{
		1: {SrttUs: 1500, HandshakeNs: 2_000_000, Retrans: 3},
	}))
	r := snap.Rows[0]
	if r.RTT != 1500*time.Microsecond {
		t.Errorf("RTT = %v, want 1.5ms", r.RTT)
	}
	if r.Handshake != 2*time.Millisecond {
		t.Errorf("Handshake = %v, want 2ms", r.Handshake)
	}
}

func TestSnapshotMetadata(t *testing.T) {
	c := New()
	snap := c.Apply(Sample{When: t0, Stats: map[uint64]RawStats{1: {}, 2: {}}, Dropped: 7})
	if snap.Tracking != 2 || snap.Dropped != 7 {
		t.Errorf("Tracking=%d Dropped=%d, want 2/7", snap.Tracking, snap.Dropped)
	}
}

func TestAddrFormatting(t *testing.T) {
	c := New()
	var a4 [16]byte
	copy(a4[:], []byte{127, 0, 0, 1})
	snap := c.Apply(sampleAt(t0, map[uint64]RawStats{
		1: {Family: 2, LAddr: a4, LPort: 8080, RAddr: a4, RPort: 443},
	}))
	if snap.Rows[0].Local != "127.0.0.1:8080" {
		t.Errorf("Local = %q, want 127.0.0.1:8080", snap.Rows[0].Local)
	}
	if snap.Rows[0].Remote != "127.0.0.1:443" {
		t.Errorf("Remote = %q, want 127.0.0.1:443", snap.Rows[0].Remote)
	}
}
