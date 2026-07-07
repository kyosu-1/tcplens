package jsonout

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kyosu-1/tcplens/internal/collector"
)

func TestWriteNDJSON(t *testing.T) {
	var buf bytes.Buffer
	snap := collector.Snapshot{
		When: time.Unix(1700000000, 0).UTC(),
		Rows: []collector.Row{
			{Key: 1, PID: 42, Comm: "curl", Local: "127.0.0.1:5000", Remote: "127.0.0.1:80",
				State: "ESTAB", RTT: 400 * time.Microsecond, Retrans: 2,
				TxBytes: 1000, RxBytes: 2000, TxRate: 100, RxRate: 200},
			{Key: 2, PID: 43, Comm: "nginx", Local: "a", Remote: "b", State: "ESTAB"},
		},
	}
	if err := Write(&buf, snap); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("line 0 not valid JSON: %v", err)
	}
	if got["comm"] != "curl" || got["rtt_us"] != float64(400) || got["retrans"] != float64(2) {
		t.Errorf("unexpected line: %v", got)
	}
	if _, ok := got["ts"]; !ok {
		t.Error("missing ts field")
	}
}
