package format

import (
	"testing"
	"time"
)

func TestBytes(t *testing.T) {
	cases := []struct {
		in   float64
		want string
	}{
		{0, "0B"},
		{512, "512B"},
		{1536, "1.5KB"},
		{1258291, "1.2MB"},
		{3 * 1024 * 1024 * 1024, "3.0GB"},
	}
	for _, c := range cases {
		if got := Bytes(c.in); got != c.want {
			t.Errorf("Bytes(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRTT(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{0, "-"},
		{400 * time.Microsecond, "0.4ms"},
		{48 * time.Millisecond, "48.0ms"},
		{1200 * time.Millisecond, "1.20s"},
	}
	for _, c := range cases {
		if got := RTT(c.in); got != c.want {
			t.Errorf("RTT(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}
