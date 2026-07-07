// Package format renders byte counts and durations for the TUI.
package format

import (
	"fmt"
	"time"
)

// Bytes renders a byte quantity (count or rate) compactly: 512B, 1.5KB, 1.2MB.
func Bytes(v float64) string {
	switch {
	case v < 1024:
		return fmt.Sprintf("%.0fB", v)
	case v < 1024*1024:
		return fmt.Sprintf("%.1fKB", v/1024)
	case v < 1024*1024*1024:
		return fmt.Sprintf("%.1fMB", v/(1024*1024))
	default:
		return fmt.Sprintf("%.1fGB", v/(1024*1024*1024))
	}
}

// RTT renders a smoothed RTT. Zero means "not measured yet".
func RTT(d time.Duration) string {
	switch {
	case d == 0:
		return "-"
	case d < time.Second:
		return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000)
	default:
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
}
