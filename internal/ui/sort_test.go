package ui

import (
	"testing"
	"time"

	"github.com/kyosu-1/tcplens/internal/collector"
)

func TestSortByRTTDescending(t *testing.T) {
	rows := []collector.Row{
		{Key: 1, RTT: 1 * time.Millisecond},
		{Key: 2, RTT: 50 * time.Millisecond},
		{Key: 3, RTT: 5 * time.Millisecond},
	}
	sortRows(rows, sortRTT)
	if rows[0].Key != 2 || rows[1].Key != 3 || rows[2].Key != 1 {
		t.Errorf("order = %d,%d,%d; want 2,3,1", rows[0].Key, rows[1].Key, rows[2].Key)
	}
}

func TestSortByRetrans(t *testing.T) {
	rows := []collector.Row{{Key: 1, Retrans: 0}, {Key: 2, Retrans: 9}}
	sortRows(rows, sortRetrans)
	if rows[0].Key != 2 {
		t.Errorf("want retrans-heavy row first")
	}
}

func TestFilterRows(t *testing.T) {
	rows := []collector.Row{
		{Key: 1, Comm: "nginx", Remote: "10.0.0.1:443"},
		{Key: 2, Comm: "mysqld", Remote: "10.0.0.2:3306"},
	}
	got := filterRows(rows, "3306")
	if len(got) != 1 || got[0].Key != 2 {
		t.Errorf("filter 3306 = %+v", got)
	}
	got = filterRows(rows, "ngin")
	if len(got) != 1 || got[0].Key != 1 {
		t.Errorf("filter ngin = %+v", got)
	}
	if len(filterRows(rows, "")) != 2 {
		t.Error("empty filter should keep all rows")
	}
}
