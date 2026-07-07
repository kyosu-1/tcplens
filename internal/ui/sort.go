package ui

import (
	"sort"
	"strings"

	"github.com/kyosu-1/tcplens/internal/collector"
)

type sortKey int

const (
	sortRTT sortKey = iota
	sortRetrans
	sortTxRate
	sortRxRate
	sortPID
	numSortKeys
)

var sortNames = map[sortKey]string{
	sortRTT: "RTT", sortRetrans: "RETX", sortTxRate: "TX/s",
	sortRxRate: "RX/s", sortPID: "PID",
}

func sortRows(rows []collector.Row, key sortKey) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch key {
		case sortRetrans:
			return a.Retrans > b.Retrans
		case sortTxRate:
			return a.TxRate > b.TxRate
		case sortRxRate:
			return a.RxRate > b.RxRate
		case sortPID:
			return a.PID < b.PID
		default:
			return a.RTT > b.RTT
		}
	})
}

func filterRows(rows []collector.Row, q string) []collector.Row {
	if q == "" {
		return rows
	}
	q = strings.ToLower(q)
	out := rows[:0:0]
	for _, r := range rows {
		hay := strings.ToLower(r.Comm + " " + r.Local + " " + r.Remote)
		if strings.Contains(hay, q) {
			out = append(out, r)
		}
	}
	return out
}
