// Package ui renders the htop-style live table with bubbletea.
package ui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/kyosu-1/tcplens/internal/collector"
	"github.com/kyosu-1/tcplens/internal/format"
)

var (
	headerStyle = lipgloss.NewStyle().Bold(true).Reverse(true)
	warnStyle   = lipgloss.NewStyle().Faint(true)
)

type snapshotMsg collector.Snapshot

type model struct {
	snap      collector.Snapshot
	sortBy    sortKey
	filter    string
	filtering bool
	warnings  []string
	height    int
}

func (m model) Init() tea.Cmd { return nil }

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case snapshotMsg:
		m.snap = collector.Snapshot(msg)
		return m, nil
	case tea.WindowSizeMsg:
		m.height = msg.Height
		return m, nil
	case tea.KeyMsg:
		if m.filtering {
			switch msg.Type {
			case tea.KeyEsc:
				m.filtering, m.filter = false, ""
			case tea.KeyEnter:
				m.filtering = false
			case tea.KeyBackspace:
				if len(m.filter) > 0 {
					m.filter = m.filter[:len(m.filter)-1]
				}
			case tea.KeyRunes:
				m.filter += string(msg.Runes)
			}
			return m, nil
		}
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "s":
			m.sortBy = (m.sortBy + 1) % numSortKeys
		case "/":
			m.filtering = true
		}
	}
	return m, nil
}

func (m model) View() string {
	var b strings.Builder

	var totTx, totRx float64
	var totRetx uint32
	for _, r := range m.snap.Rows {
		totTx += r.TxRate
		totRx += r.RxRate
		totRetx += r.Retrans
	}
	title := fmt.Sprintf(" tcplens — %d conns | retx %d | ▲ %s/s ▼ %s/s | sort:%s",
		m.snap.Tracking, totRetx, format.Bytes(totTx), format.Bytes(totRx),
		sortNames[m.sortBy])
	if m.snap.Dropped > 0 {
		title += fmt.Sprintf(" | dropped: %d", m.snap.Dropped)
	}
	if m.filter != "" || m.filtering {
		title += fmt.Sprintf(" | filter:%s", m.filter)
		if m.filtering {
			title += "_"
		}
	}
	b.WriteString(title + "\n")

	b.WriteString(headerStyle.Render(fmt.Sprintf(
		" %-7s %-12s %-21s %-21s %-9s %7s %5s %9s %9s",
		"PID", "PROCESS", "LADDR:PORT", "RADDR:PORT", "STATE", "RTT", "RETX", "▲TX/s", "▼RX/s")) + "\n")

	rows := filterRows(m.snap.Rows, m.filter)
	sortRows(rows, m.sortBy)
	max := len(rows)
	if m.height > 4 && max > m.height-4 {
		max = m.height - 4
	}
	for _, r := range rows[:max] {
		b.WriteString(fmt.Sprintf(" %-7d %-12.12s %-21s %-21s %-9s %7s %5d %9s %9s\n",
			r.PID, r.Comm, r.Local, r.Remote, r.State,
			format.RTT(r.RTT), r.Retrans,
			format.Bytes(r.TxRate), format.Bytes(r.RxRate)))
	}
	for _, w := range m.warnings {
		b.WriteString(warnStyle.Render(" ⚠ "+w) + "\n")
	}
	b.WriteString(warnStyle.Render(" q:quit  s:sort  /:filter"))
	return b.String()
}

// Run blocks until the user quits. snapshots should be fed once per tick.
func Run(snapshots <-chan collector.Snapshot, warnings []string) error {
	p := tea.NewProgram(model{warnings: warnings}, tea.WithAltScreen())
	go func() {
		for s := range snapshots {
			p.Send(snapshotMsg(s))
		}
	}()
	_, err := p.Run()
	return err
}
