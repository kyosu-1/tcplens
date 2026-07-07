package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kyosu-1/tcplens/internal/collector"
	"github.com/kyosu-1/tcplens/internal/envcheck"
	"github.com/kyosu-1/tcplens/internal/jsonout"
	"github.com/kyosu-1/tcplens/internal/probe"
	"github.com/kyosu-1/tcplens/internal/ui"
)

func main() {
	jsonMode := flag.Bool("json", false, "emit NDJSON instead of the TUI")
	interval := flag.Duration("interval", time.Second, "sampling interval")
	duration := flag.Duration("duration", 0, "exit after this long (0 = run forever)")
	flag.Parse()

	if *interval <= 0 {
		fmt.Fprintln(os.Stderr, "tcplens: --interval must be positive")
		os.Exit(1)
	}

	if err := envcheck.Check(); err != nil {
		fmt.Fprintln(os.Stderr, "tcplens:", err)
		os.Exit(1)
	}

	p, err := probe.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "tcplens: failed to load eBPF:", err)
		os.Exit(1)
	}
	defer p.Close()
	for _, w := range p.Warnings() {
		fmt.Fprintln(os.Stderr, "tcplens: warning:", w)
	}

	if *jsonMode {
		runJSON(p, *interval, *duration)
		return
	}
	runTUI(p, *interval)
}

func runTUI(p *probe.Probe, interval time.Duration) {
	c := collector.New()
	snapshots := make(chan collector.Snapshot, 1)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for now := range ticker.C {
			s, err := p.Sample(now)
			if err != nil {
				continue
			}
			snapshots <- c.Apply(s)
		}
	}()
	if err := ui.Run(snapshots, p.Warnings()); err != nil {
		fmt.Fprintln(os.Stderr, "tcplens: tui:", err)
		os.Exit(1)
	}
}

func runJSON(p *probe.Probe, interval, duration time.Duration) {
	c := collector.New()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	var deadline <-chan time.Time
	if duration > 0 {
		deadline = time.After(duration)
	}

	for {
		select {
		case <-sig:
			return
		case <-deadline:
			return
		case now := <-ticker.C:
			s, err := p.Sample(now)
			if err != nil {
				fmt.Fprintln(os.Stderr, "tcplens: sample:", err)
				continue
			}
			if err := jsonout.Write(os.Stdout, c.Apply(s)); err != nil {
				return // stdout closed (pipe)
			}
		}
	}
}
