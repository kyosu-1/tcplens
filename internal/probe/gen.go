// Package probe loads and attaches the tcplens eBPF programs and
// translates kernel map contents into collector types.
package probe

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 -type conn_stats -type conn_event tcplens ../../bpf/tcplens.c -- -I../../bpf
