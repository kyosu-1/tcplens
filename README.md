# tcplens

Real-time TCP connection observability, powered by eBPF. One static binary.

`tcplens` shows every TCP connection on the machine with per-connection
RTT, retransmits, and throughput — attributed to the owning process —
in an htop-style TUI. No agents, no Kubernetes, no config.

## Usage

    sudo tcplens              # TUI
    sudo tcplens --json       # NDJSON, one line per connection per second
    sudo tcplens --json --interval 500ms --duration 10s

Keys: `s` cycle sort column (RTT / RETX / TX/s / RX/s / PID),
`/` filter by process/address, `q` quit.

## Requirements

- Linux kernel 5.10+ with BTF (`/sys/kernel/btf/vmlinux` present —
  standard on Ubuntu, Debian, Fedora, Amazon Linux 2023, etc.)
- root (or CAP_BPF + CAP_PERFMON)

## How it works

Three eBPF hooks aggregate per-connection counters in a kernel hash map;
the Go frontend polls once per interval and renders deltas:

| Hook | What it captures |
|---|---|
| `sock:inet_sock_set_state` tracepoint | connection open/close, TCP handshake latency |
| `tcp:tcp_retransmit_skb` tracepoint | retransmit counts |
| `tcp_sendmsg` / `tcp_cleanup_rbuf` kprobes | bytes in/out, smoothed RTT, owning PID |

## Developing on macOS

eBPF needs Linux. A Lima VM definition is bundled:

    make vm       # create/start the Ubuntu 24.04 VM
    make shell    # enter it, then:
    make generate build test integration run

## License

MIT
