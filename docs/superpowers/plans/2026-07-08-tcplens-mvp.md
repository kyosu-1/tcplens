# tcplens MVP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** eBPFでTCP接続ごとのレイテンシ・再送・スループットを観測し、TUI/JSONで表示する単体バイナリ `tcplens` を作る。

**Architecture:** eBPF(C, CO-RE)がカーネル内で接続ごとのカウンタを集計し、Goユーザー空間(cilium/ebpf)が1秒間隔でマップを読んでレートを計算、bubbletea TUIまたはNDJSONで出力する。集計はカーネル、解釈はユーザー空間。

**Tech Stack:** Go 1.22+ / github.com/cilium/ebpf (bpf2go) / bubbletea + lipgloss / C (libbpf CO-RE スタイル) / Lima (macOS開発用VM) / GitHub Actions

**Spec:** `docs/superpowers/specs/2026-07-08-tcplens-design.md`

## Global Constraints

- モジュールパス: `github.com/kyosu-1/tcplens`
- サポートライン: Linuxカーネル 5.10+(BTF有効)。開発・CIは Ubuntu 24.04(カーネル6.8)
- `internal/collector`, `internal/format`, `internal/envcheck` は **eBPF関連パッケージをimportしない**(macOSホストで `go test` 可能に保つため)
- eBPF Cコード内で PID/comm を取得してよいのはプロセスコンテキストのフック(`tcp_sendmsg`, `tcp_cleanup_rbuf`)のみ。`inet_sock_set_state` / `tcp_retransmit_skb` では `bpf_get_current_pid_tgid()` を呼ばない
- `conn_stats_map` の上限は 65536 エントリ。溢れは `dropped` カウンタに記録
- eBPF側ビルドは bpf2go(`-target amd64,arm64`)。生成物(`*_bpfel*.go`, `.o`)はコミットする。`bpf/vmlinux.h` はコミットしない(Makefileで生成)
- コミットメッセージ末尾: `Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>`

## タスクとカーネルの関係

Task 1〜3 は純Goなので macOS ホストでも実行可能。Task 4 以降は Lima VM 内(または Linux 上)で作業する。

---

### Task 1: プロジェクト scaffolding + collector のレート計算(純Go)

**Files:**
- Create: `go.mod`, `.gitignore`, `LICENSE`(MIT)
- Create: `internal/collector/types.go`
- Create: `internal/collector/collector.go`
- Test: `internal/collector/collector_test.go`

**Interfaces:**
- Consumes: なし(最初のタスク)
- Produces:
  - `collector.RawStats{Family uint16; LPort, RPort uint16; LAddr, RAddr [16]byte; TxBytes, RxBytes, HandshakeNs uint64; Retrans, SrttUs, PID uint32; State uint16; Comm string}`
  - `collector.Sample{When time.Time; Stats map[uint64]RawStats; Dropped uint64}`
  - `collector.Row{Key uint64; PID uint32; Comm, Local, Remote, State string; RTT, Handshake time.Duration; Retrans uint32; TxBytes, RxBytes uint64; TxRate, RxRate float64}`
  - `collector.Snapshot{When time.Time; Rows []Row; Dropped uint64; Tracking int}`
  - `collector.New() *Collector` / `(*Collector).Apply(Sample) Snapshot`

- [ ] **Step 1: scaffolding**

```bash
cd ~/ghq/github.com/kyosu-1/tcplens
go mod init github.com/kyosu-1/tcplens
```

`.gitignore`:

```gitignore
/tcplens
bpf/vmlinux.h
```

`LICENSE` は MIT(著作権者 `kyosu-1`、年 `2026`)。

- [ ] **Step 2: 型定義を書く**

`internal/collector/types.go`:

```go
package collector

import "time"

// RawStats is one connection's cumulative counters as read from the
// kernel-side conn_stats map. Field layout mirrors struct conn_stats in
// bpf/tcplens.h but this package must not import the probe package.
type RawStats struct {
	Family      uint16
	LPort       uint16
	RPort       uint16
	LAddr       [16]byte
	RAddr       [16]byte
	TxBytes     uint64
	RxBytes     uint64
	HandshakeNs uint64
	Retrans     uint32
	SrttUs      uint32
	PID         uint32
	State       uint16
	Comm        string
}

// Sample is one poll of the kernel maps.
type Sample struct {
	When    time.Time
	Stats   map[uint64]RawStats
	Dropped uint64
}

// Row is one connection prepared for display.
type Row struct {
	Key       uint64
	PID       uint32
	Comm      string
	Local     string
	Remote    string
	State     string
	RTT       time.Duration
	Handshake time.Duration
	Retrans   uint32
	TxBytes   uint64
	RxBytes   uint64
	TxRate    float64 // bytes/sec
	RxRate    float64 // bytes/sec
}

// Snapshot is what the UI / JSON writer consumes each tick.
type Snapshot struct {
	When     time.Time
	Rows     []Row
	Dropped  uint64
	Tracking int
}
```

- [ ] **Step 3: 失敗するテストを書く**

`internal/collector/collector_test.go`:

```go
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
```

- [ ] **Step 4: 失敗を確認**

Run: `go test ./internal/collector/ -v`
Expected: FAIL(`New` undefined)

- [ ] **Step 5: 実装**

`internal/collector/collector.go`:

```go
package collector

import (
	"fmt"
	"net/netip"
	"sort"
	"time"
)

const afInet = 2 // AF_INET; anything else with data is treated as IPv6

// tcpStates maps kernel TCP state numbers (include/net/tcp_states.h).
var tcpStates = map[uint16]string{
	1: "ESTAB", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_W1", 5: "FIN_W2",
	6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK",
	10: "LISTEN", 11: "CLOSING", 12: "NEW_SYN_RECV",
}

type prevCounters struct {
	tx, rx uint64
}

// Collector turns successive Samples into display Snapshots by
// computing per-connection rates from counter deltas.
type Collector struct {
	prev     map[uint64]prevCounters
	prevWhen time.Time
}

func New() *Collector {
	return &Collector{prev: map[uint64]prevCounters{}}
}

func (c *Collector) Apply(s Sample) Snapshot {
	dt := s.When.Sub(c.prevWhen).Seconds()
	rows := make([]Row, 0, len(s.Stats))
	next := make(map[uint64]prevCounters, len(s.Stats))

	for key, st := range s.Stats {
		next[key] = prevCounters{tx: st.TxBytes, rx: st.RxBytes}
		var txRate, rxRate float64
		if p, ok := c.prev[key]; ok && dt > 0 {
			txRate = float64(st.TxBytes-p.tx) / dt
			rxRate = float64(st.RxBytes-p.rx) / dt
		}
		rows = append(rows, Row{
			Key:       key,
			PID:       st.PID,
			Comm:      st.Comm,
			Local:     addrPort(st.Family, st.LAddr, st.LPort),
			Remote:    addrPort(st.Family, st.RAddr, st.RPort),
			State:     stateName(st.State),
			RTT:       time.Duration(st.SrttUs) * time.Microsecond,
			Handshake: time.Duration(st.HandshakeNs) * time.Nanosecond,
			Retrans:   st.Retrans,
			TxBytes:   st.TxBytes,
			RxBytes:   st.RxBytes,
			TxRate:    txRate,
			RxRate:    rxRate,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Key < rows[j].Key })

	c.prev = next
	c.prevWhen = s.When
	return Snapshot{When: s.When, Rows: rows, Dropped: s.Dropped, Tracking: len(s.Stats)}
}

func stateName(s uint16) string {
	if n, ok := tcpStates[s]; ok {
		return n
	}
	return fmt.Sprintf("ST_%d", s)
}

func addrPort(family uint16, addr [16]byte, port uint16) string {
	var ip netip.Addr
	if family == afInet {
		ip = netip.AddrFrom4([4]byte(addr[:4]))
	} else {
		ip = netip.AddrFrom16(addr)
	}
	return netip.AddrPortFrom(ip, port).String()
}
```

- [ ] **Step 6: テストが通ることを確認**

Run: `go test ./internal/collector/ -v`
Expected: PASS(6件)

- [ ] **Step 7: addrPort のテストを追記して確認**

`collector_test.go` に追記:

```go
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
```

Run: `go test ./internal/collector/ -v` → PASS

- [ ] **Step 8: Commit**

```bash
git add -A
git commit -m "feat: add collector package with rate calculation"
```

---

### Task 2: 表示フォーマットヘルパー(純Go)

**Files:**
- Create: `internal/format/format.go`
- Test: `internal/format/format_test.go`

**Interfaces:**
- Consumes: なし
- Produces: `format.Bytes(float64) string`(例 `"1.2MB"`)、`format.RTT(time.Duration) string`(例 `"0.4ms"`)

- [ ] **Step 1: 失敗するテストを書く**

`internal/format/format_test.go`:

```go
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
```

- [ ] **Step 2: 失敗を確認**

Run: `go test ./internal/format/ -v` → FAIL(undefined)

- [ ] **Step 3: 実装**

`internal/format/format.go`:

```go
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
```

- [ ] **Step 4: テスト確認**

Run: `go test ./internal/format/ -v` → PASS

- [ ] **Step 5: Commit**

```bash
git add internal/format
git commit -m "feat: add display format helpers"
```

---

### Task 3: Lima VM + Makefile(開発環境)

**Files:**
- Create: `lima.yaml`
- Create: `Makefile`

**Interfaces:**
- Consumes: なし
- Produces: `make vm`(VM起動)、`make shell`(VMシェル)、以降のタスクが使う `make generate` / `make build` / `make test` / `make integration` ターゲット

- [ ] **Step 1: lima.yaml を書く**

```yaml
# Ubuntu 24.04 VM for building/running tcplens (eBPF requires Linux).
minimumLimaVersion: "1.0.0"
images:
  - location: "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img"
    arch: "x86_64"
  - location: "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-arm64.img"
    arch: "aarch64"
cpus: 4
memory: "4GiB"
mounts:
  - location: "~/ghq/github.com/kyosu-1/tcplens"
    writable: true
provision:
  - mode: system
    script: |
      #!/bin/bash
      set -eux
      apt-get update
      apt-get install -y clang llvm make golang-go libbpf-dev \
        linux-tools-common "linux-tools-$(uname -r)"
```

- [ ] **Step 2: Makefile を書く**

```make
BINARY := tcplens

.PHONY: vm shell generate build run test integration clean

## macOS host: start/enter the Linux dev VM
vm:
	limactl start --name=tcplens --tty=false lima.yaml || limactl start tcplens

shell:
	limactl shell tcplens

## Everything below runs inside Linux (the VM or CI)
bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

generate: bpf/vmlinux.h
	go generate ./...

build:
	go build -o $(BINARY) ./cmd/tcplens

run: build
	sudo ./$(BINARY)

test:
	go test ./internal/...

integration: build
	sudo go test -tags integration ./integration/ -v -count=1

clean:
	rm -f $(BINARY)
```

- [ ] **Step 3: VMを起動して検証**

Run(macOSホスト): `make vm && limactl shell tcplens -- clang --version && limactl shell tcplens -- bpftool version && limactl shell tcplens -- go version`
Expected: clang 18.x / bpftool v7.x / go 1.22.x が表示される

- [ ] **Step 4: Commit**

```bash
git add lima.yaml Makefile
git commit -m "chore: add Lima VM and Makefile for Linux dev environment"
```

**注意: 以降のタスクはすべて VM 内(`make shell` で入り、`cd ~/ghq/github.com/kyosu-1/tcplens`)で実行する。**

---

### Task 4: eBPFプログラム(C)と bpf2go 生成

**Files:**
- Create: `bpf/tcplens.h`
- Create: `bpf/tcplens.c`
- Create: `internal/probe/gen.go`
- Test: このタスクはコンパイル成功が検証(ロードテストは Task 5)

**Interfaces:**
- Consumes: なし
- Produces:
  - Cのマップ: `conn_stats_map`(HASH, key `__u64` = sock ptr, value `struct conn_stats`)、`events`(RINGBUF)、`dropped`(ARRAY[1], `__u64`)、`syn_ts`(HASH, 内部用)
  - bpf2go生成物: `tcplensObjects`, `loadTcplensObjects()`, 型 `tcplensConnStats`, `tcplensConnEvent`(Task 5 が使用)

- [ ] **Step 1: 共有ヘッダを書く**

`bpf/tcplens.h`:

```c
/* Shared between bpf/tcplens.c and Go (via bpf2go -type). */
#ifndef __TCPLENS_H
#define __TCPLENS_H

#define TCPLENS_COMM_LEN 16

#define EVENT_CONN_OPEN  1
#define EVENT_CONN_CLOSE 2

struct conn_stats {
	__u64 tx_bytes;
	__u64 rx_bytes;
	__u64 handshake_ns;
	__u32 retrans;
	__u32 srtt_us;
	__u32 pid;
	__u16 family;
	__u16 lport;
	__u16 rport;
	__u16 state;
	__u8  laddr[16];
	__u8  raddr[16];
	char  comm[TCPLENS_COMM_LEN];
};

struct conn_event {
	__u64 key;          /* sock pointer value; joins with conn_stats_map */
	__u64 handshake_ns; /* OPEN: SYN_SENT->ESTABLISHED. 0 for inbound/unknown */
	__u32 type;         /* EVENT_CONN_* */
	__u32 _pad;
};

#endif
```

- [ ] **Step 2: eBPF本体を書く**

`bpf/tcplens.c`:

```c
// tcplens kernel-side: per-TCP-connection counters, aggregated in-kernel.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "tcplens.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define AF_INET  2
#define AF_INET6 10
#define TL_IPPROTO_TCP 6

/* include/net/tcp_states.h */
#define TL_TCP_ESTABLISHED 1
#define TL_TCP_SYN_SENT    2
#define TL_TCP_CLOSE       7

#define MAX_CONNS 65536

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_CONNS);
	__type(key, __u64);
	__type(value, struct conn_stats);
} conn_stats_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_CONNS);
	__type(key, __u64);
	__type(value, __u64); /* bpf_ktime_get_ns() at SYN_SENT */
} syn_ts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

/* Force type emission for bpf2go -type. */
const struct conn_stats *unused_conn_stats __attribute__((unused));
const struct conn_event *unused_conn_event __attribute__((unused));

static __always_inline void bump_dropped(void)
{
	__u32 zero = 0;
	__u64 *d = bpf_map_lookup_elem(&dropped, &zero);
	if (d)
		__sync_fetch_and_add(d, 1);
}

static __always_inline void fill_tuple(struct conn_stats *cs, struct sock *sk)
{
	cs->family = BPF_CORE_READ(sk, __sk_common.skc_family);
	cs->lport  = BPF_CORE_READ(sk, __sk_common.skc_num);            /* host order */
	cs->rport  = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport)); /* net order */
	if (cs->family == AF_INET) {
		__u32 s = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__u32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(cs->laddr, &s, 4);
		__builtin_memcpy(cs->raddr, &d, 4);
	} else if (cs->family == AF_INET6) {
		BPF_CORE_READ_INTO(&cs->laddr, sk,
				   __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&cs->raddr, sk,
				   __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
}

/* Look up this socket's stats entry, creating it if absent (e.g. a
 * connection that predates tcplens). Returns NULL when the map is full. */
static __always_inline struct conn_stats *get_or_create(struct sock *sk)
{
	__u64 key = (__u64)sk;
	struct conn_stats *cs = bpf_map_lookup_elem(&conn_stats_map, &key);
	if (cs)
		return cs;

	struct conn_stats zero = {};
	fill_tuple(&zero, sk);
	zero.state = TL_TCP_ESTABLISHED;
	if (bpf_map_update_elem(&conn_stats_map, &key, &zero, BPF_NOEXIST)) {
		bump_dropped();
		return NULL;
	}
	return bpf_map_lookup_elem(&conn_stats_map, &key);
}

static __always_inline void emit_event(__u64 key, __u32 type, __u64 handshake_ns)
{
	struct conn_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return;
	ev->key = key;
	ev->type = type;
	ev->handshake_ns = handshake_ns;
	ev->_pad = 0;
	bpf_ringbuf_submit(ev, 0);
}

/* NOTE: may fire in softirq context — never read current pid/comm here. */
SEC("tracepoint/sock/inet_sock_set_state")
int handle_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
	if (ctx->protocol != TL_IPPROTO_TCP)
		return 0;

	struct sock *sk = (struct sock *)ctx->skaddr;
	__u64 key = (__u64)sk;

	if (ctx->newstate == TL_TCP_SYN_SENT) {
		__u64 ts = bpf_ktime_get_ns();
		bpf_map_update_elem(&syn_ts, &key, &ts, BPF_ANY);
		return 0;
	}

	if (ctx->newstate == TL_TCP_ESTABLISHED) {
		struct conn_stats *cs = get_or_create(sk);
		if (!cs)
			return 0;
		__u64 *ts = bpf_map_lookup_elem(&syn_ts, &key);
		if (ts) {
			cs->handshake_ns = bpf_ktime_get_ns() - *ts;
			bpf_map_delete_elem(&syn_ts, &key);
		}
		cs->state = TL_TCP_ESTABLISHED;
		emit_event(key, EVENT_CONN_OPEN, cs->handshake_ns);
		return 0;
	}

	if (ctx->newstate == TL_TCP_CLOSE) {
		bpf_map_delete_elem(&syn_ts, &key);
		if (bpf_map_lookup_elem(&conn_stats_map, &key)) {
			bpf_map_delete_elem(&conn_stats_map, &key);
			emit_event(key, EVENT_CONN_CLOSE, 0);
		}
		return 0;
	}

	/* Other transitions: just record the state if we track this conn. */
	struct conn_stats *cs = bpf_map_lookup_elem(&conn_stats_map, &key);
	if (cs)
		cs->state = ctx->newstate;
	return 0;
}

/* NOTE: retransmit fires from timers/softirq — no pid/comm here either. */
SEC("tracepoint/tcp/tcp_retransmit_skb")
int handle_retransmit(struct trace_event_raw_tcp_event_sk_skb *ctx)
{
	__u64 key = (__u64)ctx->skaddr;
	struct conn_stats *cs = bpf_map_lookup_elem(&conn_stats_map, &key);
	if (cs)
		__sync_fetch_and_add(&cs->retrans, 1);
	return 0;
}

/* Process context: safe to read pid/comm. */
static __always_inline void note_process(struct conn_stats *cs)
{
	if (cs->pid == 0) {
		cs->pid = bpf_get_current_pid_tgid() >> 32;
		bpf_get_current_comm(&cs->comm, sizeof(cs->comm));
	}
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(handle_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
	struct conn_stats *cs = get_or_create(sk);
	if (!cs)
		return 0;
	__sync_fetch_and_add(&cs->tx_bytes, size);
	note_process(cs);
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	cs->srtt_us = BPF_CORE_READ(tp, srtt_us) >> 3;
	return 0;
}

SEC("kprobe/tcp_cleanup_rbuf")
int BPF_KPROBE(handle_tcp_cleanup_rbuf, struct sock *sk, int copied)
{
	if (copied <= 0)
		return 0;
	struct conn_stats *cs = get_or_create(sk);
	if (!cs)
		return 0;
	__sync_fetch_and_add(&cs->rx_bytes, copied);
	note_process(cs);
	return 0;
}
```

- [ ] **Step 3: bpf2go の go:generate を書く**

`internal/probe/gen.go`:

```go
// Package probe loads and attaches the tcplens eBPF programs and
// translates kernel map contents into collector types.
package probe

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 -type conn_stats -type conn_event tcplens ../../bpf/tcplens.c -- -I../../bpf
```

- [ ] **Step 4: 依存を追加して生成(VM内)**

```bash
go get github.com/cilium/ebpf@latest
make generate
```

Expected: `internal/probe/tcplens_bpfel_x86.go` / `tcplens_bpfel_arm64.go` と `.o` が生成され、エラーなし。verifierエラーではなくコンパイルエラーが出た場合はCコードのtypoを疑う。

- [ ] **Step 5: ビルド確認**

Run: `go build ./...`
Expected: 成功

- [ ] **Step 6: Commit(生成物もコミット)**

```bash
git add bpf/ internal/probe/ go.mod go.sum
git commit -m "feat: add eBPF programs for TCP connection tracking"
```

---

### Task 5: probe パッケージ(ロード・アタッチ・読み出し)

**Files:**
- Create: `internal/probe/probe.go`
- Test: `internal/probe/probe_smoke_test.go`(build tag `integration`, 要root)

**Interfaces:**
- Consumes: Task 4 の生成物(`loadTcplensObjects`, `tcplensConnStats`, `tcplensConnEvent`)、Task 1 の `collector.RawStats` / `collector.Sample`
- Produces:
  - `probe.Load() (*Probe, error)` — 全フック失敗時のみ error。`(*Probe).Warnings() []string` が部分失敗を返す
  - `(*Probe).Sample(now time.Time) (collector.Sample, error)`
  - `(*Probe).Events() <-chan Event` / `type Event struct{Key uint64; Type uint32; HandshakeNs uint64}`
  - `(*Probe).Close()`

- [ ] **Step 1: 実装**

`internal/probe/probe.go`:

```go
package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/kyosu-1/tcplens/internal/collector"
)

const (
	EventConnOpen  = 1
	EventConnClose = 2
)

type Event struct {
	Key         uint64
	Type        uint32
	HandshakeNs uint64
}

type Probe struct {
	objs     tcplensObjects
	links    []link.Link
	reader   *ringbuf.Reader
	events   chan Event
	warnings []string
}

// Load loads the eBPF objects and attaches all hooks. Individual hook
// failures (e.g. symbol missing on this kernel) degrade gracefully and
// are reported via Warnings(); Load errors only if nothing attached.
func Load() (*Probe, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	p := &Probe{events: make(chan Event, 256)}
	if err := loadTcplensObjects(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects (verifier): %w", err)
	}

	attach := func(name string, fn func() (link.Link, error)) {
		l, err := fn()
		if err != nil {
			p.warnings = append(p.warnings, fmt.Sprintf("%s: attach failed: %v", name, err))
			return
		}
		p.links = append(p.links, l)
	}

	attach("sock:inet_sock_set_state", func() (link.Link, error) {
		return link.Tracepoint("sock", "inet_sock_set_state", p.objs.HandleSetState, nil)
	})
	attach("tcp:tcp_retransmit_skb", func() (link.Link, error) {
		return link.Tracepoint("tcp", "tcp_retransmit_skb", p.objs.HandleRetransmit, nil)
	})
	attach("kprobe/tcp_sendmsg", func() (link.Link, error) {
		return link.Kprobe("tcp_sendmsg", p.objs.HandleTcpSendmsg, nil)
	})
	attach("kprobe/tcp_cleanup_rbuf", func() (link.Link, error) {
		return link.Kprobe("tcp_cleanup_rbuf", p.objs.HandleTcpCleanupRbuf, nil)
	})

	if len(p.links) == 0 {
		p.objs.Close()
		return nil, errors.New("no eBPF hooks could be attached: " + fmt.Sprint(p.warnings))
	}

	rd, err := ringbuf.NewReader(p.objs.Events)
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("open ring buffer: %w", err)
	}
	p.reader = rd
	go p.readEvents()
	return p, nil
}

func (p *Probe) Warnings() []string { return p.warnings }

func (p *Probe) readEvents() {
	defer close(p.events)
	for {
		rec, err := p.reader.Read()
		if err != nil {
			return // reader closed
		}
		var ev tcplensConnEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &ev); err != nil {
			continue
		}
		select {
		case p.events <- Event{Key: ev.Key, Type: ev.Type, HandshakeNs: ev.HandshakeNs}:
		default: // UI is slow; drop rather than block the reader
		}
	}
}

func (p *Probe) Events() <-chan Event { return p.events }

// Sample reads the whole conn_stats map plus the dropped counter.
func (p *Probe) Sample(now time.Time) (collector.Sample, error) {
	stats := make(map[uint64]collector.RawStats)
	var key uint64
	var val tcplensConnStats
	it := p.objs.ConnStatsMap.Iterate()
	for it.Next(&key, &val) {
		stats[key] = collector.RawStats{
			Family:      val.Family,
			LPort:       val.Lport,
			RPort:       val.Rport,
			LAddr:       val.Laddr,
			RAddr:       val.Raddr,
			TxBytes:     val.TxBytes,
			RxBytes:     val.RxBytes,
			HandshakeNs: val.HandshakeNs,
			Retrans:     val.Retrans,
			SrttUs:      val.SrttUs,
			PID:         val.Pid,
			State:       val.State,
			Comm:        commString(val.Comm),
		}
	}
	if err := it.Err(); err != nil {
		return collector.Sample{}, fmt.Errorf("iterate conn_stats: %w", err)
	}

	var dropped uint64
	zero := uint32(0)
	_ = p.objs.Dropped.Lookup(&zero, &dropped) // best-effort

	return collector.Sample{When: now, Stats: stats, Dropped: dropped}, nil
}

func (p *Probe) Close() {
	if p.reader != nil {
		p.reader.Close()
	}
	for _, l := range p.links {
		l.Close()
	}
	p.objs.Close()
}

func commString(c [16]int8) string {
	b := make([]byte, 0, len(c))
	for _, ch := range c {
		if ch == 0 {
			break
		}
		b = append(b, byte(ch))
	}
	return string(b)
}
```

注意: bpf2goが生成するフィールド名(`val.Lport`, `p.objs.HandleSetState` 等)は生成コードを開いて実名を確認し、ズレていたら合わせること。`Ebpf` の型が `[16]uint8` の場合は `commString` のシグネチャを合わせる。

- [ ] **Step 2: スモークテストを書く**

`internal/probe/probe_smoke_test.go`:

```go
//go:build integration

package probe

import (
	"net"
	"os"
	"testing"
	"time"
)

// Requires root and a BTF-enabled kernel: sudo go test -tags integration ./internal/probe/
func TestLoadAttachAndObserveLoopback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	p, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer p.Close()
	if w := p.Warnings(); len(w) > 0 {
		t.Logf("warnings: %v", w)
	}

	// Generate traffic: loopback echo of 100KB.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 32*1024)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				c.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 100*1024)
	go conn.Write(payload)
	got := make([]byte, len(payload))
	if _, err := readFull(conn, got); err != nil {
		t.Fatal(err)
	}

	time.Sleep(200 * time.Millisecond)
	s, err := p.Sample(time.Now())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	found := false
	for _, st := range s.Stats {
		if st.RPort == port && st.TxBytes >= 100*1024 {
			found = true
			if st.PID == 0 || st.Comm == "" {
				t.Errorf("pid/comm not captured: %+v", st)
			}
		}
	}
	if !found {
		t.Errorf("no conn to port %d with >=100KB tx found in %d entries", port, len(s.Stats))
	}
	conn.Close()
}

func readFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
```

- [ ] **Step 3: 実行して確認(VM内)**

Run: `sudo go test -tags integration ./internal/probe/ -v -count=1`
Expected: PASS。verifierエラーが出た場合はエラーメッセージ全文を読み、`bpf/tcplens.c` の該当プログラムを修正する(典型例: ポインタのNULLチェック漏れ)

- [ ] **Step 4: Commit**

```bash
git add internal/probe/
git commit -m "feat: add probe package to load/attach eBPF and read maps"
```

---

### Task 6: 環境チェック + main(--json モード)

**Files:**
- Create: `internal/envcheck/envcheck.go`
- Create: `internal/jsonout/jsonout.go`
- Create: `cmd/tcplens/main.go`
- Test: `internal/envcheck/envcheck_test.go`, `internal/jsonout/jsonout_test.go`

**Interfaces:**
- Consumes: `probe.Load/Sample/Events`, `collector.New/Apply`, Task 2 の `format`
- Produces:
  - `envcheck.Check() error`(親切なエラーメッセージ)
  - `jsonout.Write(w io.Writer, snap collector.Snapshot) error` — 接続1件につき1行のNDJSON
  - CLI: `tcplens [--json] [--interval 1s] [--duration 0]`

- [ ] **Step 1: envcheck の失敗するテスト**

`internal/envcheck/envcheck_test.go`:

```go
package envcheck

import (
	"runtime"
	"strings"
	"testing"
)

func TestCheckMessages(t *testing.T) {
	err := Check()
	if runtime.GOOS != "linux" {
		if err == nil || !strings.Contains(err.Error(), "Lima") {
			t.Errorf("non-linux error should mention Lima VM, got: %v", err)
		}
		return
	}
	// On linux: either passes (root+BTF) or explains what is missing.
	if err != nil {
		msg := err.Error()
		if !strings.Contains(msg, "sudo") && !strings.Contains(msg, "BTF") {
			t.Errorf("linux error should mention sudo or BTF, got: %q", msg)
		}
	}
}
```

- [ ] **Step 2: 失敗確認 → 実装**

Run: `go test ./internal/envcheck/` → FAIL(undefined)

`internal/envcheck/envcheck.go`:

```go
// Package envcheck verifies the runtime environment before touching eBPF,
// so users see actionable messages instead of raw verifier/EPERM errors.
package envcheck

import (
	"errors"
	"os"
	"runtime"
)

func Check() error {
	if runtime.GOOS != "linux" {
		return errors.New(`tcplens requires Linux (eBPF is a Linux kernel technology).
On macOS, run it inside the bundled Lima VM:
    make vm && make shell    # then: make run`)
	}
	if os.Geteuid() != 0 {
		return errors.New(`tcplens needs root privileges to load eBPF programs.
Try: sudo tcplens`)
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return errors.New(`kernel BTF (/sys/kernel/btf/vmlinux) not found.
tcplens needs a kernel built with CONFIG_DEBUG_INFO_BTF=y
(standard on Ubuntu/Fedora/Debian etc. since kernel 5.10+).`)
	}
	return nil
}
```

Run: `go test ./internal/envcheck/` → PASS

- [ ] **Step 3: jsonout のテスト → 実装**

`internal/jsonout/jsonout_test.go`:

```go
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
```

`internal/jsonout/jsonout.go`:

```go
// Package jsonout emits one NDJSON line per connection per tick (--json mode).
package jsonout

import (
	"encoding/json"
	"io"
	"time"

	"github.com/kyosu-1/tcplens/internal/collector"
)

type line struct {
	TS          string  `json:"ts"`
	PID         uint32  `json:"pid"`
	Comm        string  `json:"comm"`
	Local       string  `json:"local"`
	Remote      string  `json:"remote"`
	State       string  `json:"state"`
	RTTUs       int64   `json:"rtt_us"`
	HandshakeUs int64   `json:"handshake_us"`
	Retrans     uint32  `json:"retrans"`
	TxBytes     uint64  `json:"tx_bytes"`
	RxBytes     uint64  `json:"rx_bytes"`
	TxRateBps   float64 `json:"tx_rate_bps"`
	RxRateBps   float64 `json:"rx_rate_bps"`
}

func Write(w io.Writer, snap collector.Snapshot) error {
	enc := json.NewEncoder(w)
	ts := snap.When.UTC().Format(time.RFC3339Nano)
	for _, r := range snap.Rows {
		l := line{
			TS: ts, PID: r.PID, Comm: r.Comm, Local: r.Local, Remote: r.Remote,
			State: r.State, RTTUs: r.RTT.Microseconds(),
			HandshakeUs: r.Handshake.Microseconds(), Retrans: r.Retrans,
			TxBytes: r.TxBytes, RxBytes: r.RxBytes,
			TxRateBps: r.TxRate, RxRateBps: r.RxRate,
		}
		if err := enc.Encode(l); err != nil {
			return err
		}
	}
	return nil
}
```

Run: `go test ./internal/jsonout/` → PASS

- [ ] **Step 4: main.go(まずJSONモードのみ。TUIはTask 8で差し込む)**

`cmd/tcplens/main.go`:

```go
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
)

func main() {
	jsonMode := flag.Bool("json", false, "emit NDJSON instead of the TUI")
	interval := flag.Duration("interval", time.Second, "sampling interval")
	duration := flag.Duration("duration", 0, "exit after this long (0 = run forever)")
	flag.Parse()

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

	if !*jsonMode {
		fmt.Fprintln(os.Stderr, "tcplens: TUI not implemented yet; use --json")
		os.Exit(1)
	}
	runJSON(p, *interval, *duration)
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
```

- [ ] **Step 5: 動作確認(VM内)**

```bash
make build
sudo ./tcplens --json --duration 3s &
sleep 1 && curl -s https://example.com > /dev/null
wait
```

Expected: `curl` の接続を含むNDJSON行が出力される(`"comm":"curl"`, `tx_bytes`/`rx_bytes` > 0, `rtt_us` > 0)

- [ ] **Step 6: Commit**

```bash
git add internal/envcheck internal/jsonout cmd/
git commit -m "feat: add env checks, NDJSON output mode, and CLI entrypoint"
```

---

### Task 7: 統合テスト(既知トラフィック + netem再送)

**Files:**
- Create: `integration/integration_test.go`

**Interfaces:**
- Consumes: ビルド済み `tcplens` バイナリ(`--json --interval --duration`)、Task 6 のNDJSONスキーマ
- Produces: `make integration` で走る回帰テスト

- [ ] **Step 1: テストを書く**

`integration/integration_test.go`:

```go
//go:build integration

// End-to-end tests: real kernel, real traffic, assertions on --json output.
// Run inside the VM: make integration   (requires root)
package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type jsonLine struct {
	Comm      string  `json:"comm"`
	PID       uint32  `json:"pid"`
	Local     string  `json:"local"`
	Remote    string  `json:"remote"`
	RTTUs     int64   `json:"rtt_us"`
	Retrans   uint32  `json:"retrans"`
	TxBytes   uint64  `json:"tx_bytes"`
	RxBytes   uint64  `json:"rx_bytes"`
	TxRateBps float64 `json:"tx_rate_bps"`
}

func binPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs("../tcplens")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("tcplens binary not found at %s — run `make build` first", p)
	}
	return p
}

// startSink starts a TCP server that discards everything sent to it.
func startSink(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	return ln
}

func runTcplens(t *testing.T, dur time.Duration) (<-chan jsonLine, *exec.Cmd) {
	t.Helper()
	cmd := exec.Command(binPath(t), "--json", "--interval", "500ms",
		"--duration", dur.String())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan jsonLine, 1024)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			var l jsonLine
			if json.Unmarshal(sc.Bytes(), &l) == nil {
				lines <- l
			}
		}
	}()
	return lines, cmd
}

func TestKnownTransferIsReported(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	ln := startSink(t)
	defer ln.Close()
	port := fmt.Sprintf(":%d", ln.Addr().(*net.TCPAddr).Port)

	lines, cmd := runTcplens(t, 5*time.Second)
	time.Sleep(1 * time.Second) // let hooks attach and first tick pass

	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	const want = 1 << 20 // 1 MiB
	if _, err := conn.Write(make([]byte, want)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1 * time.Second) // keep conn open across a tick
	conn.Close()

	found := false
	for l := range lines {
		if strings.HasSuffix(l.Remote, port) && l.TxBytes >= want {
			found = true
			if l.PID == 0 || l.Comm == "" {
				t.Errorf("pid/comm missing: %+v", l)
			}
			if l.RTTUs <= 0 {
				t.Errorf("rtt not measured: %+v", l)
			}
		}
	}
	cmd.Wait()
	if !found {
		t.Fatalf("no line with remote %s and tx_bytes >= %d", port, want)
	}
}

func TestRetransmitsAreCounted(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	// Inject 25% loss on loopback to force retransmits.
	if out, err := exec.Command("tc", "qdisc", "add", "dev", "lo",
		"root", "netem", "loss", "25%").CombinedOutput(); err != nil {
		t.Skipf("tc netem unavailable: %v %s", err, out)
	}
	defer exec.Command("tc", "qdisc", "del", "dev", "lo", "root").Run()

	ln := startSink(t)
	defer ln.Close()
	port := fmt.Sprintf(":%d", ln.Addr().(*net.TCPAddr).Port)

	lines, cmd := runTcplens(t, 8*time.Second)
	time.Sleep(1 * time.Second)

	conn, err := net.DialTimeout("tcp4", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write(make([]byte, 4<<20)) // 4 MiB through 25% loss
	time.Sleep(1 * time.Second)
	conn.Close()

	var maxRetrans uint32
	for l := range lines {
		if strings.HasSuffix(l.Remote, port) && l.Retrans > maxRetrans {
			maxRetrans = l.Retrans
		}
	}
	cmd.Wait()
	if maxRetrans == 0 {
		t.Error("expected retransmits under 25% loss, got 0")
	}
}
```

- [ ] **Step 2: 実行(VM内)**

Run: `make integration`
Expected: 2件PASS(netemが使えない環境では2件目はSKIP)

- [ ] **Step 3: Commit**

```bash
git add integration/
git commit -m "test: add end-to-end integration tests with real traffic"
```

---

### Task 8: TUI(bubbletea)

**Files:**
- Create: `internal/ui/ui.go`
- Create: `internal/ui/sort.go`
- Modify: `cmd/tcplens/main.go`(TUIモード配線。「TUI not implemented yet」ブロックを置き換え)
- Test: `internal/ui/sort_test.go`

**Interfaces:**
- Consumes: `collector.Snapshot`, `format.Bytes/RTT`
- Produces: `ui.Run(snapshots <-chan collector.Snapshot, warnings []string) error`

- [ ] **Step 1: ソートロジックの失敗するテスト(純ロジックを先にTDD)**

`internal/ui/sort_test.go`:

```go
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
```

- [ ] **Step 2: 失敗確認 → sort.go 実装**

Run: `go test ./internal/ui/` → FAIL

`internal/ui/sort.go`:

```go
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
```

Run: `go test ./internal/ui/` → PASS

- [ ] **Step 3: bubbletea モデル実装**

```bash
go get github.com/charmbracelet/bubbletea@latest github.com/charmbracelet/lipgloss@latest
```

`internal/ui/ui.go`:

```go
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
```

- [ ] **Step 4: main.go に配線**

`cmd/tcplens/main.go` の `if !*jsonMode { ... os.Exit(1) }` ブロックを以下に置き換え、importに `"github.com/kyosu-1/tcplens/internal/ui"` を追加:

```go
	if *jsonMode {
		runJSON(p, *interval, *duration)
		return
	}
	runTUI(p, *interval)
```

同ファイル末尾に追加:

```go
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
```

- [ ] **Step 5: テストと手動確認(VM内)**

Run: `go test ./internal/... && make run`
Expected: ユニットテストPASS。TUIが表示され、別ターミナル(`make shell`)で `curl https://example.com` すると接続が現れる。`s` でソート切替、`/curl` でフィルタ、`q` で終了

- [ ] **Step 6: Commit**

```bash
git add internal/ui cmd/ go.mod go.sum
git commit -m "feat: add bubbletea TUI with sort and filter"
```

---

### Task 9: CI + README

**Files:**
- Create: `.github/workflows/ci.yml`
- Create: `README.md`

**Interfaces:**
- Consumes: `make generate/build/test/integration`
- Produces: push/PRごとのCI、ユーザー向けドキュメント

- [ ] **Step 1: CIワークフロー**

`.github/workflows/ci.yml`:

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:

jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.22"
      - name: Install eBPF toolchain
        run: |
          sudo apt-get update
          sudo apt-get install -y clang llvm libbpf-dev \
            linux-tools-common "linux-tools-$(uname -r)"
      - name: Verify generated code is up to date
        run: |
          make generate
          git diff --exit-code -- internal/probe/ ':!bpf/vmlinux.h'
      - name: Unit tests
        run: make test
      - name: Build
        run: make build
      - name: Integration tests (real kernel)
        run: make integration
```

- [ ] **Step 2: README**

`README.md`(要旨。実際のインストール手順・キーバインド・スクリーンショット用placeholderなしで書き切る):

```markdown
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
```

- [ ] **Step 3: pushしてCIがgreenなことを確認**

```bash
git add .github README.md
git commit -m "chore: add CI workflow and README"
```

GitHubリポジトリ作成後: `gh repo create kyosu-1/tcplens --public --source . --push` → Actionsタブで全ステップPASSを確認。

---

## 完了条件(スペックとの対応)

- [x] TCP接続ごとのレイテンシ・再送・スループット → Task 4/5
- [x] プロセス紐付け(PID/comm、プロセスコンテキストでのみ取得)→ Task 4
- [x] TUI(ソート・フィルタ)→ Task 8
- [x] `--json` NDJSONモード → Task 6
- [x] ハンドシェイクレイテンシ → Task 4(syn_ts map)
- [x] 環境チェックの親切なエラー → Task 6
- [x] 部分的degradation(Warnings)→ Task 5
- [x] マップ溢れの可視化(dropped)→ Task 4/8
- [x] ユニット+統合テスト(netem再送含む)→ Task 1/2/7
- [x] Lima開発環境・CI → Task 3/9

スペック外(意図的にMVPから除外): 詳細ビュー(スパークライン)は初回リリース後に回す。DNS/HTTP/Prometheusはロードマップ通りv0.2以降。
