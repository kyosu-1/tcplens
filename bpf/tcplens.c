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
		/* BPF_NOEXIST fails with EEXIST if another CPU raced us and
		 * inserted this key first (benign - not a capacity issue),
		 * or with E2BIG if the map is genuinely full. Re-lookup to
		 * tell them apart: if the entry is there now, use it without
		 * counting a drop; only bump dropped when it's still absent. */
		cs = bpf_map_lookup_elem(&conn_stats_map, &key);
		if (cs)
			return cs;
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

/* tcp_retransmit_skb's event struct was renamed around kernel 6.10:
 * old kernels: trace_event_raw_tcp_event_sk_skb
 * new kernels: trace_event_raw_tcp_retransmit_skb
 * CO-RE flavors (___old/___new suffixes are stripped at match time) let one
 * object support both; bpf_core_type_exists picks the right branch at load. */
struct trace_event_raw_tcp_event_sk_skb___old {
	struct trace_entry ent;
	const void *skbaddr;
	const void *skaddr;
} __attribute__((preserve_access_index));

struct trace_event_raw_tcp_retransmit_skb___new {
	struct trace_entry ent;
	const void *skbaddr;
	const void *skaddr;
} __attribute__((preserve_access_index));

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
int handle_retransmit(void *ctx)
{
	__u64 key;

	if (bpf_core_type_exists(struct trace_event_raw_tcp_retransmit_skb___new)) {
		struct trace_event_raw_tcp_retransmit_skb___new *e = ctx;
		key = (__u64)BPF_CORE_READ(e, skaddr);
	} else if (bpf_core_type_exists(struct trace_event_raw_tcp_event_sk_skb___old)) {
		struct trace_event_raw_tcp_event_sk_skb___old *e = ctx;
		key = (__u64)BPF_CORE_READ(e, skaddr);
	} else {
		return 0;
	}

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
