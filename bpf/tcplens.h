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
