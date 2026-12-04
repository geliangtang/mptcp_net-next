// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2022, SUSE. */

#include "mptcp_bpf.h"
#include "mptcp_red.h"
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

#define OPTION_MPTCP_DSS (1U << 11)

extern bool mptcp_subflow_active(struct mptcp_subflow_context *subflow) __ksym;

__u32 token;
__u32 bytes[2];
bool bad_mapping;

/* A TCP retransmission or a split GSO skb can repeat a DSS option. Its
 * mapping at the same subflow sequence number must remain identical.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct red_mapping);
} mappings SEC(".maps");

SEC("fentry/mptcp_write_options")
int BPF_PROG(record_mapping, struct tcphdr *th, __be32 *ptr,
	     struct tcp_sock *tp, struct mptcp_out_options *opts)
{
	struct inet_connection_sock *icsk = (struct inet_connection_sock *)tp;
	struct mptcp_ext *ext = &opts->ext_copy;
	struct mptcp_subflow_context *subflow;
	struct red_mapping mapping = {}, *old;
	struct mptcp_sock *msk;
	__u32 path;
	__u64 key;

	if (!token || !(opts->suboptions & OPTION_MPTCP_DSS) || !ext->use_map)
		return 0;

	subflow = BPF_CORE_READ(icsk, icsk_ulp_data);
	msk = (struct mptcp_sock *)BPF_CORE_READ(subflow, conn);
	if (BPF_CORE_READ(msk, token) != token)
		return 0;

	path = !!BPF_CORE_READ_BITFIELD_PROBED(subflow, mp_join);
	key = ((__u64)path << 32) | ext->subflow_seq;
	mapping.data_seq = ext->data_seq;
	mapping.data_len = ext->data_len - ext->data_fin;
	if (!mapping.data_len)
		return 0;

	old = bpf_map_lookup_elem(&mappings, &key);
	if (old) {
		if (old->data_seq != mapping.data_seq ||
		    old->data_len != mapping.data_len)
			bad_mapping = true;
	} else if (bpf_map_update_elem(&mappings, &key, &mapping,
				       BPF_NOEXIST)) {
		bad_mapping = true;
	} else {
		__sync_fetch_and_add(&bytes[path], mapping.data_len);
	}
	return 0;
}

SEC("struct_ops")
void BPF_PROG(mptcp_sched_red_init, struct mptcp_sock *msk)
{
}

SEC("struct_ops")
void BPF_PROG(mptcp_sched_red_release, struct mptcp_sock *msk)
{
}

SEC("struct_ops")
int BPF_PROG(bpf_red_get_send, struct mptcp_sock *msk)
{
	struct mptcp_subflow_context *subflow;

	bpf_for_each(mptcp_subflow, subflow, (struct sock *)msk)
		if (mptcp_subflow_active(subflow))
			mptcp_subflow_set_scheduled(subflow, true);

	return 0;
}

SEC(".struct_ops.link")
struct mptcp_sched_ops red = {
	.init		= (void *)mptcp_sched_red_init,
	.release	= (void *)mptcp_sched_red_release,
	.get_send	= (void *)bpf_red_get_send,
	.name		= "bpf_red",
	.flags		= MPTCP_SCHED_FLAG_REDUNDANT,
};
