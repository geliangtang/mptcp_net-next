// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2022, SUSE. */

#include "mptcp_bpf.h"
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, __u64);
} red_snd_nxt SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, __u64);
} red_offset SEC(".maps");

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
	__u64 rel_write_seq, off;
	__u32 id;

	bpf_for_each(mptcp_subflow, subflow, (struct sock *)msk) {
		id = subflow->subflow_id;
		rel_write_seq = subflow->rel_write_seq;
		if (rel_write_seq == 1 && !bpf_map_lookup_elem(&red_offset, &id)) {
			off = msk->snd_nxt;
			bpf_map_update_elem(&red_offset, &id, &off, BPF_NOEXIST);
		}
		bpf_map_update_elem(&red_snd_nxt, &id, &rel_write_seq, BPF_ANY);
		mptcp_subflow_set_scheduled(subflow, true);
	}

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
