#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

. "$(dirname "${0}")/mptcp_lib.sh"

ret=0
ns1=""
pid=""

# This function is used in the cleanup trap
#shellcheck disable=SC2317,SC2329
cleanup()
{
	if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
		kill "$pid" 2>/dev/null
		wait "$pid" 2>/dev/null
	fi

	mptcp_lib_ns_exit "$ns1"
}

init()
{
	local max="${1:-4}"

	mptcp_lib_ns_init ns1

	mptcp_lib_pm_nl_set_limits "$ns1" "$max" "$max"

	local i
	for i in $(seq 1 "$max"); do
		mptcp_lib_pm_nl_add_endpoint "$ns1" \
			"127.0.0.1" flags signal port 1000"$i"
	done
}

mptcp_lib_check_mptcp

trap cleanup EXIT

init

# Run msg_zerocopy test with MPTCP
# Receiver
ip netns exec "$ns1" ../msg_zerocopy -4 -t 1 -C 2 -D 127.0.0.1 -r mptcp &
pid=$!
sleep 0.2

# Sender
ip netns exec "$ns1" ../msg_zerocopy -4 -t 1 -C 3 -D 127.0.0.1 mptcp
if [ $? -ne 0 ]; then
	mptcp_lib_pr_fail "msg_zerocopy mptcp failed"
	mptcp_lib_result_fail "msg_zerocopy mptcp"
	ret=${KSFT_FAIL}
fi

wait $pid
if [ $? -ne 0 ]; then
	mptcp_lib_pr_fail "msg_zerocopy mptcp receiver failed"
	mptcp_lib_result_fail "msg_zerocopy mptcp rx"
	ret=${KSFT_FAIL}
fi

# Run with zerocopy enabled
ip netns exec "$ns1" ../msg_zerocopy -4 -t 1 -C 2 -D 127.0.0.1 -r -z mptcp &
pid=$!
sleep 0.2

ip netns exec "$ns1" ../msg_zerocopy -4 -t 1 -C 3 -D 127.0.0.1 -z mptcp
if [ $? -ne 0 ]; then
	mptcp_lib_pr_fail "msg_zerocopy mptcp zerocopy failed"
	mptcp_lib_result_fail "msg_zerocopy mptcp zerocopy"
	ret=${KSFT_FAIL}
fi

wait $pid
if [ $? -ne 0 ]; then
	mptcp_lib_pr_fail "msg_zerocopy mptcp zerocopy receiver failed"
	mptcp_lib_result_fail "msg_zerocopy mptcp zerocopy rx"
	ret=${KSFT_FAIL}
fi

mptcp_lib_result_print_all_tap
exit $ret
