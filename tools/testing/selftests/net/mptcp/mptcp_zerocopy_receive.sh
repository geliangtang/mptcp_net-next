#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

. "$(dirname "${0}")/mptcp_lib.sh"

ret=0
ns1=""

# This function is used in the cleanup trap
#shellcheck disable=SC2317,SC2329
cleanup()
{
	mptcp_lib_ns_exit "$ns1" "$ns2"
}

init()
{
	local max="${1:-4}"

	mptcp_lib_ns_init ns1 ns2

	# Create veth pair between ns1 and ns2
	ip link add veth0 netns "$ns1" type veth peer name veth1 netns "$ns2"

	# Configure ns1 (server)
	ip -net "$ns1" addr add 10.0.1.1/24 dev veth0
	ip -net "$ns1" link set veth0 up

	# Configure ns2 (client)
	ip -net "$ns2" addr add 10.0.1.2/24 dev veth1
	ip -net "$ns2" link set veth1 up
	ip -net "$ns2" route add default via 10.0.1.1

	ip netns exec "$ns2" sysctl -q net.mptcp.zerocopy_tx=1

	mptcp_lib_pm_nl_set_limits "$ns1" "$max" "$max"
	mptcp_lib_pm_nl_set_limits "$ns2" "$max" "$max"

	local i
	for i in $(seq 1 "$max"); do
		mptcp_lib_pm_nl_add_endpoint "$ns1" \
			"10.0.1.1" flags signal port 1000"$i"
	done
}

mptcp_lib_check_mptcp

trap cleanup EXIT

init

# Run TCP zerocopy receive test first
mptcp_lib_print_title "zerocopy receive TCP"
ip netns exec "$ns1" ./mptcp_zerocopy_receive tcp server &
server_pid=$!
sleep 0.5
ip netns exec "$ns2" ./mptcp_zerocopy_receive tcp client
client_ret=$?
wait $server_pid
server_ret=$?
if [ $client_ret -ne 0 ] || [ $server_ret -ne 0 ]; then
	mptcp_lib_pr_fail "mptcp_zerocopy_receive tcp failed"
	mptcp_lib_result_fail "zerocopy receive tcp"
	ret=${KSFT_FAIL}
else
	mptcp_lib_pr_ok
	mptcp_lib_result_pass "zerocopy receive tcp"
fi

sleep 1

# Run MPTCP zerocopy receive test
mptcp_lib_print_title "zerocopy receive MPTCP"
ip netns exec "$ns1" ./mptcp_zerocopy_receive mptcp server &
server_pid=$!
sleep 0.5
ip netns exec "$ns2" ./mptcp_zerocopy_receive mptcp client
client_ret=$?
wait $server_pid
server_ret=$?
if [ $client_ret -ne 0 ] || [ $server_ret -ne 0 ]; then
	mptcp_lib_pr_fail "mptcp_zerocopy_receive mptcp failed"
	mptcp_lib_result_fail "zerocopy receive mptcp"
	ret=${KSFT_FAIL}
else
	mptcp_lib_pr_ok
	mptcp_lib_result_pass "zerocopy receive mptcp"
fi

mptcp_lib_result_print_all_tap
exit $ret
