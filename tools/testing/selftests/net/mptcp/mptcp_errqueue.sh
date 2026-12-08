#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

. "$(dirname "${0}")/mptcp_lib.sh"

mptcp_lib_check_mptcp
mptcp_lib_check_tools ip nft

ret=${KSFT_PASS}

run_test()
{
	local name="${1}"
	local output rc

	mptcp_lib_print_title "${name}"

	output=$(./mptcp_errqueue -r "${name}" 2>&1)
	rc=$?

	if [ ${rc} -ne ${KSFT_PASS} ]; then
		mptcp_lib_pr_fail "${name}"
		echo "${output}"
		mptcp_lib_result_fail "${name}"
		ret=${KSFT_FAIL}
	elif echo "${output}" | grep -q "# SKIP"; then
		mptcp_lib_pr_skip
		mptcp_lib_result_skip "${name}"
	else
		mptcp_lib_pr_ok
		mptcp_lib_result_pass "${name}"
	fi
}

for variant in ipv4 ipv6 v4mapped; do
	for test in connect_error recverr_disabled; do
		run_test "errqueue.${variant}.${test}"
	done
done

mptcp_lib_result_print_all_tap
exit ${ret}
