#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

. "$(dirname "${0}")/mptcp_lib.sh"

mptcp_lib_check_mptcp

if ! mptcp_lib_kallsyms_has "mptcp_sendmsg_zerocopy_iter$"; then
	mptcp_lib_pr_skip "MPTCP MSG_ZEROCOPY support is not available"
	exit ${KSFT_SKIP}
fi

exec "$(dirname "${0}")/../msg_zerocopy.sh" "$@"
