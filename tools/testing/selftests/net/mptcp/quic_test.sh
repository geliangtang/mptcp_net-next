#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

. "$(dirname "${0}")/mptcp_lib.sh"

mptcp_lib_check_mptcp

modprobe quic 2>/dev/null
if ! mptcp_lib_kallsyms_has "quic_prot"; then
	mptcp_lib_pr_skip "QUIC support is not available"
	exit ${KSFT_SKIP}
fi

exec "$(dirname "${0}")/../quic_test.sh" "$@"
