#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# MSG_SPLICE_PAGES over MPTCP: splice(2)/vmsplice(2) into an MPTCP socket
# goes through splice_to_socket() -> mptcp_sendmsg(MSG_SPLICE_PAGES).
# The loopback matrix (several modes/sizes, small sndbuf to force partial
# sends) and a shaped netns transfer run over the protocol given as
# argument: 'tcp' (baseline) or 'mptcp'; with no argument both are run,
# TCP first. The subflow-join and failover tests are MPTCP-only: they
# verify data integrity across subflows and MPTCP-level retransmission of
# the spliced pages after a subflow failure.

. "$(dirname "${0}")/mptcp_lib.sh"

ret=0
ns1=""
ns2=""
server_pid=""
client_pid=""
progress=""
proto=""
proto_args=()
port=12345

bin="$(dirname "${0}")/mptcp_splice_pages"

usage() {
	echo "Usage: $0 [ -i ] [ -h ] [tcp|mptcp]"
	echo -e "\t-i: use 'ip mptcp' instead of 'pm_nl_ctl'"
	echo -e "\t-h: help"
	echo -e "\ttcp|mptcp: protocol to test (default: both, TCP first)"
}

while getopts "hi" option; do
	case "${option}" in
	"h")
		usage
		exit ${KSFT_PASS}
		;;
	"i")
		mptcp_lib_set_ip_mptcp
		;;
	"?")
		usage
		exit ${KSFT_FAIL}
		;;
	esac
done
shift $((OPTIND - 1))

protos=()
if [ $# -eq 1 ]; then
	case "${1}" in
	tcp|mptcp)
		protos=("${1}")
		;;
	*)
		usage
		exit ${KSFT_FAIL}
		;;
	esac
elif [ $# -eq 0 ]; then
	protos=(tcp mptcp)
else
	usage
	exit ${KSFT_FAIL}
fi

cleanup() {
	if [ -n "${client_pid}" ]; then
		kill "${client_pid}" 2>/dev/null
		wait "${client_pid}" 2>/dev/null
	fi
	if [ -n "${server_pid}" ]; then
		kill "${server_pid}" 2>/dev/null
		wait "${server_pid}" 2>/dev/null
	fi
	if [ -n "${ns1}" ]; then
		mptcp_lib_ns_exit "${ns1}" "${ns2}"
	fi
	if [ -n "${progress}" ]; then
		rm -f "${progress}"
	fi
}
trap cleanup EXIT

mptcp_lib_check_mptcp
mptcp_lib_check_tools ip tc ss

if [ ! -x "${bin}" ]; then
	echo "FAIL: ${bin} not built"
	exit ${KSFT_FAIL}
fi

wait_listen() {
	local host="${1}" port="${2}" _

	for _ in $(seq 1 50); do
		if ss -lnt 2>/dev/null | grep -qE "[\" ]${host}:${port}[[:space:]]"; then
			return 0
		fi
		sleep 0.1
	done
	return 1
}

# $1: mode ; $2: bytes ; $3: sndbuf (0: default)
run_loopback() {
	local mode="${1}" bytes="${2}" sndbuf="${3}"
	local title="${proto} loopback ${mode} ${bytes} bytes"
	local opts=("${proto_args[@]}")
	local crc src

	port=$((port + 1))
	if [ "${sndbuf}" -gt 0 ]; then
		opts+=(-S "${sndbuf}")
		title+=" sndbuf ${sndbuf}"
	fi

	"${bin}" -s "${proto_args[@]}" -b "${bytes}" 127.0.0.1 "${port}" &
	server_pid=$!
	if ! wait_listen 127.0.0.1 "${port}"; then
		mptcp_lib_pr_fail "${title}: server not ready"
		mptcp_lib_result_fail "${title}"
		ret=1
		return
	fi

	"${bin}" -b "${bytes}" -m "${mode}" "${opts[@]}" 127.0.0.1 "${port}"
	crc=$?
	wait "${server_pid}"
	src=$?
	server_pid=""

	if [ ${crc} -eq 0 ] && [ ${src} -eq 0 ]; then
		mptcp_lib_result_pass "${title}"
	else
		mptcp_lib_pr_fail "${title}: client ${crc} server ${src}"
		mptcp_lib_result_fail "${title}"
		ret=1
	fi
}

init_ns() {
	mptcp_lib_ns_init ns1 ns2

	local netns i delay rate
	# new netns inherit pm_type from init_net: force the in-kernel PM
	for netns in "${ns1}" "${ns2}"; do
		ip netns exec "${netns}" sysctl -q net.mptcp.pm_type=0 \
			2>/dev/null || true
	done

	for i in 1 2; do
		ip link add "ns1eth${i}" netns "${ns1}" type veth \
			peer name "ns2eth${i}" netns "${ns2}"
		ip -n "${ns1}" addr add "10.0.${i}.1/24" dev "ns1eth${i}"
		ip -n "${ns2}" addr add "10.0.${i}.2/24" dev "ns2eth${i}"
		ip -n "${ns1}" link set "ns1eth${i}" up
		ip -n "${ns2}" link set "ns2eth${i}" up
		ip -n "${ns2}" route add default via "10.0.${i}.1" \
			dev "ns2eth${i}" metric "10${i}"

		# path 1 is the slow initial subflow, path 2 the fast one:
		# the scheduler moves data to subflow 2, so killing it hits
		# in-flight data and forces MPTCP-level retransmission
		if [ "${i}" -eq 1 ]; then
			delay=20ms
			rate=2mbit
		else
			delay=2ms
			rate=8mbit
		fi
		tc -n "${ns1}" qdisc add dev "ns1eth${i}" root netem \
			delay "${delay}" rate "${rate}"
		tc -n "${ns2}" qdisc add dev "ns2eth${i}" root netem \
			delay "${delay}" rate "${rate}"

		if ! mptcp_lib_pm_nl_add_endpoint "${ns1}" "10.0.${i}.1" flags signal ||
		   ! mptcp_lib_pm_nl_add_endpoint "${ns2}" "10.0.${i}.2" flags signal; then
			mptcp_lib_pr_fail "init: add endpoint failed (pm_nl_ctl built?)"
			exit ${KSFT_FAIL}
		fi
	done

	if ! mptcp_lib_pm_nl_set_limits "${ns1}" 2 2 ||
	   ! mptcp_lib_pm_nl_set_limits "${ns2}" 2 2; then
		mptcp_lib_pr_fail "init: set limits failed"
		exit ${KSFT_FAIL}
	fi
}

# $1: failover (0/1)
run_multipath() {
	local failover="${1}" bytes=4194304
	local title="${proto} multipath vmsplice ${bytes} bytes"
	local crc src retrans joins sent _
	local retrans_base joins_base
	local cap="" dump_pid=""

	if [ "${failover}" -eq 1 ]; then
		title+=" failover"
	fi
	port=$((port + 1))
	progress="/tmp/mptcp_splice_pages.progress.$$"
	rm -f "${progress}"
	if [ "${proto}" = "mptcp" ]; then
		retrans_base=$(mptcp_lib_get_counter "${ns1}" "MPTcpExtMPTCPRetrans")
		joins_base=$(mptcp_lib_get_counter "${ns2}" "MPTcpExtMPJoinSynRx")
		if command -v tcpdump >/dev/null 2>&1; then
			cap="/tmp/mptcp_splice_pages.${port}.pcap"
			ip netns exec "${ns2}" tcpdump -i any -w "${cap}" \
				"tcp port ${port}" >/dev/null 2>&1 &
			dump_pid=$!
		fi
	else
		retrans_base=$(mptcp_lib_get_counter "${ns1}" "TcpRetransSegs")
	fi

	# wildcard bind: MP_JOIN may target any announced local address
	ip netns exec "${ns2}" "${bin}" -s "${proto_args[@]}" -b "${bytes}" \
		0.0.0.0 "${port}" &
	server_pid=$!
	if ! mptcp_lib_wait_local_port_listen "${ns2}" "${port}"; then
		mptcp_lib_pr_fail "${title}: server not ready"
		mptcp_lib_result_fail "${title}"
		ret=1
		return
	fi

	ip netns exec "${ns1}" "${bin}" "${proto_args[@]}" -b "${bytes}" \
		-m vmsplice -P "${progress}" 10.0.1.2 "${port}" &
	client_pid=$!

	if [ "${failover}" -eq 1 ]; then
		# kill the second subflow once it is up and 1/8 of the data
		# has been sent, so the drop hits in-flight data
		for _ in $(seq 1 600); do
			sent=$(cat "${progress}" 2>/dev/null)
			joins=$(mptcp_lib_get_counter "${ns2}" "MPTcpExtMPJoinSynRx")
			if [ "${sent:-0}" -ge $((bytes / 8)) ] &&
			   [ "$((joins - joins_base))" -ge 1 ]; then
				break
			fi
			if ! kill -0 "${client_pid}" 2>/dev/null; then
				break
			fi
			sleep 0.05
		done
		ip -n "${ns1}" link set ns1eth2 down
	fi

	wait "${client_pid}"
	crc=$?
	client_pid=""
	wait "${server_pid}"
	src=$?
	server_pid=""
	if [ -n "${dump_pid}" ]; then
		kill "${dump_pid}" 2>/dev/null
		wait "${dump_pid}" 2>/dev/null
	fi
	rm -f "${progress}"
	progress=""

	if [ "${proto}" = "mptcp" ]; then
		retrans=$(mptcp_lib_get_counter "${ns1}" "MPTcpExtMPTCPRetrans")
		joins=$(mptcp_lib_get_counter "${ns2}" "MPTcpExtMPJoinSynRx")
		retrans=$((retrans - retrans_base))
		joins=$((joins - joins_base))
		mptcp_lib_pr_info "${title}: MPJoinSynRx=${joins} MPTCPRetrans=${retrans}"
	else
		retrans=$(mptcp_lib_get_counter "${ns1}" "TcpRetransSegs")
		retrans=$((retrans - retrans_base))
		mptcp_lib_pr_info "${title}: TcpRetransSegs=${retrans}"
	fi

	if [ ${crc} -eq 0 ] && [ ${src} -eq 0 ]; then
		mptcp_lib_result_pass "${title}"
	else
		mptcp_lib_pr_fail "${title}: client ${crc} server ${src}"
		mptcp_lib_result_fail "${title}"
		ret=1
	fi

	if [ "${proto}" = "mptcp" ]; then
		if [ "${joins}" -ge 1 ]; then
			mptcp_lib_result_pass "${title}: subflow joined"
		else
			local addrtx addrrx jointx synackrx synacknomj jointoken joinid
			mptcp_lib_pr_fail "${title}: no additional subflow established"
			mptcp_lib_result_fail "${title}: subflow joined"
			ret=1
			addrtx=$(mptcp_lib_get_counter "${ns2}" "MPTcpExtAddAddrTx")
			addrrx=$(mptcp_lib_get_counter "${ns1}" "MPTcpExtAddAddr")
			jointx=$(mptcp_lib_get_counter "${ns1}" "MPTcpExtMPJoinSynTx")
			synackrx=$(mptcp_lib_get_counter "${ns1}" "MPTcpExtMPJoinSynAckRx")
			synacknomj=$(mptcp_lib_get_counter "${ns1}" "MPTcpExtMPJoinSynAckNoMPJoin")
			jointoken=$(mptcp_lib_get_counter "${ns2}" "MPTcpExtMPJoinNoTokenFound")
			joinid=$(mptcp_lib_get_counter "${ns2}" "MPTcpExtMPJoinNoIdFound")
			mptcp_lib_pr_info "diag: AddAddrTx(ns2)=${addrtx:-?} AddAddrRx(ns1)=${addrrx:-?} MPJoinSynTx(ns1)=${jointx:-?}"
			mptcp_lib_pr_info "diag: SynAckRx(ns1)=${synackrx:-?} SynAckNoMPJoin(ns1)=${synacknomj:-?} NoTokenFound(ns2)=${jointoken:-?} NoIdFound(ns2)=${joinid:-?}"
			mptcp_lib_pr_info "diag: ns1 endpoints:"
			mptcp_lib_pm_nl_show_endpoints "${ns1}"
			mptcp_lib_pr_info "diag: ns2 endpoints:"
			mptcp_lib_pm_nl_show_endpoints "${ns2}"
			if [ -n "${cap}" ] && [ -f "${cap}" ]; then
				mptcp_lib_pr_info "diag: ns2 capture, SYN packets:"
				tcpdump -nr "${cap}" 2>/dev/null |
					grep -E "Flags \[(S|R)" | head -10
			fi
		fi
	fi
	if [ -n "${cap}" ]; then
		rm -f "${cap}"
	fi

	if [ "${failover}" -eq 1 ]; then
		if [ "${retrans}" -ge 1 ]; then
			mptcp_lib_result_pass "${title}: retransmission"
		else
			mptcp_lib_pr_fail "${title}: no MPTCP retransmission observed"
			mptcp_lib_result_fail "${title}: retransmission"
			ret=1
		fi
	fi
}

for proto in "${protos[@]}"; do
	if [ "${proto}" = "tcp" ]; then
		proto_args=(-T)
		mptcp_lib_pr_info "running TCP splice tests (baseline)"
	else
		proto_args=()
		mptcp_lib_pr_info "running MPTCP splice tests (MSG_SPLICE_PAGES)"
	fi
	for mode in vmsplice file mixed; do
		run_loopback "${mode}" 4096 0
		run_loopback "${mode}" 65536 0
		run_loopback "${mode}" 1048576 0
		run_loopback "${mode}" 16777216 0
	done
	run_loopback vmsplice 4194304 8192
	run_loopback mixed 4194304 8192
done

init_ns
for proto in "${protos[@]}"; do
	if [ "${proto}" = "tcp" ]; then
		proto_args=(-T)
	else
		proto_args=()
	fi
	run_multipath 0
	if [ "${proto}" = "mptcp" ]; then
		run_multipath 1
	fi
done

mptcp_lib_result_print_all_tap
exit ${ret}