#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Multipath QUIC test with xquic test_client / test_server.
#
# xquic is a userspace QUIC library: https://github.com/alibaba/xquic
# The mptcp-upstream-virtme-docker image builds it in /opt/xquic and links
# test_client/test_server into /usr/sbin. Otherwise build it with
# -DXQC_ENABLE_TESTING=1 and set XQUIC_BUILD_DIR to the build directory
# (default: ~/xquic/build). Run this script as root.
#
# Two namespaces are connected over two veth links:
#
#   ns1 (client)                        ns2 (server)
#   xquic0: 10.0.1.1/24  <---------->  xquic0: 10.0.1.2/24
#   xquic1: 10.0.2.1/24  <---------->  xquic1: 10.0.2.2/24
#
# The client connects to 10.0.1.2 with "-M -i xquic0 -i xquic1": the first
# interface binds the initial path socket (xquic0), the second one creates an
# extra path (xquic1, SO_BINDTODEVICE). A default route via xquic1 keeps
# 10.0.1.2 reachable on the second link, the source address then is 10.0.2.1.
# The server binds 10.0.1.2, so its replies keep the address the client
# connected to, and go out on the right link via the connected routes.

. "$(dirname "${0}")/mptcp_lib.sh"

if [ -z "${XQUIC_BUILD_DIR}" ]; then
	if [ -d "/opt/xquic/build" ]; then
		XQUIC_BUILD_DIR="/opt/xquic/build"
	else
		XQUIC_BUILD_DIR="${HOME}/xquic/build"
	fi
fi
client_bin="${XQUIC_BUILD_DIR}/tests/test_client"
server_bin="${XQUIC_BUILD_DIR}/tests/test_server"
# the docker image also links the binaries into /usr/sbin
[ -x "${client_bin}" ] || client_bin=$(command -v test_client || true)
[ -x "${server_bin}" ] || server_bin=$(command -v test_server || true)

server_addr="10.0.1.2"
server_port=8443

server_pid=""
tmp=""
keep_logs=""

cleanup()
{
	if [ -n "${server_pid}" ]; then
		kill "${server_pid}" 2>/dev/null
		wait "${server_pid}" 2>/dev/null
	fi
	mptcp_lib_ns_exit "${ns1}" "${ns2}"
	[ -n "${tmp}" ] && rm -rf "${tmp}"
}

skip()
{
	mptcp_lib_pr_skip "${*}"
	exit "${KSFT_SKIP}"
}

[ "$(id -u)" -eq 0 ] || skip "root required"
[ -x "${client_bin}" ] && [ -x "${server_bin}" ] || \
	skip "xquic test binaries not found, build xquic with -DXQC_ENABLE_TESTING=1 (XQUIC_BUILD_DIR=${XQUIC_BUILD_DIR})"
command -v openssl >/dev/null || skip "openssl required"
command -v ip >/dev/null || skip "iproute2 required"

tmp=$(mktemp -d)
trap cleanup EXIT

mptcp_lib_ns_init ns1 ns2

setup_link()
{
	if ! ip -n "${ns1}" link add "${1}" type veth peer name "${1}" netns "${ns2}"; then
		mptcp_lib_pr_fail "cannot create veth ${1}"
		exit "${KSFT_FAIL}"
	fi
	ip -n "${ns1}" addr add "${2}/24" dev "${1}"
	ip -n "${ns2}" addr add "${3}/24" dev "${1}"
	ip -n "${ns1}" link set "${1}" up
	ip -n "${ns2}" link set "${1}" up
}

setup_link xquic0 10.0.1.1 10.0.1.2
setup_link xquic1 10.0.2.1 10.0.2.2

# Only used by sockets bound to xquic1, the connected route via xquic0 is
# more specific for the initial path.
if ! ip -n "${ns1}" route add default dev xquic1 metric 1000; then
	mptcp_lib_pr_fail "cannot add default route via xquic1"
	exit "${KSFT_FAIL}"
fi

mkdir "${tmp}/server" "${tmp}/client"
openssl req -newkey rsa:2048 -x509 -nodes -days 2 \
	-keyout "${tmp}/server/server.key" -out "${tmp}/server/server.crt" \
	-subj /CN=test.xquic.com >/dev/null 2>&1 || skip "cannot generate certificate"

start_server()
{
	ip netns exec "${ns2}" bash -c \
		"cd '${tmp}/server' && exec '${server_bin}' -a ${server_addr} -p ${server_port} -l d -e -M ${*}" \
		> "${tmp}/server/stdout" 2>&1 &
	server_pid=$!
	wait_local_port_listen "${ns2}" "${server_port}" "udp"
}

stop_server()
{
	kill "${server_pid}" 2>/dev/null
	wait "${server_pid}" 2>/dev/null
	server_pid=""
}

# Run test_client in the client namespace, stdout goes to client/stdout,
# the debug log goes to client/clog. Drop session files to force 1-RTT.
run_client()
{
	rm -f "${tmp}"/client/test_session "${tmp}"/client/tp_* "${tmp}"/client/xqc_token
	: > "${tmp}/client/clog"
	(cd "${tmp}/client" && exec ip netns exec "${ns1}" \
		"${client_bin}" -a "${server_addr}" -p "${server_port}" -l d "${@}") \
		> "${tmp}/client/stdout" 2>&1
}

client_passed()
{
	grep -q ">>>>>>>> pass:1" "${tmp}/client/stdout" && \
		! grep -q ">>>>>>>> pass:0" "${tmp}/client/stdout"
}

# STREAM frames sent or received on path $1
path_has_stream()
{
	grep -a "xqc_send_packet_with_pn.*|path:${1}|.*frame:.*STREAM" "${tmp}/client/clog" >/dev/null || \
		grep -a "xqc_conn_on_pkt_processed.*|path:${1}|.*frame:.*STREAM" "${tmp}/client/clog" >/dev/null
}

test_single_path()
{
	run_client -s 1048576 -t 5 -E
	client_passed
}

test_multipath_two_links()
{
	run_client -s 1048576 -t 5 -E -M -i xquic0 -i xquic1
	client_passed || return 1
	grep -q "enable_multipath=1" "${tmp}/client/stdout" || return 1
	grep -aq "xqc_path_create|path:1|" "${tmp}/client/clog" || return 1
	path_has_stream 0 || return 1
	path_has_stream 1
}

test_multipath_loss()
{
	local attempt

	# 30% induced loss, one retry as in xquic's own case test
	for attempt in 1 2; do
		run_client -s 1048576 -t 20 -E -M -i xquic0 -i xquic1 -d 300
		client_passed && return 0
	done
	return 1
}

test_multipath_close_initial_path()
{
	run_client -s 10240 -t 5 -E -M -i xquic0 -i xquic1 -x 100 -e 10 --epoch_timeout 1000000
	client_passed || return 1
	grep -aq "|path closed|path:0|" "${tmp}/client/clog" || return 1
	grep -aq "|path closed|path:0|" "${tmp}/server/slog"
}

test_multipath_reinjection()
{
	stop_server
	start_server -R 1
	run_client -s 1048576 -t 5 -E -M -i xquic0 -i xquic1 -R 1
	client_passed
}

dump_logs()
{
	echo "--- client errors and result ---"
	grep -a "bind to nic\|error\|err =\|pass:\|multipath\|create a new path\|create_path" \
		"${tmp}/client/stdout" | head -n 30
	echo "--- client stdout (tail) ---"
	tail -n 20 "${tmp}/client/stdout"
	echo "--- client path events ---"
	grep -a "xqc_path_create\|path closed\|path removed\|app_path_status\|path_status:[0-9]->" \
		"${tmp}/client/clog" | tail -n 30
	echo "--- client stream per path (send0 send1 recv0 recv1) ---"
	grep -ac "xqc_send_packet_with_pn.*|path:0|.*frame:.*STREAM" "${tmp}/client/clog"
	grep -ac "xqc_send_packet_with_pn.*|path:1|.*frame:.*STREAM" "${tmp}/client/clog"
	grep -ac "xqc_conn_on_pkt_processed.*|path:0|.*frame:.*STREAM" "${tmp}/client/clog"
	grep -ac "xqc_conn_on_pkt_processed.*|path:1|.*frame:.*STREAM" "${tmp}/client/clog"
	echo "--- server path events ---"
	grep -a "xqc_path_create\|path closed\|app_path_status\|path_status:[0-9]->" \
		"${tmp}/server/slog" | tail -n 20
	echo "--- server stdout (tail) ---"
	tail -n 10 "${tmp}/server/stdout"
	echo "--- ns1 addrs/routes ---"
	ip -n "${ns1}" -brief addr show
	ip -n "${ns1}" route show
}

start_server

ret=${KSFT_PASS}
for test in test_single_path test_multipath_two_links test_multipath_loss \
	    test_multipath_close_initial_path test_multipath_reinjection; do
	if "${test}"; then
		mptcp_lib_pr_ok "${test#test_}"
		mptcp_lib_result_pass "${test#test_}"
	else
		mptcp_lib_pr_fail "${test#test_}"
		mptcp_lib_result_fail "${test#test_}"
		ret=${KSFT_FAIL}
		dump_logs
		keep_logs=1
	fi
done

if [ -n "${keep_logs}" ]; then
	logs_dir="/tmp/xquic_multipath_logs"
	rm -rf "${logs_dir}"
	cp -a "${tmp}" "${logs_dir}"
	mptcp_lib_pr_info "logs kept in ${logs_dir} (VM)"
fi

mptcp_lib_result_print_all_tap
exit "${ret}"
