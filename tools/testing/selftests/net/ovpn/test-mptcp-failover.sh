#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# MPTCP-specific ovpn test: build a tunnel over an MPTCP connection with
# two subflows (one per veth path), verify traffic flows, then kill the
# first subflow and check the tunnel survives on the remaining one.

OVPN_PROTO="TCP"
OVPN_SYMMETRIC_ID=1
OVPN_NUM_PEERS=1
export OVPN_MPTCP=1

OVPN_TCP_PEERS_FILE=$(mktemp)
printf '1 10 5.5.5.2\n' > "${OVPN_TCP_PEERS_FILE}"

source ./common.sh

ovpn_mp_cleanup() {
	ovpn_cleanup
	rm -f "${OVPN_TCP_PEERS_FILE}"
	modprobe -r ovpn || true
}

ovpn_mp_setup() {
	local ns dev

	ovpn_cleanup
	modprobe -q ovpn || true

	ovpn_create_ns 0
	ovpn_create_ns 1
	ovpn_setup_ns 0 5.5.5.1/24 ""
	ovpn_setup_ns 1 5.5.5.2/24 ""

	ip link add veth2 netns ovpn_peer0 type veth peer name veth2 \
		netns ovpn_peer1
	ip -n ovpn_peer0 addr add 10.10.2.1/24 dev veth2
	ip -n ovpn_peer1 addr add 10.10.2.2/24 dev veth2
	ip -n ovpn_peer0 link set veth2 up
	ip -n ovpn_peer1 link set veth2 up

	for ns in ovpn_peer0 ovpn_peer1; do
		ip netns exec "${ns}" sysctl -qw net.mptcp.enabled=1
		ip netns exec "${ns}" sysctl -qw net.ipv4.conf.all.rp_filter=0
		for dev in veth1 veth2; do
			ip netns exec "${ns}" sysctl -qw \
				net.ipv4.conf.${dev}.rp_filter=0
		done
	done

	ip netns exec ovpn_peer1 ip mptcp limits set subflows 2
	ip netns exec ovpn_peer1 ip mptcp endpoint add 10.10.2.2 dev veth2 \
		subflow

	ovpn_add_peer 0
	ovpn_add_peer 1
	ovpn_wait_tcp_keys
}

ovpn_mp_check_subflow() {
	local i cnt

	for i in $(seq 1 20); do
		cnt=$(ip netns exec ovpn_peer0 nstat -az MptcpExtMPJoinAckRx \
			2>/dev/null | awk '/MptcpExtMPJoinAckRx/ {print $2}')
		[ "${cnt:-0}" -ge 1 ] && return 0
		sleep 0.5
	done

	printf '%s\n' "no MP_JOIN subflow established on the server"
	return 1
}

ovpn_mp_baseline_traffic() {
	ip netns exec ovpn_peer0 ping -qfc 100 -w 3 5.5.5.2
}

ovpn_mp_failover() {
	ip netns exec ovpn_peer1 ss -K src 10.10.1.2 dport = 1
	sleep 0.5
	ip netns exec ovpn_peer0 ping -qfc 100 -w 5 5.5.5.2
}

[ -e /proc/sys/net/mptcp/enabled ] || ktap_skip_all "MPTCP not available"
command -v ss >/dev/null || ktap_skip_all "ss not available"
command -v nstat >/dev/null || ktap_skip_all "nstat not available"
ip mptcp help >/dev/null 2>&1 || ktap_skip_all "iproute2 lacks MPTCP support"

set -eE
trap ovpn_mp_cleanup EXIT
trap ovpn_stage_err ERR

ktap_print_header
ktap_set_plan 4

ovpn_run_stage "setup mptcp topology and ovpn peers" ovpn_mp_setup
ovpn_run_stage "second subflow established" ovpn_mp_check_subflow
ovpn_run_stage "baseline traffic over mptcp" ovpn_mp_baseline_traffic
ovpn_run_stage "traffic survives first subflow kill" ovpn_mp_failover

ktap_finished
