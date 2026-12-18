#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

. "$(dirname "$0")/mptcp_lib.sh"

ret=0
adrfam="${1:-ipv4}"
trtype="${2:-mptcp}"
path="${3:-1}"
iopolicy=${4:-"numa"} # round-robin, queue-depth
loss=${5:-0}
tls=${6:-""}
rdma_type="${RDMA_TYPE:-rxe}"
rdma_mode=""
nqn="nqn.2014-08.org.nvmexpress.${trtype}dev.$$.${RANDOM}"
ns=1
port=$((RANDOM % 10000 + 20000))
trsvcid=$((RANDOM % 64512 + 1024))
ns1=""
ns2=""
temp_file=""
loop_dev=""
quic_pid_ns1=""
quic_pid_ns2=""

export adrfam trtype path nqn ns port trsvcid
export loop_dev temp_file
export iopolicy loss
export tls

usage()
{
	cat << EOF

Usage:

	$(basename "$0") [adrfam] [trtype] [path] [iopolicy] [loss] [tls]

	adrfam   Address family (ipv4|ipv6|v4map) - default: ipv4
	trtype   Transport type (tcp|mptcp|rdma|quic|mpquic) - default: mptcp
	path     Number of NVMe multipath controllers (1-4) - default: 1
	iopolicy I/O policy (numa|round-robin|queue-depth) - default: numa
	loss     Enable packet loss (0|1) - default: 0
	tls      Enable TLS (any non-empty value) - default: ""

	quic and mpquic always use TLS; rdma has no TLS.
	The tls option is ignored for these transports.
	Set NVME_IO_QUEUES to override the default I/O queue count.
	Set RDMA_TYPE to rxe (default) or siw for the rdma transport.

EOF
exit ${KSFT_FAIL}
}

validate_params()
{
	if [[ -n ${NVME_IO_QUEUES:-} &&
	      ! $NVME_IO_QUEUES =~ ^[1-9][0-9]*$ ]]; then
		echo "Invalid NVME_IO_QUEUES value ${NVME_IO_QUEUES}"
		usage
	fi

	if [[ ! "${adrfam}" =~ ^(ipv4|ipv6|v4map)$ ]]; then
		echo "Invalid adrfam ${adrfam}. Must be ipv4, ipv6 or v4map"
		usage
	fi

	if [[ ! "${trtype}" =~ ^(tcp|mptcp|rdma|quic|mpquic)$ ]]; then
		echo "Invalid trtype ${trtype}. Must be tcp, mptcp, rdma, quic or mpquic"
		usage
	fi

	if [[ "${trtype}" =~ ^(quic|mpquic|rdma)$ ]]; then
		tls=""
	fi

	if [ "${trtype}" = "rdma" ] && [[ ! "${rdma_type}" =~ ^(rxe|siw)$ ]]; then
		echo "Invalid RDMA_TYPE ${rdma_type}. Must be rxe or siw"
		usage
	fi

	if [[ ! "${path}" =~ ^[1-4]$ ]]; then
		echo "Invalid path count ${path}. Must be between 1 and 4"
		usage
	fi

	if [[ ! "${iopolicy}" =~ ^(numa|round-robin|queue-depth)$ ]]; then
		echo "Invalid iopolicy ${iopolicy}."
		usage
	fi

	if [[ ! "${loss}" =~ ^[01]$ ]]; then
		echo "Invalid loss value ${loss}. Must be 0 or 1"
		usage
	fi
}

# This function is invoked indirectly
#shellcheck disable=SC2317,SC2329
ns1_cleanup()
{
	pushd /sys/kernel/config/nvmet || exit 1

	for i in $(seq 1 "${path}"); do
		local portdir=$((port + i))

		rm -rf "ports/${portdir}/subsystems/${nqn}"
		rmdir "ports/${portdir}"
	done

	echo 0 > "subsystems/${nqn}/namespaces/${ns}/enable"
	rmdir "subsystems/${nqn}/namespaces/${ns}"
	rmdir "subsystems/${nqn}"

	popd || exit 1
}

# This function is invoked indirectly
#shellcheck disable=SC2317,SC2329
ns2_cleanup()
{
	nvme disconnect -n "${nqn}" || true

	sleep 1
}

# This function is invoked indirectly
#shellcheck disable=SC2317,SC2329
disconnect_ctrl()
{
	echo 1 > "$ctrl/delete_controller"
	ctrl=
}

check_error()
{
	ss -N "$ns1" -Mtia > ns1_"${1}".log
	ss -N "$ns2" -Mtia > ns2_"${1}".log
	#if dmesg | grep -E -q "starting error recovery|Buffer I/O error|fatal error occurred|failed nvme_keep_alive_end_io"; then
	if dmesg | grep -E -q "starting error recovery|Buffer I/O error|fatal error occurred"; then
		echo "Test error at ${1}"
		ret="${KSFT_FAIL}"
	fi
	if [ "${trtype}" = "rdma" ]; then
		echo "=== rdma CM events ==="
		dmesg | grep -iE "nvme nvme|RDMA CM|ADDR_ERROR|acquire device|resolve IP|REJECT|CONNECT_ERROR|UNREACHABLE|ROUTE_ERROR"
		echo "=== ns1 rdma link ==="
		ip netns exec "$ns1" rdma link show 2>/dev/null
		echo "=== ns2 rdma link ==="
		ip netns exec "$ns2" rdma link show 2>/dev/null
		echo "=== ns2 ${rdma_type}2_1 gids ==="
		ip netns exec "$ns2" bash -c "grep -H . /sys/class/infiniband/${rdma_type}2_1/ports/1/gids/*" 2>/dev/null |
			grep -v "0000:0000:0000:0000:0000:0000:0000:0000"
	fi
	rm -rf ns1_"${1}".log ns2_"${1}".log
	echo "${1} done"
}

# This function is used in the cleanup trap
#shellcheck disable=SC2317,SC2329
cleanup()
{
	local i

	if ! ip netns exec "$ns2" bash <<- EOF
		$(declare -f ns2_cleanup)
		ns2_cleanup
	EOF
	then
		echo "ns2_cleanup failed" >&2
	fi

	sleep 1

	if ! ip netns exec "$ns1" unshare -m bash <<- EOF
		mount -t configfs none /sys/kernel/config
		$(declare -f ns1_cleanup)
		ns1_cleanup
	EOF
	then
		echo "ns1_cleanup failed" >&2
	fi

	sleep 1

	if [ -n "${loop_dev}" ] && [ -b "${loop_dev}" ]; then
		losetup -d "${loop_dev}" 2>/dev/null || true
	fi
	rm -rf "${temp_file}"

	#check_error "cleanup"

	if [ "${trtype}" = "rdma" ]; then
		for i in {1..4}; do
			ip netns exec "$ns1" rdma link del "${rdma_type}1_$i" 2>/dev/null
			ip netns exec "$ns2" rdma link del "${rdma_type}2_$i" 2>/dev/null
		done
		sleep 1
	fi

	mptcp_lib_ns_exit "$ns1" "$ns2"

	if [ -n "${rdma_mode}" ]; then
		for i in $(seq 1 50); do
			if rdma system set netns "${rdma_mode}" >/dev/null 2>&1; then
				rdma_mode=""
				break
			fi
			sleep 0.1
		done
		[ -z "${rdma_mode}" ] ||
			echo "warning: failed to restore RDMA netns mode to ${rdma_mode}" >&2
	fi

	#kill "$monitor_pid_ns1" 2>/dev/null
	#wait "$monitor_pid_ns1" 2>/dev/null

	#kill "$monitor_pid_ns2" 2>/dev/null
	#wait "$monitor_pid_ns2" 2>/dev/null

	if [ -n "$tls" ] || [[ "${trtype}" =~ ^(quic|mpquic)$ ]]; then
		kill "$tlshd_pid_ns1" 2>/dev/null
		wait "$tlshd_pid_ns1" 2>/dev/null

		kill "$tlshd_pid_ns2" 2>/dev/null
		wait "$tlshd_pid_ns2" 2>/dev/null

		for keyid in $(keyctl list %:.nvme 2>/dev/null |
			       grep -E "psk:.*(${nqn}|discovery)" |
			       awk -F: '{print $1}' |
			       tr -d ' '); do
			keyctl unlink "$keyid" %:.nvme 2>/dev/null &&
			echo "remove key $keyid"
		done
	fi

	if [ -n "$quic_pid_ns1" ]; then
		kill "$quic_pid_ns1" 2>/dev/null
		wait "$quic_pid_ns1" 2>/dev/null

		kill "$quic_pid_ns2" 2>/dev/null
		wait "$quic_pid_ns2" 2>/dev/null
	fi

	unset -v trtype path nqn ns port trsvcid
	unset -v loop_dev temp_file
	unset -v iopolicy loss
	unset -v tls

	#cat /proc/lockdep_stats
}

quic_agent_ready()
{
	ip netns exec "$1" awk '$2 == 16 && $4 != "00000000" { found=1 }
			 END { exit !found }' /proc/net/netlink
}

# $tc_args needs word splitting to pass multiple arguments to netem
# shellcheck disable=SC2086
init()
{
	local tc_args="rate 1000mbit"
	local old_mode
	local new_mode
	local backlog

	if [ "${loss}" -eq 1 ]; then
		tc_args+=" delay 5ms loss 0.5%"
	fi

	#cat /proc/lockdep_stats

	dmesg -C

	if [ "${trtype}" = "rdma" ]; then
		old_mode=$(rdma system show 2>/dev/null |
			   sed -n 's/.*netns \([^ ]*\).*/\1/p')
		echo "rdma netns mode before: ${old_mode}"
		ip netns list
		if [ "${old_mode}" = "shared" ]; then
			rdma system set netns exclusive
			echo "rdma set netns exclusive rc=$?"
			new_mode=$(rdma system show 2>/dev/null |
				   sed -n 's/.*netns \([^ ]*\).*/\1/p')
			echo "rdma netns mode after: ${new_mode}"
			if [ "${new_mode}" = "exclusive" ]; then
				rdma_mode="${old_mode}"
			fi
		fi
	fi

	mptcp_lib_ns_init ns1 ns2

	ip netns exec "$ns1" sysctl -qw net.ipv4.tcp_reflect_tos=1

	# ns1		ns2
	# 10.1.1.1	10.1.1.2
	# 10.1.2.1	10.1.2.2
	# 10.1.3.1	10.1.3.2
	# 10.1.4.1	10.1.4.2
	for i in {1..4}; do
		ip link add ns1eth"$i" netns "$ns1" type veth peer \
					name ns2eth"$i" netns "$ns2"
		ip -net "$ns1" addr add 10.1."$i".1/24 dev ns1eth"$i"
		ip -net "$ns1" addr add dead:beef:"$i"::1/64 \
					dev ns1eth"$i" nodad
		ip -net "$ns1" link set ns1eth"$i" up
		ip -net "$ns2" addr add 10.1."$i".2/24 dev ns2eth"$i"
		ip -net "$ns2" addr add dead:beef:"$i"::2/64 \
					dev ns2eth"$i" nodad
		ip -net "$ns2" link set ns2eth"$i" up
		ip -net "$ns2" route add default via 10.1."$i".1 \
					dev ns2eth"$i" metric 10"$i"
		ip -net "$ns2" route add default via dead:beef:"$i"::1 \
					dev ns2eth"$i" metric 10"$i"

		# Add tc qdisc to both namespaces for bandwidth limiting
		tc -n "$ns1" qdisc add dev ns1eth"$i" root netem $tc_args
		tc -n "$ns2" qdisc add dev ns2eth"$i" root netem $tc_args

		tc -n "$ns1" qdisc show dev ns1eth"$i"
		tc -n "$ns2" qdisc show dev ns2eth"$i"
	done

	if [ "${trtype}" = "rdma" ]; then
		echo 'module nvme_rdma +p' > /sys/kernel/debug/dynamic_debug/control 2>/dev/null
		echo 'module rdma_cm +p' > /sys/kernel/debug/dynamic_debug/control 2>/dev/null
		for i in {1..4}; do
			ip netns exec "$ns1" rdma link add "${rdma_type}1_$i" \
				type "${rdma_type}" netdev ns1eth"$i" ||
				exit "${KSFT_FAIL}"
			ip netns exec "$ns2" rdma link add "${rdma_type}2_$i" \
				type "${rdma_type}" netdev ns2eth"$i" ||
				exit "${KSFT_FAIL}"
		done
	fi

	mptcp_lib_pm_nl_set_limits "${ns1}" 8 8

	if [ "${adrfam}" = "ipv6" ]; then
		mptcp_lib_pm_nl_add_endpoint "$ns1" dead:beef:1::1 flags signal
		mptcp_lib_pm_nl_add_endpoint "$ns1" dead:beef:2::1 flags signal
		mptcp_lib_pm_nl_add_endpoint "$ns1" dead:beef:3::1 flags signal
		mptcp_lib_pm_nl_add_endpoint "$ns1" dead:beef:4::1 flags signal
	elif [ "${adrfam}" = "v4map" ]; then
		mptcp_lib_pm_nl_add_endpoint "$ns1" "::ffff:10.1.1.1" flags signal
		mptcp_lib_pm_nl_add_endpoint "$ns1" "::ffff:10.1.2.1" flags signal
		mptcp_lib_pm_nl_add_endpoint "$ns1" "::ffff:10.1.3.1" flags signal
		mptcp_lib_pm_nl_add_endpoint "$ns1" "::ffff:10.1.4.1" flags signal
	else
		mptcp_lib_pm_nl_add_endpoint "$ns1" 10.1.1.1 flags signal
		mptcp_lib_pm_nl_add_endpoint "$ns1" 10.1.2.1 flags signal
		mptcp_lib_pm_nl_add_endpoint "$ns1" 10.1.3.1 flags signal
		mptcp_lib_pm_nl_add_endpoint "$ns1" 10.1.4.1 flags signal
	fi

	mptcp_lib_pm_nl_set_limits "${ns2}" 8 8

	if [ "${adrfam}" = "ipv6" ]; then
		mptcp_lib_pm_nl_add_endpoint "$ns2" dead:beef:1::2 dev ns2eth1 flags subflow
		mptcp_lib_pm_nl_add_endpoint "$ns2" dead:beef:2::2 dev ns2eth2 flags subflow
		mptcp_lib_pm_nl_add_endpoint "$ns2" dead:beef:3::2 dev ns2eth3 flags subflow
		mptcp_lib_pm_nl_add_endpoint "$ns2" dead:beef:4::2 dev ns2eth4 flags subflow
	elif [ "${adrfam}" = "v4map" ]; then
		mptcp_lib_pm_nl_add_endpoint "$ns2" "::ffff:10.1.1.2" dev ns2eth1 flags subflow
		mptcp_lib_pm_nl_add_endpoint "$ns2" "::ffff:10.1.2.2" dev ns2eth2 flags subflow
		mptcp_lib_pm_nl_add_endpoint "$ns2" "::ffff:10.1.3.2" dev ns2eth3 flags subflow
		mptcp_lib_pm_nl_add_endpoint "$ns2" "::ffff:10.1.4.2" dev ns2eth4 flags subflow
	else
		mptcp_lib_pm_nl_add_endpoint "$ns2" 10.1.1.2 dev ns2eth1 flags subflow
		mptcp_lib_pm_nl_add_endpoint "$ns2" 10.1.2.2 dev ns2eth2 flags subflow
		mptcp_lib_pm_nl_add_endpoint "$ns2" 10.1.3.2 dev ns2eth3 flags subflow
		mptcp_lib_pm_nl_add_endpoint "$ns2" 10.1.4.2 dev ns2eth4 flags subflow
	fi

	if [[ "${trtype}" =~ ^(quic|mpquic)$ ]]; then
		local key

		keyctl clear @s
		key=$(nvme keys gen-tls-psk)
		nvme keys insert-tls-psk --subsysnqn="${nqn}" -d "${key}"
		nvme keys insert-tls-psk \
			--subsysnqn=nqn.2014-08.org.nvmexpress.discovery -d "${key}"
		ip netns exec "$ns1" /usr/sbin/tlshd &
		quic_pid_ns1=$!
		ip netns exec "$ns2" /usr/sbin/tlshd &
		quic_pid_ns2=$!

		for netns in "$ns1" "$ns2"; do
			for i in $(seq 1 50); do
				quic_agent_ready "$netns" && break
				sleep 0.1
			done
			quic_agent_ready "$netns" ||
				echo "quic handshake agent in $netns not ready" >&2
		done
	fi

	#ip -n "${ns1}" mptcp monitor &
	#monitor_pid_ns1=$!
	#ip -n "${ns2}" mptcp monitor &
	#monitor_pid_ns2=$!

	if [ -n "$tls" ]; then
		local key

		keyctl clear @s
		key=$(nvme keys gen-tls-psk)
		nvme keys insert-tls-psk --subsysnqn="${nqn}" -d "${key}"
		nvme keys insert-tls-psk \
			--subsysnqn=nqn.2014-08.org.nvmexpress.discovery \
			-d "${key}"
		keyctl list %:.nvme
		keyctl show

		ip netns exec "$ns1" /usr/sbin/tlshd & #-c ./tlshd.conf -s &
		tlshd_pid_ns1=$!
		ip netns exec "$ns2" /usr/sbin/tlshd & #-c ./tlshd.conf -s &
		tlshd_pid_ns2=$!
	fi
}

# This function is invoked indirectly
#shellcheck disable=SC2317,SC2329
run_target()
{
	local ttype="${trtype}"

	[[ "${trtype}" =~ ^(quic|mpquic)$ ]] && ttype="quic"

	cd /sys/kernel/config/nvmet/subsystems || exit
	mkdir -p "${nqn}"
	cd "${nqn}" || exit
	echo 1 > attr_allow_any_host
	mkdir -p namespaces/"${ns}"
	echo "${loop_dev}" > namespaces/"${ns}"/device_path
	echo 1 > namespaces/"${ns}"/enable

	# Create ${path} ports, each on a different IP address
	for i in $(seq 1 "${path}"); do
		local portdir=$((port + i))

		cd /sys/kernel/config/nvmet/ports || exit
		mkdir -p "${portdir}"
		cd "${portdir}" || exit 1
		echo "${ttype}" > addr_trtype
		if [ "${adrfam}" = "v4map" ]; then
			# adrfam is 'ipv6' for v4map: the kernel sets up an
			# IPv6 socket that accepts v4-mapped connections.
			echo "ipv6" > addr_adrfam
		else
			echo "${adrfam}" > addr_adrfam
		fi
		if [ "${adrfam}" = "ipv6" ]; then
			if [ "${path}" -eq 1 ]; then
				echo "::" > addr_traddr
			else
				echo "dead:beef:${i}::1" > addr_traddr
			fi
		elif [ "${adrfam}" = "v4map" ]; then
			if [ "${path}" -eq 1 ]; then
				echo "::ffff:0.0.0.0" > addr_traddr
			else
				echo "::ffff:10.1.${i}.1" > addr_traddr
			fi
		else
			if [ "${path}" -eq 1 ]; then
				echo "0.0.0.0" > addr_traddr
			else
				echo "10.1.${i}.1" > addr_traddr
			fi
		fi
		echo "${trsvcid}" > addr_trsvcid

		if [ -n "$tls" ]; then
			echo "tls1.3" > addr_tsas
		fi

		mkdir -p subsystems
		ln -sf "../../subsystems/${nqn}" "subsystems/${nqn}"
		cd - >/dev/null || exit
	done
}

# This function is invoked indirectly
#shellcheck disable=SC2317,SC2329
check_bindtodevice()
{
	local iface="$1"
	local line

	while IFS= read -r line; do
		if echo "${line}" | grep -qE "%${iface}(:|\b)"; then
			return 0
		fi
	done < <(ss -tnp -e)

	echo "  no socket with %${iface} binding found"
	return 1
}

# This function is invoked indirectly
#shellcheck disable=SC2317,SC2329
set_io_policy()
{
	local nqn="$1"
	local iopolicy="$2"
	local subname
	local policy
	local current

	subname=$(nvme list-subsys 2>/dev/null | grep "${nqn}" |
		  grep -o 'nvme-subsys[0-9]*' | head -1)
	if [ -z "$subname" ]; then
		return 1
	fi

	policy="/sys/class/nvme-subsystem/${subname}/iopolicy"
	if [ ! -e "$policy" ]; then
		# NVMe multipath not supported, skip iopolicy setting
		return 0
	fi

	if [ ! -w "$policy" ]; then
		return 1
	fi

	if ! echo "${iopolicy}" > "$policy" 2>/dev/null; then
		return 1
	fi

	current=$(cat "$policy" 2>/dev/null)
	if [ -z "$current" ]; then
		return 1
	fi

	if [[ "$current" != *"${iopolicy}"* ]]; then
		return 1
	fi

	return 0
}

run_fio()
{
	local rw=$1
	local output=$2
	local filename=$3
	local target_mbps=1000
	local tmpdir
	local result
	local ret=0

	if [ "${trtype}" = "mptcp" ] || [ "${trtype}" = "mpquic" ]; then
		target_mbps=4000
	fi
	tmpdir=$(mktemp -d)
	result="$tmpdir/$output.log"

	ip -j -s link show > "$tmpdir/before.json"
	if ! fio --name="$output" --direct=1 --norandommap --randrepeat=0 \
		 --ioengine=libaio --thread=1 --blocksize=128k --runtime=10 \
		 --time_based --rw="$rw" --numjobs=4 --iodepth=256 \
		 --group_reporting --size=100% --filename="$filename" \
		 --output-format=normal,json --output="$result"; then
		[ ! -f "$result" ] || cat "$result"
		echo "fio $rw failed"
		rm -rf "$tmpdir"
		return 1
	fi
	ip -j -s link show > "$tmpdir/after.json"
	python3 - "$result" "$target_mbps" "$tmpdir" "$rw" <<'PY' || ret=1
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as result_file:
	report = result_file.read()
start = re.search(r"^\{", report, re.MULTILINE)
if not start:
	print(report)
	sys.exit("fio JSON report missing")
result, end = json.JSONDecoder().raw_decode(report, start.start())
print((report[:start.start()] + report[end:]).strip())
jobs = result["jobs"]

direction = "rx" if sys.argv[4] == "randread" else "tx"

def link_bytes(snapshot):
	with open(f"{sys.argv[3]}/{snapshot}.json", encoding="utf-8") as f:
		return {dev["ifname"]: dev["stats64"][direction]["bytes"]
		        for dev in json.load(f)
		        if dev["ifname"].startswith("ns2eth")}

before = link_bytes("before")
after = link_bytes("after")
links = [f"ns2eth{i}" for i in range(1, 5)]
traffic = {dev: after[dev] - before[dev] for dev in links}
runtime = max(job.get("read", {}).get("runtime", 0) +
	      job.get("write", {}).get("runtime", 0) for job in jobs) / 1000
print(f"host {direction} during fio (MiB/s): " +
      " ".join(f"{dev}={count / 2**20 / runtime:.2f}"
	       for dev, count in traffic.items()))
bw_bytes = sum(job.get("read", {}).get("bw_bytes", 0) +
	       job.get("write", {}).get("bw_bytes", 0) for job in jobs)
target_mib = int(sys.argv[2]) * 1e6 / 8 / 2**20
print(f"fio aggregate: {bw_bytes / 2**20:.1f} MiB/s "
      f"(target {target_mib:.1f} MiB/s)")
PY
	rm -rf "$tmpdir"
	return "$ret"
}

# This function is invoked indirectly
#shellcheck disable=SC2317,SC2329
run_host()
{
	local traddr
	if [ "${adrfam}" = "ipv6" ]; then
		traddr=dead:beef:1::1
	elif [ "${adrfam}" = "v4map" ]; then
		traddr=::ffff:10.1.1.1
	else
		traddr=10.1.1.1
	fi
	local devname
	local bind_iface=ns2eth1
	local extra=(--tos="0x10" --host-iface="${bind_iface}")
	local ttype="${trtype}"
	local ctrl queues
	local addrs
	local i
	local j

	if [[ "${trtype}" =~ ^(quic|mpquic)$ ]]; then
		ttype="quic"
		extra=()
		if [ "${trtype}" = "quic" ]; then
			extra+=(--host-iface="${bind_iface}")
		fi
	elif [ "${trtype}" = "rdma" ]; then
		extra=(--tos="0x10")
		echo "rdma netns mode at connect: $(rdma system show 2>/dev/null)"
	fi

	if [ -n "$tls" ]; then
		extra+=(--tls)
	fi

	echo "nvme discover -a ${traddr} ${extra[*]}"
	if ! nvme discover -t "${ttype}" -a "${traddr}" \
			   -s "${trsvcid}" "${extra[@]}"; then
		echo "Failed to discover ${traddr}"
		return 1
	fi

	if [ -n "${NVME_IO_QUEUES:-}" ]; then
		extra+=(--nr-io-queues "$NVME_IO_QUEUES")
	fi

	for i in $(seq 1 "${path}"); do
		if [ "${adrfam}" = "ipv6" ]; then
			traddr=dead:beef:${i}::1
		elif [ "${adrfam}" = "v4map" ]; then
			traddr=::ffff:10.1.${i}.1
		else
			traddr=10.1.${i}.1
		fi
		if [ "${trtype}" = "mpquic" ]; then
			addrs=""
			for j in $(seq 1 4); do
				[ "$j" -eq "$i" ] && continue
				[ -n "${addrs}" ] && addrs+=";"
				if [ "${adrfam}" = "ipv6" ]; then
					addrs+="dead:beef:${j}::2@dead:beef:${j}::1"
				elif [ "${adrfam}" = "v4map" ]; then
					addrs+="::ffff:10.1.${j}.2@::ffff:10.1.${j}.1"
				else
					addrs+="10.1.${j}.2@10.1.${j}.1"
				fi
			done
			extra+=(--quic-path-addrs "${addrs}")
		fi
		echo "Connecting to ${traddr}:${trsvcid} ${extra[*]}"
		if ! nvme connect -t "${ttype}" -a "${traddr}" \
				  -s "${trsvcid}" -n "${nqn}" \
				  "${extra[@]}"; then
			echo "Failed to connect to ${traddr}"
			return 1
		fi
		if [ "${trtype}" = "mpquic" ]; then
			extra=("${extra[@]:0:${#extra[@]}-2}")
		fi
	done

	if [[ ! "${trtype}" =~ ^(quic|mpquic|rdma)$ ]]; then
		sleep 1
		if ! check_bindtodevice "${bind_iface}"; then
			echo "FAIL: ${trtype} socket not bound to ${bind_iface}"
			return 1
		fi
		echo "PASS: ${trtype} socket bound to ${bind_iface}"
	fi

	for i in $(seq 1 10); do
		for dev in /dev/nvme*n1; do
			if [ -b "$dev" ] 2>/dev/null; then
				if nvme id-ctrl "$dev" 2>/dev/null |
				   grep -q "${nqn}"; then
					devname=$(basename "$dev")
					break 2
				fi
			fi
		done 2>/dev/null
		[ -n "$devname" ] && break
		sleep 1
	done

	if [ -z "$devname" ]; then
		echo "No block device found for NQN ${nqn}" >&2
		return 1
	fi

	for ctrl in /sys/class/nvme/nvme*; do
		[ -r "$ctrl/queue_count" ] || continue
		[ "$(<"$ctrl/subsysnqn")" = "$nqn" ] || continue
		queues=$(<"$ctrl/queue_count")
		echo "${ctrl##*/} I/O queues: $((queues - 1))"
	done

	echo "nvme list"
	if ! nvme list; then
		echo "nvme list failed" >&2
		return 1
	fi

	if ! set_io_policy "${nqn}" "${iopolicy}"; then
		echo "Failed to set I/O policy to ${iopolicy}"
		return 1
	fi

	sleep 1

	echo "fio randread /dev/${devname}"
	if ! run_fio randread libaio_4_256_128k_randread "/dev/${devname}"; then
		echo "fio randread failed"
		return 1
	fi

	sleep 1

	echo "fio randwrite /dev/${devname}"
	if ! run_fio randwrite libaio_4_256_128k_randwrite "/dev/${devname}"; then
		echo "fio randwrite failed"
		return 1
	fi

	#cat /proc/lockdep_stats

	nvme flush "/dev/${devname}"

	if command -v udevadm >/dev/null 2>&1; then
		udevadm settle --timeout=10
	fi

	for ctrl in /sys/class/nvme/nvme*; do
		[ -e "$ctrl/delete_controller" ] || continue
		[ "$(<"$ctrl/subsysnqn")" = "$nqn" ] || continue
		disconnect_ctrl
	done
}

if [[ "${trtype}" =~ ^(quic|mpquic)$ ]]; then
	mptcp_lib_check_tools nvme fio tlshd keyctl
elif [ "${trtype}" = "rdma" ]; then
	mptcp_lib_check_tools nvme fio
else
	mptcp_lib_check_tools nvme fio keyctl tlshd
fi
validate_params

if [[ "${trtype}" =~ ^(quic|mpquic)$ ]]; then
	if ! modprobe nvmet-transport-5 2>/dev/null; then
		echo "nvmet QUIC transport unavailable; enable CONFIG_NVME_TARGET_QUIC"
		exit "${KSFT_FAIL}"
	fi
	if ! modprobe nvme-quic 2>/dev/null; then
		echo "NVMe QUIC host transport unavailable; enable CONFIG_NVME_QUIC"
		exit "${KSFT_FAIL}"
	fi
	if ! grep -aq "conn timeout error" /usr/sbin/tlshd; then
		echo "tlshd has no QUIC support; rebuild ktls-utils with HAVE_GNUTLS_QUIC"
		exit "${KSFT_SKIP}"
	fi
fi

if [ "${trtype}" = "rdma" ]; then
	if ! command -v rdma >/dev/null 2>&1; then
		echo "rdma tool not found"
		exit "${KSFT_SKIP}"
	fi
	if ! modprobe nvmet-rdma 2>/dev/null; then
		echo "nvmet RDMA transport unavailable; enable CONFIG_NVME_TARGET_RDMA"
		exit "${KSFT_FAIL}"
	fi
	if ! modprobe nvme-rdma 2>/dev/null; then
		echo "NVMe RDMA host transport unavailable; enable CONFIG_NVME_RDMA"
		exit "${KSFT_FAIL}"
	fi
	if ! modprobe "rdma-link-${rdma_type}" 2>/dev/null; then
		echo "${rdma_type} link type unavailable; enable CONFIG_RDMA_RXE or CONFIG_RDMA_SIW"
		exit "${KSFT_FAIL}"
	fi
fi

if ! temp_file=$(mktemp --suffix=.raw /tmp/nvme_test.XXXXXX); then
	echo "Failed to create temp file"
	exit 1
fi

trap cleanup EXIT

if ! dd if=/dev/zero of="${temp_file}" bs=1M count=0 seek=512; then
	echo "Failed to create backing file" >&2
	exit 1
fi

if ! loop_dev=$(losetup -f --show "${temp_file}"); then
	echo "Failed to create loop device" >&2
	exit 1
fi

init

run_test()
{
	if ! ip netns exec "$ns1" unshare -m bash <<- EOF
		mount -t configfs none /sys/kernel/config
		$(declare -f run_target)
		run_target
		exit \$?
	EOF
	then
		ret="${KSFT_FAIL}"
	fi

	sleep 1

	if ! ip netns exec "$ns2" bash <<- EOF
		mkdir -p /sys/fs/cgroup
		mount -t cgroup2 cgroup2 /sys/fs/cgroup
		$(declare -f check_bindtodevice)
		$(declare -f set_io_policy)
		$(declare -f run_fio)
		$(declare -f disconnect_ctrl)
		$(declare -f run_host)
		run_host
		exit \$?
	EOF
	then
		ret="${KSFT_FAIL}"
	fi

	sleep 1
}

run_test "$@"
check_error "run_test"

if [ "${ret}" -eq 0 ]; then
	mptcp_lib_result_pass "nvme over ${trtype} test"
else
	mptcp_lib_result_fail "nvme over ${trtype} test"
fi

mptcp_lib_result_print_all_tap
exit "$ret"
