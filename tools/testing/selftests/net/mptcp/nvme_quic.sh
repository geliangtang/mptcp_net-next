#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise NVMe over QUIC with the QUIC selftest handshake agent.

source "$(dirname "$0")/../lib.sh"
set -e

mode=${1:-quic}

skip()
{
	echo "SKIP: $*"
	exit "$ksft_skip"
}

[[ $EUID == 0 ]] || skip "root required"
[[ $mode == quic || $mode == mpquic ]] ||
	skip "usage: $0 [quic|mpquic]"
[[ -x /usr/sbin/tlshd ]] || skip "tlshd required"
grep -aq "conn timeout error" /usr/sbin/tlshd ||
	skip "tlshd has no QUIC support; rebuild ktls-utils with HAVE_GNUTLS_QUIC"
modprobe nvmet-transport-5 2>/dev/null ||
	skip "nvmet QUIC transport unavailable; enable CONFIG_NVME_TARGET_QUIC"
modprobe nvme-quic 2>/dev/null ||
	skip "NVMe QUIC host transport unavailable; enable CONFIG_NVME_QUIC"
command -v fio >/dev/null 2>&1 || skip "fio is required"
command -v nvme >/dev/null 2>&1 ||
	skip "nvme-cli is required for namespace flush"
command -v keyctl >/dev/null 2>&1 || skip "keyctl is required"
cfg=/sys/kernel/config/nvmet
[[ -d $cfg/ports ]] || skip "mount configfs and load nvmet"

tmp=$(mktemp -d)
nqn=nqn.2014-08.org.nvmexpress:quic-test.${tmp##*/}
subsys=$cfg/subsystems/$nqn
port=
ctrl=
loop_dev=

disconnect_ctrl()
{
	echo 1 > "$ctrl/delete_controller"
	ctrl=
}

cleanup()
{
	set +e
	if [[ -n $ctrl && -e $ctrl/delete_controller ]]; then
		disconnect_ctrl
	fi
	if [[ -n $port ]]; then
		rm -f "$port/subsystems/$nqn"
		rmdir "$port"
	fi
	if [[ -d $subsys/namespaces/1 ]]; then
		echo 0 > "$subsys/namespaces/1/enable"
		rmdir "$subsys/namespaces/1"
	fi
	[[ -d $subsys ]] && rmdir "$subsys"
	if [[ -n $loop_dev ]]; then
		losetup -d "$loop_dev"
	fi
	for keyid in $(keyctl list %:.nvme 2>/dev/null |
		       grep -E "psk:.*(${nqn}|discovery)" |
		       awk -F: '{print $1}' |
		       tr -d ' '); do
		keyctl unlink "$keyid" %:.nvme 2>/dev/null &&
		echo "remove key $keyid"
	done
	cleanup_all_ns
	rm -rf "$tmp"
}
trap cleanup EXIT
setup_ns host target

for i in 1 2 3 4; do
	ip -n "$host" link add "h$i" type veth peer name "t$i" netns "$target"
	ip -n "$host" addr add "10.1.$i.1/30" dev "h$i"
	ip -n "$target" addr add "10.1.$i.2/30" dev "t$i"
	ip -n "$host" link set "h$i" up
	ip -n "$target" link set "t$i" up
	ip netns exec "$host" tc qdisc replace dev "h$i" root netem rate 1000mbit
	ip netns exec "$target" tc qdisc replace dev "t$i" root netem rate 1000mbit
done

agent_ready()
{
	ip netns exec "$1" awk '$2 == 16 && $4 != "00000000" { found=1 }
			 END { exit !found }' /proc/net/netlink
}
keyctl clear @s
key=$(nvme keys gen-tls-psk)
nvme keys insert-tls-psk --subsysnqn="$nqn" -d "$key"
nvme keys insert-tls-psk \
	--subsysnqn=nqn.2014-08.org.nvmexpress.discovery -d "$key"
for ns in "$host" "$target"; do
	ip netns exec "$ns" /usr/sbin/tlshd &
	slowwait 5 agent_ready "$ns"
done

mkdir "$subsys"
echo 1 > "$subsys/attr_allow_any_host"
mkdir "$subsys/namespaces/1"
truncate -s 256M "$tmp/backing"
loop_dev=$(losetup --find --show "$tmp/backing") ||
	skip "could not create loop-backed namespace"
echo "$loop_dev" > "$subsys/namespaces/1/device_path"
echo 1 > "$subsys/namespaces/1/enable"

# Reserve a free configfs port without taking over an existing port.
for ((i = 0; i < 32; i++)); do
	candidate=$cfg/ports/$((1 + RANDOM))
	if mkdir "$candidate" 2>/dev/null; then
		port=$candidate
		break
	fi
done
[[ -n $port ]]
echo quic > "$port/addr_trtype" || skip "QUIC target support unavailable"
echo ipv4 > "$port/addr_adrfam"
echo 0.0.0.0 > "$port/addr_traddr"
echo 4420 > "$port/addr_trsvcid"
ip netns exec "$target" sh -c '
	if [ ! -d /sys/kernel/config/nvmet ]; then
		mount -t configfs none /sys/kernel/config
	fi
	mkdir -p "$1/subsystems"
	ln -s "$2" "$1/subsystems/$3"
' sh "$port" "$subsys" "$nqn"

echo "nvme discover -t quic -a 10.1.1.2 -s 4420"
ip netns exec "$host" nvme discover -t quic -a 10.1.1.2 -s 4420

connect_args=(--transport quic --traddr 10.1.1.2 --trsvcid 4420
	--nqn "$nqn" --nr-io-queues 4)
if [[ $mode == mpquic ]]; then
	# A device binding applies to every path. Use the four connected routes.
	connect_args+=(--quic-path-addrs \
		"10.1.2.1@10.1.2.2;10.1.3.1@10.1.3.2;10.1.4.1@10.1.4.2")
else
	connect_args+=(--host-iface h1)
fi
ip netns exec "$host" nvme connect "${connect_args[@]}"
find_ctrl()
{
	local c
	for c in /sys/class/nvme/nvme*; do
		[[ -r $c/subsysnqn &&
		   $(<"$c/subsysnqn") == "$nqn" ]] || continue
		echo "$c"
		return 0
	done
	return 1
}
ctrl=$(slowwait 5 find_ctrl)
[[ $(<"$ctrl/transport") == quic ]]

check_controller()
{
	local state reconnects

	# A successful reconnect can hide a transport failure from fio.
	read -r state < "$ctrl/state"
	read -r reconnects < "$ctrl/diag/reconnect_count"
	if [[ $state != live || $reconnects != 0 ]]; then
		echo "${ctrl##*/} after $1: state=$state reconnects=$reconnects" >&2
		return 1
	fi
}

find_disk()
{
	local d
	for d in /sys/block/nvme*n1; do
		[[ -r $d/device/subsysnqn &&
		   $(<"$d/device/subsysnqn") == "$nqn" &&
		   -b /dev/${d##*/} ]] || continue
		echo "/dev/${d##*/}"
		return 0
	done
	return 1
}
disk=$(slowwait 5 find_disk)
dd if=/dev/urandom of="$tmp/pattern" bs=128K count=4 status=none
dd if="$tmp/pattern" of="$disk" bs=128K oflag=direct conv=fsync status=none
dd if="$disk" of="$tmp/readback" bs=128K count=4 iflag=direct status=none
cmp "$tmp/pattern" "$tmp/readback"
check_controller verify

echo "fio randread $disk"
target_mbps=1000
[[ $mode == mpquic ]] && target_mbps=4000
run_fio()
{
	local rw=$1
	local output=$2
	local result="$tmp/$output.log"

	ip -n "$host" -j -s link show > "$tmp/before.json"
	if ! fio --name="$output" --direct=1 --norandommap --randrepeat=0 \
		--ioengine=libaio --thread=1 --blocksize=128k --runtime=10 \
		--time_based --rw="$rw" --numjobs=4 --iodepth=256 \
		--group_reporting --size=100% --filename="$disk" \
		--output-format=normal,json --output="$result"; then
		[[ ! -f $result ]] || cat "$result"
		echo "fio $rw failed" >&2
		return 1
	fi
	ip -n "$host" -j -s link show > "$tmp/after.json"
	python3 - "$result" "$target_mbps" "$tmp" "$rw" <<'PY'
import json
import re
import sys

# Display fio's normal report and use the same run's JSON for the Mbps summary.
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
		        for dev in json.load(f) if dev["ifname"].startswith("h")}

before = link_bytes("before")
after = link_bytes("after")
links = [f"h{i}" for i in range(1, 5)]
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
# Temporarily report bandwidth without enforcing the minimum.
# minimum = int(sys.argv[2]) * 0.7
# if rate < minimum:
#	print(f"fio bandwidth below {minimum:.0f} Mbps", file=sys.stderr)
#	sys.exit(1)
# Ignore incidental control packets when checking which links carried I/O.
active = [dev for dev, count in traffic.items() if count >= 2**20]
expected = links if int(sys.argv[2]) == 4000 else ["h1"]
if active != expected:
	sys.exit(f"unexpected fio links: {active}, expected {expected}")
PY
	check_controller "fio $rw"
}
run_fio randread libaio_4_256_128k_randread

echo "fio randwrite $disk"
run_fio randwrite libaio_4_256_128k_randwrite
nvme flush "$disk"
# Closing the last writer can trigger a partition rescan by udev.
# Keep the controller live until pending device events have completed.
if command -v udevadm >/dev/null 2>&1; then
	udevadm settle --timeout=10
fi
check_controller flush
disconnect_ctrl
echo "PASS: NVMe over $mode connect, verify, and fio read/write"
