#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise NVMe over QUIC with the QUIC selftest handshake agent.

source "$(dirname "$0")/../lib.sh"
set -e

skip()
{
	echo "SKIP: $*"
	exit "$ksft_skip"
}

[[ $EUID == 0 ]] || skip "root required"
script_dir=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
helper="$script_dir/quic_test"
[[ -x $helper ]] || helper="$net_dir/quic_test"
[[ -x $helper ]] || skip "build quic_test first"
modprobe nvmet-transport-5 2>/dev/null ||
	skip "nvmet QUIC transport unavailable; enable CONFIG_NVME_TARGET_QUIC"
modprobe nvme-quic 2>/dev/null ||
	skip "NVMe QUIC host transport unavailable; enable CONFIG_NVME_QUIC"
command -v fio >/dev/null 2>&1 || skip "fio is required"
command -v nvme >/dev/null 2>&1 ||
	skip "nvme-cli is required for namespace flush"
cfg=/sys/kernel/config/nvmet
[[ -d $cfg/ports ]] || skip "mount configfs and load nvmet"

tmp=$(mktemp -d)
nqn=nqn.2014-08.org.nvmexpress:quic-test.${tmp##*/}
subsys=$cfg/subsystems/$nqn
port=
ctrl=
loop_dev=

cleanup()
{
	set +e
	if [[ -n $ctrl && -e $ctrl/delete_controller ]]; then
		echo 1 > "$ctrl/delete_controller"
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
	cleanup_all_ns
	rm -rf "$tmp"
}
trap cleanup EXIT
setup_ns host target

ip -n "$host" link add h0 type veth peer name t0 netns "$target"
ip -n "$host" addr add 192.0.2.1/30 dev h0
ip -n "$target" addr add 192.0.2.2/30 dev t0
ip -n "$host" link set h0 up
ip -n "$target" link set t0 up

# Each agent sees only the handshake requests in its test namespace.
handshake_requests=16
agent_ready()
{
	awk -v pid="$1" '$2 == 16 && $3 == pid && $4 != "00000000" { found=1 }
			 END { exit !found }' "/proc/$1/net/netlink"
}
for ns in "$host" "$target"; do
	ip netns exec "$ns" "$helper" tlshd "$handshake_requests" nvme-quic &
	slowwait 5 agent_ready "$!"
done

mkdir "$subsys"
echo 1 > "$subsys/attr_allow_any_host"
mkdir "$subsys/namespaces/1"
truncate -s 8M "$tmp/backing"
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
echo 192.0.2.2 > "$port/addr_traddr"
echo 4420 > "$port/addr_trsvcid"
ip netns exec "$target" sh -c '
	if [ ! -d /sys/kernel/config/nvmet ]; then
		mount -t configfs none /sys/kernel/config
	fi
	mkdir -p "$1/subsystems"
	ln -s "$2" "$1/subsystems/$3"
' sh "$port" "$subsys" "$nqn"

echo "nvme discover -t quic -a 192.0.2.2 -s 4420"
ip netns exec "$host" nvme discover -t quic -a 192.0.2.2 -s 4420

opts="transport=quic,traddr=192.0.2.2,trsvcid=4420,nqn=$nqn,nr_io_queues=1"
ip netns exec "$host" sh -c 'printf "%s" "$1" > /dev/nvme-fabrics' sh "$opts"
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

echo "fio randread $disk"
fio --name=global --direct=1 --norandommap --randrepeat=0 \
	--ioengine=libaio --thread=1 --blocksize=128k --runtime=10 \
	--time_based --rw=randread --numjobs=4 --iodepth=256 \
	--group_reporting --size=100% --name=libaio_4_256_128k_randread \
	--filename="$disk"

echo "fio randwrite $disk"
fio --name=global --direct=1 --norandommap --randrepeat=0 \
	--ioengine=libaio --thread=1 --blocksize=128k --runtime=10 \
	--time_based --rw=randwrite --numjobs=4 --iodepth=256 \
	--group_reporting --size=100% --name=libaio_4_256_128k_randwrite \
	--filename="$disk"
nvme flush "$disk"
echo "PASS: NVMe over QUIC connect, verify, and fio read/write"
