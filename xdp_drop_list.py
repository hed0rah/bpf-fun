#!/usr/bin/env python3
"""XDP drop list: drop IPv4 packets from listed sources, count the rest.

Attaches an XDP program to one interface. Packets whose IPv4 source is in the
drop list get XDP_DROP before the kernel allocates an sk_buff, so tcpdump,
netfilter and sockets on that interface never see them. Everything else gets
XDP_PASS. Prints pass/drop totals and per-source drop counts every second.

Try it on a veth pair in a network namespace, never on the NIC you are
logged in through:

    sudo ip netns add xdplab
    sudo ip link add xdp0 type veth peer name xdp1 netns xdplab
    sudo ip addr add 192.0.2.1/24 dev xdp0 && sudo ip link set xdp0 up
    sudo ip -n xdplab addr add 192.0.2.2/24 dev xdp1
    sudo ip -n xdplab link set xdp1 up

    sudo python3 xdp_drop_list.py xdp0 --drop 192.0.2.2
    sudo ip netns exec xdplab ping -c 3 192.0.2.1     # times out while attached

    sudo ip netns del xdplab                          # removes both veth ends

Usage:
    sudo python3 xdp_drop_list.py IFACE [--drop IP ...] [--native]
"""

import argparse
import ctypes as ct
import os
import socket
import struct
import time
from bcc import BPF

parser = argparse.ArgumentParser()
parser.add_argument("iface", help="interface to attach to (ingress only)")
parser.add_argument("--drop", nargs="*", default=[], metavar="IP",
                    help="IPv4 source addresses to drop")
parser.add_argument("--native", action="store_true",
                    help="driver mode instead of generic (needs driver support)")
parser.add_argument("--allow-physical", action="store_true",
                    help="allow attaching to a physical NIC")
args = parser.parse_args()

# a physical NIC has a backing device; veth, bridges and loopback do not
if os.path.exists(f"/sys/class/net/{args.iface}/device") and not args.allow_physical:
    parser.error(f"{args.iface} is a physical NIC; a bad drop list can cut you off. "
                 "Use a veth pair (see the docstring) or pass --allow-physical.")

bpf_text = r"""
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>

BPF_HASH(drop_list, u32, u8);          // IPv4 source (network order) -> 1
BPF_HASH(dropped, u32, u64);           // IPv4 source -> packets dropped
BPF_PERCPU_ARRAY(verdicts, u64, 2);    // 0 = passed, 1 = dropped

static __always_inline int count(int idx) {
    u64 *v = verdicts.lookup(&idx);
    if (v)
        (*v)++;
    return idx ? XDP_DROP : XDP_PASS;
}

int xdp_drop_list(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // every read from the packet must be bounds-checked first, or the
    // verifier rejects the program
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return count(0);
    if (eth->h_proto != htons(ETH_P_IP))
        return count(0);

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return count(0);

    u32 saddr = ip->saddr;
    if (drop_list.lookup(&saddr) == 0)
        return count(0);

    dropped.atomic_increment(saddr);
    return count(1);
}
"""

b = BPF(text=bpf_text)
fn = b.load_func("xdp_drop_list", BPF.XDP)
flags = BPF.XDP_FLAGS_DRV_MODE if args.native else BPF.XDP_FLAGS_SKB_MODE

def ip_key(addr):
    return struct.unpack("I", socket.inet_aton(addr))[0]

def ip_str(key):
    return socket.inet_ntoa(struct.pack("I", key))

drop_list = b["drop_list"]
for addr in args.drop:
    drop_list[ct.c_uint32(ip_key(addr))] = ct.c_uint8(1)

b.attach_xdp(args.iface, fn, flags)
mode = "native" if args.native else "generic"
print(f"XDP attached to {args.iface} ({mode} mode), dropping: "
      f"{', '.join(args.drop) or 'nothing'}. Ctrl-C to detach.\n")
print(f"{'TIME':<10} {'PASSED':>10} {'DROPPED':>10}  BY SOURCE")

verdicts = b["verdicts"]
dropped = b["dropped"]
try:
    while True:
        time.sleep(1)
        passed = sum(verdicts[ct.c_int(0)])
        drops = sum(verdicts[ct.c_int(1)])
        by_src = ", ".join(f"{ip_str(k.value)}={v.value}" for k, v in dropped.items())
        print(f"{time.strftime('%H:%M:%S'):<10} {passed:>10} {drops:>10}  {by_src}")
except KeyboardInterrupt:
    pass
finally:
    b.remove_xdp(args.iface, flags)
    print("\nXDP detached.")
