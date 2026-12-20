# bpf-fun

Small eBPF tracing tools written with [bcc](https://github.com/iovisor/bcc) and Python, built for
learning. Each script is a single file: the kernel side is a C string at the top, the user side is
plain Python underneath, so you can read one end to end in a sitting and change it.

The background reading lives on a separate page:
[eBPF overview](https://hed0rah.github.io/linux/ebpf-overview.html).

## Requirements

- Linux with eBPF support and the headers for the running kernel (any distro kernel from the last few years).
- bcc and its Python bindings. On Debian and Ubuntu:

  ```sh
  sudo apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
  ```

  On Fedora: `sudo dnf install bcc bcc-tools python3-bcc kernel-devel`.
- root. Every script loads BPF programs, so run them with `sudo`.

Tested on Ubuntu 24.04, x86_64, kernel 7.0, bcc 0.29.1. Each script was run as root for 8 to 14
seconds against a small load (execs, file reads, DNS lookups, local TCP connects and a localhost
port sweep) and produced the expected output.

### Kernel 7.0 and older bcc

bcc compiles each program at load time against your kernel headers, so a bcc release that is older
than the kernel can fail to build programs that include `linux/fs.h` or `net/sock.h`:

```
include/linux/fs.h: error: static assertion failed due to requirement 'sizeof(struct filename) % 64 == 0'
include/linux/ns_common.h: error: no member named 'ns_id' in 'struct ns_common'
include/linux/bpf.h: error: use of undeclared identifier 'BPF_F_CPU'
```

Kernel 7.0 headers embed structs anonymously, which needs `-fms-extensions`, and its internal
`linux/bpf.h` needs newer uapi definitions than bcc 0.29 bundles. The scripts here that hit this pass:

```python
CFLAGS = ["-fms-extensions", "-D_LINUX_BPF_H"]
b = BPF(text=bpf_text, cflags=CFLAGS)
```

The second flag skips the in-kernel `linux/bpf.h`, which none of these programs use. The same
errors break some of the stock bcc tools on this combination (`execsnoop-bpfcc`,
`tcpconnect-bpfcc`, `tcpaccept-bpfcc`, `tcplife-bpfcc`, `capable-bpfcc`); the bpftrace versions
that ship alongside them (`execsnoop.bt`, `tcpconnect.bt` and so on) work.

## Learning path

Start with the two numbered scripts. `01_hello_execsnoop.py` is about 50 lines: one kprobe, one
perf buffer, one print. `02_syscall_counter.py` swaps the event stream for a map that the kernel
fills and Python reads once at the end, which is the other half of how most bcc tools work.

Then read the small tools, roughly in this order: `new_processes`, `tcp_connect`, `tcp_latency`
(pairs an entry and an exit), `dns_snoop` (reads user memory from a kernel probe), `slow_syscalls`,
`port_scan_detect` (a kprobe and a tracepoint feeding one event stream), `conn_map`, `file_watcher`.

The scopes come last. `io_scope`, `mem_scope` and `net_scope` are 450 to 680 lines each and combine
several probes, in-kernel filtering and a refreshing dashboard.

`xdp_drop_list.py` is the one script that changes what the kernel does instead of watching it. It
attaches to a network interface and drops packets from listed sources. Its docstring sets up a
veth pair in a throwaway network namespace to run it against; it refuses a physical NIC unless
you pass `--allow-physical`.

## Tools

| Script | Question it answers | Example |
|---|---|---|
| `01_hello_execsnoop.py` | What is being executed right now, and by which parent? | `sudo python3 01_hello_execsnoop.py` |
| `02_syscall_counter.py` | Which processes make the most syscalls over 5 seconds? | `sudo python3 02_syscall_counter.py` |
| `new_processes.py` | Which processes start, with their full command line, including ones too short-lived for `ps`? | `sudo python3 new_processes.py --failed` |
| `tcp_connect.py` | Which process opened an outbound TCP connection, and to where? | `sudo python3 tcp_connect.py curl` |
| `tcp_latency.py` | How long does each outbound TCP handshake take? | `sudo python3 tcp_latency.py --port 5432 --ms 5` |
| `dns_snoop.py` | Which process is resolving which name? | `sudo python3 dns_snoop.py` |
| `port_scan_detect.py` | Is one source hitting many local ports, open or closed? | `sudo python3 port_scan_detect.py --threshold 10 --window 30` |
| `slow_syscalls.py` | Which syscalls block for longer than a threshold? | `sudo python3 slow_syscalls.py --ms 50 python3` |
| `conn_map.py` | Which processes talk to which endpoints, and how many bytes each way? | `sudo python3 conn_map.py --interval 10` |
| `file_watcher.py` | Which files are being opened, read and written, and by whom? | `sudo python3 file_watcher.py --path /var/log --quiet` |
| `io_scope.py` | Same question as file_watcher, as a dashboard with ignore lists and sorting. | `sudo python3 io_scope.py --quiet --summary 10` |
| `mem_scope.py` | Which processes map memory, grow the heap and take page faults? | `sudo python3 mem_scope.py --sort growth --top 10` |
| `net_scope.py` | Per process and destination: bytes, connection count and handshake latency. | `sudo python3 net_scope.py --comm java --sort lat` |
| `xdp_drop_list.py` | What does dropping a packet at XDP, before the kernel builds an sk_buff, look like? Run it on a veth pair, not your real NIC. | `sudo python3 xdp_drop_list.py xdp0 --drop 192.0.2.2` |
| `file_walker.py` | Not a tracer. Reads files slowly so `file_watcher` and `io_scope` have something to show. | `python3 file_walker.py /etc` |

Scripts with options take `-h`. Sample output, trimmed (addresses replaced with documentation ranges):

```
$ sudo python3 tcp_connect.py
PID      COMM             UID    SOURCE                 DESTINATION
454409   curl             1000   192.0.2.10             192.0.2.80:443

$ sudo python3 dns_snoop.py
PID      COMM             DNS SERVER         QUERY
431445   getent           127.0.0.53         example.com

$ sudo python3 tcp_latency.py
TIME       PID      COMM                LATENCY  DESTINATION              SERVICE
12:01:29   424269   curl                   51μs  192.0.2.80:443           https

$ sudo python3 slow_syscalls.py
TIME       PID      COMM                LATENCY  SYSCALL
12:07:26   459671   python3              47.3ms  poll                 *

$ sudo python3 port_scan_detect.py
TIME       SOURCE IP          LOCAL PORT   STATUS
12:03:04   192.0.2.66         22           (1/5 unique ports)
12:03:04   192.0.2.66         23           (2/5 unique ports)
...
12:03:04   192.0.2.66         -            SCAN DETECTED: 5 ports: [21, 22, 23, 25, 80]
```

### Known limits

- `file_watcher` and `io_scope` attribute a read or write to the last file that process opened,
  so I/O on pipes, sockets and files opened before tracing started shows no filename.
- `slow_syscalls` names syscalls from bcc's built-in table; numbers newer than that table print as
  `[unknown: N]` (on bcc 0.29, `441` is `epoll_pwait2`).
- `net_scope` counts a connection in CONNS only while it is open, so short-lived connections show
  a latency but 0 connections.
- The TCP tools trace IPv4 only.
