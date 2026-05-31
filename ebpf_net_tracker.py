#!/usr/bin/env python3
"""
eBPF PID Network Tracker
------------------------
A high-performance, real-time tool that traces all IP addresses and ports
communicated with by a specific Process ID (PID) using BCC eBPF.

Supports both IPv4 and IPv6, TCP and UDP, inbound and outbound.
Includes a startup connection snapshot from /proc for completeness.

Usage:
    sudo python3 ebpf_net_tracker.py -p <PID> [options]
"""

import os
import sys
import time
import argparse
import socket
import struct
import json

# Try to import BCC. If not installed, print a helpful error message.
try:
    from bcc import BPF
except ImportError:
    print("Error: BCC (BPF Compiler Collection) is not installed on this system.", file=sys.stderr)
    print("Please install it using your distribution's package manager.", file=sys.stderr)
    print("Example (Ubuntu/Debian):", file=sys.stderr)
    print("  sudo apt-get install bpfcc-tools linux-headers-$(uname -r)", file=sys.stderr)
    sys.exit(1)

# eBPF C program string
EBPF_PROGRAM = """
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <bcc/proto.h>

// Event types
#define TYPE_TCP_CONNECT 1
#define TYPE_TCP_ACCEPT  2
#define TYPE_UDP_SEND    3
#define TYPE_UDP_RECV    4

struct event_t {
    u32 pid;
    u32 type;
    u32 family;
    u32 saddr[4];   // Local IP (unifies IPv4 and IPv6)
    u32 daddr[4];   // Remote IP (unifies IPv4 and IPv6)
    u16 sport;      // Local port (host byte order)
    u16 dport;      // Remote port (host byte order)
    char task[16];  // Process name
};

BPF_PERF_OUTPUT(events);

// Helper function to submit socket events for TCP
static inline void submit_event(struct pt_regs *ctx, struct sock *sk, u32 type) {
    struct event_t data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    data.type = type;
    bpf_get_current_comm(&data.task, sizeof(data.task));

    u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    data.family = family;

    u16 sport = 0;
    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);
    data.sport = sport;

    // Read remote port and convert to host byte order
    u16 dport = 0;
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
    data.dport = bpf_ntohs(dport);

    if (family == AF_INET) {
        bpf_probe_read_kernel(&data.saddr[0], sizeof(data.saddr[0]), &sk->__sk_common.skc_rcv_saddr);
        bpf_probe_read_kernel(&data.daddr[0], sizeof(data.daddr[0]), &sk->__sk_common.skc_daddr);
        events.perf_submit(ctx, &data, sizeof(data));
    } else if (family == AF_INET6) {
        bpf_probe_read_kernel(&data.saddr, sizeof(data.saddr), &sk->__sk_common.skc_v6_rcv_saddr);
        bpf_probe_read_kernel(&data.daddr, sizeof(data.daddr), &sk->__sk_common.skc_v6_daddr);
        events.perf_submit(ctx, &data, sizeof(data));
    }
}

// Helper function to submit socket events for UDP
static inline void submit_udp_event(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, u32 type) {
    struct event_t data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    data.type = type;
    bpf_get_current_comm(&data.task, sizeof(data.task));

    u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    data.family = family;

    u16 sport = 0;
    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);
    data.sport = sport;

    // Check if we have msg_name (destination sockaddr for connectionless UDP)
    struct sockaddr *addr = NULL;
    bpf_probe_read_kernel(&addr, sizeof(addr), &msg->msg_name);

    if (addr != NULL) {
        u16 sa_family = 0;
        bpf_probe_read_kernel(&sa_family, sizeof(sa_family), &addr->sa_family);

        if (sa_family == AF_INET) {
            struct sockaddr_in sin;
            bpf_probe_read_kernel(&sin, sizeof(sin), addr);
            data.daddr[0] = sin.sin_addr.s_addr;
            data.dport = bpf_ntohs(sin.sin_port);

            // Local IP from socket
            bpf_probe_read_kernel(&data.saddr[0], sizeof(data.saddr[0]), &sk->__sk_common.skc_rcv_saddr);
            events.perf_submit(ctx, &data, sizeof(data));
        } else if (sa_family == AF_INET6) {
            struct sockaddr_in6 sin6;
            bpf_probe_read_kernel(&sin6, sizeof(sin6), addr);
            bpf_probe_read_kernel(&data.daddr, sizeof(data.daddr), &sin6.sin6_addr);
            data.dport = bpf_ntohs(sin6.sin6_port);

            // Local IP from socket
            bpf_probe_read_kernel(&data.saddr, sizeof(data.saddr), &sk->__sk_common.skc_v6_rcv_saddr);
            events.perf_submit(ctx, &data, sizeof(data));
        }
    } else {
        // Fallback: get destination from socket (connected UDP)
        u16 dport = 0;
        bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
        data.dport = bpf_ntohs(dport);

        if (family == AF_INET) {
            bpf_probe_read_kernel(&data.saddr[0], sizeof(data.saddr[0]), &sk->__sk_common.skc_rcv_saddr);
            bpf_probe_read_kernel(&data.daddr[0], sizeof(data.daddr[0]), &sk->__sk_common.skc_daddr);
            events.perf_submit(ctx, &data, sizeof(data));
        } else if (family == AF_INET6) {
            bpf_probe_read_kernel(&data.saddr, sizeof(data.saddr), &sk->__sk_common.skc_v6_rcv_saddr);
            bpf_probe_read_kernel(&data.daddr, sizeof(data.daddr), &sk->__sk_common.skc_v6_daddr);
            events.perf_submit(ctx, &data, sizeof(data));
        }
    }
}

/* --- KPROBES & KRETPROBES --- */

// TCP Connect (Outgoing)
BPF_HASH(tcp_connect_sock, u64, struct sock *);

int kprobe__tcp_v4_connect(struct pt_regs *ctx, struct sock *sk) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    if (pid != FILTER_PID) return 0;

    tcp_connect_sock.update(&pid_tgid, &sk);
    return 0;
}

int kretprobe__tcp_v4_connect(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    int ret = PT_REGS_RC(ctx);
    struct sock **skpp = tcp_connect_sock.lookup(&pid_tgid);
    if (skpp == 0) return 0;
    
    if (ret == 0) {
        struct sock *sk = *skpp;
        submit_event(ctx, sk, TYPE_TCP_CONNECT);
    }
    
    tcp_connect_sock.delete(&pid_tgid);
    return 0;
}

int kprobe__tcp_v6_connect(struct pt_regs *ctx, struct sock *sk) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    if (pid != FILTER_PID) return 0;

    tcp_connect_sock.update(&pid_tgid, &sk);
    return 0;
}

int kretprobe__tcp_v6_connect(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    int ret = PT_REGS_RC(ctx);
    struct sock **skpp = tcp_connect_sock.lookup(&pid_tgid);
    if (skpp == 0) return 0;
    
    if (ret == 0) {
        struct sock *sk = *skpp;
        submit_event(ctx, sk, TYPE_TCP_CONNECT);
    }
    
    tcp_connect_sock.delete(&pid_tgid);
    return 0;
}

// TCP Accept (Incoming)
int kretprobe__inet_csk_accept(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    if (pid != FILTER_PID) return 0;

    struct sock *newsk = (struct sock *)PT_REGS_RC(ctx);
    if (newsk == NULL) return 0;

    submit_event(ctx, newsk, TYPE_TCP_ACCEPT);
    return 0;
}

// TCP Send/Receive (Active Data Transfer)
int kprobe__tcp_sendmsg(struct pt_regs *ctx, struct sock *sk) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    if (pid != FILTER_PID) return 0;

    submit_event(ctx, sk, TYPE_TCP_CONNECT); // Treated as connection activity
    return 0;
}

int kprobe__tcp_recvmsg(struct pt_regs *ctx, struct sock *sk) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    if (pid != FILTER_PID) return 0;

    submit_event(ctx, sk, TYPE_TCP_CONNECT); // Treated as connection activity
    return 0;
}

// UDP Sendmsg (Outgoing)
int kprobe__udp_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t len) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    if (pid != FILTER_PID) return 0;

    submit_udp_event(ctx, sk, msg, TYPE_UDP_SEND);
    return 0;
}

// UDP Recvmsg (Incoming)
struct udp_recv_args_t {
    struct sock *sk;
    struct msghdr *msg;
};
BPF_HASH(udp_recv_args, u64, struct udp_recv_args_t);

int kprobe__udp_recvmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    if (pid != FILTER_PID) return 0;

    struct udp_recv_args_t args = {};
    args.sk = sk;
    args.msg = msg;
    udp_recv_args.update(&pid_tgid, &args);
    return 0;
}

int kretprobe__udp_recvmsg(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct udp_recv_args_t *args = udp_recv_args.lookup(&pid_tgid);
    if (args == 0) return 0;

    int ret = PT_REGS_RC(ctx);
    if (ret >= 0) {
        submit_udp_event(ctx, args->sk, args->msg, TYPE_UDP_RECV);
    }

    udp_recv_args.delete(&pid_tgid);
    return 0;
}
"""

def parse_ipv4(ip_u32):
    """Parse IPv4 address integer from BPF to string."""
    return socket.inet_ntop(socket.AF_INET, struct.pack("<I", ip_u32))

def parse_ipv6(ip_array):
    """Reconstruct raw IPv6 bytes from BPF u32[4] and parse to string."""
    # Pack each 32-bit integer as native endian to reconstruct the raw memory buffer
    raw_bytes = b"".join(struct.pack("I", val) for val in ip_array)
    return socket.inet_ntop(socket.AF_INET6, raw_bytes)

def parse_proc_ipv4(hex_addr):
    """Parse little-endian hex string from /proc to IPv4 string and port."""
    parts = hex_addr.split(':')
    ip_hex = parts[0]
    port = int(parts[1], 16)
    ip_bytes = bytes.fromhex(ip_hex)
    # /proc stores IP in little-endian hex
    ip = ".".join(str(b) for b in reversed(ip_bytes))
    return ip, port

def parse_proc_ipv6(hex_addr):
    """Parse segmented hex string from /proc to IPv6 string and port."""
    parts = hex_addr.split(':')
    ip_hex = parts[0]
    port = int(parts[1], 16)
    
    ip_bytes = bytearray()
    for i in range(0, 32, 8):
        dword = ip_hex[i:i+8]
        # Reverse each 32-bit dword due to host-endian printing in /proc
        dword_bytes = bytes.fromhex(dword)[::-1]
        ip_bytes.extend(dword_bytes)
        
    return socket.inet_ntop(socket.AF_INET6, bytes(ip_bytes)), port

def parse_proc_addr(hex_str, family):
    if family == socket.AF_INET:
        return parse_proc_ipv4(hex_str)
    return parse_proc_ipv6(hex_str)

def get_pid_socket_inodes(pid):
    """Retrieve all socket inodes open by a process ID."""
    inodes = set()
    fd_dir = f"/proc/{pid}/fd"
    if not os.path.exists(fd_dir):
        return inodes
    try:
        for fd in os.listdir(fd_dir):
            try:
                link = os.readlink(os.path.join(fd_dir, fd))
                if link.startswith("socket:["):
                    inode = link[8:-1]
                    inodes.add(inode)
            except OSError:
                continue
    except OSError:
        pass
    return inodes

def get_existing_connections(pid):
    """Scan /proc to get all currently open connections of the PID."""
    inodes = get_pid_socket_inodes(pid)
    if not inodes:
        return []
    
    connections = []
    proc_files = [
        ("/proc/net/tcp", "TCP", socket.AF_INET),
        ("/proc/net/tcp6", "TCP", socket.AF_INET6),
        ("/proc/net/udp", "UDP", socket.AF_INET),
        ("/proc/net/udp6", "UDP", socket.AF_INET6)
    ]
    
    for path, proto, family in proc_files:
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r") as f:
                next(f) # Skip header
                for line in f:
                    parts = line.strip().split()
                    if len(parts) < 10:
                        continue
                    inode = parts[9]
                    if inode in inodes:
                        local_ip, local_port = parse_proc_addr(parts[1], family)
                        remote_ip, remote_port = parse_proc_addr(parts[2], family)
                        
                        # Exclude listening / unbound sockets from the remote lists
                        if remote_ip in ("0.0.0.0", "::") and remote_port == 0:
                            state = "LISTENING"
                        else:
                            state = "ESTABLISHED" if proto == "TCP" else "ACTIVE"
                            
                        connections.append({
                            "proto": proto,
                            "local_ip": local_ip,
                            "local_port": local_port,
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                            "state": state,
                            "type": "SNAPSHOT"
                        })
        except Exception:
            pass
            
    return connections

def main():
    parser = argparse.ArgumentParser(
        description="eBPF tool to track all IPs/ports a PID communicates with.",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("-p", "--pid", type=int, required=True, help="Target process ID to track")
    parser.add_argument("-s", "--no-snapshot", action="store_true", help="Disable the initial open socket snapshot from /proc")
    parser.add_argument("-j", "--json", action="store_true", help="Output logs in raw JSON format")
    parser.add_argument("-u", "--unique", action="store_true", help="Only log distinct connections (de-duplicate output)")
    args = parser.parse_args()

    # Verify PID exists
    if not os.path.exists(f"/proc/{args.pid}"):
        print(f"Error: Process with PID {args.pid} does not exist.", file=sys.stderr)
        sys.exit(1)

    # 1. Print Startup Banner
    if not args.json:
        print("=" * 80)
        print(f"  eBPF NETWORK TRACKER FOR PID: {args.pid}")
        try:
            with open(f"/proc/{args.pid}/comm", "r") as f:
                comm = f.read().strip()
                print(f"  Process Name: {comm}")
        except Exception:
            pass
        print("=" * 80)

    # Cache for unique connections
    seen_connections = set()

    # 2. Existing Connections Snapshot (from /proc)
    if not args.no_snapshot:
        if not args.json:
            print("\n[+] Taking snapshot of pre-existing open sockets from /proc...")
        
        snapshot = get_existing_connections(args.pid)
        
        if snapshot:
            if args.json:
                for conn in snapshot:
                    print(json.dumps(conn))
            else:
                print(f"{'PROTO':<6} {'LOCAL IP:PORT':<45} {'REMOTE IP:PORT':<45} {'STATE':<12}")
                print("-" * 110)
                for conn in snapshot:
                    l_addr = f"{conn['local_ip']}:{conn['local_port']}"
                    r_addr = f"{conn['remote_ip']}:{conn['remote_port']}"
                    print(f"{conn['proto']:<6} {l_addr:<45} {r_addr:<45} {conn['state']:<12}")
                    
                    # Update unique cache
                    seen_connections.add((conn['proto'], conn['local_ip'], conn['local_port'], conn['remote_ip'], conn['remote_port']))
        else:
            if not args.json:
                print("[-] No pre-existing active network sockets found.")
                
    # 3. Setup and Compile eBPF Program
    if not args.json:
        print("\n[+] Compiling and loading eBPF program... (Requires root/sudo)")
    
    # Replace the FILTER_PID placeholder with the target PID
    bpf_code = EBPF_PROGRAM.replace("FILTER_PID", str(args.pid))
    
    try:
        b = BPF(text=bpf_code)
    except Exception as e:
        print(f"Compilation Failed: {e}", file=sys.stderr)
        print("Please ensure you are running as root and have proper kernel headers installed.", file=sys.stderr)
        sys.exit(1)

    if not args.json:
        print("[+] eBPF program loaded successfully!")
        print("[+] Listening for real-time network activity... (Ctrl-C to stop)\n")
        print(f"{'EVENT':<12} {'PROTO':<6} {'LOCAL IP:PORT':<45} {'REMOTE IP:PORT':<45}")
        print("-" * 110)

    # Event translation tables
    event_types = {
        1: ("TCP_CONN", "TCP"),
        2: ("TCP_ACPT", "TCP"),
        3: ("UDP_SEND", "UDP"),
        4: ("UDP_RECV", "UDP")
    }

    # 4. Define Perf Buffer Callback
    def process_event(cpu, data, size):
        event = b["events"].event(data)
        
        # Determine family and parse IPs
        if event.family == socket.AF_INET:
            local_ip = parse_ipv4(event.saddr[0])
            remote_ip = parse_ipv4(event.daddr[0])
        elif event.family == socket.AF_INET6:
            local_ip = parse_ipv6(event.saddr)
            remote_ip = parse_ipv6(event.daddr)
        else:
            return  # Unknown address family

        local_port = event.sport
        remote_port = event.dport
        
        evt_name, proto = event_types.get(event.type, ("UNKNOWN", "UNKNOWN"))
        
        # De-duplicate if requested
        conn_tuple = (proto, local_ip, local_port, remote_ip, remote_port)
        if args.unique and conn_tuple in seen_connections:
            return
        seen_connections.add(conn_tuple)

        if args.json:
            log_data = {
                "type": evt_name,
                "proto": proto,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "comm": event.task.decode('utf-8', 'ignore')
            }
            print(json.dumps(log_data), flush=True)
        else:
            l_addr = f"{local_ip}:{local_port}"
            r_addr = f"{remote_ip}:{remote_port}"
            print(f"{evt_name:<12} {proto:<6} {l_addr:<45} {r_addr:<45}", flush=True)

    # 5. Start Polling the Perf Ring Buffer
    b["events"].open_perf_buffer(process_event)
    
    try:
        while True:
            b.perf_buffer_poll()
    except KeyboardInterrupt:
        if not args.json:
            print("\n[+] Exiting. Total unique connections tracked:", len(seen_connections))
        sys.exit(0)

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Error: This script must be run as root (sudo).", file=sys.stderr)
        sys.exit(1)
    main()
