# eBPF PID Network Tracker

A production-grade, real-time networking tracking tool built using **eBPF (Extended Berkeley Packet Filter)** and the **BPF Compiler Collection (BCC)**. 

This tool targets a specific Process ID (PID) and lists all active IPv4/IPv6, TCP, and UDP connection endpoints (both local and remote IPs and ports) that the process is communicating with.

---

## Features

1. **Full Protocol Support:** Tracks both connection-oriented TCP (connection requests and acceptances) and connectionless/connected UDP.
2. **Dual Address Families:** Full support for IPv4 and IPv6 translations.
3. **Dual-Mode Discovery:**
   - **Snapshot Mode:** Reads `/proc/<PID>/fd` and `/proc/net/` at startup to instantly capture already established sockets.
   - **eBPF Tracing Mode:** Attaches high-performance probes into the Linux kernel to dynamically capture new connection and read/write events.
4. **Zero Overhead Filtering:** Uses eBPF kernel-space filtering to discard events from other processes immediately in the kernel, ensuring negligible CPU/memory overhead.
5. **Advanced CLI Controls:** Filter for unique connections to reduce console spam, or output raw JSON for integration with metrics systems (e.g., Prometheus, Grafana, ELK).

---

## Architecture Diagram

```mermaid
graph TD
    UserSpace["User Space (Python script)"]
    KernelSpace["Kernel Space (eBPF C Code)"]
    
    UserSpace -- "1. Compiles & Loads C Probes" --> KernelSpace
    UserSpace -- "2. Scans open sockets at boot" --> ProcNet["/proc/<PID>/fd/ & /proc/net/"]
    
    NetEvents["Kernel Net Activity (TCP/UDP syscalls)"] --> KernelSpace
    
    KernelSpace -- "3. Filters by PID in Kernel" --> Filter{"PID == Target?"}
    Filter -- "Yes" --> PerfBuffer["Perf Ring Buffer"]
    Filter -- "No (Discard)" --> Discard["0 Overhead"]
    
    PerfBuffer -- "4. Streams events in real-time" --> UserSpace
    UserSpace -- "5. Formats & prints unique connections" --> Console["Terminal Output"]
```

---

## Installation & Prerequisites

Since eBPF runs directly inside the Linux kernel, **you must run this tool on a Linux machine or virtual machine (VM)** with a kernel version newer than 4.15 and kernel headers installed.

### 1. Ubuntu / Debian
```bash
sudo apt-get update
# Install BCC, Python BCC bindings, and the kernel headers matching your kernel
sudo apt-get install -y bpfcc-tools linux-headers-$(uname -r) python3-bpfcc
```

### 2. Fedora
```bash
sudo dnf install -y bcc-tools kernel-devel python3-bcc
```

### 3. Arch Linux
```bash
sudo pacman -S bcc bcc-tools python-bcc linux-headers
```

### 4. Running inside a VM on macOS
If you are developing on a macOS machine, you can run a quick Linux VM using **Multipass** or **Colima** (lima):
```bash
# Example with Multipass:
multipass launch --name ebpf-dev-vm --cpus 2 --memory 4G
multipass mount /Users/vinit/Documents/ebpf ebpf-dev-vm:/mnt/ebpf
multipass shell ebpf-dev-vm
# Inside VM, navigate to /mnt/ebpf, install dependencies, and run!
```

---

## Usage

The tracker must be executed with root permissions (`sudo`) to load the eBPF program into the kernel.

### Command Syntax
```bash
sudo python3 ebpf_net_tracker.py -p <PID> [options]
```

### Core CLI Options
| Flag | Long Flag | Description |
|------|-----------|-------------|
| `-p` | `--pid` | **[Required]** The Process ID of the application to track. |
| `-s` | `--no-snapshot` | Disable scanning `/proc` at startup (only captures dynamic events from then on). |
| `-u` | `--unique` | De-duplicate connection logging. Only prints unique socket endpoints once. |
| `-j` | `--json` | Output events in structured JSON format (suitable for piping). |

---

## Examples

### 1. Standard Real-Time Logging
Tracks connections from PID `14321`. Prints pre-existing sockets followed by dynamic TCP/UDP transactions:
```bash
sudo python3 ebpf_net_tracker.py -p 14321
```

**Output Example:**
```text
================================================================================
  eBPF NETWORK TRACKER FOR PID: 14321
  Process Name: python3
================================================================================

[+] Taking snapshot of pre-existing open sockets from /proc...
PROTO  LOCAL IP:PORT                                 REMOTE IP:PORT                                 STATE       
--------------------------------------------------------------------------------------------------------------
TCP    192.168.1.15:43882                            142.250.190.46:443                             ESTABLISHED 

[+] Compiling and loading eBPF program... (Requires root/sudo)
[+] eBPF program loaded successfully!
[+] Listening for real-time network activity... (Ctrl-C to stop)

EVENT        PROTO  LOCAL IP:PORT                                 REMOTE IP:PORT                                
--------------------------------------------------------------------------------------------------------------
TCP_CONN     TCP    192.168.1.15:43886                            142.250.190.46:443                            
UDP_SEND     UDP    192.168.1.15:58291                            8.8.8.8:53                                    
UDP_RECV     UDP    192.168.1.15:58291                            8.8.8.8:53                                    
```

### 2. Stream Unique Network Endpoints
Filters out duplicates so each distinct address and port is only printed once. Extremely clean for long-running processes:
```bash
sudo python3 ebpf_net_tracker.py -p 14321 -u
```

### 3. Piping JSON Output to `jq`
Ideal for programmatic filtering or logging:
```bash
sudo python3 ebpf_net_tracker.py -p 14321 -j | jq '.'
```
**JSON Output Example:**
```json
{
  "type": "TCP_CONN",
  "proto": "TCP",
  "local_ip": "192.168.1.15",
  "local_port": 43886,
  "remote_ip": "142.250.190.46",
  "remote_port": 443,
  "comm": "curl"
}
```

---

## Technical Internals

### Kernel Hooking Points
To guarantee that we capture both connection startups and active data transfer for both TCP and UDP protocols, this tool attaches **kprobes** and **kretprobes** to critical kernel locations:

1. **TCP Connection Initiations (`tcp_v4_connect` / `tcp_v6_connect`):** Hooked on entry and return. Stashes the socket in a thread-specific BPF hash map, validating if the connection is successful when returning `0`.
2. **TCP Incoming Acceptances (`inet_csk_accept`):** Hooked on return to extract the newly established client socket from the return register.
3. **TCP Data Transfer (`tcp_sendmsg` / `tcp_recvmsg`):** Hooked to capture active connections that might have already been established before tracking started.
4. **UDP Communication (`udp_sendmsg` / `udp_recvmsg`):** Traces UDP traffic. Extracts destinations directly from the socket structure (for connected UDP) or dynamically evaluates `struct sockaddr` inside `struct msghdr` (for connectionless UDP).
