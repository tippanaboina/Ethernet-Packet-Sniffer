# Ethernet Packet Sniffer


A command-line packet sniffer written in C using libpcap. It captures
Ethernet frames from a live network interface (or a saved pcap file)
and dissects them layer by layer (Ethernet → optional VLAN → IPv4 / IPv6 / ARP
→ TCP / UDP), printing each field in a human-readable form.

The design separates packet capture from packet decoding into two threads
connected by a bounded queue, so slow `printf` formatting cannot stall the
capture thread or cause kernel-level packet drops.

## Build & Run

### Requirements

- Linux (tested on Ubuntu 24.04 inside WSL2)
- `gcc` (build-essential)
- `libpcap-dev`

Install on Debian/Ubuntu:

```bash
sudo apt update
sudo apt install -y build-essential libpcap-dev
```

make            - Just builds the sniffer
make run        - Builds + runs live capture
make runfile    - Builds + runs on the pcap file
make clean      - Deletes binary and object files



Press `Ctrl-C` to stop a live capture. The program drains any in-flight
frames, prints a final stats line, and exits cleanly.

## Architecture

The sniffer uses a two-thread producer–consumer design with a bounded
queue between them. The capture path is intentionally minimal so it can
keep up with the kernel; everything expensive (parsing, formatting,
printing) runs on the decoder thread.

```
   ┌───────────────────────┐    bounded queue    ┌───────────────────────┐
   │ Capture thread        │   (drop on full,    │ Decoder thread (main) │
   │ libpcap pcap_loop()   │ ──────────────────> │ pops, dissects,       │
   │ → call_me() pushes a  │   counters tracked  │ prints                │
   │   copy of the frame   │                     │                       │
   │ → returns immediately │                     │                       │
   └───────────────────────┘                     └───────────────────────┘
```

### Files

| File        | Role                                                          |
|-------------|---------------------------------------------------------------|
| `sniffer.c` | Main program, libpcap setup, dissectors, threads, CLI         |
| `queue.c`   | Bounded thread-safe queue (statically sized circular buffer)  |
| `queue.h`   | Queue types and public API                                    |

### Capture path (producer)

`pcap_loop` runs on a dedicated thread. Its callback `call_me` does one
thing only: it copies the frame bytes into the next free slot of the
queue via `queue_push` and returns. No parsing, no printing.

If the queue is full when a frame arrives, the new frame is **dropped at
user space** and a counter is incremented. We never block the capture
thread, because blocking it would cause libpcap's kernel ring buffer to
overflow silently — turning observable drops into invisible ones.

### Decode path (consumer)

The main thread runs `decoder_loop`, which calls `queue_pop` to take the
oldest frame off the queue. `queue_pop` blocks (via a condition variable)
when the queue is empty, so it costs no CPU while waiting. When woken,
the loop hands the frame to `dissect_ethernet`, which walks the layered
parsers:

```
dissect_ethernet
   ├─ optional 802.1Q VLAN tag (peeled in place, offset advanced)
   └─ dispatch on EtherType
        ├─ 0x0800 → dissect_ipv4 → dissect_tcp / dissect_udp / dissect_icmp
        ├─ 0x86DD → dissect_ipv6 → dissect_tcp / dissect_udp
        └─ 0x0806 → dissect_arp
```

Each dissector takes the packet pointer, total length, and a current
`offset` into the packet. Layers don't hard-code byte positions; they
read fields relative to the offset they are given. This keeps the IP/L4
dissectors VLAN-agnostic — the Ethernet layer is the only place that
knows about VLAN tags.

### Queue design

- Statically allocated array of fixed-size slots (`QUEUE_SIZE` × `MAX_FRAME`).
- One `pthread_mutex_t` protects all fields.
- One `pthread_cond_t` (`not_empty`) lets the decoder sleep when there are
  no frames, and the capture thread signal it when there are.
- A `closed` flag lets the capture thread tell the decoder "no more frames
  are coming, drain what's left and exit." This makes shutdown deterministic.

### Shutdown

`SIGINT` (Ctrl-C) is caught by `on_sigint`, which calls `pcap_breakloop`.
`pcap_loop` returns, the capture thread calls `queue_close`, the decoder
drains the queue, `queue_pop` returns 0, `decoder_loop` exits, `main`
joins the capture thread, prints stats, and closes libpcap.

## Supported Protocols

| Layer | Protocol | Fields extracted |
|-------|----------|------------------|
| L2 | Ethernet II | Source MAC, Destination MAC, EtherType |
| L2.5 | 802.1Q VLAN | VLAN ID (12-bit), PCP (3-bit), inner EtherType |
| L3 | IPv4 (`0x0800`) | Source IP, Destination IP, Protocol number, header length |
| L3 | IPv6 (`0x86DD`) | Source IP, Destination IP, Next Header, Hop Limit |
| L3 | ARP (`0x0806`) | Operation (request/reply), sender/target IP, sender MAC |
| L4 | TCP (proto 6) | Source Port, Destination Port, Flags (SYN/ACK/FIN/RST) |
| L4 | UDP (proto 17) | Source Port, Destination Port |
| L4 | ICMP (proto 1) | Type, Code |

EtherTypes other than the three above (`0x0800`, `0x86DD`, `0x0806`) are
printed but not dissected further. IPv4 / IPv6 packets carrying transport
protocols outside the table (e.g. GRE, ESP) print the IP header but no
L4 details.

## Known Limitations

- **Ethernet only.** Assumes `DLT_EN10MB`. Loopback, Wi-Fi monitor mode, and Linux `any` are rejected.
- **Single VLAN tag only.** No QinQ (`0x88A8` stacked tags) — uncommon in automotive Ethernet.
- **No reassembly.** IPv4 fragments and TCP streams are parsed per-packet, not reassembled.
- **No IPv6 extension headers.** Only direct TCP/UDP/ICMPv6 next-headers are decoded.
- **No payload dissection.** Headers only — no DNS, HTTP, TLS, SOME/IP, AVTP, etc.
- **VLAN stripping.**
