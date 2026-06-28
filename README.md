# DPI Engine - Deep Packet Inspection System (Java Edition)

This document explains everything about this project - from basic networking concepts to the complete Java-based code architecture. After reading this, you should understand exactly how packets flow through the system.

---

## Table of Contents
1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI/Host Extraction Works](#8-how-snihost-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)
12. [Extending the Project](#12-extending-the-project)

---

## 1. What is DPI?
Deep Packet Inspection (DPI) is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks inside the packet payload.

### Real-World Uses:
- **ISPs:** Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises:** Block social media on office networks
- **Parental Controls:** Block inappropriate websites
- **Security:** Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP) ──► [DPI Engine] ──► Filtered Traffic (PCAP)
                             │
                             ├─ Identifies apps (YouTube, Facebook, Google, GitHub, TikTok, DNS)
                             ├─ Blocks based on rules (IP, App, Domain)
                             └─ Generates statistics reports
```

---

## 2. Networking Background
### The Network Stack (Layers)
When you visit a website, data travels through multiple "layers":

┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘

### A Packet's Structure
Every network packet is like a Russian nesting doll - headers wrapped inside headers:
```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple
A connection (or "flow") is uniquely identified by 5 values:
- **Source IP:** Who is sending
- **Destination IP:** Where it's going
- **Source Port:** Sender's application identifier
- **Destination Port:** Service being accessed (443 = HTTPS, 80 = HTTP, 53 = DNS)
- **Protocol:** TCP (6) or UDP (17)

### What is SNI?
Server Name Indication (SNI) is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:
1. Your browser sends a **"Client Hello"** message.
2. This message includes the domain name in plaintext (not encrypted yet!).
3. The server uses this to know which certificate to send.

Even though HTTPS traffic is fully encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview
The engine parses raw PCAP files, tracks network connections statefully, extracts application signatures, filters packets, and writes filtered traffic back into a new PCAP file.

It supports two modes of operation:
- **Simple (Single-threaded):** Runs in one thread. Excellent for debugging and learning.
- **Multi-threaded:** Uses a Load-Balanced worker thread model. Distributes packet checking using consistent hashing.

---

## 4. File Structure
```
workspace/
├── src/
│   └── com/
│       └── dpi/
│           ├── types/
│           │   ├── AppType.java         # App categories enum and classifier
│           │   ├── FiveTuple.java       # Hashable 5-tuple key class
│           │   ├── Flow.java            # Stateful connection properties
│           │   └── RawPacket.java       # Raw packet bytes & metadata wrapper
│           ├── parser/
│           │   ├── PcapReader.java      # Endian-safe PCAP reader
│           │   ├── PcapWriter.java      # Endian-safe PCAP writer
│           │   ├── PacketParser.java    # Protocols (Eth/IP/TCP/UDP) parser
│           │   ├── SNIExtractor.java    # TLS SNI domain field parser
│           │   └── HTTPHostExtractor.java # HTTP Host header string parser
│           ├── rules/
│           │   └── RuleManager.java     # Thread-safe block rules list
│           ├── mt/
│           │   ├── LoadBalancer.java    # Consistent hashing LB worker
│           │   ├── FastPath.java        # Classify and filter worker
│           │   └── DpiEngine.java       # Orchestrator & Stats aggregator
│           ├── SimpleDpiEngine.java     # ★ SIMPLE VERSION ENTRY POINT ★
│           └── MtDpiEngine.java         # ★ MULTI-THREADED VERSION ENTRY POINT ★
│
├── generate_test_pcap.py                # Python test PCAP file builder
├── .gitignore                           # Excludes binaries & captures
└── README.md                            # This documentation file!
```

---

## 5. The Journey of a Packet (Simple Version)
Let's trace a packet through `SimpleDpiEngine`:

### Step 1: Read PCAP File
- Open file stream and read the 24-byte global header.
- Verify magic numbers (`0xa1b2c3d4` or `0xd4c3b2a1`). If reversed, enable bytes swapping.

### Step 2: Read Packet Records
- Read the 16-byte packet header (timestamp, size).
- Read the packet payload data array of length `incl_len`.

### Step 3: Parse Protocol Headers
- Inspect Ethernet bytes to ensure IPv4 (`0x0800`).
- Parse the IP header to obtain source/destination IPs and protocols.
- Parse TCP or UDP headers to obtain ports.
- Retrieve the payload offset and length.

### Step 4: Track Flow
- Build `FiveTuple` and check if it exists in a hash map. If not, instantiate a new `Flow`.

### Step 5: Deep Packet Inspection
- For port 53: Classify as `AppType.DNS`.
- For TCP port 443 with payload: Parse TLS Client Hello handshake and pull SNI. Match against known App types.
- For TCP port 80 with payload: Parse HTTP Request headers and pull `Host`.

### Step 6: Verify Block Rules
- Check if Src IP, AppType, or Domain substring is blacklisted. Mark flow as blocked.

### Step 7: Output & Statistics
- If flow is blocked, drop the packet.
- Else, write the packet to the output file and increment application metrics.

---

## 6. The Journey of a Packet (Multi-threaded Version)
To handle large packet captures, `MtDpiEngine` splits the load using a pipeline:

```
                  ┌─────────────────┐
                  │  Reader Thread  │
                  │  (reads PCAP)   │
                  └────────┬────────┘
                           │
            ┌──────────────┴──────────────┐
            │      hash(5-tuple) % LBs    │
            ▼                             ▼
  ┌─────────────────┐           ┌─────────────────┐
  │  LB0 Thread     │           │  LB1 Thread     │
  │  (Load Balancer)│           │  (Load Balancer)│
  └────────┬────────┘           └────────┬────────┘
           │                             │
    ┌──────┴──────┐               ┌──────┴──────┐
    │hash % FPs   │               │hash % FPs   │
    ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │   Output Queue        │
              └───────────┬───────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  Output Writer Thread │
              │  (writes to PCAP)     │
              └───────────────────────┘
```

### Clean Shutdown Protocol
We use a sequential Poison Pill cascading technique:
1. Reader finishes reading and pushes `PoisonPill` to all Load Balancers.
2. Load Balancers stop and push `PoisonPill` to all Fast Paths.
3. Fast Paths stop and push `PoisonPill` to the Output Writer.
4. Output Writer receives `numFps` poison pills and closes the output PCAP.

---

## 7. Deep Dive: Each Component
### Signed Byte Masking
Since Java uses signed bytes (`-128` to `127`), we mask values with `& 0xFF` to convert them to positive integers:
```java
int version = (data[14] & 0xFF) >> 4;
int protocol = data[23] & 0xFF;
```

### Endian Preservation
We identify input byte order (`magic_number`) and configure `PcapWriter` to write packet headers matching the source capture endianness.

---

## 8. How SNI/Host Extraction Works
### TLS SNI Extraction
1. Verify TLS Record starts with `0x16` (Handshake) and version `0x03`.
2. Verify Handshake Type is `0x01` (Client Hello).
3. Walk offset boundaries: skip version, random (32 bytes), session ID, cipher suites, and compression.
4. Read extensions length, loop through TLV structures to locate extension type `0x0000` (SNI).
5. Extract host bytes from server name list hostname record.

### HTTP Host Extraction
1. Validate request starts with methods like `GET`, `POST`, `PUT`, etc.
2. Scan string for case-insensitive `Host: `.
3. Capture characters until line-break (`\r` or `\n`).

---

## 9. How Blocking Works
Once a packet classifies a flow as blocked, **all future packets matching that 5-tuple flow are immediately dropped**. Handshake packets (SYN, SYN-ACK, ACK) will pass, but the TLS Client Hello/HTTP Request will trigger the block, halting all subsequent traffic.

---

## 10. Building and Running
### Compilation
```powershell
javac -d bin src/com/dpi/types/*.java src/com/dpi/parser/*.java src/com/dpi/rules/*.java src/com/dpi/mt/*.java src/com/dpi/*.java
```

### Run Single-threaded version
```powershell
java -cp bin com.dpi.SimpleDpiEngine <input.pcap> <output.pcap> [rules]
```

### Run Multi-threaded version
```powershell
java -cp bin com.dpi.MtDpiEngine <input.pcap> <output.pcap> --lbs <count> --fps <count> [rules]
```

#### Rule Arguments:
- `--block-app <YouTube|TikTok|DNS|HTTP|HTTPS|Google|Facebook|GitHub>`
- `--block-ip <source_ip>`
- `--block-domain <domain_substring>`

---

## 11. Understanding the Output
### Sample Report Output
```
╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                55                             ║
║ Total Bytes:                  4005                           ║
║ TCP Packets:                  45                             ║
║ UDP Packets:                  10                             ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    39                             ║
║ Dropped:                      16                             ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0  dispatched:             19                            ║
║   LB1  dispatched:             36                            ║
║   FP0  processed:              7                             ║
║   FP1  processed:              26                            ║
║   FP2  processed:              12                            ║
║   FP3  processed:              10                            ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ Unknown               21   38.2% #######                     ║
║ DNS                   10   18.2% ###                         ║
║ Google                 6   10.9% ##                          ║
║ GitHub                 6   10.9% ##                          ║
║ YouTube                4    7.3% # (BLOCKED)                 ║
║ TikTok                 4    7.3% # (BLOCKED)                 ║
║ Facebook               3    5.5% #                           ║
║ HTTP                   1    1.8%                             ║
╚══════════════════════════════════════════════════════════════╝
```

---

## 12. Extending the Project
- **Traffic Throttling:** Introduce sleep latency timers in the FastPath write queue for select application flows.
- **Port Mapping Rules:** Define rule matching configurations in a JSON file to reload block targets at runtime.
- **Live Visual Dashboard:** Spawn a visual status printer thread updating packet rates per second.
