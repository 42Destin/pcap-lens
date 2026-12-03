<div align="center">

<img src="assets/demo.svg" width="100%" alt="pcap-lens demo"/>

<img src="https://img.shields.io/badge/Rust-0a0e14?style=for-the-badge&labelColor=0a0e14&logo=rust&logoColor=00d4ff"/>
<img src="https://img.shields.io/badge/parser-hand--written-00d4ff?style=for-the-badge&labelColor=0a0e14"/>
<img src="https://img.shields.io/badge/dependencies-0-b388ff?style=for-the-badge&labelColor=0a0e14"/>

**Point it at a capture, get the story: who talked to whom, what was resolved, what was fetched, and what looks wrong.**

</div>

## Features

- **Hand-written decoders**: pcap (µs and ns, both endiannesses), Ethernet + VLAN, Linux SLL, raw IP, IPv4, IPv6, TCP, UDP, ICMP
- **Traffic overview**: protocol breakdown, top talkers, busiest conversations
- **Application layer**: DNS queries with record types, HTTP requests, TLS server names pulled out of the ClientHello
- **Detections**
  - port scans (one source sending SYNs to many ports of a host)
  - DNS tunneling (long, high-entropy subdomains under the same parent)
  - cleartext credentials (HTTP Basic, FTP, POP3, IMAP, Telnet). It reports that they were seen, **never their values**
- Survives truncated captures and unknown link types

## Quick start

```bash
git clone https://github.com/42Destin/pcap-lens && cd pcap-lens
cargo build --release
./target/release/pcap-lens capture.pcap -n 10
```

pcapng captures can be converted with `editcap -F pcap in.pcapng out.pcap`.

## Architecture

```
src/
├── pcap.rs     zero-copy record iterator over the raw file
├── decode.rs   link → network → transport layers, DNS / HTTP / TLS SNI parsers
├── analyze.rs  aggregation + detection heuristics
└── main.rs     report rendering
```

Every layer works on borrowed slices of the original buffer: the capture is read once and nothing is copied.

> Analyze only traffic you are allowed to capture: your own network, a lab or a CTF.
