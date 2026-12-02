# Week 2: Network Scanning & Vulnerability Analysis

## Objective
Scan a vulnerable lab using Nmap, capture traffic, and document findings.

## Lab Setup
- Environment: GitHub Codespaces (Ubuntu)
- Target: DVWA running in Docker (127.0.0.1:8080)
- Tools: Nmap 7.94, tcpdump, tshark

## Commands Used
| Command | Purpose |
|---|---|
| `nmap -sV -p 8080 127.0.0.1 -oN scans/service_scan.txt` | Service/version detection |
| `nmap -A -p 8080 127.0.0.1 -oN scans/aggressive_scan.txt` | Aggressive scan (OS, scripts) |
| `sudo tcpdump -i lo -w captures/scan.pcap port 8080` | Capture packets |
| `sudo nmap -sS -sV -p 8080 127.0.0.1` | SYN scan during capture |
| `tshark -r captures/scan.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0"` | Analyze SYN packets |

## Findings
| Port | State | Service | Version | Risk |
|---|---|---|---|---|
| 8080 | open | HTTP | Apache 2.4.25 (Debian) | Outdated version with known vulnerabilities |

Other observations:
- Application is DVWA v1.10 (intentionally vulnerable)
- PHPSESSID cookie has no HttpOnly flag, so JavaScript can read it (XSS risk)
- robots.txt has 1 disallowed entry

## Packet Analysis
tcpdump captured 83 packets on the loopback interface (port 8080).
Using tshark, SYN packets were identified. The first SYN packet

(Win=1024) is the Nmap SYN scan probe. The later SYN packets
(Win=65495, with SACK_PERM and timestamps) are the service
version detection connections. All SYN packets target port 8080.

## Recommendations
- Update Apache to the latest version
- Set HttpOnly and Secure flags on cookies
- Use HTTPS instead of HTTP
- Close unused ports and add a firewall
- Do not expose DVWA to the internet

## Screenshots
See the `screenshots/` folder (week2_*.png).