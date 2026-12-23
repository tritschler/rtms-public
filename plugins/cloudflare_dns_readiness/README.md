# Cloudflare `1.1.1.1` DNS Dependency & Readiness Audit (`RTMS-DNS-CF-2027`)

Pure-Python, strictly read-only passive readiness plugin (zero external dependencies, zero `subprocess` calls) to help anyone identify hosts, IoT devices, TVs, or local configurations still sending DNS (`53`), DoT (`853`), or DoH (`443`) traffic to **Cloudflare public DNS** (`1.1.1.1`, `1.0.0.1`, `1.1.1.2`, `1.0.0.2`, `1.1.1.3`, `1.0.0.3`, and IPv6 equivalents `2606:4700:4700::*`).

> **Why this check matters:** ahead of the scheduled **Cloudflare `1.1.1.1` shutdown in Belgium (January 1, 2027)**, hardcoded IoT/appliances bypassing DHCP DNS may silently lose name resolution. This non-CVE readiness tool lets you test captures or local configs in seconds without installing any third-party library.

## How to Capture Traffic (Router / SPAN / Mirror Port)

Because switched/Wi-Fi networks isolate unicast traffic, capture traffic at a router, firewall, or switch SPAN/mirror port:

```bash
sudo tcpdump -i eth1 -s 128 -w capture.pcap \
  'dst host 1.1.1.1 or dst host 1.0.0.1 or dst host 2606:4700:4700::1111 or dst host 2606:4700:4700::1001'
```

*(Press `Ctrl+C` after a few minutes or hours of IoT traffic.)*

## Usage

```bash
# 1. Analyze an offline .pcap capture (supports IPv4, IPv6, 802.1Q VLAN, UDP/TCP 53/853/443)
python3 plugins/cloudflare_dns_readiness/cloudflare_dns_readiness_audit.py --pcap capture.pcap

# 2. Check a local resolv.conf file (or directory containing resolv.conf)
python3 plugins/cloudflare_dns_readiness/cloudflare_dns_readiness_audit.py --target /etc/resolv.conf

# 3. Watch custom resolver IPs
python3 plugins/cloudflare_dns_readiness/cloudflare_dns_readiness_audit.py --pcap capture.pcap --resolvers 1.1.1.1,8.8.8.8
```

## Download Standalone via `rtms-public` CLI

```bash
python3 main.py download cloudflare_dns_readiness
```

## Remediation

1. Reconfigure affected devices (or DHCP DNS options) to use an alternative resolver such as **Quad9 (`9.9.9.9`)**, **DNS4EU**, or your ISP/internal DNS.
2. For IoT devices with hardcoded `1.1.1.1`, use outbound port `53` `DNAT` redirection on your router/firewall (e.g., **DNS Director** on compatible Asuswrt-Merlin routers) to transparently redirect queries to your chosen resolver.
