## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `slow`

### 1. Functional Interop & Fallback Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022-multi` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `vless-reality-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-aes256-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-2022-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vless-plain-udp` | **PASS** | SOCKS5 UDP echo verified |
| `trojan-tls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `hysteria2-udp` | **PASS** | SOCKS5 UDP echo verified |
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. End-to-End Speed Comparison (`honk↔honk` vs `sing-box↔sing-box`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **438.6 MB/s (425–458)** | 269.2 MB/s (258–294) | +62.9% | **586.1 MB/s (527–625)** | 460.5 MB/s (434–474) | +27.3% | 6.28 / 9.74 ms |
| `ss-chacha20` | **391.8 MB/s (387–405)** | 267.2 MB/s (261–272) | +46.6% | **535.5 MB/s (524–558)** | 434.6 MB/s (423–444) | +23.2% | 5.84 / 10.09 ms |
| `ss-2022` | **436.9 MB/s (432–472)** | 404.9 MB/s (393–436) | +7.9% | **614.5 MB/s (528–643)** | 549.6 MB/s (523–594) | +11.8% | 6.74 / 9.91 ms |
| `ss-2022-multi` | **451.8 MB/s (439–514)** | 437.5 MB/s (429–455) | +3.3% | **662.4 MB/s (608–673)** | 598.5 MB/s (551–637) | +10.7% | 5.46 / 8.87 ms |
| `vless-plain` | **607.1 MB/s (578–646)** | 546.3 MB/s (535–572) | +11.1% | **717.0 MB/s (616–724)** | 634.8 MB/s (618–682) | +12.9% | 6.59 / 7.23 ms |
| `vless-tls-vision` | **405.3 MB/s (382–433)** | 298.5 MB/s (288–310) | +35.8% | **605.5 MB/s (576–623)** | 436.7 MB/s (401–448) | +38.7% | 9.13 / 14.73 ms |
| `vless-reality-vision` | **407.9 MB/s (343–454)** | 298.3 MB/s (277–301) | +36.8% | **597.8 MB/s (571–632)** | 438.3 MB/s (420–461) | +36.4% | 9.30 / 49.39 ms |
| `trojan-tls` | **379.2 MB/s (360–426)** | 317.1 MB/s (294–342) | +19.6% | **578.2 MB/s (578–594)** | 467.9 MB/s (448–489) | +23.6% | 8.79 / 19.99 ms |
| `hysteria2` | **182.5 MB/s (170–186)** | 153.8 MB/s (150–157) | +18.7% | **167.6 MB/s (163–176)** | 191.6 MB/s (181–199) | -12.5% | 7.35 / 8.53 ms |
| `snell-v6` | **327.8 MB/s (317–347)** | 238.0 MB/s (218–267) | +37.7% | **541.6 MB/s (511–564)** | 418.9 MB/s (418–437) | +29.3% | 9.01 / 7.45 ms |
