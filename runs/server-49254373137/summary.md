## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `mid`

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
| `ss-aes256` | **529.1 MB/s (517–561)** | 357.9 MB/s (352–369) | +47.8% | **710.3 MB/s (682–771)** | 578.8 MB/s (563–619) | +22.7% | 4.12 / 5.86 ms |
| `ss-chacha20` | **500.4 MB/s (498–515)** | 339.3 MB/s (325–349) | +47.5% | **616.1 MB/s (609–632)** | 545.9 MB/s (541–549) | +12.9% | 4.27 / 5.55 ms |
| `ss-2022` | **619.1 MB/s (601–645)** | 518.9 MB/s (498–548) | +19.3% | **751.9 MB/s (725–770)** | 716.5 MB/s (665–734) | +4.9% | 4.47 / 6.34 ms |
| `ss-2022-multi` | **612.1 MB/s (597–645)** | 545.9 MB/s (520–557) | +12.1% | **804.9 MB/s (746–831)** | 735.8 MB/s (681–764) | +9.4% | 5.65 / 4.34 ms |
| `vless-plain` | **709.8 MB/s (706–743)** | 695.3 MB/s (683–708) | +2.1% | **858.7 MB/s (769–927)** | 805.6 MB/s (759–874) | +6.6% | 3.88 / 5.28 ms |
| `vless-tls-vision` | **531.0 MB/s (514–545)** | 402.2 MB/s (399–407) | +32.0% | **733.6 MB/s (698–758)** | 596.9 MB/s (588–625) | +22.9% | 5.72 / 7.93 ms |
| `vless-reality-vision` | **512.2 MB/s (511–535)** | 395.6 MB/s (387–397) | +29.4% | **721.6 MB/s (674–729)** | 583.0 MB/s (532–587) | +23.8% | 6.21 / 36.10 ms |
| `trojan-tls` | **515.5 MB/s (464–535)** | 412.3 MB/s (410–426) | +25.0% | **729.7 MB/s (664–748)** | 629.8 MB/s (607–649) | +15.9% | 5.38 / 9.99 ms |
| `hysteria2` | **294.0 MB/s (285–309)** | 285.2 MB/s (278–298) | +3.1% | **329.8 MB/s (323–332)** | 295.3 MB/s (288–308) | +11.7% | 4.58 / 4.68 ms |
| `snell-v6` | **405.0 MB/s (395–425)** | 333.9 MB/s (311–340) | +21.3% | **670.9 MB/s (658–702)** | 560.3 MB/s (537–566) | +19.8% | 5.78 / 5.30 ms |
