## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `slow`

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
| `ss-aes256` | **440.3 MB/s (423–454)** | 276.6 MB/s (274–280) | +59.2% | **574.3 MB/s (553–678)** | 490.5 MB/s (462–503) | +17.1% | 6.40 / 6.67 ms |
| `ss-chacha20` | **385.9 MB/s (367–406)** | 271.2 MB/s (265–278) | +42.3% | **530.1 MB/s (476–540)** | 430.6 MB/s (424–445) | +23.1% | 6.52 / 7.93 ms |
| `ss-2022` | **447.5 MB/s (432–512)** | 417.5 MB/s (402–424) | +7.2% | **625.3 MB/s (531–676)** | 573.1 MB/s (495–600) | +9.1% | 6.42 / 7.14 ms |
| `ss-2022-multi` | **498.3 MB/s (481–511)** | 414.0 MB/s (397–435) | +20.4% | **675.1 MB/s (652–708)** | 613.2 MB/s (566–634) | +10.1% | 5.76 / 6.90 ms |
| `vless-plain` | **594.2 MB/s (588–615)** | 560.9 MB/s (549–592) | +5.9% | **708.1 MB/s (650–759)** | 683.2 MB/s (632–709) | +3.6% | 6.15 / 5.86 ms |
| `vless-tls-vision` | **384.7 MB/s (353–395)** | 311.3 MB/s (298–319) | +23.6% | **591.1 MB/s (547–595)** | 441.9 MB/s (371–463) | +33.8% | 7.48 / 12.19 ms |
| `vless-reality-vision` | **383.2 MB/s (357–432)** | 307.8 MB/s (302–312) | +24.5% | **575.4 MB/s (553–602)** | 464.8 MB/s (429–477) | +23.8% | 11.91 / 36.46 ms |
| `trojan-tls` | **402.6 MB/s (360–437)** | 337.7 MB/s (332–342) | +19.2% | **612.3 MB/s (587–613)** | 482.7 MB/s (448–521) | +26.9% | 8.62 / 13.55 ms |
| `hysteria2` | **222.4 MB/s (219–227)** | 214.2 MB/s (211–221) | +3.8% | **252.8 MB/s (252–260)** | 221.5 MB/s (215–242) | +14.2% | 6.22 / 7.45 ms |
| `snell-v6` | **299.9 MB/s (255–321)** | 249.5 MB/s (247–252) | +20.2% | **555.3 MB/s (516–569)** | 438.6 MB/s (415–450) | +26.6% | 8.45 / 9.04 ms |
