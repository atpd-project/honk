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
| `ss-aes256` | **447.2 MB/s (445–476)** | 298.3 MB/s (270–311) | +49.9% | **654.9 MB/s (552–671)** | 489.0 MB/s (479–510) | +33.9% | 6.55 / 7.19 ms |
| `ss-chacha20` | **416.1 MB/s (382–446)** | 271.9 MB/s (257–277) | +53.0% | **546.4 MB/s (503–564)** | 460.5 MB/s (455–467) | +18.7% | 6.15 / 8.51 ms |
| `ss-2022` | **460.1 MB/s (452–465)** | 435.3 MB/s (432–439) | +5.7% | **679.2 MB/s (562–692)** | 624.6 MB/s (587–629) | +8.7% | 6.13 / 8.14 ms |
| `ss-2022-multi` | **521.6 MB/s (514–548)** | 437.9 MB/s (425–456) | +19.1% | **695.8 MB/s (668–699)** | 622.5 MB/s (601–646) | +11.8% | 7.23 / 7.36 ms |
| `vless-plain` | **644.1 MB/s (631–665)** | 590.2 MB/s (586–619) | +9.1% | **749.3 MB/s (739–787)** | 719.4 MB/s (682–732) | +4.1% | 6.93 / 6.91 ms |
| `vless-tls-vision` | **392.8 MB/s (383–497)** | 310.1 MB/s (292–317) | +26.6% | **635.2 MB/s (585–639)** | 488.4 MB/s (467–489) | +30.0% | 9.48 / 13.03 ms |
| `vless-reality-vision` | **443.1 MB/s (393–461)** | 311.5 MB/s (290–330) | +42.3% | **604.1 MB/s (564–613)** | 468.7 MB/s (440–493) | +28.9% | 13.51 / 38.01 ms |
| `trojan-tls` | **418.0 MB/s (367–467)** | 344.8 MB/s (312–383) | +21.2% | **607.7 MB/s (585–630)** | 492.1 MB/s (485–511) | +23.5% | 7.38 / 12.95 ms |
| `hysteria2` | **200.8 MB/s (194–215)** | 203.5 MB/s (201–208) | -1.3% | **234.9 MB/s (229–254)** | 222.0 MB/s (208–227) | +5.8% | 6.32 / 7.30 ms |
| `snell-v6` | **328.0 MB/s (279–349)** | 249.6 MB/s (247–266) | +31.4% | **566.4 MB/s (539–571)** | 445.2 MB/s (443–471) | +27.2% | 7.30 / 9.41 ms |
