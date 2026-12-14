## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `slow`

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
| `ss-aes256` | **489.6 MB/s (483–496)** | 396.8 MB/s (372–429) | +23.4% | **686.6 MB/s (677–743)** | 625.2 MB/s (580–643) | +9.8% | 5.13 / 7.58 ms |
| `ss-chacha20` | **436.9 MB/s (417–438)** | 327.4 MB/s (310–346) | +33.5% | **550.8 MB/s (496–568)** | 516.1 MB/s (504–548) | +6.7% | 5.35 / 6.92 ms |
| `ss-2022` | **504.7 MB/s (495–508)** | 494.0 MB/s (479–510) | +2.2% | **695.3 MB/s (647–716)** | 672.7 MB/s (658–684) | +3.4% | 5.29 / 6.69 ms |
| `ss-2022-multi` | **491.1 MB/s (486–503)** | 501.9 MB/s (486–510) | -2.1% | **721.7 MB/s (688–744)** | 662.0 MB/s (641–718) | +9.0% | 6.94 / 7.61 ms |
| `vless-plain` | **501.7 MB/s (493–508)** | 596.2 MB/s (587–622) | -15.8% | **794.2 MB/s (769–801)** | 764.6 MB/s (743–778) | +3.9% | 5.52 / 6.62 ms |
| `vless-tls-vision` | **481.7 MB/s (481–494)** | 409.0 MB/s (404–423) | +17.8% | **665.5 MB/s (619–672)** | 593.9 MB/s (548–603) | +12.1% | 7.29 / 9.95 ms |
| `vless-reality-vision` | **474.8 MB/s (469–500)** | 402.0 MB/s (377–412) | +18.1% | **667.1 MB/s (648–682)** | 570.0 MB/s (568–585) | +17.0% | 8.76 / 36.43 ms |
| `trojan-tls` | **488.6 MB/s (469–496)** | 414.4 MB/s (412–428) | +17.9% | **666.1 MB/s (651–677)** | 599.8 MB/s (574–631) | +11.0% | 6.81 / 12.03 ms |
| `hysteria2` | **275.9 MB/s (268–279)** | 265.1 MB/s (255–273) | +4.1% | **324.6 MB/s (317–333)** | 284.7 MB/s (275–294) | +14.0% | 5.71 / 6.29 ms |
| `snell-v6` | **458.8 MB/s (434–466)** | 350.6 MB/s (331–356) | +30.9% | **651.3 MB/s (620–679)** | 577.1 MB/s (553–616) | +12.9% | 7.16 / 8.30 ms |
