## Unified `honk` Functional E2E & Stress Benchmark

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
| `ss-aes256` | **796.4 MB/s (749–805)** | 439.4 MB/s (427–472) | +81.2% | **890.2 MB/s (809–918)** | 713.3 MB/s (700–738) | +24.8% | 3.79 / 5.39 ms |
| `ss-chacha20` | **608.3 MB/s (595–644)** | 405.9 MB/s (392–426) | +49.9% | **679.6 MB/s (540–737)** | 683.4 MB/s (678–709) | -0.5% | 4.18 / 4.70 ms |
| `ss-2022` | **740.4 MB/s (730–792)** | 623.8 MB/s (586–636) | +18.7% | **890.6 MB/s (813–929)** | 810.5 MB/s (784–876) | +9.9% | 4.01 / 5.24 ms |
| `ss-2022-multi` | **701.4 MB/s (399–737)** | 629.9 MB/s (597–651) | +11.4% | **891.6 MB/s (739–924)** | 821.0 MB/s (753–868) | +8.6% | 3.76 / 5.53 ms |
| `vless-plain` | **878.8 MB/s (831–896)** | 784.9 MB/s (775–842) | +12.0% | **959.3 MB/s (916–992)** | 965.3 MB/s (878–997) | -0.6% | 4.34 / 4.72 ms |
| `vless-tls-vision` | **620.6 MB/s (595–628)** | 500.4 MB/s (496–520) | +24.0% | **856.5 MB/s (847–930)** | 725.8 MB/s (669–739) | +18.0% | 4.30 / 11.91 ms |
| `vless-reality-vision` | **586.6 MB/s (581–610)** | 485.9 MB/s (453–521) | +20.7% | **848.2 MB/s (787–906)** | 697.0 MB/s (684–723) | +21.7% | 8.00 / 27.20 ms |
| `trojan-tls` | **634.4 MB/s (630–650)** | 515.7 MB/s (499–534) | +23.0% | **874.8 MB/s (828–881)** | 727.2 MB/s (696–740) | +20.3% | 4.66 / 12.97 ms |
| `hysteria2` | **383.8 MB/s (366–396)** | 348.1 MB/s (276–359) | +10.2% | **415.7 MB/s (399–429)** | 350.2 MB/s (345–359) | +18.7% | 3.78 / 4.32 ms |
| `snell-v6` | **509.0 MB/s (484–526)** | 380.2 MB/s (369–397) | +33.9% | **829.7 MB/s (804–859)** | 648.9 MB/s (638–682) | +27.9% | 3.80 / 4.99 ms |
