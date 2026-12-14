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
| `ss-aes256` | **622.1 MB/s (599–636)** | 439.7 MB/s (428–443) | +41.5% | **866.9 MB/s (829–903)** | 779.9 MB/s (729–793) | +11.2% | 3.92 / 4.80 ms |
| `ss-chacha20` | **565.1 MB/s (550–606)** | 426.2 MB/s (419–437) | +32.6% | **759.7 MB/s (692–771)** | 722.0 MB/s (639–744) | +5.2% | 5.42 / 4.11 ms |
| `ss-2022` | **651.6 MB/s (621–682)** | 642.8 MB/s (629–666) | +1.4% | **907.0 MB/s (850–982)** | 905.0 MB/s (853–923) | +0.2% | 3.33 / 4.51 ms |
| `ss-2022-multi` | **722.1 MB/s (710–739)** | 634.8 MB/s (613–643) | +13.8% | **956.8 MB/s (868–986)** | 921.8 MB/s (837–929) | +3.8% | 3.84 / 5.95 ms |
| `vless-plain` | **884.4 MB/s (829–942)** | 834.0 MB/s (813–899) | +6.0% | **984.1 MB/s (910–1019)** | 1004.8 MB/s (909–1029) | -2.1% | 3.64 / 4.42 ms |
| `vless-tls-vision` | **671.1 MB/s (642–695)** | 517.1 MB/s (510–531) | +29.8% | **941.8 MB/s (851–1013)** | 742.4 MB/s (715–780) | +26.9% | 5.38 / 8.84 ms |
| `vless-reality-vision` | **620.3 MB/s (392–667)** | 525.3 MB/s (490–535) | +18.1% | **886.0 MB/s (834–936)** | 767.6 MB/s (725–781) | +15.4% | 5.44 / 25.46 ms |
| `trojan-tls` | **627.4 MB/s (441–659)** | 525.5 MB/s (479–578) | +19.4% | **940.3 MB/s (874–958)** | 760.1 MB/s (731–778) | +23.7% | 4.64 / 7.76 ms |
| `hysteria2` | **362.9 MB/s (344–376)** | 371.5 MB/s (369–391) | -2.3% | **418.4 MB/s (417–431)** | 398.0 MB/s (394–423) | +5.1% | 3.83 / 4.37 ms |
| `snell-v6` | **498.7 MB/s (483–529)** | 397.5 MB/s (367–421) | +25.4% | **853.8 MB/s (844–900)** | 677.6 MB/s (652–687) | +26.0% | 5.38 / 5.34 ms |
