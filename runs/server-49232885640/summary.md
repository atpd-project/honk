## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `slow`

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
| `ss-aes256` | **519.3 MB/s (511–526)** | 400.5 MB/s (356–411) | +29.7% | **660.6 MB/s (654–723)** | 640.1 MB/s (608–669) | +3.2% | 5.58 / 7.70 ms |
| `ss-chacha20` | **465.9 MB/s (394–466)** | 329.5 MB/s (329–347) | +41.4% | **595.2 MB/s (527–617)** | 527.3 MB/s (512–543) | +12.9% | 5.62 / 6.26 ms |
| `ss-2022` | **555.9 MB/s (533–600)** | 515.8 MB/s (494–530) | +7.8% | **759.2 MB/s (695–776)** | 664.6 MB/s (634–681) | +14.2% | 5.55 / 7.05 ms |
| `ss-2022-multi` | **570.7 MB/s (563–584)** | 524.0 MB/s (499–548) | +8.9% | **753.2 MB/s (717–780)** | 698.0 MB/s (676–709) | +7.9% | 5.33 / 7.70 ms |
| `vless-plain` | **677.4 MB/s (535–686)** | 618.8 MB/s (602–637) | +9.5% | **848.8 MB/s (812–917)** | 808.9 MB/s (774–836) | +4.9% | 5.17 / 5.59 ms |
| `vless-tls-vision` | **507.9 MB/s (497–515)** | 411.3 MB/s (392–423) | +23.5% | **699.2 MB/s (686–741)** | 576.0 MB/s (565–608) | +21.4% | 9.27 / 10.67 ms |
| `vless-reality-vision` | **503.5 MB/s (490–532)** | 395.1 MB/s (378–428) | +27.4% | **708.8 MB/s (690–721)** | 560.7 MB/s (558–614) | +26.4% | 7.20 / 36.27 ms |
| `trojan-tls` | **500.2 MB/s (452–507)** | 421.6 MB/s (410–450) | +18.7% | **678.0 MB/s (668–717)** | 610.0 MB/s (594–622) | +11.1% | 7.55 / 16.42 ms |
| `hysteria2` | **263.8 MB/s (261–268)** | 249.9 MB/s (246–261) | +5.5% | **312.8 MB/s (299–323)** | 271.9 MB/s (254–277) | +15.0% | 5.18 / 5.81 ms |
| `snell-v6` | **395.6 MB/s (362–401)** | 347.2 MB/s (334–352) | +13.9% | **655.4 MB/s (620–661)** | 543.5 MB/s (542–569) | +20.6% | 6.01 / 6.13 ms |
