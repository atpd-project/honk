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
| `ss-aes256` | **467.5 MB/s (388–490)** | 395.6 MB/s (361–418) | +18.2% | **668.8 MB/s (660–704)** | 618.4 MB/s (590–652) | +8.1% | 5.12 / 7.08 ms |
| `ss-chacha20` | **446.9 MB/s (438–456)** | 342.8 MB/s (325–353) | +30.4% | **562.8 MB/s (536–584)** | 530.2 MB/s (510–550) | +6.2% | 4.26 / 6.55 ms |
| `ss-2022` | **559.6 MB/s (544–598)** | 486.9 MB/s (482–525) | +15.0% | **739.6 MB/s (661–777)** | 645.5 MB/s (630–690) | +14.6% | 4.91 / 7.77 ms |
| `ss-2022-multi` | **573.7 MB/s (570–580)** | 516.7 MB/s (506–521) | +11.0% | **722.0 MB/s (707–767)** | 639.4 MB/s (633–704) | +12.9% | 5.35 / 5.57 ms |
| `vless-plain` | **649.6 MB/s (648–673)** | 606.2 MB/s (600–617) | +7.2% | **807.5 MB/s (791–840)** | 769.7 MB/s (736–816) | +4.9% | 4.70 / 6.20 ms |
| `vless-tls-vision` | **478.2 MB/s (474–512)** | 405.8 MB/s (403–441) | +17.9% | **673.3 MB/s (640–689)** | 573.4 MB/s (557–600) | +17.4% | 6.19 / 13.67 ms |
| `vless-reality-vision` | **474.5 MB/s (452–500)** | 395.9 MB/s (384–416) | +19.9% | **657.8 MB/s (623–683)** | 589.7 MB/s (563–610) | +11.5% | 8.42 / 35.47 ms |
| `trojan-tls` | **529.7 MB/s (462–534)** | 438.8 MB/s (431–442) | +20.7% | **701.2 MB/s (673–706)** | 587.4 MB/s (566–617) | +19.4% | 6.64 / 9.80 ms |
| `hysteria2` | **269.1 MB/s (266–276)** | 266.6 MB/s (254–268) | +0.9% | **325.9 MB/s (310–339)** | 283.9 MB/s (273–293) | +14.8% | 6.34 / 6.18 ms |
| `snell-v6` | **423.2 MB/s (415–443)** | 362.4 MB/s (338–371) | +16.8% | **690.6 MB/s (664–699)** | 564.9 MB/s (551–600) | +22.2% | 5.74 / 7.00 ms |
