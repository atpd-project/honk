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
| `ss-aes256` | **628.8 MB/s (604–656)** | 448.0 MB/s (434–482) | +40.4% | **913.0 MB/s (860–1025)** | 734.9 MB/s (709–764) | +24.2% | 3.74 / 4.46 ms |
| `ss-chacha20` | **550.5 MB/s (542–622)** | 424.9 MB/s (404–435) | +29.6% | **758.5 MB/s (678–813)** | 710.2 MB/s (692–741) | +6.8% | 3.87 / 5.18 ms |
| `ss-2022` | **655.2 MB/s (643–669)** | 663.7 MB/s (657–692) | -1.3% | **918.8 MB/s (842–939)** | 908.4 MB/s (846–937) | +1.1% | 3.39 / 3.75 ms |
| `ss-2022-multi` | **635.4 MB/s (586–644)** | 653.8 MB/s (630–675) | -2.8% | **910.8 MB/s (892–966)** | 802.1 MB/s (673–902) | +13.5% | 3.49 / 4.83 ms |
| `vless-plain` | **627.5 MB/s (620–662)** | 831.5 MB/s (815–899) | -24.5% | **874.0 MB/s (736–1013)** | 1016.6 MB/s (957–1028) | -14.0% | 3.72 / 4.25 ms |
| `vless-tls-vision` | **574.3 MB/s (537–589)** | 526.6 MB/s (483–549) | +9.1% | **830.2 MB/s (800–884)** | 758.0 MB/s (711–772) | +9.5% | 4.79 / 9.43 ms |
| `vless-reality-vision` | **597.8 MB/s (565–637)** | 512.3 MB/s (486–523) | +16.7% | **858.3 MB/s (811–905)** | 731.2 MB/s (724–759) | +17.4% | 6.13 / 28.67 ms |
| `trojan-tls` | **627.2 MB/s (574–646)** | 492.4 MB/s (341–520) | +27.4% | **861.1 MB/s (823–919)** | 782.6 MB/s (736–831) | +10.0% | 6.52 / 7.47 ms |
| `hysteria2` | **380.2 MB/s (350–416)** | 342.3 MB/s (278–362) | +11.1% | **412.6 MB/s (393–428)** | 363.1 MB/s (354–394) | +13.6% | 4.05 / 5.22 ms |
| `snell-v6` | **513.2 MB/s (503–560)** | 388.0 MB/s (376–411) | +32.3% | **826.7 MB/s (815–857)** | 687.8 MB/s (677–715) | +20.2% | 4.89 / 3.88 ms |
