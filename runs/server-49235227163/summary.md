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
| `ss-aes256` | **637.8 MB/s (620–648)** | 442.0 MB/s (433–468) | +44.3% | **895.5 MB/s (845–951)** | 764.0 MB/s (738–789) | +17.2% | 3.50 / 4.11 ms |
| `ss-chacha20` | **603.7 MB/s (553–622)** | 408.6 MB/s (400–425) | +47.7% | **695.7 MB/s (672–795)** | 740.7 MB/s (686–759) | -6.1% | 4.00 / 4.22 ms |
| `ss-2022` | **642.5 MB/s (640–670)** | 676.9 MB/s (636–716) | -5.1% | **952.5 MB/s (835–956)** | 893.6 MB/s (861–937) | +6.6% | 4.50 / 3.92 ms |
| `ss-2022-multi` | **669.0 MB/s (648–697)** | 666.3 MB/s (655–686) | +0.4% | **978.2 MB/s (874–1016)** | 870.6 MB/s (813–893) | +12.4% | 3.40 / 4.60 ms |
| `vless-plain` | **908.2 MB/s (698–917)** | 828.4 MB/s (821–876) | +9.6% | **1021.0 MB/s (991–1049)** | 982.6 MB/s (931–1039) | +3.9% | 3.87 / 4.88 ms |
| `vless-tls-vision` | **612.3 MB/s (584–677)** | 506.7 MB/s (477–523) | +20.8% | **913.9 MB/s (848–921)** | 726.8 MB/s (692–757) | +25.8% | 7.39 / 7.01 ms |
| `vless-reality-vision` | **650.9 MB/s (607–726)** | 490.5 MB/s (477–531) | +32.7% | **900.4 MB/s (836–922)** | 724.6 MB/s (715–746) | +24.3% | 4.48 / 27.30 ms |
| `trojan-tls` | **650.3 MB/s (597–657)** | 506.9 MB/s (495–544) | +28.3% | **856.8 MB/s (805–929)** | 772.1 MB/s (737–777) | +11.0% | 6.12 / 7.56 ms |
| `hysteria2` | **381.8 MB/s (361–397)** | 371.2 MB/s (366–387) | +2.8% | **429.2 MB/s (414–431)** | 379.6 MB/s (365–390) | +13.1% | 3.72 / 3.67 ms |
| `snell-v6` | **506.3 MB/s (482–543)** | 397.9 MB/s (393–408) | +27.2% | **826.4 MB/s (798–854)** | 689.8 MB/s (658–708) | +19.8% | 4.88 / 4.55 ms |
