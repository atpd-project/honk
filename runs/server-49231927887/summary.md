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
| `ss-aes256` | **523.4 MB/s (499–539)** | 458.0 MB/s (437–460) | +14.3% | **760.0 MB/s (694–798)** | 691.2 MB/s (636–724) | +10.0% | 4.69 / 6.87 ms |
| `ss-chacha20` | **492.4 MB/s (480–506)** | 393.5 MB/s (376–402) | +25.1% | **641.3 MB/s (620–656)** | 594.9 MB/s (578–604) | +7.8% | 4.70 / 6.31 ms |
| `ss-2022` | **611.1 MB/s (578–648)** | 567.8 MB/s (546–577) | +7.6% | **785.2 MB/s (719–794)** | 711.0 MB/s (691–741) | +10.4% | 5.59 / 7.30 ms |
| `ss-2022-multi` | **618.7 MB/s (607–646)** | 556.9 MB/s (532–584) | +11.1% | **768.0 MB/s (730–812)** | 726.6 MB/s (698–767) | +5.7% | 5.58 / 5.81 ms |
| `vless-plain` | **726.6 MB/s (717–753)** | 666.9 MB/s (640–688) | +9.0% | **920.3 MB/s (851–964)** | 856.4 MB/s (823–870) | +7.5% | 4.31 / 5.88 ms |
| `vless-tls-vision` | **604.9 MB/s (559–617)** | 468.1 MB/s (458–471) | +29.2% | **780.3 MB/s (717–802)** | 672.2 MB/s (629–687) | +16.1% | 5.92 / 9.38 ms |
| `vless-reality-vision` | **590.4 MB/s (551–601)** | 457.5 MB/s (443–479) | +29.1% | **747.2 MB/s (734–791)** | 651.5 MB/s (624–661) | +14.7% | 5.96 / 19.14 ms |
| `trojan-tls` | **610.6 MB/s (552–628)** | 492.0 MB/s (479–497) | +24.1% | **751.1 MB/s (701–783)** | 676.7 MB/s (662–720) | +11.0% | 6.25 / 8.59 ms |
| `hysteria2` | **321.1 MB/s (281–342)** | 312.6 MB/s (310–322) | +2.7% | **385.9 MB/s (355–395)** | 339.3 MB/s (312–347) | +13.7% | 4.83 / 6.12 ms |
| `snell-v6` | **472.9 MB/s (451–491)** | 397.4 MB/s (376–422) | +19.0% | **721.7 MB/s (703–732)** | 646.5 MB/s (551–693) | +11.6% | 6.54 / 6.19 ms |
