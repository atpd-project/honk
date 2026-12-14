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
| `ss-aes256` | **614.9 MB/s (607–657)** | 563.6 MB/s (550–582) | +9.1% | **843.4 MB/s (802–905)** | 803.1 MB/s (778–828) | +5.0% | 3.98 / 4.50 ms |
| `ss-chacha20` | **559.0 MB/s (551–570)** | 484.9 MB/s (469–510) | +15.3% | **706.0 MB/s (677–733)** | 708.2 MB/s (653–710) | -0.3% | 4.01 / 4.72 ms |
| `ss-2022` | **612.8 MB/s (583–633)** | 675.2 MB/s (651–687) | -9.3% | **855.9 MB/s (710–881)** | 829.2 MB/s (809–871) | +3.2% | 3.52 / 4.74 ms |
| `ss-2022-multi` | **583.6 MB/s (581–591)** | 654.4 MB/s (636–661) | -10.8% | **871.7 MB/s (834–907)** | 888.2 MB/s (854–900) | -1.9% | 3.22 / 4.19 ms |
| `vless-plain` | **656.7 MB/s (650–664)** | 759.3 MB/s (715–778) | -13.5% | **1001.6 MB/s (923–1059)** | 952.6 MB/s (892–956) | +5.2% | 3.64 / 4.86 ms |
| `vless-tls-vision` | **625.3 MB/s (605–650)** | 558.3 MB/s (552–564) | +12.0% | **829.9 MB/s (777–862)** | 725.6 MB/s (713–781) | +14.4% | 5.71 / 11.44 ms |
| `vless-reality-vision` | **612.9 MB/s (596–629)** | 567.5 MB/s (546–582) | +8.0% | **805.6 MB/s (745–817)** | 727.2 MB/s (704–753) | +10.8% | 5.50 / 30.19 ms |
| `trojan-tls` | **665.2 MB/s (630–674)** | 612.2 MB/s (594–627) | +8.7% | **839.2 MB/s (809–906)** | 774.1 MB/s (763–808) | +8.4% | 6.00 / 9.20 ms |
| `hysteria2` | **391.9 MB/s (380–413)** | 350.1 MB/s (333–358) | +11.9% | **455.9 MB/s (449–470)** | 366.7 MB/s (355–371) | +24.3% | 3.62 / 5.19 ms |
| `snell-v6` | **590.5 MB/s (582–600)** | 530.7 MB/s (493–551) | +11.3% | **834.4 MB/s (819–864)** | 759.9 MB/s (743–766) | +9.8% | 4.57 / 4.70 ms |
