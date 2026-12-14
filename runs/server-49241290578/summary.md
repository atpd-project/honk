## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `Intel(R) Xeon(R) 6975P-C` (4 vCPU, 15.3 GiB RAM, Linux/x86_64) | **Tier**: `mid`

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
| `ss-aes256` | **641.7 MB/s (620–652)** | 567.0 MB/s (562–585) | +13.2% | **848.8 MB/s (686–892)** | 802.5 MB/s (766–825) | +5.8% | 3.33 / 4.76 ms |
| `ss-chacha20` | **514.7 MB/s (494–546)** | 476.1 MB/s (439–487) | +8.1% | **724.2 MB/s (667–730)** | 662.1 MB/s (636–720) | +9.4% | 3.96 / 4.64 ms |
| `ss-2022` | **626.9 MB/s (615–692)** | 620.9 MB/s (613–670) | +1.0% | **881.5 MB/s (831–945)** | 786.3 MB/s (768–882) | +12.1% | 3.68 / 4.52 ms |
| `ss-2022-multi` | **627.6 MB/s (617–633)** | 634.4 MB/s (612–651) | -1.1% | **857.8 MB/s (807–860)** | 814.3 MB/s (771–857) | +5.3% | 3.67 / 5.14 ms |
| `vless-plain` | **814.5 MB/s (804–853)** | 748.7 MB/s (735–776) | +8.8% | **996.8 MB/s (976–1024)** | 952.1 MB/s (917–961) | +4.7% | 3.54 / 4.28 ms |
| `vless-tls-vision` | **639.9 MB/s (631–658)** | 561.0 MB/s (558–601) | +14.1% | **836.0 MB/s (820–853)** | 713.6 MB/s (706–754) | +17.2% | 6.70 / 7.81 ms |
| `vless-reality-vision` | **656.8 MB/s (648–683)** | 568.1 MB/s (551–580) | +15.6% | **844.5 MB/s (816–862)** | 721.6 MB/s (685–756) | +17.0% | 6.34 / 19.97 ms |
| `trojan-tls` | **653.6 MB/s (617–678)** | 587.9 MB/s (577–623) | +11.2% | **797.9 MB/s (788–815)** | 756.6 MB/s (720–774) | +5.5% | 5.31 / 8.77 ms |
| `hysteria2` | **396.7 MB/s (365–406)** | 349.6 MB/s (341–355) | +13.5% | **442.5 MB/s (442–464)** | 353.8 MB/s (347–363) | +25.1% | 3.09 / 5.09 ms |
| `snell-v6` | **604.8 MB/s (580–629)** | 508.4 MB/s (501–523) | +19.0% | **812.8 MB/s (732–847)** | 726.8 MB/s (677–740) | +11.8% | 4.98 / 5.34 ms |
