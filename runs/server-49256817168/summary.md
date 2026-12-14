## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1257.0 MB/s (1173–1303)** | 453.8 MB/s (426–478) | +177.0% | **1740.8 MB/s (1684–1853)** | 830.1 MB/s (792–855) | +109.7% | 4.52 / 6.95 ms |
| `ss-chacha20` | **885.4 MB/s (882–930)** | 405.7 MB/s (399–415) | +118.2% | **1242.5 MB/s (1203–1266)** | 714.9 MB/s (700–739) | +73.8% | 4.15 / 5.96 ms |
| `ss-2022` | **1356.2 MB/s (1112–1541)** | 863.1 MB/s (825–948) | +57.1% | **1921.1 MB/s (1868–1980)** | 1363.7 MB/s (1270–1465) | +40.9% | 4.50 / 5.31 ms |
| `ss-2022-multi` | **1358.8 MB/s (1140–1506)** | 972.6 MB/s (827–1030) | +39.7% | **1875.9 MB/s (1831–1901)** | 1321.4 MB/s (1297–1424) | +42.0% | 4.39 / 6.02 ms |
| `vless-plain` | **3441.4 MB/s (3342–3598)** | 2145.8 MB/s (1894–2173) | +60.4% | **3795.4 MB/s (3575–4072)** | 2858.4 MB/s (2778–3162) | +32.8% | 3.82 / 8.41 ms |
| `vless-tls-vision` | **812.1 MB/s (739–968)** | 563.5 MB/s (527–566) | +44.1% | **1658.0 MB/s (1630–1707)** | 834.3 MB/s (744–928) | +98.7% | 5.42 / 21.55 ms |
| `vless-reality-vision` | **793.7 MB/s (758–960)** | 546.3 MB/s (512–560) | +45.3% | **1614.9 MB/s (1570–1625)** | 859.8 MB/s (825–893) | +87.8% | 15.04 / 29.05 ms |
| `trojan-tls` | **908.8 MB/s (778–1161)** | 574.7 MB/s (560–627) | +58.1% | **1571.5 MB/s (1550–1660)** | 881.3 MB/s (874–935) | +78.3% | 8.39 / 17.29 ms |
| `hysteria2` | **322.5 MB/s (307–339)** | 308.6 MB/s (294–315) | +4.5% | **339.3 MB/s (331–341)** | 302.9 MB/s (287–307) | +12.0% | 4.01 / 5.29 ms |
| `snell-v6` | **602.2 MB/s (533–609)** | 372.3 MB/s (346–414) | +61.7% | **1069.6 MB/s (1003–1171)** | 702.2 MB/s (652–738) | +52.3% | 5.62 / 6.09 ms |
