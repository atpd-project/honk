## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1415.5 MB/s (1364–1638)** | 434.5 MB/s (389–478) | +225.8% | **1698.5 MB/s (1526–1940)** | 796.1 MB/s (737–809) | +113.4% | 5.56 / 5.74 ms |
| `ss-chacha20` | **1004.9 MB/s (932–1016)** | 434.3 MB/s (398–486) | +131.4% | **1275.3 MB/s (1127–1365)** | 691.6 MB/s (674–746) | +84.4% | 3.98 / 5.52 ms |
| `ss-2022` | **1448.8 MB/s (1279–1499)** | 917.1 MB/s (861–1078) | +58.0% | **1926.3 MB/s (1874–1940)** | 1340.8 MB/s (1297–1386) | +43.7% | 5.40 / 5.70 ms |
| `ss-2022-multi` | **1385.0 MB/s (836–1430)** | 949.1 MB/s (838–976) | +45.9% | **1869.1 MB/s (1701–1956)** | 1379.7 MB/s (1304–1414) | +35.5% | 5.10 / 5.81 ms |
| `vless-plain` | **3380.4 MB/s (3291–3437)** | 2016.3 MB/s (1877–2126) | +67.6% | **3922.0 MB/s (3711–3970)** | 2801.6 MB/s (2794–2900) | +40.0% | 5.11 / 6.09 ms |
| `vless-tls-vision` | **760.4 MB/s (712–1071)** | 520.1 MB/s (473–528) | +46.2% | **1602.3 MB/s (1565–1658)** | 810.4 MB/s (787–865) | +97.7% | 12.93 / 18.45 ms |
| `vless-reality-vision` | **935.2 MB/s (762–1033)** | 488.5 MB/s (474–619) | +91.5% | **1541.7 MB/s (1259–1619)** | 799.3 MB/s (766–856) | +92.9% | 15.35 / 37.54 ms |
| `trojan-tls` | **1021.8 MB/s (631–1057)** | 564.3 MB/s (512–574) | +81.1% | **1561.5 MB/s (1508–1612)** | 918.3 MB/s (788–949) | +70.0% | 8.51 / 12.18 ms |
| `hysteria2` | **277.5 MB/s (271–290)** | 269.1 MB/s (262–282) | +3.1% | **315.6 MB/s (308–331)** | 261.2 MB/s (252–283) | +20.9% | 8.03 / 5.46 ms |
| `snell-v6` | **546.5 MB/s (431–631)** | 366.0 MB/s (321–404) | +49.3% | **1063.8 MB/s (941–1086)** | 680.8 MB/s (668–739) | +56.2% | 5.87 / 6.92 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1415.5 MB/s (1364–1638) | 682.1 MB/s (518–773) | +107.5% | 1698.5 MB/s (1526–1940) | 1244.1 MB/s (1213–1363) | +36.5% |
| `ss-chacha20` | 1004.9 MB/s (932–1016) | 517.2 MB/s (480–619) | +94.3% | 1275.3 MB/s (1127–1365) | 1063.9 MB/s (1055–1117) | +19.9% |
| `ss-2022` | 1448.8 MB/s (1279–1499) | 786.1 MB/s (753–1008) | +84.3% | 1926.3 MB/s (1874–1940) | 1519.1 MB/s (1461–1602) | +26.8% |
| `ss-2022-multi` | 1385.0 MB/s (836–1430) | - | - | 1869.1 MB/s (1701–1956) | - | - |
| `vless-plain` | 3380.4 MB/s (3291–3437) | 2057.7 MB/s (1827–2198) | +64.3% | 3922.0 MB/s (3711–3970) | 3267.1 MB/s (3235–3579) | +20.0% |
| `vless-tls-vision` | 760.4 MB/s (712–1071) | 864.8 MB/s (713–1019) | -12.1% | 1602.3 MB/s (1565–1658) | 1438.3 MB/s (1402–1525) | +11.4% |
| `vless-reality-vision` | 935.2 MB/s (762–1033) | - | - | 1541.7 MB/s (1259–1619) | - | - |
| `trojan-tls` | 1021.8 MB/s (631–1057) | 755.0 MB/s (724–1061) | +35.3% | 1561.5 MB/s (1508–1612) | 1410.8 MB/s (1340–1493) | +10.7% |
| `hysteria2` | 277.5 MB/s (271–290) | 251.4 MB/s (225–259) | +10.4% | 315.6 MB/s (308–331) | 300.3 MB/s (298–302) | +5.1% |
| `snell-v6` | 546.5 MB/s (431–631) | 528.3 MB/s (453–645) | +3.4% | 1063.8 MB/s (941–1086) | 873.3 MB/s (792–942) | +21.8% |
