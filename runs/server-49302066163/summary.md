## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1631.6 MB/s (1435–1699)** | 717.0 MB/s (688–758) | +127.6% | **2001.5 MB/s (1638–2093)** | 1271.2 MB/s (1238–1356) | +57.4% | 3.07 / 4.71 ms |
| `ss-chacha20` | **944.7 MB/s (868–961)** | 560.1 MB/s (521–623) | +68.7% | **1219.1 MB/s (1045–1265)** | 932.3 MB/s (884–1002) | +30.8% | 3.85 / 5.39 ms |
| `ss-2022` | **1905.2 MB/s (1850–1952)** | 1301.1 MB/s (1142–1364) | +46.4% | **2377.4 MB/s (2178–2384)** | 1707.5 MB/s (1665–1871) | +39.2% | 4.13 / 4.08 ms |
| `ss-2022-multi` | **2040.4 MB/s (1809–2213)** | 1412.4 MB/s (1133–1483) | +44.5% | **2310.2 MB/s (2276–2379)** | 1815.8 MB/s (1644–1911) | +27.2% | 3.96 / 4.48 ms |
| `vless-plain` | **3182.1 MB/s (3055–3554)** | 2455.2 MB/s (2227–2578) | +29.6% | **4438.8 MB/s (4180–4648)** | 3211.9 MB/s (3151–3319) | +38.2% | 3.39 / 4.79 ms |
| `vless-tls-vision` | **1433.8 MB/s (1313–1795)** | 810.7 MB/s (760–818) | +76.9% | **2047.3 MB/s (1957–2138)** | 1263.3 MB/s (1173–1314) | +62.1% | 7.61 / 16.82 ms |
| `vless-reality-vision` | **1356.9 MB/s (1346–1474)** | 773.2 MB/s (668–810) | +75.5% | **2000.4 MB/s (1908–2143)** | 1133.9 MB/s (1001–1179) | +76.4% | 11.27 / 34.63 ms |
| `trojan-tls` | **1397.8 MB/s (1205–1459)** | 845.8 MB/s (743–870) | +65.3% | **2054.5 MB/s (1917–2138)** | 1349.7 MB/s (1334–1420) | +52.2% | 6.10 / 7.44 ms |
| `hysteria2` | **434.4 MB/s (426–483)** | 378.3 MB/s (366–400) | +14.8% | **501.6 MB/s (487–503)** | 367.5 MB/s (362–372) | +36.5% | 3.92 / 4.40 ms |
| `snell-v6` | **870.3 MB/s (770–1007)** | 617.4 MB/s (607–706) | +41.0% | **1577.6 MB/s (1516–1595)** | 1075.9 MB/s (998–1118) | +46.6% | 4.67 / 5.54 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1631.6 MB/s (1435–1699) | 965.0 MB/s (838–1066) | +69.1% | 2001.5 MB/s (1638–2093) | 1898.4 MB/s (1811–1968) | +5.4% |
| `ss-chacha20` | 944.7 MB/s (868–961) | 637.9 MB/s (614–742) | +48.1% | 1219.1 MB/s (1045–1265) | 1163.2 MB/s (1096–1201) | +4.8% |
| `ss-2022` | 1905.2 MB/s (1850–1952) | 1270.6 MB/s (1149–1386) | +49.9% | 2377.4 MB/s (2178–2384) | 1960.7 MB/s (1757–2017) | +21.3% |
| `ss-2022-multi` | 2040.4 MB/s (1809–2213) | - | - | 2310.2 MB/s (2276–2379) | - | - |
| `vless-plain` | 3182.1 MB/s (3055–3554) | 2862.0 MB/s (2696–3145) | +11.2% | 4438.8 MB/s (4180–4648) | 3910.9 MB/s (3724–4088) | +13.5% |
| `vless-tls-vision` | 1433.8 MB/s (1313–1795) | 1292.6 MB/s (1053–1421) | +10.9% | 2047.3 MB/s (1957–2138) | 1879.8 MB/s (1759–1939) | +8.9% |
| `vless-reality-vision` | 1356.9 MB/s (1346–1474) | - | - | 2000.4 MB/s (1908–2143) | - | - |
| `trojan-tls` | 1397.8 MB/s (1205–1459) | 1179.0 MB/s (1018–1276) | +18.6% | 2054.5 MB/s (1917–2138) | 1495.7 MB/s (1398–1638) | +37.4% |
| `hysteria2` | 434.4 MB/s (426–483) | 413.6 MB/s (370–421) | +5.0% | 501.6 MB/s (487–503) | 464.9 MB/s (449–479) | +7.9% |
| `snell-v6` | 870.3 MB/s (770–1007) | 794.7 MB/s (762–799) | +9.5% | 1577.6 MB/s (1516–1595) | 1355.5 MB/s (1302–1402) | +16.4% |
