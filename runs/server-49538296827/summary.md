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
| `ss-aes256` | **1913.8 MB/s (1808–1971)** | 821.1 MB/s (683–855) | +133.1% | **2682.8 MB/s (2170–2788)** | 1427.9 MB/s (1372–1476) | +87.9% | 2.86 / 4.05 ms |
| `ss-chacha20` | **1124.7 MB/s (1035–1167)** | 684.0 MB/s (616–740) | +64.4% | **1370.5 MB/s (1280–1399)** | 1058.5 MB/s (1004–1090) | +29.5% | 2.87 / 4.03 ms |
| `ss-2022` | **2055.0 MB/s (1817–2260)** | 1279.4 MB/s (1147–1364) | +60.6% | **2655.7 MB/s (2558–2880)** | 1700.0 MB/s (1614–1960) | +56.2% | 2.89 / 6.08 ms |
| `ss-2022-multi` | **2004.1 MB/s (1832–2134)** | 1392.0 MB/s (1272–1459) | +44.0% | **2701.4 MB/s (2448–2799)** | 1990.0 MB/s (1768–2124) | +35.8% | 3.09 / 4.42 ms |
| `vless-plain` | **3143.6 MB/s (2467–3518)** | 2363.9 MB/s (2194–2918) | +33.0% | **4275.8 MB/s (3820–5068)** | 3517.7 MB/s (3401–4004) | +21.5% | 3.44 / 4.82 ms |
| `vless-tls-vision` | **1840.7 MB/s (1798–2132)** | 905.0 MB/s (847–962) | +103.4% | **2535.3 MB/s (2380–2712)** | 1431.0 MB/s (1346–1530) | +77.2% | 5.98 / 13.66 ms |
| `vless-reality-vision` | **1616.7 MB/s (1412–1734)** | 744.3 MB/s (709–882) | +117.2% | **2378.5 MB/s (2175–2413)** | 1312.4 MB/s (1217–1378) | +81.2% | 6.42 / 29.98 ms |
| `trojan-tls` | **1783.8 MB/s (1727–1876)** | 874.9 MB/s (827–891) | +103.9% | **2533.8 MB/s (2285–2571)** | 1419.5 MB/s (1300–1512) | +78.5% | 5.50 / 6.57 ms |
| `hysteria2` | **581.9 MB/s (489–596)** | 405.8 MB/s (381–447) | +43.4% | **595.2 MB/s (576–598)** | 384.7 MB/s (372–405) | +54.7% | 3.25 / 3.69 ms |
| `snell-v6` | **1635.1 MB/s (1542–1844)** | 705.0 MB/s (658–719) | +131.9% | **2265.0 MB/s (2133–2296)** | 1171.6 MB/s (1082–1190) | +93.3% | 3.53 / 4.62 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1913.8 MB/s (1808–1971) | 1032.0 MB/s (1021–1337) | +85.4% | 2682.8 MB/s (2170–2788) | 1943.8 MB/s (1901–2110) | +38.0% |
| `ss-chacha20` | 1124.7 MB/s (1035–1167) | 698.1 MB/s (597–824) | +61.1% | 1370.5 MB/s (1280–1399) | 1216.0 MB/s (1159–1298) | +12.7% |
| `ss-2022` | 2055.0 MB/s (1817–2260) | 1489.1 MB/s (1204–1543) | +38.0% | 2655.7 MB/s (2558–2880) | 2166.0 MB/s (1958–2211) | +22.6% |
| `ss-2022-multi` | 2004.1 MB/s (1832–2134) | - | - | 2701.4 MB/s (2448–2799) | - | - |
| `vless-plain` | 3143.6 MB/s (2467–3518) | 2806.6 MB/s (2648–3040) | +12.0% | 4275.8 MB/s (3820–5068) | 4497.6 MB/s (4320–5002) | -4.9% |
| `vless-tls-vision` | 1840.7 MB/s (1798–2132) | 1615.0 MB/s (1484–1698) | +14.0% | 2535.3 MB/s (2380–2712) | 2165.4 MB/s (2072–2259) | +17.1% |
| `vless-reality-vision` | 1616.7 MB/s (1412–1734) | - | - | 2378.5 MB/s (2175–2413) | - | - |
| `trojan-tls` | 1783.8 MB/s (1727–1876) | 1285.6 MB/s (1177–1346) | +38.8% | 2533.8 MB/s (2285–2571) | 2198.5 MB/s (2127–2232) | +15.3% |
| `hysteria2` | 581.9 MB/s (489–596) | 439.6 MB/s (394–463) | +32.4% | 595.2 MB/s (576–598) | 495.6 MB/s (463–525) | +20.1% |
| `snell-v6` | 1635.1 MB/s (1542–1844) | 954.8 MB/s (853–980) | +71.2% | 2265.0 MB/s (2133–2296) | 1736.8 MB/s (1519–1811) | +30.4% |
