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
| `ss-aes256` | **1618.9 MB/s (1574–1671)** | 757.4 MB/s (689–797) | +113.7% | **2107.8 MB/s (2042–2216)** | 1299.7 MB/s (1252–1344) | +62.2% | 3.88 / 4.10 ms |
| `ss-chacha20` | **928.7 MB/s (912–963)** | 566.0 MB/s (515–594) | +64.1% | **1199.2 MB/s (1152–1228)** | 931.5 MB/s (889–971) | +28.7% | 3.82 / 5.48 ms |
| `ss-2022` | **1882.0 MB/s (1656–1974)** | 1386.7 MB/s (1173–1448) | +35.7% | **2386.3 MB/s (2146–2499)** | 1743.0 MB/s (1633–1928) | +36.9% | 3.24 / 5.63 ms |
| `ss-2022-multi` | **1828.6 MB/s (1658–1961)** | 1385.8 MB/s (1137–1481) | +32.0% | **2342.1 MB/s (2214–2477)** | 1813.5 MB/s (1745–1924) | +29.1% | 3.25 / 4.80 ms |
| `vless-plain` | **3395.9 MB/s (3198–3559)** | 2497.3 MB/s (2200–2714) | +36.0% | **4448.0 MB/s (4397–4659)** | 3168.3 MB/s (2902–3360) | +40.4% | 3.38 / 4.45 ms |
| `vless-tls-vision` | **1383.2 MB/s (1372–1779)** | 809.8 MB/s (772–859) | +70.8% | **2032.8 MB/s (1911–2101)** | 1197.0 MB/s (1176–1278) | +69.8% | 10.01 / 8.33 ms |
| `vless-reality-vision` | **1369.7 MB/s (1202–1467)** | 752.2 MB/s (674–823) | +82.1% | **1971.0 MB/s (1902–2044)** | 1177.3 MB/s (1128–1211) | +67.4% | 13.47 / 35.06 ms |
| `trojan-tls` | **1453.8 MB/s (1217–1519)** | 852.9 MB/s (810–897) | +70.4% | **2137.0 MB/s (1998–2183)** | 1370.0 MB/s (1244–1400) | +56.0% | 7.33 / 12.91 ms |
| `hysteria2` | **486.2 MB/s (429–498)** | 373.3 MB/s (301–422) | +30.2% | **507.9 MB/s (496–530)** | 345.1 MB/s (273–378) | +47.2% | 3.97 / 4.60 ms |
| `snell-v6` | **867.1 MB/s (812–936)** | 626.4 MB/s (606–769) | +38.4% | **1538.4 MB/s (1468–1643)** | 1128.4 MB/s (1069–1172) | +36.3% | 5.10 / 4.75 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1618.9 MB/s (1574–1671) | 1000.4 MB/s (813–1138) | +61.8% | 2107.8 MB/s (2042–2216) | 1851.4 MB/s (1827–1932) | +13.8% |
| `ss-chacha20` | 928.7 MB/s (912–963) | 642.1 MB/s (587–785) | +44.6% | 1199.2 MB/s (1152–1228) | 1122.5 MB/s (1094–1149) | +6.8% |
| `ss-2022` | 1882.0 MB/s (1656–1974) | 1337.6 MB/s (1284–1403) | +40.7% | 2386.3 MB/s (2146–2499) | 1975.5 MB/s (1923–2037) | +20.8% |
| `ss-2022-multi` | 1828.6 MB/s (1658–1961) | - | - | 2342.1 MB/s (2214–2477) | - | - |
| `vless-plain` | 3395.9 MB/s (3198–3559) | 2775.2 MB/s (2730–2915) | +22.4% | 4448.0 MB/s (4397–4659) | 3953.7 MB/s (3688–4177) | +12.5% |
| `vless-tls-vision` | 1383.2 MB/s (1372–1779) | 1365.0 MB/s (1259–1428) | +1.3% | 2032.8 MB/s (1911–2101) | 1847.7 MB/s (1807–1955) | +10.0% |
| `vless-reality-vision` | 1369.7 MB/s (1202–1467) | - | - | 1971.0 MB/s (1902–2044) | - | - |
| `trojan-tls` | 1453.8 MB/s (1217–1519) | 1184.3 MB/s (1061–1379) | +22.8% | 2137.0 MB/s (1998–2183) | 2005.8 MB/s (1912–2025) | +6.5% |
| `hysteria2` | 486.2 MB/s (429–498) | 416.0 MB/s (373–426) | +16.9% | 507.9 MB/s (496–530) | 464.3 MB/s (454–473) | +9.4% |
| `snell-v6` | 867.1 MB/s (812–936) | 837.2 MB/s (732–866) | +3.6% | 1538.4 MB/s (1468–1643) | 1409.9 MB/s (1289–1460) | +9.1% |
