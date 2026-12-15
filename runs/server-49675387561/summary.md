## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **2444.0 MB/s (2228–2718)** | 696.2 MB/s (694–723) | +251.0% | **2944.9 MB/s (2687–3027)** | 1224.2 MB/s (1148–1255) | +140.6% | 3.91 / 3.90 ms |
| `ss-chacha20` | **1292.8 MB/s (1216–1334)** | 660.3 MB/s (641–691) | +95.8% | **1736.6 MB/s (1591–1773)** | 1071.1 MB/s (990–1194) | +62.1% | 2.99 / 5.40 ms |
| `ss-2022` | **2201.4 MB/s (1971–2489)** | 1372.9 MB/s (1274–1440) | +60.3% | **2926.1 MB/s (2787–3099)** | 1909.5 MB/s (1646–2071) | +53.2% | 2.83 / 6.43 ms |
| `ss-2022-multi` | **2382.4 MB/s (2166–2422)** | 1324.0 MB/s (1260–1518) | +79.9% | **2869.7 MB/s (2794–2972)** | 1972.3 MB/s (1770–2120) | +45.5% | 3.64 / 3.29 ms |
| `vless-plain` | **3512.0 MB/s (3127–3685)** | 2915.2 MB/s (2818–2965) | +20.5% | **4000.1 MB/s (3786–4289)** | 3707.9 MB/s (3504–3987) | +7.9% | 2.88 / 3.71 ms |
| `vless-tls-vision` | **2101.8 MB/s (1947–2176)** | 845.6 MB/s (838–930) | +148.6% | **2742.3 MB/s (2612–2830)** | 1311.0 MB/s (1145–1319) | +109.2% | 6.14 / 5.87 ms |
| `vless-reality-vision` | **1253.4 MB/s (1220–1307)** | 816.2 MB/s (784–831) | +53.6% | **2618.5 MB/s (2595–2722)** | 1329.3 MB/s (1252–1429) | +97.0% | 3.89 / 25.94 ms |
| `trojan-tls` | **1811.1 MB/s (1793–1864)** | 851.4 MB/s (825–942) | +112.7% | **2531.5 MB/s (2478–2725)** | 1427.6 MB/s (1372–1495) | +77.3% | 5.58 / 12.40 ms |
| `hysteria2` | **654.8 MB/s (597–671)** | 480.4 MB/s (446–487) | +36.3% | **637.5 MB/s (502–668)** | 452.8 MB/s (390–496) | +40.8% | 2.55 / 3.29 ms |
| `snell-v6` | **1676.1 MB/s (1659–1782)** | 530.1 MB/s (523–568) | +216.2% | **2497.4 MB/s (2477–2724)** | 1045.4 MB/s (954–1093) | +138.9% | 4.09 / 5.84 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2444.0 MB/s (2228–2718) | 1100.0 MB/s (1061–1268) | +122.2% | 2944.9 MB/s (2687–3027) | 2334.5 MB/s (2148–2493) | +26.1% |
| `ss-chacha20` | 1292.8 MB/s (1216–1334) | 829.5 MB/s (774–877) | +55.9% | 1736.6 MB/s (1591–1773) | 1496.6 MB/s (1392–1573) | +16.0% |
| `ss-2022` | 2201.4 MB/s (1971–2489) | 1629.1 MB/s (1448–1799) | +35.1% | 2926.1 MB/s (2787–3099) | 2658.2 MB/s (2408–2760) | +10.1% |
| `ss-2022-multi` | 2382.4 MB/s (2166–2422) | - | - | 2869.7 MB/s (2794–2972) | - | - |
| `vless-plain` | 3512.0 MB/s (3127–3685) | 2584.4 MB/s (2286–2826) | +35.9% | 4000.1 MB/s (3786–4289) | 4195.9 MB/s (3672–4241) | -4.7% |
| `vless-tls-vision` | 2101.8 MB/s (1947–2176) | 1710.7 MB/s (1498–1803) | +22.9% | 2742.3 MB/s (2612–2830) | 2430.1 MB/s (2362–2482) | +12.8% |
| `vless-reality-vision` | 1253.4 MB/s (1220–1307) | - | - | 2618.5 MB/s (2595–2722) | - | - |
| `trojan-tls` | 1811.1 MB/s (1793–1864) | 1573.2 MB/s (1445–1638) | +15.1% | 2531.5 MB/s (2478–2725) | 2407.6 MB/s (2233–2504) | +5.1% |
| `hysteria2` | 654.8 MB/s (597–671) | 528.9 MB/s (513–537) | +23.8% | 637.5 MB/s (502–668) | 553.8 MB/s (523–567) | +15.1% |
| `snell-v6` | 1676.1 MB/s (1659–1782) | 1108.2 MB/s (1000–1177) | +51.2% | 2497.4 MB/s (2477–2724) | 2097.8 MB/s (1987–2223) | +19.0% |
