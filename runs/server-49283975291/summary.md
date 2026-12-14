## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `Intel(R) Xeon(R) 6975P-C` (4 vCPU, 15.3 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **2427.8 MB/s (2167–2518)** | 1168.1 MB/s (1053–1315) | +107.8% | **3013.7 MB/s (2484–3131)** | 1732.3 MB/s (1612–1765) | +74.0% | 2.61 / 3.11 ms |
| `ss-chacha20` | **1240.7 MB/s (1210–1291)** | 859.1 MB/s (723–918) | +44.4% | **1511.0 MB/s (1398–1623)** | 1250.8 MB/s (1204–1295) | +20.8% | 3.32 / 3.08 ms |
| `ss-2022` | **1930.7 MB/s (1429–2209)** | 1672.2 MB/s (1447–1877) | +15.5% | **2374.3 MB/s (2352–2566)** | 2276.5 MB/s (2111–2371) | +4.3% | 2.18 / 3.29 ms |
| `ss-2022-multi` | **1950.6 MB/s (1552–1973)** | 1575.0 MB/s (1419–1744) | +23.8% | **2368.1 MB/s (2169–2670)** | 2217.7 MB/s (2190–2250) | +6.8% | 2.54 / 3.79 ms |
| `vless-plain` | **4756.3 MB/s (4437–5242)** | 3092.4 MB/s (2695–3539) | +53.8% | **5583.6 MB/s (5199–6004)** | 4229.8 MB/s (4102–4298) | +32.0% | 2.44 / 2.83 ms |
| `vless-tls-vision` | **1826.4 MB/s (1702–2199)** | 1118.6 MB/s (1064–1215) | +63.3% | **2441.3 MB/s (2421–2604)** | 1658.9 MB/s (1631–1741) | +47.2% | 6.44 / 7.14 ms |
| `vless-reality-vision` | **1765.9 MB/s (1750–1775)** | 1192.3 MB/s (1094–1310) | +48.1% | **2415.7 MB/s (2297–2448)** | 1533.4 MB/s (1507–1586) | +57.5% | 5.81 / 21.77 ms |
| `trojan-tls` | **1790.3 MB/s (1733–2117)** | 1265.6 MB/s (1162–1369) | +41.5% | **2634.7 MB/s (2463–2809)** | 1804.8 MB/s (1666–1981) | +46.0% | 3.32 / 9.70 ms |
| `hysteria2` | **740.0 MB/s (736–778)** | 532.4 MB/s (501–546) | +39.0% | **711.5 MB/s (698–743)** | 477.5 MB/s (441–496) | +49.0% | 2.66 / 2.98 ms |
| `snell-v6` | **1480.5 MB/s (1255–1552)** | 951.9 MB/s (912–1037) | +55.5% | **1991.7 MB/s (1938–2086)** | 1450.7 MB/s (1423–1605) | +37.3% | 3.24 / 3.42 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2427.8 MB/s (2167–2518) | 1285.5 MB/s (1273–1320) | +88.9% | 3013.7 MB/s (2484–3131) | 2357.4 MB/s (2154–2440) | +27.8% |
| `ss-chacha20` | 1240.7 MB/s (1210–1291) | 882.5 MB/s (824–921) | +40.6% | 1511.0 MB/s (1398–1623) | 1491.0 MB/s (1466–1502) | +1.3% |
| `ss-2022` | 1930.7 MB/s (1429–2209) | 1780.1 MB/s (1544–1888) | +8.5% | 2374.3 MB/s (2352–2566) | 2649.0 MB/s (2558–2676) | -10.4% |
| `ss-2022-multi` | 1950.6 MB/s (1552–1973) | - | - | 2368.1 MB/s (2169–2670) | - | - |
| `vless-plain` | 4756.3 MB/s (4437–5242) | 3946.7 MB/s (3230–4253) | +20.5% | 5583.6 MB/s (5199–6004) | 5327.9 MB/s (4879–5548) | +4.8% |
| `vless-tls-vision` | 1826.4 MB/s (1702–2199) | 1887.1 MB/s (1543–2114) | -3.2% | 2441.3 MB/s (2421–2604) | 2434.3 MB/s (2335–2478) | +0.3% |
| `vless-reality-vision` | 1765.9 MB/s (1750–1775) | - | - | 2415.7 MB/s (2297–2448) | - | - |
| `trojan-tls` | 1790.3 MB/s (1733–2117) | 1781.3 MB/s (1678–1915) | +0.5% | 2634.7 MB/s (2463–2809) | 2479.0 MB/s (2405–2595) | +6.3% |
| `hysteria2` | 740.0 MB/s (736–778) | 625.1 MB/s (616–644) | +18.4% | 711.5 MB/s (698–743) | 668.0 MB/s (659–678) | +6.5% |
| `snell-v6` | 1480.5 MB/s (1255–1552) | 1311.8 MB/s (1185–1429) | +12.9% | 1991.7 MB/s (1938–2086) | 1728.2 MB/s (1678–1846) | +15.2% |
