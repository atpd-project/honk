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
| `ss-aes256` | **2230.5 MB/s (2005–2614)** | 1259.4 MB/s (1175–1292) | +77.1% | **2950.0 MB/s (2707–3037)** | 1847.8 MB/s (1707–1878) | +59.6% | 2.90 / 2.66 ms |
| `ss-chacha20` | **995.8 MB/s (971–1246)** | 835.6 MB/s (754–882) | +19.2% | **1598.4 MB/s (1565–1673)** | 1274.8 MB/s (1252–1383) | +25.4% | 2.72 / 2.65 ms |
| `ss-2022` | **1676.9 MB/s (1508–2149)** | 1899.6 MB/s (1489–2069) | -11.7% | **2780.0 MB/s (2526–3134)** | 2388.4 MB/s (2279–2656) | +16.4% | 2.34 / 2.92 ms |
| `ss-2022-multi` | **1693.6 MB/s (1676–2228)** | 1866.4 MB/s (1532–1911) | -9.3% | **2771.3 MB/s (2535–2928)** | 2513.5 MB/s (2212–2570) | +10.3% | 2.38 / 2.83 ms |
| `vless-plain` | **5173.3 MB/s (4977–5406)** | 3269.7 MB/s (3085–3701) | +58.2% | **6220.5 MB/s (5697–6507)** | 4274.9 MB/s (4065–4554) | +45.5% | 2.19 / 2.74 ms |
| `vless-tls-vision` | **1912.2 MB/s (1859–2365)** | 1205.4 MB/s (1156–1390) | +58.6% | **2795.5 MB/s (2730–2865)** | 1727.6 MB/s (1699–1895) | +61.8% | 4.51 / 9.18 ms |
| `vless-reality-vision` | **1965.4 MB/s (1865–2212)** | 1137.1 MB/s (1096–1372) | +72.8% | **2693.5 MB/s (2674–2867)** | 1668.2 MB/s (1485–1740) | +61.5% | 4.32 / 27.41 ms |
| `trojan-tls` | **1934.9 MB/s (1729–2062)** | 1357.2 MB/s (1274–1502) | +42.6% | **3038.8 MB/s (2899–3089)** | 1897.0 MB/s (1829–2007) | +60.2% | 3.39 / 9.31 ms |
| `hysteria2` | **681.4 MB/s (630–697)** | 565.0 MB/s (525–578) | +20.6% | **692.7 MB/s (687–725)** | 478.0 MB/s (465–503) | +44.9% | 2.29 / 3.26 ms |
| `snell-v6` | **1329.8 MB/s (1255–1448)** | 971.9 MB/s (934–1081) | +36.8% | **2228.5 MB/s (2091–2338)** | 1512.3 MB/s (1453–1567) | +47.4% | 3.42 / 3.27 ms |
