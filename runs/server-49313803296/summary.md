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
| `ss-aes256` | **1811.6 MB/s (1749–2082)** | 547.3 MB/s (540–609) | +231.0% | **2427.4 MB/s (2179–2457)** | 1060.0 MB/s (1006–1130) | +129.0% | 3.81 / 4.60 ms |
| `ss-chacha20` | **1169.8 MB/s (1093–1245)** | 533.1 MB/s (510–575) | +119.4% | **1518.0 MB/s (1358–1614)** | 927.5 MB/s (871–981) | +63.7% | 3.71 / 7.59 ms |
| `ss-2022` | **1887.2 MB/s (1672–1980)** | 1241.3 MB/s (1137–1248) | +52.0% | **2654.7 MB/s (2462–2698)** | 1631.3 MB/s (1514–1824) | +62.7% | 3.20 / 4.61 ms |
| `ss-2022-multi` | **1720.7 MB/s (1667–2027)** | 1168.1 MB/s (1102–1283) | +47.3% | **2678.1 MB/s (2560–2764)** | 1736.8 MB/s (1457–1774) | +54.2% | 3.25 / 3.22 ms |
| `vless-plain` | **4185.4 MB/s (4119–4391)** | 2655.6 MB/s (2579–2770) | +57.6% | **5002.3 MB/s (4724–5073)** | 3401.1 MB/s (2968–3427) | +47.1% | 3.31 / 4.50 ms |
| `vless-tls-vision` | **1119.0 MB/s (960–1157)** | 709.5 MB/s (665–845) | +57.7% | **2130.2 MB/s (2083–2190)** | 1079.7 MB/s (919–1181) | +97.3% | 7.06 / 14.71 ms |
| `vless-reality-vision` | **1138.2 MB/s (906–1221)** | 665.7 MB/s (643–695) | +71.0% | **2096.5 MB/s (1801–2254)** | 1035.6 MB/s (977–1085) | +102.4% | 4.70 / 29.08 ms |
| `trojan-tls` | **1047.4 MB/s (880–1173)** | 737.7 MB/s (713–745) | +42.0% | **2128.2 MB/s (2002–2192)** | 1124.9 MB/s (1075–1245) | +89.2% | 4.94 / 11.62 ms |
| `hysteria2` | **455.1 MB/s (416–474)** | 390.0 MB/s (363–394) | +16.7% | **449.4 MB/s (382–465)** | 364.5 MB/s (325–380) | +23.3% | 4.33 / 4.39 ms |
| `snell-v6` | **700.3 MB/s (662–762)** | 497.1 MB/s (437–500) | +40.9% | **1401.5 MB/s (1329–1418)** | 866.4 MB/s (819–900) | +61.8% | 4.95 / 5.69 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1811.6 MB/s (1749–2082) | 924.8 MB/s (747–931) | +95.9% | 2427.4 MB/s (2179–2457) | 1764.9 MB/s (1694–1843) | +37.5% |
| `ss-chacha20` | 1169.8 MB/s (1093–1245) | 673.6 MB/s (601–791) | +73.7% | 1518.0 MB/s (1358–1614) | 1314.5 MB/s (1252–1380) | +15.5% |
| `ss-2022` | 1887.2 MB/s (1672–1980) | 1232.2 MB/s (1113–1289) | +53.2% | 2654.7 MB/s (2462–2698) | 2166.3 MB/s (2101–2208) | +22.5% |
| `ss-2022-multi` | 1720.7 MB/s (1667–2027) | - | - | 2678.1 MB/s (2560–2764) | - | - |
| `vless-plain` | 4185.4 MB/s (4119–4391) | 2689.3 MB/s (2560–3144) | +55.6% | 5002.3 MB/s (4724–5073) | 4150.6 MB/s (3848–4305) | +20.5% |
| `vless-tls-vision` | 1119.0 MB/s (960–1157) | 1276.2 MB/s (1236–1318) | -12.3% | 2130.2 MB/s (2083–2190) | 2062.0 MB/s (1942–2212) | +3.3% |
| `vless-reality-vision` | 1138.2 MB/s (906–1221) | - | - | 2096.5 MB/s (1801–2254) | - | - |
| `trojan-tls` | 1047.4 MB/s (880–1173) | 1266.3 MB/s (1234–1342) | -17.3% | 2128.2 MB/s (2002–2192) | 2059.1 MB/s (1905–2118) | +3.4% |
| `hysteria2` | 455.1 MB/s (416–474) | 413.5 MB/s (383–434) | +10.1% | 449.4 MB/s (382–465) | 474.7 MB/s (470–486) | -5.3% |
| `snell-v6` | 700.3 MB/s (662–762) | 710.8 MB/s (657–753) | -1.5% | 1401.5 MB/s (1329–1418) | 1240.2 MB/s (1223–1394) | +13.0% |
