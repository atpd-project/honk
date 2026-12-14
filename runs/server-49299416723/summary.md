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
| `ss-aes256` | **1183.7 MB/s (1148–1449)** | 408.9 MB/s (389–443) | +189.5% | **1747.4 MB/s (1476–1868)** | 793.7 MB/s (761–823) | +120.2% | 5.32 / 6.88 ms |
| `ss-chacha20` | **942.3 MB/s (764–982)** | 377.4 MB/s (366–458) | +149.7% | **1265.7 MB/s (1175–1296)** | 708.2 MB/s (658–752) | +78.7% | 5.32 / 5.36 ms |
| `ss-2022` | **1365.2 MB/s (1167–1561)** | 899.8 MB/s (870–941) | +51.7% | **1891.4 MB/s (1650–1927)** | 1341.9 MB/s (1260–1457) | +41.0% | 5.48 / 6.58 ms |
| `ss-2022-multi` | **1365.5 MB/s (1062–1505)** | 940.0 MB/s (886–995) | +45.3% | **1789.1 MB/s (1511–1957)** | 1312.4 MB/s (1265–1337) | +36.3% | 4.26 / 7.50 ms |
| `vless-plain` | **3121.8 MB/s (2899–3528)** | 2011.7 MB/s (1806–2189) | +55.2% | **3919.0 MB/s (3794–4131)** | 2730.8 MB/s (2678–2816) | +43.5% | 5.28 / 5.96 ms |
| `vless-tls-vision` | **1000.9 MB/s (759–1042)** | 511.8 MB/s (486–526) | +95.6% | **1585.5 MB/s (1469–1595)** | 843.9 MB/s (791–849) | +87.9% | 9.42 / 18.60 ms |
| `vless-reality-vision` | **855.6 MB/s (706–1011)** | 474.7 MB/s (462–531) | +80.2% | **1537.9 MB/s (1461–1622)** | 760.2 MB/s (746–807) | +102.3% | 13.95 / 35.39 ms |
| `trojan-tls` | **691.4 MB/s (672–721)** | 492.9 MB/s (478–556) | +40.3% | **1478.3 MB/s (1334–1588)** | 916.8 MB/s (880–923) | +61.2% | 7.85 / 19.98 ms |
| `hysteria2` | **286.4 MB/s (280–293)** | 266.1 MB/s (244–276) | +7.6% | **313.3 MB/s (313–322)** | 262.9 MB/s (238–269) | +19.1% | 5.37 / 6.52 ms |
| `snell-v6` | **550.2 MB/s (435–617)** | 374.5 MB/s (364–386) | +46.9% | **1042.5 MB/s (982–1075)** | 678.3 MB/s (627–701) | +53.7% | 7.08 / 6.83 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1183.7 MB/s (1148–1449) | 573.9 MB/s (493–775) | +106.3% | 1747.4 MB/s (1476–1868) | 1242.0 MB/s (1186–1297) | +40.7% |
| `ss-chacha20` | 942.3 MB/s (764–982) | 685.0 MB/s (676–690) | +37.6% | 1265.7 MB/s (1175–1296) | 1039.4 MB/s (1018–1096) | +21.8% |
| `ss-2022` | 1365.2 MB/s (1167–1561) | 769.7 MB/s (698–898) | +77.4% | 1891.4 MB/s (1650–1927) | 1367.2 MB/s (1299–1434) | +38.3% |
| `ss-2022-multi` | 1365.5 MB/s (1062–1505) | - | - | 1789.1 MB/s (1511–1957) | - | - |
| `vless-plain` | 3121.8 MB/s (2899–3528) | 1892.8 MB/s (1849–2195) | +64.9% | 3919.0 MB/s (3794–4131) | 3267.0 MB/s (3113–3462) | +20.0% |
| `vless-tls-vision` | 1000.9 MB/s (759–1042) | 790.8 MB/s (643–870) | +26.6% | 1585.5 MB/s (1469–1595) | 1363.6 MB/s (1295–1446) | +16.3% |
| `vless-reality-vision` | 855.6 MB/s (706–1011) | - | - | 1537.9 MB/s (1461–1622) | - | - |
| `trojan-tls` | 691.4 MB/s (672–721) | 784.6 MB/s (737–945) | -11.9% | 1478.3 MB/s (1334–1588) | 1391.0 MB/s (1354–1445) | +6.3% |
| `hysteria2` | 286.4 MB/s (280–293) | 264.2 MB/s (241–268) | +8.4% | 313.3 MB/s (313–322) | 300.9 MB/s (300–303) | +4.1% |
| `snell-v6` | 550.2 MB/s (435–617) | 488.8 MB/s (465–510) | +12.6% | 1042.5 MB/s (982–1075) | 891.6 MB/s (861–918) | +16.9% |
