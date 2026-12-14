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
| `ss-aes256` | **1412.4 MB/s (1360–1497)** | 426.9 MB/s (407–440) | +230.8% | **1691.5 MB/s (1467–1889)** | 795.6 MB/s (760–812) | +112.6% | 4.03 / 5.26 ms |
| `ss-chacha20` | **863.5 MB/s (785–1006)** | 400.6 MB/s (360–429) | +115.6% | **1251.9 MB/s (1073–1324)** | 681.3 MB/s (635–698) | +83.8% | 4.82 / 6.69 ms |
| `ss-2022` | **1596.7 MB/s (1345–1601)** | 869.9 MB/s (856–964) | +83.5% | **1942.2 MB/s (1822–1989)** | 1331.5 MB/s (1283–1365) | +45.9% | 4.77 / 6.36 ms |
| `ss-2022-multi` | **1438.2 MB/s (1269–1587)** | 862.2 MB/s (813–904) | +66.8% | **1879.2 MB/s (1588–1926)** | 1295.3 MB/s (1253–1407) | +45.1% | 4.47 / 4.64 ms |
| `vless-plain` | **3051.5 MB/s (2896–3501)** | 1851.7 MB/s (1798–2005) | +64.8% | **3908.1 MB/s (3517–3924)** | 2269.5 MB/s (2147–2439) | +72.2% | 4.07 / 5.44 ms |
| `vless-tls-vision` | **753.4 MB/s (729–987)** | 523.4 MB/s (473–551) | +43.9% | **1576.8 MB/s (1530–1653)** | 838.8 MB/s (802–883) | +88.0% | 9.88 / 16.56 ms |
| `vless-reality-vision` | **957.3 MB/s (682–1012)** | 492.0 MB/s (472–528) | +94.6% | **1576.0 MB/s (1425–1639)** | 812.4 MB/s (757–846) | +94.0% | 14.14 / 39.50 ms |
| `trojan-tls` | **970.9 MB/s (704–994)** | 560.9 MB/s (546–620) | +73.1% | **1468.1 MB/s (1405–1578)** | 925.4 MB/s (850–966) | +58.7% | 11.14 / 13.41 ms |
| `hysteria2` | **299.9 MB/s (277–315)** | 268.9 MB/s (261–289) | +11.5% | **321.3 MB/s (316–324)** | 271.4 MB/s (256–274) | +18.4% | 4.39 / 5.79 ms |
| `snell-v6` | **537.3 MB/s (443–617)** | 353.4 MB/s (331–401) | +52.1% | **1026.3 MB/s (1008–1039)** | 692.2 MB/s (675–721) | +48.3% | 5.96 / 6.84 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1412.4 MB/s (1360–1497) | 690.5 MB/s (554–781) | +104.5% | 1691.5 MB/s (1467–1889) | 1248.5 MB/s (1197–1304) | +35.5% |
| `ss-chacha20` | 863.5 MB/s (785–1006) | 529.5 MB/s (467–688) | +63.1% | 1251.9 MB/s (1073–1324) | 1084.3 MB/s (1011–1161) | +15.5% |
| `ss-2022` | 1596.7 MB/s (1345–1601) | 715.8 MB/s (708–994) | +123.1% | 1942.2 MB/s (1822–1989) | 1382.9 MB/s (1317–1423) | +40.4% |
| `ss-2022-multi` | 1438.2 MB/s (1269–1587) | - | - | 1879.2 MB/s (1588–1926) | - | - |
| `vless-plain` | 3051.5 MB/s (2896–3501) | 2144.6 MB/s (1962–2305) | +42.3% | 3908.1 MB/s (3517–3924) | 3228.6 MB/s (3122–3313) | +21.0% |
| `vless-tls-vision` | 753.4 MB/s (729–987) | 758.6 MB/s (730–790) | -0.7% | 1576.8 MB/s (1530–1653) | 1424.9 MB/s (1323–1474) | +10.7% |
| `vless-reality-vision` | 957.3 MB/s (682–1012) | - | - | 1576.0 MB/s (1425–1639) | - | - |
| `trojan-tls` | 970.9 MB/s (704–994) | 998.4 MB/s (923–1017) | -2.8% | 1468.1 MB/s (1405–1578) | 1409.9 MB/s (1353–1531) | +4.1% |
| `hysteria2` | 299.9 MB/s (277–315) | 254.0 MB/s (247–256) | +18.1% | 321.3 MB/s (316–324) | 301.2 MB/s (297–306) | +6.7% |
| `snell-v6` | 537.3 MB/s (443–617) | 487.2 MB/s (417–610) | +10.3% | 1026.3 MB/s (1008–1039) | 904.4 MB/s (842–934) | +13.5% |
