## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.60 MiB` | **sing-box.exe**: `79.46 MiB` (`sing-box version 1.15.0-beta.1-reF1nd`) | **concord.exe**: `43.03 MiB`
- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

### 1. Functional E2E Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | HTTP proxy verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `routing-block` | **PASS** | blocked.invalid rejected |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared honk.exe backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **859.0 MB/s (546–1014)** | 381.9 MB/s (357–426) | +124.9% | **1176.7 MB/s (1034–1390)** | 646.2 MB/s (599–672) | +82.1% | 1.48 / 1.88 ms |
| `ss-chacha20` | **703.0 MB/s (464–736)** | 307.3 MB/s (283–345) | +128.8% | **903.0 MB/s (858–1031)** | 567.9 MB/s (537–584) | +59.0% | 1.46 / 1.89 ms |
| `ss-2022` | **852.5 MB/s (495–1168)** | 554.2 MB/s (346–646) | +53.8% | **1531.7 MB/s (1204–1641)** | 1159.1 MB/s (964–1228) | +32.2% | 1.49 / 1.80 ms |
| `vless-plain` | **1624.7 MB/s (1253–2367)** | 1012.5 MB/s (403–1595) | +60.5% | **2749.6 MB/s (2482–2894)** | 2379.4 MB/s (2128–2431) | +15.6% | 1.48 / 1.82 ms |
| `vless-tls-vision` | **718.6 MB/s (654–858)** | 440.8 MB/s (384–453) | +63.0% | **1231.9 MB/s (1134–1289)** | 652.0 MB/s (610–676) | +89.0% | 6.35 / 4.56 ms |
| `trojan-tls` | **448.5 MB/s (300–502)** | 285.2 MB/s (262–365) | +57.2% | **1328.7 MB/s (1054–1408)** | 666.0 MB/s (642–679) | +99.5% | 6.31 / 4.55 ms |
| `hysteria2` | **232.5 MB/s (198–248)** | 146.7 MB/s (134–162) | +58.4% | **210.7 MB/s (209–218)** | 159.7 MB/s (157–162) | +31.9% | 1.53 / 1.78 ms |
| `snell-v6` | **527.9 MB/s (270–606)** | 266.3 MB/s (252–337) | +98.2% | **1339.5 MB/s (1172–1356)** | 568.9 MB/s (519–581) | +135.5% | 1.60 / 2.39 ms |

### 3. Client Latency Breakdown (`shared honk.exe backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.65 / 0.81 ms | 1.48 / 1.88 ms |
| `ss-chacha20` | 0.63 / 0.83 ms | 1.46 / 1.89 ms |
| `ss-2022` | 0.65 / 0.88 ms | 1.49 / 1.80 ms |
| `vless-plain` | 0.61 / 0.81 ms | 1.48 / 1.82 ms |
| `vless-tls-vision` | 5.47 / 3.48 ms | 6.35 / 4.56 ms |
| `trojan-tls` | 5.43 / 3.54 ms | 6.31 / 4.55 ms |
| `hysteria2` | 0.45 / 0.58 ms | 1.53 / 1.78 ms |
| `snell-v6` | 0.64 / 0.90 ms | 1.60 / 2.39 ms |

### 4. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared honk.exe backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **859.0 MB/s (546–1014)** | 536.7 MB/s (363–667) | +60.1% | **1176.7 MB/s (1034–1390)** | 1092.4 MB/s (1033–1214) | +7.7% | 1.48 / 1.74 ms |
| `ss-chacha20` | **703.0 MB/s (464–736)** | 588.9 MB/s (379–635) | +19.4% | **903.0 MB/s (858–1031)** | 891.5 MB/s (818–972) | +1.3% | 1.46 / 1.51 ms |
| `ss-2022` | **852.5 MB/s (495–1168)** | 850.9 MB/s (658–1062) | +0.2% | **1531.7 MB/s (1204–1641)** | 1492.5 MB/s (1368–1592) | +2.6% | 1.49 / 1.51 ms |
| `vless-plain` | **1624.7 MB/s (1253–2367)** | 1320.0 MB/s (851–1571) | +23.1% | **2749.6 MB/s (2482–2894)** | 2240.3 MB/s (2002–2603) | +22.7% | 1.48 / 1.49 ms |
| `vless-tls-vision` | **718.6 MB/s (654–858)** | 616.3 MB/s (495–754) | +16.6% | **1231.9 MB/s (1134–1289)** | 1162.2 MB/s (1044–1246) | +6.0% | 6.35 / 4.05 ms |
| `trojan-tls` | **448.5 MB/s (300–502)** | 688.6 MB/s (461–829) | -34.9% | **1328.7 MB/s (1054–1408)** | 1316.6 MB/s (1245–1334) | +0.9% | 6.31 / 4.10 ms |
| `hysteria2` | **232.5 MB/s (198–248)** | 142.4 MB/s (132–154) | +63.3% | **210.7 MB/s (209–218)** | 138.0 MB/s (130–140) | +52.6% | 1.53 / 1.74 ms |
| `snell-v6` | **527.9 MB/s (270–606)** | 257.0 MB/s (226–340) | +105.4% | **1339.5 MB/s (1172–1356)** | 1156.6 MB/s (1060–1184) | +15.8% | 1.60 / 1.59 ms |
