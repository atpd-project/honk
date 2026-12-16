## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.60 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`) | **concord.exe**: `43.03 MiB`
- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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

### 2. Dual-End Self-Hosting Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1129.4 MB/s (774–1137)** | 360.8 MB/s (222–386) | +213.0% | **1280.8 MB/s (1237–1291)** | 695.5 MB/s (671–716) | +84.1% | 1.83 / 13.84 ms |
| `ss-chacha20` | **706.7 MB/s (584–729)** | 313.9 MB/s (235–430) | +125.1% | **783.1 MB/s (771–862)** | 574.5 MB/s (568–589) | +36.3% | 1.65 / 12.78 ms |
| `ss-2022` | **1530.5 MB/s (1428–1561)** | 361.1 MB/s (267–397) | +323.9% | **1674.2 MB/s (1571–1855)** | 1206.9 MB/s (1012–1375) | +38.7% | 7.09 / 15.65 ms |
| `vless-plain` | **1945.3 MB/s (976–2035)** | 668.0 MB/s (451–854) | +191.2% | **2474.9 MB/s (2194–2607)** | 1967.2 MB/s (1687–2048) | +25.8% | 1.66 / 15.54 ms |
| `vless-tls-vision` | **938.4 MB/s (620–1008)** | 519.1 MB/s (416–573) | +80.8% | **1278.7 MB/s (1164–1297)** | 733.4 MB/s (680–770) | +74.3% | 15.84 / 15.31 ms |
| `trojan-tls` | **328.5 MB/s (262–466)** | 542.4 MB/s (400–582) | -39.4% | **1516.6 MB/s (1058–1574)** | 750.6 MB/s (703–761) | +102.1% | 5.77 / 15.13 ms |
| `hysteria2` | **243.3 MB/s (236–271)** | 99.0 MB/s (92–102) | +145.8% | **261.9 MB/s (254–275)** | 134.5 MB/s (133–135) | +94.7% | 11.08 / 13.73 ms |
| `snell-v6` | **488.6 MB/s (332–777)** | 394.5 MB/s (354–400) | +23.9% | **1330.4 MB/s (1211–1404)** | 629.2 MB/s (605–651) | +111.4% | 1.93 / 15.58 ms |

### 3. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared honk.exe backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1129.4 MB/s (774–1137)** | 511.9 MB/s (481–619) | +120.6% | **1280.8 MB/s (1237–1291)** | 780.3 MB/s (727–803) | +64.1% | 1.83 / 12.08 ms |
| `ss-chacha20` | **706.7 MB/s (584–729)** | 374.6 MB/s (297–430) | +88.7% | **783.1 MB/s (771–862)** | 619.2 MB/s (581–624) | +26.5% | 1.65 / 12.03 ms |
| `ss-2022` | **1530.5 MB/s (1428–1561)** | 624.1 MB/s (455–751) | +145.2% | **1674.2 MB/s (1571–1855)** | 1244.5 MB/s (1119–1323) | +34.5% | 7.09 / 11.60 ms |
| `vless-plain` | **1945.3 MB/s (976–2035)** | 881.8 MB/s (593–1617) | +120.6% | **2474.9 MB/s (2194–2607)** | 1959.0 MB/s (1555–2026) | +26.3% | 1.66 / 11.84 ms |
| `vless-tls-vision` | **938.4 MB/s (620–1008)** | 412.5 MB/s (375–501) | +127.5% | **1278.7 MB/s (1164–1297)** | 685.0 MB/s (601–721) | +86.7% | 15.84 / 13.97 ms |
| `trojan-tls` | **328.5 MB/s (262–466)** | 274.6 MB/s (249–333) | +19.6% | **1516.6 MB/s (1058–1574)** | 783.4 MB/s (680–828) | +93.6% | 5.77 / 14.08 ms |
| `hysteria2` | **243.3 MB/s (236–271)** | 203.7 MB/s (194–207) | +19.4% | **261.9 MB/s (254–275)** | 236.2 MB/s (233–239) | +10.9% | 11.08 / 6.83 ms |
| `snell-v6` | **488.6 MB/s (332–777)** | 213.1 MB/s (198–349) | +129.2% | **1330.4 MB/s (1211–1404)** | 676.2 MB/s (629–710) | +96.7% | 1.93 / 12.11 ms |

### 4. Client Latency Breakdown (`shared honk.exe backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.80 / 10.95 ms | 1.83 / 12.08 ms |
| `ss-chacha20` | 0.70 / 10.95 ms | 1.65 / 12.03 ms |
| `ss-2022` | 5.88 / 10.54 ms | 7.09 / 11.60 ms |
| `vless-plain` | 0.67 / 10.71 ms | 1.66 / 11.84 ms |
| `vless-tls-vision` | 14.86 / 12.75 ms | 15.84 / 13.97 ms |
| `trojan-tls` | 4.68 / 12.90 ms | 5.77 / 14.08 ms |
| `hysteria2` | 9.97 / 5.44 ms | 11.08 / 6.83 ms |
| `snell-v6` | 0.74 / 10.74 ms | 1.93 / 12.11 ms |

### 5. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared honk.exe backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1129.4 MB/s (774–1137)** | 602.4 MB/s (494–1160) | +87.5% | **1280.8 MB/s (1237–1291)** | 1309.8 MB/s (1206–1419) | -2.2% | 1.83 / 1.73 ms |
| `ss-chacha20` | **706.7 MB/s (584–729)** | 556.8 MB/s (502–650) | +26.9% | **783.1 MB/s (771–862)** | 920.4 MB/s (914–944) | -14.9% | 1.65 / 1.56 ms |
| `ss-2022` | **1530.5 MB/s (1428–1561)** | 895.1 MB/s (662–1502) | +71.0% | **1674.2 MB/s (1571–1855)** | 1597.3 MB/s (945–1662) | +4.8% | 7.09 / 10.92 ms |
| `vless-plain` | **1945.3 MB/s (976–2035)** | 1131.9 MB/s (746–1862) | +71.9% | **2474.9 MB/s (2194–2607)** | 2149.2 MB/s (1966–2207) | +15.2% | 1.66 / 1.84 ms |
| `vless-tls-vision` | **938.4 MB/s (620–1008)** | 926.9 MB/s (743–985) | +1.2% | **1278.7 MB/s (1164–1297)** | 1294.3 MB/s (1125–1341) | -1.2% | 15.84 / 3.89 ms |
| `trojan-tls` | **328.5 MB/s (262–466)** | 425.2 MB/s (350–703) | -22.7% | **1516.6 MB/s (1058–1574)** | 1288.3 MB/s (1204–1379) | +17.7% | 5.77 / 3.87 ms |
| `hysteria2` | **243.3 MB/s (236–271)** | 190.9 MB/s (180–215) | +27.4% | **261.9 MB/s (254–275)** | 195.1 MB/s (189–200) | +34.2% | 11.08 / 1.74 ms |
| `snell-v6` | **488.6 MB/s (332–777)** | 272.1 MB/s (214–356) | +79.6% | **1330.4 MB/s (1211–1404)** | 1080.4 MB/s (897–1214) | +23.1% | 1.93 / 1.97 ms |

### 6. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **637.2 MB/s (552–780)** | 360.8 MB/s (222–386) | +76.6% | **760.4 MB/s (706–777)** | 695.5 MB/s (671–716) | +9.3% | 1.82 / 13.84 ms |
| `ss-chacha20` | **518.3 MB/s (509–541)** | 313.9 MB/s (235–430) | +65.1% | **641.6 MB/s (621–659)** | 574.5 MB/s (568–589) | +11.7% | 7.05 / 12.78 ms |
| `ss-2022` | **680.4 MB/s (579–1203)** | 361.1 MB/s (267–397) | +88.5% | **1221.5 MB/s (1076–1311)** | 1206.9 MB/s (1012–1375) | +1.2% | 1.91 / 15.65 ms |
| `vless-plain` | **1194.5 MB/s (841–1851)** | 668.0 MB/s (451–854) | +78.8% | **1996.0 MB/s (1673–2241)** | 1967.2 MB/s (1687–2048) | +1.5% | 1.78 / 15.54 ms |
| `vless-tls-vision` | **563.3 MB/s (474–717)** | 519.1 MB/s (416–573) | +8.5% | **802.4 MB/s (780–824)** | 733.4 MB/s (680–770) | +9.4% | 4.46 / 15.31 ms |
| `trojan-tls` | **569.6 MB/s (419–771)** | 542.4 MB/s (400–582) | +5.0% | **898.5 MB/s (792–922)** | 750.6 MB/s (703–761) | +19.7% | 14.60 / 15.13 ms |
| `hysteria2` | **117.5 MB/s (112–120)** | 99.0 MB/s (92–102) | +18.8% | **136.6 MB/s (136–141)** | 134.5 MB/s (133–135) | +1.6% | 1.95 / 13.73 ms |
| `snell-v6` | **664.4 MB/s (508–847)** | 394.5 MB/s (354–400) | +68.4% | **1141.5 MB/s (1013–1159)** | 629.2 MB/s (605–651) | +81.4% | 2.21 / 15.58 ms |

### 7. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.66 / 12.66 ms | 1.82 / 13.84 ms |
| `ss-chacha20` | 5.76 / 11.41 ms | 7.05 / 12.78 ms |
| `ss-2022` | 0.70 / 14.57 ms | 1.91 / 15.65 ms |
| `vless-plain` | 0.70 / 14.25 ms | 1.78 / 15.54 ms |
| `vless-tls-vision` | 3.36 / 14.02 ms | 4.46 / 15.31 ms |
| `trojan-tls` | 13.47 / 13.95 ms | 14.60 / 15.13 ms |
| `hysteria2` | 0.50 / 12.21 ms | 1.95 / 13.73 ms |
| `snell-v6` | 0.81 / 14.03 ms | 2.21 / 15.58 ms |

### 8. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **637.2 MB/s (552–780)** | 474.0 MB/s (433–812) | +34.4% | **760.4 MB/s (706–777)** | 777.1 MB/s (770–848) | -2.1% | 1.82 / 1.87 ms |
| `ss-chacha20` | **518.3 MB/s (509–541)** | 490.4 MB/s (318–666) | +5.7% | **641.6 MB/s (621–659)** | 667.2 MB/s (617–681) | -3.8% | 7.05 / 1.93 ms |
| `ss-2022` | **680.4 MB/s (579–1203)** | 534.6 MB/s (457–1278) | +27.3% | **1221.5 MB/s (1076–1311)** | 1259.0 MB/s (1187–1393) | -3.0% | 1.91 / 2.08 ms |
| `vless-plain` | **1194.5 MB/s (841–1851)** | 703.7 MB/s (666–1041) | +69.7% | **1996.0 MB/s (1673–2241)** | 1674.0 MB/s (1519–1992) | +19.2% | 1.78 / 1.85 ms |
| `vless-tls-vision` | **563.3 MB/s (474–717)** | 622.7 MB/s (460–770) | -9.5% | **802.4 MB/s (780–824)** | 807.7 MB/s (767–826) | -0.7% | 4.46 / 2.86 ms |
| `trojan-tls` | **569.6 MB/s (419–771)** | 683.5 MB/s (514–819) | -16.7% | **898.5 MB/s (792–922)** | 877.7 MB/s (816–892) | +2.4% | 14.60 / 13.89 ms |
| `hysteria2` | **117.5 MB/s (112–120)** | 91.8 MB/s (83–101) | +28.1% | **136.6 MB/s (136–141)** | 69.4 MB/s (68–72) | +96.7% | 1.95 / 3.79 ms |
| `snell-v6` | **664.4 MB/s (508–847)** | 776.7 MB/s (613–821) | -14.5% | **1141.5 MB/s (1013–1159)** | 1049.1 MB/s (1000–1077) | +8.8% | 2.21 / 7.98 ms |
