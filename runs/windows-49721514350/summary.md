## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.59 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`) | **concord.exe**: `43.03 MiB`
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

### 2. Dual-End Self-Hosting Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **934.0 MB/s (756–1052)** | 317.6 MB/s (220–342) | +194.1% | **1221.8 MB/s (1116–1353)** | 542.0 MB/s (525–563) | +125.4% | 1.47 / 1.99 ms |
| `ss-chacha20` | **705.8 MB/s (523–815)** | 262.1 MB/s (244–323) | +169.3% | **944.3 MB/s (887–1081)** | 494.9 MB/s (469–521) | +90.8% | 1.47 / 2.01 ms |
| `ss-2022` | **1237.5 MB/s (744–1417)** | 607.5 MB/s (446–722) | +103.7% | **1529.0 MB/s (1380–1726)** | 1160.7 MB/s (951–1198) | +31.7% | 1.50 / 2.14 ms |
| `vless-plain` | **2113.0 MB/s (690–2487)** | 1187.1 MB/s (861–1230) | +78.0% | **2255.9 MB/s (1912–3009)** | 2321.8 MB/s (1879–2404) | -2.8% | 1.54 / 1.93 ms |
| `vless-tls-vision` | **846.8 MB/s (653–916)** | 351.7 MB/s (336–365) | +140.8% | **1198.5 MB/s (1118–1323)** | 593.6 MB/s (561–630) | +101.9% | 6.48 / 2.94 ms |
| `trojan-tls` | **588.5 MB/s (373–817)** | 361.2 MB/s (341–372) | +62.9% | **1343.0 MB/s (880–1522)** | 627.3 MB/s (594–654) | +114.1% | 6.40 / 2.94 ms |
| `hysteria2` | **196.8 MB/s (177–220)** | 93.0 MB/s (84–96) | +111.7% | **208.5 MB/s (183–217)** | 86.3 MB/s (86–88) | +141.5% | 1.59 / 2.01 ms |
| `snell-v6` | **509.0 MB/s (380–585)** | 307.1 MB/s (239–316) | +65.8% | **1300.5 MB/s (1129–1377)** | 484.1 MB/s (482–496) | +168.7% | 1.61 / 2.50 ms |

### 3. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared honk.exe backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **934.0 MB/s (756–1052)** | 385.6 MB/s (226–423) | +142.2% | **1221.8 MB/s (1116–1353)** | 640.0 MB/s (597–666) | +90.9% | 1.47 / 1.94 ms |
| `ss-chacha20` | **705.8 MB/s (523–815)** | 332.2 MB/s (226–367) | +112.5% | **944.3 MB/s (887–1081)** | 551.8 MB/s (526–577) | +71.1% | 1.47 / 1.83 ms |
| `ss-2022` | **1237.5 MB/s (744–1417)** | 666.0 MB/s (627–775) | +85.8% | **1529.0 MB/s (1380–1726)** | 1098.5 MB/s (999–1202) | +39.2% | 1.50 / 1.93 ms |
| `vless-plain` | **2113.0 MB/s (690–2487)** | 948.2 MB/s (763–1768) | +122.9% | **2255.9 MB/s (1912–3009)** | 2237.0 MB/s (1560–2377) | +0.8% | 1.54 / 1.80 ms |
| `vless-tls-vision` | **846.8 MB/s (653–916)** | 402.3 MB/s (326–437) | +110.5% | **1198.5 MB/s (1118–1323)** | 653.6 MB/s (611–654) | +83.4% | 6.48 / 4.45 ms |
| `trojan-tls` | **588.5 MB/s (373–817)** | 291.9 MB/s (209–326) | +101.6% | **1343.0 MB/s (880–1522)** | 653.1 MB/s (618–688) | +105.6% | 6.40 / 4.35 ms |
| `hysteria2` | **196.8 MB/s (177–220)** | 140.6 MB/s (137–147) | +40.0% | **208.5 MB/s (183–217)** | 160.0 MB/s (157–163) | +30.4% | 1.59 / 1.97 ms |
| `snell-v6` | **509.0 MB/s (380–585)** | 240.8 MB/s (170–270) | +111.4% | **1300.5 MB/s (1129–1377)** | 495.9 MB/s (470–532) | +162.2% | 1.61 / 2.42 ms |

### 4. Client Latency Breakdown (`shared honk.exe backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.63 / 0.83 ms | 1.47 / 1.94 ms |
| `ss-chacha20` | 0.65 / 0.80 ms | 1.47 / 1.83 ms |
| `ss-2022` | 0.64 / 0.90 ms | 1.50 / 1.93 ms |
| `vless-plain` | 0.64 / 0.80 ms | 1.54 / 1.80 ms |
| `vless-tls-vision` | 5.50 / 3.34 ms | 6.48 / 4.45 ms |
| `trojan-tls` | 5.50 / 3.31 ms | 6.40 / 4.35 ms |
| `hysteria2` | 0.46 / 0.62 ms | 1.59 / 1.97 ms |
| `snell-v6` | 0.64 / 0.93 ms | 1.61 / 2.42 ms |

### 5. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared honk.exe backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **934.0 MB/s (756–1052)** | 636.9 MB/s (258–792) | +46.7% | **1221.8 MB/s (1116–1353)** | 1278.5 MB/s (1074–1335) | -4.4% | 1.47 / 1.52 ms |
| `ss-chacha20` | **705.8 MB/s (523–815)** | 599.9 MB/s (405–749) | +17.7% | **944.3 MB/s (887–1081)** | 884.5 MB/s (862–985) | +6.8% | 1.47 / 1.51 ms |
| `ss-2022` | **1237.5 MB/s (744–1417)** | 904.2 MB/s (675–1167) | +36.9% | **1529.0 MB/s (1380–1726)** | 1390.2 MB/s (1328–1627) | +10.0% | 1.50 / 1.52 ms |
| `vless-plain` | **2113.0 MB/s (690–2487)** | 1064.8 MB/s (823–1538) | +98.4% | **2255.9 MB/s (1912–3009)** | 2331.8 MB/s (2251–2570) | -3.3% | 1.54 / 1.48 ms |
| `vless-tls-vision` | **846.8 MB/s (653–916)** | 751.9 MB/s (614–775) | +12.6% | **1198.5 MB/s (1118–1323)** | 1098.1 MB/s (1006–1185) | +9.1% | 6.48 / 4.36 ms |
| `trojan-tls` | **588.5 MB/s (373–817)** | 643.9 MB/s (418–1012) | -8.6% | **1343.0 MB/s (880–1522)** | 1296.3 MB/s (1058–1365) | +3.6% | 6.40 / 4.02 ms |
| `hysteria2` | **196.8 MB/s (177–220)** | 147.9 MB/s (134–155) | +33.1% | **208.5 MB/s (183–217)** | 130.2 MB/s (127–135) | +60.1% | 1.59 / 1.75 ms |
| `snell-v6` | **509.0 MB/s (380–585)** | 361.8 MB/s (296–414) | +40.7% | **1300.5 MB/s (1129–1377)** | 1015.8 MB/s (866–1128) | +28.0% | 1.61 / 1.59 ms |

### 6. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **497.8 MB/s (469–546)** | 317.6 MB/s (220–342) | +56.7% | **613.2 MB/s (606–666)** | 542.0 MB/s (525–563) | +13.1% | 1.87 / 1.99 ms |
| `ss-chacha20` | **550.9 MB/s (517–572)** | 262.1 MB/s (244–323) | +110.2% | **596.5 MB/s (558–608)** | 494.9 MB/s (469–521) | +20.5% | 1.83 / 2.01 ms |
| `ss-2022` | **794.6 MB/s (530–1077)** | 607.5 MB/s (446–722) | +30.8% | **1227.2 MB/s (1091–1257)** | 1160.7 MB/s (951–1198) | +5.7% | 1.92 / 2.14 ms |
| `vless-plain` | **931.1 MB/s (770–1956)** | 1187.1 MB/s (861–1230) | -21.6% | **2499.4 MB/s (2057–2698)** | 2321.8 MB/s (1879–2404) | +7.6% | 1.76 / 1.93 ms |
| `vless-tls-vision` | **491.1 MB/s (377–572)** | 351.7 MB/s (336–365) | +39.6% | **659.1 MB/s (645–681)** | 593.6 MB/s (561–630) | +11.0% | 5.00 / 2.94 ms |
| `trojan-tls` | **586.6 MB/s (485–623)** | 361.2 MB/s (341–372) | +62.4% | **741.7 MB/s (738–772)** | 627.3 MB/s (594–654) | +18.2% | 4.99 / 2.94 ms |
| `hysteria2` | **101.6 MB/s (94–108)** | 93.0 MB/s (84–96) | +9.2% | **100.2 MB/s (99–102)** | 86.3 MB/s (86–88) | +16.1% | 1.82 / 2.01 ms |
| `snell-v6` | **681.8 MB/s (561–816)** | 307.1 MB/s (239–316) | +122.0% | **1063.1 MB/s (968–1080)** | 484.1 MB/s (482–496) | +119.6% | 2.09 / 2.50 ms |

### 7. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.73 / 0.78 ms | 1.87 / 1.99 ms |
| `ss-chacha20` | 0.70 / 0.81 ms | 1.83 / 2.01 ms |
| `ss-2022` | 0.74 / 0.99 ms | 1.92 / 2.14 ms |
| `vless-plain` | 0.70 / 0.82 ms | 1.76 / 1.93 ms |
| `vless-tls-vision` | 3.99 / 1.80 ms | 5.00 / 2.94 ms |
| `trojan-tls` | 4.03 / 1.83 ms | 4.99 / 2.94 ms |
| `hysteria2` | 0.47 / 0.53 ms | 1.82 / 2.01 ms |
| `snell-v6` | 0.75 / 0.85 ms | 2.09 / 2.50 ms |

### 8. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **497.8 MB/s (469–546)** | 637.6 MB/s (546–702) | -21.9% | **613.2 MB/s (606–666)** | 674.6 MB/s (635–688) | -9.1% | 1.87 / 1.92 ms |
| `ss-chacha20` | **550.9 MB/s (517–572)** | 501.5 MB/s (482–631) | +9.9% | **596.5 MB/s (558–608)** | 570.2 MB/s (558–614) | +4.6% | 1.83 / 1.79 ms |
| `ss-2022` | **794.6 MB/s (530–1077)** | 630.9 MB/s (387–871) | +26.0% | **1227.2 MB/s (1091–1257)** | 1270.3 MB/s (1122–1307) | -3.4% | 1.92 / 6.99 ms |
| `vless-plain` | **931.1 MB/s (770–1956)** | 513.8 MB/s (409–671) | +81.2% | **2499.4 MB/s (2057–2698)** | 2111.2 MB/s (1850–2225) | +18.4% | 1.76 / 1.69 ms |
| `vless-tls-vision` | **491.1 MB/s (377–572)** | 397.9 MB/s (282–602) | +23.4% | **659.1 MB/s (645–681)** | 676.1 MB/s (625–694) | -2.5% | 5.00 / 2.64 ms |
| `trojan-tls` | **586.6 MB/s (485–623)** | 635.4 MB/s (427–695) | -7.7% | **741.7 MB/s (738–772)** | 706.6 MB/s (654–723) | +5.0% | 4.99 / 2.69 ms |
| `hysteria2` | **101.6 MB/s (94–108)** | 66.2 MB/s (59–67) | +53.5% | **100.2 MB/s (99–102)** | 51.7 MB/s (48–52) | +94.1% | 1.82 / 1.83 ms |
| `snell-v6` | **681.8 MB/s (561–816)** | 498.7 MB/s (434–663) | +36.7% | **1063.1 MB/s (968–1080)** | 906.9 MB/s (863–947) | +17.2% | 2.09 / 2.13 ms |
