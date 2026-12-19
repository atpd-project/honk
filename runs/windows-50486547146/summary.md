## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `22.93 MiB` | **sing-box.exe**: `73.02 MiB` (`sing-box version 1.15.0-beta.2-reF1nd`) | **concord.exe**: `43.03 MiB`
- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

### 1. Functional E2E Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `routing-block` | **PASS** | blocked.invalid rejected |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |
| `vmess` | **PASS** | 64 KiB SHA-256 verified |
| `anytls` | **PASS** | 64 KiB SHA-256 verified |
| `tuic` | **PASS** | 64 KiB SHA-256 verified |
| `http` | **PASS** | 64 KiB SHA-256 verified |
| `socks` | **PASS** | 64 KiB SHA-256 verified |

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **506.2 MB/s (246–695)** | 276.6 MB/s (231–412) | +83.0% | **799.5 MB/s (749–821)** | 521.5 MB/s (482–539) | +53.3% | 1.88 / 15.17 ms |
| `ss-chacha20` | **511.6 MB/s (493–614)** | 290.6 MB/s (254–339) | +76.0% | **631.2 MB/s (620–673)** | 425.9 MB/s (385–490) | +48.2% | 1.77 / 2.29 ms |
| `ss-2022` | **959.9 MB/s (854–1019)** | 538.8 MB/s (300–641) | +78.2% | **1330.3 MB/s (1257–1359)** | 1037.7 MB/s (805–1134) | +28.2% | 1.81 / 15.21 ms |
| `vless-plain` | **1173.1 MB/s (954–1872)** | 561.3 MB/s (333–746) | +109.0% | **2222.4 MB/s (2136–2248)** | 886.2 MB/s (785–1481) | +150.8% | 1.89 / 8.59 ms |
| `vless-tls-vision` | **472.5 MB/s (411–592)** | 367.2 MB/s (280–494) | +28.7% | **728.8 MB/s (686–817)** | 702.9 MB/s (667–757) | +3.7% | 7.46 / 15.28 ms |
| `trojan-tls` | **445.7 MB/s (313–613)** | 438.1 MB/s (404–546) | +1.7% | **775.0 MB/s (689–827)** | 785.9 MB/s (698–821) | -1.4% | 14.65 / 15.64 ms |
| `hysteria2` | **113.8 MB/s (99–121)** | 110.2 MB/s (99–117) | +3.2% | **115.2 MB/s (104–129)** | 124.8 MB/s (124–128) | -7.7% | 7.04 / 2.85 ms |
| `snell-v6` | **675.5 MB/s (581–703)** | 332.5 MB/s (282–400) | +103.1% | **908.4 MB/s (829–993)** | 416.0 MB/s (411–450) | +118.4% | 7.36 / 2.88 ms |
| `vmess` | **602.6 MB/s (452–630)** | 364.5 MB/s (247–410) | +65.3% | **499.1 MB/s (468–568)** | 485.1 MB/s (452–538) | +2.9% | 2.09 / 2.95 ms |
| `anytls` | **623.9 MB/s (550–688)** | 565.8 MB/s (474–671) | +10.3% | **584.9 MB/s (550–801)** | 746.9 MB/s (705–855) | -21.7% | 1.85 / 2.17 ms |
| `tuic` | **110.1 MB/s (102–119)** | 134.4 MB/s (126–146) | -18.1% | **99.1 MB/s (82–125)** | 129.9 MB/s (125–132) | -23.7% | 7.00 / 2.51 ms |
| `http` | **1163.5 MB/s (813–1317)** | 858.3 MB/s (434–986) | +35.6% | **1681.1 MB/s (1464–1741)** | 1370.1 MB/s (1291–1616) | +22.7% | 5.25 / 7.86 ms |
| `socks` | **1020.7 MB/s (702–1369)** | 550.5 MB/s (411–659) | +85.4% | **1622.6 MB/s (1376–1705)** | 1442.8 MB/s (1364–1531) | +12.5% | 2.08 / 2.81 ms |

### 3. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.70 / 13.75 ms | 1.88 / 15.17 ms |
| `ss-chacha20` | 0.65 / 0.92 ms | 1.77 / 2.29 ms |
| `ss-2022` | 0.66 / 13.81 ms | 1.81 / 15.21 ms |
| `vless-plain` | 0.69 / 6.29 ms | 1.89 / 8.59 ms |
| `vless-tls-vision` | 5.32 / 13.56 ms | 7.46 / 15.28 ms |
| `trojan-tls` | 13.38 / 14.28 ms | 14.65 / 15.64 ms |
| `hysteria2` | 5.46 / 0.83 ms | 7.04 / 2.85 ms |
| `snell-v6` | 5.86 / 0.94 ms | 7.36 / 2.88 ms |
| `vmess` | 0.75 / 1.15 ms | 2.09 / 2.95 ms |
| `anytls` | 0.50 / 0.70 ms | 1.85 / 2.17 ms |
| `tuic` | 5.54 / 0.73 ms | 7.00 / 2.51 ms |
| `http` | 1.81 / 6.80 ms | 5.25 / 7.86 ms |
| `socks` | 1.29 / 1.86 ms | 2.08 / 2.81 ms |

### 4. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **506.2 MB/s (246–695)** | 519.2 MB/s (430–639) | -2.5% | **799.5 MB/s (749–821)** | 525.4 MB/s (362–542) | +52.2% | 1.88 / 2.80 ms |
| `ss-chacha20` | **511.6 MB/s (493–614)** | 419.4 MB/s (288–480) | +22.0% | **631.2 MB/s (620–673)** | 437.9 MB/s (417–457) | +44.1% | 1.77 / 2.37 ms |
| `ss-2022` | **959.9 MB/s (854–1019)** | 825.1 MB/s (509–869) | +16.3% | **1330.3 MB/s (1257–1359)** | 939.4 MB/s (727–1021) | +41.6% | 1.81 / 2.14 ms |
| `vless-plain` | **1173.1 MB/s (954–1872)** | 646.5 MB/s (505–715) | +81.5% | **2222.4 MB/s (2136–2248)** | 1482.4 MB/s (1333–1513) | +49.9% | 1.89 / 12.92 ms |
| `vless-tls-vision` | **472.5 MB/s (411–592)** | 462.1 MB/s (419–586) | +2.3% | **728.8 MB/s (686–817)** | 575.6 MB/s (527–607) | +26.6% | 7.46 / 3.43 ms |
| `trojan-tls` | **445.7 MB/s (313–613)** | 475.9 MB/s (420–658) | -6.3% | **775.0 MB/s (689–827)** | 548.0 MB/s (537–591) | +41.4% | 14.65 / 3.23 ms |
| `hysteria2` | **113.8 MB/s (99–121)** | 79.1 MB/s (67–105) | +43.9% | **115.2 MB/s (104–129)** | 50.3 MB/s (35–56) | +129.1% | 7.04 / 2.15 ms |
| `snell-v6` | **675.5 MB/s (581–703)** | 634.3 MB/s (495–646) | +6.5% | **908.4 MB/s (829–993)** | 780.2 MB/s (764–848) | +16.4% | 7.36 / 3.00 ms |
| `vmess` | **602.6 MB/s (452–630)** | - | - | **499.1 MB/s (468–568)** | - | - | 2.09 / - ms |
| `anytls` | **623.9 MB/s (550–688)** | - | - | **584.9 MB/s (550–801)** | - | - | 1.85 / - ms |
| `tuic` | **110.1 MB/s (102–119)** | - | - | **99.1 MB/s (82–125)** | - | - | 7.00 / - ms |
| `http` | **1163.5 MB/s (813–1317)** | - | - | **1681.1 MB/s (1464–1741)** | - | - | 5.25 / - ms |
| `socks` | **1020.7 MB/s (702–1369)** | - | - | **1622.6 MB/s (1376–1705)** | - | - | 2.08 / - ms |
