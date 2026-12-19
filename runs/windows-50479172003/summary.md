## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `22.93 MiB` | **sing-box.exe**: `73.02 MiB` (`sing-box version 1.15.0-beta.2-reF1nd`) | **concord.exe**: `43.03 MiB`
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **779.0 MB/s (625–871)** | 491.9 MB/s (342–520) | +58.4% | **856.1 MB/s (817–889)** | 758.1 MB/s (696–827) | +12.9% | 1.38 / 1.61 ms |
| `ss-chacha20` | **613.3 MB/s (457–694)** | 393.8 MB/s (312–489) | +55.7% | **761.7 MB/s (680–792)** | 688.9 MB/s (667–727) | +10.6% | 1.33 / 1.54 ms |
| `ss-2022` | **808.5 MB/s (549–950)** | 473.7 MB/s (281–748) | +70.7% | **1304.3 MB/s (1143–1454)** | 1497.7 MB/s (1163–1528) | -12.9% | 1.46 / 1.60 ms |
| `vless-plain` | **1325.0 MB/s (1181–1658)** | 1208.2 MB/s (479–2352) | +9.7% | **2839.7 MB/s (2826–3083)** | 2795.9 MB/s (1983–2987) | +1.6% | 1.35 / 1.55 ms |
| `vless-tls-vision` | **641.2 MB/s (486–825)** | 527.0 MB/s (454–547) | +21.7% | **944.0 MB/s (900–953)** | 905.6 MB/s (843–927) | +4.2% | 4.02 / 2.53 ms |
| `trojan-tls` | **767.7 MB/s (581–835)** | 400.5 MB/s (385–546) | +91.7% | **1038.3 MB/s (975–1052)** | 904.7 MB/s (854–922) | +14.8% | 3.91 / 2.28 ms |
| `hysteria2` | **114.2 MB/s (110–120)** | 81.6 MB/s (75–87) | +40.1% | **148.6 MB/s (144–151)** | 127.5 MB/s (125–129) | +16.5% | 1.34 / 1.52 ms |
| `snell-v6` | **786.1 MB/s (547–1078)** | 420.6 MB/s (282–433) | +86.9% | **1431.3 MB/s (1302–1482)** | 642.2 MB/s (596–664) | +122.9% | 1.62 / 1.85 ms |
| `vmess` | **552.5 MB/s (422–786)** | 382.9 MB/s (226–415) | +44.3% | **825.1 MB/s (781–838)** | 716.2 MB/s (680–740) | +15.2% | 1.34 / 1.70 ms |
| `anytls` | **799.2 MB/s (554–831)** | 644.2 MB/s (412–663) | +24.1% | **920.4 MB/s (811–965)** | 1026.8 MB/s (959–1127) | -10.4% | 1.17 / 1.46 ms |
| `tuic` | **63.0 MB/s (62–68)** | 73.7 MB/s (69–90) | -14.6% | **67.1 MB/s (65–68)** | 126.4 MB/s (124–128) | -46.9% | 1.30 / 1.59 ms |
| `http` | **2553.1 MB/s (2332–2970)** | 2519.2 MB/s (414–3038) | +1.3% | **3082.5 MB/s (2892–3275)** | 2573.6 MB/s (2069–2874) | +19.8% | 1.35 / 1.56 ms |
| `socks` | **2028.0 MB/s (1096–2354)** | 1115.3 MB/s (504–2796) | +81.8% | **3227.5 MB/s (3195–3459)** | 2872.2 MB/s (2324–2900) | +12.4% | 1.32 / 1.62 ms |

### 3. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.54 / 0.65 ms | 1.38 / 1.61 ms |
| `ss-chacha20` | 0.52 / 0.64 ms | 1.33 / 1.54 ms |
| `ss-2022` | 0.57 / 0.70 ms | 1.46 / 1.60 ms |
| `vless-plain` | 0.52 / 0.66 ms | 1.35 / 1.55 ms |
| `vless-tls-vision` | 3.23 / 1.64 ms | 4.02 / 2.53 ms |
| `trojan-tls` | 3.16 / 1.52 ms | 3.91 / 2.28 ms |
| `hysteria2` | 0.33 / 0.40 ms | 1.34 / 1.52 ms |
| `snell-v6` | 0.56 / 0.62 ms | 1.62 / 1.85 ms |
| `vmess` | 0.51 / 0.65 ms | 1.34 / 1.70 ms |
| `anytls` | 0.31 / 0.46 ms | 1.17 / 1.46 ms |
| `tuic` | 0.35 / 0.45 ms | 1.30 / 1.59 ms |
| `http` | 0.63 / 0.78 ms | 1.35 / 1.56 ms |
| `socks` | 0.87 / 1.11 ms | 1.32 / 1.62 ms |

### 4. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **779.0 MB/s (625–871)** | 486.7 MB/s (375–820) | +60.1% | **856.1 MB/s (817–889)** | 849.6 MB/s (786–864) | +0.8% | 1.38 / 1.47 ms |
| `ss-chacha20` | **613.3 MB/s (457–694)** | 585.2 MB/s (437–681) | +4.8% | **761.7 MB/s (680–792)** | 741.4 MB/s (707–774) | +2.7% | 1.33 / 1.43 ms |
| `ss-2022` | **808.5 MB/s (549–950)** | 880.4 MB/s (730–1200) | -8.2% | **1304.3 MB/s (1143–1454)** | 1559.1 MB/s (1309–1597) | -16.3% | 1.46 / 1.37 ms |
| `vless-plain` | **1325.0 MB/s (1181–1658)** | 889.6 MB/s (574–1331) | +48.9% | **2839.7 MB/s (2826–3083)** | 2761.5 MB/s (2728–2850) | +2.8% | 1.35 / 1.38 ms |
| `vless-tls-vision` | **641.2 MB/s (486–825)** | 610.3 MB/s (407–763) | +5.1% | **944.0 MB/s (900–953)** | 917.2 MB/s (816–928) | +2.9% | 4.02 / 2.26 ms |
| `trojan-tls` | **767.7 MB/s (581–835)** | 880.0 MB/s (565–898) | -12.8% | **1038.3 MB/s (975–1052)** | 862.4 MB/s (803–947) | +20.4% | 3.91 / 2.47 ms |
| `hysteria2` | **114.2 MB/s (110–120)** | 101.1 MB/s (88–109) | +13.0% | **148.6 MB/s (144–151)** | 69.4 MB/s (68–71) | +114.0% | 1.34 / 1.35 ms |
| `snell-v6` | **786.1 MB/s (547–1078)** | 666.6 MB/s (573–888) | +17.9% | **1431.3 MB/s (1302–1482)** | 1186.3 MB/s (1076–1198) | +20.7% | 1.62 / 1.68 ms |
| `vmess` | **552.5 MB/s (422–786)** | - | - | **825.1 MB/s (781–838)** | - | - | 1.34 / - ms |
| `anytls` | **799.2 MB/s (554–831)** | - | - | **920.4 MB/s (811–965)** | - | - | 1.17 / - ms |
| `tuic` | **63.0 MB/s (62–68)** | - | - | **67.1 MB/s (65–68)** | - | - | 1.30 / - ms |
| `http` | **2553.1 MB/s (2332–2970)** | - | - | **3082.5 MB/s (2892–3275)** | - | - | 1.35 / - ms |
| `socks` | **2028.0 MB/s (1096–2354)** | - | - | **3227.5 MB/s (3195–3459)** | - | - | 1.32 / - ms |
