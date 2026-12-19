## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `22.92 MiB` | **sing-box.exe**: `73.02 MiB` (`sing-box version 1.15.0-beta.2-reF1nd`) | **concord.exe**: `43.03 MiB`
- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **934.6 MB/s (775–991)** | 468.2 MB/s (389–591) | +99.6% | **1087.7 MB/s (931–1175)** | 944.5 MB/s (894–984) | +15.2% | 1.36 / 15.52 ms |
| `ss-chacha20` | **723.0 MB/s (700–896)** | 406.2 MB/s (295–527) | +78.0% | **1028.8 MB/s (868–1040)** | 854.8 MB/s (805–903) | +20.4% | 1.20 / 1.41 ms |
| `ss-2022` | **1029.7 MB/s (776–1594)** | 502.9 MB/s (386–966) | +104.7% | **1961.1 MB/s (1762–2005)** | 1577.4 MB/s (1411–1657) | +24.3% | 1.27 / 1.41 ms |
| `vless-plain` | **1698.4 MB/s (887–2626)** | 958.7 MB/s (866–1804) | +77.2% | **3983.7 MB/s (3016–4098)** | 3493.5 MB/s (2428–3541) | +14.0% | 11.09 / 1.38 ms |
| `vless-tls-vision` | **722.4 MB/s (375–1088)** | 614.7 MB/s (342–631) | +17.5% | **1232.3 MB/s (1164–1239)** | 1082.3 MB/s (912–1100) | +13.9% | 13.17 / 15.70 ms |
| `trojan-tls` | **748.7 MB/s (632–932)** | 523.1 MB/s (501–655) | +43.1% | **1260.5 MB/s (1147–1299)** | 1086.5 MB/s (951–1149) | +16.0% | 3.34 / 2.18 ms |
| `hysteria2` | **78.3 MB/s (74–98)** | 41.0 MB/s (34–54) | +90.9% | **189.3 MB/s (158–193)** | 146.3 MB/s (142–149) | +29.4% | 1.34 / 1.68 ms |
| `snell-v6` | **733.2 MB/s (597–927)** | 496.7 MB/s (238–564) | +47.6% | **1731.5 MB/s (1608–1768)** | 866.4 MB/s (834–877) | +99.9% | 6.79 / 1.72 ms |
| `vmess` | **733.7 MB/s (550–940)** | 364.1 MB/s (257–546) | +101.5% | **1040.5 MB/s (960–1061)** | 944.2 MB/s (908–958) | +10.2% | 1.27 / 1.42 ms |
| `anytls` | **784.1 MB/s (654–792)** | 717.9 MB/s (550–876) | +9.2% | **1225.0 MB/s (994–1243)** | 1436.5 MB/s (1298–1499) | -14.7% | 1.15 / 1.22 ms |
| `tuic` | **53.9 MB/s (41–67)** | 37.5 MB/s (30–39) | +43.7% | **80.4 MB/s (79–83)** | 150.0 MB/s (143–152) | -46.4% | 1.36 / 1.33 ms |
| `http` | **1697.3 MB/s (1326–3131)** | 991.2 MB/s (511–3623) | +71.2% | **3961.3 MB/s (3853–4204)** | 2904.0 MB/s (2641–3501) | +36.4% | 1.22 / 1.27 ms |
| `socks` | **3430.0 MB/s (2348–3736)** | 979.6 MB/s (694–1498) | +250.2% | **3819.1 MB/s (3271–3983)** | 3409.2 MB/s (2332–3472) | +12.0% | 1.22 / 1.49 ms |

### 3. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.51 / 14.56 ms | 1.36 / 15.52 ms |
| `ss-chacha20` | 0.45 / 0.60 ms | 1.20 / 1.41 ms |
| `ss-2022` | 0.49 / 0.64 ms | 1.27 / 1.41 ms |
| `vless-plain` | 10.16 / 0.56 ms | 11.09 / 1.38 ms |
| `vless-tls-vision` | 12.36 / 14.80 ms | 13.17 / 15.70 ms |
| `trojan-tls` | 2.52 / 1.41 ms | 3.34 / 2.18 ms |
| `hysteria2` | 0.37 / 0.45 ms | 1.34 / 1.68 ms |
| `snell-v6` | 5.55 / 0.56 ms | 6.79 / 1.72 ms |
| `vmess` | 0.46 / 0.56 ms | 1.27 / 1.42 ms |
| `anytls` | 0.31 / 0.38 ms | 1.15 / 1.22 ms |
| `tuic` | 0.35 / 0.37 ms | 1.36 / 1.33 ms |
| `http` | 0.56 / 0.62 ms | 1.22 / 1.27 ms |
| `socks` | 0.80 / 0.95 ms | 1.22 / 1.49 ms |

### 4. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **934.6 MB/s (775–991)** | 692.7 MB/s (439–1064) | +34.9% | **1087.7 MB/s (931–1175)** | 1134.0 MB/s (1043–1171) | -4.1% | 1.36 / 1.31 ms |
| `ss-chacha20` | **723.0 MB/s (700–896)** | 732.9 MB/s (623–842) | -1.3% | **1028.8 MB/s (868–1040)** | 1005.2 MB/s (933–1024) | +2.3% | 1.20 / 1.54 ms |
| `ss-2022` | **1029.7 MB/s (776–1594)** | 880.5 MB/s (579–1332) | +16.9% | **1961.1 MB/s (1762–2005)** | 1881.3 MB/s (1593–1962) | +4.2% | 1.27 / 13.95 ms |
| `vless-plain` | **1698.4 MB/s (887–2626)** | 635.9 MB/s (550–1891) | +167.1% | **3983.7 MB/s (3016–4098)** | 2701.6 MB/s (1763–3407) | +47.5% | 11.09 / 1.23 ms |
| `vless-tls-vision` | **722.4 MB/s (375–1088)** | 584.1 MB/s (433–775) | +23.7% | **1232.3 MB/s (1164–1239)** | 1165.9 MB/s (1065–1241) | +5.7% | 13.17 / 14.98 ms |
| `trojan-tls` | **748.7 MB/s (632–932)** | 613.0 MB/s (555–1045) | +22.1% | **1260.5 MB/s (1147–1299)** | 1197.3 MB/s (1101–1224) | +5.3% | 3.34 / 13.08 ms |
| `hysteria2` | **78.3 MB/s (74–98)** | 56.0 MB/s (45–63) | +39.7% | **189.3 MB/s (158–193)** | 77.1 MB/s (76–85) | +145.6% | 1.34 / 1.54 ms |
| `snell-v6` | **733.2 MB/s (597–927)** | 738.6 MB/s (509–798) | -0.7% | **1731.5 MB/s (1608–1768)** | 1447.9 MB/s (1313–1487) | +19.6% | 6.79 / 1.94 ms |
| `vmess` | **733.7 MB/s (550–940)** | - | - | **1040.5 MB/s (960–1061)** | - | - | 1.27 / - ms |
| `anytls` | **784.1 MB/s (654–792)** | - | - | **1225.0 MB/s (994–1243)** | - | - | 1.15 / - ms |
| `tuic` | **53.9 MB/s (41–67)** | - | - | **80.4 MB/s (79–83)** | - | - | 1.36 / - ms |
| `http` | **1697.3 MB/s (1326–3131)** | - | - | **3961.3 MB/s (3853–4204)** | - | - | 1.22 / - ms |
| `socks` | **3430.0 MB/s (2348–3736)** | - | - | **3819.1 MB/s (3271–3983)** | - | - | 1.22 / - ms |
