## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `22.93 MiB` | **sing-box.exe**: `73.02 MiB` (`sing-box version 1.15.0-beta.2-reF1nd`) | **concord.exe**: `43.03 MiB`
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
| `ss-aes256` | **836.1 MB/s (518–1197)** | 430.7 MB/s (362–629) | +94.1% | **1229.0 MB/s (1144–1253)** | 718.1 MB/s (706–786) | +71.1% | 1.58 / 1.82 ms |
| `ss-chacha20` | **628.6 MB/s (397–725)** | 387.0 MB/s (257–420) | +62.4% | **1094.3 MB/s (975–1132)** | 669.2 MB/s (612–699) | +63.5% | 1.50 / 1.44 ms |
| `ss-2022` | **823.3 MB/s (754–1373)** | 448.2 MB/s (371–834) | +83.7% | **1983.8 MB/s (1766–2099)** | 1212.6 MB/s (1000–1386) | +63.6% | 11.56 / 1.40 ms |
| `vless-plain` | **1416.3 MB/s (1384–2627)** | 510.8 MB/s (338–821) | +177.3% | **3282.9 MB/s (3102–3594)** | 2108.5 MB/s (1410–2550) | +55.7% | 12.22 / 1.30 ms |
| `vless-tls-vision` | **900.1 MB/s (715–930)** | 670.4 MB/s (407–679) | +34.3% | **1096.5 MB/s (959–1152)** | 808.8 MB/s (754–821) | +35.6% | 8.97 / 2.91 ms |
| `trojan-tls` | **712.6 MB/s (582–930)** | 607.3 MB/s (538–748) | +17.3% | **1058.2 MB/s (910–1063)** | 811.4 MB/s (744–870) | +30.4% | 14.09 / 15.52 ms |
| `hysteria2` | **90.9 MB/s (80–112)** | 120.0 MB/s (85–130) | -24.2% | **123.6 MB/s (104–137)** | 192.0 MB/s (186–195) | -35.6% | 1.76 / 1.42 ms |
| `snell-v6` | **665.1 MB/s (637–854)** | 395.3 MB/s (306–445) | +68.3% | **942.9 MB/s (855–1018)** | 648.6 MB/s (616–697) | +45.4% | 1.73 / 14.77 ms |
| `vmess` | **254.1 MB/s (161–789)** | 389.1 MB/s (384–412) | -34.7% | **457.4 MB/s (411–490)** | 791.5 MB/s (666–815) | -42.2% | 1.90 / 1.79 ms |
| `anytls` | **795.8 MB/s (667–1180)** | 827.3 MB/s (620–849) | -3.8% | **1302.4 MB/s (1179–1382)** | 758.9 MB/s (745–829) | +71.6% | 1.41 / 1.53 ms |
| `tuic` | **94.9 MB/s (57–126)** | 36.6 MB/s (32–41) | +159.4% | **136.9 MB/s (133–138)** | 144.2 MB/s (142–151) | -5.1% | 11.76 / 13.85 ms |
| `http` | **2665.8 MB/s (1456–2739)** | 1204.9 MB/s (681–3869) | +121.3% | **3050.4 MB/s (2447–3205)** | 3688.2 MB/s (2521–3765) | -17.3% | 1.35 / 14.96 ms |
| `socks` | **2547.8 MB/s (1047–2818)** | 767.8 MB/s (568–2858) | +231.9% | **3229.3 MB/s (3026–3457)** | 3690.5 MB/s (2921–3789) | -12.5% | 1.63 / 14.59 ms |

### 3. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.57 / 0.75 ms | 1.58 / 1.82 ms |
| `ss-chacha20` | 0.55 / 0.57 ms | 1.50 / 1.44 ms |
| `ss-2022` | 10.35 / 0.61 ms | 11.56 / 1.40 ms |
| `vless-plain` | 10.93 / 0.55 ms | 12.22 / 1.30 ms |
| `vless-tls-vision` | 7.83 / 1.75 ms | 8.97 / 2.91 ms |
| `trojan-tls` | 12.89 / 14.23 ms | 14.09 / 15.52 ms |
| `hysteria2` | 0.47 / 0.39 ms | 1.76 / 1.42 ms |
| `snell-v6` | 0.60 / 13.06 ms | 1.73 / 14.77 ms |
| `vmess` | 0.63 / 0.70 ms | 1.90 / 1.79 ms |
| `anytls` | 0.39 / 0.47 ms | 1.41 / 1.53 ms |
| `tuic` | 10.15 / 11.89 ms | 11.76 / 13.85 ms |
| `http` | 0.59 / 13.84 ms | 1.35 / 14.96 ms |
| `socks` | 1.03 / 13.75 ms | 1.63 / 14.59 ms |

### 4. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **836.1 MB/s (518–1197)** | 640.2 MB/s (536–753) | +30.6% | **1229.0 MB/s (1144–1253)** | 1174.3 MB/s (1122–1188) | +4.7% | 1.58 / 14.48 ms |
| `ss-chacha20` | **628.6 MB/s (397–725)** | 775.4 MB/s (482–900) | -18.9% | **1094.3 MB/s (975–1132)** | 1009.8 MB/s (948–1050) | +8.4% | 1.50 / 14.33 ms |
| `ss-2022` | **823.3 MB/s (754–1373)** | 845.3 MB/s (678–1730) | -2.6% | **1983.8 MB/s (1766–2099)** | 2027.0 MB/s (1813–2107) | -2.1% | 11.56 / 14.34 ms |
| `vless-plain` | **1416.3 MB/s (1384–2627)** | 625.3 MB/s (492–2032) | +126.5% | **3282.9 MB/s (3102–3594)** | 3428.8 MB/s (3010–3923) | -4.3% | 12.22 / 14.24 ms |
| `vless-tls-vision` | **900.1 MB/s (715–930)** | 648.4 MB/s (256–1118) | +38.8% | **1096.5 MB/s (959–1152)** | 1287.1 MB/s (1274–1341) | -14.8% | 8.97 / 13.29 ms |
| `trojan-tls` | **712.6 MB/s (582–930)** | 1128.0 MB/s (718–1272) | -36.8% | **1058.2 MB/s (910–1063)** | 1259.8 MB/s (1109–1294) | -16.0% | 14.09 / 12.95 ms |
| `hysteria2` | **90.9 MB/s (80–112)** | 53.6 MB/s (39–66) | +69.5% | **123.6 MB/s (104–137)** | 71.6 MB/s (69–76) | +72.7% | 1.76 / 15.43 ms |
| `snell-v6` | **665.1 MB/s (637–854)** | 670.4 MB/s (489–882) | -0.8% | **942.9 MB/s (855–1018)** | 1623.3 MB/s (1319–1634) | -41.9% | 1.73 / 1.76 ms |
| `vmess` | **254.1 MB/s (161–789)** | - | - | **457.4 MB/s (411–490)** | - | - | 1.90 / - ms |
| `anytls` | **795.8 MB/s (667–1180)** | - | - | **1302.4 MB/s (1179–1382)** | - | - | 1.41 / - ms |
| `tuic` | **94.9 MB/s (57–126)** | - | - | **136.9 MB/s (133–138)** | - | - | 11.76 / - ms |
| `http` | **2665.8 MB/s (1456–2739)** | - | - | **3050.4 MB/s (2447–3205)** | - | - | 1.35 / - ms |
| `socks` | **2547.8 MB/s (1047–2818)** | - | - | **3229.3 MB/s (3026–3457)** | - | - | 1.63 / - ms |
