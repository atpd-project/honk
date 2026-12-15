## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.55 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **898.1 MB/s (773–1124)** | 666.0 MB/s (352–759) | +34.8% | **1201.7 MB/s (980–1220)** | 1045.3 MB/s (947–1083) | +15.0% | 1.07 / 1.33 ms |
| `ss-chacha20` | **642.2 MB/s (602–939)** | 513.3 MB/s (422–635) | +25.1% | **1165.7 MB/s (1109–1184)** | 944.3 MB/s (874–998) | +23.5% | 1.05 / 6.61 ms |
| `ss-2022` | **884.6 MB/s (827–1576)** | 640.9 MB/s (356–1454) | +38.0% | **2017.6 MB/s (1705–2050)** | 1633.4 MB/s (1263–1790) | +23.5% | 11.30 / 11.24 ms |
| `vless-plain` | **1739.9 MB/s (1248–2733)** | 1122.5 MB/s (770–2328) | +55.0% | **3587.8 MB/s (2859–3918)** | 3388.6 MB/s (2983–3549) | +5.9% | 1.08 / 1.43 ms |
| `vless-tls-vision` | **808.5 MB/s (510–954)** | 512.9 MB/s (486–681) | +57.6% | **1347.8 MB/s (1294–1378)** | 1102.5 MB/s (1086–1154) | +22.3% | 3.33 / 1.85 ms |
| `trojan-tls` | **822.0 MB/s (740–1135)** | 616.9 MB/s (453–697) | +33.3% | **1346.3 MB/s (1230–1397)** | 1145.7 MB/s (1008–1178) | +17.5% | 3.12 / 2.26 ms |
| `hysteria2` | **86.1 MB/s (33–94)** | 38.0 MB/s (34–43) | +126.6% | **77.6 MB/s (71–80)** | 142.0 MB/s (135–147) | -45.3% | 10.94 / 7.24 ms |
| `snell-v6` | **795.3 MB/s (509–1002)** | 434.1 MB/s (320–470) | +83.2% | **1900.0 MB/s (1849–1954)** | 916.5 MB/s (826–927) | +107.3% | 1.48 / 2.01 ms |

### 3. Client Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.40 / 0.52 ms | 1.07 / 1.33 ms |
| `ss-chacha20` | 0.40 / 5.89 ms | 1.05 / 6.61 ms |
| `ss-2022` | 10.53 / 10.58 ms | 11.30 / 11.24 ms |
| `vless-plain` | 0.41 / 0.59 ms | 1.08 / 1.43 ms |
| `vless-tls-vision` | 2.43 / 1.14 ms | 3.33 / 1.85 ms |
| `trojan-tls` | 2.39 / 1.33 ms | 3.12 / 2.26 ms |
| `hysteria2` | 9.96 / 5.85 ms | 10.94 / 7.24 ms |
| `snell-v6` | 0.53 / 0.68 ms | 1.48 / 2.01 ms |
