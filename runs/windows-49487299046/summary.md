## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.53 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **841.0 MB/s (600–904)** | 724.7 MB/s (465–813) | +16.0% | **1186.2 MB/s (1132–1211)** | 1192.2 MB/s (1072–1235) | -0.5% | 1.02 / 1.12 ms |
| `ss-chacha20` | **771.5 MB/s (544–990)** | 586.2 MB/s (423–708) | +31.6% | **1117.8 MB/s (1050–1131)** | 1047.5 MB/s (1016–1131) | +6.7% | 0.94 / 1.10 ms |
| `ss-2022` | **1867.9 MB/s (855–2246)** | 702.9 MB/s (359–1033) | +165.7% | **2217.6 MB/s (2110–2239)** | 1677.1 MB/s (1564–2223) | +32.2% | 0.98 / 1.05 ms |
| `vless-plain` | **1436.8 MB/s (1228–3675)** | 2086.4 MB/s (1456–2351) | -31.1% | **3985.8 MB/s (3808–4199)** | 3733.3 MB/s (2348–4109) | +6.8% | 0.94 / 1.01 ms |
| `vless-tls-vision` | **1020.9 MB/s (879–1304)** | 703.3 MB/s (487–790) | +45.2% | **1393.9 MB/s (1316–1426)** | 1196.4 MB/s (1121–1308) | +16.5% | 2.64 / 1.58 ms |
| `trojan-tls` | **1301.1 MB/s (747–1424)** | 815.0 MB/s (689–857) | +59.7% | **1403.1 MB/s (1235–1513)** | 1289.5 MB/s (955–1326) | +8.8% | 2.62 / 1.54 ms |
| `hysteria2` | **49.6 MB/s (26–72)** | 25.1 MB/s (24–29) | +97.6% | **71.3 MB/s (64–73)** | 117.7 MB/s (105–146) | -39.4% | 0.97 / 1.05 ms |
| `snell-v6` | **665.1 MB/s (486–802)** | 491.9 MB/s (351–665) | +35.2% | **1047.9 MB/s (1013–1103)** | 1010.4 MB/s (943–1037) | +3.7% | 1.18 / 1.37 ms |

### 3. Client Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.40 / 0.46 ms | 1.02 / 1.12 ms |
| `ss-chacha20` | 0.35 / 0.43 ms | 0.94 / 1.10 ms |
| `ss-2022` | 0.38 / 0.47 ms | 0.98 / 1.05 ms |
| `vless-plain` | 0.36 / 0.43 ms | 0.94 / 1.01 ms |
| `vless-tls-vision` | 2.05 / 0.97 ms | 2.64 / 1.58 ms |
| `trojan-tls` | 2.02 / 0.96 ms | 2.62 / 1.54 ms |
| `hysteria2` | 0.24 / 0.29 ms | 0.97 / 1.05 ms |
| `snell-v6` | 0.41 / 0.43 ms | 1.18 / 1.37 ms |
