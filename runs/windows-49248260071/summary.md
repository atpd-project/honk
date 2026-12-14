## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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

### 2. End-to-End Speed Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1267.7 MB/s (432–1270)** | 414.3 MB/s (315–466) | +206.0% | **1375.6 MB/s (1180–1611)** | 793.4 MB/s (751–835) | +73.4% | 1.10 / 1.44 ms |
| `ss-chacha20` | **948.3 MB/s (513–963)** | 316.6 MB/s (291–442) | +199.5% | **1171.4 MB/s (1025–1198)** | 701.9 MB/s (688–733) | +66.9% | 1.08 / 1.51 ms |
| `ss-2022` | **707.4 MB/s (583–973)** | 702.5 MB/s (369–1124) | +0.7% | **2003.5 MB/s (1584–2131)** | 1498.9 MB/s (1391–1536) | +33.7% | 1.15 / 1.45 ms |
| `vless-plain` | **2557.5 MB/s (868–2603)** | 1860.9 MB/s (1686–2986) | +37.4% | **2592.6 MB/s (2035–3387)** | 3079.1 MB/s (2400–3257) | -15.8% | 1.14 / 1.44 ms |
| `vless-tls-vision` | **979.4 MB/s (675–1123)** | 481.2 MB/s (387–551) | +103.5% | **1322.6 MB/s (1160–1440)** | 795.1 MB/s (679–910) | +66.3% | 5.28 / 2.34 ms |
| `trojan-tls` | **671.3 MB/s (622–717)** | 490.6 MB/s (350–599) | +36.8% | **1235.5 MB/s (1092–1430)** | 723.7 MB/s (704–757) | +70.7% | 5.07 / 2.33 ms |
| `hysteria2` | **228.6 MB/s (198–230)** | 81.4 MB/s (65–83) | +181.0% | **209.4 MB/s (206–220)** | 130.3 MB/s (130–134) | +60.7% | 1.22 / 1.37 ms |
| `snell-v6` | **473.4 MB/s (372–633)** | 350.9 MB/s (291–473) | +34.9% | **725.4 MB/s (558–845)** | 728.3 MB/s (692–740) | -0.4% | 1.31 / 1.91 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.47 / 0.60 ms | 1.10 / 1.44 ms | - |
| `ss-chacha20` | 0.48 / 0.61 ms | 1.08 / 1.51 ms | - |
| `ss-2022` | 0.47 / 0.66 ms | 1.15 / 1.45 ms | - |
| `vless-plain` | 0.45 / 0.62 ms | 1.14 / 1.44 ms | - |
| `vless-tls-vision` | 4.29 / 1.44 ms | 5.28 / 2.34 ms | 15.30 / 1.21 ms |
| `trojan-tls` | 4.24 / 1.46 ms | 5.07 / 2.33 ms | 2.35 / 1.19 ms |
| `hysteria2` | 0.29 / 0.38 ms | 1.22 / 1.37 ms | - |
| `snell-v6` | 0.49 / 0.65 ms | 1.31 / 1.91 ms | - |
