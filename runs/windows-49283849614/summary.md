## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `slow`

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
| `ss-aes256` | **822.5 MB/s (574–936)** | 323.9 MB/s (296–347) | +153.9% | **1158.7 MB/s (1102–1240)** | 557.1 MB/s (517–577) | +108.0% | 1.51 / 1.99 ms |
| `ss-chacha20` | **705.1 MB/s (391–796)** | 290.2 MB/s (277–342) | +143.0% | **806.5 MB/s (756–1005)** | 501.9 MB/s (424–536) | +60.7% | 1.61 / 2.18 ms |
| `ss-2022` | **1110.5 MB/s (745–1319)** | 348.8 MB/s (326–569) | +218.4% | **1407.7 MB/s (1203–1521)** | 883.0 MB/s (709–911) | +59.4% | 1.64 / 2.11 ms |
| `vless-plain` | **1650.7 MB/s (1450–1989)** | 968.7 MB/s (598–2250) | +70.4% | **2391.2 MB/s (2183–2819)** | 2424.7 MB/s (2004–2436) | -1.4% | 1.64 / 1.88 ms |
| `vless-tls-vision` | **687.0 MB/s (483–800)** | 362.1 MB/s (305–380) | +89.8% | **829.8 MB/s (782–861)** | 611.8 MB/s (598–635) | +35.6% | 7.16 / 2.96 ms |
| `trojan-tls` | **700.7 MB/s (450–816)** | 344.2 MB/s (294–439) | +103.6% | **880.2 MB/s (818–924)** | 639.1 MB/s (610–664) | +37.7% | 6.72 / 2.93 ms |
| `hysteria2` | **130.9 MB/s (127–134)** | 93.1 MB/s (89–95) | +40.7% | **141.0 MB/s (137–145)** | 87.0 MB/s (87–88) | +62.1% | 1.68 / 1.91 ms |
| `snell-v6` | **291.8 MB/s (282–328)** | 301.2 MB/s (275–319) | -3.1% | **493.2 MB/s (473–512)** | 490.5 MB/s (471–502) | +0.6% | 1.78 / 2.43 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.66 / 0.79 ms | 1.51 / 1.99 ms | - |
| `ss-chacha20` | 0.71 / 0.93 ms | 1.61 / 2.18 ms | - |
| `ss-2022` | 0.69 / 0.98 ms | 1.64 / 2.11 ms | - |
| `vless-plain` | 0.65 / 0.80 ms | 1.64 / 1.88 ms | - |
| `vless-tls-vision` | 5.71 / 1.80 ms | 7.16 / 2.96 ms | 15.70 / 1.63 ms |
| `trojan-tls` | 5.60 / 1.81 ms | 6.72 / 2.93 ms | 13.11 / 1.62 ms |
| `hysteria2` | 0.45 / 0.49 ms | 1.68 / 1.91 ms | - |
| `snell-v6` | 0.71 / 0.86 ms | 1.78 / 2.43 ms | - |
