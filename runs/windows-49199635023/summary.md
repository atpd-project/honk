## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.52 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1838.9 MB/s** | 650.0 MB/s | +182.9% | **1977.8 MB/s** | 1005.6 MB/s | +96.7% | 1.04 / 1.17 ms |
| `ss-chacha20` | **1364.8 MB/s** | 437.6 MB/s | +211.9% | **1612.5 MB/s** | 924.9 MB/s | +74.4% | 0.82 / 1.15 ms |
| `ss-2022` | **497.5 MB/s** | 833.6 MB/s | -40.3% | **2456.2 MB/s** | 1262.1 MB/s | +94.6% | 1.12 / 1.16 ms |
| `vless-plain` | **3027.5 MB/s** | 843.6 MB/s | +258.9% | **4066.1 MB/s** | 4025.1 MB/s | +1.0% | 0.86 / 0.99 ms |
| `vless-tls-vision` | **516.5 MB/s** | 638.7 MB/s | -19.1% | **1277.9 MB/s** | 1249.7 MB/s | +2.3% | 3.80 / 1.69 ms |
| `trojan-tls` | **959.4 MB/s** | 876.8 MB/s | +9.4% | **1360.2 MB/s** | 1160.7 MB/s | +17.2% | 3.63 / 1.68 ms |
| `hysteria2` | **313.0 MB/s** | 32.1 MB/s | +876.4% | **333.5 MB/s** | 205.8 MB/s | +62.1% | 1.00 / 1.16 ms |
| `snell-v6` | **862.5 MB/s** | 589.1 MB/s | +46.4% | **1160.0 MB/s** | 752.5 MB/s | +54.1% | 1.18 / 1.35 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.54 / 0.47 ms | 1.04 / 1.17 ms | - |
| `ss-chacha20` | 0.35 / 0.48 ms | 0.82 / 1.15 ms | - |
| `ss-2022` | 0.53 / 0.51 ms | 1.12 / 1.16 ms | - |
| `vless-plain` | 0.34 / 0.41 ms | 0.86 / 0.99 ms | - |
| `vless-tls-vision` | 3.18 / 1.01 ms | 3.80 / 1.69 ms | 1.47 / 0.92 ms |
| `trojan-tls` | 2.84 / 1.05 ms | 3.63 / 1.68 ms | 2.01 / 0.94 ms |
| `hysteria2` | 0.27 / 0.30 ms | 1.00 / 1.16 ms | - |
| `snell-v6` | 0.45 / 0.43 ms | 1.18 / 1.35 ms | - |
