## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.53 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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

1-Stream is the median of 5 downloads, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1221.7 MB/s (403–1297)** | 448.1 MB/s (359–564) | +172.6% | **1379.4 MB/s** | 768.7 MB/s | +79.4% | 1.36 / 1.75 ms |
| `ss-chacha20` | **676.4 MB/s (435–870)** | 400.7 MB/s (284–493) | +68.8% | **1169.3 MB/s** | 630.1 MB/s | +85.6% | 1.31 / 2.00 ms |
| `ss-2022` | **891.4 MB/s (578–1254)** | 471.0 MB/s (445–490) | +89.3% | **1963.4 MB/s** | 1192.0 MB/s | +64.7% | 14.28 / 1.73 ms |
| `vless-plain` | **2297.8 MB/s (904–2445)** | 984.2 MB/s (269–2016) | +133.5% | **2912.1 MB/s** | 3056.1 MB/s | -4.7% | 1.25 / 1.64 ms |
| `vless-tls-vision` | **529.1 MB/s (378–580)** | 549.3 MB/s (411–562) | -3.7% | **849.6 MB/s** | 871.7 MB/s | -2.5% | 5.22 / 2.41 ms |
| `trojan-tls` | **940.9 MB/s (471–962)** | 548.7 MB/s (382–566) | +71.5% | **1089.3 MB/s** | 930.2 MB/s | +17.1% | 5.18 / 2.34 ms |
| `hysteria2` | **216.0 MB/s (195–226)** | 67.5 MB/s (61–79) | +219.8% | **198.9 MB/s** | 128.0 MB/s | +55.4% | 1.26 / 1.48 ms |
| `snell-v6` | **625.3 MB/s (464–629)** | 391.2 MB/s (361–469) | +59.8% | **832.9 MB/s** | 649.9 MB/s | +28.2% | 1.59 / 1.83 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.62 / 0.72 ms | 1.36 / 1.75 ms | - |
| `ss-chacha20` | 0.55 / 0.78 ms | 1.31 / 2.00 ms | - |
| `ss-2022` | 6.93 / 0.75 ms | 14.28 / 1.73 ms | - |
| `vless-plain` | 0.50 / 0.68 ms | 1.25 / 1.64 ms | - |
| `vless-tls-vision` | 4.24 / 1.45 ms | 5.22 / 2.41 ms | 15.63 / 1.22 ms |
| `trojan-tls` | 4.21 / 1.43 ms | 5.18 / 2.34 ms | 15.58 / 1.37 ms |
| `hysteria2` | 0.31 / 0.39 ms | 1.26 / 1.48 ms | - |
| `snell-v6` | 0.63 / 0.61 ms | 1.59 / 1.83 ms | - |
