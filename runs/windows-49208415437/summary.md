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
| `ss-aes256` | **717.2 MB/s (469–899)** | 321.6 MB/s (280–401) | +123.0% | **1024.3 MB/s** | 551.2 MB/s | +85.8% | 1.55 / 2.17 ms |
| `ss-chacha20` | **530.8 MB/s (443–731)** | 331.2 MB/s (249–361) | +60.3% | **1031.1 MB/s** | 508.8 MB/s | +102.7% | 1.58 / 2.07 ms |
| `ss-2022` | **744.5 MB/s (416–1193)** | 442.8 MB/s (358–662) | +68.1% | **1364.9 MB/s** | 1179.5 MB/s | +15.7% | 1.59 / 2.14 ms |
| `vless-plain` | **1277.6 MB/s (514–1690)** | 1027.3 MB/s (756–1902) | +24.4% | **2530.4 MB/s** | 2202.5 MB/s | +14.9% | 1.87 / 1.97 ms |
| `vless-tls-vision` | **356.9 MB/s (305–377)** | 375.3 MB/s (310–386) | -4.9% | **574.1 MB/s** | 600.8 MB/s | -4.4% | 6.79 / 3.55 ms |
| `trojan-tls` | **624.2 MB/s (395–693)** | 337.0 MB/s (265–386) | +85.2% | **939.9 MB/s** | 516.4 MB/s | +82.0% | 7.52 / 3.35 ms |
| `hysteria2` | **121.8 MB/s (118–123)** | 101.7 MB/s (90–110) | +19.8% | **124.4 MB/s** | 83.4 MB/s | +49.1% | 1.95 / 1.99 ms |
| `snell-v6` | **336.7 MB/s (307–379)** | 278.6 MB/s (228–315) | +20.9% | **454.4 MB/s** | 466.2 MB/s | -2.5% | 2.01 / 2.50 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.69 / 0.85 ms | 1.55 / 2.17 ms | - |
| `ss-chacha20` | 0.69 / 0.83 ms | 1.58 / 2.07 ms | - |
| `ss-2022` | 0.67 / 0.99 ms | 1.59 / 2.14 ms | - |
| `vless-plain` | 0.75 / 0.82 ms | 1.87 / 1.97 ms | - |
| `vless-tls-vision` | 5.54 / 2.11 ms | 6.79 / 3.55 ms | 15.79 / 1.67 ms |
| `trojan-tls` | 6.24 / 2.06 ms | 7.52 / 3.35 ms | 15.82 / 1.67 ms |
| `hysteria2` | 0.52 / 0.53 ms | 1.95 / 1.99 ms | - |
| `snell-v6` | 0.79 / 0.88 ms | 2.01 / 2.50 ms | - |
