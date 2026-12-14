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
| `ss-aes256` | **666.6 MB/s (460–877)** | 332.6 MB/s (290–407) | +100.4% | **1147.0 MB/s** | 541.1 MB/s | +111.9% | 1.54 / 2.01 ms |
| `ss-chacha20` | **620.6 MB/s (294–770)** | 318.9 MB/s (259–333) | +94.6% | **971.1 MB/s** | 523.5 MB/s | +85.5% | 1.65 / 1.98 ms |
| `ss-2022` | **943.2 MB/s (879–1263)** | 535.6 MB/s (383–697) | +76.1% | **1379.4 MB/s** | 986.2 MB/s | +39.9% | 1.62 / 2.05 ms |
| `vless-plain` | **1547.4 MB/s (533–1829)** | 1797.7 MB/s (841–2154) | -13.9% | **1529.0 MB/s** | 2166.6 MB/s | -29.4% | 1.72 / 1.85 ms |
| `vless-tls-vision` | **360.8 MB/s (306–375)** | 375.3 MB/s (333–395) | -3.9% | **455.6 MB/s** | 573.2 MB/s | -20.5% | 6.67 / 2.88 ms |
| `trojan-tls` | **699.2 MB/s (467–756)** | 362.3 MB/s (332–406) | +93.0% | **852.7 MB/s** | 648.0 MB/s | +31.6% | 6.53 / 2.93 ms |
| `hysteria2` | **127.8 MB/s (124–129)** | 92.2 MB/s (85–97) | +38.6% | **131.1 MB/s** | 84.4 MB/s | +55.3% | 1.73 / 1.98 ms |
| `snell-v6` | **349.3 MB/s (296–416)** | 285.5 MB/s (218–309) | +22.4% | **469.7 MB/s** | 477.4 MB/s | -1.6% | 1.92 / 2.41 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.68 / 0.80 ms | 1.54 / 2.01 ms | - |
| `ss-chacha20` | 0.70 / 0.83 ms | 1.65 / 1.98 ms | - |
| `ss-2022` | 0.70 / 0.94 ms | 1.62 / 2.05 ms | - |
| `vless-plain` | 0.67 / 0.77 ms | 1.72 / 1.85 ms | - |
| `vless-tls-vision` | 5.52 / 1.75 ms | 6.67 / 2.88 ms | 15.56 / 1.92 ms |
| `trojan-tls` | 5.36 / 1.82 ms | 6.53 / 2.93 ms | 7.81 / 1.77 ms |
| `hysteria2` | 0.47 / 0.52 ms | 1.73 / 1.98 ms | - |
| `snell-v6` | 0.77 / 0.85 ms | 1.92 / 2.41 ms | - |
