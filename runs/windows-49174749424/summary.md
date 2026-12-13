## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.49 MiB` | **sing-box.exe**: `78.78 MiB` (`sing-box version 1.14.9`)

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

### 2. End-to-End Speed Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **976.3 MB/s** | 560.9 MB/s | +74.1% | **1418.1 MB/s** | 763.0 MB/s | +85.9% | 1.33 / 1.48 ms |
| `ss-chacha20` | **464.5 MB/s** | 357.2 MB/s | +30.0% | **1070.6 MB/s** | 655.5 MB/s | +63.3% | 1.39 / 1.45 ms |
| `ss-2022` | **1391.7 MB/s** | 402.9 MB/s | +245.4% | **2218.8 MB/s** | 1427.1 MB/s | +55.5% | 1.12 / 1.52 ms |
| `vless-plain` | **973.7 MB/s** | 2872.6 MB/s | -66.1% | **2622.8 MB/s** | 3130.5 MB/s | -16.2% | 1.12 / 1.35 ms |
| `vless-tls-vision` | **485.7 MB/s** | 550.1 MB/s | -11.7% | **893.6 MB/s** | 901.3 MB/s | -0.9% | 4.86 / 2.26 ms |
| `trojan-tls` | **1025.7 MB/s** | 548.7 MB/s | +86.9% | **1267.2 MB/s** | 892.7 MB/s | +41.9% | 4.85 / 2.11 ms |
| `hysteria2` | **199.6 MB/s** | 80.0 MB/s | +149.5% | **208.7 MB/s** | 131.0 MB/s | +59.3% | 1.20 / 1.50 ms |
