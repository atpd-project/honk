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
| `ss-aes256` | **660.7 MB/s** | 574.2 MB/s | +15.1% | **1595.0 MB/s** | 801.6 MB/s | +99.0% | 1.13 / 1.58 ms |
| `ss-chacha20` | **840.4 MB/s** | 475.3 MB/s | +76.8% | **1100.1 MB/s** | 724.7 MB/s | +51.8% | 1.11 / 1.76 ms |
| `ss-2022` | **1285.7 MB/s** | 467.6 MB/s | +175.0% | **2028.6 MB/s** | 1330.2 MB/s | +52.5% | 1.17 / 1.84 ms |
| `vless-plain` | **1878.9 MB/s** | 1533.8 MB/s | +22.5% | **2805.5 MB/s** | 2961.9 MB/s | -5.3% | 1.13 / 1.35 ms |
| `vless-tls-vision` | **585.8 MB/s** | 450.7 MB/s | +30.0% | **712.9 MB/s** | 870.4 MB/s | -18.1% | 5.00 / 2.36 ms |
| `trojan-tls` | **1051.3 MB/s** | 434.7 MB/s | +141.8% | **1192.4 MB/s** | 904.2 MB/s | +31.9% | 5.14 / 2.17 ms |
| `hysteria2` | **182.1 MB/s** | 80.6 MB/s | +125.8% | **200.9 MB/s** | 129.0 MB/s | +55.7% | 1.41 / 1.31 ms |
| `snell-v6` | **429.8 MB/s** | 351.8 MB/s | +22.2% | **844.6 MB/s** | 693.7 MB/s | +21.8% | 1.49 / 1.73 ms |
