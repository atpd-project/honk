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
| `ss-aes256` | **600.9 MB/s** | 352.2 MB/s | +70.6% | **1784.6 MB/s** | 805.5 MB/s | +121.5% | 1.11 / 1.54 ms |
| `ss-chacha20` | **706.3 MB/s** | 472.5 MB/s | +49.5% | **1129.2 MB/s** | 754.1 MB/s | +49.7% | 1.10 / 1.72 ms |
| `ss-2022` | **792.9 MB/s** | 513.6 MB/s | +54.4% | **1680.9 MB/s** | 1569.1 MB/s | +7.1% | 1.14 / 1.48 ms |
| `vless-plain` | **2013.8 MB/s** | 2151.6 MB/s | -6.4% | **2431.1 MB/s** | 2310.0 MB/s | +5.2% | 1.18 / 1.32 ms |
| `vless-tls-vision` | **601.7 MB/s** | 539.4 MB/s | +11.5% | **717.6 MB/s** | 826.2 MB/s | -13.1% | 4.87 / 2.34 ms |
| `trojan-tls` | **718.3 MB/s** | 556.3 MB/s | +29.1% | **1146.2 MB/s** | 950.4 MB/s | +20.6% | 4.93 / 2.19 ms |
| `hysteria2` | **206.8 MB/s** | 82.6 MB/s | +150.5% | **222.3 MB/s** | 129.9 MB/s | +71.1% | 1.30 / 1.36 ms |
| `snell-v6` | **654.1 MB/s** | 420.5 MB/s | +55.6% | **837.0 MB/s** | 726.2 MB/s | +15.3% | 1.38 / 1.70 ms |
