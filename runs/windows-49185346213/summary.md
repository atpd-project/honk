## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.51 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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
| `ss-aes256` | **657.4 MB/s** | 291.4 MB/s | +125.6% | **1219.3 MB/s** | 524.6 MB/s | +132.4% | 1.53 / 1.91 ms |
| `ss-chacha20` | **629.3 MB/s** | 346.8 MB/s | +81.5% | **961.7 MB/s** | 482.5 MB/s | +99.3% | 1.57 / 1.88 ms |
| `ss-2022` | **1005.0 MB/s** | 529.1 MB/s | +89.9% | **1400.8 MB/s** | 1075.3 MB/s | +30.3% | 1.65 / 1.86 ms |
| `vless-plain` | **1063.4 MB/s** | 829.9 MB/s | +28.1% | **2262.3 MB/s** | 2256.4 MB/s | +0.3% | 1.65 / 2.06 ms |
| `vless-tls-vision` | **221.2 MB/s** | 355.5 MB/s | -37.8% | **472.4 MB/s** | 584.3 MB/s | -19.1% | 6.92 / 2.95 ms |
| `trojan-tls` | **674.4 MB/s** | 302.4 MB/s | +123.0% | **829.9 MB/s** | 625.6 MB/s | +32.7% | 6.92 / 2.82 ms |
| `hysteria2` | **117.9 MB/s** | 84.7 MB/s | +39.2% | **125.2 MB/s** | 83.4 MB/s | +50.2% | 1.63 / 1.88 ms |
| `snell-v6` | **395.5 MB/s** | 308.8 MB/s | +28.1% | **540.3 MB/s** | 479.6 MB/s | +12.7% | 1.86 / 2.48 ms |
