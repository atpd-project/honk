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
| `ss-aes256` | **524.6 MB/s** | 293.6 MB/s | +78.7% | **1207.2 MB/s** | 523.1 MB/s | +130.8% | 1.57 / 1.92 ms |
| `ss-chacha20` | **461.4 MB/s** | 271.7 MB/s | +69.8% | **934.4 MB/s** | 482.5 MB/s | +93.7% | 1.59 / 1.91 ms |
| `ss-2022` | **547.3 MB/s** | 611.9 MB/s | -10.6% | **1251.9 MB/s** | 1060.2 MB/s | +18.1% | 1.59 / 1.91 ms |
| `vless-plain` | **1288.8 MB/s** | 458.5 MB/s | +181.1% | **2232.3 MB/s** | 1637.6 MB/s | +36.3% | 1.62 / 1.91 ms |
| `vless-tls-vision` | **252.0 MB/s** | 372.1 MB/s | -32.3% | **361.0 MB/s** | 629.0 MB/s | -42.6% | 6.64 / 2.95 ms |
| `trojan-tls` | **525.5 MB/s** | 379.0 MB/s | +38.6% | **810.6 MB/s** | 645.0 MB/s | +25.7% | 6.61 / 2.83 ms |
| `hysteria2` | **117.0 MB/s** | 91.3 MB/s | +28.2% | **126.2 MB/s** | 85.2 MB/s | +48.1% | 1.63 / 1.88 ms |
| `snell-v6` | **394.5 MB/s** | 305.1 MB/s | +29.3% | **572.7 MB/s** | 488.7 MB/s | +17.2% | 1.87 / 2.43 ms |
