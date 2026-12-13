## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.50 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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
| `ss-aes256` | **533.4 MB/s** | 442.5 MB/s | +20.6% | **2671.5 MB/s** | 1131.7 MB/s | +136.1% | 0.83 / 1.16 ms |
| `ss-chacha20` | **691.0 MB/s** | 542.0 MB/s | +27.5% | **1365.7 MB/s** | 1067.3 MB/s | +28.0% | 0.81 / 1.08 ms |
| `ss-2022` | **2752.4 MB/s** | 747.9 MB/s | +268.0% | **3773.5 MB/s** | 2259.3 MB/s | +67.0% | 0.84 / 1.09 ms |
| `vless-plain` | **2876.4 MB/s** | 2739.9 MB/s | +5.0% | **3149.4 MB/s** | 4110.8 MB/s | -23.4% | 0.82 / 0.98 ms |
| `vless-tls-vision` | **599.5 MB/s** | 783.4 MB/s | -23.5% | **1628.2 MB/s** | 1348.8 MB/s | +20.7% | 3.26 / 1.59 ms |
| `trojan-tls` | **1632.4 MB/s** | 801.6 MB/s | +103.7% | **2182.7 MB/s** | 1229.8 MB/s | +77.5% | 3.22 / 1.55 ms |
| `hysteria2` | **325.3 MB/s** | 24.9 MB/s | +1207.6% | **342.6 MB/s** | 129.8 MB/s | +164.0% | 0.89 / 1.03 ms |
| `snell-v6` | **945.8 MB/s** | 649.7 MB/s | +45.6% | **1577.8 MB/s** | 1058.5 MB/s | +49.1% | 1.05 / 1.29 ms |
