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
| `ss-aes256` | **985.7 MB/s** | 377.0 MB/s | +161.5% | **2280.8 MB/s** | 1075.8 MB/s | +112.0% | 15.69 / 14.92 ms |
| `ss-chacha20` | **709.6 MB/s** | 632.5 MB/s | +12.2% | **1444.0 MB/s** | 1032.0 MB/s | +39.9% | 15.65 / 14.02 ms |
| `ss-2022` | **1264.3 MB/s** | 685.2 MB/s | +84.5% | **3462.2 MB/s** | 2028.7 MB/s | +70.7% | 0.87 / 13.56 ms |
| `vless-plain` | **2622.3 MB/s** | 760.0 MB/s | +245.0% | **2467.9 MB/s** | 2197.1 MB/s | +12.3% | 0.86 / 14.64 ms |
| `vless-tls-vision` | **976.4 MB/s** | 793.5 MB/s | +23.1% | **1316.3 MB/s** | 1173.3 MB/s | +12.2% | 15.45 / 12.97 ms |
| `trojan-tls` | **984.0 MB/s** | 842.4 MB/s | +16.8% | **2293.7 MB/s** | 1304.3 MB/s | +75.9% | 15.93 / 1.74 ms |
| `hysteria2` | **278.1 MB/s** | 43.4 MB/s | +540.5% | **335.7 MB/s** | 138.1 MB/s | +143.2% | 1.38 / 6.77 ms |
| `snell-v6` | **685.7 MB/s** | 695.8 MB/s | -1.4% | **1201.9 MB/s** | 982.0 MB/s | +22.4% | 1.25 / 1.81 ms |
