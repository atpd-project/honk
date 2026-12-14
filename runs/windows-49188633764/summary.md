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
| `ss-aes256` | **585.2 MB/s** | 281.4 MB/s | +108.0% | **990.5 MB/s** | 511.9 MB/s | +93.5% | 1.49 / 2.16 ms |
| `ss-chacha20` | **545.2 MB/s** | 288.8 MB/s | +88.8% | **761.2 MB/s** | 542.8 MB/s | +40.2% | 1.55 / 1.87 ms |
| `ss-2022` | **730.8 MB/s** | 398.5 MB/s | +83.4% | **1232.0 MB/s** | 1169.5 MB/s | +5.3% | 1.39 / 2.13 ms |
| `vless-plain` | **605.9 MB/s** | 1567.7 MB/s | -61.3% | **1547.8 MB/s** | 1662.4 MB/s | -6.9% | 1.53 / 12.09 ms |
| `vless-tls-vision` | **413.6 MB/s** | 487.9 MB/s | -15.2% | **655.4 MB/s** | 696.0 MB/s | -5.8% | 6.31 / 15.52 ms |
| `trojan-tls` | **648.5 MB/s** | 528.4 MB/s | +22.7% | **934.6 MB/s** | 701.4 MB/s | +33.3% | 17.83 / 9.74 ms |
| `hysteria2` | **149.0 MB/s** | 88.2 MB/s | +68.9% | **155.8 MB/s** | 108.0 MB/s | +44.2% | 14.47 / 1.91 ms |
| `snell-v6` | **458.0 MB/s** | 245.0 MB/s | +86.9% | **599.8 MB/s** | 564.3 MB/s | +6.3% | 14.11 / 2.33 ms |
