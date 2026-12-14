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
| `ss-aes256` | **881.3 MB/s (458–1496)** | 424.6 MB/s (356–693) | +107.5% | **2237.0 MB/s** | 805.5 MB/s | +177.7% | 14.56 / 1.59 ms |
| `ss-chacha20` | **502.7 MB/s (426–1034)** | 454.3 MB/s (368–569) | +10.6% | **1365.0 MB/s** | 886.3 MB/s | +54.0% | 15.51 / 1.77 ms |
| `ss-2022` | **1842.3 MB/s (660–2078)** | 544.6 MB/s (257–708) | +238.3% | **2438.0 MB/s** | 1301.0 MB/s | +87.4% | 15.59 / 1.86 ms |
| `vless-plain` | **1269.3 MB/s (1165–2861)** | 424.3 MB/s (394–1116) | +199.2% | **3498.9 MB/s** | 2884.5 MB/s | +21.3% | 14.47 / 14.77 ms |
| `vless-tls-vision` | **715.0 MB/s (495–830)** | 520.5 MB/s (424–742) | +37.3% | **1288.3 MB/s** | 822.3 MB/s | +56.7% | 15.29 / 13.16 ms |
| `trojan-tls` | **1082.7 MB/s (617–1236)** | 582.3 MB/s (450–769) | +85.9% | **1318.4 MB/s** | 916.3 MB/s | +43.9% | 10.50 / 15.51 ms |
| `hysteria2` | **267.1 MB/s (233–269)** | 49.6 MB/s (34–67) | +438.6% | **292.4 MB/s** | 185.5 MB/s | +57.6% | 14.61 / 2.05 ms |
| `snell-v6` | **686.9 MB/s (639–754)** | 350.3 MB/s (272–454) | +96.1% | **899.0 MB/s** | 823.2 MB/s | +9.2% | 1.66 / 2.52 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 13.59 / 0.64 ms | 14.56 / 1.59 ms | - |
| `ss-chacha20` | 14.48 / 0.70 ms | 15.51 / 1.77 ms | - |
| `ss-2022` | 14.53 / 0.79 ms | 15.59 / 1.86 ms | - |
| `vless-plain` | 12.99 / 13.47 ms | 14.47 / 14.77 ms | - |
| `vless-tls-vision` | 14.01 / 11.82 ms | 15.29 / 13.16 ms | 15.68 / 13.81 ms |
| `trojan-tls` | 9.32 / 14.13 ms | 10.50 / 15.51 ms | 15.84 / 13.91 ms |
| `hysteria2` | 12.90 / 0.59 ms | 14.61 / 2.05 ms | - |
| `snell-v6` | 0.60 / 0.89 ms | 1.66 / 2.52 ms | - |
