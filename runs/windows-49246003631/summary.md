## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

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

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **928.5 MB/s (525–954)** | 304.4 MB/s (223–354) | +205.1% | **1166.2 MB/s (1103–1205)** | 689.9 MB/s (668–735) | +69.0% | 14.82 / 13.75 ms |
| `ss-chacha20` | **666.0 MB/s (328–682)** | 327.2 MB/s (254–354) | +103.6% | **890.2 MB/s (715–897)** | 484.6 MB/s (441–495) | +83.7% | 1.75 / 12.54 ms |
| `ss-2022` | **683.5 MB/s (360–1604)** | 408.2 MB/s (336–589) | +67.4% | **1424.7 MB/s (1245–1451)** | 985.6 MB/s (878–1198) | +44.6% | 1.66 / 7.08 ms |
| `vless-plain` | **1181.5 MB/s (495–1722)** | 616.3 MB/s (519–779) | +91.7% | **2159.2 MB/s (1778–2331)** | 1992.0 MB/s (1771–2024) | +8.4% | 12.28 / 13.90 ms |
| `vless-tls-vision` | **686.9 MB/s (444–905)** | 398.7 MB/s (339–566) | +72.3% | **1013.1 MB/s (969–1069)** | 740.4 MB/s (703–759) | +36.8% | 6.29 / 15.29 ms |
| `trojan-tls` | **605.0 MB/s (530–665)** | 474.8 MB/s (344–600) | +27.4% | **1021.5 MB/s (950–1084)** | 782.8 MB/s (746–843) | +30.5% | 10.66 / 13.59 ms |
| `hysteria2` | **181.8 MB/s (181–206)** | 97.1 MB/s (88–108) | +87.3% | **189.5 MB/s (189–190)** | 134.8 MB/s (134–136) | +40.6% | 7.48 / 2.09 ms |
| `snell-v6` | **479.2 MB/s (410–592)** | 378.2 MB/s (258–432) | +26.7% | **705.2 MB/s (655–776)** | 584.6 MB/s (540–644) | +20.6% | 1.94 / 2.79 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 13.41 / 12.60 ms | 14.82 / 13.75 ms | - |
| `ss-chacha20` | 0.70 / 11.07 ms | 1.75 / 12.54 ms | - |
| `ss-2022` | 0.69 / 5.84 ms | 1.66 / 7.08 ms | - |
| `vless-plain` | 11.27 / 12.51 ms | 12.28 / 13.90 ms | - |
| `vless-tls-vision` | 4.87 / 14.07 ms | 6.29 / 15.29 ms | 15.43 / 1.78 ms |
| `trojan-tls` | 9.49 / 12.38 ms | 10.66 / 13.59 ms | 15.58 / 1.66 ms |
| `hysteria2` | 5.99 / 0.57 ms | 7.48 / 2.09 ms | - |
| `snell-v6` | 0.69 / 1.12 ms | 1.94 / 2.79 ms | - |
