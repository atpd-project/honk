## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.55 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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
| `ss-aes256` | **906.1 MB/s (651–1320)** | 449.5 MB/s (393–561) | +101.6% | **1702.0 MB/s (1570–1787)** | 793.0 MB/s (734–804) | +114.6% | 1.12 / 1.55 ms |
| `ss-chacha20` | **644.6 MB/s (342–896)** | 373.5 MB/s (336–440) | +72.6% | **1131.8 MB/s (1040–1258)** | 723.5 MB/s (667–731) | +56.4% | 1.36 / 1.68 ms |
| `ss-2022` | **1077.0 MB/s (705–1662)** | 458.6 MB/s (378–864) | +134.9% | **1845.9 MB/s (1394–1998)** | 1435.2 MB/s (1294–1565) | +28.6% | 1.16 / 1.63 ms |
| `vless-plain` | **898.6 MB/s (810–2112)** | 2116.5 MB/s (1492–2909) | -57.5% | **2637.5 MB/s (1952–3060)** | 2989.1 MB/s (2936–3021) | -11.8% | 1.27 / 1.48 ms |
| `vless-tls-vision` | **749.0 MB/s (533–1006)** | 506.6 MB/s (347–543) | +47.8% | **1385.2 MB/s (1213–1427)** | 834.4 MB/s (806–872) | +66.0% | 5.51 / 2.49 ms |
| `trojan-tls` | **799.5 MB/s (670–1068)** | 568.1 MB/s (435–583) | +40.7% | **1226.5 MB/s (1125–1322)** | 914.0 MB/s (829–918) | +34.2% | 5.10 / 2.24 ms |
| `hysteria2` | **203.6 MB/s (186–227)** | 133.3 MB/s (119–140) | +52.8% | **214.5 MB/s (213–217)** | 128.5 MB/s (127–140) | +66.9% | 1.29 / 1.42 ms |
| `snell-v6` | **622.7 MB/s (594–629)** | 392.1 MB/s (305–470) | +58.8% | **831.9 MB/s (792–835)** | 672.5 MB/s (657–709) | +23.7% | 1.35 / 1.81 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.47 / 0.61 ms | 1.12 / 1.55 ms | - |
| `ss-chacha20` | 0.56 / 0.65 ms | 1.36 / 1.68 ms | - |
| `ss-2022` | 0.48 / 0.71 ms | 1.16 / 1.63 ms | - |
| `vless-plain` | 0.49 / 0.62 ms | 1.27 / 1.48 ms | - |
| `vless-tls-vision` | 4.41 / 1.50 ms | 5.51 / 2.49 ms | 2.10 / 1.18 ms |
| `trojan-tls` | 4.07 / 1.40 ms | 5.10 / 2.24 ms | 13.34 / 1.19 ms |
| `hysteria2` | 0.33 / 0.38 ms | 1.29 / 1.42 ms | - |
| `snell-v6` | 0.50 / 0.60 ms | 1.35 / 1.81 ms | - |
