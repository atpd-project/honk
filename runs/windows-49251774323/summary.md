## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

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
| `ss-aes256` | **512.1 MB/s (417–697)** | 336.7 MB/s (299–438) | +52.1% | **1193.7 MB/s (830–1204)** | 581.8 MB/s (559–599) | +105.2% | 1.49 / 2.12 ms |
| `ss-chacha20` | **480.7 MB/s (419–637)** | 320.4 MB/s (286–351) | +50.0% | **940.5 MB/s (866–955)** | 564.6 MB/s (527–569) | +66.6% | 1.56 / 2.07 ms |
| `ss-2022` | **828.8 MB/s (662–1365)** | 415.0 MB/s (277–498) | +99.7% | **1384.8 MB/s (1288–1578)** | 1185.5 MB/s (1035–1214) | +16.8% | 1.55 / 1.89 ms |
| `vless-plain` | **711.1 MB/s (537–958)** | 1227.1 MB/s (530–2141) | -42.0% | **2458.3 MB/s (2046–3033)** | 2396.3 MB/s (1369–2508) | +2.6% | 1.60 / 1.88 ms |
| `vless-tls-vision` | **700.2 MB/s (442–791)** | 396.4 MB/s (357–402) | +76.7% | **857.2 MB/s (821–960)** | 649.3 MB/s (607–671) | +32.0% | 27.51 / 2.85 ms |
| `trojan-tls` | **729.0 MB/s (592–818)** | 420.1 MB/s (351–431) | +73.5% | **925.4 MB/s (828–949)** | 670.7 MB/s (596–711) | +38.0% | 6.95 / 2.91 ms |
| `hysteria2` | **142.1 MB/s (131–144)** | 96.4 MB/s (95–100) | +47.4% | **147.3 MB/s (144–149)** | 115.3 MB/s (96–116) | +27.8% | 1.66 / 1.90 ms |
| `snell-v6` | **425.2 MB/s (403–435)** | 296.7 MB/s (243–345) | +43.3% | **516.9 MB/s (474–572)** | 520.8 MB/s (504–530) | -0.8% | 1.80 / 2.43 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.66 / 0.87 ms | 1.49 / 2.12 ms | - |
| `ss-chacha20` | 0.69 / 0.81 ms | 1.56 / 2.07 ms | - |
| `ss-2022` | 0.65 / 0.91 ms | 1.55 / 1.89 ms | - |
| `vless-plain` | 0.64 / 0.77 ms | 1.60 / 1.88 ms | - |
| `vless-tls-vision` | 26.08 / 1.78 ms | 27.51 / 2.85 ms | 15.80 / 1.60 ms |
| `trojan-tls` | 5.81 / 1.82 ms | 6.95 / 2.91 ms | 15.70 / 1.58 ms |
| `hysteria2` | 0.44 / 0.51 ms | 1.66 / 1.90 ms | - |
| `snell-v6` | 0.71 / 0.86 ms | 1.80 / 2.43 ms | - |
