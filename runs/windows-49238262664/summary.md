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
| `ss-aes256` | **569.9 MB/s (495–890)** | 374.5 MB/s (264–564) | +52.2% | **1156.6 MB/s (1056–1241)** | 657.3 MB/s (559–683) | +76.0% | 12.18 / 2.20 ms |
| `ss-chacha20` | **481.6 MB/s (453–551)** | 255.0 MB/s (225–282) | +88.9% | **825.8 MB/s (742–846)** | 474.6 MB/s (434–497) | +74.0% | 7.07 / 15.02 ms |
| `ss-2022` | **853.9 MB/s (504–1265)** | 438.3 MB/s (346–670) | +94.8% | **1309.6 MB/s (863–1508)** | 1269.8 MB/s (980–1334) | +3.1% | 1.74 / 7.60 ms |
| `vless-plain` | **967.0 MB/s (374–2009)** | 758.4 MB/s (493–2075) | +27.5% | **2008.4 MB/s (1072–2324)** | 1820.8 MB/s (1593–1951) | +10.3% | 7.86 / 14.69 ms |
| `vless-tls-vision` | **651.3 MB/s (455–938)** | 414.5 MB/s (394–473) | +57.1% | **1007.5 MB/s (921–1101)** | 784.8 MB/s (746–786) | +28.4% | 5.72 / 3.11 ms |
| `trojan-tls` | **605.3 MB/s (544–915)** | 403.2 MB/s (362–460) | +50.1% | **1081.8 MB/s (925–1195)** | 823.3 MB/s (759–841) | +31.4% | 18.11 / 15.49 ms |
| `hysteria2` | **173.1 MB/s (168–185)** | 92.6 MB/s (86–100) | +86.9% | **189.3 MB/s (189–190)** | 132.9 MB/s (132–133) | +42.5% | 7.81 / 15.56 ms |
| `snell-v6` | **532.6 MB/s (425–614)** | 309.6 MB/s (290–330) | +72.0% | **680.3 MB/s (652–734)** | 639.1 MB/s (599–649) | +6.5% | 12.96 / 15.26 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 11.23 / 0.83 ms | 12.18 / 2.20 ms | - |
| `ss-chacha20` | 6.15 / 13.54 ms | 7.07 / 15.02 ms | - |
| `ss-2022` | 0.73 / 6.51 ms | 1.74 / 7.60 ms | - |
| `vless-plain` | 1.31 / 13.49 ms | 7.86 / 14.69 ms | - |
| `vless-tls-vision` | 4.46 / 1.88 ms | 5.72 / 3.11 ms | 15.71 / 1.68 ms |
| `trojan-tls` | 14.43 / 14.27 ms | 18.11 / 15.49 ms | 15.61 / 1.60 ms |
| `hysteria2` | 6.46 / 13.83 ms | 7.81 / 15.56 ms | - |
| `snell-v6` | 11.66 / 13.36 ms | 12.96 / 15.26 ms | - |
