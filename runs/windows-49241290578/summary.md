## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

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
| `ss-aes256` | **752.6 MB/s (525–1206)** | 348.0 MB/s (255–441) | +116.3% | **1378.4 MB/s (1007–1683)** | 570.5 MB/s (558–594) | +141.6% | 1.21 / 1.70 ms |
| `ss-chacha20` | **623.4 MB/s (491–783)** | 346.7 MB/s (311–366) | +79.8% | **1030.4 MB/s (975–1122)** | 400.2 MB/s (358–422) | +157.4% | 1.16 / 1.85 ms |
| `ss-2022` | **444.9 MB/s (313–1695)** | 442.8 MB/s (349–483) | +0.5% | **2128.8 MB/s (1664–2346)** | 1160.7 MB/s (980–1174) | +83.4% | 1.13 / 1.54 ms |
| `vless-plain` | **743.8 MB/s (626–1076)** | 686.5 MB/s (395–2277) | +8.3% | **3637.9 MB/s (2561–3827)** | 2193.5 MB/s (1652–2637) | +65.8% | 1.10 / 1.46 ms |
| `vless-tls-vision` | **721.2 MB/s (523–1152)** | 538.4 MB/s (357–572) | +34.0% | **1223.7 MB/s (940–1329)** | 675.4 MB/s (626–705) | +81.2% | 7.51 / 2.31 ms |
| `trojan-tls` | **654.1 MB/s (316–852)** | 507.3 MB/s (449–555) | +28.9% | **1003.9 MB/s (886–1301)** | 726.4 MB/s (622–927) | +38.2% | 7.16 / 2.57 ms |
| `hysteria2` | **222.8 MB/s (204–225)** | 145.4 MB/s (134–160) | +53.3% | **227.8 MB/s (222–234)** | 150.2 MB/s (149–152) | +51.7% | 1.20 / 1.55 ms |
| `snell-v6` | **508.2 MB/s (453–687)** | 345.4 MB/s (308–382) | +47.1% | **740.3 MB/s (661–792)** | 561.1 MB/s (522–680) | +31.9% | 1.52 / 1.98 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.53 / 0.67 ms | 1.21 / 1.70 ms | - |
| `ss-chacha20` | 0.50 / 0.70 ms | 1.16 / 1.85 ms | - |
| `ss-2022` | 0.45 / 0.70 ms | 1.13 / 1.54 ms | - |
| `vless-plain` | 0.43 / 0.63 ms | 1.10 / 1.46 ms | - |
| `vless-tls-vision` | 6.27 / 1.42 ms | 7.51 / 2.31 ms | 2.26 / 1.25 ms |
| `trojan-tls` | 6.25 / 1.65 ms | 7.16 / 2.57 ms | 15.69 / 1.29 ms |
| `hysteria2` | 0.31 / 0.44 ms | 1.20 / 1.55 ms | - |
| `snell-v6` | 0.57 / 0.68 ms | 1.52 / 1.98 ms | - |
