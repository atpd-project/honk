## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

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
| `ss-aes256` | **955.1 MB/s (864–992)** | 335.3 MB/s (302–436) | +184.9% | **1315.8 MB/s (1038–1337)** | 623.3 MB/s (593–681) | +111.1% | 1.47 / 1.74 ms |
| `ss-chacha20` | **514.2 MB/s (404–754)** | 244.4 MB/s (199–335) | +110.4% | **857.2 MB/s (802–925)** | 558.2 MB/s (517–573) | +53.6% | 1.53 / 1.92 ms |
| `ss-2022` | **1181.5 MB/s (696–1253)** | 496.5 MB/s (404–540) | +138.0% | **1382.2 MB/s (1262–1617)** | 1167.4 MB/s (1130–1287) | +18.4% | 1.61 / 1.76 ms |
| `vless-plain` | **999.9 MB/s (681–2130)** | 693.5 MB/s (556–890) | +44.2% | **2208.7 MB/s (1989–2686)** | 1948.9 MB/s (1609–1988) | +13.3% | 1.71 / 1.76 ms |
| `vless-tls-vision` | **578.4 MB/s (396–848)** | 399.1 MB/s (385–522) | +44.9% | **816.6 MB/s (733–1038)** | 702.6 MB/s (663–757) | +16.2% | 6.08 / 15.33 ms |
| `trojan-tls` | **667.8 MB/s (495–840)** | 425.5 MB/s (375–522) | +57.0% | **986.6 MB/s (831–1046)** | 739.4 MB/s (674–759) | +33.4% | 11.19 / 2.59 ms |
| `hysteria2` | **172.6 MB/s (169–192)** | 95.1 MB/s (83–131) | +81.5% | **194.4 MB/s (189–199)** | 113.8 MB/s (112–115) | +70.8% | 1.61 / 1.62 ms |
| `snell-v6` | **417.5 MB/s (406–500)** | 324.0 MB/s (285–419) | +28.9% | **580.8 MB/s (552–616)** | 579.3 MB/s (528–592) | +0.3% | 13.16 / 2.17 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.71 / 0.69 ms | 1.47 / 1.74 ms | - |
| `ss-chacha20` | 0.64 / 0.80 ms | 1.53 / 1.92 ms | - |
| `ss-2022` | 0.69 / 0.80 ms | 1.61 / 1.76 ms | - |
| `vless-plain` | 0.72 / 0.75 ms | 1.71 / 1.76 ms | - |
| `vless-tls-vision` | 4.84 / 14.33 ms | 6.08 / 15.33 ms | 15.64 / 1.49 ms |
| `trojan-tls` | 10.06 / 1.66 ms | 11.19 / 2.59 ms | 15.35 / 1.49 ms |
| `hysteria2` | 0.43 / 0.43 ms | 1.61 / 1.62 ms | - |
| `snell-v6` | 6.05 / 0.76 ms | 13.16 / 2.17 ms | - |
