## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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
| `ss-aes256` | **649.2 MB/s (504–704)** | 299.6 MB/s (256–398) | +116.7% | **1135.7 MB/s (1112–1254)** | 546.1 MB/s (523–563) | +108.0% | 1.59 / 2.14 ms |
| `ss-chacha20` | **344.7 MB/s (292–551)** | 297.7 MB/s (233–318) | +15.8% | **929.6 MB/s (841–966)** | 487.2 MB/s (478–511) | +90.8% | 1.59 / 2.04 ms |
| `ss-2022` | **664.7 MB/s (510–1257)** | 507.1 MB/s (394–573) | +31.1% | **1365.1 MB/s (1266–1482)** | 1016.3 MB/s (895–1141) | +34.3% | 1.65 / 1.95 ms |
| `vless-plain` | **1361.2 MB/s (829–1513)** | 1509.0 MB/s (302–1808) | -9.8% | **2283.6 MB/s (1189–2608)** | 2354.4 MB/s (1901–2415) | -3.0% | 1.78 / 1.89 ms |
| `vless-tls-vision` | **338.8 MB/s (288–379)** | 358.9 MB/s (279–386) | -5.6% | **505.5 MB/s (383–573)** | 584.5 MB/s (571–616) | -13.5% | 7.30 / 2.97 ms |
| `trojan-tls` | **700.2 MB/s (486–728)** | 367.0 MB/s (297–385) | +90.8% | **832.6 MB/s (767–974)** | 619.3 MB/s (591–637) | +34.4% | 6.63 / 2.91 ms |
| `hysteria2` | **131.2 MB/s (122–132)** | 90.6 MB/s (82–96) | +44.9% | **134.2 MB/s (134–137)** | 83.0 MB/s (83–84) | +61.6% | 1.68 / 2.02 ms |
| `snell-v6` | **325.5 MB/s (296–414)** | 311.8 MB/s (281–315) | +4.4% | **492.9 MB/s (447–509)** | 486.6 MB/s (462–492) | +1.3% | 1.85 / 2.66 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.69 / 0.90 ms | 1.59 / 2.14 ms | - |
| `ss-chacha20` | 0.70 / 0.83 ms | 1.59 / 2.04 ms | - |
| `ss-2022` | 0.70 / 0.87 ms | 1.65 / 1.95 ms | - |
| `vless-plain` | 0.72 / 0.80 ms | 1.78 / 1.89 ms | - |
| `vless-tls-vision` | 5.85 / 1.78 ms | 7.30 / 2.97 ms | 15.56 / 1.70 ms |
| `trojan-tls` | 5.53 / 1.84 ms | 6.63 / 2.91 ms | 15.72 / 1.75 ms |
| `hysteria2` | 0.45 / 0.59 ms | 1.68 / 2.02 ms | - |
| `snell-v6` | 0.73 / 0.87 ms | 1.85 / 2.66 ms | - |
