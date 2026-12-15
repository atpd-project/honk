## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.65 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **767.4 MB/s (499–1058)** | 292.7 MB/s (186–326) | +162.2% | **1233.1 MB/s (1007–1278)** | 697.6 MB/s (671–714) | +76.8% | 12.05 / 14.37 ms |
| `ss-chacha20` | **517.9 MB/s (499–744)** | 248.4 MB/s (206–325) | +108.5% | **831.5 MB/s (744–865)** | 515.7 MB/s (457–566) | +61.3% | 13.14 / 2.31 ms |
| `ss-2022` | **858.3 MB/s (656–1382)** | 457.7 MB/s (339–601) | +87.5% | **1611.7 MB/s (1360–1639)** | 1032.9 MB/s (733–1097) | +56.0% | 13.25 / 7.66 ms |
| `vless-plain` | **909.4 MB/s (410–1957)** | 757.0 MB/s (693–1624) | +20.1% | **2336.4 MB/s (1856–2574)** | 1718.5 MB/s (1396–2058) | +36.0% | 13.91 / 15.30 ms |
| `vless-tls-vision` | **670.7 MB/s (619–1006)** | 430.4 MB/s (317–467) | +55.8% | **1151.0 MB/s (1103–1251)** | 692.0 MB/s (666–763) | +66.3% | 19.31 / 15.81 ms |
| `trojan-tls` | **370.3 MB/s (268–585)** | 451.4 MB/s (419–459) | -18.0% | **1372.4 MB/s (1204–1432)** | 759.0 MB/s (667–805) | +80.8% | 5.90 / 15.63 ms |
| `hysteria2` | **199.2 MB/s (193–211)** | 91.1 MB/s (84–103) | +118.7% | **216.0 MB/s (211–222)** | 131.3 MB/s (131–133) | +64.5% | 13.76 / 15.26 ms |
| `snell-v6` | **555.5 MB/s (402–566)** | 360.9 MB/s (320–439) | +53.9% | **695.0 MB/s (640–698)** | 626.4 MB/s (581–642) | +11.0% | 14.79 / 13.16 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 10.73 / 12.78 ms | 12.05 / 14.37 ms | - |
| `ss-chacha20` | 0.76 / 0.92 ms | 13.14 / 2.31 ms | - |
| `ss-2022` | 11.48 / 6.29 ms | 13.25 / 7.66 ms | - |
| `vless-plain` | 12.75 / 13.98 ms | 13.91 / 15.30 ms | - |
| `vless-tls-vision` | 17.76 / 14.37 ms | 19.31 / 15.81 ms | 15.78 / 8.11 ms |
| `trojan-tls` | 4.78 / 14.21 ms | 5.90 / 15.63 ms | 15.77 / 15.32 ms |
| `hysteria2` | 12.02 / 13.31 ms | 13.76 / 15.26 ms | - |
| `snell-v6` | 13.32 / 11.33 ms | 14.79 / 13.16 ms | - |
