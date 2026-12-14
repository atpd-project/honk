## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **871.4 MB/s (506–933)** | 290.2 MB/s (227–346) | +200.2% | **1139.8 MB/s (1060–1222)** | 458.6 MB/s (432–539) | +148.5% | 1.56 / 2.26 ms |
| `ss-chacha20` | **643.5 MB/s (469–768)** | 245.8 MB/s (226–282) | +161.9% | **916.2 MB/s (787–1024)** | 424.0 MB/s (404–437) | +116.1% | 1.54 / 1.99 ms |
| `ss-2022` | **1323.5 MB/s (593–1375)** | 487.6 MB/s (326–568) | +171.4% | **1323.4 MB/s (1267–1737)** | 1129.9 MB/s (911–1172) | +17.1% | 1.62 / 1.88 ms |
| `vless-plain` | **1447.2 MB/s (616–1868)** | 766.1 MB/s (500–1102) | +88.9% | **2419.3 MB/s (1912–3021)** | 2399.8 MB/s (1733–2464) | +0.8% | 1.57 / 1.91 ms |
| `vless-tls-vision` | **629.9 MB/s (566–769)** | 364.9 MB/s (359–382) | +72.6% | **820.7 MB/s (788–879)** | 618.4 MB/s (578–642) | +32.7% | 6.93 / 2.96 ms |
| `trojan-tls` | **612.7 MB/s (547–721)** | 345.9 MB/s (297–385) | +77.1% | **910.9 MB/s (753–925)** | 622.7 MB/s (555–661) | +46.3% | 6.61 / 2.93 ms |
| `hysteria2` | **124.7 MB/s (119–129)** | 93.0 MB/s (90–96) | +34.2% | **142.9 MB/s (137–146)** | 88.6 MB/s (88–90) | +61.3% | 1.70 / 1.93 ms |
| `snell-v6` | **377.3 MB/s (266–387)** | 248.8 MB/s (199–320) | +51.7% | **455.5 MB/s (427–514)** | 486.7 MB/s (469–506) | -6.4% | 1.92 / 2.41 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.67 / 0.92 ms | 1.56 / 2.26 ms | - |
| `ss-chacha20` | 0.69 / 0.80 ms | 1.54 / 1.99 ms | - |
| `ss-2022` | 0.70 / 0.85 ms | 1.62 / 1.88 ms | - |
| `vless-plain` | 0.63 / 0.81 ms | 1.57 / 1.91 ms | - |
| `vless-tls-vision` | 5.58 / 1.77 ms | 6.93 / 2.96 ms | 13.35 / 1.60 ms |
| `trojan-tls` | 5.54 / 1.80 ms | 6.61 / 2.93 ms | 15.35 / 1.60 ms |
| `hysteria2` | 0.44 / 0.53 ms | 1.70 / 1.93 ms | - |
| `snell-v6` | 0.72 / 0.86 ms | 1.92 / 2.41 ms | - |
