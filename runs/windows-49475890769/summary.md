## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.55 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **1101.3 MB/s (581–1170)** | 327.6 MB/s (252–549) | +236.2% | **1324.1 MB/s (1190–1406)** | 699.8 MB/s (624–725) | +89.2% | 1.54 / 2.51 ms |
| `ss-chacha20` | **760.0 MB/s (590–807)** | 318.9 MB/s (261–396) | +138.3% | **908.1 MB/s (831–1037)** | 601.5 MB/s (553–623) | +51.0% | 1.56 / 15.48 ms |
| `ss-2022` | **999.8 MB/s (684–1342)** | 339.3 MB/s (293–456) | +194.6% | **1663.3 MB/s (1508–1709)** | 1303.4 MB/s (1074–1346) | +27.6% | 11.52 / 13.53 ms |
| `vless-plain` | **952.4 MB/s (859–1548)** | 956.6 MB/s (773–1606) | -0.4% | **2343.9 MB/s (2234–2592)** | 2051.2 MB/s (1494–2135) | +14.3% | 1.71 / 15.58 ms |
| `vless-tls-vision` | **737.2 MB/s (439–981)** | 558.1 MB/s (482–582) | +32.1% | **1296.5 MB/s (1166–1353)** | 788.2 MB/s (730–817) | +64.5% | 6.90 / 15.56 ms |
| `trojan-tls` | **628.1 MB/s (471–759)** | 489.5 MB/s (427–628) | +28.3% | **1493.6 MB/s (1329–1563)** | 795.0 MB/s (722–844) | +87.9% | 16.24 / 15.75 ms |
| `hysteria2` | **204.6 MB/s (186–224)** | 88.9 MB/s (77–99) | +130.2% | **224.0 MB/s (217–224)** | 139.1 MB/s (137–140) | +61.1% | 12.17 / 2.26 ms |
| `snell-v6` | **502.0 MB/s (477–568)** | 378.3 MB/s (301–439) | +32.7% | **698.6 MB/s (577–843)** | 550.6 MB/s (509–570) | +26.9% | 12.97 / 14.44 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.62 / 1.05 ms | 1.54 / 2.51 ms | - |
| `ss-chacha20` | 0.66 / 14.06 ms | 1.56 / 15.48 ms | - |
| `ss-2022` | 10.52 / 11.98 ms | 11.52 / 13.53 ms | - |
| `vless-plain` | 0.65 / 14.14 ms | 1.71 / 15.58 ms | - |
| `vless-tls-vision` | 5.45 / 14.08 ms | 6.90 / 15.56 ms | 12.99 / 13.95 ms |
| `trojan-tls` | 15.08 / 14.40 ms | 16.24 / 15.75 ms | 12.94 / 1.69 ms |
| `hysteria2` | 10.68 / 0.64 ms | 12.17 / 2.26 ms | - |
| `snell-v6` | 11.57 / 12.78 ms | 12.97 / 14.44 ms | - |
