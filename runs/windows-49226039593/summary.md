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
| `ss-aes256` | **614.9 MB/s (289–1122)** | 448.5 MB/s (349–515) | +37.1% | **1523.0 MB/s (1189–1701)** | 572.1 MB/s (526–654) | +166.2% | 1.36 / 1.58 ms |
| `ss-chacha20` | **545.8 MB/s (379–798)** | 290.8 MB/s (284–304) | +87.7% | **950.7 MB/s (879–1036)** | 385.0 MB/s (326–524) | +146.9% | 1.37 / 1.65 ms |
| `ss-2022` | **1191.0 MB/s (1047–1829)** | 467.3 MB/s (379–678) | +154.9% | **1926.4 MB/s (1616–1992)** | 1129.1 MB/s (1030–1480) | +70.6% | 1.41 / 1.52 ms |
| `vless-plain` | **2370.4 MB/s (1034–2478)** | 655.9 MB/s (404–1287) | +261.4% | **2672.5 MB/s (1962–2893)** | 2090.3 MB/s (1699–2357) | +27.9% | 1.41 / 1.55 ms |
| `vless-tls-vision` | **671.5 MB/s (633–932)** | 464.2 MB/s (388–546) | +44.7% | **818.3 MB/s (640–1126)** | 626.3 MB/s (582–674) | +30.7% | 5.71 / 2.56 ms |
| `trojan-tls` | **494.8 MB/s (443–553)** | 540.2 MB/s (384–576) | -8.4% | **971.5 MB/s (836–1035)** | 626.5 MB/s (577–671) | +55.1% | 6.89 / 2.49 ms |
| `hysteria2` | **200.7 MB/s (172–206)** | 133.3 MB/s (125–138) | +50.5% | **196.4 MB/s (184–205)** | 134.8 MB/s (134–135) | +45.6% | 1.52 / 1.57 ms |
| `snell-v6` | **498.4 MB/s (387–579)** | 303.0 MB/s (248–354) | +64.5% | **746.6 MB/s (527–806)** | 389.7 MB/s (373–410) | +91.6% | 1.73 / 1.92 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.61 / 0.66 ms | 1.36 / 1.58 ms | - |
| `ss-chacha20` | 0.75 / 0.67 ms | 1.37 / 1.65 ms | - |
| `ss-2022` | 0.69 / 0.68 ms | 1.41 / 1.52 ms | - |
| `vless-plain` | 0.53 / 0.66 ms | 1.41 / 1.55 ms | - |
| `vless-tls-vision` | 4.63 / 1.62 ms | 5.71 / 2.56 ms | 15.66 / 1.27 ms |
| `trojan-tls` | 4.89 / 1.61 ms | 6.89 / 2.49 ms | 15.24 / 1.24 ms |
| `hysteria2` | 0.41 / 0.41 ms | 1.52 / 1.57 ms | - |
| `snell-v6` | 0.64 / 0.65 ms | 1.73 / 1.92 ms | - |
