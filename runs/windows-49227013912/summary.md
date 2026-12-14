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
| `ss-aes256` | **509.5 MB/s (355–696)** | 288.6 MB/s (257–379) | +76.6% | **1126.7 MB/s (957–1161)** | 549.4 MB/s (524–558) | +105.1% | 1.61 / 2.05 ms |
| `ss-chacha20` | **576.9 MB/s (436–756)** | 247.0 MB/s (226–297) | +133.5% | **952.2 MB/s (761–960)** | 485.8 MB/s (480–506) | +96.0% | 1.61 / 1.97 ms |
| `ss-2022` | **860.6 MB/s (492–998)** | 601.8 MB/s (343–698) | +43.0% | **1420.9 MB/s (1069–1623)** | 1099.5 MB/s (935–1184) | +29.2% | 1.62 / 1.89 ms |
| `vless-plain` | **1645.4 MB/s (514–1927)** | 784.2 MB/s (390–1294) | +109.8% | **2331.3 MB/s (2094–2747)** | 2285.9 MB/s (1781–2365) | +2.0% | 1.60 / 1.86 ms |
| `vless-tls-vision` | **714.0 MB/s (557–796)** | 374.8 MB/s (289–396) | +90.5% | **897.1 MB/s (854–936)** | 591.6 MB/s (570–626) | +51.6% | 18.85 / 2.92 ms |
| `trojan-tls` | **705.0 MB/s (454–775)** | 377.9 MB/s (352–401) | +86.6% | **864.8 MB/s (798–951)** | 615.5 MB/s (584–632) | +40.5% | 6.51 / 2.91 ms |
| `hysteria2` | **125.5 MB/s (117–132)** | 89.2 MB/s (87–96) | +40.8% | **134.4 MB/s (132–138)** | 99.9 MB/s (88–101) | +34.5% | 2.00 / 1.94 ms |
| `snell-v6` | **375.0 MB/s (324–416)** | 265.0 MB/s (224–314) | +41.5% | **527.6 MB/s (451–574)** | 473.1 MB/s (458–488) | +11.5% | 1.83 / 2.47 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.70 / 0.85 ms | 1.61 / 2.05 ms | - |
| `ss-chacha20` | 0.69 / 0.79 ms | 1.61 / 1.97 ms | - |
| `ss-2022` | 0.68 / 0.85 ms | 1.62 / 1.89 ms | - |
| `vless-plain` | 0.65 / 0.78 ms | 1.60 / 1.86 ms | - |
| `vless-tls-vision` | 17.52 / 1.75 ms | 18.85 / 2.92 ms | 4.59 / 1.60 ms |
| `trojan-tls` | 5.37 / 1.82 ms | 6.51 / 2.91 ms | 4.22 / 1.61 ms |
| `hysteria2` | 0.55 / 0.51 ms | 2.00 / 1.94 ms | - |
| `snell-v6` | 0.69 / 0.87 ms | 1.83 / 2.47 ms | - |
