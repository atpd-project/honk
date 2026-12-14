## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `slow`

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
| `ss-aes256` | **727.5 MB/s (546–863)** | 326.4 MB/s (219–372) | +122.9% | **1061.6 MB/s (1046–1206)** | 529.9 MB/s (506–556) | +100.3% | 1.50 / 2.13 ms |
| `ss-chacha20` | **364.2 MB/s (249–531)** | 260.5 MB/s (217–272) | +39.8% | **848.3 MB/s (803–896)** | 472.2 MB/s (388–511) | +79.7% | 1.74 / 2.37 ms |
| `ss-2022` | **642.7 MB/s (537–845)** | 400.6 MB/s (293–557) | +60.4% | **1426.1 MB/s (1266–1590)** | 820.6 MB/s (746–871) | +73.8% | 1.65 / 2.20 ms |
| `vless-plain` | **970.2 MB/s (579–1337)** | 832.1 MB/s (333–1122) | +16.6% | **2279.9 MB/s (1922–2772)** | 1956.2 MB/s (1371–2159) | +16.5% | 1.60 / 2.10 ms |
| `vless-tls-vision` | **585.9 MB/s (395–671)** | 331.4 MB/s (287–348) | +76.8% | **740.7 MB/s (679–830)** | 560.5 MB/s (529–593) | +32.2% | 7.88 / 3.06 ms |
| `trojan-tls` | **456.1 MB/s (321–700)** | 306.2 MB/s (281–359) | +48.9% | **779.8 MB/s (710–835)** | 623.3 MB/s (595–640) | +25.1% | 7.81 / 3.15 ms |
| `hysteria2` | **119.1 MB/s (113–125)** | 85.5 MB/s (80–90) | +39.3% | **130.8 MB/s (124–136)** | 76.8 MB/s (74–93) | +70.4% | 1.80 / 2.15 ms |
| `snell-v6` | **305.0 MB/s (279–334)** | 247.1 MB/s (218–282) | +23.4% | **487.6 MB/s (423–531)** | 440.7 MB/s (404–468) | +10.7% | 2.04 / 2.68 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.67 / 0.89 ms | 1.50 / 2.13 ms | - |
| `ss-chacha20` | 0.79 / 0.94 ms | 1.74 / 2.37 ms | - |
| `ss-2022` | 0.68 / 1.02 ms | 1.65 / 2.20 ms | - |
| `vless-plain` | 0.65 / 0.86 ms | 1.60 / 2.10 ms | - |
| `vless-tls-vision` | 6.34 / 1.86 ms | 7.88 / 3.06 ms | 15.73 / 1.74 ms |
| `trojan-tls` | 6.47 / 1.96 ms | 7.81 / 3.15 ms | 8.09 / 1.74 ms |
| `hysteria2` | 0.45 / 0.57 ms | 1.80 / 2.15 ms | - |
| `snell-v6` | 0.82 / 0.95 ms | 2.04 / 2.68 ms | - |
