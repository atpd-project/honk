## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.55 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **1101.9 MB/s (256–1314)** | 342.5 MB/s (235–558) | +221.7% | **1267.3 MB/s (1255–1387)** | 692.4 MB/s (649–753) | +83.0% | 7.95 / 14.45 ms |
| `ss-chacha20` | **602.4 MB/s (349–712)** | 269.6 MB/s (192–423) | +123.4% | **835.4 MB/s (723–926)** | 573.6 MB/s (465–604) | +45.7% | 13.95 / 2.25 ms |
| `ss-2022` | **955.7 MB/s (632–1374)** | 350.4 MB/s (265–543) | +172.7% | **1563.6 MB/s (910–1605)** | 984.2 MB/s (899–1133) | +58.9% | 15.22 / 15.71 ms |
| `vless-plain` | **855.4 MB/s (525–1914)** | 719.4 MB/s (706–996) | +18.9% | **2064.8 MB/s (1542–2126)** | 1927.5 MB/s (1781–2007) | +7.1% | 14.20 / 14.84 ms |
| `vless-tls-vision` | **667.7 MB/s (449–1135)** | 425.5 MB/s (390–596) | +56.9% | **1245.5 MB/s (1098–1337)** | 783.2 MB/s (730–813) | +59.0% | 25.07 / 15.81 ms |
| `trojan-tls` | **993.9 MB/s (564–1089)** | 408.4 MB/s (291–493) | +143.4% | **1405.9 MB/s (1273–1442)** | 790.6 MB/s (745–840) | +77.8% | 20.77 / 15.71 ms |
| `hysteria2` | **206.4 MB/s (182–214)** | 89.4 MB/s (74–105) | +130.9% | **216.8 MB/s (205–219)** | 137.5 MB/s (137–139) | +57.7% | 1.88 / 14.28 ms |
| `snell-v6` | **481.0 MB/s (282–575)** | 399.4 MB/s (288–418) | +20.4% | **711.0 MB/s (636–786)** | 637.1 MB/s (573–646) | +11.6% | 14.70 / 12.96 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 6.87 / 13.20 ms | 7.95 / 14.45 ms | - |
| `ss-chacha20` | 6.88 / 0.90 ms | 13.95 / 2.25 ms | - |
| `ss-2022` | 12.08 / 14.28 ms | 15.22 / 15.71 ms | - |
| `vless-plain` | 13.12 / 13.64 ms | 14.20 / 14.84 ms | - |
| `vless-tls-vision` | 21.55 / 14.42 ms | 25.07 / 15.81 ms | 15.75 / 1.74 ms |
| `trojan-tls` | 4.74 / 14.42 ms | 20.77 / 15.71 ms | 15.75 / 1.71 ms |
| `hysteria2` | 0.50 / 12.53 ms | 1.88 / 14.28 ms | - |
| `snell-v6` | 13.41 / 11.39 ms | 14.70 / 12.96 ms | - |
