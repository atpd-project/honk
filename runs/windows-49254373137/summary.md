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
| `ss-aes256` | **1025.2 MB/s (409–1047)** | 287.9 MB/s (266–372) | +256.1% | **1353.8 MB/s (1083–1454)** | 629.7 MB/s (601–651) | +115.0% | 1.43 / 1.83 ms |
| `ss-chacha20` | **693.5 MB/s (363–791)** | 294.5 MB/s (265–402) | +135.5% | **970.7 MB/s (845–1012)** | 565.2 MB/s (551–575) | +71.7% | 1.43 / 1.82 ms |
| `ss-2022` | **939.7 MB/s (713–1388)** | 592.1 MB/s (361–719) | +58.7% | **1705.5 MB/s (1577–1772)** | 1194.3 MB/s (1026–1236) | +42.8% | 1.44 / 1.77 ms |
| `vless-plain` | **1959.3 MB/s (545–2022)** | 1694.5 MB/s (429–2371) | +15.6% | **2067.1 MB/s (1446–2727)** | 2189.4 MB/s (1728–2618) | -5.6% | 1.50 / 1.76 ms |
| `vless-tls-vision` | **817.5 MB/s (737–847)** | 430.0 MB/s (343–445) | +90.1% | **867.1 MB/s (823–917)** | 681.9 MB/s (616–688) | +27.2% | 6.30 / 2.78 ms |
| `trojan-tls` | **562.3 MB/s (502–753)** | 436.6 MB/s (312–476) | +28.8% | **931.3 MB/s (874–1091)** | 581.0 MB/s (514–591) | +60.3% | 6.11 / 2.96 ms |
| `hysteria2` | **165.4 MB/s (141–176)** | 86.2 MB/s (85–110) | +91.9% | **164.8 MB/s (163–166)** | 107.4 MB/s (107–108) | +53.5% | 1.55 / 1.80 ms |
| `snell-v6` | **366.0 MB/s (320–462)** | 295.9 MB/s (268–365) | +23.7% | **603.4 MB/s (551–657)** | 556.2 MB/s (530–574) | +8.5% | 1.68 / 2.28 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.61 / 0.75 ms | 1.43 / 1.83 ms | - |
| `ss-chacha20` | 0.61 / 0.75 ms | 1.43 / 1.82 ms | - |
| `ss-2022` | 0.59 / 0.80 ms | 1.44 / 1.77 ms | - |
| `vless-plain` | 0.58 / 0.75 ms | 1.50 / 1.76 ms | - |
| `vless-tls-vision` | 5.17 / 1.73 ms | 6.30 / 2.78 ms | 3.99 / 1.54 ms |
| `trojan-tls` | 5.07 / 1.89 ms | 6.11 / 2.96 ms | 14.31 / 1.58 ms |
| `hysteria2` | 0.39 / 0.46 ms | 1.55 / 1.80 ms | - |
| `snell-v6` | 0.66 / 0.75 ms | 1.68 / 2.28 ms | - |
