## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.53 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **549.9 MB/s (490–633)** | 329.2 MB/s (238–366) | +67.1% | **579.9 MB/s (577–621)** | 543.3 MB/s (529–583) | +6.7% | 1.82 / 1.88 ms |
| `ss-chacha20` | **534.2 MB/s (509–617)** | 317.2 MB/s (268–334) | +68.4% | **548.2 MB/s (512–557)** | 518.0 MB/s (489–527) | +5.8% | 1.82 / 1.86 ms |
| `ss-2022` | **952.2 MB/s (797–1003)** | 534.9 MB/s (381–761) | +78.0% | **1168.7 MB/s (1079–1193)** | 1129.1 MB/s (1019–1187) | +3.5% | 1.86 / 1.80 ms |
| `vless-plain` | **1045.0 MB/s (864–1118)** | 875.4 MB/s (456–1743) | +19.4% | **2100.0 MB/s (1877–2194)** | 2453.7 MB/s (2052–2575) | -14.4% | 2.05 / 1.84 ms |
| `vless-tls-vision` | **445.3 MB/s (406–482)** | 347.8 MB/s (327–373) | +28.0% | **618.8 MB/s (580–623)** | 619.1 MB/s (561–644) | -0.0% | 6.17 / 2.84 ms |
| `trojan-tls` | **637.5 MB/s (551–675)** | 380.4 MB/s (320–435) | +67.6% | **719.8 MB/s (699–745)** | 641.7 MB/s (617–647) | +12.2% | 4.93 / 2.81 ms |
| `hysteria2` | **68.1 MB/s (57–78)** | 89.5 MB/s (88–98) | -23.9% | **50.9 MB/s (50–54)** | 87.3 MB/s (87–88) | -41.7% | 1.83 / 1.99 ms |
| `snell-v6` | **651.1 MB/s (443–815)** | 291.4 MB/s (239–320) | +123.4% | **1040.2 MB/s (966–1059)** | 495.8 MB/s (473–507) | +109.8% | 2.18 / 2.36 ms |

### 3. Client Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.72 / 0.74 ms | 1.82 / 1.88 ms |
| `ss-chacha20` | 0.69 / 0.73 ms | 1.82 / 1.86 ms |
| `ss-2022` | 0.76 / 0.79 ms | 1.86 / 1.80 ms |
| `vless-plain` | 0.76 / 0.78 ms | 2.05 / 1.84 ms |
| `vless-tls-vision` | 5.06 / 1.71 ms | 6.17 / 2.84 ms |
| `trojan-tls` | 3.94 / 1.75 ms | 4.93 / 2.81 ms |
| `hysteria2` | 0.49 / 0.54 ms | 1.83 / 1.99 ms |
| `snell-v6` | 0.84 / 0.83 ms | 2.18 / 2.36 ms |
