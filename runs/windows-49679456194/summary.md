## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.53 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **632.4 MB/s (582–692)** | 356.1 MB/s (325–444) | +77.6% | **949.5 MB/s (901–980)** | 808.4 MB/s (791–825) | +17.5% | 1.25 / 1.41 ms |
| `ss-chacha20` | **586.4 MB/s (474–676)** | 387.7 MB/s (339–492) | +51.2% | **879.0 MB/s (820–889)** | 753.7 MB/s (619–797) | +16.6% | 1.26 / 1.37 ms |
| `ss-2022` | **1006.9 MB/s (773–1500)** | 602.6 MB/s (423–670) | +67.1% | **1652.2 MB/s (1459–1686)** | 1472.1 MB/s (1122–1605) | +12.2% | 1.28 / 1.40 ms |
| `vless-plain` | **1508.2 MB/s (934–1893)** | 1171.9 MB/s (416–3014) | +28.7% | **3228.6 MB/s (2752–3290)** | 3154.5 MB/s (2964–3271) | +2.3% | 1.27 / 1.45 ms |
| `vless-tls-vision` | **699.9 MB/s (313–779)** | 466.8 MB/s (393–564) | +49.9% | **987.9 MB/s (904–1009)** | 949.8 MB/s (854–955) | +4.0% | 14.00 / 2.40 ms |
| `trojan-tls` | **593.6 MB/s (550–707)** | 461.2 MB/s (398–557) | +28.7% | **1028.4 MB/s (949–1048)** | 938.0 MB/s (904–980) | +9.6% | 4.84 / 2.21 ms |
| `hysteria2` | **82.8 MB/s (77–86)** | 68.7 MB/s (60–83) | +20.6% | **78.1 MB/s (76–80)** | 141.7 MB/s (139–144) | -44.9% | 1.33 / 1.37 ms |
| `snell-v6` | **789.5 MB/s (566–1077)** | 394.7 MB/s (340–529) | +100.0% | **1528.8 MB/s (1360–1550)** | 735.5 MB/s (712–766) | +107.9% | 1.53 / 1.86 ms |

### 3. Client Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.49 / 0.59 ms | 1.25 / 1.41 ms |
| `ss-chacha20` | 0.49 / 0.56 ms | 1.26 / 1.37 ms |
| `ss-2022` | 0.49 / 0.63 ms | 1.28 / 1.40 ms |
| `vless-plain` | 0.49 / 0.65 ms | 1.27 / 1.45 ms |
| `vless-tls-vision` | 13.00 / 1.49 ms | 14.00 / 2.40 ms |
| `trojan-tls` | 3.96 / 1.38 ms | 4.84 / 2.21 ms |
| `hysteria2` | 0.35 / 0.38 ms | 1.33 / 1.37 ms |
| `snell-v6` | 0.56 / 0.59 ms | 1.53 / 1.86 ms |
