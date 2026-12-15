## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.53 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **634.7 MB/s (582–746)** | 430.9 MB/s (313–462) | +47.3% | **878.3 MB/s (808–907)** | 693.1 MB/s (660–723) | +26.7% | 1.85 / 14.22 ms |
| `ss-chacha20` | **475.1 MB/s (454–571)** | 288.2 MB/s (224–308) | +64.8% | **659.4 MB/s (621–694)** | 548.7 MB/s (537–596) | +20.2% | 1.80 / 14.76 ms |
| `ss-2022` | **783.1 MB/s (682–942)** | 479.0 MB/s (432–515) | +63.5% | **1163.8 MB/s (1116–1261)** | 1263.2 MB/s (1182–1371) | -7.9% | 1.79 / 2.34 ms |
| `vless-plain` | **981.6 MB/s (757–1215)** | 600.3 MB/s (324–1181) | +63.5% | **1926.4 MB/s (1534–2042)** | 1631.2 MB/s (1411–1919) | +18.1% | 2.07 / 15.16 ms |
| `vless-tls-vision` | **444.6 MB/s (254–516)** | 416.1 MB/s (368–579) | +6.9% | **817.3 MB/s (785–845)** | 736.4 MB/s (714–772) | +11.0% | 4.67 / 15.61 ms |
| `trojan-tls` | **438.5 MB/s (297–762)** | 405.7 MB/s (257–466) | +8.1% | **1085.9 MB/s (975–1090)** | 767.1 MB/s (734–826) | +41.5% | 14.44 / 15.17 ms |
| `hysteria2` | **113.1 MB/s (111–126)** | 91.3 MB/s (83–104) | +23.9% | **136.6 MB/s (134–144)** | 132.6 MB/s (131–136) | +3.1% | 1.89 / 7.62 ms |
| `snell-v6` | **587.3 MB/s (381–644)** | 367.2 MB/s (297–414) | +59.9% | **1079.3 MB/s (1006–1105)** | 629.3 MB/s (587–649) | +71.5% | 2.27 / 2.65 ms |

### 3. Client Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.68 / 12.79 ms | 1.85 / 14.22 ms |
| `ss-chacha20` | 0.69 / 13.42 ms | 1.80 / 14.76 ms |
| `ss-2022` | 0.69 / 0.99 ms | 1.79 / 2.34 ms |
| `vless-plain` | 0.74 / 13.90 ms | 2.07 / 15.16 ms |
| `vless-tls-vision` | 3.44 / 14.17 ms | 4.67 / 15.61 ms |
| `trojan-tls` | 13.38 / 13.95 ms | 14.44 / 15.17 ms |
| `hysteria2` | 0.46 / 6.03 ms | 1.89 / 7.62 ms |
| `snell-v6` | 0.83 / 0.99 ms | 2.27 / 2.65 ms |
