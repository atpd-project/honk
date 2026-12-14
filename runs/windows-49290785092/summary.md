## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **650.0 MB/s (554–1064)** | 346.9 MB/s (230–510) | +87.4% | **1125.5 MB/s (1021–1272)** | 715.0 MB/s (639–735) | +57.4% | 7.89 / 13.53 ms |
| `ss-chacha20` | **630.7 MB/s (479–678)** | 284.3 MB/s (231–339) | +121.8% | **842.7 MB/s (822–852)** | 567.1 MB/s (527–603) | +48.6% | 1.64 / 13.74 ms |
| `ss-2022` | **680.7 MB/s (492–1342)** | 356.4 MB/s (281–730) | +91.0% | **1544.6 MB/s (1432–1643)** | 1189.2 MB/s (1097–1304) | +29.9% | 7.05 / 2.45 ms |
| `vless-plain` | **712.6 MB/s (642–1730)** | 782.7 MB/s (647–1073) | -9.0% | **2339.4 MB/s (2163–2401)** | 1703.4 MB/s (1458–2012) | +37.3% | 13.76 / 14.01 ms |
| `vless-tls-vision` | **696.1 MB/s (500–869)** | 383.3 MB/s (358–530) | +81.6% | **969.0 MB/s (946–1065)** | 600.3 MB/s (561–635) | +61.4% | 19.76 / 8.27 ms |
| `trojan-tls` | **860.7 MB/s (555–998)** | 447.6 MB/s (264–504) | +92.3% | **982.9 MB/s (928–1040)** | 774.2 MB/s (709–828) | +27.0% | 25.51 / 15.94 ms |
| `hysteria2` | **193.5 MB/s (181–208)** | 96.0 MB/s (94–107) | +101.6% | **191.2 MB/s (187–195)** | 133.4 MB/s (130–134) | +43.3% | 15.54 / 2.29 ms |
| `snell-v6` | **398.7 MB/s (298–476)** | 299.3 MB/s (279–404) | +33.2% | **678.7 MB/s (645–706)** | 627.8 MB/s (593–636) | +8.1% | 2.02 / 15.32 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 6.57 / 11.97 ms | 7.89 / 13.53 ms | - |
| `ss-chacha20` | 0.69 / 12.31 ms | 1.64 / 13.74 ms | - |
| `ss-2022` | 5.87 / 0.93 ms | 7.05 / 2.45 ms | - |
| `vless-plain` | 12.19 / 12.46 ms | 13.76 / 14.01 ms | - |
| `vless-tls-vision` | 18.13 / 6.83 ms | 19.76 / 8.27 ms | 15.71 / 7.09 ms |
| `trojan-tls` | 19.15 / 14.35 ms | 25.51 / 15.94 ms | 15.72 / 1.71 ms |
| `hysteria2` | 13.80 / 0.60 ms | 15.54 / 2.29 ms | - |
| `snell-v6` | 0.74 / 13.49 ms | 2.02 / 15.32 ms | - |
