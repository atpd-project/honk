## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **725.6 MB/s (496–939)** | 300.3 MB/s (246–322) | +141.6% | **1161.1 MB/s (1072–1256)** | 686.5 MB/s (626–738) | +69.1% | 7.15 / 7.81 ms |
| `ss-chacha20` | **485.0 MB/s (364–618)** | 271.1 MB/s (227–307) | +78.9% | **855.7 MB/s (799–886)** | 581.7 MB/s (516–604) | +47.1% | 2.01 / 8.88 ms |
| `ss-2022` | **597.0 MB/s (293–1301)** | 523.9 MB/s (308–788) | +14.0% | **1431.5 MB/s (1359–1530)** | 1185.3 MB/s (1088–1276) | +20.8% | 2.24 / 2.83 ms |
| `vless-plain` | **603.0 MB/s (491–2267)** | 654.4 MB/s (574–922) | -7.8% | **2073.6 MB/s (1428–2364)** | 1755.6 MB/s (1566–1990) | +18.1% | 14.13 / 15.31 ms |
| `vless-tls-vision` | **694.0 MB/s (507–987)** | 432.4 MB/s (350–574) | +60.5% | **1017.4 MB/s (887–1059)** | 756.3 MB/s (723–782) | +34.5% | 21.21 / 15.43 ms |
| `trojan-tls` | **615.3 MB/s (371–940)** | 430.2 MB/s (407–503) | +43.0% | **1024.1 MB/s (1012–1084)** | 797.2 MB/s (749–832) | +28.4% | 24.94 / 13.81 ms |
| `hysteria2` | **173.9 MB/s (159–200)** | 95.7 MB/s (86–105) | +81.8% | **188.9 MB/s (187–190)** | 136.2 MB/s (130–138) | +38.7% | 12.86 / 2.43 ms |
| `snell-v6` | **497.2 MB/s (389–613)** | 381.6 MB/s (305–468) | +30.3% | **683.7 MB/s (656–714)** | 632.5 MB/s (610–645) | +8.1% | 13.21 / 3.21 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 6.08 / 6.30 ms | 7.15 / 7.81 ms | - |
| `ss-chacha20` | 0.84 / 7.33 ms | 2.01 / 8.88 ms | - |
| `ss-2022` | 0.87 / 1.17 ms | 2.24 / 2.83 ms | - |
| `vless-plain` | 12.67 / 13.84 ms | 14.13 / 15.31 ms | - |
| `vless-tls-vision` | 4.78 / 13.82 ms | 21.21 / 15.43 ms | 15.76 / 13.24 ms |
| `trojan-tls` | 23.27 / 12.26 ms | 24.94 / 13.81 ms | 15.59 / 1.80 ms |
| `hysteria2` | 11.03 / 0.65 ms | 12.86 / 2.43 ms | - |
| `snell-v6` | 11.35 / 0.98 ms | 13.21 / 3.21 ms | - |
