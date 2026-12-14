## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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

### 2. End-to-End Speed Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **606.4 MB/s (415–785)** | 303.6 MB/s (221–319) | +99.8% | **1151.0 MB/s (1087–1206)** | 554.2 MB/s (534–574) | +107.7% | 1.67 / 2.13 ms |
| `ss-chacha20` | **589.0 MB/s (375–721)** | 300.2 MB/s (258–333) | +96.2% | **929.9 MB/s (843–1107)** | 508.7 MB/s (481–518) | +82.8% | 1.72 / 2.02 ms |
| `ss-2022` | **740.2 MB/s (673–907)** | 499.3 MB/s (425–693) | +48.3% | **1502.5 MB/s (1252–1625)** | 1064.8 MB/s (1049–1140) | +41.1% | 1.58 / 1.92 ms |
| `vless-plain` | **1902.0 MB/s (752–2001)** | 982.4 MB/s (736–1523) | +93.6% | **2306.4 MB/s (2087–2741)** | 1922.9 MB/s (1425–2400) | +19.9% | 1.79 / 1.92 ms |
| `vless-tls-vision` | **665.5 MB/s (412–695)** | 363.8 MB/s (286–367) | +82.9% | **830.1 MB/s (735–951)** | 558.9 MB/s (551–626) | +48.5% | 6.97 / 3.06 ms |
| `trojan-tls` | **724.0 MB/s (625–787)** | 336.1 MB/s (288–386) | +115.4% | **876.4 MB/s (815–896)** | 615.9 MB/s (596–636) | +42.3% | 6.74 / 3.03 ms |
| `hysteria2` | **129.6 MB/s (125–133)** | 92.1 MB/s (86–96) | +40.7% | **143.6 MB/s (141–144)** | 99.6 MB/s (89–101) | +44.3% | 1.61 / 2.10 ms |
| `snell-v6` | **323.7 MB/s (298–366)** | 270.0 MB/s (215–308) | +19.9% | **480.1 MB/s (444–508)** | 487.4 MB/s (476–497) | -1.5% | 1.84 / 2.50 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.74 / 0.81 ms | 1.67 / 2.13 ms | - |
| `ss-chacha20` | 0.72 / 0.84 ms | 1.72 / 2.02 ms | - |
| `ss-2022` | 0.69 / 0.87 ms | 1.58 / 1.92 ms | - |
| `vless-plain` | 0.77 / 0.80 ms | 1.79 / 1.92 ms | - |
| `vless-tls-vision` | 5.56 / 1.83 ms | 6.97 / 3.06 ms | 15.68 / 1.64 ms |
| `trojan-tls` | 5.52 / 1.84 ms | 6.74 / 3.03 ms | 15.54 / 1.57 ms |
| `hysteria2` | 0.45 / 0.59 ms | 1.61 / 2.10 ms | - |
| `snell-v6` | 0.74 / 0.90 ms | 1.84 / 2.50 ms | - |
