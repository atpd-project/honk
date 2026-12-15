## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **576.8 MB/s (507–631)** | 353.8 MB/s (305–370) | +63.0% | **978.1 MB/s (931–1009)** | 782.8 MB/s (736–800) | +24.9% | 1.94 / 15.47 ms |
| `ss-chacha20` | **557.2 MB/s (528–602)** | 266.8 MB/s (162–332) | +108.8% | **715.3 MB/s (689–723)** | 618.4 MB/s (590–644) | +15.7% | 11.98 / 14.64 ms |
| `ss-2022` | **926.7 MB/s (691–1079)** | 396.2 MB/s (283–779) | +133.9% | **1288.5 MB/s (1042–1368)** | 1159.8 MB/s (1009–1219) | +11.1% | 2.04 / 7.36 ms |
| `vless-plain` | **1301.7 MB/s (904–2104)** | 1127.7 MB/s (460–1711) | +15.4% | **2245.9 MB/s (1962–2359)** | 2066.1 MB/s (1661–2177) | +8.7% | 12.15 / 15.37 ms |
| `vless-tls-vision` | **551.6 MB/s (522–780)** | 469.7 MB/s (404–506) | +17.5% | **895.5 MB/s (812–916)** | 817.4 MB/s (767–850) | +9.6% | 14.77 / 9.17 ms |
| `trojan-tls` | **536.4 MB/s (472–715)** | 482.0 MB/s (372–622) | +11.3% | **1048.3 MB/s (846–1060)** | 869.3 MB/s (851–892) | +20.6% | 14.59 / 15.52 ms |
| `hysteria2` | **121.5 MB/s (116–125)** | 102.8 MB/s (97–114) | +18.3% | **146.1 MB/s (144–150)** | 147.7 MB/s (145–151) | -1.1% | 1.88 / 7.86 ms |
| `snell-v6` | **778.8 MB/s (518–981)** | 374.5 MB/s (323–505) | +108.0% | **1087.7 MB/s (1055–1107)** | 684.0 MB/s (657–701) | +59.0% | 12.54 / 15.40 ms |

### 3. Client Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.74 / 13.91 ms | 1.94 / 15.47 ms |
| `ss-chacha20` | 10.61 / 12.82 ms | 11.98 / 14.64 ms |
| `ss-2022` | 0.74 / 6.12 ms | 2.04 / 7.36 ms |
| `vless-plain` | 10.78 / 13.91 ms | 12.15 / 15.37 ms |
| `vless-tls-vision` | 13.39 / 7.79 ms | 14.77 / 9.17 ms |
| `trojan-tls` | 13.33 / 13.93 ms | 14.59 / 15.52 ms |
| `hysteria2` | 0.48 / 6.07 ms | 1.88 / 7.86 ms |
| `snell-v6` | 10.89 / 13.47 ms | 12.54 / 15.40 ms |
