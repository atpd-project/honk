## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `slow`

### 1. Functional Interop & Fallback Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022-multi` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `vless-reality-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-aes256-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-2022-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vless-plain-udp` | **PASS** | SOCKS5 UDP echo verified |
| `trojan-tls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `hysteria2-udp` | **PASS** | SOCKS5 UDP echo verified |
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. End-to-End Speed Comparison (`honk↔honk` vs `sing-box↔sing-box`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **442.2 MB/s (439–472)** | 282.6 MB/s (253–285) | +56.5% | **614.4 MB/s (576–685)** | 487.9 MB/s (448–508) | +25.9% | 7.14 / 7.79 ms |
| `ss-chacha20` | **427.3 MB/s (420–459)** | 278.0 MB/s (246–299) | +53.7% | **552.2 MB/s (503–592)** | 464.6 MB/s (436–484) | +18.9% | 6.20 / 7.24 ms |
| `ss-2022` | **458.3 MB/s (447–483)** | 424.4 MB/s (418–450) | +8.0% | **632.2 MB/s (607–641)** | 596.0 MB/s (565–615) | +6.1% | 5.82 / 7.50 ms |
| `ss-2022-multi` | **466.2 MB/s (448–520)** | 438.4 MB/s (431–465) | +6.3% | **669.3 MB/s (646–706)** | 604.3 MB/s (576–626) | +10.8% | 6.72 / 7.47 ms |
| `vless-plain` | **604.8 MB/s (586–631)** | 579.0 MB/s (566–581) | +4.5% | **731.8 MB/s (653–763)** | 687.6 MB/s (656–718) | +6.4% | 5.47 / 7.00 ms |
| `vless-tls-vision` | **445.1 MB/s (378–459)** | 306.7 MB/s (296–327) | +45.1% | **630.6 MB/s (607–643)** | 479.4 MB/s (462–490) | +31.5% | 7.46 / 14.90 ms |
| `vless-reality-vision` | **379.9 MB/s (364–390)** | 322.2 MB/s (315–343) | +17.9% | **596.8 MB/s (553–645)** | 446.8 MB/s (439–465) | +33.6% | 11.30 / 43.75 ms |
| `trojan-tls` | **350.0 MB/s (339–452)** | 320.8 MB/s (299–340) | +9.1% | **619.0 MB/s (599–649)** | 500.8 MB/s (497–530) | +23.6% | 8.08 / 13.09 ms |
| `hysteria2` | **202.7 MB/s (196–209)** | 202.8 MB/s (199–206) | -0.1% | **234.9 MB/s (230–238)** | 212.8 MB/s (209–226) | +10.4% | 6.17 / 8.88 ms |
| `snell-v6` | **352.4 MB/s (335–364)** | 257.6 MB/s (245–270) | +36.8% | **551.9 MB/s (528–577)** | 452.5 MB/s (428–464) | +22.0% | 7.32 / 7.58 ms |
