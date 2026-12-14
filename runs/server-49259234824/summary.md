## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `slow`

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
| `ss-aes256` | **499.1 MB/s (486–506)** | 391.1 MB/s (371–396) | +27.6% | **656.6 MB/s (644–736)** | 611.5 MB/s (591–645) | +7.4% | 5.18 / 8.22 ms |
| `ss-chacha20` | **414.6 MB/s (382–443)** | 347.2 MB/s (336–352) | +19.4% | **532.7 MB/s (520–558)** | 523.4 MB/s (500–538) | +1.8% | 6.13 / 6.16 ms |
| `ss-2022` | **485.6 MB/s (432–506)** | 487.1 MB/s (482–494) | -0.3% | **671.6 MB/s (607–700)** | 628.1 MB/s (592–664) | +6.9% | 6.49 / 5.63 ms |
| `ss-2022-multi` | **550.5 MB/s (516–559)** | 496.0 MB/s (483–510) | +11.0% | **692.4 MB/s (684–727)** | 655.6 MB/s (646–671) | +5.6% | 5.03 / 6.65 ms |
| `vless-plain` | **625.1 MB/s (620–635)** | 586.4 MB/s (573–601) | +6.6% | **784.1 MB/s (756–829)** | 733.2 MB/s (705–765) | +7.0% | 5.48 / 7.86 ms |
| `vless-tls-vision` | **521.8 MB/s (512–536)** | 386.2 MB/s (374–409) | +35.1% | **668.6 MB/s (636–670)** | 595.6 MB/s (545–600) | +12.3% | 7.96 / 10.65 ms |
| `vless-reality-vision` | **502.9 MB/s (463–518)** | 393.6 MB/s (380–408) | +27.8% | **653.2 MB/s (588–673)** | 545.9 MB/s (513–575) | +19.7% | 9.13 / 30.64 ms |
| `trojan-tls` | **510.7 MB/s (485–526)** | 408.3 MB/s (399–424) | +25.1% | **667.0 MB/s (526–672)** | 589.4 MB/s (552–608) | +13.2% | 7.45 / 14.81 ms |
| `hysteria2` | **273.2 MB/s (256–281)** | 261.6 MB/s (249–264) | +4.4% | **316.2 MB/s (307–336)** | 271.9 MB/s (262–287) | +16.3% | 5.91 / 6.57 ms |
| `snell-v6` | **420.9 MB/s (357–453)** | 343.6 MB/s (332–372) | +22.5% | **619.3 MB/s (608–690)** | 559.2 MB/s (549–571) | +10.7% | 7.23 / 5.62 ms |
