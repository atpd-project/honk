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
| `ss-aes256` | **455.5 MB/s (442–470)** | 286.4 MB/s (283–304) | +59.0% | **640.1 MB/s (568–690)** | 497.0 MB/s (482–513) | +28.8% | 6.44 / 8.52 ms |
| `ss-chacha20` | **394.8 MB/s (368–434)** | 278.3 MB/s (267–299) | +41.9% | **541.2 MB/s (525–592)** | 448.9 MB/s (401–469) | +20.5% | 5.26 / 9.86 ms |
| `ss-2022` | **528.1 MB/s (517–543)** | 437.9 MB/s (405–441) | +20.6% | **653.3 MB/s (571–694)** | 619.6 MB/s (579–649) | +5.4% | 5.98 / 6.97 ms |
| `ss-2022-multi` | **515.2 MB/s (500–568)** | 438.4 MB/s (434–453) | +17.5% | **672.5 MB/s (651–711)** | 611.3 MB/s (570–636) | +10.0% | 6.56 / 6.14 ms |
| `vless-plain` | **649.5 MB/s (618–697)** | 588.0 MB/s (568–618) | +10.5% | **749.1 MB/s (730–766)** | 695.4 MB/s (658–712) | +7.7% | 6.17 / 7.98 ms |
| `vless-tls-vision` | **509.2 MB/s (478–513)** | 333.3 MB/s (311–354) | +52.8% | **643.5 MB/s (618–673)** | 485.8 MB/s (471–497) | +32.5% | 10.26 / 9.01 ms |
| `vless-reality-vision` | **452.5 MB/s (405–469)** | 316.5 MB/s (303–338) | +43.0% | **626.9 MB/s (542–658)** | 484.4 MB/s (448–488) | +29.4% | 12.47 / 41.09 ms |
| `trojan-tls` | **474.4 MB/s (447–511)** | 315.2 MB/s (302–328) | +50.5% | **662.5 MB/s (657–694)** | 520.9 MB/s (506–530) | +27.2% | 8.25 / 13.52 ms |
| `hysteria2` | **205.3 MB/s (202–212)** | 204.3 MB/s (196–213) | +0.5% | **242.9 MB/s (232–248)** | 225.2 MB/s (212–228) | +7.9% | 5.50 / 7.08 ms |
| `snell-v6` | **299.0 MB/s (283–367)** | 259.3 MB/s (243–273) | +15.3% | **587.4 MB/s (571–603)** | 452.4 MB/s (445–473) | +29.8% | 6.60 / 9.31 ms |
