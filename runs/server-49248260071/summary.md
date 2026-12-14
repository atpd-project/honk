## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `slow`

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
| `ss-aes256` | **465.4 MB/s (443–507)** | 381.4 MB/s (366–389) | +22.0% | **670.8 MB/s (565–688)** | 573.4 MB/s (539–601) | +17.0% | 5.11 / 8.39 ms |
| `ss-chacha20` | **383.8 MB/s (379–403)** | 329.8 MB/s (292–337) | +16.4% | **520.8 MB/s (509–556)** | 498.1 MB/s (493–528) | +4.6% | 5.85 / 6.91 ms |
| `ss-2022` | **485.8 MB/s (482–504)** | 479.6 MB/s (440–484) | +1.3% | **611.9 MB/s (526–654)** | 636.0 MB/s (604–691) | -3.8% | 5.68 / 7.42 ms |
| `ss-2022-multi` | **531.1 MB/s (511–534)** | 460.6 MB/s (447–471) | +15.3% | **703.1 MB/s (676–714)** | 670.9 MB/s (660–682) | +4.8% | 6.26 / 5.95 ms |
| `vless-plain` | **638.5 MB/s (593–652)** | 547.1 MB/s (501–588) | +16.7% | **787.6 MB/s (735–805)** | 748.1 MB/s (706–804) | +5.3% | 5.35 / 6.71 ms |
| `vless-tls-vision` | **489.6 MB/s (466–505)** | 395.2 MB/s (392–405) | +23.9% | **652.9 MB/s (629–688)** | 541.1 MB/s (526–552) | +20.7% | 7.89 / 17.77 ms |
| `vless-reality-vision` | **479.9 MB/s (427–509)** | 373.7 MB/s (361–401) | +28.4% | **644.2 MB/s (621–674)** | 540.7 MB/s (523–563) | +19.1% | 14.19 / 33.03 ms |
| `trojan-tls` | **483.1 MB/s (460–502)** | 374.9 MB/s (350–396) | +28.9% | **621.5 MB/s (595–679)** | 562.9 MB/s (552–606) | +10.4% | 9.34 / 18.86 ms |
| `hysteria2` | **257.2 MB/s (244–269)** | 247.4 MB/s (228–251) | +4.0% | **302.9 MB/s (297–309)** | 247.3 MB/s (229–261) | +22.5% | 5.15 / 8.04 ms |
| `snell-v6` | **392.1 MB/s (374–458)** | 339.4 MB/s (325–388) | +15.5% | **629.9 MB/s (598–670)** | 517.9 MB/s (499–554) | +21.6% | 6.03 / 9.23 ms |
