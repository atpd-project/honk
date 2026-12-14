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
| `ss-aes256` | **458.3 MB/s (447–470)** | 290.4 MB/s (264–299) | +57.8% | **619.6 MB/s (571–701)** | 423.0 MB/s (412–494) | +46.5% | 6.44 / 6.87 ms |
| `ss-chacha20` | **425.1 MB/s (397–449)** | 268.9 MB/s (255–294) | +58.1% | **556.8 MB/s (501–566)** | 467.5 MB/s (455–470) | +19.1% | 6.43 / 8.64 ms |
| `ss-2022` | **456.4 MB/s (453–472)** | 432.3 MB/s (411–472) | +5.6% | **672.0 MB/s (595–698)** | 601.5 MB/s (546–615) | +11.7% | 6.16 / 6.35 ms |
| `ss-2022-multi` | **469.7 MB/s (462–499)** | 437.3 MB/s (426–468) | +7.4% | **663.1 MB/s (636–673)** | 611.6 MB/s (588–652) | +8.4% | 6.67 / 8.11 ms |
| `vless-plain` | **641.0 MB/s (623–657)** | 587.1 MB/s (583–613) | +9.2% | **732.6 MB/s (592–785)** | 699.5 MB/s (644–726) | +4.7% | 6.29 / 7.37 ms |
| `vless-tls-vision` | **393.0 MB/s (387–397)** | 320.3 MB/s (309–336) | +22.7% | **606.0 MB/s (581–624)** | 488.6 MB/s (472–508) | +24.0% | 8.93 / 16.51 ms |
| `vless-reality-vision` | **380.6 MB/s (369–394)** | 323.7 MB/s (297–337) | +17.6% | **586.8 MB/s (575–592)** | 460.8 MB/s (459–473) | +27.3% | 9.90 / 38.09 ms |
| `trojan-tls` | **396.4 MB/s (364–478)** | 329.0 MB/s (307–352) | +20.5% | **618.3 MB/s (599–642)** | 501.0 MB/s (494–513) | +23.4% | 9.24 / 13.32 ms |
| `hysteria2` | **201.9 MB/s (198–205)** | 202.7 MB/s (197–213) | -0.4% | **241.9 MB/s (240–243)** | 204.5 MB/s (179–211) | +18.3% | 6.41 / 7.97 ms |
| `snell-v6` | **327.0 MB/s (321–340)** | 253.5 MB/s (244–274) | +29.0% | **577.7 MB/s (538–585)** | 442.7 MB/s (436–455) | +30.5% | 6.30 / 8.60 ms |
