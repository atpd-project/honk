## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `vmess` | **PASS** | 64 KiB SHA-256 verified |
| `anytls` | **PASS** | 64 KiB SHA-256 verified |
| `tuic` | **PASS** | 64 KiB SHA-256 verified |
| `naive` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-aes256-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-2022-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vless-plain-udp` | **PASS** | SOCKS5 UDP echo verified |
| `trojan-tls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `hysteria2-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vmess-udp` | **PASS** | SOCKS5 UDP echo verified |
| `anytls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `tuic-udp` | **PASS** | SOCKS5 UDP echo verified |
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. End-to-End Speed Comparison (`honk↔honk` vs `sing-box↔sing-box`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **4396.8 MB/s (3744–4896)** | 745.6 MB/s (661–791) | +489.7% | **4910.4 MB/s (4252–5153)** | 1216.0 MB/s (1190–1310) | +303.8% | 2.92 / 5.26 ms |
| `ss-chacha20` | **3808.5 MB/s (3263–4631)** | 615.0 MB/s (555–643) | +519.3% | **5001.3 MB/s (4717–5405)** | 906.9 MB/s (875–933) | +451.4% | 3.11 / 4.27 ms |
| `ss-2022` | **4350.4 MB/s (3790–4834)** | 1257.6 MB/s (1196–1339) | +245.9% | **4875.8 MB/s (4202–5004)** | 1651.8 MB/s (1573–1669) | +195.2% | 3.84 / 4.38 ms |
| `ss-2022-multi` | **4230.9 MB/s (3567–4609)** | 1263.1 MB/s (1132–1386) | +235.0% | **5194.1 MB/s (4747–5318)** | 1668.3 MB/s (1628–1715) | +211.3% | 3.52 / 4.46 ms |
| `vless-plain` | **3714.2 MB/s (3177–3839)** | 2193.3 MB/s (2044–2452) | +69.3% | **5119.5 MB/s (4908–5238)** | 2898.7 MB/s (2668–3075) | +76.6% | 2.90 / 4.56 ms |
| `vless-tls-vision` | **4332.6 MB/s (2942–4475)** | 795.7 MB/s (757–838) | +444.5% | **5325.4 MB/s (4995–5871)** | 1223.6 MB/s (1142–1290) | +335.2% | 3.26 / 12.37 ms |
| `vless-reality-vision` | **3971.1 MB/s (3023–4458)** | 778.8 MB/s (714–799) | +409.9% | **5228.9 MB/s (4939–5390)** | 1154.8 MB/s (1102–1209) | +352.8% | 2.96 / 37.10 ms |
| `trojan-tls` | **4125.6 MB/s (3043–4880)** | 840.7 MB/s (821–883) | +390.8% | **5298.5 MB/s (5008–5454)** | 1271.5 MB/s (1166–1313) | +316.7% | 3.10 / 9.08 ms |
| `hysteria2` | **3754.0 MB/s (3578–4058)** | 387.0 MB/s (377–401) | +870.0% | **5481.9 MB/s (4848–5844)** | 356.0 MB/s (327–376) | +1439.9% | 3.19 / 5.30 ms |
| `snell-v6` | **3712.4 MB/s (3391–4248)** | 624.1 MB/s (604–638) | +494.9% | **5106.1 MB/s (4817–5468)** | 1010.1 MB/s (991–1109) | +405.5% | 3.27 / 4.51 ms |
| `vmess` | **4131.8 MB/s (3199–4504)** | 751.2 MB/s (727–777) | +450.1% | **5166.5 MB/s (5157–5384)** | 1193.9 MB/s (1172–1244) | +332.7% | 2.98 / 4.98 ms |
| `anytls` | **3524.9 MB/s (2912–4436)** | 893.1 MB/s (840–928) | +294.7% | **4936.1 MB/s (4915–5106)** | 1409.7 MB/s (1081–1433) | +250.1% | 3.04 / 8.62 ms |
| `tuic` | **3494.6 MB/s (3128–3772)** | 367.7 MB/s (353–386) | +850.5% | **4960.4 MB/s (4016–5173)** | 346.2 MB/s (342–363) | +1332.8% | 2.87 / 4.85 ms |
| `naive` | **3343.2 MB/s (3253–4709)** | 551.7 MB/s (544–582) | +506.0% | **5457.5 MB/s (5105–5569)** | 684.2 MB/s (630–765) | +697.6% | 3.19 / 7.06 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 4396.8 MB/s (3744–4896) | 4528.5 MB/s (4297–4794) | -2.9% | 4910.4 MB/s (4252–5153) | 5156.8 MB/s (4968–5261) | -4.8% |
| `ss-chacha20` | 3808.5 MB/s (3263–4631) | 4216.1 MB/s (3124–4654) | -9.7% | 5001.3 MB/s (4717–5405) | 5014.6 MB/s (4721–5224) | -0.3% |
| `ss-2022` | 4350.4 MB/s (3790–4834) | 2764.7 MB/s (2537–3246) | +57.4% | 4875.8 MB/s (4202–5004) | 3004.2 MB/s (2460–3244) | +62.3% |
| `ss-2022-multi` | 4230.9 MB/s (3567–4609) | - | - | 5194.1 MB/s (4747–5318) | - | - |
| `vless-plain` | 3714.2 MB/s (3177–3839) | 1123.5 MB/s (1095–1464) | +230.6% | 5119.5 MB/s (4908–5238) | 2672.5 MB/s (2343–2733) | +91.6% |
| `vless-tls-vision` | 4332.6 MB/s (2942–4475) | 1108.0 MB/s (1004–1176) | +291.0% | 5325.4 MB/s (4995–5871) | 2717.7 MB/s (2566–3020) | +96.0% |
| `vless-reality-vision` | 3971.1 MB/s (3023–4458) | 1094.6 MB/s (1053–1195) | +262.8% | 5228.9 MB/s (4939–5390) | 2574.0 MB/s (2412–2976) | +103.1% |
| `trojan-tls` | 4125.6 MB/s (3043–4880) | 1197.1 MB/s (1170–1294) | +244.6% | 5298.5 MB/s (5008–5454) | 2652.0 MB/s (2530–2878) | +99.8% |
| `hysteria2` | 3754.0 MB/s (3578–4058) | 1150.7 MB/s (1138–1460) | +226.2% | 5481.9 MB/s (4848–5844) | 2749.7 MB/s (2539–2954) | +99.4% |
| `snell-v6` | 3712.4 MB/s (3391–4248) | 1459.2 MB/s (1231–1498) | +154.4% | 5106.1 MB/s (4817–5468) | 2609.7 MB/s (2435–3049) | +95.7% |
| `vmess` | 4131.8 MB/s (3199–4504) | - | - | 5166.5 MB/s (5157–5384) | - | - |
| `anytls` | 3524.9 MB/s (2912–4436) | - | - | 4936.1 MB/s (4915–5106) | - | - |
| `tuic` | 3494.6 MB/s (3128–3772) | - | - | 4960.4 MB/s (4016–5173) | - | - |
| `naive` | 3343.2 MB/s (3253–4709) | - | - | 5457.5 MB/s (5105–5569) | - | - |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 4396.8 MB/s (3744–4896) | 1307.3 MB/s (1197–1444) | +236.3% | 4910.4 MB/s (4252–5153) | 1518.4 MB/s (1489–1835) | +223.4% | 2.92 / 3.71 ms |
| `ss-chacha20` | 3808.5 MB/s (3263–4631) | 861.0 MB/s (715–907) | +342.3% | 5001.3 MB/s (4717–5405) | 1036.7 MB/s (959–1105) | +382.4% | 3.11 / 3.83 ms |
| `ss-2022` | 4350.4 MB/s (3790–4834) | 1576.6 MB/s (1541–1890) | +175.9% | 4875.8 MB/s (4202–5004) | 2127.3 MB/s (2038–2168) | +129.2% | 3.84 / 3.16 ms |
| `ss-2022-multi` | 4230.9 MB/s (3567–4609) | 1880.8 MB/s (1610–1939) | +125.0% | 5194.1 MB/s (4747–5318) | 2150.0 MB/s (2026–2227) | +141.6% | 3.52 / 3.85 ms |
| `vless-plain` | 3714.2 MB/s (3177–3839) | 1942.9 MB/s (1802–2090) | +91.2% | 5119.5 MB/s (4908–5238) | 2944.5 MB/s (2854–3118) | +73.9% | 2.90 / 3.40 ms |
| `vless-tls-vision` | 4332.6 MB/s (2942–4475) | 1205.4 MB/s (1161–1399) | +259.4% | 5325.4 MB/s (4995–5871) | 1831.2 MB/s (1728–1858) | +190.8% | 3.26 / 7.07 ms |
| `vless-reality-vision` | 3971.1 MB/s (3023–4458) | - | - | 5228.9 MB/s (4939–5390) | - | - | 2.96 / - ms |
| `trojan-tls` | 4125.6 MB/s (3043–4880) | 1585.8 MB/s (1499–1716) | +160.2% | 5298.5 MB/s (5008–5454) | 1894.2 MB/s (1873–1925) | +179.7% | 3.10 / 5.98 ms |
| `hysteria2` | 3754.0 MB/s (3578–4058) | 529.9 MB/s (471–583) | +608.5% | 5481.9 MB/s (4848–5844) | 548.9 MB/s (537–561) | +898.7% | 3.19 / 3.41 ms |
| `snell-v6` | 3712.4 MB/s (3391–4248) | 1361.9 MB/s (1308–1481) | +172.6% | 5106.1 MB/s (4817–5468) | 1690.9 MB/s (1626–1747) | +202.0% | 3.27 / 4.17 ms |
| `vmess` | 4131.8 MB/s (3199–4504) | - | - | 5166.5 MB/s (5157–5384) | - | - | 2.98 / - ms |
| `anytls` | 3524.9 MB/s (2912–4436) | - | - | 4936.1 MB/s (4915–5106) | - | - | 3.04 / - ms |
| `tuic` | 3494.6 MB/s (3128–3772) | - | - | 4960.4 MB/s (4016–5173) | - | - | 2.87 / - ms |
| `naive` | 3343.2 MB/s (3253–4709) | - | - | 5457.5 MB/s (5105–5569) | - | - | 3.19 / - ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 4396.8 MB/s (3744–4896) | 836.8 MB/s (665–858) | +425.4% | 4910.4 MB/s (4252–5153) | 1483.7 MB/s (1420–1501) | +231.0% | 2.92 / 4.11 ms |
| `ss-chacha20` | 3808.5 MB/s (3263–4631) | 633.8 MB/s (551–649) | +500.9% | 5001.3 MB/s (4717–5405) | 949.6 MB/s (934–994) | +426.7% | 3.11 / 4.39 ms |
| `ss-2022` | 4350.4 MB/s (3790–4834) | 1219.5 MB/s (1192–1248) | +256.7% | 4875.8 MB/s (4202–5004) | 1840.9 MB/s (1754–1965) | +164.9% | 3.84 / 4.36 ms |
| `ss-2022-multi` | 4230.9 MB/s (3567–4609) | 1448.1 MB/s (1297–1510) | +192.2% | 5194.1 MB/s (4747–5318) | 1826.6 MB/s (1769–1949) | +184.4% | 3.52 / 3.70 ms |
| `vless-plain` | 3714.2 MB/s (3177–3839) | 2946.8 MB/s (2762–3341) | +26.0% | 5119.5 MB/s (4908–5238) | 3632.9 MB/s (3477–3895) | +40.9% | 2.90 / 4.49 ms |
| `vless-tls-vision` | 4332.6 MB/s (2942–4475) | 843.0 MB/s (802–879) | +413.9% | 5325.4 MB/s (4995–5871) | 1350.4 MB/s (1306–1420) | +294.4% | 3.26 / 10.77 ms |
| `vless-reality-vision` | 3971.1 MB/s (3023–4458) | - | - | 5228.9 MB/s (4939–5390) | - | - | 2.96 / - ms |
| `trojan-tls` | 4125.6 MB/s (3043–4880) | 857.6 MB/s (817–885) | +381.0% | 5298.5 MB/s (5008–5454) | 1358.6 MB/s (1308–1482) | +290.0% | 3.10 / 9.41 ms |
| `hysteria2` | 3754.0 MB/s (3578–4058) | 396.7 MB/s (370–416) | +846.3% | 5481.9 MB/s (4848–5844) | 371.0 MB/s (366–379) | +1377.5% | 3.19 / 4.32 ms |
| `snell-v6` | 3712.4 MB/s (3391–4248) | 718.3 MB/s (622–795) | +416.8% | 5106.1 MB/s (4817–5468) | 1282.1 MB/s (1267–1309) | +298.3% | 3.27 / 4.23 ms |
| `vmess` | 4131.8 MB/s (3199–4504) | 836.2 MB/s (818–889) | +394.1% | 5166.5 MB/s (5157–5384) | 1411.5 MB/s (1294–1487) | +266.0% | 2.98 / 5.33 ms |
| `anytls` | 3524.9 MB/s (2912–4436) | 805.9 MB/s (727–843) | +337.4% | 4936.1 MB/s (4915–5106) | 1241.3 MB/s (1164–1276) | +297.7% | 3.04 / 7.91 ms |
| `tuic` | 3494.6 MB/s (3128–3772) | 315.3 MB/s (304–324) | +1008.5% | 4960.4 MB/s (4016–5173) | 325.3 MB/s (321–338) | +1425.1% | 2.87 / 4.07 ms |
| `naive` | 3343.2 MB/s (3253–4709) | - | - | 5457.5 MB/s (5105–5569) | - | - | 3.19 / - ms |
