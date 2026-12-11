# honk SS AEAD 4-Stream Read-Batch Optimization A/B — TB324ZC (SM8850)

![TB324ZC (SM8850) SS AEAD A/B benchmark chart](chart.png)

- **Date / Time**: `2026-12-11 14:59–15:02 (UTC+8)`
- **Device**: `TB324ZC` (`QTI SM8850` / `canoe`, ARM64), Kernel `6.12.38-android16`
- **Clients**: `honk-core` (`ba203d91`, `perf(shadowsocks): bound staging read batch to caller buffer`) vs `sing-box 1.15.0-alpha.17-8fcca75` (eBPF `socket_assign`), pinned to 2 CPU cores (`taskset 0c`)
- **Upstream**: `shoes 0.4.9` in isolated `peer` netns (`taskset 40`), pure mount-free `unshare -n`
- **Protocol**: 8 randomized rounds × 2 modes (`honk_ss_aead`, `sb_ss_aead`) × `main` suite

## Head-to-Head TCP Throughput & CPU Scaling (8-Round Median)

| Metric | `beta.15` (`809394d`) `honk_ss` | **NEW (`ba203d91`) `honk_ss`** | Delta vs `beta.15` | Same-Run `sb_ss` | **NEW `honk_ss` vs `sb_ss`** |
|---|---:|---:|---:|---:|---:|
| IPv4 relay `tcp_bulk` 1s U (Gbps) | 13.34 (81%) | **12.14 (80%)** | -9.1% | 7.42 (72%) | **+63.6%** |
| IPv6 relay `tcp_bulk` 1s U (Gbps) | 12.44 (80%) | **12.44 (80%)** | +0.0% | 7.83 (72%) | **+58.9%** |
| IPv4 relay `tcp_D_1` 1s D (Gbps) | 14.22 (81%) | **13.62 (82%)** | -4.2% | 8.54 (69%) | **+59.6%** |
| IPv6 relay `tcp_D_1` 1s D (Gbps) | 13.65 (81%) | **13.75 (84%)** | +0.7% | 8.84 (67%) | **+55.6%** |
| IPv4 relay `tcp_U_4` 4s U (Gbps) | 21.29 (129%) | **23.34 (138%)** | **+9.6%** | 17.59 (134%) | **+32.7%** |
| IPv6 relay `tcp_U_4` 4s U (Gbps) | 17.91 (116%) | **22.22 (132%)** | **+24.1%** | 17.55 (131%) | **+26.6%** |
| IPv4 relay `tcp_D_4` 4s D (Gbps) | 16.08 (97%) | **17.25 (115%)** | **+7.3%** | 15.46 (112%) | **+11.6%** |
| IPv6 relay `tcp_D_4` 4s D (Gbps) | 17.76 (101%) | **17.12 (105%)** | -3.6% | 15.78 (122%) | **+8.5%** |
