# honk vs sing-box Stress Benchmark Archive

Archived GitHub Actions `stress-compare.yml` benchmark runs (`summary.md`, `stress-report.json`, `timeseries.csv`, `charts/overview.png`) using `shoes` as the upstream proxy server.

| Run ID | Date (UTC+8) | Upstream | Kernel | Binary | Direct 1s/8s (Gbps) | Direct KA (RPS) | VLESS+TLS 1s/8s | SS AEAD 1s/8s | Snell v6 1s/8s | Direct HWM (MiB) | Report |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `48712480592` | `2026-12-11 12:43` | `shoes` | `7.0.0-1018-aws` | 30.38 MiB | 52.41 / 125.67 | 218503 | 13.17 / 22.98 | 16.56 / 26.18 | 13.13 / 21.50 | 46.1 | [summary](runs/48712480592/summary.md) |
| `48702289232` | `2026-12-11 11:19` | `shoes` | `7.0.0-1018-aws` | 30.38 MiB | 50.68 / 119.29 | 215270 | 9.92 / 18.09 | 12.31 / 19.63 | 12.64 / 18.29 | 42.4 | [summary](runs/48702289232/summary.md) |
| `48698415872` | `2026-12-11 10:51` | `shoes` | `7.0.0-1018-aws` | 30.38 MiB | 50.07 / 120.76 | 211829 | 10.11 / 18.72 | 12.16 / 19.66 | 12.41 / 17.57 | 47.9 | [summary](runs/48698415872/summary.md) |
| `48694594962` | `2026-12-11 10:22` | `shoes` | `7.0.0-1018-aws` | 30.38 MiB | 50.96 / 121.24 | 214185 | 9.83 / 17.75 | 12.00 / 20.07 | 11.64 / 17.24 | 42.2 | [summary](runs/48694594962/summary.md) |
| `48687797015` | `2026-12-11 09:09` | `shoes` | `7.0.0-1018-aws` | 30.37 MiB | 49.95 / 122.08 | 216225 | 9.79 / 18.10 | 12.20 / 21.44 | 12.51 / 18.05 | 43.9 | [summary](runs/48687797015/summary.md) |
| `48318012617` | `2026-12-09 22:19` | `shoes` | `7.0.0-1018-aws` | 30.28 MiB | 50.05 / 122.00 | 218595 | 10.46 / 21.10 | 15.44 / 25.83 | 13.20 / 22.09 | 44.0 | [summary](runs/48318012617/summary.md) |
| `48310070245` | `2026-12-09` | `shoes` | `7.0.0-1018-aws` | 27.44 MiB | 51.77 / 123.66 | 213626 | 11.15 / 20.30 | 15.14 / 22.74 | 8.34 / 15.81 | 42.4 | [summary](runs/48310070245/summary.md) |
| `48297468125` | `2026-12-09` | `shoes` | `7.0.0-1018-aws` | 30.53 MiB | 53.00 / 126.12 | 220718 | 10.91 / 22.94 | 14.22 / 27.83 | 13.66 / 22.84 | 44.7 | [summary](runs/48297468125/summary.md) |
| `48279116714` | `2026-12-09` | `shoes` | `7.0.0-1018-aws` | 30.53 MiB | 51.87 / 126.40 | 218030 | 15.71 / 24.61 | 14.50 / 27.12 | 12.94 / 23.26 | 44.6 | [summary](runs/48279116714/summary.md) |
| `48272597076` | `2026-12-09` | `shoes` | `7.0.0-1018-aws` | 30.53 MiB | 50.77 / 123.08 | 213878 | 9.07 / 17.16 | 12.11 / 19.60 | 12.37 / 17.76 | 45.0 | [summary](runs/48272597076/summary.md) |
<!-- BENCH_SHOES_END -->

<details>
<summary>Legacy runs with <code>sing-box</code> upstream (18 runs, hidden)</summary>

| Run ID | Date (UTC+8) | Upstream | Kernel | Binary | Direct 1s/8s (Gbps) | Direct KA (RPS) | VLESS+TLS 1s/8s | SS AEAD 1s/8s | Snell v6 1s/8s | Direct HWM (MiB) | Report |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `48683550714` | `2026-12-11 08:39` | `sing-box` | `7.0.0-1018-aws` | 30.37 MiB | - / 120.75 | 214175 | - / 19.90 | - / 18.34 | - / 14.83 | 44.2 | [summary](runs/48683550714/summary.md) |
| `48267014940` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.53 MiB | 51.31 / 122.36 | 217290 | 11.13 / 19.46 | 10.69 / 19.29 | 8.80 / 15.32 | 44.5 | [summary](runs/48267014940/summary.md) |
| `48257098431` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.53 MiB | 52.06 / 124.23 | 217687 | 12.28 / 19.56 | 11.03 / 19.78 | 8.68 / 15.48 | 44.6 | [summary](runs/48257098431/summary.md) |
| `48250124599` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.54 MiB | 52.46 / 126.40 | 219581 | 12.52 / 18.30 | 10.92 / 20.38 | 8.72 / 15.38 | 43.4 | [summary](runs/48250124599/summary.md) |
| `48244212269` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.52 MiB | 51.98 / 122.92 | 219661 | 12.04 / 18.62 | 11.09 / 20.68 | 8.60 / 16.01 | 44.3 | [summary](runs/48244212269/summary.md) |
| `48236626979` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.51 MiB | 50.16 / 120.88 | 212799 | 11.34 / 18.77 | 10.94 / 19.55 | 8.84 / 15.22 | 44.2 | [summary](runs/48236626979/summary.md) |
| `48230037589` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.45 MiB | 51.89 / 124.30 | 218161 | 11.71 / 19.25 | 11.23 / 19.06 | 8.41 / 14.82 | 42.6 | [summary](runs/48230037589/summary.md) |
| `48226297910` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.45 MiB | 51.83 / 124.72 | 220999 | 11.66 / 19.14 | 10.94 / 19.89 | 8.74 / 15.14 | 43.4 | [summary](runs/48226297910/summary.md) |
| `48223074640` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.45 MiB | 49.96 / 124.09 | 214896 | 11.52 / 19.12 | 11.22 / 19.50 | 8.71 / 14.83 | 44.5 | [summary](runs/48223074640/summary.md) |
| `48216315051` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.45 MiB | 51.07 / 120.44 | 218670 | 12.68 / 20.51 | 11.12 / 20.98 | 9.04 / 16.30 | 43.9 | [summary](runs/48216315051/summary.md) |
| `48164512031` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.41 MiB | 52.73 / 127.41 | 214123 | 12.56 / 20.04 | 10.97 / 19.79 | 8.64 / 15.97 | 44.5 | [summary](runs/48164512031/summary.md) |
| `48088648724` | `<= 2026-12-09` | `sing-box` | `7.0.0-1020-azure` | 30.41 MiB | 25.69 / 63.88 | 70409 | 4.03 / 9.53 | 3.67 / 9.09 | 2.92 / 6.91 | 42.7 | [summary](runs/48088648724/summary.md) |
| `47952781307` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 30.27 MiB | 52.08 / 122.44 | 220324 | 12.34 / 19.14 | 10.79 / 19.80 | 8.73 / 15.37 | 45.2 | [summary](runs/47952781307/summary.md) |
| `47948430421` | `<= 2026-12-09` | `sing-box` | `7.0.0-1020-azure` | 33.93 MiB | 42.52 / 108.38 | 138336 | 7.98 / 17.59 | 6.99 / 16.86 | 5.26 / 12.87 | 44.8 | [summary](runs/47948430421/summary.md) |
| `47940440170` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 29.82 MiB | 50.56 / 124.75 | 213832 | 12.60 / 19.31 | 10.94 / 19.64 | 8.65 / 15.32 | 43.8 | [summary](runs/47940440170/summary.md) |
| `47931987481` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 29.79 MiB | 52.34 / 125.74 | 220423 | 12.13 / 20.30 | 10.88 / 19.20 | 8.56 / 15.21 | 44.8 | [summary](runs/47931987481/summary.md) |
| `47923391311` | `<= 2026-12-09` | `sing-box` | `7.0.0-1018-aws` | 29.79 MiB | 50.71 / 123.67 | 217668 | 12.09 / 20.87 | 10.84 / 20.58 | 8.69 / 15.76 | 43.5 | [summary](runs/47923391311/summary.md) |
| `47845111369` | `<= 2026-12-09` | `sing-box` | `7.0.0-1020-azure` | 29.79 MiB | 25.49 / 90.13 | 106376 | 5.83 / 13.42 | 5.14 / 12.48 | 4.05 / 9.37 | 44.3 | [summary](runs/47845111369/summary.md) |

</details>

## Android Real-Device Benchmarks

Reproducible on-device benchmark toolkit (pure `unshare -n`, prebuilt static arm64 probes + Go source): [`tools/android-bench/`](tools/android-bench/README.md).

<!-- ANDROID_BENCH_LATEST_CHART_START -->
![Latest Android real-device benchmark (tb324zc-sm8850-20261211-opt)](runs/tb324zc-sm8850-20261211-opt/chart.png)
<!-- ANDROID_BENCH_LATEST_CHART_END -->

| Run | Date (UTC+8) | Device / Kernel | Upstream | Modes (8 rounds) | PSS (honk vs sb) | VLESS+TLS 1s/4s (Gbps) | Snell v6 1s/4s (Gbps) | UDP 40k up loss | Report |
|---|---|---|---|---|---:|---:|---:|---:|---|
| `tb324zc-sm8850-20261211-opt` | `2026-12-11 14:25` | `TB324ZC` (`SM8850` / `canoe`, `6.12.38-android16`) | `shoes v0.4.9` | **7** (`main` + `udp`, `809394d` vs `8fcca75`) | 22.7–24.4 vs 55.5–56.8 MiB | 12.64 / 21.17 vs 7.78 / 19.17 | 8.73 / 19.27 vs 6.07 / 13.57 | 0.0–0.4% vs 51.5–59.6% | [summary](runs/tb324zc-sm8850-20261211-opt/summary.md) |
| `tb324zc-sm8850-20261211` | `2026-12-11 12:35` | `TB324ZC` (`SM8850` / `canoe`, `6.12.38-android16`) | `shoes v0.4.8` | 6 (`main` + `udp`, `ec53a861`) | 22.6–24.6 vs 56.0–56.4 MiB | 12.27 / 22.67 vs 7.84 / 17.14 | 8.45 / 18.12 vs 6.06 / 13.31 | 3.0–4.6% vs 59.5–63.0% | [summary](runs/tb324zc-sm8850-20261211/summary.md) |
| `tb324zc-sm8850-20261210-opt2` | `2026-12-10 11:36` | `TB324ZC` (`SM8850` / `canoe`, `6.12.38-android16`) | `shoes v0.4.7` | 3 `honk_*` (`main`, `e2e57d64`) | 22.5–24.3 MiB | 11.99 / 18.66 (`honk` VLESS) | 8.55 / 11.16 (`honk` Snell) | `udp_sendto` SS -14.5%, `dns_tcp_new` v6 -5~7% | [summary](runs/tb324zc-sm8850-20261210-opt2/summary.md) |
| `tb324zc-sm8850-20261210-opt1` | `2026-12-10 11:07` | `TB324ZC` (`SM8850` / `canoe`, `6.12.38-android16`) | `shoes v0.4.7` | 3 `honk_*` (`main`, `117cd9b2`) | 22.5–24.3 MiB | 11.88 / 19.86 (`honk` VLESS) | 9.06 / 10.46 (`honk` Snell) | `dns_tcp_new` -5~6% | [summary](runs/tb324zc-sm8850-20261210-opt1/summary.md) |
| `tb324zc-sm8850-20261210` | `2026-12-10 10:30` | `TB324ZC` (`SM8850` / `canoe`, `6.12.38-android16`) | `shoes v0.4.7` | 6 (`main` + `udp`) | 22.9–24.3 vs 56.1–56.6 MiB | 12.70 / 21.27 vs 8.53 / 18.80 | 8.71 / 19.44 vs 6.15 / 13.13 | 3.6–3.9% vs 54.3–56.4% | [summary](runs/tb324zc-sm8850-20261210/summary.md) |
