### Windows Wintun TUN Performance (`honk-box` vs `sing-box` Go stack, MTU 9000)

| Engine | 1-Stream DL (MB/s) | 4-Stream DL (MB/s) | 1-Stream UL (MB/s) | RTT p50 / p99 (ms) | Peak Working Set (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **honk-box (honk-netstack)** | 820.97 | 673.63 | 1826.27 | 0.169 / 0.402 | 31.94 |
| **sing-box (Go stack)** | 1083.48 | 943.56 | 1101.22 | 0.155 / 0.271 | 70.91 |
| **sing-box (gVisor)** | 983.38 | 1049.57 | 1204.86 | 0.153 / 0.222 | 73.15 |

**Delta (`honk` vs `sing-box` Go stack)**: 1s DL `-24.2%` | 4s DL `-28.6%` | 1s UL `+65.8%` | RTT p50 `+9.0%` | PeakMem `-55.0%`
