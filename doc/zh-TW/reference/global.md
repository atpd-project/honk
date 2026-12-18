# 全域設定參考

舊的頂層 `global` 物件和扁平 `vpn_*` 欄位已移除。行程層級設定現在位於與目前 `honk-config` schema 對應的三個 JSON 區段中：

- **`log`**（`LogConfig`）— 日誌級別、輸出檔案、時間戳記和 RFC 5424 DNS syslog 稽核。
- **`inbounds[type="ebpf"]`**（`EbpfInboundConfig`）— Linux 核心 eBPF 閘道設定：介面、透明監聽連接埠/mark、NFQUEUE 暫存、撥號模式以及巢狀的 `vpn_server_bypass`。
- **`experimental.runtime`**（`ExperimentalRuntimeConfig`）— 跨平台執行階段調校：`data_dir`、訂閱持久化、健康檢查目標/間隔、逾時、預熱數量、撥號預算、關閉寬限和全域 TLS 分片。見 [experimental 參考](./experimental.md#runtime)。

舊 `.dae` DSL 解析器已移除；設定使用 JSON（見[設定指南](../configuration.md)）。

## 範例

```json
{
  "log": {
    "level": "info",
    "output": "honk.log",
    "timestamp": true
  },
  "inbounds": [
    {
      "type": "ebpf",
      "tag": "ebpf-in",
      "lan_interface": ["br0"],
      "wan_interface": ["auto"],
      "tproxy_port": 12345,
      "routing_mark": 0,
      "auto_config_kernel_parameter": true,
      "nfqueue_enable": true,
      "dial_mode": "domain++"
    }
  ],
  "experimental": {
    "runtime": {
      "data_dir": "/var/lib/honk",
      "udp_check_dns": ["dns.google:53", "8.8.8.8", "2001:4860:4860::8888"],
      "check_interval_secs": 30,
      "check_tolerance_ms": 50,
      "preconnect_node_count": 0
    }
  }
}
```

## `log` 欄位

| 鍵 | 預設值 | 含義 |
| --- | --- | --- |
| `disabled` | `false` | 完全停用日誌（等價於 `level: "off"`）。 |
| `level` | `"info"` | 使用 `RUST_LOG` 語法的啟動日誌過濾器。`RUST_LOG` 環境變數和 `--debug` 優先順序更高。 |
| `output` | `""` | 追加寫入的日誌檔案路徑。相對路徑解析在 `experimental.runtime.data_dir` 下。 |
| `timestamp` | `true` | 在日誌行中包含時間戳記。 |
| `syslog_addr` | `""` | TCP syslog 目的位址（`ip:port`）。啟用 `syslog_dns_enabled` 時必填。 |
| `syslog_dns_enabled` | `false` | 透過 RFC 5424 syslog 啟用用戶端 DNS 稽核（需要 `dns-syslog` feature；見 [DNS 稽核](../design/dns-syslog.md)）。 |
| `syslog_cee_enabled` | `false` | 在 syslog JSON 本文前加 `@cee: `。 |
| `syslog_hostname` | `""` | RFC 5424 發送方主機名稱（為空時啟動時讀取一次系統主機名稱）。 |
| `syslog_app_name` | `"honk"` | RFC 5424 APP-NAME（`1–48` 個不含空白的可列印 ASCII 位元組）。 |

## `inbounds[type="ebpf"]` 欄位

| 鍵 | 預設值 | 含義 |
| --- | --- | --- |
| `tag` | `"ebpf-in"` | 入站監聽器標籤。 |
| `tproxy_port` | `12345` | `daens` 中的 TCP/UDP 透明監聽連接埠。修改需要重新啟動。 |
| `tproxy_mark` | `134217728`（`0x08000000`） | 與已編譯 eBPF 資料路徑共用的固定 fwmark。 |
| `routing_mark` | `0`（生效值 `0x100`） | honk 發起的 socket 使用的行程層級 `SO_MARK` 與精確資料路徑繞過標記；見 [socket mark](#socket-mark)。 |
| `disable_waiting_network` | `false` | 相容標記；未解析的 `auto` 介面保持待定，不阻塞啟動。 |
| `lan_interface` | `[]` | 掛接 TC hook 攔截轉送流量的 LAN 介面；見[網卡語義](#網卡語義)。 |
| `wan_interface` | `[]` | 掛接 TC hook 攔截本機發起 TCP/UDP 的 WAN 介面；見[網卡語義](#網卡語義)。 |
| `auto_config_kernel_parameter` | `false` | Linux 上的盡力而為 sysctl 設定開關（Android 上忽略）。 |
| `nfqueue_enable` | Linux: `true`; Android: `false` | 有歧義 LAN 轉送 UDP 的首包保留 NFQUEUE 320 暫存。需要真實 eBPF 且修改需重新啟動。 |
| `dial_mode` | `"domain"` | 目的網域發現模式：`ip`、`domain`、`domain+` 或 `domain++`；見[撥號模式](#撥號模式)。 |
| `vpn_server_bypass` | 省略（停用） | 外部 VPN 伺服器繞過物件；見 [VPN 伺服器端直連繞過](#vpn-伺服器端直連繞過)。 |

## VPN 伺服器端直連繞過

替代已移除的扁平欄位 `vpn_server_ip`、`vpn_server_port`、`vpn_server_l4proto` 和 `vpn_interface_address`：

```json
{
  "inbounds": [
    {
      "type": "ebpf",
      "tag": "ebpf-in",
      "wan_interface": ["wlan0"],
      "vpn_server_bypass": {
        "enabled": true,
        "network": ["udp"],
        "ip_cidr": ["203.0.113.0/24"],
        "port": [500, 4500],
        "port_range": [],
        "vpn_interface_address": ["10.8.0.0/16"]
      }
    }
  ]
}
```

當 `enabled` 為 `true` 時，必填 `wan_interface`、`ip_cidr`（禁止 `/0`，最多 4096 項）以及至少一個 `port` 或 `port_range`（不能包含連接埠 `53`）。`network` 接受 `"tcp"` 和 `"udp"`（為空表示兩者）。修改任意欄位都需要重新啟動。

## `experimental.runtime` 欄位

跨平台執行階段調校位於 `experimental.runtime`；完整欄位表見 [experimental 參考](./experimental.md#runtime)。

### `udp_check_dns`

`experimental.runtime.udp_check_dns` 設定 UDP 健康檢查和路由 UDP 復原使用的明確 DNS 目標（見[出口存活](./groups.md#出口存活)）。裸 IPv4/IPv6、`[IPv6]` 和主機名稱預設使用連接埠 `53`；明確連接埠必須是 `1..=65535` 範圍內的數字。省略時，一般節點與 CLI 探測使用 `["dns.google:53", "8.8.8.8", "2001:4860:4860::8888"]`，而路由 UDP 復原要求明確設定清單。

## 資料目錄與資源路徑

`experimental.runtime.data_dir`（Linux 預設 `"/var/lib/honk"`，Android 預設 `"/data/adb/honk"`）是產生的狀態（`<data_dir>/state/honk.db`）和相對執行階段資源的行程層級根目錄。相對可寫產物和依賴依序檢查 `<data_dir>/<path>`、`/var/share/honk/<path>`，然後是舊的設定/工作目錄。Geo 資源（`geosite.dat`、`geoip.dat`）依序搜尋 `$DAE_LOCATION_ASSET`、`<data_dir>`、`/var/share/honk`、工作目錄、honk share 目錄和 dae share 目錄。

## socket mark

`inbounds[type="ebpf"].routing_mark` 設為 `0`（或省略）時，保留歷史生效標記 `0x100`。非零值會替換 `0x100`，而不是與之按位或。驗證會拒絕保留位 `0xc8000000`（含 TPROXY 位 `0x08000000`）。該值是行程層級的，修改需要重新啟動。direct 規則的 mark 會覆蓋該 direct 流的全域標記，見[策略路由 mark](./routing.md#策略路由-mark)。

## 關閉

設定 `experimental.runtime.shutdown_wait_connections: true` 後，一般關閉時會給已接受的連線最多五秒完成處理，然後再關閉並 join 剩餘連線。它不會改變 reload 退役語義、銷毀順序（[啟動與關閉](../design/control-plane.md#啟動與關閉)）或原生 API 獨立的 HTTP 寬限期。

## reload 健康檢查與 TLS 模式

honk 在啟動時擷取 `check_interval_secs`、首個 `tcp_check_url`、`tcp_check_http_method`（啟用 HTTP 探測時）以及一般節點探測實際生效的 `udp_check_dns` 目標。SIGHUP reload 若改動其中任一生效值會被拒絕並保持目前設定。`check_tolerance_ms` 在 reload 時更新 URLTest 容差。

## 網卡語義

- 空 `lan_interface` 依字面處理：不安裝 LAN TC hook，也不會用 `lo` 替代。
- `auto` 解析為主路由表中最低 metric 的 IPv4 預設路由介面（Android 上透過 IPv4 策略規則）。未解析的 `auto` 項保持待定，不會導致啟動失敗。
- 鏈路類型訊框格式選擇 `_l2`（Ethernet/bridge/bond/vlan/veth 等）或 `_l3`（`ARPHRD_NONE`、PPP、RAWIP、IPIP、IP6TNL、SIT、點對點 GRE）。`lo`、`vcan`、InfiniBand、`dae0`/`dae0peer` 和 VRF master 會被拒絕；拒絕不會導致啟動失敗，而是透過 `interface_binding` [降級](../reference/api.md#原生-api)回報。
- `IfaceWatcher` 協調鏈路、位址、路由和策略規則變化（外加 60 秒兜底 tick）。見[介面協調](../design/datapath.md#介面協調)。

## 撥號模式

| 模式 | 嗅探 | 網域驗證 | 路由與撥號行為 |
| --- | --- | --- | --- |
| `ip` | 否 | 不適用 | 保持原始目的 IP；不嗅探也不重新執行路由。 |
| `domain` | 是 | 按目的 IP 驗證 | 用驗證過的名稱重新執行路由；代理出站可按驗證過的名稱撥號。 |
| `domain+` | 是 | 否 | 保持初始 IP 規則決策；代理出站使用嗅探到的網域作為目標。 |
| `domain++` | 是 | 否 | 根據嗅探到的 SNI/Host 重新求值非保留路由決策。 |

## 相關文件

- [設定指南](../configuration.md)
- [Experimental 參考](./experimental.md)
- [DNS 參考](./dns.md)
- [路由參考](./routing.md)
- [NFQUEUE 設計](../design/nfqueue.md)
