# Tailscale 設定參考

`tailscale { ... }` 以 dae 語法設定純 Rust、零 TUN 的 Tailscale 與 Headscale 用戶端執行個體。每個執行個體完全在 honk 使用者空間執行（`honk-tailscale`：`ts2021` Noise over HTTP/2 控制面、DERP 中繼、STUN/Disco 打洞、`gotatun` WireGuard 與 safe-Rust 分片使用者空間協定堆疊），不建立核心 `tailscale0` TUN 介面，也不修改主機路由表。

## 範例

```dae
tailscale {
    ts-home {
        control_url: 'https://controlplane.tailscale.com'
        auth_key: 'tskey-auth-...'
        hostname: 'honk-router'
        ephemeral: false
        accept_routes: true
        exit_node: 'exit-jp'
        advertise_exit_node: false
        advertise_routes: ''
        detour: 'direct'
    }
}

dns {
    upstream {
        alidns: 'udp://223.5.5.5:53'
        ts_dns: 'tailscale://ts-home'
    }
    routing {
        request {
            qname(suffix: example-tailnet.ts.net) -> ts_dns
            fallback: alidns
        }
    }
}

routing {
    ip(100.64.0.0/10, fd7a:115c:a1e0::/48) -> ts-home
    domain(suffix: example-tailnet.ts.net) -> ts-home
}
```

## 欄位

| 鍵 | 預設值 | 意義 |
| --- | --- | --- |
| `control_url` | `'https://controlplane.tailscale.com'` | 協調伺服器網址（`http://` 或 `https://`）；自架 Headscale 時填寫服務端 URL。 |
| `auth_key` | `omitted`（無） | 預先驗證金鑰（`tskey-auth-...`）。未設定時若尚未授權，honk 會非阻塞啟動並透過警告日誌輸出互動登入 `AuthURL`。 |
| `hostname` | `omitted`（`<主機名>-<執行個體名>`） | 向協調伺服器註冊的節點主機名稱。 |
| `ephemeral` | `false` | 為 `true` 時每次啟動僅在記憶體中產生暫時金鑰（不寫入 `honk.db` 的 `tailscale_state`），並註冊為暫時節點。 |
| `accept_routes` | `false` | 是否將對端通告的非預設子網路路由納入執行個體的 `AllowedIPs`。 |
| `exit_node` | `omitted`（無） | 可選 Exit Node 對端識別（節點 IP、MagicDNS 網域或短主機名稱）。僅放行所選節點的預設路由（`0.0.0.0/0`、`::/0`），其餘節點預設路由一律拒絕。 |
| `advertise_exit_node` | `false` | 向 tailnet 對端通告預設出口路由（`0.0.0.0/0`、`::/0`）並啟用附帶 `bypass_mark()` 的使用者空間入站出口轉發。 |
| `advertise_routes` | `omitted`（空） | 逗號分隔的子網路 CIDR 清單，透過 `Hostinfo.RoutableIPs` 通告給對端並允許對應的使用者空間入站子網路轉發。 |
| `detour` | `omitted`（`direct`） | 可選出站標籤（`direct`、某個 `node` 或 `group`），用於透過代理鏈建立 TS2021 控制面與 DERP TCP 連線；非直連時會自動停用直連 UDP STUN/Disco 以防繞過代理。 |

`tailscale { ... }` 中的所有欄位在設定重載（`SIGHUP` 或 Native API）時皆為 **restart-required**；僅調整 `routing`、`group` 或 `dns.routing` 時，執行中的 Tailscale 引擎、WireGuard 工作階段與 `honk.db` 持久化金鑰維持不變。

## 出站與 Fail-Closed 語意

- 每個 `tailscale` 區塊會依 `<name>` 合成保留內建出站（例如 `ts-home`）。
- `<name>` 不得與 `node`、`group`、`direct`、`block` 或其他 `tailscale` 執行個體重複。
- 路由規則（`... -> ts-home`）與明確群組過濾（`filter: name('ts-home')`）可直接引用；未過濾或萬用字元群組不會意外納入 Tailscale 執行個體。
- **Fail-Closed 啟動**：控制面驗證與對等清單非同步取得，不阻塞其餘普通代理流量；在收到 `SelfNode` 與節點 `MapResponse` 前，所有指向 `ts-home` 的撥號與健康檢查一律嚴格失敗（fail closed）。控制面連線中斷不會停用 tailnet：重新連線期間已建立的節點仍可使用，只有控制面拒絕本節點註冊時撥號才會重新嚴格失敗。
- **Socket 標記隔離**：TS2021、DERP、STUN 與 WireGuard 傳輸 socket 均攜帶 honk 的 `bypass_mark()`（`global.so_mark_from_dae`），避免 eBPF 二次擷取造成迴圈。
- **身分持久化**：非暫時執行個體的 Machine/Node/Disco X25519 金鑰儲存於 `<data_dir>/state/honk.db`（`tailscale_state` 資料表）。
- **狀態查詢**：啟用 `native-api` 時，可透過 `GET /api/v1/x-honk/tailscale` 檢視執行個體就緒狀態、待授權 `AuthURL`、本機尾網 IP、STUN 觀測端點與節點 DERP/直連路徑。

## MagicDNS

於 `dns.upstream` 中使用 [`tailscale://<name>`](./dns.md#uri-scheme-與預設值)，並在 `dns.routing.request` 中比對本 tailnet 的 MagicDNS 尾碼（例如 `example-tailnet.ts.net`）或短主機名稱。此上游解析本節點及其對端，只對自身尾碼下的未知名稱回傳 NXDOMAIN；其他名稱（包括其他 tailnet 的 `*.ts.net` 與公開的 Funnel 主機）回傳 SERVFAIL，因此不要把整個 `ts.net` 路由給它。MagicDNS 直接查詢記憶體控制面映射（不改動系統 `/etc/resolv.conf`），並將解析出的 `100.64.0.0/10` / `fd7a:115c:a1e0::/48` 位址自動寫入 eBPF `DomainRouting` 投影以支援網域分流。

## 目前範圍與非目標

- 刻意不建立主機 `tailscale0` TUN 介面，也不接管主機系統 DNS；出站 `exit_node` 與入站 `advertise_exit_node` / `advertise_routes` 均以 `bypass_mark()` 完全於使用者空間轉發。
