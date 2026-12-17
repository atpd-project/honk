# 路由參考

JSON 設定頂層的 `route` 物件定義有序流量規則（`route.rules[]`）和回退出口（`route.final`）。每條規則帶 matcher 欄位、`outbound` 目標，以及可選的 `"must": true`。

經範例設定核實的 matcher 欄位有 `process_name`、`network`、`port`、`geoip`、`geosite`、`domain_suffix`、`domain_keyword`、`source_ip_cidr`、`dscp`、`outbound` 和 `must`。下文其餘條件種類（`domain`、`domain_regex`、`ip`、`source_port`、`mac`、`ip_version`、`clash_mode`，以及用 `not` 表示的取反）保留內部模型（`RoutingCondition`）的欄位名；其確切 JSON 拼寫尚未對照 schema 核實。

## 完整範例

```json
{
  "route": {
    "rules": [
      { "domain_suffix": ["doubleclick.net"], "outbound": "block" },
      { "process_name": ["NetworkManager", "systemd-resolved"], "network": ["udp"],
        "port": ["53"], "outbound": "direct", "must": true },
      { "geoip": ["private"], "outbound": "direct", "must": true },
      { "source_ip_cidr": ["10.10.10.24/32", "10.10.10.25/32"],
        "not": { "port": ["53"] }, "outbound": "direct", "must": true },
      { "mac": ["aa:bb:cc:dd:ee:ff"], "ip_version": [4], "outbound": "direct" },
      { "domain": ["api.example.com"], "domain_suffix": ["example.org"],
        "domain_keyword": ["tracker"], "domain_regex": ["^bad[0-9]+\\.example$"],
        "geosite": ["category-games@cn"], "outbound": "proxy" },
      { "geoip": ["cn"], "ip": ["203.0.113.0/24"], "source_port": ["1024-65535"],
        "dscp": ["46"], "outbound": "hk" },
      { "network": ["tcp"], "port": ["80", "443", "8080-8090"], "outbound": "proxy" },
      { "not": { "geosite": ["category-ads-all"], "geoip": ["cn"] },
        "outbound": "resilient" }
    ],
    "final": "resilient"
  }
}
```

這裡 `proxy`、`hk` 和 `resilient` 都是群組 tag（見[群組參考](./groups.md)）。範圍過寬的私網規則帶 `"must": true` 也繞過 LAN 私網 DNS；需保留接管時明確加上取反的 53 埠條件。

## 規則欄位

| JSON 欄位 | 引數 | 內部 `RoutingCondition` 欄位 |
| --- | --- | --- |
| [`domain_suffix`](#domain)、`domain_keyword`、`domain`、`domain_regex`、`geosite` | 按字尾、子串、整名 glob、正規表示式或 geosite 類別匹配流量網域。 | `domain_suffix`, `domain_keyword`, `domain`, `domain_regex`, `geosite` |
| `geoip`、[`ip`](#ip-與-geoip) | 按 GeoIP 程式碼，或按 IP 位址/CIDR 匹配目的位址。 | `geo_ip`, `ip` |
| `source_ip_cidr` | 匹配源 IP 位址或 CIDR，解析方式同 [`ip`](#ip-與-geoip)。 | `source_ip` |
| `port` | 匹配目的埠，或 `0` 到 `65535` 的閉區間 `\"start-end\"`，且 `start <= end`。範例設定中取值為字串。 | `port` |
| `source_port` | 匹配源埠，或 `0` 到 `65535` 的閉區間 `\"start-end\"`，且 `start <= end`。 | `source_port` |
| `network` | 匹配 `\"tcp\"` 或 `\"udp\"`。 | `protocol` |
| [`process_name`](#process_name) | 把子串模式按 15 位元組正規化後，匹配 `argv[0]` 裡執行檔的 basename。 | `process_name` |
| `mac` | 匹配源 MAC 位址，寫作 `aa:bb:cc:dd:ee:ff`、`aa-bb-cc-dd-ee-ff`、`aabb.ccdd.eeff` 或 `aabbccddeeff`，不區分大小寫。 | `mac` |
| `ip_version` | 匹配 `4` 或 `6`。 | `ip_version` |
| `dscp` | 匹配 DSCP 值（範例設定中為字串形式）；封包的取值為 `0` 到 `63`。 | `dscp` |
| [`clash_mode`](#clash_mode) | 按名稱匹配目前的 Clash 模式。 | `clash_mode` |

每個正向欄位在內部模型的 `RoutingCondition.not` 下都有對應列表，取反條件進入該列表；本文寫作 `not` 物件。同一欄位中的多個值互為備選；一條規則裡不同欄位都必須匹配。

### domain

網域欄位匹配流量網域：`domain_suffix` 表示原始字尾，`domain_keyword` 表示子串，`domain` 表示支援 `*` 和 `?` 的整名 glob，`domain_regex` 表示 Rust 正規表示式，`geosite` 表示 geosite 程式碼。

一條規則裡的各網域欄位共享一個條件，因此同時寫 `"geosite": ["netflix"]` 和 `"domain_suffix": ["imgur.com"]` 的規則命中任一即可。

`domain`、`domain_suffix` 和 `domain_keyword` 區分大小寫。`domain` 匹配整個名稱：`*` 匹配任意字元序列，`?` 匹配一個字元，其他字元都按字面處理。`domain_suffix` 依原始文字比較字尾，因此 `"example.com"` 也會匹配 `notexample.com`。要按標籤邊界匹配網域本身及其子網域，使用 `"domain_regex": ["(^|\\.)example\\.com$"]`。geosite 條目不區分大小寫，並按標籤邊界匹配字尾。

`domain_regex` 使用 [Rust regex 語法](https://docs.rs/regex/latest/regex/#syntax)，不是 glob 語法。無效模式會使 honk 建構路由器時失敗。空字尾值會保留：`"domain_suffix": [""]` 匹配所有網域，與省略該欄位不同。

取反按欄位經內部模型的 `not` 列表表達，本文寫作裝有相同欄位名的 `not` 物件。

```json
{
  "route": {
    "rules": [
      { "domain": ["*.example.com"], "outbound": "proxy" },
      { "domain_regex": ["(^|\\.)example\\.com$"], "outbound": "proxy" },
      { "domain_suffix": ["example.com"], "outbound": "proxy" },
      { "not": { "geosite": ["cn"] }, "outbound": "proxy" }
    ],
    "final": "direct"
  }
}
```

上面的 glob 匹配子網域，但不匹配 `example.com` 本身；正規表示式同時匹配兩者。與原始 `domain_suffix` 寫 `example.com` 不同，兩者均不匹配 `notexample.com`。

### `ip` 與 `geoip`

`ip` 按 IPv4/IPv6 位址或 CIDR 匹配目的位址，`geoip` 按 `"cn"` 這類 GeoIP 程式碼匹配。兩者都不接受主機名稱。單個位址轉換為 `/32` 或 `/128`；CIDR 的主機位會被清零。`source_ip_cidr` 以同樣方式讀取源位址。

```json
{
  "route": {
    "rules": [
      { "geoip": ["cn"], "ip": ["203.0.113.0/24"], "outbound": "proxy" }
    ]
  }
}
```

### `process_name`

`process_name` 把子串模式按 15 位元組正規化，再匹配 `argv[0]` 裡執行檔的 basename。

執行時沒有 BTF 偏移，或沒有 verifier 允許的核心 argv 存取方式時，cgroup hook 同步改用呼叫執行緒的 `comm`。只匹配 honk 所在主機上的行程，不匹配 LAN 用戶端上的應用。

```json
{
  "route": {
    "rules": [
      { "process_name": ["NetworkManager", "systemd-resolved"], "network": ["udp"],
        "port": ["53"], "outbound": "direct", "must": true }
    ]
  }
}
```

### clash_mode

目前的 Clash 模式等於所列任一名稱時，`clash_mode` 匹配，與 sing-box 的 `clash_mode` 規則項一致。名稱為 `Rule`、`Global`、`Direct` 或 [`experimental.clash_api.mode_list`](./experimental.md#clash_apimode_list) 中的項目，按 ASCII 不區分大小寫比較；其他名稱驗證失敗，報 `unknown-clash-mode`。

```json
{
  "experimental": { "clash_api": { "mode_list": ["Google VPN"] } },
  "route": {
    "rules": [
      { "clash_mode": ["Google VPN"], "geoip": ["google"], "outbound": "direct" },
      { "not": { "clash_mode": ["Google VPN"] }, "geoip": ["google"],
        "outbound": "proxy" }
    ],
    "final": "proxy"
  }
}
```

eBPF 資料路徑和使用者空間判斷的是同一個模式：透過 Clash API 切換模式後，新連線立即生效，無需重新發布規則；已建立的連線保持原有決策。內建的 `Global` 和 `Direct` 覆寫仍在規則判斷之後生效，因此寫 `"clash_mode": ["Direct"], "outbound": "proxy"` 的規則仍然走直連，這一點與 sing-box 不同；自訂模式沒有覆寫。

## 規則結構

一條規則是 `route.rules[]` 中的一個物件：matcher 欄位、`outbound` 目標，以及可選的 `"must": true`（`direct` 還可帶策略路由 `mark`，見[策略路由 mark](#策略路由-mark)）。`route.final` 是沒有規則做出最終決定時使用的回退出口；省略時預設 `direct`。

- 規則按陣列順序求值；JSON 載入器按該順序分配內部模型的 `priority` 值 `0, 1, ...`。honk 不會自行插入本地介面路由規則。
- 同一欄位內列出的值互為備選。一條規則裡每個非空欄位都必須匹配。
- 取反按欄位經內部模型的 `not` 列表表達：規則僅在正向欄位匹配且所有取反欄位都未命中時匹配。
- 流量缺少網域、行程名、MAC 或 DSCP 中繼資料時，對應欄位算作未命中，取反形式反而會命中：尚未嗅探出網域的流量滿足取反的網域/geosite 條件，沒有行程名的流量滿足取反的 `process_name`。
- 未知的 matcher 欄位和不支援的條件均使設定驗證失敗，並產生帶位置的診斷；合取中不支援的條件不會被單獨丟棄。（本文開頭所列未核實欄位的確切 JSON 拼寫仍待對照 schema 確認。）
- 沒有 matcher 欄位的規則永不匹配；保底請用 `route.final`。
- `ip` 和 `source_ip_cidr` 中的無效位址、無效的 MAC 或 DSCP 值，以及不支援的 `network` 或 `ip_version` 值，都會被直接丟棄，不報錯。沒有剩下有效值的欄位不匹配任何流量，其取反形式則匹配滿足規則其餘條件的全部流量。
- 格式錯誤的埠以 `Invalid port` 失敗。核心路由策略編譯器會拒絕 `\"443-80\"` 這樣的反向區間。

```json
{
  "route": {
    "rules": [
      { "source_ip_cidr": ["10.10.10.24/32", "10.10.10.25/32"],
        "not": { "port": ["53"] }, "outbound": "direct", "must": true }
    ],
    "final": "proxy"
  }
}
```

## 出站目標與 must

| 目標 | 含義 |
| --- | --- |
| `direct` | 內建直連出站 |
| `block` | 內建阻斷出站 |
| 代理群組名 | 依該出站群組及其策略解析 |

`Config::validate` 拒絕裸節點名作出站目標。先把節點加入群組，例如用 `"filters": ["name('node')"]` 建一個群組，再引用群組名。群組與節點也不允許同名。每份設定最多可定義 250 個頂層使用者群組；更高的路由序號由 ABI 保留。

### must

規則設定 `"must": true` 時，命中的結果會立即結束規則搜尋，並跳過嗅探與後續的網域重路由，語義同 `no_sniff`。選中的 direct、block 或 group 動作照常執行，`must` 並不等於整體繞過 honk。Clash 的 `Global` 和 `Direct` 模式都無法覆蓋 must 結果或 `block`。`"must": true` 也不是歷史上那個先設定 must、再繼續掃描的內部 `MustRules` opcode。

### 埠 53 所有權

`mac` 規則命中且 `"outbound": "direct", "must": true` 時，可以讓該用戶端繞過透明 DNS；普通 `direct` 不行。LAN/WAN 的 TCP/UDP 目的埠 `53` 在完成既有入口與控制面排除後，會執行一次正常的有序流量策略，不單獨掃描 must 規則。LAN 埠 `53` 跳過本地 socket 探測，即使 dnsmasq 或 `dns.bind` 已監聽該目的位址也不例外。

| 流量策略結果 | DNS 所有權 |
| --- | --- |
| `direct` 且 `"must": true` | 跳過 DNS 控制器。LAN 流量及無 mark 的 WAN 流量使用 Linux 原生交付；非零 mark 的 WAN 結果由帶 mark 的直連 socket 重新執行策略路由查詢。 |
| `block` 且 `"must": true` | 丟棄封包。 |
| 群組且 `"must": true` | 透過該群組的原始傳輸（TCP relay 或 UDP `PacketTransport`）轉發。這條路徑跳過 `DnsController`、快取、hosts、請求/回應策略和路由投影。 |
| 任何不帶 `"must": true` 的結果，包括普通 `block` | 有效 DNS 查詢進入 `DnsController`。Clash 模式直連 offload 不會剝奪接管權限。 |

畸形的非 must UDP53 負載走通用 UDP 回退，不進入 `DnsController`。表中的控制器行只描述合法 DNS，並不表示埠 53 上的所有負載都是 DNS。路由後設資料的 admission 遵循[控制面的 TCP/UDP 區分](../design/control-plane.md#透明代理入口)。

LAN 本地 socket 優先接收封包這條規則，只適用於非 53 目的埠，並按傳輸分別判斷。通配繫結還要求完整 FIB 查詢結果為 `NOT_FWDED`，非 DNS 的 TCP 純 SYN 仍然跳過探測。繫結 `:53` 的 socket 不能先於上述策略結果。透明 LAN 與原生/loopback 交付的區別，見[DNS 所有權狀態機](../design/dns.md#dns-所有權狀態機)。

admission 與策略規模限制見 [LAN 單源新流預算](../design/datapath.md#單源新流限制)和[編譯策略容量](../design/routing.md#受限原生後端)。

## 嗅探

honk 只嗅探資料路徑交給控制面的流量；TC hook 留在 Linux 原生路徑上的流量不經過嗅探。

- TCP：最多讀取 4096 位元組，提取 TLS SNI 或 HTTP `Host`。讀到的位元組在中繼開始前寫入選中的出站，所以嗅探不消費應用資料。
- UDP：解密 QUIC v1/v2 的 Initial packet，提取 TLS ClientHello 的 SNI。

以下情況跳過嗅探：

- `dial_mode` 為 `ip`。
- 資料路徑的 handoff 已是最終的 `direct` 或 `block`。
- 命中的規則設定了 `"must": true`。
- 僅 TCP：同一目的位址和出站簽名連續三次失敗後進入 negative cache，十分鐘內不再嗅探。

嗅探到的名稱如何使用取決於 `dial_mode`，見[撥號模式](./global.md#撥號模式)；`domain` 模式下名稱要先通過 DNS reality check。`sniffing_timeout` 是相容欄位，控制面不讀取它。上限與逾時見[嗅探與流初始化](../design/control-plane.md#嗅探與流初始化)。

## 策略路由 mark

`direct` 規則可帶策略路由 mark（內部模型欄位 `mark`；其確切 JSON 拼寫尚未核實，本文寫作 `"mark": 512`，即 `0x200` 的十進位形式）。範圍為 `0..=0x3fffffff`；`0xc0000000` 位屬於資料路徑，不供使用者策略使用。超範圍或格式錯誤的 mark 拒絕設定；與全域 mark 設定不同，格式錯誤的直連 mark 不會靜默變為零。mark 只支援 `direct`，不支援代理目標和群組目標。

`mark` 可與同一規則上的 `"must": true` 組合，`route.final` 在內部模型中接受相同的帶 mark 直連形式。回退只在全部普通規則之後生效。

在 IPv4/IPv6 的 TCP 和 UDP 上，非零直連 mark 替換全域 socket mark 的策略有效位，**不與 `so_mark_from_dae` 或 `0x100` 按位元 OR**。原生直連、NFQUEUE 批准的直連以及使用者態直連 socket，會在低 30 位策略值之外額外保留 `CLASSIFIED_MARK`，這個位是 `0x40000000`。例如設定 `0x200` 時可觀測到 `0x40000200`，Linux 策略路由規則必須用遮罩排除保留位。mark 為 `0` 表示未指定：使用者態發起的直連 socket 使用全域 mark，原生直連不新增使用者 mark。代理 carrier、bootstrap 和 DNS 控制器上游使用全域值，不繼承被攔截流量規則的 mark。

例如，全域 socket mark 設為 `0x200`（512；見[全域參考](./global.md)）時，選擇兩個由使用者設定的 WAN 路由表：

```json
{
  "route": {
    "rules": [
      { "domain_suffix": ["example.net"], "outbound": "direct", "mark": 768 }
    ],
    "final": { "outbound": "direct", "mark": 512 }
  }
}
```

```sh
ip -4 rule add pref 10000 fwmark 0x200/0x3fffffff lookup 100
ip -6 rule add pref 10000 fwmark 0x200/0x3fffffff lookup 100
ip -4 rule add pref 10001 fwmark 0x300/0x3fffffff lookup 200
ip -6 rule add pref 10001 fwmark 0x300/0x3fffffff lookup 200
```

請為表 `100`、`200` 分別設定對應位址族的直連路由和預設路由，並處理各 WAN 的源位址、NAT 與防火牆權限；honk 不管理這些路由表。LAN 原生直連在 Linux 轉發路由查詢前設定 mark。主機/WAN 出站命中非零直連 mark 時，會經過使用者態直連轉發，由新 socket 觸發帶 mark 的路由查詢，不會保留用戶端的原始源 socket；這條路徑也適用於 must，包括原始埠 53 的流量。must 仍跳過 DNS 控制器。未指定 mark 的原生 `direct` 且 `"must": true` 保持既有的源位址保留路徑。修改全域 mark 需要重啟，流量規則可以 reload。編譯策略最多允許 256 個不同的非零帶 mark `direct` 值（帶 `"must": true`），包括帶 mark 的 must 回退。WAN 原始 UDP/53 封包攜帶一個 mark 表索引，該索引隨它的路由 generation 固定，不會借用其他封包 tuple handoff 的 mark。

## Geo 資源

`geoip` 和 `geosite` 條件使用 `geoip.dat` 與 `geosite.dat`。引擎按以下順序選擇第一個已存在的普通檔案：

| 優先順序 | 位置 |
| --- | --- |
| 1 | `$DAE_LOCATION_ASSET/<file>` |
| 2 | `<data_dir>/<file>` |
| 3 | `/var/share/honk/<file>`（`LEGACY_DATA_DIR`） |
| 4 | 行程工作目錄中的 `./<file>` |
| 5 | `/usr/local/share/honk/<file>` |
| 6 | `/usr/share/honk/<file>` |
| 7 | `/usr/local/share/dae/<file>` |
| 8 | `/usr/share/dae/<file>` |
| 9 | `/etc/dae/<file>` |

執行時資源解析規則見[全域參考](./global.md)。`"geoip": ["private"]` 使用內建 CIDR 集，不需要 `geoip.dat`。

`private` 不限於 RFC 1918 LAN 位址，還包括 CGNAT、loopback、連結本機、文件與多播等範圍：

| 位址族 | CIDR |
| --- | --- |
| IPv4 | `10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、`192.0.2.0/24`、`192.88.99.0/24`、`192.168.0.0/16`、`198.18.0.0/15`、`198.51.100.0/24`、`203.0.113.0/24`、`224.0.0.0/4`、`240.0.0.0/4`、`255.255.255.255/32` |
| IPv6 | `::1/128`、`fc00::/7`、`fe80::/10` |

找不到被引用的 Geo 資源時，引擎會記一條帶缺失檔名的 warning，並以空的 matcher 啟動。沒有規則引用的資源不會產生缺失檔案 warning。空的 Geo matcher 不匹配任何流量，因此取反的 `geosite` 或 `geoip` 條件會匹配滿足規則其餘條件的全部流量：資源缺失只會擴大取反規則的範圍，不會讓規則失效。

geosite 類目和 GeoIP 程式碼不區分大小寫。geosite 程式碼可以用 `category@attr` 選擇屬性，屬性 key 不區分大小寫。第一個 `@` 之後的全部內容都是選擇器，包括後續的 `@`。未知的 geosite 類目、未知的 GeoIP 程式碼，或不匹配任何條目的選擇器，都會記一條 warning 並按空 matcher 處理，對取反規則的影響同上。

## 顯式本地路由

honk 不會在啟動、reload 或介面變化時注入介面位址的 `direct` 且 `"must": true` 規則。也沒有隱藏的核心位址白名單可以替代，`route.rules` 順序保持由使用者編寫。介面位址仍用於拓撲檢測、ECS 重新整理和健康探測，但 honk 不會據此生成路由規則。要讓閘道器管理存取不隨代理健康狀態消失，請按所需順序在 `route.rules` 中自己寫一條直連規則，例如：

```json
{
  "route": {
    "rules": [
      { "ip": ["192.168.50.1", "fd00:50::1"], "not": { "port": ["53"] },
        "outbound": "direct", "must": true }
    ]
  }
}
```

這是一條可選的使用者規則，honk 不會自動插入。它把埠 `53` 留給透明 DNS 接管，除非另一條終局 must 結果接管了該埠。本地 socket 優先接收非 53 目的埠，這是入口歸屬判斷，並不意味著所有閘道器位址都強制直連；探測使用封包所在的當前網路命名空間。非 DNS 的 TCP 純 SYN 仍沿用現有探測策略，因此不加設定時，honk 不保證閘道器管理面始終可達。

使用真實 LAN 繫結時，honk 會按編譯後規則的實際順序檢查覆蓋情況。如果無法確認下列條件成立，它就發出 warning：設定中已觀測到的 LAN/WAN 網路卡位址，在 TCP 和 UDP 的目的埠 `1–65535` 上都有無條件的 `direct` 且 `"must": true` 覆蓋，埠 `53` 除外。`direct` 且 `"must": true` 的回退也算覆蓋。

檢查在啟動時、成功應用流量路由變化後，以及觀測到網路變化時執行；無變化或僅節點變化的 reload 不會重複檢查。尚不存在的網路卡或尚未取得的位址，會在發現後重新檢查。

這只是提示，不阻止啟動或 reload，也不改變顯式阻斷和規則順序。依賴來源、網域、行程等條件的規則，以及拆分的埠覆蓋，可能是有意設定的合法策略，仍可能被判為無法確認。該 warning 不證明 listener、防火牆或端到端管理存取可達。

範圍過寬的私網 `direct` 且 `"must": true` 規則也會繞過 LAN 私網 DNS。要保留這部分 DNS 接管，必須在規則裡明確加上取反的 53 埠條件；honk 不會改寫這條規則。原生 `direct` 且 `"must": true` 不會由 honk 改寫用戶端源 IP/埠，但是否仍發生 SNAT/MASQUERADE，取決於其他防火牆和網路設定。被繞過的應答如何投影，以及它與 `as_is` 有何區別，見[DNS 來源邊界](../design/dns.md#入口路徑)。

## Fail-closed 行為

健康檢查將出站標記為失效後，eBPF 資料面通常會用 `TC_ACT_SHOT` 丟棄路由到它的新流量，仍遵循設定指定的出站。只有一個葉節點且未設定 `final` 的 TCP 群組，可對同一代理作最後一次嘗試，讓實際流量證明恢復。一般群組中可達的 `direct` 或 `block` 會讓群組槽位保持開放。出口路由和可承載 UDP 的鏈依目前策略允許的路徑判斷連線狀態。選中 `block` 後由使用者空間拒絕流量。詳見[出站存活狀態](../design/datapath.md#出站存活狀態)。

LAN 入站和 WAN 出站的 TCP、UDP 目的埠 `53` 豁免健康檢查丟包。終局 must 規則仍然生效，其他 DNS 流量可以到達控制面。

為應對節點故障，可以設定以下路徑：

- 新增 `"geoip": ["private"], "outbound": "direct", "must": true` 規則，讓私有網路流量不依賴代理健康狀態。這條規則也會繞過 LAN 私網 DNS，要保留接管就明確加上取反的 53 埠條件。
- 讓 `route.final` 指向至少包含兩個節點的 [`"type": "fallback"` 代理群組](./groups.md)，而不是單個節點。
- 至少保留一個走直連路徑的 DNS 上游。

## 相關文件

- [路由設計](../design/routing.md)
- [全域參考](./global.md)
- [群組參考](./groups.md)
