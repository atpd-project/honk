# 路由参考

JSON 配置顶层的 `route` 对象定义有序流量规则（`route.rules[]`）和回退出口（`route.final`）。每条规则带 matcher 字段、`outbound` 目标，以及可选的 `"must": true`。

经示例配置核实的 matcher 字段有 `process_name`、`network`、`port`、`geoip`、`geosite`、`domain_suffix`、`domain_keyword`、`source_ip_cidr`、`dscp`、`outbound` 和 `must`。下文其余条件种类（`domain`、`domain_regex`、`ip`、`source_port`、`mac`、`ip_version`、`clash_mode`，以及用 `not` 表示的取反）保留内部模型（`RoutingCondition`）的字段名；其确切 JSON 拼写尚未对照 schema 核实。

## 完整示例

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

这里 `proxy`、`hk` 和 `resilient` 都是组 tag（见[组参考](./groups.md)）。宽泛私网规则带 `"must": true` 也绕过 LAN 私网 DNS；需保留接管时显式加上取反的 53 端口条件。

## 规则字段

| JSON 字段 | 参数 | 内部 `RoutingCondition` 字段 |
| --- | --- | --- |
| [`domain_suffix`](#domain)、`domain_keyword`、`domain`、`domain_regex`、`geosite` | 按后缀、子串、整名 glob、正则表达式或 geosite 类目匹配流量域名。 | `domain_suffix`, `domain_keyword`, `domain`, `domain_regex`, `geosite` |
| `geoip`、[`ip`](#ip-与-geoip) | 按 GeoIP 代码，或按 IP 地址/CIDR 匹配目的地址。 | `geo_ip`, `ip` |
| `source_ip_cidr` | 匹配源 IP 地址或 CIDR，解析方式同 [`ip`](#ip-与-geoip)。 | `source_ip` |
| `port` | 匹配目的端口，或 `0` 到 `65535` 的闭区间 `\"start-end\"`，且 `start <= end`。示例配置中取值为字符串。 | `port` |
| `source_port` | 匹配源端口，或 `0` 到 `65535` 的闭区间 `\"start-end\"`，且 `start <= end`。 | `source_port` |
| `network` | 匹配 `\"tcp\"` 或 `\"udp\"`。 | `protocol` |
| [`process_name`](#process_name) | 把子串模式按 15 字节规范化后，匹配 `argv[0]` 里可执行文件的 basename。 | `process_name` |
| `mac` | 匹配源 MAC 地址，写作 `aa:bb:cc:dd:ee:ff`、`aa-bb-cc-dd-ee-ff`、`aabb.ccdd.eeff` 或 `aabbccddeeff`，不区分大小写。 | `mac` |
| `ip_version` | 匹配 `4` 或 `6`。 | `ip_version` |
| `dscp` | 匹配 DSCP 值（示例配置中为字符串形式）；数据包的取值为 `0` 到 `63`。 | `dscp` |
| [`clash_mode`](#clash_mode) | 按名称匹配当前 Clash 模式。 | `clash_mode` |

每个正向字段在内部模型的 `RoutingCondition.not` 下都有对应列表，取反条件进入该列表；本文写作 `not` 对象。同一字段中的多个值互为备选；一条规则里不同字段都必须匹配。

### domain

域名字段匹配流量域名：`domain_suffix` 表示原始后缀，`domain_keyword` 表示子串，`domain` 表示支持 `*` 和 `?` 的整名 glob，`domain_regex` 表示 Rust 正则表达式，`geosite` 表示 geosite 代码。

一条规则里的各域名字段共享一个条件，因此同时写 `"geosite": ["netflix"]` 和 `"domain_suffix": ["imgur.com"]` 的规则命中任一即可。

`domain`、`domain_suffix` 和 `domain_keyword` 区分大小写。`domain` 匹配整个名称：`*` 匹配任意字符序列，`?` 匹配一个字符，其他字符都按字面处理。`domain_suffix` 按原始文本比较后缀，因此 `"example.com"` 也会匹配 `notexample.com`。要按标签边界匹配域名本身及其子域名，使用 `"domain_regex": ["(^|\\.)example\\.com$"]`。geosite 条目不区分大小写，并按标签边界匹配后缀。

`domain_regex` 使用 [Rust regex 语法](https://docs.rs/regex/latest/regex/#syntax)，不是 glob 语法。无效模式会使 honk 构建路由器时失败。空后缀值会保留：`"domain_suffix": [""]` 匹配所有域名，与省略该字段不同。

取反按字段经内部模型的 `not` 列表表达，本文写作装有相同字段名的 `not` 对象。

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

上面的 glob 匹配子域名，但不匹配 `example.com` 本身；正则表达式同时匹配两者。与原始 `domain_suffix` 写 `example.com` 不同，两者均不匹配 `notexample.com`。

### `ip` 与 `geoip`

`ip` 按 IPv4/IPv6 地址或 CIDR 匹配目的地址，`geoip` 按 `"cn"` 这类 GeoIP 代码匹配。两者都不接受主机名。单个地址转换为 `/32` 或 `/128`；CIDR 的主机位会被清零。`source_ip_cidr` 以同样方式读取源地址。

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

`process_name` 把子串模式按 15 字节规范化，再匹配 `argv[0]` 里可执行文件的 basename。

运行时没有 BTF 偏移，或没有 verifier 允许的内核 argv 访问方式时，cgroup hook 同步改用调用线程的 `comm`。只匹配 honk 所在主机上的进程，不匹配 LAN 客户端上的应用。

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

当前 Clash 模式等于所列任一名称时，`clash_mode` 匹配，与 sing-box 的 `clash_mode` 规则项一致。名称为 `Rule`、`Global`、`Direct` 或 [`experimental.clash_api.mode_list`](./experimental.md#clash_apimode_list) 中的条目，按 ASCII 不区分大小写比较；其他名称校验失败，报 `unknown-clash-mode`。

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

eBPF 数据路径和用户态判断的是同一个模式：通过 Clash API 切换模式后，新连接立即生效，无需重新发布规则；已建立的连接保持原有决策。内置的 `Global` 和 `Direct` 覆盖仍在规则判断之后生效，因此写 `"clash_mode": ["Direct"], "outbound": "proxy"` 的规则仍然走直连，这一点与 sing-box 不同；自定义模式没有覆盖。

## 规则结构

一条规则是 `route.rules[]` 中的一个对象：matcher 字段、`outbound` 目标，以及可选的 `"must": true`（`direct` 还可带策略路由 `mark`，见[策略路由 mark](#策略路由-mark)）。`route.final` 是没有规则最终确定结果时使用的回退出口；省略时默认 `direct`。

- 规则按数组顺序求值；JSON 加载器按该顺序分配内部模型的 `priority` 值 `0, 1, ...`。honk 不会自行插入本地接口路由规则。
- 同一字段内列出的值互为备选。一条规则里每个非空字段都必须匹配。
- 取反按字段经内部模型的 `not` 列表表达：规则仅在正向字段匹配且所有取反字段都未命中时匹配。
- 流量缺少域名、进程名、MAC 或 DSCP 元数据时，对应字段算作未命中，取反形式反而会命中：尚未嗅探出域名的流量满足取反的域名/geosite 条件，没有进程名的流量满足取反的 `process_name`。
- 未知的 matcher 字段和不支持的条件均使配置校验失败，并产生带位置的诊断；合取中不支持的条件不会被单独丢弃。（本文开头所列未核实字段的确切 JSON 拼写仍待对照 schema 确认。）
- 没有 matcher 字段的规则永不匹配；兜底请用 `route.final`。
- `ip` 和 `source_ip_cidr` 中的无效地址、无效的 MAC 或 DSCP 值，以及不支持的 `network` 或 `ip_version` 值，都会被直接丢弃，不报错。没有剩下有效值的字段不匹配任何流量，其取反形式则匹配满足规则其余条件的全部流量。
- 格式错误的端口以 `Invalid port` 失败。内核路由策略编译器会拒绝 `\"443-80\"` 这样的反向区间。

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

## 出站目标与 must

| 目标 | 含义 |
| --- | --- |
| `direct` | 内置直连出站 |
| `block` | 内置阻断出站 |
| 代理组名 | 按该出站组及其策略解析 |

`Config::validate` 拒绝裸节点名作出站目标。先把节点加入组，例如用 `"filters": ["name('node')"]` 建一个组，再引用组名。组与节点也不允许同名。每份配置最多可定义 250 个顶层用户组；更高的路由序号由 ABI 保留。

### must

规则设置 `"must": true` 时，命中的结果会立即结束规则搜索，并跳过嗅探与后续的域名重路由，语义同 `no_sniff`。选中的 direct、block 或 group 动作照常执行，`must` 并不等于整体绕过 honk。Clash 的 `Global` 和 `Direct` 模式都无法覆盖 must 结果或 `block`。`"must": true` 也不是历史上那个先设置 must、再继续扫描的内部 `MustRules` opcode。

### 端口 53 所有权

`mac` 规则命中且 `"outbound": "direct", "must": true` 时，可以让该客户端绕过透明 DNS；普通 `direct` 不行。LAN/WAN 的 TCP/UDP 目的端口 `53` 在完成既有入口与控制面排除后，会执行一次正常的有序流量策略，不单独扫描 must 规则。LAN 端口 `53` 跳过本地 socket 探测，即使 dnsmasq 或 `dns.bind` 已监听该目的地址也不例外。

| 流量策略结果 | DNS 所有权 |
| --- | --- |
| `direct` 且 `"must": true` | 跳过 DNS 控制器。LAN 流量及无 mark 的 WAN 流量使用 Linux 原生交付；非零 mark 的 WAN 结果由带 mark 的直连 socket 重新执行策略路由查找。 |
| `block` 且 `"must": true` | 丢弃报文。 |
| 组且 `"must": true` | 通过该组的原始传输（TCP relay 或 UDP `PacketTransport`）转发。这条路径跳过 `DnsController`、缓存、hosts、请求/响应策略和路由投影。 |
| 任何不带 `"must": true` 的结果，包括普通 `block` | 有效 DNS 查询进入 `DnsController`。Clash 模式直连 offload 不会剥夺接管权限。 |

畸形的非 must UDP53 负载走通用 UDP 回退，不进入 `DnsController`。表中的控制器行只描述合法 DNS，并不表示端口 53 上的所有负载都是 DNS。路由元数据的 admission 遵循[控制面的 TCP/UDP 区分](../design/control-plane.md#透明代理入口)。

LAN 本地 socket 优先接收报文这条规则，只适用于非 53 目的端口，并按传输分别判断。通配绑定还要求完整 FIB 返回 `NOT_FWDED`，非 DNS 的 TCP 纯 SYN 仍然跳过探测。绑定 `:53` 的 socket 不能先于上述策略结果。透明 LAN 与原生/loopback 交付的区别，见[DNS 所有权状态机](../design/dns.md#dns-所有权状态机)。

admission 与策略规模限制见 [LAN 单源新流预算](../design/datapath.md#单源新流限制)和[编译策略容量](../design/routing.md#受限原生后端)。

## 嗅探

honk 只嗅探数据路径交给控制面的流量；TC hook 留在 Linux 原生路径上的流量不经过嗅探。

- TCP：最多读取 4096 字节，提取 TLS SNI 或 HTTP `Host`。读到的字节在中继开始前写入选中的出站，所以嗅探不消费应用数据。
- UDP：解密 QUIC v1/v2 的 Initial packet，提取 TLS ClientHello 的 SNI。

以下情况跳过嗅探：

- `dial_mode` 为 `ip`。
- 数据路径的 handoff 已是最终的 `direct` 或 `block`。
- 命中的规则设置了 `"must": true`。
- 仅 TCP：同一目的地址和出站签名连续三次失败后进入 negative cache，十分钟内不再嗅探。

嗅探到的名称如何使用取决于 `dial_mode`，见[拨号模式](./global.md#拨号模式)；`domain` 模式下名称要先通过 DNS reality check。`sniffing_timeout` 是兼容字段，控制面不读取它。上限与超时见[嗅探与流初始化](../design/control-plane.md#嗅探与流初始化)。

## 策略路由 mark

`direct` 规则可带策略路由 mark（内部模型字段 `mark`；其确切 JSON 拼写尚未核实，本文写作 `"mark": 512`，即 `0x200` 的十进制形式）。范围为 `0..=0x3fffffff`；`0xc0000000` 位属于数据路径，不供用户策略使用。超范围或格式错误的 mark 拒绝配置；与全局 mark 设置不同，格式错误的直连 mark 不会静默变为零。mark 只支持 `direct`，不支持代理目标和组目标。

`mark` 可与同一规则上的 `"must": true` 组合，`route.final` 在内部模型中接受相同的带 mark 直连形式。回退只在全部普通规则之后生效。

在 IPv4/IPv6 的 TCP 和 UDP 上，非零直连 mark 替换全局 socket mark 的策略有效位，**不与 `so_mark_from_dae` 或 `0x100` 按位 OR**。原生直连、NFQUEUE 批准的直连以及用户态直连 socket，会在低 30 位策略值之外额外保留 `CLASSIFIED_MARK`，这个位是 `0x40000000`。例如配置 `0x200` 时可观测到 `0x40000200`，Linux 策略路由规则必须用掩码排除保留位。mark 为 `0` 表示未指定：用户态发起的直连 socket 使用全局 mark，原生直连不添加用户 mark。代理 carrier、bootstrap 和 DNS 控制器上游使用全局值，不继承被拦截流量规则的 mark。

例如，全局 socket mark 设为 `0x200`（512；见[全局参考](./global.md)）时，选择两个由用户配置的 WAN 路由表：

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

请为表 `100`、`200` 分别配置对应地址族的直连路由和默认路由，并处理各 WAN 的源地址、NAT 与防火墙权限；honk 不管理这些路由表。LAN 原生直连在 Linux 转发路由查找前设置 mark。主机/WAN 出站命中非零直连 mark 时，会经过用户态直连转发，由新 socket 触发带 mark 的路由查找，不会保留客户端的原始源 socket；这条路径也适用于 must，包括原始端口 53 的流量。must 仍跳过 DNS 控制器。未指定 mark 的原生 `direct` 且 `"must": true` 保持既有的源地址保留路径。修改全局 mark 需要重启，流量规则可以 reload。编译策略最多允许 256 个不同的非零带 mark `direct` 值（带 `"must": true`），包括带 mark 的 must 回退。WAN 原始 UDP/53 报文携带一个 mark 表索引，该索引随它的路由 generation 固定，不会借用其他报文 tuple handoff 的 mark。

## Geo 资源

`geoip` 和 `geosite` 条件使用 `geoip.dat` 与 `geosite.dat`。引擎按以下顺序选择第一个已存在的普通文件：

| 优先级 | 位置 |
| --- | --- |
| 1 | `$DAE_LOCATION_ASSET/<file>` |
| 2 | `<data_dir>/<file>` |
| 3 | `/var/share/honk/<file>`（`LEGACY_DATA_DIR`） |
| 4 | 进程工作目录中的 `./<file>` |
| 5 | `/usr/local/share/honk/<file>` |
| 6 | `/usr/share/honk/<file>` |
| 7 | `/usr/local/share/dae/<file>` |
| 8 | `/usr/share/dae/<file>` |
| 9 | `/etc/dae/<file>` |

运行时资源解析规则见[全局参考](./global.md)。`"geoip": ["private"]` 使用内置 CIDR 集，不需要 `geoip.dat`。

`private` 不限于 RFC 1918 LAN 地址，还包括 CGNAT、loopback、链路本地、文档和组播等范围：

| 地址族 | CIDR |
| --- | --- |
| IPv4 | `10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、`192.0.2.0/24`、`192.88.99.0/24`、`192.168.0.0/16`、`198.18.0.0/15`、`198.51.100.0/24`、`203.0.113.0/24`、`224.0.0.0/4`、`240.0.0.0/4`、`255.255.255.255/32` |
| IPv6 | `::1/128`、`fc00::/7`、`fe80::/10` |

找不到被引用的 Geo 资源时，引擎会记一条带缺失文件名的 warning，并以空的 matcher 启动。没有规则引用的资源不会产生缺失文件 warning。空的 Geo matcher 不匹配任何流量，因此取反的 `geosite` 或 `geoip` 条件会匹配满足规则其余条件的全部流量：资源缺失只会扩大取反规则的范围，不会让规则失效。

geosite 类目和 GeoIP 代码不区分大小写。geosite 代码可以用 `category@attr` 选择属性，属性 key 不区分大小写。第一个 `@` 之后的全部内容都是选择器，包括后续的 `@`。未知的 geosite 类目、未知的 GeoIP 代码，或不匹配任何条目的选择器，都会记一条 warning 并按空 matcher 处理，对取反规则的影响同上。

## 显式本地路由

honk 不会在启动、reload 或接口变化时注入接口地址的 `direct` 且 `"must": true` 规则。也没有隐藏的内核地址白名单可以替代，`route.rules` 顺序保持由用户编写。接口地址仍用于拓扑检测、ECS 刷新和健康探测，但 honk 不会据此生成路由规则。要让网关管理访问不随代理健康状态消失，请按所需顺序在 `route.rules` 中自己写一条直连规则，例如：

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

这是一条可选的用户规则，honk 不会自动插入。它把端口 `53` 留给透明 DNS 接管，除非另一条终局 must 结果接管了该端口。本地 socket 优先接收非 53 目的端口，这是入口归属判断，并不意味着所有网关地址都强制直连；探测使用报文所在的当前网络命名空间。非 DNS 的 TCP 纯 SYN 仍沿用现有探测策略，因此不加配置时，honk 不保证网关管理面始终可达。

使用真实 LAN 绑定时，honk 会按编译后规则的实际顺序检查覆盖情况。如果无法确认下列条件成立，它就发出 warning：配置中已观测到的 LAN/WAN 网卡地址，在 TCP 和 UDP 的目的端口 `1–65535` 上都有无条件的 `direct` 且 `"must": true` 覆盖，端口 `53` 除外。`direct` 且 `"must": true` 的回退也算覆盖。

检查在启动时、成功应用流量路由变化后，以及观测到网络变化时执行；无变化或仅节点变化的 reload 不会重复检查。尚不存在的网卡或尚未取得的地址，会在发现后重新检查。

这只是提示，不阻止启动或 reload，也不改变显式阻断和规则顺序。依赖来源、域名、进程等条件的规则，以及拆分的端口覆盖，可能是有意设置的合法策略，仍可能被判为无法确认。该 warning 不证明 listener、防火墙或端到端管理访问可达。

宽泛的私网 `direct` 且 `"must": true` 规则也会绕过 LAN 私网 DNS。要保留这部分 DNS 接管，必须在规则里显式加上取反的 53 端口条件；honk 不会改写这条规则。原生 `direct` 且 `"must": true` 不会由 honk 改写客户端源 IP/端口，但是否仍发生 SNAT/MASQUERADE，取决于其他防火墙和网络配置。被绕过的应答如何投影，以及它与 `as_is` 有何区别，见[DNS 来源边界](../design/dns.md#入口路径)。

## Fail-closed 行为

健康检查将出站标记为失活后，eBPF 数据面通常用 `TC_ACT_SHOT` 丢弃路由到它的新流，仍遵循配置指定的出站。只有一个叶节点且未配置 `final` 的 TCP 组可以对同一代理作最后一次尝试，让真实流量证明恢复。普通组中可达的 `direct` 或 `block` 会让组槽保持开放。出口路由和可承载 UDP 的链按当前策略允许的路径判断连通性。选中 `block` 后由用户态拒绝流量。详见[出站存活状态](../design/datapath.md#出站存活状态)。

LAN 入站和 WAN 出站的 TCP、UDP 目的端口 `53` 豁免健康检查丢包。终局 must 规则仍然生效，其他 DNS 流量可以到达控制面。

为应对节点故障，可以配置以下路径：

- 添加 `"geoip": ["private"], "outbound": "direct", "must": true` 规则，让私有网络流量不依赖代理健康状态。这条规则也会绕过 LAN 私网 DNS，要保留接管就显式加上取反的 53 端口条件。
- 让 `route.final` 指向至少包含两个节点的 [`"type": "fallback"` 代理组](./groups.md)，而不是单个节点。
- 至少保留一个走直连路径的 DNS 上游。

## 相关文档

- [路由设计](../design/routing.md)
- [全局参考](./global.md)
- [组参考](./groups.md)
