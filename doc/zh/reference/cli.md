# 命令行参考

`honk-box` 是唯一的二进制文件：它运行引擎（`honk-core` 是库 crate，不是可执行文件），并承载原先位于已退役 `honk-tool` crate 中的管理/诊断子命令。

## `honk-box run`（引擎）

不带管理子命令时（或带 `run` 时），`honk-box` 加载 JSON 配置、初始化控制面，然后选择真实 eBPF 后端或 mock 后端。

### 调用格式

```text
honk-box [GLOBAL OPTIONS] [run] [OPTIONS] [COMMAND]
```

全局选项（可在子命令之前或之后给出；见 `crates/honk-box/src/cli/mod.rs`）：

| Key | 含义 |
| --- | --- |
| `-D`, `--directory DIR` | 不存在时创建，并切换工作目录。 |
| `-c`, `--config PATH` | JSON 配置文件（可重复；片段深度合并）。 |
| `-C`, `--config-directory DIR` | `*.json` 片段所在目录（可重复）。 |
| `--disable-color` | 关闭 ANSI 颜色输出（设置 `NO_COLOR`）。 |

引擎选项：

| Key | 默认值 | 含义 |
| --- | --- | --- |
| `-c`, `--config PATH` | 省略，`/etc/honk/config.json` | 配置入口文件。见 [`--config`](#--config)。 |
| `--log-file PATH` | 省略，未设置 | 覆盖本次引擎进程的 `global.log_file`。见 [`--log-file`](#--log-file)。 |
| `-b`, `--bpf-object PATH` | 省略，内嵌目标文件 | 替换 `ebpf` 构建内嵌的目标文件；只有真实后端读取它。 |
| `--bpf-pin-root PATH` | 省略，`/sys/fs/bpf` | eBPF map 的 pin 根目录，传给真实后端。 |
| `--disable-timestamp` | 省略，关 | 控制台日志行不再带时间戳。见 [`--disable-timestamp`](#--disable-timestamp)。 |
| `-d`, `--debug` | 省略，关 | `RUST_LOG` 没提供有效过滤器时，用 `debug` 作默认控制台过滤器。 |
| `--mock-ebpf` | 省略，关 | 用 `MockEbpfBackend`，不加载内核 eBPF。见 [`--mock-ebpf`](#--mock-ebpf)。 |
| `--store file\|db` | 省略，`file` | 从 `<data-dir>/state/honk.db` 里的修订版本加载配置。见 [`--store`](#--store)。 |
| `--data-dir PATH` | 省略，`/var/lib/honk` | 数据目录，状态数据库在它下面的 `state/honk.db`。见 [`--data-dir`](#--data-dir)。 |

`honk-box version` 打印版本、环境和构建标签；引擎和诊断子命令都提供 `-h`/`--help`。

### --config

```text
honk-box --config /etc/honk/config.json
```

配置入口文件。

用 `--store db` 时，只在数据库为空或由 API 导入配置时读取。文件模式下，`mode`、`proxy` 和 `delay` 也读这个路径。

`reload` 忽略此项，只给运行中的实例发信号；运行中的实例按启动时用的路径执行 reload。

### --log-file

```text
honk-box --log-file honk.log
```

只覆盖本次引擎进程的 `global.log_file`，不改配置文件。相对路径在 `global.data_dir` 下解析。

控制台日志照常启用。

设置之后，SIGHUP 会忽略被覆盖配置值的变化，除非实际生效的目标变了。

### --disable-timestamp

```text
honk-box --disable-timestamp
```

控制台日志行不再带时间戳。systemd 这类自带时间戳的日志系统适用。

`--log-file` 或 `global.log_file` 指定的文件仍然带时间戳。

### --mock-ebpf

```text
honk-box --mock-ebpf
```

使用 `MockEbpfBackend`，不加载内核 eBPF。

配置要求 `global.nfqueue_enable: true` 时，honk 记一条 warning，然后只在本进程关闭 NFQUEUE 暂存。

### --store

```text
honk-box --store db --data-dir /var/lib/honk
```

`db` 从 `<data-dir>/state/honk.db` 里的修订版本加载配置，数据库为空时导入 `-c`。构建时需要包含 `native-api`。见[配置数据库](./api.md#配置数据库--store-db)。

### --data-dir

```text
honk-box --store db --data-dir /var/lib/honk
```

数据目录，状态数据库在它下面的 `state/honk.db`。`--store db`、`config export` 和 `admin reset` 会用到。

用 `--store db` 时必须和 `global.data_dir` 相同；文件模式启动忽略此选项。

### 日志级别优先级

有效的 `RUST_LOG` 覆盖其他日志级别设置。可执行文件先选出 debug 或配置的默认值，再调用 `EnvFilter::try_from_default_env()`。

源码注释写的预期顺序是 `--debug` → `RUST_LOG` → `global.log_level` → `info`；当前优先级是：

| 当前优先级 | 来源 | 行为 |
| --- | --- | --- |
| 1 | `RUST_LOG` | 有效的 tracing 过滤条件覆盖所有默认值，包括 `--debug`。 |
| 2 | `--debug` | `RUST_LOG` 不存在或无效时使用 `debug`。 |
| 3 | `global.log_level` | 未指定 `--debug` 且没有有效 `RUST_LOG` 时使用。 |
| 4 | `info` | `global.log_level` 为空时使用。 |

`log_level` 见[全局配置参考](./global.md)。

各级别含义固定，因此默认的 `info` 保持低频：

| 级别 | 含义 |
| --- | --- |
| `error` | 配置要求的功能在人工处理前无法恢复：激活已提交但 degraded、进程停止、子系统永久停止，或内部不变量被破坏。 |
| `warn` | 降级但仍在运行。honk 在进入这种状态时记录一次：采用回退路径、资源达到上限、节点或代理组不可用、新配置被拒而旧配置继续运行。每个 DNS 查询都会重复的失败，例如 SERVFAIL 和 singleflight 饱和，最多每 10 秒记一次 warning。 |
| `info` | 启动、停止、激活、运维操作，以及从 warning 状态恢复。 |
| `debug` | 单个连接、请求和 DNS 查询的结果，包括单次拨号和转发失败，以及周期维护结果。原生流也记录同样的逐流结果。 |

### 子命令

| Key | 含义 |
| --- | --- |
| `android-check` | 加载匿名内核程序并检查 Android 前提条件，不附加数据面。见 [`android-check`](#android-check)。 |
| `reload` | 给持有引擎锁的进程发送 `SIGHUP`。见 [`reload`](#reload)。 |
| `mode` | 把参数指定的模式写进 JSON 配置文件的 `experimental.clash_api.default_mode`。见 [`mode`](#mode)。 |
| `proxy` | 打印按请求做出的组和节点选择。见 [`proxy`](#proxy)。 |
| `config export` | 把配置数据库当前的修订版本写成一份 JSON 文件。见 [`config export`](#config-export)。 |
| `admin reset` | 从状态数据库删除密码模式管理员。见 [`admin reset`](#admin-reset)。 |
| `delay` | 测量到节点的直连 TCP 耗时。见 [`delay`](#delay)。 |

用 `--store db` 时，`proxy` 和 `delay` 读当前修订版本，构建时需要包含 `native-api`；`mode` 会拒绝执行。

#### android-check

```text
honk-box android-check --so-mark 256
honk-box --bpf-object /data/local/tmp/honk-ebpf android-check --so-mark 2097152
```

需要已 root 的 Android 和包含 `ebpf` 的构建。`--so-mark` 接受十进制整数，
默认 256（`0x100`）；应选择配置准备使用的标记。命令忽略配置和数据库路径，
检查后退出。`--bpf-object` 等父级参数放在 `android-check` 前；拒绝 `--mock-ebpf`。

命令验证对象布局和运行中内核的 BTF，加载 17 个必需程序，查询 6 个根 cgroup
钩子及回环接口两个方向的 TCX，并检查带标记 UDP socket 在 connect 前后的身份存储，
目标为回环地址，不发送数据报、不要求外网路由，也不证明外部路由可用。
逐项打印独立失败及 verifier 输出；任一检查失败均以非零状态退出。
程序加载使用模拟的 comm 参数：启用 IPv6、命名空间 ID 为 0、cookie 为 1、
`redirect_peer=0`。启用非零 PID 的 Android socket 所有权分支。标记被改写会报告，
身份存储仍有效时不因此失败。argv 捕获及其他运行参数组合仍未验证。

map 和程序均为匿名资源，退出时释放。命令不创建 pin、link、命名空间、路由或
防火墙规则，不改 sysctl 或 SELinux。netd 的五个身份钩子仅作信息展示，
只有外部独占 sock_ops 钩子会造成共存检查失败。
检查不覆盖路由扩展、附加或转发，也不会绕过正常启动的内核版本门槛
（Android NDK 构建为 6.1，普通 Linux 为 6.12）。

Android 实模式只支持本机 WAN 拦截，在启动和重载时拒绝 LAN 接口、正反进程名
规则及非零 direct 路由标记。仅在 I/O 前登记 honk 自己的 socket，保留 netd 身份
钩子。不改宿主转发、缓冲上限和 WAN accept_ra/rp_filter；仍配置自有 dae0/daens。
版本准入和匿名加载不代表 Android 转发已验证；引擎实际转发、重载和清理需要独立的
真机证据，见 [Android 6.6 验证记录](../../../ANDROID-66-EVIDENCE.md)。

#### reload

```text
honk-box reload
```

从已加锁的 `/run/honk-core.lock` 读取 PID，发送 `SIGHUP`。

只报告信号送达成功；运行中的进程随后记录 `applied` 或 `rejected`。mock 实例不持有这把锁。

真实数据面进程在它整个生命周期里持有这把锁，`reload` 先确认文件仍被锁定，再信任里面的 PID。`kill(2)` 成功送达，并不表示候选配置通过了校验，也不表示需重启字段检查过。

#### mode

```text
honk-box mode <rule|global|direct|CUSTOM>
```

加载 `--config`，将参数按不区分大小写的方式与 `Rule`、`Global`、`Direct` 和 `experimental.clash_api.mode_list` 对照，把声明时的写法写进 `experimental.clash_api.default_mode`，并在重写 JSON 文件之前完成校验。

只支持 JSON 配置文件；`.dae` 方言解析器已移除。

该命令只改文件，不联系运行中的引擎，也不改 dial mode。它接受的字符串和正常的 dial mode 值 `ip`、`domain`、`domain+`、`domain++` 不同。

#### proxy

```text
honk-box proxy <group> <node>
```

检查组名和节点名都存在，然后打印按请求做出的选择；不检查节点是否属于该组。

不写任何内容，也不联系运行中的引擎。

#### config export

```text
honk-box config export --out PATH [--without-secrets]
```

构建时需要包含 `native-api`。把配置数据库当前的修订版本写成一份 JSON 文件；没给 `--without-secrets` 时，把 listener secret 补回去。

不管守护进程是否在运行，都通过一个以读写方式打开的 query-only 连接读数据库。关闭这个连接不会执行检查点，也不会删除 `honk.db-wal`；除了 SQLite 可能创建的 `-shm` 索引，唯一可能的写入是回滚崩溃遗留的日志。

文件写完才会发布。以 0600 权限新建 `PATH`，已存在的文件会被拒绝。

#### admin reset

```text
honk-box admin reset
```

从 `--data-dir` 下的状态数据库删除密码模式管理员，下次启动时重新开放 setup。

任何 honk-box 引擎进程打开该状态数据库时都会拒绝执行，mock 模式也一样。

#### delay

```text
honk-box delay <node> [-u|--url HOST:PORT]
```

解析地址后直连 TCP，打印耗时毫秒数，含解析时间。没给 `--url` 时用节点服务端地址。[链式节点](./nodes.md#链式节点)没有自己的服务端地址，没给 `--url` 时 `delay` 拒绝测试它。

解析出的多个地址会并行竞速，同时最多两个，间隔 250 ms，每次尝试超时五秒。

这条路径不经过代理，不是 HTTP URLTest，也不联系运行中的引擎。

### 重启要求

[编译路由发布计数器](../design/routing.md#同步槽与原子发布)用尽后需要重启；它和普通 SIGHUP 及 DNS 运行时 reload 分开计数。

## 环境变量

| Key | 默认值 | 含义 |
| --- | --- | --- |
| `RUST_LOG` | 省略，未设置 | tracing 过滤条件。见[日志级别优先级](#日志级别优先级)。 |
| `NO_COLOR` | 省略，未设置 | 控制台：非空值关闭 ANSI 颜色。否则只在 stdout 是终端时启用颜色。 |
| `HONK_UI_DOWNLOAD_URL` | 省略，未设置 | 最高优先级的 dashboard ZIP URL，覆盖 `assets.ui.url`。见 [`HONK_UI_DOWNLOAD_URL`](#honk_ui_download_url)。 |
| `HONK_POOL_DISABLE` | 省略，未设置 | 绕过 Ready 流和裸 TCP 两类池。见 [`HONK_POOL_DISABLE`](#honk_pool_disable)。 |
| `HONK_QUIC_GSO` | 省略，未设置 | 强制开启或关闭 QUIC 出站的 UDP GSO。见 [`HONK_QUIC_GSO`](#honk_quic_gso)。 |
| `HONK_QUIC_BBR` | 省略，`v3` | 选择 `congestion_control: bbr` 背后的 BBR 实现。见 [`HONK_QUIC_BBR`](#honk_quic_bbr)。 |
| `TOKIO_WORKER_THREADS` | 省略，核数 | Tokio worker 数量。见 [`TOKIO_WORKER_THREADS`](#tokio_worker_threads)。 |
| `HONK_VMLINUX_BTF` | 省略，`/sys/kernel/btf/vmlinux`，其次 `/usr/lib/debug/boot/vmlinux` | 覆盖进程名路由和原生 UDP 接收追踪共用的原始内核 BTF。见 [`HONK_VMLINUX_BTF`](#honk_vmlinux_btf)。 |
| `DAE_LOCATION_ASSET` | 省略，未设置 | 最先检查其中 `geoip.dat` 和 `geosite.dat` 的目录。 |

### HONK_UI_DOWNLOAD_URL

```text
HONK_UI_DOWNLOAD_URL=https://example.org/dashboard.zip honk-box
```

启用 `clash-api` 时的最高优先级 dashboard ZIP URL。配置的外部 UI 目录需要下载时，它覆盖 `assets.ui.url`。

### HONK_POOL_DISABLE

```text
HONK_POOL_DISABLE=1 honk-box
```

绕过 Ready 流和裸 TCP 两类池，每次都重新拨号。

该值第一次使用后缓存。`1` 和不区分大小写的 `true` 都表示启用。

### HONK_QUIC_GSO

```text
HONK_QUIC_GSO=1 honk-box
```

`1` 或不区分大小写的 `true` 强制开启 UDP GSO；其他任何值都强制关闭，空值也一样。该值第一次使用后缓存。

没覆盖时，GSO 默认开启，批量限制在最多 16 个 segment（内核不支持时自动回退为单包发送）；若遇到会丢弃 GSO 后续分段的 PPPoE 上行链路，可设 `HONK_QUIC_GSO=0` 关闭。Linux 上的 Hysteria2 混淆和跳端口 socket 还会额外受 65,507 字节 UDP 上限限制。

### HONK_QUIC_BBR

```text
HONK_QUIC_BBR=v1 honk-box
```

选择 `bbr` 拥塞控制背后的实现，适用于 TUIC 的 `congestion_control: bbr`，以及没有设置上传速率的 Hysteria2。

`v3` 是 BBRv3。`v1` 是 quinn 原有的 BBR，不响应丢包；在高带宽时延积路径上，quinn-proto 0.11.16 及以上的接收端可能以 `too many gaps in stream buffer` 中止它的上传。

默认 `v3`；其他值会触发 warning，并保持默认。

### TOKIO_WORKER_THREADS

```text
TOKIO_WORKER_THREADS=4 honk-box
```

Tokio 的 worker 数量。`honk-box` 用默认多线程运行时，默认数量等于核数。

值必须是正整数：`0` 或非数字会让 Tokio 在启动时 panic。

每个 worker 持有独立的分配器堆，在多核网关上把值调小可以降低 RSS。实验室测量用 4 核主机、120 条连接和 DNS：16 个 worker 约 85 MiB，8 个约 66 MiB，4 个约 60 MiB。CPU 差异在噪声范围内。

中继路径运行在这些 worker 上，应按流量设置。

### HONK_VMLINUX_BTF

```text
HONK_VMLINUX_BTF=/path/to/vmlinux.btf honk-box
```

覆盖进程名路由和原生 UDP 接收追踪共用的原始内核 BTF。文件必须匹配运行中的内核。

显式指定的文件不可读或无效时，honk 会拒绝启动真实后端，不会自行改用其他文件。TCP 归属证明不读取内核结构，也不依赖它。

### UDP NFQUEUE

UDP NFQUEUE 没有环境变量开关，由 `global.nfqueue_enable` 控制，默认开启；设为 `false` 即可关闭。见[全局配置参考](./global.md)和 [NFQUEUE 设计](../design/nfqueue.md)。

## eBPF 与运行时路径

| Key | 含义 |
| --- | --- |
| eBPF 目标文件 | 真实后端加载的目标文件。见 [eBPF 目标文件](#ebpf-目标文件)。 |
| 内核 BTF | 路由和接收追踪使用的内核类型信息。见 [内核 BTF](#内核-btf)。 |
| Bypass mark | 拨号、探测、DNS 和下载使用的精确 socket mark。见 [Bypass mark](#bypass-mark)。 |
| TPROXY mark | `TPROXY_MARK = 0x08000000`；`global.tproxy_mark` 必须等于该值。 |
| Geo 资源 | `geoip.dat` 和 `geosite.dat` 的搜索顺序。见 [Geo 资源](#geo-资源)。 |

### eBPF 目标文件

启用 `ebpf` feature 时，`build.rs` 通过 `include_bytes!` 内嵌目标文件。`--bpf-object` 在运行时替换这些字节。

honk 在 probe/loading 之前就拒绝对象声明的 `ByName` pinning：要用未 pin 的 map 重新构建，把 pin 路径交给 core 管理。没启用 `ebpf` 的构建用 mock 后端。

### 内核 BTF

没覆盖时，honk 读 `/sys/kernel/btf/vmlinux`；不可读时再读 `/usr/lib/debug/boot/vmlinux`，也就是 OpenWrt 的 `vmlinux-btf` 包。只接受原始 BTF；如果只有 ELF 格式的 debug vmlinux，先提取它的 `.BTF` 段，再用该变量指向提取结果。

选定的 BTF 统一提供内核字段偏移、Aya loader 的目标 BTF 和接收追踪的函数签名。BTF 缺失或无效时，honk 拒绝启动。内核 argv 捕获不可用时，仍可回退到线程的 `comm`。Android 只接受运行中内核的 `/sys/kernel/btf/vmlinux`，没有回退：6.1 的验证器要靠内核自带的 BTF 才能识别 TC 程序全局子程序的参数类型，所以构建时 `.BTF` 为空的内核（没有 `/sys/kernel/btf`，即使 `CONFIG_DEBUG_INFO_BTF=y`）无法运行 honk。

原生 UDP 接收追踪还需要内核自带的 BTF 和 ftrace，缺了就降级运行；外部文件替代不了它们。

### Bypass mark

`global.so_mark_from_dae` 设置拨号、探测、DNS 和下载使用的精确 socket mark。零值表示用默认的 `0x100`。

修改需要重启，见 [socket mark](./global.md#socket-mark)。

### Geo 资源

honk 依次检查 `DAE_LOCATION_ASSET`、`global.data_dir`、旧根目录 `/var/share/honk`、工作目录、`/usr/local/share/honk`、`/usr/share/honk`、`/usr/local/share/dae`、`/usr/share/dae`、`/etc/dae`；每个候选都必须是普通文件。

见[全局配置参考](./global.md)。

## 管理与诊断子命令

原 `honk-tool` 工具箱已合并进 `honk-box`（见 `crates/honk-box/src/cli/mod.rs`、`cli/api.rs`、`cli/tool/mod.rs`）：

| 子命令 | 含义 |
| --- | --- |
| `check` | 合并 `-c`/`-C` JSON 来源、校验，并干运行路由与运行时组装。被忽略或不支持的设置会在解析时以警告打印到 stderr；只有警告时退出状态仍为 0。 |
| `format [-w]` | 美化打印 JSON 配置片段（`-w` 就地写回）。 |
| `merge [PATH]` | 把 JSON 片段深度合并到 PATH 或 stdout。 |
| `version` | 打印版本、环境和构建标签。 |
| `schema` | 打印配置的 JSON Schema。 |
| `rule-set`、`geoip`、`geosite` | 规则集与离线 Geo 资源工具（原 `honk-tool geoip/geosite`）。 |
| `generate warp-masque` | WARP/MASQUE 注册（原为 `honk-tool` 的一部分）。 |
| `api [--url URL] [--secret SECRET] <status\|version\|outbounds\|reload\|group\|mode\|connection>` | Clash API 客户端命令。 |
| `api ebpf [diagnose\|--deep\|<map-cmd>]` | 已固定 map 检查与健康检查（原 `honk-tool bpf` / `honk-tool diagnose`）；仅限 Unix + `core` feature。 |
| `api tailscale <status\|set-exit-node\|reauth>` | Tailscale 检查/控制（原 `honk-tool tailscale`）；仅限 Unix + `core` feature。 |
| `tools <connect\|dns\|fetch\|stun>` | 小型网络探测工具。 |

原先以 `honk-tool sub` 提供的订阅探测已随 `honk-tool` 一同退役，没有现行子命令等价物；见下文。

### 构建与部署

诊断功能与引擎位于同一个 `honk-box` 二进制文件和发布压缩包中；没有单独的工具需要构建或复制。`api ebpf` / `api tailscale` 需要带 `core` feature 的 Unix 构建。

### 命令族（原 honk-tool 名称）

| Key | 含义 |
| --- | --- |
| `sub` | 随 `honk-tool` 一同退役；无现行等价物（见下文）。 |
| `bpf` | 读取并解码运行中引擎已经 pin 的 map。 |
| `diagnose` | 执行只读的引擎、网络设施、map 和 API 健康检查。 |
| `geosite` | 列出、检查和反向搜索 `geosite.dat`。 |
| `geoip` | 列出、检查和最长前缀搜索 `geoip.dat`。 |
| `tailscale` | 查询 Native API 状态、切换或清除 `exit_node`、触发 `reauth`，或离线检查 `honk.db` 公钥。 |

每个命令族和操作都有自己的 `-h`/`--help`。

### 订阅探测（原 `sub`，已退役）

原 `honk-tool sub` 命令——拉取或解析订阅，并探测 TCP 地址族、URLTest 和受支持的 UDP 路径——已随 `honk-tool` crate 一同退役，在 `honk-box` 中**没有现行子命令等价物**（`honk-box tools` 只提供 `connect`、`dns`、`fetch` 和 `stun`）。订阅正文仍由引擎的 provider 加载路径解析；见[订阅参考](./subscription.md)。节点延迟探测可通过 Clash/Native API 的组延迟端点进行。

### `api ebpf`（原 `bpf`）

```text
honk-box api ebpf show <conn-state|redirect-track|domain-routing|routing-handoff>
                   [--ip IP] [--limit N] [--pin-root PATH]
honk-box api ebpf stats [--pin-root PATH]
```

| Key | 默认值 | 含义 |
| --- | --- | --- |
| `show <map>` | 必填 | 解码一个受支持的 pin map。 |
| `show --ip IP` | 省略，未设置 | 按源或目的 IP 过滤 tuple map；对 `domain-routing` 按精确 IP key 过滤。 |
| `show --limit N` | 省略，`50` | 最多打印的条目数；`0` 表示全部。 |
| `show --pin-root PATH` | 省略，`/sys/fs/bpf` | 所选 map 的 pin 根目录。 |
| `stats --pin-root PATH` | 省略，`/sys/fs/bpf` | 统计 map 的 pin 根目录。 |

| Key | 解码内容 |
| --- | --- |
| `conn-state` | Tuple、出站、mark、must 标记、状态、最近出现的时间戳和追踪 ID。 |
| `redirect-track` | 回包改写的源/目的地址、出站、WAN 方向、接口和最近出现的时间戳。 |
| `domain-routing` | 从 DNS 或嗅探结果学到的 IP，以及活动 policy 的域名谓词位图索引；已知但全零的条目仍会显示。 |
| `routing-handoff` | Tuple、待处理的 eBPF 到控制面路由结果、最近出现的时间戳、路由 generation 和追踪 ID。 |

#### 快照读取

`conn-state`、`redirect-track` 和 `routing-handoff` 通过带 `BPF_F_LOCK` 的 `BPF_MAP_LOOKUP_BATCH` 读取。内核不支持时报错 `safe external map snapshot requires BPF_MAP_LOOKUP_BATCH ...`，不会回退到不加锁的读取。

命令通过原始 `bpf(2)` 读取 pin，不加载程序，也不挂接 hook；通常需要 root 或合适的 BPF capability。

`routing-handoff` 在读取前检查 [handoff ABI](../design/datapath.md#map-清单)。工具、引擎和对象要一起升级。

#### 统计

`stats` 为下面这些计数器逐行输出规范标签和计数，还打印 `CONN_STATE_OCCUPANCY` 插入/删除水位计，以及非零的每出站包/字节计数。

`BPF_STATS_MAP` 必须有九个槽位。工具和引擎版本不匹配时，会以 `unexpected map layout for BPF_STATS_MAP: expected max_entries=9 found 7` 失败，旧版工具则反过来，这样就不会错误标注计数器。工具、引擎和对象要一起升级。

`stats` 要求 `/sys/devices/system/cpu/possible` 可读，而且是内核真实导出的文件。每 CPU 缓冲区按这个掩码里的 CPU 数量分配，不用 present 或 online 的 CPU 数量。

`CONN_STATE_OCCUPANCY` 和 `OUTBOUND_STATS` 必须是每 CPU 数组，key 都是 4 字节，值分别是 8 字节和 32 字节。CPU 列表不可读、格式无效，或者 map 元数据不兼容时，命令在每 CPU 查找之前就报错，不会退回去猜 CPU 数量。

| Key | 规范标签 | 计数对象 |
| --- | --- | --- |
| `0` | `udp_conn_overflow` | 没有已有 tuple 时，UDP conn-state 插入失败。 |
| `1` | `tcp_conn_overflow` | TCP conn-state 插入失败。 |
| `2` | `redirect_track_insert_failure` | Redirect-track 发布失败：map 插入失败，或准备 scratch 不可用。 |
| `3` | `routing_handoff_insert_failure` | Routing-handoff 发布失败：map 插入失败，或准备 scratch 不可用。 |
| `4` | `socket_identity_capture_failure` | socket 进程身份捕获或存储失败。 |
| `5` | `tcp_child_proof_storage_failure` | 已接受 TCP child 的归属证明存储失败。 |
| `6` | `tcp_publisher_claim_failure` | TCP SYN 发布排他声明插入失败，不含普通的同 tuple 冲突，也就是 `EEXIST`。 |
| `7` | `new_flow_rate_limited` | 因单源、每 CPU 的新流限制被丢弃的 LAN 流尝试。 |
| `8` | `udp_reverse_learning_suspended` | conn 压力下，conn-state 查询未命中后被跳过的反向 UDP 学习尝试。 |

### `api ebpf diagnose`（原 `diagnose`）

```text
honk-box api ebpf diagnose [--api URL] [--secret TOKEN] [--pin-root PATH] [--tproxy-mark VALUE]
```

| Key | 默认值 | 含义 |
| --- | --- | --- |
| `--api URL` | 省略，`http://127.0.0.1:9090` | Clash API 基础 URL。见 [`--api`](#--api)。 |
| `--secret TOKEN` | 省略，设置了就用 `HONK_API_SECRET` | Clash API 的 Bearer token。命令行参数优先于环境变量。 |
| `--pin-root PATH` | 省略，`/sys/fs/bpf` | 检查 pin map 是否存在、读取统计时用的根目录。 |
| `--tproxy-mark VALUE` | 省略，`134217728`（`0x08000000`） | `daens` 策略规则里预期的 fwmark，以十进制 32 位整数给出，不接受十六进制。 |

#### --api

```text
honk-box api ebpf diagnose --api http://127.0.0.1:9090
```

明文 HTTP Clash API 基础 URL。必须写端口，例如 `http://panel.example:80`；不支持 HTTPS。

空值跳过 API 检查。

API 检查没有超时，对端卡住会让命令一直挂起。需要的话用 `timeout(1)` 包一层，或者传 `--api ''` 跳过。

#### 检查项

`diagnose` 会调用 `ip`；执行不了 `ip` 就以非零状态退出，后面的检查不再执行，也不输出摘要。

该命令只读，检查以下项目：

- 名为 `honk-box`、`honk-core`、`honk` 或 `dae` 的引擎进程；
- `/var/run/netns/daens` 和 `/sys/class/net/dae0`；
- `daens` 内的 fwmark 规则；
- 必需的已固定映射，以及可读取的占用/溢出统计；
- `<api>/version` 的成功 HTTP 响应。

#### 结果

| 结果 | 输出 |
| --- | --- |
| API 返回 2xx | `[ok]`，后跟响应正文。 |
| API 返回非 2xx | `[FAIL]`，后跟状态文本。 |
| 全部检查通过 | 标准输出以 `diagnose: all checks passed` 结束，退出状态为 `0`。 |
| 存在失败检查 | 标准输出以 `diagnose: N issue(s) found` 结束，退出状态为 `1`，错误信息包含问题数量。 |

统计检查和 `bpf stats` 对 possible CPU 文件和 pin map 布局的要求一样。准备失败时，命令打印 `[FAIL] map stats read`，计入问题数量，并以非零状态退出。

### `geosite` 与 `geoip`

```text
honk-box geosite [--file PATH] list [FILTER]
honk-box geosite [--file PATH] show <category> [--attr ATTR]
honk-box geosite [--file PATH] find <domain>
honk-box geoip [--file PATH] list [FILTER]
honk-box geoip [--file PATH] show <code>
honk-box geoip [--file PATH] lookup <ip>
```

| Key | 行为 |
| --- | --- |
| `geosite list [FILTER]` | 列出类目 code 和条目数；过滤条件可选，是不区分大小写的子串。 |
| `geosite show <category> [--attr ATTR]` | 打印一个类目的条目。`--attr` 按不区分大小写匹配，保留含该属性 key 的条目，和路由里 `category@attr` 谓词一致。 |
| `geosite find <domain>` | 按类目打印匹配该域名的 full、suffix、keyword 和 regex 条目。 |
| `geoip list [FILTER]` | 列出 code 和 CIDR 数；过滤条件可选，是不区分大小写的子串。 |
| `geoip show <code>` | 打印一个 code 里的全部 CIDR。 |
| `geoip lookup <ip>` | 返回最长匹配前缀上并列的全部 code/CIDR。 |
| `--file PATH` | 为对应 `.dat` 文件提供命令族级别的覆盖路径。 |

`show` 指定的类目或 code 不存在时，命令以非零状态退出。`list`、`find` 或 `lookup` 没有匹配时不输出内容，退出状态为 `0`。

没指定 `--file` 时，工具按下面的顺序选第一个已存在的普通文件：

1. `$DAE_LOCATION_ASSET/<name>.dat`
2. `/var/lib/honk/<name>.dat`
3. `/var/share/honk/<name>.dat`，旧根目录
4. `./<name>.dat`
5. `/usr/local/share/honk/<name>.dat`
6. `/usr/share/honk/<name>.dat`
7. `/usr/local/share/dae/<name>.dat`
8. `/usr/share/dae/<name>.dat`
9. `/etc/dae/<name>.dat`

Geo 工具不加载配置，所以不知道自定义的 `global.data_dir`。每条记录输出一行。下游管道关闭不会导致 panic。

| 命令 | 行格式 |
| --- | --- |
| `geosite list` | `CATEGORY ENTRY_COUNT` |
| `geosite show`、`geosite find` | `CATEGORY KIND VALUE [@ATTR ...]`，`KIND` 为 `domain`、`full`、`keyword` 或 `regexp` |
| `geoip list` | `CODE CIDR_COUNT` |
| `geoip show`、`geoip lookup` | `CODE CIDR` |

### `api tailscale`（原 `tailscale`）

```text
honk-box api tailscale status [--api URL] [--secret TOKEN] [--config PATH] [--json]
honk-box api tailscale set-exit-node <NAME> <EXIT_NODE> [--api URL] [--secret TOKEN] [--json]
honk-box api tailscale set-exit-node <NAME> --clear [--api URL] [--secret TOKEN] [--json]
honk-box api tailscale reauth <NAME> [--api URL] [--secret TOKEN] [--json]
```

| 键 | 默认值 / 环境变量 | 行为 |
| --- | --- | --- |
| `--api URL` | `http://127.0.0.1:9080`（`HONK_NATIVE_API`） | Native API 监听器的基础 HTTP URL。 |
| `--secret TOKEN` | `HONK_NATIVE_API_SECRET` | 通过 `Authorization: Bearer <TOKEN>` 传递的 Bearer 凭据。 |
| `--config PATH` | 省略 | `status` 的只读离线模式：解析 `<PATH>`（`advertise_tags`、`exit_node`、`control_url`）并读取 `<data_dir>/state/honk.db` 中的公钥（`machine_public`、`node_public`、`disco_public`），不调用 API 也不输出 `auth_key` 或私钥标量。 |
| `--clear` | `false` | 在 `set-exit-node` 中清除 `exit_node`（`{"exit_node": null}`）。 |
| `--json` | `false` | 输出机器可读的 JSON 而非人类可读摘要。 |

## 版本与兼容性

CLI 和 Clash API 共用构建时确定的版本号。发布构建会去掉 GitHub 标签名前导 `v`（例如标签 `v0.1.0-beta.8` 输出为 `0.1.0-beta.8`）。本地 Git 构建在恰好位于 `v*` 标签上时去掉前导 `v`，领先于最近 `v*` 标签时格式化为 `<最近标签去掉v>-<短hash>`。没有可用的 Git 元数据时，使用 Cargo 包版本（若已知 `HEAD` 则附带 `-<短hash>`）。运行时不依赖 Git。

诊断功能与引擎是同一个二进制文件，版本始终一致。要使用与该二进制文件匹配的 BPF 对象；honk 会按[数据路径 ABI 契约](../design/datapath.md#map-清单)拒绝不兼容的对象和 pinned handoff 布局。

## 相关文档

- [全局配置参考](./global.md)
- [Experimental 配置参考](./experimental.md)
- [Clash API 参考](./api.md)
