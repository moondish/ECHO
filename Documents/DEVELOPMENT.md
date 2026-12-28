# ECHO v2.1 开发手册与工程规范

本文档面向参与 **ECHO v2.1** 开发的开发者与 AI Agent，涵盖环境搭建、Monorepo 目录、开发工作流、动态库 C-ABI 规范、安全与性能红线、构建测试命令以及工作包推进顺序。

> 全部文档入口见 [OVERVIEW.md](./OVERVIEW.md)；v2.1 基线架构见 [PLAN_v2.1.md](./PLAN_v2.1.md)；v2.2 加固与新功能计划见 [PLAN_v2.2.md](./PLAN_v2.2.md)；通信协议与路由见 [CPHelp.md](./CPHelp.md)；主题、语言包与模组见 [ThemePackageHelp.md](./ThemePackageHelp.md)；部署与打包见 [DEPLOYMENT.md](./DEPLOYMENT.md)。
> `apps/echo_flutter` 为仓库唯一客户端，通过后台 Worker `Isolate` + 零代码生成 `dart:ffi` 直接调用原生 `libecho_bridge`。

---

## 1. 开发环境准备

### 1.1 基础工具链

| 工具 | 最低版本 | 用途 | 安装参考 |
| :--- | :--- | :--- | :--- |
| **Rust (`rustup` + `cargo`)** | `1.82+` | 动态库、协议层、`echo-bridge`、服务端 | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| **Flutter SDK** | 内置 Dart `≥ 3.12.2` 的稳定版（`flutter_miuix` 的最低要求） | Flutter 客户端（直接经内置 `dart:ffi` 绑定 `libecho_bridge`） | 官方 SDK 或 Arch `flutter-bin` |
| **cargo-deny** | `0.16+` | 许可证与 CVE 审计 | `cargo install --locked cargo-deny` |
| **Docker / Docker Compose** | 近期版本 | MariaDB + Redis 集成测试、服务端镜像 | 系统包管理器 |

### 1.2 平台原生依赖

- **Linux**：`clang`、`cmake`、`ninja-build`、`pkg-config`、`libgtk-3-dev`（Flutter Linux 桌面）、`libmpv-dev`（`media_kit`）、`openssl`。
- **Windows**：Visual Studio 2022（"使用 C++ 的桌面开发"工作负载）、Windows 10/11 SDK；OpenSSL 64-bit（`libecho_storage` 静态编译 SQLCipher，设置 `OPENSSL_DIR`）。
- **Android**：Android SDK（API 34+）、NDK `r26+`、`cargo-ndk`；Rust 目标 `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`。

### 1.3 环境自检

```bash
flutter doctor -v
cargo --version && flutter --version
cargo check --workspace
```

---

## 2. Monorepo 目录与依赖关系

```text
ECHO/
├── Cargo.toml / clippy.toml / deny.toml
├── .lib/flutter_miuix-main/       # Flutter UI 组件库 (path 依赖)
├── Documents/
├── crates/
│   ├── echo-ffi-abi/              # [rlib] C-ABI 契约
│   ├── echo-proto/                # [rlib] 帧 / Protobuf / 填充 / 压缩
│   ├── echo-crypto/               # [cdylib] libecho_crypto (四维多选题式 N 路组合器)
│   ├── echo-storage/              # [cdylib] libecho_storage
│   ├── echo-net/                  # [cdylib] libecho_net (含 src/route/ 自适应路由)
│   ├── echo-av/                   # [cdylib 懒加载] libecho_av
│   ├── echo-wasm-host/            # [cdylib 懒加载] libecho_wasm_runtime
│   ├── echo-core/                 # [rlib] 客户端业务编排 (#![forbid(unsafe_code)])
│   ├── echo-bridge/               # [cdylib] libecho_bridge: dart:ffi 生产级桥接入口
│   └── echo-server/               # [bin] 服务端 (含 src/store/ 持久化抽象)
└── apps/
    └── echo_flutter/              # 唯一官方客户端: Flutter + flutter_miuix + dart:ffi
```

### 2.1 依赖有向无环图（DAG）

```mermaid
flowchart BT
    Abi["echo-ffi-abi"]
    Proto["echo-proto"]
    Crypto["echo-crypto"] --> Abi
    Crypto --> Proto
    Storage["echo-storage"] --> Abi
    Net["echo-net"] --> Abi
    Net --> Proto
    AV["echo-av"] --> Abi
    Wasm["echo-wasm-host"] --> Abi
    Core["echo-core"] --> Abi
    Core --> Proto
    Bridge["echo-bridge"] --> Core
    Server["echo-server"] --> Proto
    Server -->|"rlib, 仅 OPAQUE 服务端"| Crypto
    Flutter["apps/echo_flutter"] -->|"Worker Isolate + dart:ffi"| Bridge
    Core -.->|"运行时 dlopen (规划中/WP-13D)"| Crypto
    Core -.-> Storage
    Core -.-> Net
    Core -.-> AV
    Core -.-> Wasm
```

**依赖原则**：
1. 动态库 crate 只能依赖 `echo-ffi-abi` 与 `echo-proto`，禁止动态库之间互相链接。
2. `echo-core` 负责业务编排；按 `WP-13D` 策略，核心库随 `libecho_bridge` 静态合编减少 ABI 拷贝，音视频（`libecho_av`）与 WASM 沙箱（`libecho_wasm_runtime`）经 `libloading` 按需懒加载。
3. Flutter 只依赖 `echo-bridge`；`presentation/` 层不得直接 import `dart:ffi` 或 `infrastructure/bridge/frb_bridge_api.dart`。

---

## 3. 开发工作流

### 3.1 Flutter 客户端开发循环

```mermaid
flowchart LR
    A["修改 crates/echo-bridge/src/production.rs 或 ffi.rs"] --> B["cargo build --release -p echo-bridge --lib"]
    B --> C["更新 lib/infrastructure/bridge/frb_bridge_api.dart"]
    C --> D["application/ 层适配 EchoApi 接口"]
    D --> E["presentation/ 层编写纯文字 Miuix Widget"]
    E --> F["./scripts/build_linux.sh 或 flutter run -d linux"]
    F -->|"热重载 (仅 Dart 改动)"| E
    F -->|"Rust 改动需重新编译动态库"| A
```

- **直连生产核心与非阻塞 Worker Isolate**：客户端默认且唯一通过独立后台 Dart Worker `Isolate` + `dart:ffi` 加载 `libecho_bridge`（零 Mock/演示账号），所有 OPAQUE 认证、SQLCipher 读写、PQC 加解密、加密附件分片（`EchoFrameV2` `FileChunk`）与 `echo-server` 实时同步均不在 UI 主线程阻塞；Linux Wayland 桌面在检测到 XWayland `DISPLAY` 时由 `linux/runner/main.cc` 自动启用 `GDK_BACKEND=x11`（可由 `ECHO_FORCE_WAYLAND=1` 覆写）规避 Flutter 3.50 GTK/EGL 死锁。
- **UI 偏好持久化**：全局界面等比例缩放（`uiScale`）、独立字体缩放（`fontScale`）、明暗模式、Monet 种子色、自定义 `.echotheme.json`、语言偏好（`localeCode`）、本地程序化聊天壁纸（`chatWallpaper`）、桌面会话栏宽度（`sidebarWidth`）、自动锁屏与 HyperOS 4 液体玻璃参数持久化到 `~/.config/echo/ui_prefs.json`（严格不包含密钥、令牌或聊天明文）。
- **运行时热加载多语言（`.echolang.json`）**：放弃需重新编译的静态 ARB，内置 `zh-CN` / `en-US` 字典（单元单测保证 100% Key 对齐）并通过 `Directory.watch()` 实时监听 `~/.config/echo/langs/*.echolang.json`（Windows `%APPDATA%\echo\langs\`）；支持外部语言包新增语种或局部覆盖内置文案、自动回退链（`当前包 -> fallback -> zh-CN -> key`），并可在设置页导出模板或粘贴 JSON 即刻生效。

### 3.2 服务端存储开发

```mermaid
flowchart LR
    A["新增迁移脚本<br/>migrations/sqlite/ 与 migrations/mariadb/ 各一份"] --> B["实现 ServerStore trait 的两个后端"]
    B --> C["cargo test -p echo-server --features store-sqlite"]
    C --> D["docker compose -f deploy/docker-compose.yml up -d"]
    D --> E["cargo test -p echo-server --features store-mariadb-redis"]
```

- **两档同测**：每个 `ServerStore` 方法必须同时通过两档后端的行为与一致性测试（位于 `crates/echo-server/tests/store_persistence.rs`）。
- **热数据禁持久化**：`HotStore` 中标记为 `ephemeral` 的键空间（`otp:`、`ke:`、`pair:`、`pow:`）必须写入无持久化实例，启动时 `assert_ephemeral_non_persistent()` 强校验。

### 3.3 路由层开发与网络仿真

```mermaid
flowchart LR
    A["route/policy.rs 决策表单测"] --> B["route/mesh.rs / tree.rs / cluster.rs 单测<br/>(模拟时钟 + 模拟链路)"]
    B --> C["cargo test -p echo-core --test e2e_hybrid_topology"]
    C --> D["cargo test -p echo-bridge --test e2e_server_messaging"]
```

- 路由逻辑与真实 Socket 解耦：通过 `trait LinkLayer` 注入模拟链路，单测中使用确定性模拟时钟；端到端混合拓扑与跨账号多跳转发分别由 `e2e_hybrid_topology.rs` 与 `e2e_server_messaging.rs` 验证。

---

## 4. 动态库与 C-ABI 开发铁律

1. **统一 C-ABI 签名**：`crate-type = ["cdylib", "rlib"]`；导出 `#[no_mangle] pub unsafe extern "C" fn echo_<module>_<action>(...) -> EchoStatus`；禁止跨库传递 `String` / `Vec<T>` / `Result` / `Box<dyn Trait>` / `tokio` 句柄。
2. **世代不透明句柄与零秘密桥接**：私钥、会话、数据库连接一律通过世代 `EchoHandle(u64)` 留在 Rust 侧；Flutter 经 `libecho_bridge` 的零代码生成字节接口调用，仅收发只读 JSON DTO 与解密媒体字节：
   - `echo_bridge_abi_version` / `echo_bridge_init_bytes` / `echo_bridge_invoke_bytes`
   - `echo_bridge_read_chunk_bytes` / `echo_bridge_alloc` / `echo_bridge_free_bytes`
   - 兼容 C 字符串接口：`echo_bridge_init` / `echo_bridge_invoke` / `echo_bridge_read_chunk` / `echo_bridge_free_string`
3. **分配器对称释放**：返回变长字节用 `EchoOwnedBytes::from_vec(buf, echo_default_vec_free)` 或 `echo_bridge_free_bytes`，释放前执行 volatile 清零与 `SeqCst` 编译器屏障。
4. **Panic 零越界**：每个 `extern "C"` 函数体包裹 `echo_ffi_guard!` 或 `catch_unwind`；Release 保留 `panic = "unwind"`，绝不允许 Rust Panic 越过 FFI 边界。
5. **防劫持加载与符号隐藏**：绝对路径 `dlopen(RTLD_NOW | RTLD_LOCAL)` / `LoadLibraryExW(LOAD_LIBRARY_SEARCH_APPLICATION_DIR)`，加载前校验 BLAKE3 清单与 `echo_<module>_abi_version`；`libecho_storage` 在 Linux（`version-script`）与 macOS/iOS（`exported_symbols_list`）均零导出 `sqlite3_*`。

---

## 5. 安全与性能硬性红线

### 5.1 静态门禁
- **Rust 零 Panic**：`clippy::unwrap_used` / `expect_used` / `panic` / `todo` / `unimplemented` 全部 `deny`。
- **强随机数**：`clippy.toml` 封禁 `rand::random` / `thread_rng` / `SmallRng`，只用 `getrandom` / `OsRng`。
- **恒定时间比对**：MAC、令牌、指纹、服务端 `token_hash` 比对一律 `subtle::ConstantTimeEq`。
- **秘密内存零残留**：`Zeroizing<T>`、自定义 `Debug`、`prctl(PR_SET_DUMPABLE, 0)`、`mlock` / `VirtualLock`。
- **Dart 静态门禁**（`analysis_options.yaml` + `custom_lint`）：
  - 禁止 `lib/` 下 import `dart:io` 的网络类与 `package:http` / `package:dio`；
  - 禁止 `shared_preferences` 写入键名匹配 `token|key|secret|session` 的值；
  - 禁止空 `catch`；启用 `strict-casts` / `strict-raw-types`。
- **服务端 SQL**：只允许 `sqlx::query!` / `query_as!` 宏（编译期校验 + 参数化），禁止字符串拼接 SQL。

### 5.2 量化性能红线（SLO）
- **冷启动可交互**：Linux / Windows `< 400 ms`，Android `< 700 ms`。
- **常驻内存**：Rust 原生层 `< 45 MB`，整体 `< 110 MB`。
- **单条混合加解密（`Echo-Balanced`）**：均值 `< 0.5 ms`，P99 `< 2.0 ms`。
- **SQLCipher**：群体提交 `≥ 25,000 msg/s`，10 万条 FTS5 检索 `< 25 ms`。
- **UI 帧率**：`60 / 120 FPS`，DevTools 无连续 Jank 帧。
- **服务端鉴权**：`sqlite` 档 P99 `< 20 ms`；`mariadb_redis` 档缓存命中 P99 `< 5 ms`。
- **路由收敛**：备份路径切换 `< 300 ms`，树重收敛 `< 1 s`。

---

## 6. 常用构建、测试与验收命令

```bash
# ---------- Rust Workspace ----------
cargo check --workspace
cargo test -p echo-ffi-abi -p echo-proto
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check

# 构建全部客户端动态库 (Release)
cargo build --release -p echo-bridge -p echo-crypto -p echo-storage -p echo-net -p echo-av -p echo-wasm-host --lib

# 校验 libecho_storage 零泄漏 sqlite3_* 符号 (Linux)
nm -D target/release/libecho_storage.so | grep sqlite3_ || echo "OK: ZERO sqlite3_ symbols"

# ---------- Linux 一键生产构建 ----------
./scripts/build_linux.sh                             # 客户端 (6 个 Rust 动态库 + Flutter Release)
./scripts/build_server.sh                            # 服务端 (默认 SQLite，可选 --mariadb-redis / --all-stores)
# 服主可通过 echo-server.toml [auth] 或 CLI 独立控制注册/登录 PoW 开关与强度 (0..=32 bit)：
# ./target/release/echo-server --bind 127.0.0.1:7443 --db ./echo-server.db --registration-pow auto --registration-pow-bits 18 --login-pow auto --login-pow-bits 16

# ---------- Flutter 客户端检查与测试 ----------
cd apps/echo_flutter
flutter pub get
flutter analyze
flutter test
flutter build linux --release

# ---------- 服务端存储与端到端消息 ----------
cargo test -p echo-server --features store-sqlite
cargo test -p echo-server --features store-mariadb-redis
cargo test -p echo-bridge --test e2e_server_messaging

# ---------- 路由层与混合拓扑 ----------
cargo test -p echo-net route::
cargo test -p echo-core --test e2e_hybrid_topology
```

---

## 7. 工作包推进状态

> `WP-0 ~ WP-11`（v2.1 基线）已全部交付；v2.2 加固与新功能工作包 **`WP-12 ~ WP-20`** 实时进度见 [PLAN_v2.2.md §5](./PLAN_v2.2.md#5-工作包执行进度追踪)。

| 工作包 | 状态 | 模块 | 关键交付 |
| :--- | :--- | :--- | :--- |
| `WP-0` ~ `WP-6`（Rust 核心） | ✅ 已就绪 | Rust 底座 | 契约 / 加密基础 / 存储 / 网络传输 / 服务端基础 / 群聊 / 通话 / 模组宿主 |
| `WP-7A` | ✅ 已完成 | `crates/echo-bridge` | 生产级 `ProductionEngine`（OPAQUE / BIP-39 / SQLCipher / `ECI3` 32 MiB 大文件分片、双向编辑与墓碑撤回、已读回执、正在输入、转发、PQ-MLS 群成员/纪元/公告、SFrame 加密通话、WASM 沙箱模组、`.echobak` 加密备份与安全审计、实时 `MailboxWait` 推送同步）、零依赖 `dart:ffi` C-ABI、`127.0.0.1` 256-bit 一次性令牌 HTTP Range 回环流、主题校验 |
| `WP-7B` | ✅ 已完成 | `apps/echo_flutter` | 模块化 `flutter_miuix` 纯文字旗舰自适应 UI：认证页、拆分为 `ChatSidebar` / `ChatStage` / `ConversationDetailPanel` / `CallOverlayBar` / `GlobalSearchDialog` 的主界面（多账号切换、会话文件夹、草稿、静音、置顶消息、双向编辑/撤回/转发、原生文件选择器与剪贴板截图粘贴、加密大文件另存为、PQ-MLS 群管理、SFrame 通话浮层、全局 FTS5 搜索、桌面快捷键与系统通知）、`WasmModsPage` 模组中心、透明分类侧栏设置页（含隐私与自动锁屏、`.echobak` 加密备份、安全审计日志）、四维多选加密答题卡、拓扑与设备管理 |
| `WP-7C` | ✅ 已完成 | 平台集成 | Android 前台保活服务 (`EchoForegroundService`) / `FLAG_SECURE` / Linux Wayland→XWayland 死锁保护 (`linux/runner/main.cc`) / Linux & Windows 原生动态库打包钩子与 `scripts/build_linux.sh` |
| `WP-7D` | ✅ 已完成 | 主题、壁纸与模组渲染 | `EchoThemeTokens` (`.echotheme.json` 严格校验与 `MiuixColors` 映射) + 单 Pass GPU `EchoGlassSurface` 液体玻璃组件 + 纯本地程序化 `ChatWallpaperLayer` + 离线 `MarkdownMessageBody` + `AttachmentBubble` + WASM Widget 白名单卡片渲染器 |
| `WP-8A` | ✅ 已完成 | `echo-server/src/store` | `ServerStore` / `HotStore` trait + SQLite WAL 1W+NR 群体提交（含分项 `alg_id` PreKey 原子取用与 `0600` 权限） |
| `WP-8B` | ✅ 已完成 | 同上 | MariaDB (`migrations/mariadb/`) + Redis（独立无持久化 ephemeral 强校验与跨实例吊销 Pub/Sub） |
| `WP-8C` | ✅ 已完成 | 运维 | `echo-server store migrate`（dry-run / BLAKE3 校验 / 增量追平）、`VACUUM INTO` 备份、`deploy/` Compose 模板 |
| `WP-9A` | ✅ 已完成 | `echo-net/src/route` | `NetEnvProbe` 环境探测 + `TopologyPolicy` 全分支决策引擎 + `StreamType::Route`/`Routed` |
| `WP-9B` | ✅ 已完成 | 同上 | `MeshRouter` Babel 距离矢量防环、签名公告、256B 洋葱盲电路、备用路径、多路径分片、黑洞检测 |
| `WP-9C` | ✅ 已完成 | 同上 | `TreeFabric` 能力选根、RSTP 端口状态机、Alternate 快切、扇出分裂、Gossip 布隆补缺、虚拟根 |
| `WP-9D` | ✅ 已完成 | 同上 | `ClusterManager` 簇与 GW/BGW 选举、网树混合拓扑 + `e2e_hybrid_topology` 全链路集成测试 |
| `WP-10A` | ✅ 已完成 | `echo-crypto` | 四维多选加密组合器（`N`-KEM / `m`-SIG 全票 / `p`-AEAD 套娃 / `q`-KDF 链式）+ 多 PQC 交错轮转棘轮 |
| `WP-10B` | ✅ 已完成 | `echo-crypto` / `echo-core` | 模块化分项 `ComponentKeyPool`、多选交集协商与防降级原策略双全票签名门禁 |
| `WP-11` | ✅ 已完成 | 全局 | 全量 Rust Workspace 测试/Clippy、6 个动态库 Release 构建与零符号泄漏校验、Flutter `dart analyze` 零告警与 CI/Release 流水线 |

> `WP-7A`、`WP-7B`、`WP-8A`、`WP-9A`、`WP-10A` 五条线互不冲突，可并行启动。详细 DoD 见 [PLAN_v2.1.md §12.3](./PLAN_v2.1.md#123-工作包总览)。
