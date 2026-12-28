# `echo_flutter` — ECHO 官方跨平台生产客户端

`apps/echo_flutter` 是 **ECHO** 的唯一官方跨平台客户端（支持 **Linux**、**Windows**、**Android**），基于 **Flutter 3.x（Impeller）** + **Riverpod** + **`flutter_miuix`**（HyperOS 4 液体玻璃组件库）构建，并通过独立后台 **Worker `Isolate` + `dart:ffi`** 零代码生成直连 Rust 原生动态库 `libecho_bridge`。

> 全部项目文档入口见 [Documents/OVERVIEW.md](../../Documents/OVERVIEW.md)；v2.1 架构基线见 [Documents/PLAN_v2.1.md](../../Documents/PLAN_v2.1.md)；v2.2 实施计划见 [Documents/PLAN_v2.2.md](../../Documents/PLAN_v2.2.md)。

---

## 1. 安全边界与分层原则

1. **Dart 层零秘密**：私钥、会话令牌、SQLCipher 主密钥、预密钥池和原始密文解密过程全部留在 Rust 原生层；Dart 层只持有只读视图 DTO 和本地非敏感 UI 偏好。
2. **Dart 层零直连网络**：`analysis_options.yaml` 禁止在 `lib/` 中引入 HTTP 客户端直连业务节点，全部网络通信（节点 RPC、E2EE 投递/同步、打洞与覆盖网路由）由 Rust `libecho_bridge` / `libecho_net` 完成。
3. **三层单向依赖**：
   - `lib/application/`：领域模型（`models.dart`）、抽象接口（`echo_api.dart`）与 Riverpod Providers（`providers.dart`）。
   - `lib/infrastructure/`：底层适配器，包括 Worker Isolate `dart:ffi` 桥接（`bridge/frb_bridge_api.dart`）、UI 偏好持久化（`preferences/ui_prefs_store.dart`）、热加载多语言（`i18n/lang_pack_store.dart`）、主题解析与校验（`theme/`）、平台通道与桌面工具（`platform/`）。
   - `lib/presentation/`：纯 UI 页面（`pages/`）、可复用组件（`widgets/`）与主题 Token（`theme/`）。`presentation/` 禁止直接 import `dart:ffi` 或底层桥接实现。

---

## 2. 目录结构

```text
apps/echo_flutter/
├── lib/
│   ├── main.dart                         # 入口、主题/缩放/语言装配与闲置锁屏根容器
│   ├── application/
│   │   ├── echo_api.dart                 # 客户端与 Rust 核心交互的统一抽象接口
│   │   ├── models.dart                   # 账号、会话、消息、群组、通话、模组、拓扑、策略 DTO
│   │   └── providers.dart                # Riverpod 状态树与事件流 Providers
│   ├── infrastructure/
│   │   ├── bridge/frb_bridge_api.dart    # 后台 Worker Isolate + dart:ffi 直连 libecho_bridge
│   │   ├── i18n/lang_pack_store.dart     # 内置 zh-CN/en-US 与 .echolang.json 热加载监听
│   │   ├── platform/
│   │   │   ├── desktop_utils.dart        # 原生文件选择/另存为、剪贴板 PNG、桌面通知
│   │   │   └── platform_services.dart    # MethodChannel (Android 保活 / FLAG_SECURE / 存在性确认)
│   │   ├── preferences/ui_prefs_store.dart # UI 缩放、液体玻璃、壁纸、语言等非敏感偏好持久化
│   │   └── theme/                        # .echotheme.json 解析、白名单校验与 Miuix 映射
│   └── presentation/
│       ├── pages/                        # AuthPage / HomeShell / SettingsPage / DevicesPage / WasmModsPage / TopologyPage
│       └── widgets/                      # ChatSidebar / ChatStage / ConversationDetailPanel / CryptoQuizSheet / CallOverlayBar / EchoGlassSurface 等
├── linux/                                # GTK Runner（含 Wayland→XWayland 死锁保护与动态库打包）
├── windows/                              # Win32 Runner（含 echo_native_libs.cmake 动态库拷贝钩子）
├── android/                              # Kotlin MainActivity (KeyguardManager 凭据校验 / FLAG_SECURE) 与 EchoForegroundService
└── test/                                 # 单元测试与 Widget 响应式/i18n 一致性测试
```

---

## 3. Worker Isolate `dart:ffi` 桥接契约

`RealEchoBridgeApi`（`lib/infrastructure/bridge/frb_bridge_api.dart`）在独立后台 `Isolate` 中通过 `DynamicLibrary.open` 加载 `libecho_bridge`（Linux `libecho_bridge.so` / Windows `echo_bridge.dll` / Android `libecho_bridge.so`），避免 Argon2id、OPAQUE、PQC 运算或网络 I/O 阻塞 Flutter 渲染帧：

| C-ABI 符号 | 作用 |
| :--- | :--- |
| `echo_bridge_init_bytes(path_ptr, path_len)` | 以 UTF-8 路径切片初始化持久化 `ProductionEngine` |
| `echo_bridge_invoke_bytes(req_ptr, req_len)` | 发送 JSON 请求字节，返回 `4 字节 LE 长度前缀 + UTF-8 JSON 响应` |
| `echo_bridge_read_chunk_bytes(acc_ptr, acc_len, chunk_ptr, chunk_len)` | 直接读取解密后的本地媒体分片原始字节（零 Base64） |
| `echo_bridge_alloc(len)` | 在 Rust 堆上分配输入缓冲（带 `128 MiB` 安全上限） |
| `echo_bridge_free_bytes(ptr, len)` | 对称释放并 volatile 清零 Rust 分配的内存 |

---

## 4. 本地配置、热加载语言包与主题

| 项目 | Linux 路径 | Windows 路径 | 说明 |
| :--- | :--- | :--- | :--- |
| UI 非敏感偏好 | `~/.config/echo/ui_prefs.json` | `%APPDATA%\echo\ui_prefs.json` | 缩放、液体玻璃、壁纸、主题、语言、侧栏宽度等（**严禁存密钥**） |
| 外部热加载语言包 | `~/.config/echo/langs/*.echolang.json` | `%APPDATA%\echo\langs\*.echolang.json` | `Directory.watch()` 实时监听，格式见 [ThemePackageHelp.md §3](../../Documents/ThemePackageHelp.md) |
| 账号加密金库目录 | `~/.local/share/echo/accounts/<hash>/` | `%LOCALAPPDATA%\echo\accounts\<hash>\` | 由 Rust `libecho_bridge` 管理：`vault.db`（SQLCipher）、`chunks/`、`meta.json`（会话列表已密文化） |

### Linux Wayland / XWayland 说明

在部分 Wayland 合成器上，Flutter Linux 的 GTK/EGL 渲染路径可能触发死锁。`linux/runner/main.cc` 在检测到 `WAYLAND_DISPLAY` 且存在 `DISPLAY`（XWayland 可用）时会自动设置 `GDK_BACKEND=x11`；如需强制测试原生 Wayland，可运行：

```bash
ECHO_FORCE_WAYLAND=1 ./build/linux/x64/release/bundle/echo_flutter
```

---

## 5. 开发、测试与打包命令

```bash
# 1. 构建 Rust 原生动态库（在仓库根目录执行）
cargo build --release -p echo-bridge -p echo-crypto -p echo-storage -p echo-net -p echo-av -p echo-wasm-host --lib

# 2. Flutter 依赖、静态分析与测试（在 apps/echo_flutter 目录执行）
flutter pub get
flutter analyze
flutter test

# 3. Linux 一键生产构建（在仓库根目录执行，自动编译 6 个动态库 + 符号检查 + Flutter Release）
./scripts/build_linux.sh

# 4. Windows / Android Release 构建（详见 Documents/DEPLOYMENT.md）
flutter build windows --release
flutter build apk --release
```
