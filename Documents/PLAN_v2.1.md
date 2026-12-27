# ECHO v2.1 全栈架构与实施计划

> **文档版本**：v2.1（2026-12，**已冻结为 v2.1 基线文档**）｜ **适用分支**：`main` ｜ **客户端**：`apps/echo_flutter`（纯 Flutter + `flutter_miuix` + `dart:ffi` 直连 Rust `libecho_bridge`）。
>
> **版本说明**：本文档记录 `WP-0 ~ WP-11` 的 v2.1 架构与实施历史，后续不再追加新计划。v2.2 的缺陷清零与新功能请见 [PLAN_v2.2.md](./PLAN_v2.2.md)，全部文档入口见 [OVERVIEW.md](./OVERVIEW.md)。
> 注：文中凡提到 `flutter_rust_bridge`（FRB）之处，当前生产实现均已落地为零代码生成的 `dart:ffi` Worker Isolate 直连（见 `apps/echo_flutter/lib/infrastructure/frb_bridge_api.dart`）。

---

## 0. 阅读导览

### 0.1 v2.1 核心架构一览

| # | 核心模块 | 架构方案 | 详见 |
| :--- | :--- | :--- | :--- |
| 1 | **纯 Flutter 生产客户端** | **Flutter 3.x + Dart**（Impeller 自绘纯文字 UI）+ `flutter_miuix` HyperOS 4 液体玻璃组件 + `dart:ffi` 同进程直连 `libecho_bridge`（零 Mock / 零 WebView），支持字体缩放、Monet 配色与液体玻璃参数本地持久化 | [§3](#3-客户端flutter-架构与组件视觉系统) |
| 2 | **多选题式自由加密策略** | **四维多选题式加密引擎（`MultiSelectCryptoPolicy`）**：KEM、数字签名、对称 AEAD、KDF 四大题组均可像做多选题一样**任意勾选 $1 \sim 4$ 种算法**（并联锁 / 全票签名 / 多层套娃 AEAD / 链式 KDF），预设仅作为快捷打勾模板 | [§4](#4-多选题式自由组合加密引擎echo-crypto) |
| 3 | **服务端注册与验证存储** | **可插拔持久化后端**：轻量档 `SQLite`（WAL 群体提交），高负载档 `MariaDB + Redis`（独立无持久化热库），统一 `ServerStore` / `HotStore` 抽象，支持 `echo-server store migrate` 在线迁移 | [§6](#6-服务端注册验证与持久化存储) |
| 4 | **自适应覆盖网路由** | **Adaptive Overlay Routing**：按网络环境自动选择 **直连**、**网状多跳（Mesh Multi-Hop）**、**树状（Tree）** 或 **网树混合（Hybrid）** 拓扑，借鉴以太网交换 + IP 路由的分层思想 | [§7.4](#74-自适应覆盖网路由网状多跳--树状--混合拓扑) |
| 5 | **全栈安全隔离** | 6 个原生动态库边界隔离 + `mlock` / `Zeroizing` 私钥保险箱 + OPAQUE 零知识登录 + 24 词 BIP-39 恢复 + SQLCipher 加密金库 | [§9](#9-动态库拆分与跨库-c-abi-边界)、[§11](#11-安全工程) |

### 0.2 推荐阅读路径

```mermaid
flowchart LR
    Start(["我是..."]) --> Q1{"角色"}
    Q1 -->|"新成员 / 想快速了解"| R1["§1 目标 → §2 总体架构 → §0.3 术语表"]
    Q1 -->|"客户端开发"| R2["§3 Flutter 方案 → §9 动态库与 FFI → ThemePackageHelp.md"]
    Q1 -->|"服务端开发 / 运维"| R3["§5 账号体系 → §6 持久化 → DEPLOYMENT.md"]
    Q1 -->|"网络 / 协议开发"| R4["§7 组网与路由 → CPHelp.md"]
    Q1 -->|"密码学 / 安全审计"| R5["§4 多选题式加密 → §11 安全准则"]
    Q1 -->|"项目管理 / AI Agent 调度"| R6["§12 目录与工作包"]
```

### 0.3 术语表（Glossary）

| 术语 | 一句话解释 |
| :--- | :--- |
| **节点（Node）/ `echo-server`** | 用户自建或社区托管的服务端，负责账号注册、离线信箱、打洞协调；**看不到任何聊天明文**。 |
| **归属节点（Home Node）** | 账号 `uid@node_host` 中 `node_host` 所指的那台服务端。 |
| **设备（Device）** | 同一账号下每台登录的手机 / 电脑，拥有独立 `device_id` 与独立密钥。 |
| **Peer / 对端** | 网络上另一台运行 ECHO 客户端的设备。 |
| **打洞（Hole Punching）** | 两台都在路由器（NAT）后面的设备，借助第三方同步时机，互相"敲开"对方路由器端口实现直连。 |
| **中继（Relay）** | 无法直连时，由第三方设备或节点**盲转发**加密数据（中继看不到内容）。 |
| **跳（Hop）** | 数据从一台设备转发到下一台设备称为一跳；直连 = 1 跳。 |
| **网状拓扑（Mesh）** | 设备之间多对多互联，可沿多条路径多跳到达目的地，类似互联网 IP 路由。 |
| **树状拓扑（Tree）** | 选出根节点，所有设备沿唯一父子路径连接，类似以太网生成树（STP）。 |
| **KEM / 签名 / AEAD** | 分别是"密钥协商封装""数字签名""带认证的对称加密"三类密码学原语。 |
| **PQC / 抗量子** | 能抵抗未来量子计算机破解的密码算法（如 ML-KEM、ML-DSA）。 |
| **棘轮（Ratchet）** | 每发一条消息就"拧一格"更新密钥，旧密钥立即销毁，泄露当前密钥也解不开历史消息。 |
| **OPAQUE** | 一种零知识口令认证协议：服务端验证你知道密码，但**永远拿不到密码本身或其可离线爆破的哈希**。 |
| **FRB** | `flutter_rust_bridge`，自动生成 Dart ↔ Rust 类型安全绑定的工具。 |
| **`EchoHandle`** | 跨动态库传递的 64 位不透明编号，用来"指代"私钥、会话等敏感对象而不暴露其内容。 |

---

## 1. 目标概述

### 1.1 核心设计原则

| 设计维度 | ECHO v2.1 工程实现 |
| :--- | :--- |
| **抗量子端到端加密** | 四维多选题式自由组合（$N$ 路 KEM / $m$ 路全票签名 / $p$ 层洋葱 AEAD / $q$ 路链式 KDF）+ OPAQUE 零知识认证 + 全局 OS CSPRNG |
| **协议与自适应传输** | QUIC/TLS 1.3 + `EchoFrameV2` 二进制帧（`StreamType 0x06/0x07`）+ 自适应覆盖网路由（直连 / 网状多跳 / 树状 / 混合） |
| **联邦账号与多设备** | `uid@node_host` 联邦 ID + 三级密钥树 + 24 词 BIP-39 恢复 + 扫码接入 + 多端扇出与远程吊销 |
| **服务端双档持久化** | 轻量档 SQLite（WAL 群体提交）与高负载档 MariaDB + Redis（独立无持久化热库），支持在线迁移 |
| **纯 Flutter 界面与扩展** | Impeller 自绘纯文字 UI + `flutter_miuix` HyperOS 4 液体玻璃可调效果 + 语义化 `.echotheme.json` 主题 + WASM 白名单沙箱模组 |

### 1.2 平台与能力范围

- **平台**：Linux、Windows、Android（纯 Flutter 客户端；macOS / iOS 列为 v2.2 候选）。
- **核心能力**：
  - 纯文字现代界面（认证注册/24 词助记词备份/恢复、多账号、会话文件夹、虚拟化消息流、本地 SQLCipher 密文 FTS5 全文检索、字体缩放、Monet 配色、HyperOS 4 液体玻璃组件调节与持久化、主题热切换）；
  - **多选题式自由组合加密**（KEM / 签名 / AEAD / KDF 四大题组可像做多选题一样任意勾选 $1 \sim 4$ 项自由组合，预设仅作为快捷打勾模板；单聊 PQXDH + SPQR 多路棘轮，群聊 PQ-MLS）；
  - 零知识多设备账号（OPAQUE、扫码授权新设备、24 词助记词恢复、远程吊销）；
  - **自适应组网**（直连 → 网状多跳 → 树状 → 混合，按环境自动切换）+ 离线信箱兜底；
  - 分片加密文件、端到端音视频通话、WASM 权限沙箱模组。

---

## 2. 总体架构

### 2.1 一张图看懂 ECHO

> **一句话原理**：所有"秘密"（私钥、明文、数据库密钥）只存在于 Rust 原生层；Flutter 只负责画界面；服务端只负责"转交密封的信封"和"记住谁注册过"。

```mermaid
flowchart TB
    subgraph Client["客户端设备 (Linux / Windows / Android)"]
        direction TB
        subgraph DartLayer["Flutter / Dart 层 (纯视图, 不持有任何秘密)"]
            UI["flutter_miuix 界面组件<br/>会话列表 / 气泡流 / 设置"]
            State["状态管理 (Riverpod)<br/>只读视图模型"]
            UI <--> State
        end
        subgraph Bridge["桥接层"]
            FRB["flutter_rust_bridge v2<br/>Dart FFI 绑定 + Stream"]
        end
        subgraph RustLayer["Rust 原生层 (所有秘密在此)"]
            Core["echo-core<br/>业务编排 / 多账号 / 多端同步"]
            Crypto["libecho_crypto<br/>抗量子加密 / 私钥保险箱"]
            Storage["libecho_storage<br/>SQLCipher 加密数据库"]
            Net["libecho_net<br/>QUIC / 打洞 / 自适应路由"]
            AV["libecho_av (懒加载)<br/>音视频"]
            Wasm["libecho_wasm_runtime (懒加载)<br/>模组沙箱"]
        end
        State <--> FRB
        FRB <--> Core
        Core --> Crypto
        Core --> Storage
        Core --> Net
        Core -.-> AV
        Core -.-> Wasm
    end

    subgraph Overlay["ECHO 覆盖网 (其他用户设备)"]
        PeerA["好友设备"]
        PeerB["同群设备 / 志愿中继"]
    end

    subgraph Server["echo-server 节点"]
        Auth["注册与验证<br/>OPAQUE / 设备证书"]
        Dir["PreKey 目录 / 联邦路由"]
        Rdv["打洞协调 / 中继兜底"]
        Box["加密离线信箱"]
        DB[("持久化存储<br/>SQLite 或 MariaDB + Redis")]
        Auth --> DB
        Dir --> DB
        Box --> DB
    end

    Net <-->|"① 直连 / 多跳 / 树状 (首选)"| Overlay
    Net <-->|"② 注册 / 信令 / 离线 / 兜底中继"| Server
```

> 注：Mermaid 渲染器若不支持 `<br/>` 换行，可视为空格。

### 2.2 分层职责与"秘密边界"

```mermaid
flowchart LR
    subgraph L1["L1 视图层 Dart"]
        A1["渲染 UI"]
        A2["接收用户输入"]
        A3["展示只读快照"]
    end
    subgraph L2["L2 桥接层 FRB"]
        B1["类型安全调用"]
        B2["异步 Stream 推送"]
        B3["零拷贝字节缓冲"]
    end
    subgraph L3["L3 编排层 echo-core"]
        C1["账号 / 会话状态机"]
        C2["消息收发流水线"]
        C3["动态库加载与校验"]
    end
    subgraph L4["L4 能力层 动态库"]
        D1["crypto: 私钥只在这里"]
        D2["storage: 数据库密钥只在这里"]
        D3["net: 网络与路由"]
    end
    L1 -->|"命令: sendMessage(convId, text)"| L2
    L2 --> L3
    L3 -->|"EchoHandle (不透明编号)"| L4
    L4 -->|"事件: 新消息快照"| L3
    L3 -->|"Stream: ViewModel"| L2
    L2 --> L1
```

| 层 | 允许持有 | 严禁持有 |
| :--- | :--- | :--- |
| L1 Dart 视图层 | 已解密的**当前屏幕**消息文本快照、头像缩略图 | 私钥、会话令牌、数据库密钥、助记词 |
| L2 FRB 桥接层 | 序列化中的视图模型 | 任何长期缓存 |
| L3 `echo-core` | `EchoHandle` 编号、业务状态 | 私钥原始字节 |
| L4 `libecho_crypto` | 私钥（`mlock` 锁页 + `Zeroizing`） | — |

---

## 3. 客户端：Flutter 架构与组件视觉系统

### 3.1 Flutter 客户端架构优势

| 维度 | Flutter（ECHO v2.1 方案） | 对 ECHO 的意义 |
| :--- | :--- | :--- |
| 渲染方式 | Impeller / Skia 自绘，像素级一致 | 消除三平台系统渲染差异，支持 GPU 液体玻璃着色器 |
| 内存占用 | 引擎常驻 `~30-50 MB` | 移动端后台保活不易被系统回收 |
| 与 Rust 交互 | `dart:ffi` 同进程直调 `libecho_bridge` | 零跨进程序列化开销，Rust 侧统一分配与清零释放 |
| 攻击面 | **无 HTML/JS 执行环境** | 天然消除 XSS 与 DOM 注入类风险 |
| Android 能力 | 前台服务、相机、生物识别、`FLAG_SECURE` 原生插件完备 | 支撑 `Always-On Direct` / `Full Mesh Node` 后台保活 |
| UI 组件库 | `flutter_miuix`（本地 `.lib/flutter_miuix-main` 锁定版本） | 原生 HyperOS 4 风格、Monet 动态取色与液体玻璃材质 |

### 3.2 客户端分层结构

```mermaid
flowchart TB
    subgraph App["apps/echo_flutter"]
        direction TB
        subgraph Presentation["presentation/ 纯文字界面"]
            P1["pages/ 认证登录注册 / 旗舰三栏会话与聊天 / 透明分类设置 / 拓扑 / 设备管理"]
            P2["widgets/ 液体玻璃表面 / 程序化壁纸 / 离线 Markdown / 加密附件灯箱 / 四维加密答题卡 / 路由徽章 / WASM 卡片"]
            P3["theme/ EchoThemeTokens → MiuixColors"]
        end
        subgraph Application["application/ 状态"]
            S1["Riverpod Providers"]
            S2["ViewModel (不可变快照)"]
        end
        subgraph Infra["infrastructure/ 原生桥接与本地偏好"]
            I1["bridge/ RealEchoBridgeApi (后台 Worker Isolate + dart:ffi)"]
            I2["media/ EchoChunkImageProvider + EncryptedChunkStore"]
            I3["platform/ 前台服务 / 生物识别 / FLAG_SECURE"]
            I4["preferences/ UiPrefsStore + i18n/ LangPackStore (.echolang.json)"]
        end
        Presentation --> Application
        Application --> Infra
    end
    subgraph RustBridge["crates/echo-bridge"]
        API["production.rs + ffi.rs 零秘密 C-ABI"]
    end
    I1 <-->|"dart:ffi"| API
    API --> CoreLib["echo-core / crypto / storage / net"]
```

**目录约定**：
- `apps/echo_flutter/lib/presentation/`：只依赖 `application/`，禁止直接 import `bridge/`；全界面采用纯文字标签，零装饰性 emoji。
- `apps/echo_flutter/lib/application/`：通过抽象接口 `EchoApi` 访问生产级 `RealEchoBridgeApi`（`dart:ffi` 直连 `libecho_bridge`）。
- `crates/echo-bridge/`：唯一对 Dart 暴露的 Rust crate，编译为 `libecho_bridge`（`cdylib`），内部链接 `echo-core`、加密、SQLCipher 存储与自适应路由核心，并提供 `127.0.0.1` 回环流服务。

### 3.3 一次"发送消息"的完整调用链

```mermaid
sequenceDiagram
    autonumber
    actor U as 用户
    participant W as Flutter Widget
    participant VM as Riverpod ViewModel
    participant B as echo-bridge (FRB)
    participant C as echo-core
    participant K as libecho_crypto
    participant S as libecho_storage
    participant N as libecho_net

    U->>W: 输入文字并点击发送
    W->>VM: onSend(text)
    VM->>B: sendText(convId, text) 异步 Future
    B->>C: 转发到 tokio 运行时
    C->>S: 写入本地草稿态消息 (状态: 发送中)
    C->>K: encrypt(session_handle, padded_plaintext)
    K-->>C: 密文 (私钥从未离开 crypto 库)
    C->>N: route_send(peer, ciphertext)
    N->>N: 路由决策: 直连 / 多跳 / 树 / 离线信箱
    N-->>C: 已送达对端 ACK
    C->>S: 更新状态: 已送达
    C-->>B: Stream 推送 MessageUpdated 快照
    B-->>VM: 新快照
    VM-->>W: 重建气泡 (显示双勾)
```

### 3.4 关键技术选型

| 领域 | 方案 | 说明 |
| :--- | :--- | :--- |
| Dart ↔ Rust 绑定 | `flutter_rust_bridge v2` | 自动生成 Dart 类型；`StreamSink<T>` 推送事件；`ZeroCopyBuffer` 传二进制；Rust 侧不透明类型 `RustOpaque` 映射 `EchoHandle` |
| 状态管理 | `riverpod` 3.x | 编译期安全、易测试；ViewModel 一律不可变（`freezed`） |
| UI 组件 | `flutter_miuix`（本地 `.lib/flutter_miuix-main`，path 依赖锁定版本） | HyperOS 风格；桌面端使用 `NavigationRail` + 三栏布局，移动端 `NavigationBar` 单栏 |
| 长列表 | `CustomScrollView` + `SliverList.builder` + `findChildIndexCallback` | 双向锚定（反向列表 + 历史向上加载），仅构建可视区 Widget |
| 图片 | 自定义 `EchoChunkImageProvider` | 从 `libecho_storage` 分片池按需解密字节 → `ui.ImageDescriptor`，先用 `ThumbHash` 模糊占位 |
| 音视频播放 | `media_kit`（libmpv）+ 进程内一次性令牌回环流 | 见 §3.5 |
| 扫码 | `mobile_scanner`（Android）/ 桌面端展示二维码为主 | 扫码接入新设备 |
| 生物识别 / PIN | `local_auth` | 高危操作的 Presence Challenge |
| Android 后台保活 | 自研 Kotlin 插件 `echo_foreground_service`（前台服务 + `WakeLock`/`WifiLock`） | 支撑 `Always-On Direct` / `Full Mesh Node` 档位 |
| 国际化 | 运行时热加载 `.echolang.json` 语言包（`LangPackStore` + Riverpod `stringsProvider`） | 内置 `zh-CN` / `en-US` 双语兜底；自动监听 `~/.config/echo/langs/`（Windows `%APPDATA%\echo\langs\`）实时热重载外部语言包，支持设置页一键切换、导出模板与粘贴导入，无需重新编译 |

### 3.5 媒体数据流

> **一句话原理**：大文件永远不整体拷贝进 Dart 堆，而是"要多少、解密多少、给多少"。

```mermaid
flowchart LR
    subgraph Rust["Rust 原生层"]
        Chunk[("EncryptedChunkStore<br/>1 MiB 加密分片")]
        Dec["按需解密器"]
        Loop["回环流服务<br/>127.0.0.1 随机端口<br/>一次性路径令牌"]
        Chunk --> Dec
        Dec --> Loop
    end
    subgraph Dart["Flutter 层"]
        Img["EchoChunkImageProvider<br/>(图片 / 缩略图)"]
        Player["media_kit 播放器<br/>(视频 / 语音)"]
    end
    Dec -->|"FRB ZeroCopyBuffer"| Img
    Loop -->|"HTTP Range 请求<br/>仅本进程持有令牌"| Player
```

- **图片 / 缩略图**：经 FRB `ZeroCopyBuffer` 直接交给 Flutter 图片解码器，解码在后台 isolate 完成。
- **视频 / 长语音**：Rust 在 `127.0.0.1` 随机端口提供 HTTP Range 流，URL 含 256-bit 一次性令牌（单文件单次会话有效，播放结束即作废），仅回环地址监听；外部进程无令牌无法读取。
- **严禁**：把媒体编码为 Base64 字符串或整体 `Uint8List` 跨桥传输。

### 3.6 界面布局（桌面 / 移动自适应）

```mermaid
flowchart LR
    subgraph Desktop["桌面端 宽度 >= 1000dp"]
        D1["导航栏<br/>账号 / 文件夹 / 设置"] --- D2["会话列表<br/>搜索 / 置顶 / 未读"]
        D2 --- D3["聊天主舞台<br/>链路状态徽章 / 加密套件徽章 / 气泡流 / 输入框"]
        D3 --- D4["详情栏 (可折叠)<br/>安全指纹 / 共享媒体"]
    end
    subgraph Mobile["移动端 宽度 < 600dp"]
        M1["底部导航<br/>聊天 / 联系人 / 设置"] --> M2["会话列表页"]
        M2 -->|"点击进入, 边缘右滑返回"| M3["聊天页"]
        M3 --> M4["详情页"]
    end
```

- **中等宽度（600~1000dp，平板 / 小窗）**：两栏（会话列表 + 聊天），详情以 BottomSheet 弹出。
- **链路状态徽章（纯文字）**：在聊天顶栏实时显示当前路径类型——`直连` / `多跳 ×N` / `树状` / `网树混合` / `节点中继` / `离线信箱`，点击可查看完整路径与延迟（见 §7.4）。
- **加密组合徽章（纯文字）**：实时显示当前会话勾选的算法组合摘要与安全等级（如 `多重异构抗量子 · 3-KEM · 3-SIG · 3-AEAD`），点击即弹出多选题式勾选面板查看或发起重协商（见 §4）。

### 3.7 设置与组件视觉效果（HyperOS 4 液体玻璃与持久化）

- **组件视觉效果调节**：在设置页（`SettingsPage`）提供实时预览舞台与可调控件：
  - 液体玻璃总开关（基于 `flutter_miuix` 的 `MiuixGlassPanel` / `MiuixLayerBackdrop` 与 `BackdropFilter`）；
  - 4 档玻璃预设（`轻透` / `标准` / `磨砂` / `折射高光`）；
  - 模糊半径（`0 ~ 48 dp`）、玻璃不透明度（`35% ~ 100%`）、边缘高光描边开关、组件圆角半径（`8 ~ 28 dp`）；
  - 全局字体缩放（`75% ~ 135%`）、明暗/跟随系统模式、Monet 动态种子色与 `.echotheme.json` 主题包导入。
- **非敏感 UI 偏好持久化**：由 `UiPrefsStore` 原子写入 `~/.config/echo/ui_prefs.json`（Windows 为 `%APPDATA%\echo\ui_prefs.json`），严格仅保存 UI 视觉偏好与非敏感账号输入提示，**严禁写入密码、私钥、令牌或聊天明文**。

### 3.8 主题包与 WASM 模组（Flutter 适配）

```mermaid
flowchart LR
    subgraph Theme["主题包 .echotheme.json"]
        J["语义 Token JSON"] --> V["Rust 侧 Schema 校验<br/>拒绝外链 / 非法值"]
        V --> T["Dart EchoThemeTokens<br/>(ThemeExtension)"]
        T --> M["映射到 MiuixTheme 配色 / 圆角 / 模糊"]
        M --> R["Theme 切换, 仅依赖 Token 的 Widget 重绘"]
    end
    subgraph Mod["WASM 模组卡片"]
        W["模组 render-card 输出<br/>声明式 JSON 组件树"] --> WL["白名单 Widget 构建器<br/>Text / Column / Row / Button / Image(仅本地分片)"]
        WL --> Card["渲染为原生 Flutter Widget"]
    end
```

- **主题**：Token 命名空间（`surface.*`、`text.*`、`accent.*`、`bubble.*`、`border.*`、`route.*`）直接生成 Dart `ThemeExtension`，可选启用 Monet 动态取色作为基色；渐变字符串解析为 `LinearGradient`。详见 [ThemePackageHelp.md](./ThemePackageHelp.md)。
- **模组**：`wasmtime` WIT 沙箱不变；卡片输出由白名单 Widget 构建器直接映射为原生 Flutter Widget，**彻底不存在 HTML / JS 执行环境**。

---

## 4. 多选题式自由组合加密引擎（`echo-crypto`）

### 4.1 核心理念：像做"多选题"一样任意勾选算法

> **一句话原理**：加密策略不是死板的几个固定套餐，而是 **4 道多选题**（密钥协商 KEM、数字签名、对称加密 AEAD、密钥派生 KDF）。**每道题你都可以任意勾选 $1 \sim N$ 个选项**——勾 1 个就是极速单算法，勾多个就自动并联/串联成"多重保险锁"；界面上的"均衡""堡垒"按钮只是帮你快速打勾的模板，随时可以手动增删任何一个勾！

```mermaid
flowchart TB
    subgraph Templates["快捷打勾模板 (一键预填复选框, 随后可任意增删勾选)"]
        T1["⚡ 极速单选模板"]
        T2["⚖️ 均衡双选模板 (默认预填)"]
        T3["🏰 多重异构全选模板"]
    end

    subgraph Quiz["四维多选题答题卡 MultiSelectCryptoPolicy (每组至少勾 1 项, 最多 4 项)"]
        direction LR
        subgraph Q1["题组 A: 密钥协商 KEM (并联锁)"]
            K1["☑ X25519 (经典椭圆曲线)"]
            K2["☐ X448 (高强椭圆曲线)"]
            K3["☑ ML-KEM-768 (NIST 格密码)"]
            K4["☐ ML-KEM-1024 (Level 5 格密码)"]
            K5["☑ HQC-192 (编码密码)"]
            K6["☐ FrodoKEM-976 (保守无环格)"]
            K7["☐ Classic-McEliece (古典编码大公钥)"]
        end
        subgraph Q2["题组 B: 数字签名 SIG (全票制)"]
            S1["☑ Ed25519 (经典签名)"]
            S2["☐ Ed448"]
            S3["☑ ML-DSA-65 (NIST 格签名)"]
            S4["☐ ML-DSA-87"]
            S5["☐ SLH-DSA-SHAKE-192f (无状态哈希签名)"]
        end
        subgraph Q3["题组 C: 对称加密 AEAD (套娃锁)"]
            A1["☑ XChaCha20-Poly1305 (流密码)"]
            A2["☑ AES-256-GCM (分组密码)"]
            A3["☐ AEGIS-256 (超高速 AES 轮)"]
            A4["☐ AES-256-GCM-SIV (抗随机重用)"]
        end
        subgraph Q4["题组 D: 密钥派生 KDF (链式混合)"]
            H1["☑ HKDF-BLAKE3"]
            H2["☐ HKDF-SHA3-512"]
            H3["☐ SHAKE256"]
        end
    end

    Templates -->|"一键填入勾选状态"| Quiz
    Quiz --> Meter["实时成本与安全仪表盘<br/>预计握手包: ~10.4 KB ｜ 消息开销: +48 B ｜ 单条耗时: ~0.6 ms<br/>安全评级: 🏰 三重异构抗量子 + 双层异构对称套封"]
```

#### 自由勾选规则与安全指示灯

| 规则维度 | 约束与自由度 | 说明 |
| :--- | :--- | :--- |
| **完全自由多选** | 4 个题组各自独立，每组勾选 **$1 \le k \le 4$** 项 | **不强制绑定"1 经典 + 1 PQC"**：允许纯经典（如仅 `X25519`）、纯抗量子（如仅 `ML-KEM-768 + HQC-192`）、双混合，或 3~4 种跨数学家族同时并联 |
| **顺序语义** | KEM / 签名按算法规范 ID 自动排序；**AEAD 与 KDF 支持用户拖拽调整套封先后顺序** | 例如先内层 `XChaCha20-Poly1305` 再外层 `AES-256-GCM`，顺序不同对应的 `policy_hash` 不同 |
| **直观安全等级灯** | 客户端实时分析勾选集合的数学假设覆盖面 | `⚠️ 仅经典（无抗量子）` / `🛡️ 标准抗量子混合` / `🏰 多重异构抗量子（跨格+编码+哈希+椭圆曲线）` |
| **快捷打勾模板** | 仅作为 UI 辅助按钮，底层协议只认多选清单 `MultiSelectCryptoPolicy` | `Compact`、`Balanced`（新会话初始预填）、`Fortress`、`Heterogeneous` 本质上只是 4 份预置勾选单 |
| **作用域** | 全局默认勾选单 + 单聊/群聊会话独立勾选单 | 任何会话均可中途修改多选勾选单并发起重协商 |

### 4.2 四大组合器运作原理（勾选多项时底层怎么算？）

#### ① 密钥协商 KEM：$N$ 路并联组合器（1-out-of-$N$ 安全）

> **一句话原理**：勾了 $k$ 种 KEM，就把 $k$ 把锁产出的共享秘密、密文和公钥全部倒进同一个搅拌机——**只要其中哪怕 1 种算法没被攻破，攻击者就猜不出最终会话密钥**。

```mermaid
flowchart LR
    subgraph CheckedKEM["用户勾选的 k 种 KEM (示例 k=3)"]
        K1["1. X25519"] -->|"ss_1, ct_1, pk_1"| Mix
        K2["2. ML-KEM-768"] -->|"ss_2, ct_2, pk_2"| Mix
        K3["3. HQC-192"] -->|"ss_3, ct_3, pk_3"| Mix
    end
    Mix["N-Way IND-CCA2 KEM 组合器<br/>同时绑定全部共享秘密 ss_i + 密文 ct_i + 公钥 pk_i + policy_hash"] --> Out["ss_combined<br/>会话根密钥"]
```

```text
ss_combined = KDF_Chain(
    label = "ECHO-v2.1-KEM-N-COMBINER",
    ikm   = len(ss_1)||ss_1 || len(ss_2)||ss_2 || ... || len(ss_k)||ss_k,
    info  = policy_hash || alg_id_1||len(ct_1)||ct_1||len(pk_1)||pk_1 || ... || alg_id_k||len(ct_k)||ct_k||len(pk_k)||pk_k
)
```

#### ② 数字签名：$m$-of-$m$ 全票通过组合器

> **一句话原理**：勾了 $m$ 种签名算法，每份证书/握手包就同时盖上 $m$ 个不同材质的印章；验章时**必须 $m$ 个印章全部为真**才放行，伪造者必须同时攻破全部 $m$ 种签名算法。

```mermaid
flowchart LR
    Msg["待签消息摘要<br/>ECHO-v2.1-SIG ‖ policy_hash ‖ context ‖ digest"] --> S1["算法 1 签名 → sig_1"]
    Msg --> S2["算法 2 签名 → sig_2"]
    Msg --> Sm["算法 m 签名 → sig_m"]
    S1 --> V{"验证端全票检查<br/>Verify_1 ∧ Verify_2 ∧ ... ∧ Verify_m"}
    S2 --> V
    Sm --> V
    V -->|"全部通过"| OK["✅ 验真通过"]
    V -->|"任一失败 或 数量缺失"| Fail["❌ 立即拒收 (严禁剥离降级)"]
```

#### ③ 对称加密 AEAD：$p$ 层洋葱套娃串联（Cascaded AEAD）

> **一句话原理**：勾了 $p$ 种对称加密，消息就像装进 $p$ 层不同结构的保险箱套娃，每层用**完全独立派生**的密钥与随机数；外层不破见不到内层，内层不破见不到明文。

```mermaid
flowchart LR
    Kmsg["单条消息主密钥 K_msg"] --> Split["按层号独立派生<br/>(K_1, N_1) ... (K_p, N_p)"]
    PT["256B 填充后明文"] --> L1["第 1 层 (内层)<br/>如 XChaCha20-Poly1305<br/>绑定完整头部 AAD"]
    L1 --> L2["第 2 层<br/>如 AES-256-GCM<br/>加密 C_1 + Tag_1"]
    L2 --> Lp["... 第 p 层 (最外层)"]
    Split -.-> L1
    Split -.-> L2
    Split -.-> Lp
    Lp --> Wire["线上密文包"]
```

- 仅勾选 1 项时（$p=1$）即为零额外膨胀的标准单层 AEAD。
- 勾选多项时（$p \ge 2$），解密端按 $p \to \dots \to 1$ 逆序逐层校验认证 Tag 并剥离，任一层 Tag 失败立即清零缓冲区报错。

#### ④ 密钥派生 KDF：$q$ 路链式伪随机混合（Multi-PRF Cascade）

```mermaid
flowchart LR
    In["输入密钥材料 IKM + Salt + Info"] --> P1["勾选 KDF 1 (如 HKDF-BLAKE3)"]
    In --> P2["勾选 KDF 2 (如 HKDF-SHA3-512)"]
    P1 -->|"输出 O_1"| Comb["链式混合器<br/>O_1 ⊕ KDF_2(salt=O_1, ikm=IKM, info)"]
    P2 --> Comb
    Comb --> Final["最终派生密钥<br/>(任一 KDF 保持伪随机性即安全)"]
```

### 4.3 模块化分项密钥池与多选握手协商

既然用户可以像多选题一样任意勾选算法，对方的 PreKey 目录如何配合？ECHO v2.1 采用 **"模块化分项公钥池（Componentized KeyPool）"** 设计：

```mermaid
sequenceDiagram
    autonumber
    participant B as 接收方 Bob
    participant Dir as 节点 PreKey 目录
    participant A as 发起方 Alice

    B->>Dir: 按算法 ID 分项上传公钥字典<br/>KEM 池: {X25519, X448, ML-KEM-768, HQC-192...}<br/>签名池: {Ed25519, ML-DSA-65, SLH-DSA...}<br/>+ Bob 的"最低必含规则"与"支持全集"
    A->>A: 在多选面板勾选本次会话想要的组合<br/>例如 KEM={X25519, ML-KEM-768, HQC-192}, SIG={Ed25519, ML-DSA-65}
    A->>Dir: 按勾选的算法 ID 列表按需拉取 Bob 对应分项 PreKey
    alt Bob 已预上传全部所选分项
        Dir-->>A: 返回对应 3 个分项 KEM PreKey + 2 个分项签名验证公钥
        A->>B: 零等待离线首包: 多选 PQXDH 建链 + 首条套娃加密消息
    else 勾了冷门巨型算法 (如 Classic-McEliece) 未预上传
        Dir-->>A: 返回已有的分项 + 标记 McEliece 需在线按需取用
        A->>B: 在线请求按需生成临时 McEliece 分项公钥 (或按交集自动协商)
    end
```

**双方多选自动协商流程（当双方预设勾选不同时）**：

```mermaid
flowchart TD
    Start(["Alice 向 Bob 发起会话 / 重协商"]) --> Check1{"Bob 支持 Alice<br/>勾选的全部算法?"}
    Check1 -->|"是"| Floor{"满足 Bob 设定的<br/>最低安全底线?<br/>(如: 至少含 1 项抗量子 KEM)"}
    Check1 -->|"否"| Inter["求双方支持集合的交集<br/>按双方偏好并集保留勾选"]
    Inter --> Empty{"某题组交集为空?"}
    Empty -->|"是"| Fail["建链拒绝: 提示不兼容的题组"]
    Empty -->|"否"| Floor
    Floor -->|"满足"| Lock["锁定 MultiSelectCryptoPolicy<br/>计算唯一 policy_hash 写入会话头"]
    Floor -->|"不满足"| Warn["提示需补勾对应类别算法<br/>或经双方双签确认破例放行"]
```

### 4.4 单聊多路棘轮（Multi-Select PQXDH + SPQR）与群聊 PQ-MLS

```mermaid
flowchart TB
    subgraph Setup["首次建链 (对方可离线)"]
        X1["按勾选清单拉取对方分项 PreKey"] --> X2["N 路 KEM 并联组合计算初始根密钥"]
        X2 --> X3["立即发送首条多选加密消息"]
    end
    subgraph Ratchet["会话进行中: 自适应多路棘轮"]
        R1["① 对称链棘轮 (所选 KDF)<br/>每条消息拧一次"]
        R2["② 经典 DH 棘轮 (若勾选了 X25519/X448)<br/>每次往返拧一次"]
        R3["③ 抗量子 KEM 编织棘轮 (遍历所选全部 PQC KEM)<br/>按步长轮流演进, 大密文自动后台预封装 + 分片捎带"]
    end
    X3 --> Ratchet
    R1 --> FS["前向安全 FS"]
    R2 --> PCS["经典妥协后自愈 PCS"]
    R3 --> PQS["多重异构抗量子 FS 与 PCS"]
```

- **多 PQC 轮转摊销**：若用户在 KEM 题组同时勾选了多种抗量子算法（如 `ML-KEM-768` + `HQC-192` + `Classic-McEliece`），会话建立时全部并联执行一次；后续棘轮演进时按步长**交错轮转注入**到根密钥链，大密文自动分片捎带，既获得多重异构自愈，又不会让每条短文字消息都背负全部大密文体积。
- **群聊 PQ-MLS**：建群者同样通过多选题卡指定本群的 `MultiSelectCryptoPolicy`（群成员树叶子节点携带各自对应分项公钥集），TreeKEM 路径密钥封装与叶子签名均调用同一套 $N$ 路组合器；超大频道可选多签保护的 `Sender Keys` 模式。
- **防降级锁定**：会话中途修改多选勾选单时，若移除了原有算法或降低了安全覆盖面（如从"经典+PQC"改为"仅经典"），必须经双方设备按**原勾选单全票签名确认**，并在聊天流插入不可删除的红色策略变更记录。

---

## 5. 账号体系、注册与验证流程

### 5.1 账号标识与三级密钥树

- **全局联邦账号 ID**：`uid@node_host`（如 `8f3k9a2m@echo.example.org`），修复旧版跨节点 `uid` 冲突；客户端支持多账号同时在线与一键切换。

```mermaid
flowchart TB
    PW["用户主密码"] --> ARG["Argon2id m=64MiB t=3 p=4 + 随机 Salt"]
    MN["24 词 BIP-39 助记词"] --> ARG
    ARG --> VMK["② VaultMasterKey 恢复金库密钥<br/>只在本地存在"]
    VMK -->|"加密"| BAK[("EncryptedRootKeyBackup<br/>托管在节点, 节点无法解密")]
    ARK["① AccountRootKey 账号根身份<br/>Ed25519 + ML-DSA"] -.->|"被加密保存为"| BAK
    ARK -->|"签发 / 吊销"| DC1["③ 设备证书 DeviceCertificate<br/>Linux PC"]
    ARK -->|"签发 / 吊销"| DC2["③ 设备证书<br/>Windows PC"]
    ARK -->|"签发 / 吊销"| DC3["③ 设备证书<br/>Android 手机"]
    DC1 --> DK1["DeviceKeyBundle<br/>device_id UUIDv7 / 签名密钥 / PreKey 池"]
    DC2 --> DK2["DeviceKeyBundle"]
    DC3 --> DK3["DeviceKeyBundle"]
```

| 层级 | 作用 | 存放位置 |
| :--- | :--- | :--- |
| ① `AccountRootKey` | 账号身份的"总印章"，只用于签发/吊销设备证书与身份核验 | 已登录设备的 `libecho_crypto` 保险箱；节点仅存其加密备份 |
| ② `VaultMasterKey` | 由"密码 + 助记词"派生，用来加密 ①，实现丢失所有设备后的恢复 | 不落盘，用时派生、用完清零 |
| ③ `DeviceKeyBundle` | 每台设备独立的日常收发密钥 | 各设备本地 SQLCipher + `libecho_crypto` |

### 5.2 注册流程（服务端如何持久化）

> **一句话原理**：服务端存下的是 OPAQUE "口令信封"和公钥证书，**拿到整个数据库也无法离线爆破密码，也解不开任何聊天**。

```mermaid
sequenceDiagram
    autonumber
    actor U as 用户
    participant C as 客户端
    participant S as echo-server
    participant H as 热数据层 (Redis 或进程内缓存)
    participant D as 持久层 (SQLite 或 MariaDB)

    U->>C: 输入期望用户名 + 主密码
    opt 节点开启了邮箱 / 邀请码验证
        C->>S: 请求验证码 (canonical_email)
        S->>H: 写入 HMAC(email) -> otp_hash, TTL 5 分钟
        S-->>U: 发送 6 位验证码邮件
        U->>C: 输入验证码
        C->>S: 提交验证码
        S->>H: 比对并立即删除记录
        S-->>C: 签发一次性匿名注册凭据 reg_ticket
    end
    C->>S: OPAQUE RegistrationRequest + reg_ticket
    S->>H: 校验 reg_ticket 未被使用并标记已用
    S-->>C: OPAQUE RegistrationResponse
    C->>C: 本地生成 AccountRootKey / 助记词 / 首台设备密钥
    C->>S: OPAQUE RegistrationUpload + 账号公钥 + 设备证书 + PreKey 池 + 加密根密钥备份
    S->>D: 单事务写入 accounts / opaque_records / devices / prekeys / root_key_backups
    S-->>C: 注册成功, 返回会话令牌 (仅存令牌哈希)
    C->>U: 展示 24 词助记词, 要求抄写确认
```

### 5.3 登录与新设备接入（三种场景）

```mermaid
flowchart TD
    Start(["新设备想登录"]) --> Q1{"是否有一台<br/>已登录的旧设备在手边?"}
    Q1 -->|"是"| A["场景 A: 扫码接入<br/>零密码输入 + 历史消息直传"]
    Q1 -->|"否"| Q2{"是否记得密码<br/>且有 24 词助记词?"}
    Q2 -->|"是"| B["场景 B: 密码 + 助记词恢复<br/>OPAQUE 登录后本地解密根密钥"]
    Q2 -->|"只记得密码"| C["场景 C: 仅 OPAQUE 登录<br/>可收新消息, 但无法签发设备证书<br/>需稍后用旧设备或助记词补授权"]
    Q2 -->|"都没有"| X["无法恢复<br/>零知识设计的代价: 节点也帮不了你"]
```

```mermaid
sequenceDiagram
    autonumber
    actor User as 用户
    participant NewDev as 新设备
    participant OldDev as 已登录设备
    participant Server as 归属节点

    rect rgb(35, 45, 60)
    Note over User,Server: 场景 A 扫码一键接入
    NewDev->>Server: 申请临时配对通道, 上传临时混合公钥 pk_eph
    Server->>Server: 热数据层记录 pair_id, TTL 120 秒
    NewDev->>User: 显示二维码 (node, pair_id, H(pk_eph))
    User->>OldDev: 用旧设备扫码
    OldDev->>NewDev: 经直连或节点中继完成 X25519 + ML-KEM-768 握手, 双方核对 4 位表情 SAS 码
    OldDev->>OldDev: 用 AccountRootKey 为新设备签发 DeviceCertificate
    OldDev->>NewDev: 加密传输根密钥副本 + 联系人信任表 + 压缩历史消息流
    NewDev->>Server: 提交设备证书 + PreKey 池
    Server->>Server: 持久层写入 devices 表, 广播设备列表变更
    end

    rect rgb(45, 40, 55)
    Note over User,Server: 场景 B 所有旧设备离线 / 丢失
    User->>NewDev: 输入账号 + 密码 + 24 词助记词
    NewDev->>Server: OPAQUE KE1 (密码不出本地)
    Server->>Server: 读取 opaque_records, 热数据层暂存 KE 状态 TTL 60 秒
    Server-->>NewDev: OPAQUE KE2
    NewDev->>Server: OPAQUE KE3
    Server-->>NewDev: 验证通过, 下发 EncryptedRootKeyBackup + 会话令牌
    NewDev->>NewDev: 用密码 + 助记词本地解密 AccountRootKey, 签发新设备证书
    NewDev->>Server: 注册新设备, 可选吊销丢失设备 (RevocationCert)
    end
```

### 5.4 多设备同步与设备管理

- **多端扇出（Sesame）**：`Alice@Android` 给 `Bob` 发消息时，`echo-core` 同时加密给 `Bob` 的全部有效设备 + `Alice` 自己的其他设备。
- **加密操作日志（`EncryptedSyncOpLog`）**：已读游标、置顶、文件夹、草稿、联系人备注在名下设备间增量同步。
- **收藏夹（Saved Messages）**：电脑与手机间直接加密互传文件与剪贴板笔记。
- **设备管理面板**：显示设备名、平台、当前连接路径类型（直连 / 多跳 / 树 / 中继）、首次接入时间、密钥指纹；支持一键踢出（发布 `DeviceRevocationCert`）与"闲置 N 天自动注销"。
- **零留存邮箱验证**：沿用"节点不记录用户邮箱"理念——验证码记录仅存在**不持久化**的热数据层中（详见 §6.5），验证通过即销毁。

---

## 6. 服务端：注册、验证与持久化存储

### 6.1 设计目标

1. **重启不丢账号**：账号、OPAQUE 口令信封、设备证书、吊销列表、PreKey、加密根密钥备份、离线信箱全部落盘。
2. **按负载选档**：个人 / 小团体用一个 SQLite 文件零运维；社区 / 机构级节点用 MariaDB + Redis 支撑高并发与多实例横向扩展。
3. **业务代码与存储解耦**：认证、信箱等业务模块只依赖抽象 `ServerStore` trait，切换后端只改配置。
4. **持久化不破坏零知识**：数据库中不存在明文密码、可爆破口令哈希、明文邮箱、聊天明文或私钥。

### 6.2 存储分层结构

```mermaid
flowchart TB
    subgraph Biz["业务模块 (echo-server)"]
        AuthSvc["auth: 注册 / OPAQUE 登录 / 令牌"]
        DevSvc["devices: 设备证书 / 吊销"]
        PkSvc["prekeys: PreKey 目录"]
        BoxSvc["mailbox: 离线信箱"]
        RdvSvc["rendezvous: 打洞协调"]
    end

    subgraph Abstraction["存储抽象层 crates/echo-server/src/store/"]
        Trait["trait ServerStore<br/>AccountRepo / DeviceRepo / PreKeyRepo / MailboxRepo"]
        HotTrait["trait HotStore<br/>TTL 键值 / 限流计数 / 一次性令牌 / 发布订阅"]
    end

    subgraph Lite["轻量档 backend = sqlite"]
        SQ[("SQLite WAL 单文件<br/>1 写连接 + N 读连接")]
        Moka["进程内缓存 moka<br/>+ 进程内令牌桶"]
    end

    subgraph Scale["高负载档 backend = mariadb_redis"]
        MDB[("MariaDB 主库<br/>可选只读副本")]
        RDS[("Redis<br/>缓存 / 会话 / 限流 / 跨实例通知")]
    end

    Biz --> Trait
    Biz --> HotTrait
    Trait -->|"轻量档"| SQ
    HotTrait -->|"轻量档"| Moka
    Trait -->|"高负载档"| MDB
    HotTrait -->|"高负载档"| RDS
```

- **冷数据（必须持久）** → `ServerStore`：SQLite 或 MariaDB。
- **热数据（短期、可丢失或可重建）** → `HotStore`：进程内缓存或 Redis。
- 两档均通过 `sqlx` 实现（编译期 SQL 校验），迁移脚本按后端分目录维护：`migrations/sqlite/`、`migrations/mariadb/`。

### 6.3 如何选档：决策流程

```mermaid
flowchart TD
    S(["部署新节点"]) --> Q1{"需要多台 echo-server<br/>实例横向扩展 / 高可用?"}
    Q1 -->|"是"| SC["选择 mariadb_redis"]
    Q1 -->|"否"| Q2{"预计注册账号数 > 5,000<br/>或峰值写入 > 300 次/秒?"}
    Q2 -->|"是"| SC
    Q2 -->|"否"| Q3{"离线信箱日积压 > 50 万封<br/>或单库预计 > 20 GB?"}
    Q3 -->|"是"| SC
    Q3 -->|"否"| LI["选择 sqlite (默认)"]
    LI --> M{"后续负载增长?"}
    M -->|"是"| MIG["echo-server store migrate<br/>在线迁移到 mariadb_redis"]
```

| 对比项 | `sqlite`（轻量档，默认） | `mariadb_redis`（高负载档） |
| :--- | :--- | :--- |
| 典型场景 | 个人 / 家庭 / 小团队自建、树莓派、公益引导节点 | 社区公共节点、机构部署、多实例集群 |
| 参考规模 | `≤ 5,000` 账号，峰值写 `≤ 300 ops/s` | 数万~百万账号，写入随 MariaDB 扩展 |
| 部署依赖 | 零外部依赖，单文件 `echo-server.db` | MariaDB `10.11+` / Redis `7+` |
| 并发模型 | WAL + `1 Writer + N Readers`，写入合并器（`10 ms` / `200 ops` 批量提交） | InnoDB 行级锁 + 连接池；Redis 承担热点读 |
| 多实例 | 不支持（单进程独占文件） | 支持，实例无状态，通过 Redis Pub/Sub 互通 |
| 热数据 | 进程内 `moka` 缓存，重启即清空 | Redis（会话、限流、KE 状态等） |
| 备份 | `VACUUM INTO` 在线快照 / Litestream 流式备份 | `mariadb-backup` + binlog；Redis 无需备份关键数据 |

### 6.4 数据模型（冷数据）

```mermaid
erDiagram
    ACCOUNTS ||--|| OPAQUE_RECORDS : "口令信封"
    ACCOUNTS ||--o| ROOT_KEY_BACKUPS : "加密根密钥备份"
    ACCOUNTS ||--o{ DEVICES : "拥有"
    DEVICES ||--o{ PREKEYS : "发布"
    DEVICES ||--o{ SESSION_TOKENS : "登录会话"
    DEVICES ||--o{ DEVICE_REVOCATIONS : "被吊销"
    ACCOUNTS ||--o{ MAILBOX_QUEUES : "接收队列"
    MAILBOX_QUEUES ||--o{ MAILBOX_ENVELOPES : "存放"
    ACCOUNTS ||--o{ AUDIT_EVENTS : "安全审计"

    ACCOUNTS {
        string uid PK "全局唯一 uid"
        bytes root_pubkey "AccountRootKey 混合公钥"
        int status "正常 / 冻结 / 注销"
        datetime created_at
    }
    OPAQUE_RECORDS {
        string uid PK
        bytes registration_record "OPAQUE 信封, 不可离线爆破"
        int opaque_suite_version
    }
    ROOT_KEY_BACKUPS {
        string uid PK
        bytes ciphertext "节点无法解密"
        int version
    }
    DEVICES {
        string device_id PK "UUIDv7"
        string uid FK
        bytes certificate "根密钥签名的设备证书"
        string platform
        datetime last_seen_at
    }
    PREKEYS {
        string device_id FK
        int alg_id "分项算法 ID (支持多选按需拉取组装)"
        int key_id
        bytes pubkey_bundle "带多签背书的分项 PreKey"
        bool one_time "一次性 PreKey 取用即删"
    }
    SESSION_TOKENS {
        bytes token_hash PK "只存 BLAKE3 哈希"
        string device_id FK
        datetime expires_at
    }
    DEVICE_REVOCATIONS {
        string device_id PK
        bytes revocation_cert
        datetime revoked_at
    }
    MAILBOX_QUEUES {
        bytes queue_id PK
        string uid FK
        bigint next_seq
    }
    MAILBOX_ENVELOPES {
        bytes queue_id FK
        bytes envelope_id "UNIQUE 与 queue_id 组合"
        bigint mailbox_seq
        bytes outer_ciphertext
        datetime expire_at
    }
    AUDIT_EVENTS {
        bigint id PK
        string uid
        string event_type "注册 / 登录失败 / 吊销"
        datetime at
    }
```

**持久化红线**：
- `opaque_records` 只存 OPAQUE `RegistrationRecord`；数据库泄露后攻击者**无法离线字典攻击**（必须与在线节点交互）。
- `session_tokens` 只存 `BLAKE3(token)`，比对使用恒定时间比较。
- **不存在** `email` 字段；`audit_events` 不记录 IP 原文（可选存储按日轮换密钥的 `HMAC(ip)` 用于封禁）。
- 一次性 PreKey **原子取用**：SQLite 用 `DELETE ... RETURNING` 于写连接中执行；MariaDB 用 `SELECT ... FOR UPDATE SKIP LOCKED` + 删除，保证同一把一次性 PreKey 绝不发给两个人。

### 6.5 热数据清单（`HotStore`）

| 键空间 | 内容 | TTL | 丢失后果 | 持久化要求 |
| :--- | :--- | :--- | :--- | :--- |
| `otp:{hmac(email)}` | 邮箱验证码哈希 | 5 分钟 | 用户需重新获取验证码 | **禁止持久化**（Redis 使用独立逻辑库，关闭 RDB/AOF 或部署独立无持久化实例） |
| `regticket:{id}` | 一次性匿名注册凭据 | 15 分钟 | 需重新验证 | 禁止持久化 |
| `opaque_ke:{login_id}` | OPAQUE 登录 KE1→KE3 中间状态 | 60 秒 | 本次登录失败重试 | 禁止持久化 |
| `pair:{pair_id}` | 扫码配对临时通道 | 120 秒 | 重新生成二维码 | 禁止持久化 |
| `sess:{token_hash}` | 会话令牌缓存（回源到冷数据） | 10 分钟 | 回源查库 | 可丢失 |
| `rl:{scope}:{key}` | 令牌桶限流计数（注册 / 登录 / PoW） | 窗口期 | 限流短暂重置 | 可丢失 |
| `presence:{device_id}` | 设备在线状态与所在实例 | 心跳 ×2 | 投递回退到离线信箱 | 可丢失 |
| `chan:revocation` | 吊销广播 Pub/Sub 频道 | — | — | — |

> **零留存邮箱原则在 v2.1 的落实**：邮箱验证码只进"热数据层"且明确禁止落盘；冷数据库中永远没有邮箱。若管理员需要"一邮箱一账号"防刷，可显式开启 `email_dedup = "keyed_hmac"`，仅存 `HMAC(server_pepper, canonical_email)`，并在管理面板警示该选项会弱化匿名性（默认关闭）。

### 6.6 读写路径

**登录 / 鉴权（读多）**：

```mermaid
flowchart LR
    Req["请求携带会话令牌"] --> H{"HotStore 命中<br/>sess:token_hash ?"}
    H -->|"命中"| Rev{"设备在吊销列表?"}
    H -->|"未命中"| DB[("ServerStore 查询<br/>session_tokens + devices")]
    DB --> Fill["回填 HotStore TTL 10 分钟"]
    Fill --> Rev
    Rev -->|"否"| OK["放行"]
    Rev -->|"是"| Deny["拒绝并删除缓存"]
```

**注册 / 吊销（写，强一致）**：

```mermaid
sequenceDiagram
    autonumber
    participant API as echo-server 实例 A
    participant DB as ServerStore (SQLite / MariaDB)
    participant HS as HotStore (moka / Redis)
    participant B as echo-server 实例 B..N

    API->>DB: BEGIN, 写入 device_revocations, 删除该设备 session_tokens 与 prekeys, COMMIT
    API->>HS: 删除 sess:* 与 presence 缓存
    API->>HS: PUBLISH chan:revocation (device_id)
    HS-->>B: 订阅者收到吊销通知
    B->>B: 立即断开该设备连接, 清除本地缓存
    API-->>API: 向联系人与群成员推送设备列表变更
```

- **原则：先写冷数据库并提交，再失效缓存**（Cache-Aside + 写后失效）。吊销类安全操作绝不依赖缓存过期自然生效。
- 轻量档中 `PUBLISH` 退化为进程内广播通道（`tokio::sync::broadcast`）。

### 6.7 配置示例（`echo-server.toml`）

```toml
[store]
# "sqlite" (默认) 或 "mariadb_redis"
backend = "sqlite"

[store.sqlite]
path = "/var/lib/echo/echo-server.db"
reader_pool = 4
group_commit_ms = 10
group_commit_max_ops = 200

[store.mariadb]
url = "mysql://echo:${ECHO_DB_PASS}@127.0.0.1:3306/echo"
max_connections = 64
read_replica_urls = []

[store.redis]
url = "redis://127.0.0.1:6379/0"
# 存放验证码 / KE 状态等"禁止持久化"数据的独立实例或逻辑库
ephemeral_url = "redis://127.0.0.1:6380/0"

[auth]
email_verification = false
email_dedup = "off"          # "off" | "keyed_hmac"
registration_pow = "auto"    # "off" | "auto" | "always"（注册一次性 BLAKE3 PoW，服主可控）
login_pow = "auto"           # "off" | "auto" | "always"（登录一次性 BLAKE3 PoW，服主可控）
pow_difficulty_bits = 18     # 默认前导零位数 (0..=32，服主可控；auto 洪泛时自动 +2 bit)
registration_pow_bits = 18   # 可选：注册专用 PoW 难度位数（覆盖 pow_difficulty_bits）
login_pow_bits = 16          # 可选：登录专用 PoW 难度位数（覆盖 pow_difficulty_bits）
```

### 6.8 后端迁移

```mermaid
flowchart LR
    A["1. echo-server store migrate<br/>--from sqlite --to mariadb_redis --dry-run"] --> B["2. 全量复制冷数据<br/>按表分批 + 校验行数与 BLAKE3 摘要"]
    B --> C["3. 进入只读维护窗口<br/>(通常 < 1 分钟)"]
    C --> D["4. 增量追平<br/>按 updated_at / mailbox_seq"]
    D --> E["5. 切换配置并重启<br/>热数据自动重建"]
```

---

## 7. 组网：传输、打洞、自适应路由与离线信箱

### 7.1 网络栈全景

```mermaid
flowchart TB
    subgraph L5["应用消息层"]
        Msg["聊天 / 同步 / 文件分片 / 通话信令"]
    end
    subgraph L4["端到端加密层"]
        E2E["SPQR 棘轮 / PQ-MLS 密文<br/>中间设备永远看不到明文"]
    end
    subgraph L3["覆盖网路由层 echo-net::route (v2.1 新增)"]
        Policy["拓扑策略引擎 TopologyPolicy"]
        MeshR["网状多跳路由 MeshRouter"]
        TreeR["树状分发 TreeFabric"]
        Policy --> MeshR
        Policy --> TreeR
    end
    subgraph L2["连接层"]
        Punch["NAT 打洞 / DCUtR 牵线"]
        HB["心跳保活 HeartbeatScheduler"]
        Relay["盲中继 Circuit Relay v2"]
    end
    subgraph L1["传输层"]
        QUIC["QUIC / TLS 1.3 (首选)"]
        Fallback["TLS 1.3 WebSocket / TCP (UDP 受阻时)"]
    end
    Msg --> E2E --> L3 --> L2 --> L1
```

> **类比**：L1~L2 相当于"网线和网卡"（把两台设备连起来）；L3 相当于"交换机 + 路由器"（决定数据经过谁到达目的地）；L4 相当于"装进保险箱"（不管经过谁，都只有收件人能开）。

### 7.2 传输层与帧格式

- **QUIC（`quinn` / TLS 1.3）**：多路复用无队头阻塞、连接迁移（Wi-Fi ↔ 5G 不断线）；UDP 受阻时回退到 **TLS 1.3 WebSocket / TCP**。
- **四级流优先级**：`P0` 音视频帧 / 打洞控制 / 路由控制 > `P1` 文本与棘轮 ACK > `P2` 缩略图与多端同步 > `P3` 1 MiB 文件分片。
- **帧格式 `EchoFrameV2`**：`Magic(0xEC 0x4F) | Version(0x02) | Flags | StreamType | PayloadLen(4B BE) | Protobuf Envelope`。v2.1 新增 `StreamType 0x06 Route`（路由控制）与 `0x07 Routed`（多跳转发载荷），帧头格式不变。详见 [CPHelp.md](./CPHelp.md)。

### 7.3 建立连接：从探测到直连

#### 7.3.1 网络环境探测（`NetEnvProbe`）

客户端启动、切换网络（Wi-Fi SSID 变化 / 蜂窝基站切换）时执行一次环境探测，结果驱动后续所有组网决策：

```mermaid
flowchart LR
    P["NetEnvProbe"] --> P1["公共 STUN 池<br/>探测公网地址与 NAT 类型"]
    P --> P2["IPv6 可达性<br/>是否有全局单播地址"]
    P --> P3["mDNS 局域网扫描<br/>同网段 ECHO 设备"]
    P --> P4["UPnP / NAT-PMP<br/>能否映射端口"]
    P --> P5["电源与网络类型<br/>电池 / 插电, Wi-Fi / 蜂窝 / 计费"]
    P1 --> Env[("NetEnv 画像")]
    P2 --> Env
    P3 --> Env
    P4 --> Env
    P5 --> Env
```

| NAT 类型 | 能否直连 | 典型环境 |
| :--- | :--- | :--- |
| 公网 IP / 原生 IPv6 | ✅ 直接连 | 服务器、多数 4G/5G IPv6 |
| 全锥型 NAT | ✅ 容易打洞 | 部分家庭宽带 |
| 受限 / 端口受限锥型 | ✅ 同步打洞 | 大部分家庭宽带 |
| 对称型 NAT（双方都是） | ❌ 打洞基本失败 | 运营商 CGNAT、企业网 → 需多跳或中继 |

#### 7.3.2 打洞流程（DCUtR 熟人牵线）

```mermaid
sequenceDiagram
    autonumber
    participant A as 设备 A (NAT 内)
    participant M as 牵线人 M (已同时连着 A 和 B, 或公益引导节点)
    participant B as 设备 B (NAT 内)

    A->>M: 我想连 B, 附上我的候选地址 (加密)
    M->>B: 转交 A 的候选地址
    B->>M: 回复 B 的候选地址 + RTT
    M->>A: 转交 B 的候选地址, 约定倒计时 T
    Note over A,B: 双方在同一时刻 T 互发 QUIC 握手包
    A->>B: UDP 握手 (打开 A 的路由器端口)
    B->>A: UDP 握手 (打开 B 的路由器端口)
    A-->>B: QUIC 直连建立 ✅
    Note over M: 牵线人退出, 全程仅 1~2 KB 流量, 耗时 < 0.5 秒
```

- **牵线人**可以是：已同时连接 A、B 的好友 / 同群设备（熟人图互助），或社区公益引导节点 `--public-rendezvous`，或归属节点。牵线请求受令牌桶限制（默认 `10 次/分钟`、单包 `≤ 2 KiB`）。

#### 7.3.3 心跳保活（维持打洞成果）

运营商与家用路由器常在 `20~30 秒` 静默后回收 UDP 映射，导致"洞"被关上。

```mermaid
stateDiagram-v2
    [*] --> Probing: 打洞成功
    Probing --> Stable: 探测到网关 UDP 超时阈值
    Stable --> Stable: 按周期发送 PING + PADDING
    Stable --> Suspect: 连续 1 个周期未收到 ACK
    Suspect --> Stable: 收到 ACK
    Suspect --> Repairing: 连续 2 个周期未收到 ACK 或本机 IP 变化
    Repairing --> Stable: QUIC 连接迁移 PATH_CHALLENGE 成功
    Repairing --> Rerouting: 迁移失败
    Rerouting --> Stable: 经邻居静默重打洞成功
    Rerouting --> Routed: 重打洞失败, 交给路由层改走多跳 / 树 / 中继
    Routed --> Probing: 后台周期性重试直连成功
```

- **默认周期**：蜂窝 `15 s` / Wi-Fi `25 s` 起跳，可自适应拉长；用户可手动强制 `10s / 15s / 25s / 45s / 自定义`。
- **基带对齐突发**：所有洞口心跳对齐到同一时间槽（`±500 ms` 抖动）一次发完，手机基带"醒一次续全部"，常驻保活时降低 60%+ 耗电。
- 心跳包同时携带 §7.4 路由层的**邻居链路质量摘要**（HELLO），不额外增加唤醒次数。

#### 7.3.4 用户电源与协作策略（`MobilePowerMeshPolicy`）

| 档位 | 定位 | 后台心跳保活 | 帮别人牵线（1~2 KB） | 帮别人转发 / 担任树干 |
| :--- | :--- | :--- | :--- | :--- |
| `Eco` 极致省电 | 续航敏感 | 仅前台会话，锁屏转离线信箱 | 关闭 | 关闭（纯叶子） |
| `Smart` 智能均衡（默认） | 日常 | 前台与插电 Wi-Fi 持续，电池锁屏收缩 | 前台时开启 | 桌面按授权开启；手机仅插电 + Wi-Fi + 手动勾选 |
| `Always-On Direct` 常驻直连 | 零掉线 | 前台服务 + WakeLock，全天候 | 全天候 | 关闭 |
| `Full Mesh Node` 全功能节点 | 极客 / 备用机 | 全天候高频 | 全天候 | **开启**：可作多跳中转、树干、盲中继（可单独限制蜂窝流量与限速） |

### 7.4 自适应覆盖网路由：网状多跳 / 树状 / 混合拓扑

> **一句话原理**：像真实互联网一样分两层——**局部用"交换"（局域网内大家直接互联，或沿一棵树广播）**，**跨区域用"路由"（沿多跳路径逐站转发）**；客户端根据当前网络环境自动挑选最合适的组合，用户也可以手动指定。

#### 7.4.1 借鉴以太网与 IP 网络的概念映射

| 真实网络概念 | ECHO 覆盖网对应 | 作用 |
| :--- | :--- | :--- |
| 以太网网段 / 广播域 | **簇（Cluster）**：同一局域网、同一 IPv6 `/64`、或互相 RTT `< 20 ms` 的一组设备 | 簇内设备可低成本全互联 |
| 交换机 MAC 地址学习 | **邻居表（Neighbor Table）**：通过心跳 HELLO 学习"谁可以直达" | 知道下一跳是谁 |
| 生成树协议 STP / RSTP | **树织网（TreeFabric）**：选举根，形成无环广播树 | 群消息无环高效扇出 |
| 根桥选举（Bridge Priority） | **能力评分**：公网可达性 × 在线时长 × 电源档位 × 带宽 | 让最稳的设备当树根 / 树干 |
| IP 路由器 / 网关 | **簇网关（Cluster Gateway）**：每簇选出的对外代表 | 跨簇转发 |
| 路由协议（OSPF / Babel） | **网状路由（MeshRouter）**：基于 Babel 思想的距离矢量协议 | 计算多跳最优路径 |
| TTL / Hop Limit | `hop_limit`（默认 4，最大 8） | 防止环路无限转发 |
| ARP / DNS | mDNS（局域网）+ 信任域 DHT + 归属节点目录 | 由账号 / 设备找到网络位置 |
| BGP 自治系统（AS） | **归属节点联邦域** | 跨节点用户的最终兜底路由 |
| 默认网关 `0.0.0.0/0` | **归属节点 / 离线信箱** | 所有路由都失败时的最后去处 |

#### 7.4.2 三种拓扑形态

```mermaid
flowchart LR
    subgraph MeshMode["① 网状多跳 Mesh Multi-Hop"]
        direction LR
        MA["A"] --- MB["B"]
        MA --- MC["C"]
        MB --- MD["D"]
        MC --- MD
        MC --- ME["E"]
        MD --- MF["F"]
        ME --- MF
    end
    subgraph TreeMode["② 树状 Tree"]
        direction TB
        TR["根 R (公网桌面 / 节点)"] --- T1["枝 1"]
        TR --- T2["枝 2"]
        T1 --- TL1["叶 a"]
        T1 --- TL2["叶 b"]
        T2 --- TL3["叶 c"]
        T2 --- TL4["叶 d"]
    end
```

| 形态 | 结构特点 | 优点 | 缺点 | 最适合 |
| :--- | :--- | :--- | :--- | :--- |
| **① 网状多跳** | 多对多，任意两点可有多条路径 | 抗单点故障；可绕开对称 NAT；可多路径并行传大文件；可强制隔跳隐藏 IP | 路由信息开销较大；需要较多"愿意转发"的设备 | 桌面端多、网络复杂（对称 NAT、跨运营商）、对隐私要求高 |
| **② 树状** | 单根、无环、父子关系 | 广播效率最高（每条消息每台设备只收一次）；叶子极省电 | 根 / 枝故障需重新收敛；路径不一定最短 | 大群广播、纯手机群、弱网 / 省电 |
| **③ 混合** | 簇内网状或全互联 + 簇间树状骨干（或骨干网状） | 兼顾局部低延迟与全局可扩展 | 实现最复杂 | 默认 Auto 模式下的中大型场景 |

**③ 混合拓扑示意（像"多个局域网通过路由器互联"）**：

```mermaid
flowchart TB
    Root(["骨干根: 公网桌面 / Full Mesh Node / 虚拟根 (归属节点)"])

    subgraph C1["簇 1: 家庭局域网 (mDNS 发现)"]
        G1["网关 G1 (桌面)"]
        a1["手机"] --- G1
        a2["平板"] --- G1
        a1 --- a2
    end
    subgraph C2["簇 2: 公司网络 (对称 NAT)"]
        G2["网关 G2 (笔记本)"]
        b1["手机"] --- G2
        b2["台式机"] --- G2
        b1 --- b2
    end
    subgraph C3["簇 3: 4G/5G IPv6 移动设备"]
        G3["网关 G3 (Full Mesh 手机)"]
        c1["手机"] --- G3
        c2["手机"] --- G3
    end

    Root === G1
    Root === G2
    Root === G3
    G1 -. "备用横向链路 (网状)" .- G3
```

- **簇内**：设备 ≤ 8 台时全互联（1 跳）；更多时簇内也用小树或稀疏网状。
- **簇间**：网关之间组成骨干——网关少且稳定时用树（广播高效），网关多且有冗余链路时用网状路由（抗故障）。
- **网关选举**：簇内能力评分最高者当选（类似 OSPF 的 DR 选举），并选出备份网关（BDR），主网关下线 `< 1 秒` 切换。

#### 7.4.3 拓扑策略自动选择

用户可选的策略：`Auto`（默认）/ `PreferDirect` / `MeshMultiHop { max_hops }` / `Tree` / `Hybrid`。`Auto` 的决策流程：

```mermaid
flowchart TD
    Start(["要把数据送到目标"]) --> Q0{"目标是 单人 还是 群?"}

    Q0 -->|"单人 (单聊 / 多端同步)"| U1{"能直连?<br/>同局域网 / IPv6 / 打洞成功"}
    U1 -->|"能"| Direct["⚡ 直连 1 跳"]
    U1 -->|"不能"| U2{"开启了 IP 隐私护盾?"}
    U2 -->|"是"| Priv["🕸 强制网状多跳 ≥ 2 跳<br/>只经过可信设备"]
    U2 -->|"否"| U3{"路由表中有<br/>到目标的多跳路径?"}
    U3 -->|"有, 且 ≤ max_hops"| Multi["🕸 网状多跳"]
    U3 -->|"没有"| U4{"目标在线?"}
    U4 -->|"是"| HomeRelay["🏠 归属节点盲中继"]
    U4 -->|"否"| Box["📮 离线信箱"]

    Q0 -->|"群"| G1{"在线设备数"}
    G1 -->|"≤ 8"| Full["全互联 Full Mesh 1 跳"]
    G1 -->|"9 ~ 数千"| G2{"群内有可担任树干的设备?<br/>公网桌面 / Full Mesh Node"}
    G2 -->|"有, 且分布在多个簇"| Hyb["混合: 簇内直连 + 簇间树骨干"]
    G2 -->|"有, 集中在少数网络"| GTree["🌳 树状 + Gossip 补缺"]
    G2 -->|"没有 (纯手机群)"| VRoot["🌳 树状, 归属节点做虚拟根<br/>手机仅维持 2~3 个邻居"]
```

**环境信号 → 拓扑偏好对照**：

| 网络环境信号 | 偏向 | 理由 |
| :--- | :--- | :--- |
| 同局域网设备多（mDNS 发现） | 簇内全互联 | 局域网带宽大、零外网流量 |
| 双方均为对称 NAT 且无 IPv6 | 网状多跳 | 打洞失败，经第三方可信设备转发 |
| 群内大量手机 + 电池供电 | 树状 | 叶子只需维持 1 条上行连接，最省电 |
| 有多台公网桌面 / Full Mesh Node | 混合或网状骨干 | 有足够冗余转发能力 |
| 高丢包 / 弱网 | 树状 + 较短路径 | 减少路由控制开销 |
| 开启 IP 隐私护盾 | 网状多跳（≥ 2 跳） | 让对方看不到自己真实 IP |
| 大文件传输 | 网状多路径并行 | 多条路径同时传不同分片，聚合带宽 |
| 计费网络（按流量） | 不担任任何中转 | 保护用户流量 |

#### 7.4.4 网状多跳路由：工作原理

```mermaid
sequenceDiagram
    autonumber
    participant A as A (发送方)
    participant R1 as R1 (中转, 好友桌面)
    participant R2 as R2 (中转, 同群 Full Mesh 手机)
    participant B as B (接收方)

    Note over A,B: 准备阶段: 邻居通过心跳 HELLO 交换链路质量, 周期广播路由更新 (只在信任域内)
    A->>A: 查路由表: 到 B 的最优路径 A→R1→R2→B, 代价 = 85
    A->>A: 建立分层盲电路: 每层只对下一跳可见 (洋葱式包裹路由头)
    A->>R1: Routed 帧 (hop_limit=4, 外层仅 R1 可解出 "下一跳 R2")
    R1->>R2: 剥一层, hop_limit=3, 仅知道上一跳 A 与下一跳 R2
    R2->>B: 剥一层, hop_limit=2, 仅知道上一跳 R1 与下一跳 B
    B->>B: 解开最内层 → 端到端密文 → 棘轮解密
    B-->>A: 端到端 ACK 沿反向电路返回
    Note over R1,R2: 中转者只看到加密包和相邻一跳, 不知道 A 和 B 是谁在聊
```

**路由计算要点**：

| 机制 | 说明 |
| :--- | :--- |
| 链路代价 `link_cost` | `RTT(ms) × (1 + 丢包率×10) + 电源惩罚 + 计费网络惩罚 + 中转负载惩罚`；手机电池供电时惩罚显著，避免被选为中转 |
| 路由协议 | 借鉴 **Babel（RFC 8966）** 距离矢量：序列号 + 可行性条件（Feasibility Condition）**从机制上避免路由环路**，收敛快、适合移动无线环境 |
| 路由传播范围 | **仅在信任域内**：好友、同群成员、自己名下设备、用户勾选的公共志愿节点；陌生人无法探测本机 |
| 跳数上限 | 默认 `hop_limit = 4`，最大 `8`；每跳减一，归零即丢弃 |
| 备份路径 | 每个目的地保留 1 条主路径 + 1 条不相交备份路径，主路径失败毫秒级切换 |
| 多路径 | 大文件分片可同时走 2~3 条路径，接收端按 Merkle 分片校验重组 |
| 路由更新 | 链路变化时触发增量更新；平时随心跳捎带，无额外唤醒 |
| 黑洞检测 | 端到端 ACK 统计路径投递率；某中转持续丢包则降低其信誉并绕开 |

#### 7.4.5 树状分发：工作原理（类比 RSTP）

```mermaid
flowchart TD
    E1["1. 所有候选设备广播 TreeAdvert<br/>(能力评分 + 设备 ID 哈希)"] --> E2["2. 评分最高者成为根<br/>(平分时比较 ID 哈希)"]
    E2 --> E3["3. 每台设备选一个到根代价最小的邻居做父节点"]
    E3 --> E4["4. 其余冗余连接进入 '备用' 状态 (不转发, 防环)"]
    E4 --> E5["5. 根周期性下发 TreeAdvert, 子节点据此确认树健康"]
    E5 --> E6{"父节点失联?"}
    E6 -->|"是"| E7["立即启用备用连接作为新父节点<br/>目标收敛 < 1 秒"]
    E6 -->|"否"| E5
    E7 --> E5
```

**树中连接（端口）的状态**：

```mermaid
stateDiagram-v2
    [*] --> Discarding: 新连接建立
    Discarding --> Learning: 收到合法 TreeAdvert
    Learning --> Forwarding_Parent: 被选为到根最优路径
    Learning --> Forwarding_Child: 对方选我为父
    Learning --> Alternate: 冗余路径, 待命
    Alternate --> Forwarding_Parent: 原父节点失联, 快速切换
    Forwarding_Parent --> Discarding: 链路断开
    Forwarding_Child --> Discarding: 链路断开
```

- **能力评分**：公网可达（+40）、`Full Mesh Node` 档位（+30）、桌面插电（+20）、连续在线时长（每小时 +2，上限 +20）、上行带宽档位；电池手机、计费网络评分归零（只能做叶子）。
- **扇出上限**：树干节点默认最多 `16` 个子节点（可在 `Uncapped` 模式下调高），超出时自动分裂出新的枝。
- **Gossip 补缺**：叶子节点定期与 1~2 个非父邻居交换"最近收到的消息 ID 摘要"，发现漏收则补拉，弥补树结构单路径的丢包。
- **虚拟根**：纯手机群没有合格树根时，归属节点的零知识广播扇出器担任虚拟根；一旦有合格设备上线，自动把根交还给 P2P 树。

#### 7.4.6 路由层的安全护栏

```mermaid
flowchart LR
    In["收到路由控制包 / 转发请求"] --> S1{"发送方在信任域内?"}
    S1 -->|"否"| Drop["丢弃"]
    S1 -->|"是"| S2{"设备证书签名有效<br/>且未被吊销?"}
    S2 -->|"否"| Drop
    S2 -->|"是"| S3{"hop_limit > 0<br/>且未超速率配额?"}
    S3 -->|"否"| Drop
    S3 -->|"是"| S4{"本机电源 / 流量策略<br/>允许转发?"}
    S4 -->|"否"| Reject["回复 '拒绝中转', 发送方另选路径"]
    S4 -->|"是"| Fwd["盲转发到下一跳<br/>(仅 ECHO 加密帧, 绝不访问外部网址)"]
```

1. **签名路由公告**：所有 `RouteUpdate` / `TreeAdvert` 由设备签名密钥签名，防止伪造路由劫持流量。
2. **盲电路**：洋葱式逐跳路由头 + 一次性盲化电路令牌，中转者不知道端点身份。
3. **配额与限速**：沿用 NAT 表保护（默认 `128~256` 并发槽、`≤ 30 次/秒`、上行带宽配额）；进阶用户可开启 `Uncapped / Power-User Override`。
4. **Not an Exit Node**：只在 ECHO 设备间转发 `EchoFrameV2` 密文，**绝不代理访问任何外部 IP / 网址**。
5. **优雅摘除**：退出 / 休眠前广播撤销路由，`200 ms` 内把活跃流移交备份路径。

### 7.5 三层协作资源池（谁可以帮忙打洞 / 转发）

```mermaid
flowchart TB
    subgraph Pool1["第 1 层: 固定公益服务器 (冷启动入口)"]
        R1["echo-server --public-rendezvous<br/>7x24h, 只转发打洞坐标, 不落盘"]
    end
    subgraph Pool2["第 2 层: 好友与同群 (桌面端默认加入)"]
        R2["只对已建立关系的设备开放<br/>牵线 / 多跳中转 / 树干"]
    end
    subgraph Pool3["第 3 层: 全网公共志愿节点 (手动 Opt-in)"]
        R3["自动体检: 公网可达 + 连续稳定 20 分钟<br/>NAT 表保护 / Not an Exit Node / 优雅摘除"]
    end
    Pool1 --> Pool2 --> Pool3
```

- 路由层的**信任域**＝第 2 层 +（用户勾选时）第 3 层；第 1 层只做打洞协调，不参与多跳转发。

### 7.6 纯手机场景（无桌面设备）的组网链路

```mermaid
flowchart LR
    S(["两部手机要通信"]) --> L1{"同一 Wi-Fi / 热点?"}
    L1 -->|"是"| D1["mDNS 发现, 局域网直连"]
    L1 -->|"否"| L2{"双方有公网 IPv6?"}
    L2 -->|"是"| D2["IPv6 同时打开 (Simultaneous Open) 直连"]
    L2 -->|"否"| L3{"有在线好友手机可牵线 / 中转?"}
    L3 -->|"牵线成功"| D3["打洞直连"]
    L3 -->|"打洞失败"| D4["经 Full Mesh Node 手机多跳中转"]
    L3 -->|"无可用协作者"| L4["800 ms 超时后"]
    L4 --> D5["归属节点盲中继 / 公益微中继 128 Kbps"]
```

### 7.7 加密离线信箱：来源真实性与唯一性

> **一句话原理**：信箱像一个"只认投递许可、不认识寄件人"的邮局；真伪由收件人自己用密码学验证；同一封信无论走几条路到达，都只会显示一次。

**投递与取件流程**：

```mermaid
sequenceDiagram
    autonumber
    participant A as 发送方
    participant S as 归属节点信箱
    participant DB as ServerStore
    participant B as 接收方 (稍后上线)

    A->>S: 投递 (DeliveryCapability 盲令牌 + 外层密文)
    S->>S: 校验令牌合法 (不知道 A 是谁)
    S->>DB: 计算 envelope_id = BLAKE3(ECHO-v2-ENV, queue_id, ciphertext)
    alt (queue_id, envelope_id) 已存在
        S-->>A: 幂等返回成功 (弱网重传不重复存储)
    else 新信封
        DB->>DB: 分配单调递增 mailbox_seq 并落盘
        S-->>A: 投递成功
    end
    B->>S: 上线, 按 mailbox_seq 游标拉取
    S-->>B: 批量返回密文
    B->>B: 验真 + 解密 + 去重
    B->>S: BatchAck (已安全入库到 seq N)
    S->>DB: 删除 seq ≤ N 的信封
```

**来源真实性（两层）**：

| 层 | 谁来验 | 怎么验 |
| :--- | :--- | :--- |
| 服务端准入层 | 节点 | 好友 / 群成员持 Sealed Sender `DeliveryCapability` 盲令牌（可按队列吊销）；陌生人首条请求进 `StrangerRequestBox`，需联邦节点背书或 Client Puzzle PoW |
| 客户端验真层 | 接收方设备 | 首包验 `AccountRootKey` 双签设备证书；单聊后续由棘轮 AEAD + AAD 验证；群聊由 PQ-MLS 叶子混合签名 + `MembershipTag` 验证 |

**唯一性 / 防重放（三级）**：

```mermaid
flowchart LR
    In["一条消息到达<br/>(可能经直连、多跳、树、信箱多路重复到达)"] --> L1{"第 1 级 信箱幂等<br/>(queue_id, envelope_id) 唯一"}
    L1 --> L2{"第 2 级 棘轮单次密钥<br/>该密钥是否已消费?"}
    L2 -->|"已消费"| R1["拒收 (重放)"]
    L2 -->|"未消费"| Dec["解密后立即清零密钥"]
    Dec --> L3{"第 3 级 本地逻辑 ID<br/>UNIQUE(conv, sender, device, msg_id)<br/>+ 墓碑表"}
    L3 -->|"重复 / 已撤回 / 已焚毁"| R2["静默丢弃"]
    L3 -->|"新消息"| Show["入库并显示"]
```

---

## 8. 文件传输、消息交互与音视频通话

- **分片加密文件**：按 `1 MiB` 切片，BLAKE3 Merkle 树逐块 AEAD 加密，支持边下边播、断点续传、秒传校验；v2.1 起可经 §7.4 **网状多路径**并行传输不同分片。图片附带加密 `ThumbHash` 预览。
- **消息交互**：引用回复、多次编辑（本地保留编辑历史）、双向撤回（`SignedTombstone`）、表情回应、阅后即焚（到期 SQLCipher 安全覆写并写入墓碑表）。
- **音视频通话**：P2P WebRTC / QUIC Media + `SFrame` 帧级端到端加密（Opus / VP9 / AV1），通话界面显示 4 枚 Emoji 安全校验码。通话路径优先直连；无法直连时路由层优先选择**跳数最少、RTT 最低**的路径（实时流 `hop_limit` 上限为 2）。

```mermaid
flowchart LR
    F["原始文件"] --> Split["切成 1 MiB 分片"]
    Split --> Enc["每片独立 AEAD 加密"]
    Enc --> Merkle["构建 BLAKE3 Merkle 树<br/>根哈希写入消息"]
    Merkle --> P1["路径 1: 直连"]
    Merkle --> P2["路径 2: 多跳 R1"]
    Merkle --> P3["路径 3: 多跳 R2"]
    P1 --> Recv["接收端逐片校验 + 解密 + 重组"]
    P2 --> Recv
    P3 --> Recv
```

---

## 9. 动态库拆分与跨库 C-ABI 边界

### 9.1 Flutter 下的加载结构

> **一句话原理**：Flutter 只认识一个入口库 `libecho_bridge`；它再像"总管"一样校验并加载其余动态库；私钥所在的 `libecho_crypto` 只把"编号"借给别人用。

```mermaid
flowchart TB
    Dart["Flutter App (Dart AOT)"] -->|"DynamicLibrary.open"| BridgeLib["libecho_bridge<br/>FRB API + echo-core 静态链接<br/>DynamicLibLoader"]

    BridgeLib -->|"启动时 dlopen / LoadLibraryExW<br/>先校验 BLAKE3"| LibCrypto["libecho_crypto<br/>私钥保险箱"]
    BridgeLib -->|"启动时加载"| LibStorage["libecho_storage<br/>隐藏符号 SQLCipher"]
    BridgeLib -->|"启动时加载"| LibNet["libecho_net<br/>QUIC + 自适应路由"]
    BridgeLib -.->|"首次通话懒加载"| LibAV["libecho_av"]
    BridgeLib -.->|"启用模组懒加载"| LibWasm["libecho_wasm_runtime"]

    LibCrypto --> Abi["echo-ffi-abi<br/>零逻辑 C-ABI 类型"]
    LibStorage --> Abi
    LibNet --> Abi
    LibAV --> Abi
    LibWasm --> Abi
    BridgeLib --> Abi
```

### 9.2 动态库职责矩阵

| 产物 | Crate | 类型 / 加载时机 | 职责 | 拆分收益 |
| :--- | :--- | :--- | :--- | :--- |
| `echo-ffi-abi` | `crates/echo-ffi-abi` | `rlib`（编译期契约） | `#[repr(C)]` 结构、`EchoStatus`、世代句柄、释放函数签名 | 斩断动态库间 Rust ABI 耦合 |
| `libecho_bridge` | `crates/echo-bridge`（链接 `echo-core`） | `cdylib`，Flutter 启动加载 | 生产级 `ProductionEngine`、`dart:ffi` C-ABI、主题校验、`127.0.0.1` 媒体回环流 | Dart 唯一原生入口，零秘密越界 |
| `libecho_crypto` | `crates/echo-crypto` | `cdylib`，启动必选 | 全部经典 + 抗量子算法、组合器、OPAQUE、PQXDH/SPQR、PQ-MLS、`mlock` 私钥池 | **私钥永不离开本库地址空间** |
| `libecho_storage` | `crates/echo-storage` | `cdylib`，启动必选 | 私有静态 SQLCipher + FTS5、读写池、群体提交、墓碑表、加密分片池 | 隐藏 `sqlite3_*` 符号，防系统明文 SQLite 抢占 |
| `libecho_net` | `crates/echo-net` | `cdylib`，启动必选 | QUIC、STUN、DCUtR、心跳、盲中继、**`route` 自适应路由（Mesh / Tree / Hybrid）** | 网络栈独立压测，与服务端共享帧传输 |
| `libecho_av` | `crates/echo-av` | `cdylib`，首次通话懒加载 | WebRTC / QUIC Media、编解码、AEC、`SFrame` | 文字聊天冷启动更快、常驻内存更小 |
| `libecho_wasm_runtime` | `crates/echo-wasm-host` | `cdylib`，启用模组懒加载 | `wasmtime`（JIT / AOT）、Fuel、内存配额、WIT 宿主 | 零模组用户不加载 10MB+ 引擎 |
| `echo-server` | `crates/echo-server` | `bin` | 注册验证、**持久化存储（SQLite / MariaDB + Redis）**、PreKey 目录、打洞协调、离线信箱、联邦路由 | 单二进制，容器化部署 |

### 9.3 跨库 FFI 五条铁律

1. **只用 C-ABI**：动态库统一 `crate-type = ["cdylib", "rlib"]`，导出 `#[no_mangle] pub unsafe extern "C" fn echo_<module>_*`；绝不跨库传递 `String` / `Vec<T>` / `Result` / `Box<dyn Trait>` / `tokio` 句柄。（FRB 只作用于 Dart ↔ `libecho_bridge` 这一层，不跨越其他动态库。）
2. **谁分配谁释放**：跨库返回缓冲区封装为带 `free_fn` 的 `EchoOwnedBytes`（防 Windows 多 CRT 堆崩溃）。
3. **Panic 不越界**：每个 `extern "C"` 入口包裹 `echo_ffi_guard!`，Panic 转换为 `EchoStatus::ErrInternalPanic (-99)`。
4. **防劫持加载**：Windows `LoadLibraryExW(abs_path, LOAD_LIBRARY_SEARCH_APPLICATION_DIR)`，Linux / Android `dlopen(abs_path, RTLD_NOW | RTLD_LOCAL)`；加载前校验 BLAKE3 清单（Release 叠加双重签名）。
5. **符号隐藏 + 无锁回调**：非导出符号默认隐藏，`libecho_storage` 零导出 `sqlite3_*`；跨库异步事件写入无锁环形队列，严禁持锁回调。

**各平台动态库放置位置**：

| 平台 | Flutter 产物中的位置 |
| :--- | :--- |
| Linux | `build/linux/x64/release/bundle/lib/*.so` |
| Windows | `build/windows/x64/runner/Release/*.dll`（与 `echo.exe` 同目录） |
| Android | `android/app/src/main/jniLibs/<abi>/*.so`（`arm64-v8a` / `armeabi-v7a` / `x86_64`） |

### 9.4 C-ABI 契约模板（`crates/echo-ffi-abi/src/lib.rs`）

```rust
#![deny(unsafe_op_in_unsafe_fn)]
use core::ffi::c_void;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchoStatus {
    Ok = 0,
    ErrInvalidArg = -1,
    ErrInvalidHandle = -2,
    ErrCryptoVerifyFailed = -10,
    ErrReplayDetected = -11,
    ErrStorageIo = -20,
    ErrNetworkUnreachable = -30,
    ErrNoRoute = -31,          // v2.1: 路由层无可用路径
    ErrHopLimitExceeded = -32, // v2.1: 多跳超过 hop_limit
    ErrPermissionDenied = -40,
    ErrQuotaExceeded = -41,
    ErrInternalPanic = -99,
}

/// 世代索引不透明句柄：高 32 位 generation，低 32 位 slot index，杜绝 ABA 与 Use-After-Free
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EchoHandle(pub u64);

#[repr(C)]
pub struct EchoByteView {
    pub ptr: *const u8,
    pub len: usize,
}

/// 跨 DLL 堆归属自描述缓冲区：释放时必须调用由分配方动态库填入的 free_fn
#[repr(C)]
pub struct EchoOwnedBytes {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
    pub free_fn: Option<unsafe extern "C" fn(ptr: *mut u8, len: usize, cap: usize)>,
}

pub type EchoEventCallback = unsafe extern "C" fn(user_ctx: *mut c_void, event_type: u32, payload: EchoByteView);

#[macro_export]
macro_rules! echo_ffi_guard {
    ($body:block) => {
        match ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(move || $body)) {
            Ok(status) => status,
            Err(_) => $crate::EchoStatus::ErrInternalPanic,
        }
    };
}
```

---

## 10. 性能工程

### 10.1 量化红线（SLO）

| 维度 | 目标 | 验证手段 |
| :--- | :--- | :--- |
| 冷启动至可交互（不含懒加载库） | Linux / Windows `< 400 ms`；Android `< 700 ms`（Flutter AOT + 延迟初始化非首屏模块） | 启动 Trace 打点 / `flutter run --trace-startup` |
| 空闲常驻内存（RSS） | Rust 原生层 `< 45 MB`；**整体 `< 110 MB`**（无 WebView） | `heaptrack` / Android Profiler / DevTools Memory |
| `Echo-Balanced` 单条加解密 | 均值 `< 0.5 ms`，P99 `< 2.0 ms` | `criterion`（Release LTO） |
| 本地 SQLCipher 批量入库 | `≥ 25,000 msg/s`；10 万条 FTS5 检索 `< 25 ms` | `echo-storage` 压测 |
| 列表滚动帧率 | 恒定 `60 / 120 FPS`，单帧 UI + Raster `< 8 ms`（120Hz） | DevTools Performance / `--profile` |
| 服务端登录 / 鉴权 | `sqlite` 档 P99 `< 20 ms`（单机 500 req/s）；`mariadb_redis` 档缓存命中 P99 `< 5 ms` | `echo-server` 基准 + k6 压测 |
| 路由收敛 | 单跳链路失效切换备份路径 `< 300 ms`；树父节点失效重收敛 `< 1 s` | `echo-net` 网络仿真测试（netns + tc 丢包 / 延迟注入） |

### 10.2 五大工程手段

1. **线程池隔离**：`tokio` 工作线程只做非阻塞 I/O（单次 `poll < 200 µs`）；Argon2id / PQC / 大块 BLAKE3 进入 `CryptoComputePool`；大密文抗量子棘轮后台预封装 + 分片捎带。Dart 侧 JSON 解析、图片解码等放后台 isolate，主 isolate 只做布局绘制。
2. **零拷贝 + QUIC 四级流优先级**：`bytes::Bytes` + Slab 缓冲池；`P0 > P1 > P2 > P3`；`< 192 B` 与高熵格式跳过压缩。FRB 二进制数据一律 `ZeroCopyBuffer`。
3. **SQLCipher 读写分离 + 群体提交**：`WAL` / `synchronous=NORMAL` / `cache_size=-16000`；`1 Writer + N Readers`，`10 ms` 或 `200 ops` 合并为单事务；媒体不入 `BLOB`。
4. **Flutter 渲染优化**：`SliverList.builder` 按需构建 + `RepaintBoundary` 隔离气泡；气泡高度预估缓存；`ThumbHash` 首帧占位；主题切换只替换 `ThemeExtension`，`const` Widget 不重建；视图模型快照 `freezed` 不可变 + `select` 精确订阅。
5. **服务端热冷分离**：鉴权、限流、KE 状态走 `HotStore`；冷库写入批量合并（SQLite 档）或连接池 + 只读副本（MariaDB 档）。

---

## 11. 安全工程

### 11.1 纵深防御结构

```mermaid
flowchart TB
    subgraph D1["第 1 道: 传输"]
        T["QUIC / TLS 1.3 + 256B 长度填充"]
    end
    subgraph D2["第 2 道: 路由"]
        R["信任域 + 签名路由公告 + 盲电路 + hop_limit + 配额"]
    end
    subgraph D3["第 3 道: 端到端加密"]
        E["混合 PQC + 三重棘轮 / PQ-MLS + 防降级"]
    end
    subgraph D4["第 4 道: 本地"]
        L["SQLCipher + mlock 私钥池 + Zeroizing + 禁 Core Dump"]
    end
    subgraph D5["第 5 道: 界面与扩展"]
        U["Dart 层零秘密 + 高危操作生物识别确认 + WASM 沙箱"]
    end
    subgraph D6["第 6 道: 服务端"]
        S["OPAQUE + 令牌只存哈希 + 无邮箱落盘 + 热数据禁持久化"]
    end
    D1 --> D2 --> D3 --> D4 --> D5
    D6 -.->|"即使服务端被攻破, 也拿不到明文与可爆破口令"| D3
```

### 11.2 六大安全准则

1. **私钥内存卫生**：私钥 / 助记词 / 口令 / 棘轮密钥 / 数据库密钥一律 `Zeroizing<T>` / `SecretBox<T>`，自定义 `Debug` 输出 `[REDACTED]`；`prctl(PR_SET_DUMPABLE, 0)` + `mlock` / `VirtualLock`；登出 / 被踢立即清零；SQLCipher 开启 `cipher_memory_security` 与 `secure_delete`。
2. **侧信道与防降级**：MAC / 令牌 / 指纹比较一律 `subtle::ConstantTimeEq`；唯一熵源 OS CSPRNG（`clippy::disallowed_methods` 封禁弱随机）；压缩后加密前 256B ISO/IEC 7816-4 填充；策略降级需双方双签确认并插入不可删除的红色告警。
3. **Dart 层"零秘密"约束**：
   - Dart 代码**禁止**直接发起网络请求：通过 `custom_lint` 规则禁止在 `apps/echo_flutter/lib/` 中 import `dart:io` 的 `HttpClient` / `Socket` / `RawDatagramSocket` 及 `package:http` / `package:dio`；
   - **禁止**用 `shared_preferences` / 普通文件保存任何密钥、令牌或聊天明文（仅允许保存 UI 偏好，如窗口尺寸、语言）；
   - 离开聊天页时释放消息快照，后台超过 N 分钟自动清理视图缓存；Android 可选 `FLAG_SECURE` 防截屏 / 最近任务预览；
   - 高危操作（导出助记词、批准新设备、降级加密、安装 / 提权模组、开启公共中继）须经 Rust 侧签发的一次性确认令牌 + `local_auth` 生物识别或 PIN。
4. **恶意输入防御**：分配前校验帧长（控制包 `≤ 64 KiB`，文件块 `≤ 1.1 MiB`，路由控制包 `≤ 16 KiB`）；解压绑定 `max_decompressed_size`；文件名过滤路径穿越、保留设备名、Unicode 双向控制符；缩略图分辨率 `≤ 64 MP`。
5. **服务端存储安全**：SQL 一律参数化（`sqlx` 编译期检查）；数据库账号最小权限（业务账号无 `DROP` / `GRANT`）；Redis 启用 ACL + 仅监听内网 / Unix Socket；"禁止持久化"热数据使用独立无持久化实例；SQLite 文件权限 `0600`。
6. **编译期 `unsafe` 隔离与供应链门禁**：业务 crate（`echo-proto`、`echo-core`、`echo-bridge` 的 API 模块、`echo-server`）`#![forbid(unsafe_code)]`；FFI 边界 `unsafe` 必写 `// SAFETY:`；全局 deny `unwrap` / `expect` / `panic`；`cargo deny` + Dart `pub` 依赖许可证审计（GPLv3 兼容）。

---

## 12. 目录结构与工作包

### 12.1 仓库目录树（v2.1）

```text
ECHO/
├── Cargo.toml                     # Rust Workspace 根配置 (统一 LTO、安全 lints 与依赖版本)
├── deny.toml                      # cargo-deny 许可证 (GPLv3) 与漏洞审计
├── scripts/
│   └── build_linux.sh             # Linux 一键生产构建脚本 (6 个动态库 + 符号校验 + Flutter Release)
├── deploy/                        # MariaDB + Redis Compose 模板与 echo-server.toml 示例
├── .lib/
│   └── flutter_miuix-main/        # HyperOS 4 风格 Flutter 组件库 (path 依赖, 锁定版本)
├── Documents/                     # 架构计划 / 通信协议 / 开发手册 / 部署指南 / 主题与模组指南
├── crates/
│   ├── echo-ffi-abi/              # [rlib] 跨动态库 C-ABI 契约
│   ├── echo-proto/                # [rlib] EchoFrameV2、Protobuf、填充、限额压缩 (+ 多选策略 & Route 消息)
│   ├── echo-crypto/               # [cdylib] libecho_crypto (四维多选题式 N 路组合器 + 私钥保险箱)
│   ├── echo-storage/              # [cdylib] libecho_storage (隐藏符号 SQLCipher + 加密分片池)
│   ├── echo-net/                  # [cdylib] libecho_net
│   │   └── src/route/             #   probe.rs / policy.rs / mesh.rs / tree.rs / cluster.rs
│   ├── echo-av/                   # [cdylib 懒加载] libecho_av
│   ├── echo-wasm-host/            # [cdylib 懒加载] libecho_wasm_runtime
│   ├── echo-core/                 # [rlib] 客户端业务编排
│   ├── echo-bridge/               # [cdylib] libecho_bridge (production.rs + ffi.rs + loopback_media.rs)
│   └── echo-server/               # [bin] 服务端
│       ├── src/store/             #   mod.rs (trait) / sqlite.rs / mariadb.rs / redis_hot.rs / memory_hot.rs / migrate.rs
│       └── migrations/            #   sqlite/ 与 mariadb/ 两套迁移脚本
└── apps/
    └── echo_flutter/              # 唯一官方客户端: Flutter (Linux / Windows / Android)
        ├── lib/presentation/      #   纯文字界面 (认证 / 聊天 / 设置与液体玻璃 / 四维多选加密 / 拓扑 / 设备)
        ├── lib/application/       #   Riverpod 状态与 EchoApi 契约
        ├── lib/infrastructure/    #   dart:ffi 桥接 / 媒体分片加载器 / 平台插件 / UiPrefsStore
        ├── android/               #   含 EchoForegroundService Kotlin 插件与 FLAG_SECURE
        ├── linux/  windows/       #   含 echo_native_libs.cmake 动态库打包钩子
        └── test/
```

### 12.2 AI 代码生成硬性红线（MUST / NEVER）

1. **NEVER** 在生产代码写 `.unwrap()` / `.expect()` / `panic!()` / `todo!()`；Rust 错误经 `thiserror` 映射至 `EchoStatus`；Dart 侧禁止吞异常（`catch (_) {}`）。
2. **NEVER** 跨动态库传递 Rust 标准库堆类型或让 Panic 越过 `extern "C"`。
3. **NEVER** 在 `libecho_crypto` 之外持有、持久化或打印明文私钥；Dart 侧只能拿到 `RustOpaque` 句柄。
4. **NEVER** 让 `echo-storage` 动态链接系统 `libsqlite3`。
5. **NEVER** 在 `tokio` 工作线程或 Flutter 主 isolate 中执行 Argon2id / PQC / 阻塞磁盘 I/O。
6. **NEVER** 在 Dart 层直接发起网络请求，或用 `shared_preferences` / 文件保存密钥、令牌、聊天明文。
7. **NEVER** 用 `==` 比对摘要 / MAC / 令牌，必须恒定时间比较；多选签名验证必须执行全票检查（`ALL-MUST-PASS`），严禁只验其中一项就放行。
8. **NEVER** 把媒体编码为 Base64 或整体 `Uint8List` 跨 FRB 传输。
9. **NEVER** 在服务端冷数据库中写入明文邮箱、明文密码、可离线爆破的口令哈希或会话令牌原文；**NEVER** 将验证码 / KE 状态写入可持久化存储。
10. **NEVER** 转发未签名或来自信任域外的路由公告；**NEVER** 让中转逻辑访问 ECHO 覆盖网以外的任何地址。
11. **MUST** 每个工作包独立通过 `cargo clippy -- -D warnings`、`flutter analyze`（如涉及）、专属测试与 FFI 符号隔离校验后方可集成。

### 12.3 工作包总览

v2.1 四大并行主线（`WP-7` ~ `WP-11`）均已落地并通过验证：

```mermaid
flowchart LR
    subgraph Base["Rust 底座"]
        CoreBase["echo-ffi-abi / echo-proto<br/>crypto / storage / net / av / wasm / core / server"]
    end

    subgraph New["v2.1 四大并行主线"]
        direction TB
        WP7A["WP-7A echo-bridge (dart:ffi 生产后端)"] --> WP7C["WP-7C 平台插件与三端打包"]
        WP7B["WP-7B Flutter 纯文字 UI + 认证 + 液体玻璃设置"] --> WP7C
        WP7B --> WP7D["WP-7D 主题引擎 + 模组 Widget 白名单"]

        WP8A["WP-8A ServerStore + SQLite 档"] --> WP8B["WP-8B MariaDB + Redis 档"] --> WP8C["WP-8C 在线迁移工具 + Compose"]

        WP9A["WP-9A 环境探测 + 拓扑策略"] --> WP9B["WP-9B 网状多跳路由"]
        WP9A --> WP9C["WP-9C 树状分发"]
        WP9B --> WP9D["WP-9D 簇与网树混合拓扑"]
        WP9C --> WP9D

        WP10A["WP-10A 四维多选加密组合器<br/>(N-KEM / m-SIG / p-AEAD / q-KDF)"] --> WP10B["WP-10B 模块化分项 PreKey 目录与多选协商"]
    end

    CoreBase --> WP7A
    CoreBase --> WP8A
    CoreBase --> WP9A
    CoreBase --> WP10A

    WP7C --> WP11["WP-11 全链路联调与跨平台发布"]
    WP7D --> WP11
    WP8C --> WP11
    WP9D --> WP11
    WP10B --> WP11
```

| 工作包 | 目标 | 前置 | 核心交付 | 验收门禁（DoD） |
| :--- | :--- | :--- | :--- | :--- |
| `WP-7A` | `crates/echo-bridge` 生产桥接 | `echo-core` | 生产级 `ProductionEngine`（OPAQUE / BIP-39 / SQLCipher / 四维多选加密）、零依赖 `dart:ffi` C-ABI、主题校验、`127.0.0.1` 256-bit 一次性令牌 HTTP Range 回环流 | `cargo test -p echo-bridge` + `nm -D` 仅导出 `echo_bridge_*` 零私钥泄漏 |
| `WP-7B` | `apps/echo_flutter` 生产 UI | `WP-7A` | `flutter_miuix` 纯文字自适应三栏/单栏布局、认证页（登录/注册/24 词助记词/恢复）、设置页（字体缩放/Monet 配色/HyperOS 4 液体玻璃调节与持久化）、四维多选加密答题卡、拓扑状态页、设备管理 | `dart analyze` 零告警 + `flutter test` + 零 emoji 与零直连网络校验 |
| `WP-7C` | 平台集成 | `WP-7A`, `WP-7B` | 生产 `dart:ffi` 直连；Android 前台保活服务、`FLAG_SECURE`；Linux/Windows 动态库打包钩子与 `scripts/build_linux.sh` | `./scripts/build_linux.sh` 与三端发布流水线 |
| `WP-7D` | 主题与模组渲染 | `WP-7B` | `.echotheme.json` → `EchoThemeTokens` (`ThemeExtension`) + `MiuixColors` 映射 + `EchoGlassSurface`；WASM 卡片 JSON → 白名单 Widget 构建器 | 主题安全校验与恶意卡片 JSON 拒绝测试 |
| `WP-8A` | `ServerStore` + SQLite | 既有 `echo-server` | `store/` trait、SQLite WAL 读写池与群体提交、迁移脚本（含分项 `alg_id` PreKey 表）、`moka` 热数据、进程内吊销广播 | `cargo test -p echo-server --features store-sqlite`（重启后账号可登录、分项一次性 PreKey 并发不重复、吊销即时生效） |
| `WP-8B` | MariaDB + Redis | `WP-8A` | `mariadb.rs`、`redis_hot.rs`、跨实例 Pub/Sub、`SKIP LOCKED` 原子取用、独立无持久化 ephemeral 实例 | `docker compose` 集成测试：双实例并发注册 / 吊销广播 / Redis 宕机降级回源 |
| `WP-8C` | 迁移与运维 | `WP-8B` | `echo-server store migrate`（dry-run / 校验 / 增量追平）、备份方案、`docker-compose.yml` 模板 | SQLite → MariaDB 迁移后全量登录回归测试 |
| `WP-9A` | 探测与策略 | 既有 `echo-net` | `route/probe.rs`（NAT / IPv6 / mDNS / UPnP / 电源）、`route/policy.rs`（§7.4.3 决策 + 用户手动策略）、`Route` / `Routed` 帧 Protobuf | 策略决策表驱动单测（覆盖 §7.4.3 全部分支） |
| `WP-9B` | 网状多跳 | `WP-9A` | `route/mesh.rs`：Babel 式距离矢量、签名路由公告、洋葱式盲电路、备份路径、多路径分片、黑洞检测 | netns 仿真：6 节点网状拓扑断链切换 `< 300 ms`、无环路、伪造公告被拒 |
| `WP-9C` | 树状分发 | `WP-9A` | `route/tree.rs`：能力评分选根、端口状态机、Alternate 快速切换、扇出上限分裂、Gossip 补缺、虚拟根挂载 / 卸载 | 仿真：根失效重收敛 `< 1 s`、100 节点广播每节点恰收 1 次 |
| `WP-9D` | 簇与混合 | `WP-9B`, `WP-9C` | `route/cluster.rs`：簇发现与网关 / 备份网关选举、簇内全互联 + 簇间骨干；与 PQ-MLS 群聊、文件多路径、通话低跳数约束集成 | `cargo test --workspace --test e2e_hybrid_topology` |
| `WP-10A` | 四维多选加密组合器 | 既有 `echo-crypto` | `MultiSelectCryptoPolicy` Protobuf 与规范哈希；$N$ 路并联 KEM 组合器、$m$-of-$m$ 全票签名器、$p$ 层套娃 AEAD 串联器、$q$ 路链式 KDF；多 PQC 轮转摊销棘轮 | `cargo test -p echo-crypto --release`（覆盖单选 / 双选 / 4 选异构组合、剥离单签必拒、任意层 Tag 篡改必拒） |
| `WP-10B` | 分项密钥池与多选协商 | `WP-10A`, `WP-8A` | 模块化分项 `KeyPool` 生成与上传、按勾选算法列表拉取组装 PQXDH、冷门大公钥按需在线交换、双方多选交集协商与防降级全票签名门禁 | 端到端测试：纯经典、双混合、三重异构 PQC + 三层套娃 AEAD 会话建链与中途重协商 |
| `WP-11` | 全链路联调与发布 | `WP-7C/7D`, `WP-8C`, `WP-9D`, `WP-10B` | 三平台全链路回归、性能 SLO 基准核验、文档终审与发布签名流水线 | 全量 CI 绿灯 + `cargo deny check` + 发布产物签名校验 |

---

## 13. 风险与待决策事项

| # | 风险 / 待决策 | 影响 | 当前建议 |
| :--- | :--- | :--- | :--- |
| 1 | `flutter_miuix` 为社区项目（Apache-2.0，与 GPLv3 兼容），且含 HyperOS 设计语言商标声明 | 上游停更或风格争议 | 以 path 依赖锁定版本于 `.lib/`；`presentation/` 通过自有 `Echo*` 组件包装，必要时可替换为 Material 3 |
| 2 | 媒体回环流服务引入本地端口 | 本机其他进程理论上可尝试访问 | 仅监听 `127.0.0.1`、256-bit 一次性令牌、单次会话有效；后续评估 `media_kit` 自定义数据源替代 |
| 3 | 网状多跳增加中转设备流量与耗电 | 用户抱怨 | 默认仅桌面插电设备与 `Full Mesh Node` 参与中转；电池 / 计费网络永不中转；设置页实时显示"已为他人转发流量" |
| 4 | 路由信息可能泄露社交图谱 | 隐私 | 路由公告只在信任域内传播，盲电路隐藏端点；IP 隐私护盾强制多跳 |
| 5 | `email_dedup = keyed_hmac` 是否默认开启 | 防刷 vs 匿名 | **默认关闭**，由节点管理员显式开启并在界面提示 |
| 6 | SQLite → MariaDB 阈值（5,000 账号 / 300 写每秒）为经验值 | 选档不准 | `WP-8A` 压测后据实修订 |
| 7 | macOS / iOS 是否纳入 v2.2 | 范围 | Flutter 已具备条件，待社区需求评估 |
