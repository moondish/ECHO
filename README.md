# ECHO — ECHO Ciphers : Hidden Ouroboros (v2.1)

**ECHO** 是一款去中心化、抗量子、跨平台的端到端加密即时通讯软件，遵循 **GPL-3.0-or-later** 开源协议。

---

## 一图了解 ECHO

```mermaid
flowchart LR
    subgraph Device["你的设备"]
        UI["Flutter 界面<br/>(不持有任何秘密)"] <--> Core["Rust 核心<br/>抗量子加密 / 加密数据库 / 自适应组网"]
    end
    Core <-->|"直连 / 网状多跳 / 树状分发"| Peers["好友与群成员设备"]
    Core <-->|"注册验证 / 打洞协调 / 离线信箱"| Node["echo-server 节点<br/>SQLite 或 MariaDB + Redis"]
```

## 核心特性

- **纯 Flutter 跨平台客户端**：Impeller 自绘纯文字界面 + `flutter_miuix` HyperOS 4 组件（可持久化调节液体玻璃材质、模糊半径、不透明度、组件圆角、本地程序化聊天壁纸、可拖拽侧栏宽度、**全局界面等比例缩放**与独立字体缩放、Monet 主题配色，以及透明分类侧栏设置页），通过后台 Worker `Isolate` + `dart:ffi` 同进程非阻塞直连 Rust `libecho_bridge`；Dart 层不持有任何密钥或令牌。
- **多选题式自由组合加密**：在 **KEM 密钥协商、数字签名、对称 AEAD、密钥派生 KDF** 四个维度中，均可像做多选题一样**任意勾选 $1 \sim 4$ 种算法**（$N$ 路并联 KEM 锁、全票通过多签、多层洋葱套娃 AEAD、链式混合 KDF），预设仅作为快捷打勾模板；单聊支持多路 **PQXDH + SPQR 棘轮**，群聊支持 **PQ-MLS**，并在会话详情面板内提供双方一致的抗量子安全指纹（Safety Number / SAS）核验与阅后即焚（Disappearing TTL）。
- **零知识多设备账号与服主可控 PoW**：`uid@node_host` 联邦 ID（同节点用户名严格区分大小写且防多域名/端口别名绕过）、**OPAQUE** 零知识口令认证、注册与登录一次性 BLAKE3 工作量证明（服主可通过配置/CLI 独立控制开关与 `0..=32 bit` 强度）、24 词 BIP-39 助记词恢复、扫码授权新设备、本地每账号独立 **SQLCipher** 加密金库、远程吊销。
- **服务端持久化双档**：个人 / 小团队用 **SQLite**（WAL + 群体提交）单文件零运维；社区 / 机构用 **MariaDB + Redis** 多实例横向扩展（独立无持久化热库）。数据库中不存在明文密码、可爆破口令哈希、明文邮箱或聊天内容。
- **自适应覆盖网路由与实时矢量拓扑画布**：借鉴以太网交换 + IP 路由的分层思想，按网络环境自动选择 **直连 / 网状多跳 / 树状 / 网树混合** 拓扑；支持 **PQ-MLS 群消息成员防环多跳转发**（`relay_path` + TTL 跳数上限 + 群级开关）与客户端内置**实时交互式矢量连接拓扑画布**（绘制本机到归属节点、跨节点联邦、直连好友及多跳群成员的真实连接路径）；NAT 打洞、心跳保活、四档电源协作策略、Sealed-Sender 幂等离线信箱兜底。
- **原生动态库安全隔离**：`libecho_bridge` 入口 + 3 个常驻库（`libecho_crypto` / `libecho_storage` / `libecho_net`）+ 2 个懒加载库（`libecho_av` / `libecho_wasm_runtime`），私钥永不离开加密库地址空间。
- **现代体验与扩展生态**：无外框桌面窗口与自绘拖拽标题栏（原生 GTK 最小化/最大化/关闭）、多账号一键切换、会话文件夹分组、去重/置顶/静音/重命名/草稿/未读徽章/永久删除、服务端 `MailboxWait` 实时推送与双向 E2EE **「已发出 / 已送达 / 已读」** 回执、正在输入/桌面系统通知、日期分割线与连续气泡分组、引用回复/置顶消息/转发/双向 E2EE 编辑与墓碑撤回、端到端加密大文件分片传输（最高 32 MiB + 原生文件选择器 + 剪贴板截图粘贴 + 解密另存为 + 图片灯箱）、PQ-MLS 群成员与纪元管理面板、`libecho_av` SFrame 加密音视频通话（纯文字 4 词 SAS 核验）、纯离线 Markdown 与代码块一键复制、本地密文 SQLCipher FTS5 全局检索（`Ctrl+K`）、闲置自动锁屏 + `.echobak` 加密金库备份 + 本地安全审计日志、`.echotheme.json` 主题与 `.echolang.json` 热加载多语言、`wasmtime`/能力沙箱 5 个实用 WASM 模组（`/poll`/`/todo`/`/meet`/`/calc`/`/roll`）。

---

## 平台支持

| 操作系统 | 状态 | 说明 |
| :--- | :--- | :--- |
| **Linux** | 支持 | Flutter Linux 桌面 + 原生 `.so`（含 `./scripts/build_linux.sh` 一键构建） |
| **Windows** | 支持 | Flutter Windows 桌面 + 原生 `.dll` |
| **Android** | 支持 | Flutter Android + 前台保活服务 / 相机扫码 / 生物识别 / `FLAG_SECURE` |
| macOS / iOS | v2.2 候选 | Flutter 架构已具备条件，按社区需求评估 |

---

## 文档导航

> **📚 [文档总览（OVERVIEW）](./Documents/OVERVIEW.md)** — 全部文档的统一入口、按角色的阅读路径与版本关系，建议从这里开始。

| 文档 | 适合谁 | 内容 |
| :--- | :--- | :--- |
| **[文档总览](./Documents/OVERVIEW.md)** | 所有人（从这里开始） | 文档清单、阅读路径、v2.1 / v2.2 版本关系与进度摘要 |
| **[v2.1 总体架构与实施计划](./Documents/PLAN_v2.1.md)** | 所有人 / 架构评审 | v2.1 冻结基线：架构导览与术语表、Flutter 客户端与液体玻璃设置、四维多选自由加密、账号与注册、服务端双档持久化、自适应组网、工作包 `WP-7 ~ WP-11` |
| **[v2.2 安全加固与新功能计划](./Documents/PLAN_v2.2.md)** | 核心开发者 / 安全审计 | v2.2 缺陷清零、真实协议与后端升级、S2S 联邦、多设备协同、真音视频与 Wasmtime 沙箱路线图（`WP-12 ~ WP-20`） |
| **[开发手册与工程规范](./Documents/DEVELOPMENT.md)** | 开发者 / AI Agent | 环境搭建、目录与依赖、开发工作流、C-ABI 铁律、构建测试命令 |
| **[部署与跨平台打包指南](./Documents/DEPLOYMENT.md)** | 运维 / 节点管理员 | SQLite 与 MariaDB + Redis 部署、迁移、公益引导节点、Flutter 三平台打包 |
| **[通信协议与组网路由规范](./Documents/CPHelp.md)** | 网络 / 协议开发 | `EchoFrameV2`、四维多选加密组合器与分项握手、认证消息、打洞与心跳、Mesh / Tree / Hybrid 路由协议、离线信箱 |
| **[主题包与 WASM 模组指南](./Documents/ThemePackageHelp.md)** | 主题作者 / 模组开发者 | `.echotheme.json` Token 与 Flutter 映射、WIT 沙箱、卡片 Widget 白名单 |

---

## 快速开始（开发者）

```bash
# 1. Rust Workspace 全量测试与静态检查
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 2. Linux 一键构建生产客户端（6 个 Rust 动态库 + 符号校验 + Flutter Release）
./scripts/build_linux.sh
./apps/echo_flutter/build/linux/x64/release/bundle/echo_flutter

# 3. 一键构建并运行服务端 (默认 SQLite 档，支持 --mariadb-redis / --all-stores)
./scripts/build_server.sh
./target/release/echo-server --bind 127.0.0.1:7443 --db ./echo-server.db
# 可选 PoW 策略与强度覆盖（服主可分别控制注册与登录的开关及 0..=32 bit 难度）：
# ./target/release/echo-server --bind 127.0.0.1:7443 --db ./echo-server.db --registration-pow always --registration-pow-bits 20 --login-pow auto --login-pow-bits 16
```

---

## 开源协议

本项目基于 [GNU General Public License v3.0 or later](./LICENSE) 发布。
