# ECHO 文档总览（OVERVIEW）

> 本页是 ECHO 全部文档的统一入口。项目简介与快速开始见根目录 [README.md](../README.md)。
> **当前版本**：基线 `v2.1.0-alpha.1`，正在推进 `v2.2`（见 [PLAN_v2.2.md](./PLAN_v2.2.md) 进度表）。

---

## 1. 我该读哪份文档？

```mermaid
flowchart TD
    Start(["我是..."]) --> Role{"角色"}
    Role -->|"第一次接触 / 想了解架构"| A["PLAN_v2.1.md §0~§2"]
    Role -->|"想知道当前版本修了什么、做到哪"| B["PLAN_v2.2.md"]
    Role -->|"开发者 / AI Agent"| C["DEVELOPMENT.md"]
    Role -->|"节点管理员 / 打包发布"| D["DEPLOYMENT.md"]
    Role -->|"协议 / 网络 / 密码学"| E["CPHelp.md"]
    Role -->|"主题 / 语言包 / WASM 模组作者"| F["ThemePackageHelp.md"]
    Role -->|"Flutter 客户端开发"| G["apps/echo_flutter/README.md"]
```

## 2. 文档清单

| 文档 | 版本 | 适合谁 | 内容 |
| :--- | :--- | :--- | :--- |
| [README.md](../README.md) | 通用 | 所有人 | 项目简介、核心特性、平台支持、快速开始 |
| **[OVERVIEW.md](./OVERVIEW.md)**（本页） | 通用 | 所有人 | 全部文档入口、阅读路径、版本关系 |
| [PLAN_v2.1.md](./PLAN_v2.1.md) | v2.1（**已冻结基线**） | 所有人 / 架构评审 | 架构导览与术语表、Flutter 客户端、四维多选加密、账号注册、服务端双档持久化、自适应组网、`WP-0 ~ WP-11` |
| [PLAN_v2.2.md](./PLAN_v2.2.md) | v2.2（**进行中**） | 核心开发者 / 安全审计 | 缺陷清零、真实协议升级、S2S 联邦、多设备协同、真音视频与沙箱，`WP-12 ~ WP-20` 及进度追踪 |
| [DEVELOPMENT.md](./DEVELOPMENT.md) | 持续维护 | 开发者 / AI Agent | 环境搭建、目录与依赖、开发工作流、`libecho_bridge` C-ABI 符号与铁律、构建测试命令 |
| [DEPLOYMENT.md](./DEPLOYMENT.md) | 持续维护 | 运维 / 节点管理员 | SQLite 与 MariaDB + Redis 部署、`echo-server` CLI 与脚本参考、QUIC TLS 1.3、迁移与三平台打包 |
| [CPHelp.md](./CPHelp.md) | 持续维护 | 网络 / 协议开发 | `EchoFrameV2`、四维多选加密、节点 RPC 与 PoW 线协议、`ECE2`/`ECI4`/`EKP2` 信封、Merkle 域分离与洋葱路由 |
| [ThemePackageHelp.md](./ThemePackageHelp.md) | 持续维护 | 主题作者 / 模组开发者 | `.echotheme.json`、WASM 沙箱与白名单卡片、`.echolang.json` 热加载语言包、`.echobak` 备份格式与斜杠命令 |
| [apps/echo_flutter/README.md](../apps/echo_flutter/README.md) | 持续维护 | Flutter 开发者 | 客户端分层边界、Worker Isolate `dart:ffi` 契约、本地配置路径、Linux Wayland 说明与构建命令 |

## 3. 版本关系

| 文档 | 角色 | 更新策略 |
| :--- | :--- | :--- |
| `PLAN_v2.1.md` | v2.1 架构与实施历史（`WP-0 ~ WP-11`） | 冻结，仅修正错误，不再追加新计划 |
| `PLAN_v2.2.md` | v2.2 加固与新功能（`WP-12 ~ WP-20`） | 活跃，每完成一个工作包即更新 §5 进度表 |
| 其余专题文档 | 持续维护的参考手册 | 随代码变更同步，变更点在 `PLAN_v2.2.md` 对应工作包中登记 |

## 4. v2.2 当前进度（摘要）

| 工作包 | 状态 |
| :--- | :--- |
| `WP-12A` 密码学原语与内存安全 | ✅ 已完成 |
| `WP-12B` 服务端 TLS 与全接口鉴权 | ✅ 已完成 |
| `WP-12C` Bridge 身份绑定与存储可靠 | ✅ 已完成 |
| `WP-12D` 客户端注入与生物识别修复 | ✅ 已完成 |
| `WP-13A` ~ `WP-13D` 并发架构、跨平台、DevOps 与真懒加载 | ✅ 已完成 |
| `WP-14` ~ `WP-16` 核心协议与服务端/网络真实现升级 | ✅ 已完成 |
| `WP-17` 跨节点 S2S 联邦通信 | ✅ 已完成 |
| `WP-18` ~ `WP-20` 多设备、音视频流媒体、互动卡片与桌面打磨 | ✅ 已完成 |

> 权威进度以 [PLAN_v2.2.md §5](./PLAN_v2.2.md#5-工作包执行进度追踪) 为准。

## 5. 常用命令速查

```bash
cargo clippy --workspace --all-targets -- -D warnings   # 静态检查（零警告）
cargo test --workspace                                   # 全量测试
./scripts/build_linux.sh                                 # Linux 一键构建客户端
./scripts/build_server.sh                                # 构建服务端
```

更多命令见 [DEVELOPMENT.md §6](./DEVELOPMENT.md#6-常用构建测试与验收命令)。
