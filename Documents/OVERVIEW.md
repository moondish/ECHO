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
| [DEVELOPMENT.md](./DEVELOPMENT.md) | v2.1 | 开发者 / AI Agent | 环境搭建、目录与依赖、开发工作流、C-ABI 铁律、构建测试命令、工作包状态 |
| [DEPLOYMENT.md](./DEPLOYMENT.md) | v2.1 | 运维 / 节点管理员 | SQLite 与 MariaDB + Redis 部署、迁移、Flutter 三平台打包 |
| [CPHelp.md](./CPHelp.md) | v2.1 | 网络 / 协议开发 | `EchoFrameV2`、四维多选加密、认证、打洞心跳、Mesh/Tree/Hybrid 路由、离线信箱 |
| [ThemePackageHelp.md](./ThemePackageHelp.md) | v2.1 | 主题作者 / 模组开发者 | `.echotheme.json`、WIT 沙箱、卡片 Widget 白名单 |
| [apps/echo_flutter/README.md](../apps/echo_flutter/README.md) | 通用 | Flutter 开发者 | 客户端目录结构与构建命令 |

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
| `WP-13` ~ `WP-20` | ⬜ 待开始 |

> 权威进度以 [PLAN_v2.2.md §5](./PLAN_v2.2.md#5-工作包执行进度追踪) 为准。

## 5. 常用命令速查

```bash
cargo clippy --workspace --all-targets -- -D warnings   # 静态检查（零警告）
cargo test --workspace                                   # 全量测试
./scripts/build_linux.sh                                 # Linux 一键构建客户端
./scripts/build_server.sh                                # 构建服务端
```

更多命令见 [DEVELOPMENT.md §6](./DEVELOPMENT.md#6-常用构建测试与验收命令)。
