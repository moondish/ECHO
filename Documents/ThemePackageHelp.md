# ECHO v2.1 主题包（`.echotheme.json`）与 WASM 模组开发指南

本文档定义 **ECHO v2.1**（Flutter 客户端）的声明式语义化主题包格式，以及基于 `wasmtime` 组件模型（WIT）的权限沙箱模组开发规范。

> 架构说明：主题包在 Rust 侧严格校验后生成 Flutter `ThemeExtension` 并映射到 `flutter_miuix` 主题（支持与 HyperOS 4 液体玻璃组件参数协同）；WASM 模组卡片完全通过 Flutter 原生 Widget 白名单构建渲染，零 HTML / JS 执行路径。

---

## 1. 声明式主题包（`.echotheme.json`）

### 1.1 主题加载流程

```mermaid
flowchart LR
    F["收到 / 导入<br/>.echotheme.json"] --> V["Rust 侧校验<br/>JSON Schema / 颜色语法 / 数值范围<br/>拒绝 url() 与任何外链"]
    V -->|"不合法"| X["拒绝并提示原因"]
    V -->|"合法"| P["预览模式<br/>仅当前聊天窗口临时应用"]
    P -->|"用户点击 应用"| T["生成 EchoThemeTokens<br/>(Dart ThemeExtension)"]
    T --> M["映射到 MiuixTheme<br/>配色 / 圆角 / 模糊"]
    M --> R["MaterialApp 主题切换<br/>依赖 Token 的 Widget 自动重绘"]
```

### 1.2 设计原则
- **零代码**：主题包只包含声明式语义 Token，不含任何可执行内容。
- **聊天内一键预览**：好友发送的 `.echotheme.json` 可直接点击预览、一键应用，无需重启。
- **安全校验**：严格校验 Schema 与颜色 / 渐变语法；拒绝 `url(...)`、外部字体、图片链接；数值超范围（如模糊半径 `> 64`）一律拒绝。
- **与 Monet 动态取色共存**：主题可声明 `"seedColor"`，由 `flutter_miuix` 生成完整调色板，再由显式 Token 覆盖个别角色。

### 1.3 最小合法主题包示例

```json
{
  "$schema": "https://echo.dev/schemas/echotheme-v2.json",
  "schemaVersion": 2,
  "id": "org.echo.midnight-ouroboros",
  "name": "Midnight Ouroboros",
  "author": "ECHO Community",
  "appearance": "dark",
  "seedColor": "#4ea4f6",
  "tokens": {
    "surface.bgPrimary": "#0e1621",
    "surface.bgSidebar": "#17212b",
    "surface.bgElevated": "#1f2c3a",
    "surface.glassBlurPx": 16,
    "text.primary": "#f5f7fa",
    "text.secondary": "#8b9bb4",
    "accent.primary": "#4ea4f6",
    "accent.pqcBadge": "#38d9a9",
    "accent.danger": "#ff6b6b",
    "bubble.outgoingBg": "linear-gradient(135deg, #2b5278 0%, #244566 100%)",
    "bubble.incomingBg": "#182533",
    "bubble.radiusPx": 14,
    "border.subtle": "rgba(255, 255, 255, 0.08)",
    "route.directColor": "#38d9a9",
    "route.relayColor": "#f59f00"
  }
}
```

### 1.4 Token 命名空间与 Flutter 映射

| 命名空间 | 用途 | Dart 映射（`EchoThemeTokens` 字段） | `flutter_miuix` 关联 |
| :--- | :--- | :--- | :--- |
| `surface.*` | 页面底色、侧边栏、浮层、毛玻璃模糊度 | `surfaceBgPrimary` / `surfaceBgSidebar` / `glassBlur` | `MiuixColorScheme.background` / `surface`、`MiuixTextureBlur` |
| `text.*` | 主文字、次要文字、禁用态 | `textPrimary` / `textSecondary` | `onBackground` / `onSurfaceVariant` |
| `accent.*` | 主交互色、PQC 徽章色、告警 / 降级红 | `accentPrimary` / `accentPqcBadge` / `accentDanger` | `primary` / `error` |
| `bubble.*` | 收发气泡背景（纯色或渐变）、圆角 | `bubbleOutgoing`（`Color` 或 `Gradient`）/ `bubbleRadius` | `MiuixSquircleBorder` 圆角 |
| `border.*` | 分割线、焦点边框 | `borderSubtle` | `dividerLine` |
| `route.*`（v2.1） | 链路状态徽章颜色：直连 / 多跳 / 树 / 中继 / 离线 | `routeDirect` / `routeMesh` / `routeTree` / `routeRelay` / `routeOffline` | — |

**取值语法**：
- 颜色：`#RRGGBB`、`#RRGGBBAA`、`rgba(r, g, b, a)`。
- 渐变：仅支持 `linear-gradient(<角度>deg, <颜色> <百分比>, ...)`，最多 4 个色标，解析为 Dart `LinearGradient`。
- 数值：`*Px` 结尾为逻辑像素，范围由 Schema 约束。

---

## 2. WASM 权限沙箱模组（`libecho_wasm_runtime`）

### 2.1 架构与隔离边界

```mermaid
flowchart TB
    subgraph Flutter["Flutter 界面"]
        Slash["输入框斜杠命令 /poll"]
        CardW["卡片 Widget 白名单构建器"]
    end
    subgraph Core["echo-core (Rust)"]
        Gate["权限门禁<br/>核对 echo-mod.toml 声明"]
    end
    subgraph Sandbox["libecho_wasm_runtime (懒加载)"]
        Mod["模组 .wasm<br/>Fuel 计量 + 16 MiB 内存上限"]
    end
    Keys[("libecho_crypto 私钥<br/>SQLCipher 数据库<br/>网络")]
    Slash --> Gate --> Mod
    Mod -->|"声明式 JSON 组件树"| Gate --> CardW
    Mod -.->|"不可访问"| Keys
```

- **按需懒加载**：零模组用户不加载 `libecho_wasm_runtime`；首次启用时由 `DynamicLibLoader` 校验 BLAKE3 后加载。
- **物理隔离**：模组运行于 `wasmtime` 线性内存沙箱，**永不接触**私钥、数据库原始数据或网络 Socket。
- **资源硬配额**：每次调用受 CPU Fuel 与线性内存上限（默认 `16 MiB`）约束，超限立即终止并返回 `EchoStatus::ErrQuotaExceeded`。

### 2.2 模组清单 `echo-mod.toml`

```toml
[mod]
id = "org.echo.mod.poll"
name = "Encrypted Poll"
version = "0.1.0"
abi_version = 2
entry = "poll_mod.wasm"

[limits]
max_memory_mib = 8
fuel_per_invocation = 500_000

[permissions]
# 最小权限声明；安装或提权需经 Rust 原生层确认令牌 + 生物识别 / PIN
slash_commands = ["/poll"]
custom_card_types = ["org.echo.card.poll.v1"]
composer_transform = false
read_current_conversation_metadata = false
```

### 2.3 WIT 接口

```wit
package echo:mod@2.0.0;

interface host {
    log: func(level: u8, message: string);
    now-ms: func() -> u64;
}

interface guest {
    /// 处理已声明的斜杠命令（如 /poll "晚餐吃什么" "火锅" "烧烤"）
    on-slash-command: func(cmd: string, args: string) -> result<string, string>;

    /// 将自定义结构化卡片载荷转换为声明式 UI Schema JSON
    render-card: func(card-type: string, payload-json: string) -> result<string, string>;
}

world echo-mod-world {
    import host;
    export guest;
}
```

### 2.4 卡片 UI Schema（Widget 白名单）

`render-card` 返回的 JSON 只能使用下列节点类型，客户端将其映射为原生 Flutter Widget；未知类型、超深嵌套（`> 12` 层）或超大节点数（`> 256`）整体拒绝渲染：

| JSON `type` | 映射 Widget | 允许属性 |
| :--- | :--- | :--- |
| `column` / `row` | `Column` / `Row` | `children`、`spacing`、`align` |
| `text` | `Text` | `value`、`style`（`title` / `body` / `caption`） |
| `button` | `MiuixButton` | `label`、`action_id`（回调模组，不可携带 URL） |
| `progress` | `MiuixLinearProgressIndicator` | `value`（0~1） |
| `divider` | `Divider` | — |
| `image` | `Image`（经 `EchoChunkImageProvider`） | `chunk_ref`（**仅限本地已接收的加密分片**，禁止网络图片） |

示例：

```json
{
  "type": "column",
  "children": [
    { "type": "text", "value": "晚餐吃什么？", "style": "title" },
    { "type": "button", "label": "火锅 (3)", "action_id": "vote:0" },
    { "type": "button", "label": "烧烤 (1)", "action_id": "vote:1" }
  ]
}
```

### 2.5 开发与审核约束
1. 模组必须为纯确定性逻辑或仅使用 `host` 接口能力，禁止依赖 WASI 网络 / 文件系统。
2. 卡片输出只能是 §2.4 白名单 JSON 组件树；客户端**不存在 HTML / JS 渲染路径**。
3. 社区分发模组建议使用开发者密钥签名；安装与提权需用户通过原生确认弹窗（Presence Challenge + 生物识别 / PIN）显式授权。

---

## 3. 运行时热加载多语言包（`.echolang.json`）

ECHO 客户端不使用需要重新编译的静态 ARB 文件，而是采用内置字典（`zh-CN`、`en-US`，单测强制 100% Key 对齐）+ 外部 `.echolang.json` 热加载机制。

### 3.1 安全约束与监听目录

| 规则 / 路径 | 规范 |
| :--- | :--- |
| 文件大小上限 | 单文件 `≤ 1 MiB`（`kMaxLangPackBytes`） |
| 词条数上限 | `≤ 10,000` 条（`kMaxLangPackEntries`） |
| `schemaVersion` | 必须为整数 `1` |
| `code` 格式 | 正则 `^[a-zA-Z0-9_-]{2,24}$`（如 `ja-JP`、`zh-TW`、`zh-CN`） |
| Linux 监听目录 | `~/.config/echo/langs/*.echolang.json`（优先 `$XDG_CONFIG_HOME/echo/langs/`） |
| Windows 监听目录 | `%APPDATA%\echo\langs\*.echolang.json` |
| 回退链（Fallback Chain） | `activePack[key] -> fallbackPack[key] -> builtInZhCn[key] -> key` |

- 客户端通过 `Directory.watch()` 实时监听语言包目录，放入或保存 `.echolang.json` 后自动热重载，无需重启。
- 外部语言包的 `code` 若与内置语种（如 `zh-CN`）一致，支持**局部覆写**任意词条，未填写的词条自动沿回退链补齐。
- 设置页支持一键导出完整模板 `.echolang.json` 或直接粘贴 JSON 导入。

### 3.2 语言包 JSON 示例

```json
{
  "schemaVersion": 1,
  "code": "ja-JP",
  "name": "日本語 (Community)",
  "fallback": "en-US",
  "strings": {
    "app.title": "ECHO",
    "common.cancel": "キャンセル",
    "common.confirm": "確認",
    "settings.backupExported": "{count} 件のメッセージを {path} に書き出しました"
  }
}
```

占位符采用 `{name}` 语法（例如 `{count}`、`{path}`、`{error}`），运行时按参数表安全字面替换，不做任何代码求值。

---

## 4. 加密金库备份格式（`.echobak`）

用户可在设置页使用自定义口令（至少 8 字符）将当前账号的会话列表、SQLCipher 消息与消息富元数据导出为离线 `.echobak` 文件，并可跨设备导入合并。

### 4.1 二进制封装布局

```text
+---------------+-------------------+---------------------------------------+
| Magic (4 B)   | Salt (32 B)       | AEAD Ciphertext (变长)                 |
| "ECBK"        | OS CSPRNG 随机盐   | XChaCha20-Poly1305(key, AAD, JSON)    |
+---------------+-------------------+---------------------------------------+
```

- **密钥派生（v2.2）**：`Argon2id`（`m = 16 MiB, t = 2, p = 2`，输出 32 字节），输入绑定域标签 `ECHO-v2.2-LOCAL-VAULT-WRAP`、完整 `account_id`、用户备份口令与 32 字节随机盐；导入时若 Argon2id 解封失败，自动兼容回退尝试 v2.1 `HKDF-BLAKE3` 历史备份。
- **AEAD 与 AAD**：`XChaCha20-Poly1305`，关联数据固定为 `ECHO-v2.1-ENCRYPTED-BACKUP`。

### 4.2 内部明文快照 JSON 结构

```json
{
  "schema_version": 1,
  "account_id": "alice@node.example.org",
  "exported_at_ms": 1798351200000,
  "conversations": [ /* PersistedConversationMeta[] */ ],
  "messages": [ /* StoredMessage[] */ ],
  "msg_meta": { "<msg_id>": { /* StoredMessageMeta */ } }
}
```

导入时按 `conversation.id` 与 `(conversation_id, sender_uid, sender_device_id, msg_id)` 幂等合并，不覆盖已有历史记录，并写入本地加密安全审计日志。

---

## 5. 内置斜杠命令、液体玻璃预设与程序化壁纸

### 5.1 内置 5 个实用 WASM 模组斜杠命令

| 模组 ID | 斜杠命令 | 参数格式 | 卡片类型 | 按钮 `action_id` 约定 |
| :--- | :--- | :--- | :--- | :--- |
| `org.echo.mod.poll` | `/poll` | `问题 \| 选项1 \| 选项2 ...` | `org.echo.card.poll.v1` | `vote:<index>:<option>` |
| `org.echo.mod.todo` | `/todo` | `清单标题 \| 任务1 \| 任务2 ...` | `org.echo.card.todo.v1` | `todo:toggle:<index>:<task>` |
| `org.echo.mod.meeting` | `/meet` | `主题 \| 时间 \| 地点` | `org.echo.card.meeting.v1` | `meet:rsvp:(accept\|tentative\|decline)` |
| `org.echo.mod.calc` | `/calc` | 四则算术表达式（如 `(12+8)*3.5`） | `org.echo.card.calc.v1` | 只读结果卡片 |
| `org.echo.mod.dice` | `/roll` | `NdM`（如 `2d6`）或 `候选项1 \| 候选项2 ...` 抽签 | `org.echo.card.dice.v1` | 只读结果卡片 |

### 5.2 HyperOS 4 液体玻璃 4 档预设与程序化壁纸

客户端 `UiPrefsStore`（`ui_prefs.json`）支持以下纯本地渲染参数（零网络拉取）：
- **液体玻璃预设**：`off`（关闭，零模糊开销）、`subtle`（轻透磨砂）、`balanced`（默认均衡液体玻璃）、`crystal`（高透强折射）；同时允许微调模糊半径（`0..64 px`）、表面不透明度、组件圆角与全局/字体缩放。
- **纯本地程序化聊天壁纸（`ChatWallpaperLayer`）**：通过 `CustomPainter` 离线绘制，支持纯色、极光渐变、几何网格与星云等本地预设，不读取外部图片 URL。
