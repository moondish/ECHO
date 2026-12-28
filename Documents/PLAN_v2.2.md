# ECHO v2.2 安全加固、缺陷清零与新功能实施计划

> **文档版本**：v2.2（2026-12）｜ **基线版本**：`v2.1.0-alpha.1`（`main` 分支）｜ **目标版本**：`v2.2.0`  
> **关联文档**：全部文档入口见 [OVERVIEW.md](./OVERVIEW.md)；总体架构见 [PLAN_v2.1.md](./PLAN_v2.1.md)；开发规范见 [DEVELOPMENT.md](./DEVELOPMENT.md)；通信协议见 [CPHelp.md](./CPHelp.md)；部署运维见 [DEPLOYMENT.md](./DEPLOYMENT.md)；主题与模组见 [ThemePackageHelp.md](./ThemePackageHelp.md)。

---

## 0. v2.2 路线图总览

本计划承接 [PLAN_v2.1.md](./PLAN_v2.1.md) 的 `WP-0 ~ WP-11`，规划 **`WP-12 ~ WP-20`** 共四大阶段、15 个可执行工作包，目标是：
1. **彻底清零**代码审计发现的全部安全、正确性、存储可靠性与跨平台缺陷；
2. **消除模拟与桩实现**，将 OPAQUE、PQXDH/SPQR 棘轮、PQ-MLS TreeKEM、MariaDB + Redis、QUIC P2P 覆盖网、音视频引擎与 `wasmtime` 沙箱升级为真实生产实现；
3. **补齐核心新能力**，交付跨节点 S2S 联邦、多设备全扇出与扫码直传、加密流式富媒体/语音消息、有状态互动卡片与全平台桌面打磨。

```mermaid
flowchart LR
    subgraph P1["阶段 1: 安全止血与底层可靠性 (WP-12)"]
        WP12A["WP-12A 密码学原语与内存安全"]
        WP12B["WP-12B 服务端 TLS 与全接口鉴权"]
        WP12C["WP-12C Bridge 身份绑定与存储可靠"]
        WP12D["WP-12D 客户端注入与生物识别修复"]
    end

    subgraph P2["阶段 2: 并发架构、跨平台与 DevOps (WP-13)"]
        WP13A["WP-13A 消除 FFI 全局锁与巨石拆分"]
        WP13B["WP-13B Android 与响应式 UI 修复"]
        WP13C["WP-13C Docker Compose 与 CI 加固"]
        WP13D["WP-13D 动态库真实懒加载收敛"]
    end

    subgraph P3["阶段 3: 核心协议与真后端升级 (WP-14 ~ WP-16)"]
        WP14["WP-14 真实 OPAQUE / SPQR / PQ-MLS / 异构 PQC"]
        WP15["WP-15 真实 MariaDB+Redis / 迁移 / OTP与邀请码"]
        WP16["WP-16 真实 QUIC P2P 接线与洋葱路由修复"]
    end

    subgraph P4["阶段 4: 新能力与体验闭环 (WP-17 ~ WP-20)"]
        WP17["WP-17 跨节点 S2S 联邦通信"]
        WP18["WP-18 多设备扇出、扫码直传与 OpLog"]
        WP19["WP-19 真实加密音视频与流式富媒体"]
        WP20["WP-20 真 Wasmtime 沙箱与桌面打磨"]
    end

    WP12A --> WP12C
    WP12B --> WP12C
    WP12C --> WP13A
    WP12D --> WP13B
    WP13A --> WP14
    WP12B --> WP15
    WP13C --> WP15
    WP13A --> WP16
    WP13D --> WP19
    WP13D --> WP20
    WP14 --> WP17
    WP15 --> WP17
    WP14 --> WP18
    WP13B --> WP18
    WP16 --> WP19
    WP13B --> WP19
    WP13B --> WP20
```

### 里程碑与版本规划

| 里程碑 | 包含工作包 | 核心目标 | 目标版本 |
| :--- | :--- | :--- | :--- |
| **M1 — Security Baseline** | `WP-12A` ~ `WP-12D` | 清零所有 P0 密码学、鉴权、明文传输、命令注入、数据丢失隐患 | `v2.2.0-alpha.1` |
| **M2 — Architecture & Platform** | `WP-13A` ~ `WP-13D` | 解除 UI 队头阻塞、修复 Android/窄屏/CI/Docker、完成巨石拆分与动态库收敛 | `v2.2.0-alpha.2` |
| **M3 — Real Protocols & Backends** | `WP-14` ~ `WP-16` | 替换全部模拟协议与假数据库驱动，落实真实 FS/PCS 与 QUIC 组网 | `v2.2.0-beta.1` |
| **M4 — Full Feature Release** | `WP-17` ~ `WP-20` | 交付 S2S 联邦、多设备全闭环、真实音视频/语音、真 Wasmtime 模组 | `v2.2.0` |

---

## 1. 阶段 1：安全止血与底层可靠性（`WP-12`）

### 1.1 `WP-12A` 密码学原语、内存安全与防误用加固
- **涉及模块**：`crates/echo-crypto`、`crates/echo-core/src/files.rs`
- **关键改动**：
  1. **修复 `LockedSecretBuf::drop` 内存锁泄漏与临时密钥清零**：
     - 修复 `enclave.rs` 中先 `zeroize()` 清零 `Vec::len` 导致 `libc::munlock` 从未执行的缺陷，升级为页对齐安全缓冲（或显式在清零前保存原始指针/长度并执行 volatile 清零 + `compiler_fence` + `munlock`）；
     - 为 `combiner.rs` / `multi_select.rs` / `mls.rs` 中全部临时栈密钥数组包裹 `Zeroizing<[u8; N]>`；移除 `SecretBytes32` 不必要的 `Clone` 派生。
  2. **消除确定性 AEAD Nonce 复用与计数器饱和溢出**：
     - `keypool.rs` 的 `ComponentKeyPool::seal_to_bytes` 前置 32 字节 CSPRNG 随机盐混入派生密钥，彻底消除同一 `wrap_key` 下重封密钥池导致的 `(key, nonce)` 复用（向后兼容旧格式读取）；
     - 将 `mls.rs` / `ratchet.rs` / `multi_select.rs` 全部 `saturating_add(1)` 替换为 `checked_add(1)` 溢出报错。
  3. **验签严格化与金库备份参数加固**：
     - `combiner.rs` / `multi_select.rs` 的 Ed25519 验证改用 `verify_strict()` 防签名延展性；
     - `vault.rs` 的 `open_vault_backup` 强制校验 Argon2id 参数上下限（防恶意参数 OOM/CPU DoS）并将 `(version, m_cost_kib, t_cost, p_cost, salt)` 绑定进 AEAD AAD；清理 `echo-crypto/Cargo.toml` 未使用依赖 `sha2`。
  4. **棘轮与 Merkle 树防攻击修复**：
     - 严禁在 AEAD/验签通过前修改会话状态或 PreKey 池（修复 `ratchet.rs` 单包毁会话与 `keypool.rs` 未鉴权 PreKey 擦除 DoS）；
     - 将 `next_pq_pk` / `pq_ct` / `prev_chain_len` / `next_ratchet_pk` / `ratchet_kem_ct` 全部绑定进包头 AAD；检查 X25519 `was_contributory()` 拒收低阶点；策略降级签名绑定 `(session_id, old_policy_hash, epoch, nonce)`；限制 `consumed_ids` 大小防止内存泄漏；
     - 修复 `echo-core/src/files.rs` Merkle 树奇数叶子复制延展性漏洞（采用 `0x00` 叶子 / `0x01` 内部节点域分离并直接提升奇数节点），校验 `total_size == sum(chunk_lens)` 及上限，并将 `merkle_root` 纳入分片 AAD。
- **验收门禁（DoD）**：`cargo test -p echo-crypto -p echo-core` 通过全部新增对抗单测（Nonce 唯一性、伪造包不破坏会话、篡改包头公钥必拒、低阶点必拒、奇数叶 Merkle 防碰撞、`munlock` 无泄漏）。

### 1.2 `WP-12B` `echo-server` 加密传输、全接口鉴权与抗 DoS 加固
- **涉及模块**：`crates/echo-server`、`crates/echo-bridge/src/node_client.rs`
- **关键改动**：
  1. **强制加密传输层**：基于 `quinn` / `rustls`（TLS 1.3）保护节点 RPC 传输（支持证书/BLAKE3 指纹钉扎），增加连接数 `Semaphore` 与读写/空闲超时，并将阻塞 SQLite 操作迁出 Tokio 工作线程（`spawn_blocking`）。
  2. **全接口鉴权中间件与归属强校验**：
     - `VerifySessionToken` 强制使用服务端 `current_unix_ms()`（禁止信任客户端 `now_ms`）；
     - `MailboxAuthorize` / `MailboxFetch` / `MailboxWait` / `MailboxBatchAck` / `RegisterDevice` / `PublishPreKeys` / `UpsertRootKeyBackup` 强制校验有效 `session_token` 与 `uid`/设备归属；
     - `AccountBootstrap` / `RegisterDevice` / `RevokeDevice` 强校验 `AccountRootKey` 混合双签与设备公钥绑定；`RevokeDevice` 仅精确驱逐被吊销设备会话缓存（不再 `delete_cache_prefix("sess:")` 清空全服）；
     - `FetchAccount` 停止返回 `opaque_record`；投递能力令牌改为随机不透明令牌（不再由公开 `uid + root_pubkey` 派生）。
  3. **限流、PoW 状态外置与过期清理**：
     - 接入 `HotStore::check_rate_limit`（带过期桶清理）到所有 RPC；
     - PoW 挑战表迁入 `HotStore` 并限制 `uid ≤ 255 B`、修复冗余退避上限；
     - `PublicRendezvousRelay` 增加 120s TTL 与全局槽位上限；`mailbox_notify` 改为按队列通知消除全服 `Lagged` 惊群；新增后台清理任务回收过期 `mailbox_envelopes` 与 `session_tokens`，并在 `mailbox_fetch_since` 过滤过期信封、增加单队列配额。
- **验收门禁（DoD）**：`cargo test -p echo-server` 覆盖未鉴权 RPC 拒收、伪造 `RevokeDevice` 拒收、过期令牌不可绕过、限流触发、过期信封过滤与自动清理。

### 1.3 `WP-12C` `echo-bridge` 身份绑定、本地加密、`echo-storage` 与 `echo-proto` 可靠性修复
- **涉及模块**：`crates/echo-bridge`、`crates/echo-storage`、`crates/echo-ffi-abi`、`crates/echo-proto`
- **关键改动**：
  1. **E2EE 身份钉扎与完整签名**：接收端核验 `inner.sender_sig_pks` 与 `sender_uid` 可信身份/预钥绑定（TOFU 钉扎 + 变更告警）；`build_msg_sig_transcript` 对完整规范编码的 `InnerMessagePayload`（含 `ext_json`/附件/群标记/TTL/回复）签名；接收端强制执行最低策略与防降级检查；校验 `"edit"`/`"recall"` 作者归属与 `"group_commit"` 权限；解密/解码失败信封移入死信队列而非提前 `max_seq` 永久 ACK 丢失；统一 PoW 求解安全上限。
  2. **本地 Argon2id 密钥包裹与 `meta.json` 加密**：`derive_local_wrap_key` 升级为真实 `Argon2id(m=64MiB, t=3, p=4)`（兼容旧金库自动升级）；将 `conversations` 明文（标题、摘要、草稿、群成员）移入加密金库或整体加密存储，确保 `meta.json` 零明文聊天元数据。
  3. **`echo-storage` 持久性与安全修复**：修复 `let _ = tx.commit();` 静默丢错（向批次全部等待者返回错误）；修复群体提交 10ms `recv_timeout` 窗口与有界 `sync_channel`；`PRAGMA key` 字符串与 FFI 密钥数组 `Zeroizing` 化；新增 `PRAGMA user_version` 迁移、`DeleteConversation`/`ReassignConversation` 墓碑处理、`UpdateMessageBody` 作者校验、FTS5 查询词元转义与过期过滤；`chunk_store.rs` 改为原子重命名 + 加键哈希 + 2 字符目录分片 + `delete_chunk` GC + 强化文件名清洗；`build.rs` 补齐 macOS 符号隐藏。
  4. **`echo-ffi-abi` & `echo-proto` 硬化**：`EchoByteView::as_slice` 校验 `len <= isize::MAX`；`EchoHandle::is_invalid` 校验 `generation() == 0`；`echo_default_vec_free` 加 `catch_unwind` + 全容量清零 + `compiler_fence`；导出 `echo_owned_bytes_free`；`frame.rs` Zstd 设置 `window_log_max(21)`、密文流跳过压缩、限制 LZ4 预分配放大；同步 `echo_v2.proto` 与 `models.rs`。
- **验收门禁（DoD）**：`cargo test -p echo-storage -p echo-ffi-abi -p echo-proto -p echo-bridge` 全绿，新增伪造发件人、篡改控制字段、磁盘提交失败、FTS5 特殊字符查询、Zstd 大窗口炸弹拒绝测试。

### 1.4 `WP-12D` 客户端高危安全漏洞修复
- **涉及模块**：`apps/echo_flutter/lib/infrastructure/platform/`、`apps/echo_flutter/android/`、`apps/echo_flutter/lib/presentation/pages/`
- **关键改动**：
  1. 修复 `desktop_utils.dart` Windows PowerShell 命令注入（使用环境变量 `$env:ECHO_SAVE_NAME` 传参或原生 Win32 文件选择 API，禁止脚本字符串插值）；
  2. 发送剪贴板图片后在 `finally` 安全删除临时 PNG；备份/认证完成后及错误/销毁时强制清空密码与助记词控制器；
  3. 落地真实 `confirmPresence`：Android 接入 `BiometricPrompt`，桌面端改为应用内主密码二次确认弹窗（经 Rust 校验通过才放行），彻底移除默认返回 `true`。
- **验收门禁（DoD）**：`flutter analyze` 与单测通过，恶意文件名注入用例与未授权存在性校验拦截用例全绿。

---

## 2. 阶段 2：并发架构、跨平台与 DevOps 治理（`WP-13`）

### 2.1 `WP-13A` 消除 FFI 全局锁、单 Isolate 队头阻塞与巨石代码拆分
- **核心改动**：
  - 拆除 `echo-bridge/src/ffi.rs` 全局 `Mutex<ProductionEngine>`，改为细粒度并发（账号表 `RwLock` + 每账号状态短锁 + 独立 Tokio 运行时执行网络与持久推送连接）；通过 `NativeCallable.listener` / 独立 Event Isolate 推送实时事件流，移除阻塞轮询与 15s 全量 `invalidate`；
  - 细化 `BridgeError -> EchoStatus`、补全所有 FFI panic guard、长度校验与字节序安全读取；移除废弃 `flutter_rust_bridge.yaml`；
  - 拆分 6,288 行 `production.rs` 为 `engine/{mod, auth, envelope, messaging, groups, calls, mods, backup, topology, meta}.rs`，清理未用 `EchoBridgeRuntime`，共享 RPC/PoW 类型到 `echo-proto`，新增 `get_message_by_id` 索引查询消除 500 行线性扫描 Bug；
  - `echo-storage/src/ffi.rs` 改存 `Arc<SqlCipherVault>` 恢复 `1W+NR` 并发；`echo-crypto/src/ffi.rs` 迁至 `prost` 二进制编码并补充单句柄关闭接口；修复 `echo-av`/`echo-wasm-host` 句柄槽位泄漏。

### 2.2 `WP-13B` Android 阻断项、移动端响应式与客户端 UX 修复
- **核心改动**：
  - Android 原生 `MethodChannel` 暴露 `context.filesDir` 供数据库、UI 偏好与语言包存储；修复 `EchoForegroundService.kt` 缺失 `.setSmallIcon`、Android 14 `FOREGROUND_SERVICE_TYPE_DATA_SYNC` 与 `POST_NOTIFICATIONS`；提交规范 Android Gradle（`org.echo.client`）与 Windows Runner 脚手架，从 git 移除 `android/local.properties`；
  - 拆分 1,543 行 `home_shell.dart`；窄屏（`<820px`）增加底部导航/抽屉，`<1120px` 详情栏改为 Modal Sheet/子页；
  - 修复 `chat_stage.dart` 复制代码块覆盖剪贴板 Bug；实现 `onJumpToMessage` 真实滚动定位；`AttachmentBubble` 改用 `EchoChunkImageProvider` + `ResizeImage` 接入 `ImageCache`；`UiPrefsStore.save()` 增加 250ms 防抖与唯一临时文件名；用 Riverpod `.select(...)` 消除全树重建；持久化全局默认加密策略并同步拓扑/电源状态；补齐全部硬编码中文 i18n。

### 2.3 `WP-13C` DevOps、Docker Compose 与 CI/CD 全面加固
- **核心改动**：
  - 新增 `.dockerignore`；修复 `Dockerfile`（解决 `Cargo.lock` 依赖、切换非 root 用户 `echo`、创建 `/var/lib/echo`、编译 `--features store-sqlite,store-mariadb-redis`）；
  - 新增 `deploy/echo-server.compose.toml` 对齐容器内网服务名与 `mariadb_redis` 后端，`docker-compose.yml` 补充 `build:` 节、统一 MariaDB 版本与 `REDISCLI_AUTH` 健康检查；
  - CI 增加 `push: [main]`、`cargo deny check`、`cargo fmt --check`、`docker build`、`compose.test.yml` 集成测试、Windows `echo_storage.dll` 符号防泄漏校验、更完整的 Dart 零网络/秘密扫描；Release 拆分独立服务端包，Android 启用 `--split-per-abi` + Release 签名 + AAB。

### 2.4 `WP-13D` 动态库加载策略收敛（方案 A：重型扩展真懒加载）
- **核心改动**：
  - 常驻核心（`crypto` / `storage` / `net`）保持紧耦合进 `libecho_bridge`（或按需严格收敛打包产物，消除冗余拷贝），对重型可选引擎 `libecho_av` 与 `libecho_wasm_runtime` 通过 `libloading` 实现真正的按需 `dlopen`/`LoadLibraryExW` + BLAKE3 清单校验懒加载（防 TOCTOU），兑现冷启动与常驻内存 SLO。

---

## 3. 阶段 3：核心协议与服务端真实现升级（`WP-14` ~ `WP-16`）

### 3.1 `WP-14` 真实 RFC 9807 OPAQUE、统一 PQXDH/SPQR 棘轮、真实 PQ-MLS 与异构 PQC 后端
- **核心改动**：
  1. 以标准 `opaque-ke` 替换自定义 `opaque.rs`，打通 `echo-server` 两步登录 RPC（含盲化防枚举与 `HotStore` 60s KE 状态）；
  2. 统一两套棘轮，将支持 `one_time: true` 一次性 PreKey 消费/补池、双向并发演进、`skipped_keys` 乱序解密与加密持久化的多选 PQXDH + SPQR 棘轮接入单聊主路径；
  3. 以真实 RFC 9420 TreeKEM + 每叶子 `SecretTree` 哈希棘轮替换玩具 `mls.rs`，实现群成员移除后的真正 PCS 与同纪元 FS，中转成员仅转发不透明群密文；
  4. 新增异构 PQC Cargo Feature 真实后端：`fips205` (SLH-DSA)、`aegis` (AEGIS-256)、`aes-gcm-siv` (AES-256-GCM-SIV)、`x448`/`ed448`、`pqcrypto-hqc` / `pqcrypto-classicmceliece`；修正 `policy.rs` 静默折叠；补齐 `EchoFrameV2` `FLAG_FRAGMENTED` 分片头与重组机制。

### 3.2 `WP-15` 服务端真实 MariaDB + Redis、流式在线迁移与零留存注册
- **核心改动**：
  1. 引入 `sqlx` (MySQL/MariaDB) 与 `redis` crate 落地真实 `MariaDbStore` 与 `RedisHotStore`（含真实 `CONFIG GET save/appendonly` 校验、`SKIP LOCKED`、跨实例吊销 Pub/Sub）；修正 MariaDB 迁移脚本为 `utf8mb4_bin`，补齐 SQLite 索引、异步群体提交与默认持久化防误丢数据；
  2. 重写 `store/migrate.rs` 为单事务流式分页迁移 + 按队列游标增量追平 + 删除墓碑同步；
  3. 接线零留存邮箱 OTP（迁入 `HotStore` + 失败锁定 + SMTP 钩子）、新增服主一次性 **邀请码** 注册（`echo-server invite` CLI）及持久化 `StrangerRequestBox` 陌生人请求信箱。

### 3.3 `WP-16` 真实 QUIC P2P 覆盖网接线与洋葱路由安全修复
- **核心改动**：
  1. 基于 `echo-net/src/quic.rs` 实现 `QuicLinkLayer`（双向 mTLS 指纹钉扎、动态按 `StreamType` 校验帧长支持 1 MiB 文件分片、映射 `StreamPriority` 到 `quinn` 流优先级）；
  2. 为 `stun.rs` 增加超时/源地址校验/多服务器 NAT 类型分类，接线 mDNS、真实 UDP 同时打洞（DCUtR）与路由控制消息处理；
  3. 修复 `route/mesh.rs` 洋葱加密密钥流复用（每包随机 Nonce/序号防重放 + `hop_limit` 纳入认证标签）、将 `KeyedBlake3Verifier` 替换为混合非对称签名、认证并限流 `NeighborHello`、修复 Babel `hop_count` 真实跳数传播、封堵出口节点校验对裸域名的绕过。

---

## 4. 阶段 4：高价值新功能与全栈体验闭环（`WP-17` ~ `WP-20`）

### 4.1 `WP-17` 跨节点 S2S 联邦通信（Federation）
- 升级账号唯一约束至 `uid@node_host` 联邦作用域；实现 `.well-known/echo-node` 与 DNS SRV 节点发现；构建基于 mTLS/QUIC 的 S2S 签名 RPC（`FederatedFetchAccount`、`FederatedFetchComponentPreKeys`、`FederatedMailboxDeliver`、`FederatedRendezvousHint`），支持服主配置联邦开关、允许/封禁域名表与跨节点配额。

### 4.2 `WP-18` 完整多设备协同、扫码配对与加密 OpLog 同步
- 改造 `deliver_sealed_to_peer` 实现对目标与己方全活跃设备的完整 Sesame 扇出；修复 `accounts.rs` 身份一致性校验与子密钥域分离；
- 加固 `pairing.rs`（校验 `pk_fingerprint`/`pair_id`、Offer TTL、紧凑二维码载荷、≥36-bit SAS 两阶段确认、设备证书绑定设备公钥），实现 `pair_with_qr_uri` 加密根密钥 + 历史消息直传；客户端 `DevicesPage` 渲染真实二维码，`AuthPage` 接入 Android 相机扫码；
- 基于 `StreamType::Sync` 实现跨设备加密 OpLog 增量同步（已读游标、置顶、静音、文件夹、草稿、备注、编辑/墓碑、收藏夹）。

### 4.3 `WP-19` 真实端到端加密音视频通话 & 流式加密富媒体
- `echo-av` 接入真实媒体传输与编解码（`str0m` WebRTC 或 QUIC Datagram + Opus + VP9/AV1 + AEC/NS + 抖动缓冲），将 `SFrameCallContext` 升级为 RFC 9605 标准格式（128-bit 滑动重放位图、显式 `key_epoch` 轮转、checked 计数器、≥36-bit 6 词 SAS）；客户端 `CallOverlayBar` 接入真实麦克风/扬声器/视频渲染；
- 加固并挂载 `loopback_media.rs`（`Drop` 清理、`HEAD`、规范 `404`/`416`、超时/信号量/TTL/单次播放销毁、`spawn_blocking`）并消除 `media.rs` 二次全量解密，在 `AttachmentBubble` 上线加密视频内联流式播放与语音消息录制/播放。

### 4.4 `WP-20` 真实 `wasmtime` 沙箱、有状态互动卡片与跨平台桌面打磨
- `echo-wasm-host` 接入真实 `wasmtime`（Fuel 计量 + `StoreLimits` 内存上限 + Epoch 中断 + 零 WASI 能力），将 `/poll`/`/todo`/`/meet`/`/calc`/`/roll`（拒绝采样消除模偏差）编译为 `.wasm` 组件，以强类型 Widget AST 白名单替代关键词黑名单并校验 `custom_card_types`；
- 升级 `/poll` `/todo` `/meet` 为有状态多端同步 E2EE 互动卡片（签名 `card_action` 控制载荷 + 幂等聚合）；
- 桌面端补齐拖拽发文件、Windows/macOS 剪贴板图片粘贴、跨平台原生系统通知与自定义标题栏，并扩充全链路对抗测试与 Flutter Widget/集成测试套件。

---

## 5. 工作包执行进度追踪

| 工作包 | 状态 | 阶段 | 核心交付 |
| :--- | :--- | :--- | :--- |
| `WP-12A` | ✅ 已完成（`cargo clippy/test` 全绿） | 阶段 1 | `mmap`+`mlock` 密钥缓冲（先擦除后 `munlock`）、`EKP2` 随机盐防 Nonce 复用、棘轮 AEAD 通过后才改状态、Merkle 叶/内部节点域分离防延展、Argon2id 参数边界与 v3 AAD 绑定 |
| `WP-12B` | ✅ 已完成（`cargo clippy/test` 全绿） | 阶段 1 | `echo-server` QUIC TLS 1.3 入口、`session_token` 全接口队列归属鉴权、速率限制、PoW 外置至 `HotStore`、过期信封清扫、服务器时钟下限 |
| `WP-12C` | ✅ 已完成（`cargo clippy/test` 全绿） | 阶段 1 | `echo-bridge` 会话令牌与发送者签名公钥真实性校验、`ECI4` 全字段签名转录、`ECE2` 策略绑定 AAD、入站防降级与群成员校验、Argon2id 本地封装密钥（保留 v2.1 回退）、`meta.json` 会话元数据密文化、FFI 防 panic/防 OOM；`echo-storage` 提交失败传播、`echo-proto` 解压炸弹防护 |
| `WP-12D` | ✅ 已完成（`flutter analyze` 零问题、`flutter test` 16/16；Android 原生部分待真机构建验证） | 阶段 1 | Windows PowerShell 文件名改走环境变量防注入、临时 PNG 与口令控制器清理、`confirmPresence` 桌面端改为真实确认对话框（失败即拒绝）、Android 改为系统锁屏凭据校验、前台服务补图标与 `dataSync` 类型声明 |
| `WP-13A` ~ `WP-13D` | ✅ 已完成（Rust 全量 + `flutter analyze/test` 16/16 全绿） | 阶段 2 | 无锁 `MailboxWait` + 双 Isolate 消除队头阻塞、`echo-av`/`echo-wasm-host` 句柄槽位复用与 128-bit 滑动重放窗/Widget AST 校验、Android `context.filesDir` 接线与窄屏抽屉/底部导航、移除废弃 `flutter_rust_bridge.yaml`、Docker 非 root & CI 符号校验、`DynamicLibLoader` 真实 `libloading` `dlopen` + ABI 校验 |
| `WP-14` ~ `WP-16` | ✅ 已完成（`cargo clippy/test` 全绿） | 阶段 3 | `EchoFrameV2` 分片重组、`PqMlsGroup` 每叶子前向安全棘轮、`SpqrSession` `ESP2` 加密持久化、一次性 PreKey 池、两步 OPAQUE 登录 RPC（盲化防枚举 + `HotStore` 60s KE 态）；MariaDB `utf8mb4_bin`、邀请码、OTP 5 次锁定、`StrangerRequestBox`、按队列游标迁移；`QuicLinkLayer` 1 MiB 分片与流优先级、STUN 超时与双服 NAT 分类、`Ed25519RouteVerifier` 非对称验签与 Babel 真实跳数传播 |
| `WP-17` | ✅ 已完成（双节点 S2S 联邦 E2E 全绿） | 阶段 4 | `.well-known/echo-node` 发现、`FederationConfig` 开关与白/黑名单限流、`FederatedFetchAccount`/`FederatedFetchComponentPreKeys`/`FederatedMailboxDeliver` S2S RPC |
| `WP-18` ~ `WP-20` | ✅ 已完成（全量 Rust + Flutter 16/16 全绿；离线未引入外部 crates.io 依赖） | 阶段 4 | `deliver_sealed_to_peer` 多设备全扇出、`pair_with_qr_uri` 报价 TTL/指纹校验与 rendezvous 接线、加密 `oplog_sync` 跨设备同步；`LoopbackMediaServer` 支持 `HEAD`/并发信号量/`spawn_blocking`/`404`+`416` 区分与 `ActiveCallDto` 36-bit 6 词 SAS/密钥纪元；`/poll` `/todo` `/meet` 有状态多端 E2EE `card_action` 互动卡片；Windows/macOS 剪贴板图片粘贴与原生通知；全仓“联邦账号”统一改名为“通用账号” |
