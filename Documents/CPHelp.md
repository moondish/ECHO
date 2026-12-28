# ECHO v2.1 通信协议、抗量子握手与组网路由规范（CPHelp v2.1）

本文档定义 **ECHO v2.1** 的线上协议细节：传输帧格式（`EchoFrameV2`）、抗量子混合握手、账号认证消息、NAT 打洞与心跳、**v2.1 新增的自适应覆盖网路由协议（Mesh / Tree / Hybrid）** 以及加密离线信箱协议。

> 架构总览与设计动机见 [PLAN_v2.1.md](./PLAN_v2.1.md)；本文只写"线上怎么传、字段是什么、收到后怎么处理"。

---

## 0. 协议栈速览

```mermaid
flowchart TB
    A["应用载荷 (Protobuf)<br/>ChatMessage / SyncOp / FileChunk / CallSignal"] --> B["端到端加密<br/>SPQR 棘轮 或 PQ-MLS"]
    B --> C["256B ISO/IEC 7816-4 填充 (在加密前)"]
    C --> D{"需要多跳?"}
    D -->|"否 (直连)"| F["EchoFrameV2 (StreamType = Chat / Sync / ...)"]
    D -->|"是"| E["RoutedEnvelope 洋葱式逐跳封装"]
    E --> F2["EchoFrameV2 (StreamType = 0x07 Routed)"]
    F --> Q["QUIC Stream (按优先级 P0~P3)"]
    F2 --> Q
    Q --> U["UDP / 回退 TLS 1.3 WebSocket / TCP"]
```

---

## 1. 传输层与 `EchoFrameV2` 二进制帧

### 1.1 传输通道与流优先级
- **主传输层**：基于 `quinn` 的 **QUIC (TLS 1.3)**，多路复用无队头阻塞，支持连接迁移（Wi-Fi ↔ 4G/5G 切换不断连）。
- **受阻网络回退**：UDP 被阻断时自动回退至 **TLS 1.3 WebSocket / TCP**。
- **QUIC 四级流调度权重**：

| 优先级 | 内容 |
| :--- | :--- |
| `P0`（最高） | 实时音视频帧（`SFrame`）、打洞坐标、心跳、**路由控制帧（`0x06 Route`）** |
| `P1`（高） | 文本消息、SPQR / PQ-MLS 棘轮包与 ACK |
| `P2`（中） | `ThumbHash` 缩略图、多设备 `EncryptedSyncOpLog` |
| `P3`（低） | `1 MiB` BLAKE3 Merkle 加密文件分片 |

> `0x07 Routed` 帧继承其内层载荷的优先级（由 `RoutedEnvelope.priority` 字段标示），中转设备按该优先级调度。

### 1.2 `EchoFrameV2` 字节布局（`crates/echo-proto/src/frame.rs`）

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Magic (0xEC 0x4F)         | Version(0x02) |     Flags     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  StreamType   |                 PayloadLen (32-bit BE)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  PayloadLen   |            Wire Payload (Protobuf) ...        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **固定头部长度**：`9 Bytes`。
- **`Flags`**：`bits [1:0]` 压缩算法（`00` None / `01` Zstd / `10` LZ4）；`bit [2]` 分片标志；`bits [7:3]` 保留，必须为 0（接收端遇非 0 拒收）。
- **`StreamType` 与长度上限（防内存 / 解压炸弹）**：

| 值 | 名称 | 帧长与解压后上限 | 说明 |
| :--- | :--- | :--- | :--- |
| `0x01` | Control | `≤ 64 KiB` | 握手、能力协商、ACK |
| `0x02` | Chat | `≤ 64 KiB` | 单聊 / 群聊密文 |
| `0x03` | Sync | `≤ 64 KiB` | 多设备同步日志 |
| `0x04` | FileChunk | `≤ 1.1 MiB` | 文件分片 |
| `0x05` | CallSignaling | `≤ 64 KiB` | 通话信令 |
| `0x06` | **Route**（v2.1） | `≤ 16 KiB` | 邻居 HELLO、路由更新、树公告、簇选举 |
| `0x07` | **Routed**（v2.1） | `≤ 1.2 MiB` | 多跳转发的洋葱封装载荷 |

### 1.3 帧解码流程

```mermaid
flowchart TD
    R["读取 9 字节头部"] --> M{"Magic = 0xEC4F<br/>Version = 0x02?"}
    M -->|"否"| X["断开连接"]
    M -->|"是"| F{"Flags 保留位为 0?"}
    F -->|"否"| X
    F -->|"是"| L{"PayloadLen ≤ 该 StreamType 上限?"}
    L -->|"否"| X
    L -->|"是"| A["分配缓冲区并读取载荷"]
    A --> C{"已压缩?"}
    C -->|"是"| D["带 max_decompressed_size 限额解压"]
    C -->|"否"| P["Protobuf 解析"]
    D --> P
    P --> Dispatch["按 StreamType 分发"]
```

### 1.4 流量长度隐藏（256B 填充）

所有明文在可选压缩之后、AEAD 加密之前，按 **`256 Bytes`** 块阶梯执行 ISO/IEC 7816-4 填充：

```text
padded = plaintext || 0x80 || (0x00 * k)   where len(padded) % 256 == 0
```

严禁将攻击者可控数据与长期秘密混入同一压缩上下文（防 CRIME / BREACH）。`RoutedEnvelope` 的每一层洋葱封装同样补齐到 256B 阶梯，使中转者无法通过包长推断剩余跳数。

---

## 2. 四维多选题式加密套件协议（Multi-Select Crypto）

### 2.1 `MultiSelectCryptoPolicy` 线上模型

ECHO v2.1 不再将加密策略绑定在固定混合档位上，而是由 4 个可独立多选的算法列表组成（每组 `1..=4` 项）：

```protobuf
message MultiSelectCryptoPolicy {
  repeated uint32 kem_algs  = 1; // 升序去重: X25519, X448, ML-KEM-512/768/1024, HQC-192/256, FrodoKEM-976, McEliece...
  repeated uint32 sig_algs  = 2; // 升序去重: Ed25519, Ed448, ML-DSA-44/65/87, SLH-DSA-SHAKE-128f/192f/256s...
  repeated uint32 aead_algs = 3; // 有序不重复 (第 0 项为最内层, 末项为最外层): XChaCha20-Poly1305, AES-256-GCM, AEGIS-256...
  repeated uint32 kdf_algs  = 4; // 有序不重复 (链式混合顺序): HKDF-BLAKE3, HKDF-SHA3-512, SHAKE256...
}
```

- **规范哈希**：`policy_hash = BLAKE3("ECHO-v2.1-POLICY" || canonical_bytes(policy))`。
- **UI 快捷模板**（`Compact` / `Balanced` / `Fortress` / `Heterogeneous`）仅在客户端界面预填上述 4 个复选列表，线上协议统一传输 `MultiSelectCryptoPolicy` 或其 `policy_hash`。
- **合法性校验**：任一列表为空、含重复 ID、含未知算法 ID 或长度 `> 4`，接收端直接返回 `ErrInvalidArg`。

### 2.2 分项公钥池与多选握手协商

```mermaid
sequenceDiagram
    autonumber
    participant A as 发起方
    participant Dir as 节点 PreKey 目录 (可选离线建链)
    participant B as 响应方

    opt 离线首包模式 (按勾选列表组装)
        A->>Dir: FetchPreKeys(target_device, kem_algs=[...], sig_algs=[...])
        Dir-->>A: 返回对应 alg_id 的分项 PreKey 与分项签名验证公钥
    end
    A->>B: Control: MultiHello (首选勾选单 + 本端支持全集 + 最低安全底线)
    B->>B: 若完全支持首选单且满足底线 → 直接采纳; 否则按双方支持集求交集
    B-->>A: Control: MultiHelloAck (锁定 policy + 对应 m 个分项公钥 + m 个全票签名)
    A->>A: 全票验签: Verify_1 ∧ ... ∧ Verify_m 必须全部为 true
    A->>B: N 路 KEM 封装密文列表 [ct_1, ..., ct_k]
    Note over A,B: 双方经 N 路组合器计算 ss_combined, 再经 q 路 KDF 派生会话密钥
```

### 2.3 四大组合器与多路棘轮规范

1. **$N$ 路并联 KEM 组合器（IND-CCA2，1-out-of-$k$ 安全）**：
   ```text
   ss_combined = KDF_Chain(
       label = "ECHO-v2.1-KEM-N-COMBINER",
       ikm   = len(ss_1)||ss_1 || ... || len(ss_k)||ss_k,
       info  = policy_hash || alg_1||len(ct_1)||ct_1||len(pk_1)||pk_1 || ... || alg_k||len(ct_k)||ct_k||len(pk_k)||pk_k
   )
   ```
2. **$m$-of-$m$ 全票签名组合器（EUF-CMA）**：
   - 待签输入统一为 `ECHO-v2.1-SIG || policy_hash || context_tag || message_digest`；
   - 线上携带长度等于 `len(sig_algs)` 的签名数组；验证端**必须逐项全部验真通过**，数量不符或任一失败即返回 `ErrCryptoVerifyFailed`。
3. **$p$ 层洋葱套娃 AEAD（Cascaded AEAD）**：
   - 从单条消息主密钥 `K_msg` 按层序号独立派生 `(K_1, N_1) ... (K_p, N_p)`；
   - 第 1 层加密填充后明文并绑定完整头部 `AAD`，第 $i$ 层（$i > 1$）加密第 $i-1$ 层输出的 `ciphertext || tag`；解密逆序剥离，任一层 Tag 失败立即清零内存拒收。
4. **$q$ 路链式 KDF（Multi-PRF Cascade）**：
   - $q = 1$ 时直接调用所选 KDF；$q \ge 2$ 时依次递推 `acc_1 = KDF_1(salt, ikm, info)`，`acc_j = acc_{j-1} XOR KDF_j(salt=acc_{j-1}, ikm, info)`。
5. **单聊多选 PQXDH + SPQR 棘轮 & 群聊 PQ-MLS**：
   - 单聊建链时并联全部勾选的 KEM；会话期每条消息推进对称链棘轮，往返推进所选经典 DH 棘轮，并按步长**交错轮转**所选抗量子 KEM 棘轮（大密文设置 `Flags bit[2]` 分片捎带）；
   - 群聊基于 RFC 9420 TreeKEM，群 `GroupContext` 绑定群主的 `MultiSelectCryptoPolicy`。
6. **防降级锁定**：会话中途变更勾选单时，若删减了算法或降低了抗量子覆盖等级，必须附带双方设备按**变更前勾选单**生成的全票签名，否则拒收。

---

## 3. 账号、认证与多设备同步

### 3.1 认证相关消息（客户端 ↔ 归属节点，`StreamType 0x01`）

| 消息 | 方向 | 内容 | 服务端存储去向 |
| :--- | :--- | :--- | :--- |
| `EmailOtpRequest` / `EmailOtpVerify` | C→S | 规范化邮箱 / 6 位码 | 仅 `HotStore`（禁止持久化），TTL 5 分钟 |
| `RegTicket` | S→C | 一次性匿名注册凭据 | `HotStore`，TTL 15 分钟，用后作废 |
| `OpaqueRegisterStart/Finish` | 双向 | OPAQUE RegistrationRequest / Response / Upload | `opaque_records` 冷库 |
| `AccountBootstrap` | C→S | 根公钥 + 首台设备证书 + PreKey 池 + 加密根密钥备份 | `accounts` / `devices` / `prekeys` / `root_key_backups` 单事务 |
| `OpaqueLoginKE1/KE2/KE3` | 双向 | OPAQUE AKE 三步 | KE 中间态 `HotStore` TTL 60 秒 |
| `SessionToken` | S→C | 256-bit 随机令牌 | 冷库只存 `BLAKE3(token)` |
| `DeviceRevocation` | C→S | `AccountRootKey` 签名的吊销证书 | `device_revocations` 冷库 + 跨实例广播 |

### 3.2 规则摘要
- **全局通用账号 ID**：`uid@node_host`。
- **三级密钥**：`AccountRootKey` → `VaultMasterKey`（密码 + 24 词助记词经 `Argon2id(m=64MiB, t=3, p=4)` + CSPRNG Salt 派生）→ `DeviceKeyBundle`（每设备 `UUIDv7` + PreKey 池）。
- **零知识登录（OPAQUE, RFC 9807）**：口令永不离开本地，服务端只存 OPAQUE 记录。
- **扫码接入**：临时混合公钥二维码 → P2P 加密通道 + 4 位 SAS 码核对 → 签发 `DeviceCertificate` → 加密流式直传历史。
- 完整时序图见 [PLAN_v2.1.md §5](./PLAN_v2.1.md#5-账号体系注册与验证流程)。

---

## 4. 连接建立：打洞、资源池与心跳

### 4.1 三层协作资源池
1. **第 1 层 — 固定公益服务器**：`echo-server --public-rendezvous`，只转发打洞坐标、不落盘，作为冷启动入口；**不参与多跳转发**。
2. **第 2 层 — 好友与同群（桌面端默认）**：仅对已建立关系的设备开放 `DCUtR` 牵线（`1~2 KB`）、多跳中转与树干角色。
3. **第 3 层 — 全网公共志愿节点（手动 Opt-in）**：自动体检（公网直达 + 连续稳定 `20 分钟`，常驻主机可跳过）；NAT 表保护（`128~256` 槽位 / `≤ 30 次/秒`，可 `Uncapped`）；**Not an Exit Node**；退出前 `200 ms` 优雅摘除。

### 4.2 打洞时序（DCUtR）

```mermaid
sequenceDiagram
    autonumber
    participant A as 设备 A
    participant M as 牵线人 (第 1 / 2 / 3 层)
    participant B as 设备 B
    A->>M: Route: PunchRequest (目标 B, A 的候选地址, 加密)
    M->>B: 转交 PunchRequest
    B-->>M: PunchReply (B 的候选地址, 测得 RTT)
    M-->>A: 转交 PunchReply + 同步倒计时 T
    par 时刻 T
        A->>B: QUIC Initial (打开 A 侧映射)
    and
        B->>A: QUIC Initial (打开 B 侧映射)
    end
    A-->>B: 直连建立
```

- 牵线请求限速：每牵线人默认 `10 次/分钟`，单包 `≤ 2 KiB`。
- 打洞失败（典型为双对称 NAT）时，交给 §5 路由层选择多跳或树状路径。

### 4.3 NAT 定时保活心跳（`HeartbeatScheduler`）
- QUIC 原生 `PING + PADDING`；默认蜂窝 `15s` / Wi-Fi `25s` 起跳，可自适应探测或手动强制周期。
- **基带对齐批量突发**：全部洞口心跳对齐到同一时间槽（`±500ms` 抖动）。
- **v2.1**：心跳帧捎带 `NeighborHello`（见 §5.3），路由层不额外唤醒基带。
- 连续 2 周期无 ACK 或本机 IP 变化 → `PATH_CHALLENGE` 连接迁移 → 失败则静默重打洞 → 再失败交由路由层改道。

### 4.4 四档 `MobilePowerMeshPolicy`

| 档位 | 心跳保活 | 牵线 | 多跳中转 / 树干 / 盲中继 |
| :--- | :--- | :--- | :--- |
| `Eco` | 仅前台 | 关 | 关（纯叶子） |
| `Smart`（默认） | 前台 + 插电 Wi-Fi | 前台开 | 桌面按授权；手机需插电 + Wi-Fi + 勾选 |
| `Always-On Direct` | 全天候 | 开 | 关 |
| `Full Mesh Node` | 全天候高频 | 开 | 开（可限蜂窝流量与速率） |

---

## 5. 自适应覆盖网路由协议（v2.1 新增）

> 实现位置：`crates/echo-net/src/route/`（`probe.rs` / `policy.rs` / `mesh.rs` / `tree.rs` / `cluster.rs`）。设计原理与拓扑选择决策见 [PLAN_v2.1.md §7.4](./PLAN_v2.1.md#74-自适应覆盖网路由网状多跳--树状--混合拓扑)。

### 5.1 分层模型（类比以太网 + IP）

```mermaid
flowchart TB
    subgraph Inter["簇间: 路由 (类比 IP 路由器)"]
        GW1["簇网关 G1"] <-->|"MeshRouter 距离矢量 或 TreeFabric 骨干"| GW2["簇网关 G2"]
        GW2 <--> GW3["簇网关 G3"]
    end
    subgraph Intra1["簇内: 交换 (类比以太网网段)"]
        D1["设备"] --- GW1
        D2["设备"] --- GW1
        D1 --- D2
    end
    subgraph Intra3["簇内"]
        D5["设备"] --- GW3
        D6["设备"] --- GW3
    end
    Default["默认路由: 归属节点中继 / 离线信箱"]
    GW1 -.-> Default
    GW3 -.-> Default
```

### 5.2 路由控制消息一览（`StreamType 0x06 Route`）

| 消息 | 用途 | 发送时机 | 签名 |
| :--- | :--- | :--- | :--- |
| `NeighborHello` | 宣告自身存在、能力评分、链路质量（RTT / 丢包） | 随心跳捎带 | 设备签名（每 N 次心跳签一次，中间以 MAC 链接） |
| `RouteUpdate` | 距离矢量路由公告：`(dest_id, seqno, metric, router_id)` 列表 | 链路变化触发 + 周期（随心跳） | 设备签名 |
| `RouteRequest` / `RouteReply` | 按需查询到某目的地的路由（冷门目的地） | 发送前未知路由时 | 设备签名 |
| `SeqnoRequest` | 请求目的地刷新序列号以解除路由饥饿（Babel 机制） | 可行性条件不满足时 | 设备签名 |
| `TreeAdvert` | 树状：根 ID、到根代价、发送者评分、树 epoch | 根周期下发（默认 2s）+ 变化时 | 设备签名 |
| `TreeJoin` / `TreeLeave` | 申请成为某节点子节点 / 离开 | 选父 / 切换 / 退出 | 设备签名 |
| `ClusterElect` | 簇内网关与备份网关选举 | 簇形成 / 网关失联 | 设备签名 |
| `RelayRefuse` | 拒绝中转（电源 / 流量 / 配额） | 收到不可接受的转发请求 | MAC |
| `Withdraw` | 优雅摘除：撤销自身作为中转的全部路由 | 退出 / 休眠前 | 设备签名 |
| `PunchRequest` / `PunchReply` | 打洞牵线（§4.2） | 按需 | MAC |

**通用约束**：
- 只接收来自**信任域**（好友、同群成员、自己设备、已 Opt-in 的公共志愿节点）且设备证书有效、未吊销的路由消息，其余静默丢弃。
- 单邻居路由控制速率默认 `≤ 20 条/秒`，超限丢弃并降低该邻居信誉。

### 5.3 链路代价与路由度量

```text
link_cost(n) = rtt_ms(n) × (1 + 10 × loss_rate(n))
             + power_penalty(n)       // 电池手机: +500(实际不可选为中转); 插电: 0
             + metered_penalty(n)     // 计费网络: +∞ (不可中转)
             + load_penalty(n)        // 当前中转流量占配额比例 × 100

route_metric(dest) = Σ link_cost(hop_i)   (沿路径累加)
```

- **可行性条件（防环）**：节点只接受满足 `(seqno 更新) 或 (seqno 相同且 metric < 已记录的可行距离)` 的路由公告（Babel，RFC 8966）。
- **跳数上限**：`hop_limit` 默认 `4`、最大 `8`；实时音视频流 `≤ 2`。

### 5.4 多跳转发：`RoutedEnvelope`（`StreamType 0x07`）

```text
RoutedEnvelope {
  circuit_id     : bytes[16]   // 本跳与下一跳之间的一次性盲化电路令牌
  hop_limit      : u8          // 每跳减 1, 为 0 丢弃
  priority       : u8          // 继承内层 P0~P3
  layer          : bytes       // 洋葱层密文: AEAD(hop_key_i, next_hop_id || next_circuit_id || inner)
}
```

```mermaid
flowchart LR
    subgraph Build["发送方 A 构造 (由内向外)"]
        L0["最内层: 端到端密文 (只有 B 能解)"] --> L1["包一层 R2 的路由头: 下一跳 = B"]
        L1 --> L2["包一层 R1 的路由头: 下一跳 = R2"]
    end
    L2 --> R1["R1 解一层<br/>得知下一跳 R2"]
    R1 --> R2["R2 解一层<br/>得知下一跳 B"]
    R2 --> B["B 得到端到端密文<br/>棘轮解密"]
```

- **逐跳密钥 `hop_key_i`**：A 在建电路时与每个中转者执行一次混合 KEM（`Echo-Compact` 档即可，电路密钥短期有效，默认 10 分钟或 1 GiB 后轮换）。
- **中转者可见信息**：上一跳、下一跳、`circuit_id`、包长（已 256B 对齐）、优先级。**不可见**：端点身份、内容、剩余跳数。
- **ACK**：端到端 ACK 沿反向电路返回；中转者不生成 ACK。
- **失败处理**：下一跳不可达时向上一跳回送 `RelayRefuse`，发送方切换备份路径（目标 `< 300 ms`）。

### 5.5 树状分发：`TreeFabric`

```mermaid
sequenceDiagram
    autonumber
    participant R as 根 (评分最高)
    participant P as 枝节点
    participant L as 叶子 (手机)
    R->>P: TreeAdvert (root_id, cost=0, epoch)
    P->>P: 选 R 为父, cost = link_cost(P,R)
    P->>L: TreeAdvert (root_id, cost, epoch)
    L->>P: TreeJoin
    Note over R,L: 群消息: 发送方 → 沿树向上至根 / 同时向下扩散, 每节点只转发给非来源方向的树邻居
    R--xP: 链路断开
    P->>P: 启用 Alternate 端口指向备用父节点, 收敛 < 1 秒
```

- **选根**：最高 `capability_score`，平分比较 `BLAKE3(device_id)` 较小者；纯手机群无合格根时挂载归属节点**虚拟根**。
- **能力评分**：公网可达 +40、`Full Mesh Node` +30、桌面插电 +20、在线时长每小时 +2（上限 +20）、上行带宽档位；电池手机与计费网络 = 0（仅可做叶子）。
- **端口状态**：`Discarding → Learning → Forwarding(Parent | Child) / Alternate`。
- **扇出上限**：默认每节点 `16` 个子节点，超出分裂新枝（`Uncapped` 可调）。
- **Gossip 补缺**：叶子每 `5 s`（或随心跳）与 1~2 个非父邻居交换最近 `msg_id` 摘要（布隆过滤器），漏收则补拉。

### 5.6 簇与混合拓扑：`ClusterManager`
- **簇判定**：同 mDNS 域，或同 IPv6 `/64`，或两两 RTT `< 20 ms` 的连通分量。
- **簇内**：`≤ 8` 台全互联；更多时簇内小树。
- **网关选举**：`ClusterElect` 选出评分最高者为网关（GW）、次高为备份网关（BGW）；GW 失联后 BGW `< 1 s` 接管。
- **簇间骨干**：网关数 `≤ 6` 且链路稳定时使用树（广播高效）；否则网关间运行 `MeshRouter` 网状路由（冗余抗故障）。

### 5.7 拓扑策略选择（`TopologyPolicy`）

| 取值 | 行为 |
| :--- | :--- |
| `Auto`（默认） | 按 PLAN §7.4.3 决策流程自动选择 |
| `PreferDirect` | 只用直连；不可直连时直接走归属节点中继 / 离线信箱，不经第三方设备 |
| `MeshMultiHop { max_hops }` | 优先网状多跳；开启 IP 隐私护盾时强制 `≥ 2` 跳 |
| `Tree` | 群聊强制树状分发 |
| `Hybrid` | 强制簇内交换 + 簇间骨干 |

客户端链路状态徽章取值：`direct` / `mesh(n)` / `tree` / `hybrid` / `home_relay` / `offline_mailbox`。

---

## 6. 群聊分发与拓扑映射

| 在线设备数 | 默认拓扑（`Auto`） | 加密 |
| :--- | :--- | :--- |
| `≤ 8` | 全互联（1 跳） | PQ-MLS |
| `9 ~ 数千`，有合格树干且跨多簇 | 混合：簇内交换 + 簇间树骨干 | PQ-MLS / 超大频道 Sender Keys |
| `9 ~ 数千`，树干集中 | 树状 + Gossip 补缺 | 同上 |
| 纯手机无合格树干 | 树状 + 归属节点虚拟根（手机邻居度 `2~3`） | 同上 |

离线成员：群密文与 MLS `Commit` 同步写入归属节点离线信箱（及在线协作端短期缓存），上线后补齐。

---

## 7. 加密离线信箱：防伪、幂等与防重放

```mermaid
flowchart LR
    S["发送方"] -->|"DeliveryCapability 盲令牌 + 外层密文"| Box["归属节点信箱"]
    Box -->|"(queue_id, envelope_id) UNIQUE<br/>分配 mailbox_seq"| DB[("ServerStore<br/>mailbox_envelopes")]
    R["接收方上线"] -->|"按 seq 游标拉取"| Box
    R -->|"MailboxBatchAck(seq N)"| Box
    Box -->|"删除 seq ≤ N"| DB
```

1. **两层防伪（来源真实性）**：
   - **服务端准入层**：好友 / 群消息携带盲化 `DeliveryCapability` 令牌（服务端只验授权，不见真实发送方）；陌生人首包进入 `StrangerRequestBox`，需联邦节点背书或 Client Puzzle PoW。
   - **客户端零信任验真层**：首包验 `AccountRootKey` 双签 `DeviceCertificate`；后续由 SPQR 棘轮 AEAD + `AAD` 或 PQ-MLS 叶子签名 + `MembershipTag` 验真。
2. **三级去重与防重放（唯一性）**：
   - **服务端内容寻址幂等**：`envelope_id = BLAKE3("ECHO-v2-ENV" || queue_id || outer_ciphertext)`，`(queue_id, envelope_id)` 唯一索引（SQLite 与 MariaDB 两档均建立），`MailboxBatchAck` 后销毁。
   - **棘轮单次密钥即用即焚**：解密后立即 `Zeroize` 并在滑动位图标记已消费，重放旧密文 `O(1)` 拒收。
   - **客户端跨路径逻辑 ID + 墓碑**：内层 `UUIDv7 msg_id` 绑定 AAD，SQLCipher `UNIQUE(conversation_id, sender_uid, sender_device_id, msg_id)` + `seen_msg_tombstones`。v2.1 中同一消息可能经直连、多跳、树、信箱多路到达，均由此层合并。

---

## 8. `echo-server` 节点 RPC 线协议规范（v2.2 硬化）

客户端与归属节点 / 联邦对端节点之间通过 `EchoFrameV2` 承载 JSON 编码的 `NodeRpcRequest` / `NodeRpcResponse`：
- **传输层**：支持 **QUIC + TLS 1.3**（ALPN 固定为 `echo-v2`，`bind_node_quic_server_with_state`）与 TCP 回退；服务端对单连接施加 `35 s` 读写超时与 `4096` 全局并发连接信号量，并将同步存储 RPC 卸载至 `spawn_blocking`。
- **帧流类型自动切换**：当 JSON 载荷 `> 64 KiB`（`MAX_CONTROL_FRAME_BYTES`）时自动切换为 `StreamType::FileChunk`（上限 `1 MiB`），启用 Zstd 压缩（解码端强制 `window_log_max = 21` 即 `2 MiB` 上限防解压炸弹）。

### 8.1 RPC 方法与鉴权矩阵

| RPC 方法 | 是否需要 `session_token` | 限流与安全约束 |
| :--- | :--- | :--- |
| `Ping` | 否 | 链路测活与 RTT 测量 |
| `RendezvousPost` / `RendezvousTake` | 否 | `30 req / 60 s / pair_token`，单槽位 TTL `120 s`，全局上限 `8192` 槽位 |
| `RequestPowChallenge` | 否 | `60 req / 60 s / uid`，单次挑战写入 `HotStore`（`pow:` 前缀，无持久化） |
| `AccountBootstrap` | 否（绑定初始 `token_hash`） | `20 req / 60 s / uid`，校验注册 PoW、证书与公钥大小、同节点用户名严格区分大小写唯一性 |
| `VerifyLoginPow` | 否（可选轮换 `token_hash`） | `30 req / 60 s / uid`，校验登录 PoW 与严格大小写账号存在性，按 `device_id` 归属校验后刷新会话令牌 |
| `FetchAccount` | 否 | 仅返回公开身份与活跃设备列表，**强制脱敏 `opaque_record = None`** |
| `FetchComponentPreKeys` | 否 | `120 req / 60 s / device_id`，单次最多 `32` 个 `alg_id`，一次性密钥原子弹栈 |
| `MailboxDeliver` | 否（需 `capability_token`） | `600 req / 60 s / queue_id`，单队列容量上限 `20,000` 条信封，默认 TTL 7 天 |
| `MailboxAuthorize` | **必须** | 校验 `session_token` 所属账号拥有目标 `queue_id`，单队列能力令牌上限 `128` 个 |
| `MailboxFetch` / `MailboxWait` / `MailboxBatchAck` | **必须** | 严格校验 `session_token` 队列归属；`MailboxWait` 使用按队列隔离的 `tokio::sync::Notify`（超时 `200..=25000 ms`）实现亚毫秒实时推送；拉取过滤已过期信封 |
| `RevokeDevice` | **必须** | 仅允许同账号活跃设备吊销本账号设备；冷库先提交，再写定向 `revoked_dev:{id}` 缓存并广播 Pub/Sub |
| `VerifySessionToken` | 内部 / 管理 | 服务端强制执行时钟下限 `effective_now = now_ms.max(current_unix_ms())`，防止时间倒流绕过过期 |

### 8.2 会话令牌与信箱标识派生

```text
session_token_hash = BLAKE3("ECHO-v2.1-SESSION-TOKEN" || raw_session_token[32])
mailbox_queue_id   = BLAKE3("ECHO-v2.1-MAILBOX-Q|" || uid)
delivery_cap_token = BLAKE3("ECHO-v2.1-DELIV-CAP|" || uid || "|" || root_pubkey)
```

服务端**只存储 `session_token_hash`**，永不落盘明文 `raw_session_token`；后台每 `60 s` 自动清扫过期的信箱信封与过期会话令牌。

---

## 9. BLAKE3 工作量证明（PoW）线协议

用于注册（`Register`）与登录（`Login`）的防滥用保护，服主可在 `echo-server.toml` `[auth]` 或 CLI 独立配置开关（`off` / `auto` / `always`）与难度（`0..=32 bit`，默认 `18 bit`）。

### 9.1 摘要计算公式

```text
digest = BLAKE3(
    "ECHO-v2.1-POW-V1|"
    || action_tag          // "register" 或 "login"
    || "|" || uid          // 严格区分大小写的完整联邦 UID
    || "|" || challenge_id // 16 字节服务端随机挑战 ID
    || "|" || seed         // 32 字节服务端随机种子
    || "|" || nonce_be64   // 8 字节大端无符号整数
)
```

判定条件：`leading_zero_bits(digest) >= challenge.difficulty_bits`。

### 9.2 状态机与防 DoS 约束
- 挑战为**单次消费**（有效期 120 秒），校验通过即从 `HotStore` 立即删除，重放旧解必然失败。
- `auto` 模式下按连续失败次数实施梯度加难（`+2 / +4 / +6 bit`，受 `32 bit` 硬上限约束）。
- 客户端强制实施 `CLIENT_MAX_POW_BITS = 28` 保护上限，拒绝恶意节点下发超高难度导致客户端 CPU DoS。

---

## 10. 端到端密封信封与密钥池封装格式（v2.2）

### 10.1 外层密封信封（`ECE2`，兼容 `ECE1`）

```text
Magic:           "ECE2" (4 B; 历史版本为 "ECE1")
policy:          kem_algs[] | sig_algs[] | aead_algs[] | kdf_algs[]  (各 1B 计数 + u32 BE 列表)
kem_ciphertexts: count(u8) + [ alg_id(u32 BE) || len(u32 BE) || ct_bytes ]*
aad_nonce:       16 字节 CSPRNG 随机数
aead_ciphertext: len(u32 BE) || cascaded_aead_seal(policy, msg_key, outer_aad, inner_bytes)
```

- `ECE2` 的 `outer_aad` 同时绑定 `recipient_uid`、`BLAKE3(aad_nonce)` 以及完整的四维策略数组，防止中间人篡改外层策略头。

### 10.2 内层消息载荷（`ECI4`，兼容 `ECI1` ~ `ECI3`）

`ECI4` 在原有字段（`msg_id`、`sender_uid`、`sender_name`、`recipient_uid`、`is_group`、`sent_at_ms`、`body`、公钥与多签、TTL、回复引用、内联附件、`ext_json`）基础上，使用域分离标签 **`ECHO-v2.2-MSG-SIG-V4`** 对**全部字段及附件的 BLAKE3 摘要与 `ext_json`** 进行全票 `m-of-m` 签名：
- 接收端在验签前必须通过发送者归属节点的 `FetchAccount` + `FetchComponentPreKeys` 验证 `sender_sig_pks` 确属声称的 `sender_uid`（结果按 `sender_uid` 缓存），彻底杜绝自生成密钥伪造发件人攻击。
- 收到 `edit` / `recall` 控制帧时，接收端按索引校验本地原消息 `orig.sender_uid == inner.sender_uid` 且非 `"system"`；收到入站会话包时校验不得相对本地已协商策略降级；群聊消息与 `group_commit` 必须来自当前群成员。

### 10.3 密钥池持久化封装（`EKP2`）

`ComponentKeyPool::seal_to_bytes` 采用 **`EKP2` 格式**：`b"EKP2" || csprng_salt[32] || aead_seal(HKDF(vault_key, salt), AAD, serialized_pool)`。每次重新封装均使用独立 32 字节随机盐派生一次性包装密钥，根除固定 `(key, nonce)` 复用风险；解封兼容旧版 v2.1 密文。

---

## 11. v2.2 底层协议加固增量规范

1. **文件分片 Merkle 树域分离（防 CVE-2012-2459 延展性）**：
   - 叶子节点哈希：`BLAKE3(0x00 || chunk_index_be32 || chunk_plaintext)`；
   - 内部节点哈希：`BLAKE3(0x01 || left_hash || right_hash)`；
   - 当某层节点数为奇数时，**直接将末位节点提升至上一层**，禁止复制末位节点凑对；
   - 每个分片的加密密钥与 AEAD AAD 均绑定完整 `merkle_root`，接收端校验重组大小严格等于 `manifest.total_size` 且 `≤ 256 MiB`。
2. **洋葱多跳帧头防密钥流复用（`echo-net/src/route/mesh.rs`）**：
   - 每层洋葱密文的 32 字节头定义为 `packet_nonce[16] || keyed_blake3_tag_128[16]`；
   - 流密钥流与 MAC 子密钥均由 `(hop_key, circuit_id, packet_nonce)` 派生，每包独立 128-bit CSPRNG `packet_nonce` 保证密钥流永不复用，且保持 `(layer.len() - 32) % 256 == 0` 固定块对齐。
