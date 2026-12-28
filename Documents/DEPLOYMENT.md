# ECHO v2.1 部署、自建节点与跨平台打包指南（DEPLOYMENT）

本文档介绍如何部署 **ECHO v2.1** 服务端节点（含 **SQLite / MariaDB + Redis 两档持久化**）、社区公益打洞引导节点，以及如何构建 **Flutter** 桌面端（Linux / Windows）与 Android 客户端。

---

## 1. 部署 `echo-server`

### 1.1 运行模式与存储档位总览

```mermaid
flowchart TD
    S(["部署 echo-server"]) --> M{"运行模式"}
    M -->|"--public-rendezvous"| R["公益打洞引导节点<br/>无状态, 零落盘, 无需数据库"]
    M -->|"默认: 完整联邦节点"| Q{"规模 / 高可用需求"}
    Q -->|"个人 / 小团队<br/>≤ 5,000 账号, 单实例"| L["sqlite 档<br/>单文件, 零外部依赖"]
    Q -->|"社区 / 机构<br/>多实例 / 高并发"| H["mariadb_redis 档<br/>MariaDB + Redis"]
```

| 模式 | 提供的能力 | 持久化 |
| :--- | :--- | :--- |
| **完整联邦节点**（默认） | 注册与 OPAQUE 登录、可选邮箱验证、设备证书与吊销广播、PreKey 目录、Sealed-Sender 离线信箱、打洞协调、兜底盲中继、S2S 联邦 | `sqlite` 或 `mariadb_redis` |
| **公益打洞引导**（`--public-rendezvous`） | 仅在内存中转发 `≤ 2 KiB` 加密打洞坐标包 | 无（零落盘） |

### 1.2 方案 A：SQLite 轻量档（默认）

```bash
cargo build --release -p echo-server

# 首次运行自动创建数据库并执行迁移
./target/release/echo-server --config /etc/echo/echo-server.toml --bind 0.0.0.0:7443
```

最小配置：

```toml
[store]
backend = "sqlite"

[store.sqlite]
path = "/var/lib/echo/echo-server.db"
reader_pool = 4
```

**运维要点**：
- 数据目录权限 `chown echo:echo /var/lib/echo && chmod 700 /var/lib/echo`，数据库文件 `0600`。
- **在线备份**：`echo-server store backup --to /backup/echo-$(date +%F).db`（内部使用 `VACUUM INTO`，不阻塞服务）；或使用 Litestream 将 WAL 流式备份到对象存储。
- SQLite 档**不支持多实例**共享同一数据库文件。

### 1.3 方案 B：MySQL 8 / MariaDB 11 + Redis 高负载档

> **驱动内置说明**：GitHub Actions Release 构建产物、`Dockerfile` 镜像以及 `./scripts/build_server.sh` 默认均已启用 `--features store-sqlite,store-mariadb-redis`，**原生内置纯 Rust MySQL/MariaDB 驱动（`mysql`）与 Redis 驱动（`redis`）**，无需在宿主机额外安装 `libmysqlclient` / `libmariadb` C 驱动库。支持 `mysql://` 与 `mariadb://` 连接串，首次启动自动执行 `0001_init.sql` 建表并校验零敏感列红线。

```mermaid
flowchart LR
    LB["负载均衡<br/>UDP/TCP 7443 (QUIC 需按连接 ID 或源地址粘滞)"] --> I1["echo-server 实例 1"]
    LB --> I2["echo-server 实例 2"]
    LB --> I3["echo-server 实例 N"]
    I1 --> MDB[("MariaDB 主库<br/>+ 可选只读副本")]
    I2 --> MDB
    I3 --> MDB
    I1 --> RC[("Redis cache<br/>会话 / 限流 / 在线状态 / Pub/Sub")]
    I2 --> RC
    I3 --> RC
    I1 --> RE[("Redis ephemeral<br/>验证码 / KE 状态 / 配对<br/>禁止持久化")]
    I2 --> RE
    I3 --> RE
```

`deploy/docker-compose.yml` 模板（`WP-8C` 交付）：

```yaml
services:
  mariadb:
    image: mariadb:11
    environment:
      MARIADB_DATABASE: echo
      MARIADB_USER: echo
      MARIADB_PASSWORD: ${ECHO_DB_PASS}
      MARIADB_ROOT_PASSWORD: ${ECHO_DB_ROOT_PASS}
    volumes: [ "mariadb-data:/var/lib/mysql" ]
    restart: unless-stopped

  redis-cache:
    image: redis:7
    command: ["redis-server", "--requirepass", "${ECHO_REDIS_PASS}"]
    restart: unless-stopped

  redis-ephemeral:            # 存放验证码 / OPAQUE KE 状态, 必须关闭持久化
    image: redis:7
    command: ["redis-server", "--save", "", "--appendonly", "no", "--requirepass", "${ECHO_REDIS_PASS}"]
    restart: unless-stopped

  echo-server:
    image: echo-server:v2.1
    command: ["--config", "/etc/echo/echo-server.toml", "--bind", "0.0.0.0:7443"]
    volumes: [ "./echo-server.toml:/etc/echo/echo-server.toml:ro" ]
    ports: [ "7443:7443/tcp", "7443:7443/udp" ]
    depends_on: [ mariadb, redis-cache, redis-ephemeral ]
    restart: unless-stopped

volumes:
  mariadb-data:
```

对应配置：

```toml
[store]
backend = "mariadb_redis"

[store.mariadb]
url = "mysql://echo:${ECHO_DB_PASS}@mariadb:3306/echo"
max_connections = 64

[store.redis]
url = "redis://:${ECHO_REDIS_PASS}@redis-cache:6379/0"
ephemeral_url = "redis://:${ECHO_REDIS_PASS}@redis-ephemeral:6379/0"
```

**运维要点**：
- MariaDB 业务账号仅授予 `SELECT / INSERT / UPDATE / DELETE`；迁移使用独立高权限账号执行 `echo-server store migrate --apply`。
- Redis 启用密码或 ACL，仅监听容器内网 / Unix Socket，**不得暴露公网**。
- `redis-ephemeral` 启动时 `echo-server` 会自检 `save` 与 `appendonly` 配置，若开启持久化将**拒绝启动**。
- 备份：`mariadb-backup` 全量 + binlog 增量；Redis 不需要备份（可从 MariaDB 重建或允许丢失）。

### 1.4 从 SQLite 迁移到 MariaDB + Redis

```bash
# 1. 演练: 检查目标库结构、估算耗时
echo-server store migrate --from sqlite --to mariadb_redis --dry-run

# 2. 全量复制 (服务继续运行)
echo-server store migrate --from sqlite --to mariadb_redis --copy

# 3. 进入只读维护窗口并增量追平, 校验摘要
echo-server store migrate --from sqlite --to mariadb_redis --finalize

# 4. 修改配置 backend = "mariadb_redis" 并重启
```

### 1.5 公益打洞引导节点

```bash
./target/release/echo-server --public-rendezvous --bind 0.0.0.0:7444
# 或
docker run -d --name echo-rendezvous --restart unless-stopped \
  -p 7444:7444/tcp -p 7444:7444/udp \
  echo-server:v2.1 --public-rendezvous --bind 0.0.0.0:7444
```

### 1.6 `echo-server` CLI 参数与构建脚本参考

#### 服务端一键构建脚本（`scripts/build_server.sh`）

| 选项 | 说明 |
| :--- | :--- |
| `--sqlite`（默认） | 启用 `store-sqlite`（单文件 WAL 轻量档） |
| `--mariadb-redis` | 启用 `store-mariadb-redis`（高负载多实例档） |
| `--all-stores` | 同时编译 SQLite 与 MariaDB + Redis 后端 |
| `--skip-tests` | 跳过 `clippy` 与 `cargo test` 加快增量构建 |
| `--offline` | 透传 `--offline` 给 `cargo`（离线环境构建） |

#### `echo-server` 运行参数

| 参数 / 子命令 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--bind <ip:port>` | `127.0.0.1:7443` | 监听地址与端口 |
| `--config <path>` | 无（默认内存 SQLite） | 加载 `echo-server.toml`（支持 `${ENV_VAR}` 展开） |
| `--db <path>` | 无 | 快速指定 SQLite 文件路径（自动设置 `0600` 权限） |
| `--public-rendezvous` | `false` | 仅启动无状态公益打洞引导模式（零落盘） |
| `--registration-pow <mode>` | `auto` | 注册 PoW 模式：`off` / `auto` / `always` |
| `--login-pow <mode>` | `auto` | 登录 PoW 模式：`off` / `auto` / `always` |
| `--pow-bits <0..=32>` | `18` | 全局默认 BLAKE3 PoW 前导零难度位数 |
| `--registration-pow-bits <0..=32>` | 同 `--pow-bits` | 单独覆盖注册 PoW 难度 |
| `--login-pow-bits <0..=32>` | 同 `--pow-bits` | 单独覆盖登录 PoW 难度 |
| `store migrate ...` | 子命令 | 在线数据迁移（支持 `--dry-run` / `--copy` / `--finalize`） |
| `store backup --to <path>` | 子命令 | 基于 `VACUUM INTO` 的零阻塞 SQLite 在线备份 |

> **QUIC TLS 1.3 传输说明（v2.2）**：`echo-server` 已内置 `quinn` + `rustls`（仅允许 TLS 1.3，ALPN `echo-v2`）监听入口 `bind_node_quic_server_with_state`；生产部署建议配合合法域名证书（如 ACME / Let's Encrypt），确保 `7443/UDP` 与 `7443/TCP` 均放行。

### 1.7 防火墙与端口

| 端口 / 协议 | 用途 | 备注 |
| :--- | :--- | :--- |
| `7443/UDP` | QUIC 主传输、打洞协调、兜底中继 | 优先放行 |
| `7443/TCP` | TLS 1.3 WebSocket / TCP 回退 | 兼容严格防火墙 |
| `7444/UDP+TCP` | 公益打洞引导节点（可选） | — |
| `3306/TCP`、`6379/TCP` | MariaDB / Redis | **仅内网**，禁止公网暴露 |
| `3478/UDP`（客户端出站） | 公共 STUN | 探测公网反射地址 |

---

## 2. 构建 Flutter 客户端

### 2.1 构建流程总览

```mermaid
flowchart LR
    A["1. cargo build --release<br/>6 个 Rust 动态库"] --> B["2. 生成 BLAKE3 清单<br/>libs.manifest"]
    B --> C["3. 复制动态库到平台目录"]
    C --> D["4. flutter build linux / windows / apk"]
    D --> E["5. 签名与打包<br/>AppImage / deb / MSIX / APK / AAB"]
```

### 2.2 Linux 一键构建（推荐）

仓库已内置生产构建脚本 [scripts/build_linux.sh](../scripts/build_linux.sh)，会自动完成 6 个 Rust 动态库编译、`libecho_storage.so` 零 `sqlite3_*` 符号校验、Flutter Linux Runner 补全、`flutter analyze`、`flutter test` 与 Release 打包：

```bash
./scripts/build_linux.sh
./apps/echo_flutter/build/linux/x64/release/bundle/echo_flutter
```

### 2.3 Linux 手动构建

```bash
cargo build --release -p echo-bridge -p echo-crypto -p echo-storage -p echo-net -p echo-av -p echo-wasm-host --lib
nm -D target/release/libecho_storage.so | grep sqlite3_ || echo "OK: ZERO sqlite3_ symbols"

cd apps/echo_flutter
flutter pub get
flutter build linux --release
cp ../../target/release/libecho_{bridge,crypto,storage,net,av,wasm_runtime}.so \
   build/linux/x64/release/bundle/lib/
```

### 2.4 Windows

```powershell
cargo build --release -p echo-bridge -p echo-crypto -p echo-storage -p echo-net -p echo-av -p echo-wasm-host --lib
cd apps/echo_flutter
flutter build windows --release
# apps/echo_flutter/windows/echo_native_libs.cmake 会在 CMake 构建阶段自动将
# echo_*.dll 复制到 build/windows/x64/runner/Release/ (与 echo_flutter.exe 同目录,
# 配合 LOAD_LIBRARY_SEARCH_APPLICATION_DIR 防 DLL 劫持)
```

### 2.5 Android

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk

# 构建并输出到 jniLibs
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o apps/echo_flutter/android/app/src/main/jniLibs \
  build --release -p echo-bridge -p echo-crypto -p echo-storage -p echo-net -p echo-av -p echo-wasm-host

cd apps/echo_flutter
flutter build apk --release          # 或 flutter build appbundle --release
```

> 开启 `Always-On Direct` 或 `Full Mesh Node` 档位时，用户需在系统设置中授予前台服务通知权限并将 ECHO 加入电池优化白名单，以保证锁屏后 NAT 心跳与路由中转持续运行。

---

## 3. 进阶用户 / 软路由 / 大上行节点建议

客户端 **设置 → 组网与电源策略** 中：

1. **拓扑策略**：保持 `Auto`，或手动选择 `MeshMultiHop` / `Tree` / `Hybrid`（见 [PLAN_v2.1.md §7.4](./PLAN_v2.1.md#74-自适应覆盖网路由网状多跳--树状--混合拓扑)）。
2. 勾选 **自愿加入全网公共打洞** / **自愿开放公共中继**（仅转发 ECHO 内部加密帧，绝不作为外网出口代理）。
3. 7x24h 常驻主机可勾选 **跳过 20 分钟稳定度预热**。
4. 勾选 **`Uncapped / Power-User Override`** 解除默认家用光猫保护上限（`128~256` 并发槽位 / `30 次/秒` / 树扇出 `16`），由系统 `ulimit -n` 与物理上行带宽决定承载能力。
