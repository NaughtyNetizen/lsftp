# LSFTP — 安全文件传输系统

《软件与系统安全》实验 1B：安全文件传输软件设计与实现

- 提交人：王文浩（202649210129088）
- 协议版本：LSFTP v1（承载方案 A：LSFTP over HTTPS）
- 设计文档：[docs/superpowers/specs/2026-11-11-lsftp-design.md](docs/superpowers/specs/2026-11-11-lsftp-design.md)

LSFTP 是一个多用户、并发、端到端加密的文件传输系统。客户端与服务端之间通过自定义的
LSFTP 帧协议通信，承载在 TLS 1.3 + 双向证书（mTLS）之上；文件落盘前按块做 AES-256-GCM
信封加密，上传下载全程 SHA-256 校验，支持分块断点续传、按身份带宽限速与完整审计。

系统提供两种客户端：纯 Java 命令行 REPL（`lsftp-client`）和 Thymeleaf + 原生 JS 的 Web UI。

## 1. 技术栈

| 层次 | 选型 |
|---|---|
| 语言 / 运行时 | Java 21（Temurin） |
| 服务端框架 | Spring Boot 3.4.5、Spring Security、Spring Data JPA、Thymeleaf |
| 构建 | Maven 多模块（父 pom + BOM 依赖管理） |
| 数据库 | MySQL 8.4（测试用 H2 MySQL 兼容模式） |
| 传输安全 | TLS 1.3、mTLS（`client-auth: need`）、自签 CA + PKCS#12 |
| 密码学 | AES-256-GCM（每文件 DEK + 主密钥包裹）、BCrypt（strength 12）、SHA-256 |
| 部署 | Docker Compose 五节点 + `attack` profile、多阶段镜像、非 root + 只读根文件系统 |
| 测试 | JUnit 5、MockMvc、Mockito，262 项单元/集成测试 |

## 2. 模块与目录结构

```
lsftp/
├── pom.xml                     父 pom：Java 21、Spring Boot BOM、插件版本管理
├── lsftp-common/               协议层（无 Spring 依赖，客户端与服务端共用）
│   └── src/{main,test}/java/com/lsftp/common/
│       ├── protocol/           Protocol 常量、MessageType 编号、ErrorCode
│       ├── dto/                各消息类型的请求/响应记录
│       ├── codec/              FrameCodec 帧编解码 + FrameDecodeException
│       └── util/               FileNames 文件名校验、Hashing、Validators
├── lsftp-server/               Spring Boot 服务端
│   └── src/{main,test}/java/com/lsftp/server/
│       ├── config/             SecurityConfig、TomcatConfig、CryptoConfig、ServerProperties
│       ├── security/           RateLimitFilter、TokenAuthFilter、RateLimiter、FrameRequests
│       ├── service/            AuthService、AuditService、SessionContext
│       ├── crypto/             CryptoService（DEK 生成/包裹、分块 GCM 加解密）
│       ├── storage/            StorageService（隔离存储、路径穿越防护）
│       ├── transfer/           TransferService、TransferExecutor、BandwidthLimiter
│       ├── domain/ repo/       JPA 实体与仓库（users/files/transfer_tasks/sessions/audit_log）
│       └── web/                FrameController（协议端点）、PageController、AuditApiController
│   └── src/main/resources/     application.yml、schema.sql、templates/、static/{css,js}
├── lsftp-client/               纯 Java CLI（shade fat jar）
│   └── src/{main,test}/java/com/lsftp/client/
│       ├── cli/                Main（REPL）、CliOptions（参数/环境变量）
│       ├── net/                LsftpClient、TlsContexts、HeartbeatDaemon、DownloadListener
│       └── transfer/           TransferManager（并发任务）、TransferTask
├── attacker/                   攻击模拟套件（纯 Python 标准库，设计文档 §9）
│   ├── lsftp_attack/           帧客户端（http.client + ssl）、会话缓存、报告渲染、评测 PKI
│   ├── suites/                 smoke/mitm/sqli/replay/privesc/traversal/tamper/brute/flood
│   ├── run_attacks.py          统一入口，输出 attack_report.txt/json
│   └── output/                 运行期报告目录（.gitignore 排除）
├── docker/
│   ├── Dockerfile.server       多阶段 maven→JRE21，非 root uid 10001，入口执行 ACL 脚本
│   ├── Dockerfile.client       多阶段构建 CLI fat jar，工作目录 /data
│   ├── Dockerfile.attacker     python:3.12-alpine + openssl（现场伪造证书）
│   └── gen-certs.sh            PKI 引导：CA(4096) → server/client-a/client-b(2048) → PKCS#12
├── scripts/
│   ├── dev-build.sh            便携工具链本地全量构建（含测试）
│   ├── acl-setup.sh            存储目录 chown/chmod 700 + setfacl（User/Group/Mask）
│   ├── e2e-verify.sh           黄金路径端到端验证（注册→登录→上传→下载→SHA-256 比对）
│   └── run-attacks.sh/.ps1     拉起服务端并运行攻击套件，打印攻击报告
├── docs/superpowers/specs/     实验 1B 设计文档（要求映射、协议规范、威胁模型）
├── docker-compose.yml          ca / db / server / client-a / client-b（+ profile attack: attacker）
├── .env.example                环境变量模板（复制为 .env 后修改密钥）
└── .dockerignore               构建上下文排除：VCS、密钥、target、临时目录
```

`target/`、`certs/`、`storage/`、`.env`、`.e2e/` 均为运行期/构建期产物，已在 `.gitignore`
中排除，不随仓库分发。

## 3. 快速开始

### 3.1 Docker Compose（推荐，判卷与演示用）

前置：Docker Desktop（含 Compose v2）、可用的 8443 端口。

```bash
cd lsftp
cp .env.example .env          # 然后务必修改 LSFTP_MASTER_KEY 与各口令
docker compose up -d --build
```

启动顺序由 `depends_on` 保证：`ca` 一次性生成 PKI 到共享 `certs` 卷后退出 →
`db` 健康检查通过 → `server` 才开始启动（mTLS 材料与数据库均已就绪）。

| 服务 | 镜像 / 构建 | 职责 |
|---|---|---|
| `ca` | alpine:3.20 + openssl | 运行 `gen-certs.sh` 产出证书后退出（init 容器） |
| `db` | mysql:8.4 | 元数据库，`db-data` 卷，healthcheck |
| `server` | `docker/Dockerfile.server` | LSFTP 服务端，对外 `8443`，非 root、只读根 fs |
| `client-a` | `docker/Dockerfile.client` | 交互 CLI，持 client-a 证书，`client-a-data` 卷 |
| `client-b` | `docker/Dockerfile.client` | 交互 CLI，持 client-b 证书（用于越权对照） |

进入客户端交互会话：

```bash
docker compose run --rm client-a
```

查看服务端日志 / 停止 / 清理（含数据卷）：

```bash
docker compose logs -f server
docker compose down            # 保留卷
docker compose down -v         # 连同证书、数据库、存储一并删除
```

> `gen-certs.sh` 是幂等的：`certs` 卷中已有完整证书集时直接跳过。换 CA 需先 `down -v`。

### 3.2 本地构建（Windows 便携工具链）

工具链位于 `D:\HomeWork\_tools`（JDK 21 + Maven 3.9），无需安装到系统：

```bash
sh scripts/dev-build.sh        # Git Bash 中执行，mvn package -DskipTests=false
```

产物：

- `lsftp-server/target/lsftp-server-1.0.0.jar` — Spring Boot 可执行 jar
- `lsftp-client/target/lsftp-client.jar` — shade fat jar，主类 `com.lsftp.client.cli.Main`
- `lsftp-common/target/lsftp-common-1.0.0.jar` — 协议库

本地直接运行（需自备证书与 MySQL，并设置对应环境变量）：

```bash
java -jar lsftp-server/target/lsftp-server-1.0.0.jar
java -jar lsftp-client/target/lsftp-client.jar \
  --server https://localhost:8443 \
  --keystore /path/client-a-keystore.p12 --keystore-password changeit \
  --truststore /path/truststore.p12 --truststore-password changeit
```

## 4. CLI 客户端

配置优先级：命令行参数 > 环境变量 > 默认值。支持 `--key value` 与 `--key=value` 两种写法。

| 参数 | 环境变量 | 默认值 |
|---|---|---|
| `--server` | `LSFTP_SERVER` | `https://localhost:8443` |
| `--keystore` | `LSFTP_KEYSTORE` | 无（https 时必填） |
| `--keystore-password` | `LSFTP_KEYSTORE_PASSWORD` | 无 |
| `--truststore` | `LSFTP_TRUSTSTORE` | 无（https 时必填） |
| `--truststore-password` | `LSFTP_TRUSTSTORE_PASSWORD` | 无 |

交互命令：

| 命令 | 说明 |
|---|---|
| `register <user> <pass>` | 注册账号（默认角色 USER） |
| `login <user> <pass>` | 认证并启动心跳守护线程 |
| `ls` | 列出远端文件（FILE ID / FILENAME / SIZE / SHA-256 / CREATED） |
| `upload <local-path>` | 提交上传任务（异步、可续传） |
| `download <fileId> [dest-dir]` | 提交下载任务（异步、可续传） |
| `resume <taskId>` | 从上次偏移重新提交 FAILED 任务 |
| `tasks` | 查看传输任务表（方向 / 进度 / 状态 / 错误） |
| `delete <fileId>` | 删除远端文件（仅所有者或 ADMIN） |
| `logout` | 停止心跳并吊销 Token |
| `help` | 显示命令帮助 |
| `exit` | 停心跳、关线程池、登出并退出 |

典型会话：

```
LSFTP client (protocol v1) - server https://server:8443
> register alice AlicePass123
registered alice
> login alice AlicePass123
logged in as alice (role=USER)
> upload /data/sample.bin
upload task 3f2a... (sample.bin)
> tasks
> ls
> download 9c1d... /data/out
> exit
bye
```

长连接为课程硬性要求：客户端共享单个 `HttpClient` 连接池，显式 `Connection: keep-alive`，
`HeartbeatDaemon` 每 15s 发送 HEARTBEAT 帧，仅在 `exit` 时 shutdown。

## 5. Web UI

服务端内置 Thymeleaf 页面，浏览器访问 `https://localhost:8443/`（需信任 CA 且持有客户端证书）。

| 路径 | 页面 / 视图 |
|---|---|
| `/` | 传输文件（登录后的默认入口）：选择本地文件发起上传，查看每个任务的独立进度条与 暂停 / 继续 / 删除 / 取消 操作 |
| `/?view=files` | 文件管理：远端目录、下载、删除、详情 |
| `/login` | 登录与注册 |
| `/tasks` | 传输文件（兼容旧链接，与 `/` 同一视图） |
| `/admin/audit` | 审计日志（需 ADMIN） |

页面外壳是公开的，**所有数据**都经 `/lsftp/v1/frame` 或 `/admin/api/**` 获取，请求携带
`LSFTP-Token` 头；服务端无 HTTP Session（`STATELESS`）。

> 认证后的界面由单个 `app.html` 外壳承载「传输文件 / 文件管理 / 审计日志」三个视图，导航通过
> History API 切换显隐而不重新加载文档，因此上传 / 下载流水线常驻：切到别的页面不会暂停传输，
> 回来后进度、速度与控制按钮保持可用。只有整页刷新会销毁流水线，此时残留的运行中任务会被
> 标记为失败（浏览器不允许跨刷新保留本地 File 对象）。「传输文件」主按钮只出现在传输文件视图；
> 文件管理里的「下载」会生成下载任务并进入同一传输列表。

> 注意：`register` 只会创建 `USER` 角色，系统没有内置管理员引导。需要查看审计页时，
> 请在数据库中手工提升角色：
> ```sql
> UPDATE users SET role = 'ADMIN' WHERE username = 'alice';
> ```

## 6. LSFTP 协议

单一端点 `POST /lsftp/v1/frame`，控制帧为 JSON，数据帧为分块二进制。
分块大小 64 KiB，控制帧上限 64 KiB。

### 6.1 报头字段（仿 TCP 报头）

| 头字段 | 含义 |
|---|---|
| `LSFTP-Version` | 协议版本，当前为 1 |
| `LSFTP-Type` | 消息类型编号（见下表） |
| `LSFTP-Seq` | 会话内严格单调递增序号，防重放 |
| `LSFTP-Timestamp` | 毫秒时间戳，服务端校验 ±30s 窗口 |
| `LSFTP-Token` | 会话 Token（32 字节随机，DB 只存 SHA-256） |
| `LSFTP-Upload-Id` | 上传会话标识 |
| `LSFTP-Offset` | 分块偏移，用于断点续传 |
| `LSFTP-Chunk-Sha256` | 当前块明文 SHA-256 |
| `LSFTP-File-Name` | 原始文件名（白名单校验，≤255 字符） |
| `LSFTP-File-Size` | 文件总字节数 |
| `LSFTP-File-Sha256` | 整文件明文 SHA-256 |

### 6.2 消息类型

| 编号 | 类型 | 编号 | 类型 |
|---|---|---|---|
| `00`/`01` | REGISTER 请求/响应 | `34`/`42` | UPLOAD_INIT 请求/响应 |
| `11`/`12` | LOGIN 请求/响应 | `35`/`43` | UPLOAD_CHUNK 请求/响应 |
| `13`/`14` | LOGOUT 请求/响应 | `36`/`44` | UPLOAD_COMPLETE 请求/响应 |
| `21`/`22` | CATALOG 请求/响应 | `37`/`45` | RESUME_QUERY 请求/响应 |
| `31` | FILE_REQUEST | `38`/`39` | DELETE 请求/响应 |
| `32` | FILE_METADATA | `40`/`41` | HEARTBEAT 请求/响应 |
| `33` | FILE_CONTENT | `7F` | ERROR |

### 6.3 错误码

| 码 | 含义 | HTTP |
|---|---|---|
| 4001 | 参数 / 文件名非法 | 400 |
| 4011 | 未认证 / Token 失效 | 401 |
| 4031 | 越权访问 | 403 |
| 4041 | 资源不存在 | 404 |
| 4091 | 重放 / 序号冲突 | 409 |
| 4131 | 超大小 / 超配额 | 413 |
| 4231 | 账户锁定 | 423 |
| 4291 | 限流 | 429 |
| 5001 | 内部错误（不泄露细节） | 500 |

## 7. 安全设计

| 威胁 | 防护机制 |
|---|---|
| MITM / 窃听 | TLS 1.3 + CA 证书链校验 + mTLS（`client-auth: need`），无合法客户端证书握手即失败 |
| 传输 / 存储篡改 | TLS + 块级与整文件 SHA-256 + GCM 认证标签，篡改即解密失败 |
| 身份伪造 | BCrypt(strength 12) 口令哈希 + 随机 Token（DB 存哈希）+ mTLS 节点证书，节点身份与用户身份两层分离 |
| 暴力破解 | 失败 5 次锁定 15 分钟；登录 IP 限流 5 次/分钟 |
| 重放 | 登录后会话内 Seq 严格单调（拒绝 `seq <= lastSeq`）+ ±30s 时间窗 + Token 30min 滑动过期 |
| SQL 注入 | JPA 参数化查询 + 输入白名单校验 |
| 越权 | RBAC（USER / VIP / ADMIN）+ 文件所有权校验 |
| 路径穿越 | 文件名白名单 + UUID 存储名 + 路径规范化后必须落在 storage 根内 |
| DoS / 洪泛 | IP 与用户令牌桶 + Tomcat 连接/线程上限 + 帧体大小与超时限制 + 有界队列 |
| 资源耗尽 | 每用户并发 Semaphore + 1 GiB 磁盘配额 + 有界线程池 |
| 未授权目录访问 | 容器非 root(uid 10001) + 存储目录 700 + 只读根文件系统 + `acl-setup.sh` |

### 7.1 加密与存储布局

- 每文件生成随机 AES-256 DEK；DEK 由主密钥（`LSFTP_MASTER_KEY`）以 AES-GCM 包裹后存
  `files.dek_wrapped`，主密钥不落库。
- 落盘格式：64 KiB 明文块 → 每块独立 GCM（随机 12B nonce、128bit tag）→
  `[nonce | ciphertext | tag]` 顺序拼接，支持块对齐随机解密，因此下载可续传。
- 存储路径 `storage/{userId}/{fileId}.enc`，原始文件名只存数据库；
  未提交的分块隔离在 `storage/tmp/{uploadId}.part`，对目录列举不可见。

### 7.2 并发与限流参数

| 项 | 值 |
|---|---|
| Tomcat | maxConnections 200、maxThreads 50、connectionTimeout 20s、keepAliveTimeout 60s |
| 令牌桶 | 登录 5/min（IP）、通用 240/s（IP）、200/s（用户）；这两个桶只防滥用，实际速度由字节桶决定 |
| 带宽 | USER 1 MB/s、VIP 10 MB/s、ADMIN 不限（每用户字节令牌桶） |
| 传输线程池 | 核心 8、最大 16、有界队列 100，拒绝即 4291 |
| 每用户并发 | 上传 / 下载各 2 |
| 磁盘配额 | 每用户 1 GiB |

### 7.3 容器隔离与 ACL

`server` 容器以非 root `lsftp`(uid 10001) 运行，根文件系统只读，仅 `storage-data` 卷、
只读 `certs` 卷与 tmpfs `/tmp` 可写；`java.io.tmpdir` 指向 `/tmp`。入口先执行
`scripts/acl-setup.sh`（幂等）：确保存储目录存在、属主 `lsftp:lsftp`、模式 700，
并在支持的文件系统上演示 `setfacl -m u:lsftp:rwx,g:lsftp:rwx,m::rwx`。
ACL 失败不阻塞启动。这是相对 chroot 的轻量隔离替代方案（PDF p45 讨论题）。

## 8. 配置

复制 `.env.example` 为 `.env` 后修改；`docker compose` 会自动读取。**真实 `.env` 不要提交。**

| 变量 | 用途 | 模板默认值 |
|---|---|---|
| `LSFTP_DB_USER` / `LSFTP_DB_PASSWORD` | MySQL 业务账号 | `lsftp` / `lsftp-dev-pass` |
| `MYSQL_ROOT_PASSWORD` | MySQL root 口令（健康检查用） | `root-dev-pass` |
| `LSFTP_MASTER_KEY` | AES-256 主密钥，**必须是 32 字节的 Base64** | 演示占位值 |
| `CERT_PASSWORD` | 所有 PKCS#12 keystore/truststore 口令 | `changeit` |

生成强主密钥：`openssl rand -base64 32`

其余运行参数在 `lsftp-server/src/main/resources/application.yml`，均可用环境变量覆盖：

| 配置 | 环境变量 | 默认值 |
|---|---|---|
| `server.ssl.key-store` | `LSFTP_KEYSTORE` | `/certs/server-keystore.p12` |
| `server.ssl.trust-store` | `LSFTP_TRUSTSTORE` | `/certs/truststore.p12` |
| `spring.datasource.url` 中的主机 | `LSFTP_DB_HOST` | `db` |
| `lsftp.storage.root` | `LSFTP_STORAGE_ROOT` | `/data/storage` |
| `lsftp.quota-per-user-bytes` | — | 1073741824 |
| `lsftp.bandwidth.*` | — | USER 1 MB/s、VIP 10 MB/s |

数据库结构由 `schema.sql` 初始化（`ddl-auto: none`）：`users`、`files`、
`transfer_tasks`、`sessions`、`audit_log`。

> **生产部署前必须修改**：`LSFTP_MASTER_KEY`、`CERT_PASSWORD`、所有数据库口令。
> 模板中的值仅供课程演示。主密钥一旦更换，此前加密的文件将无法解密。

## 9. 测试与验证

### 9.1 单元 / 集成测试（262 项）

```bash
sh scripts/dev-build.sh
```

| 模块 | 测试数 | 覆盖内容 |
|---|---|---|
| `lsftp-common` | 24 | 帧编解码、消息编号、文件名校验、SHA-256 |
| `lsftp-server` | 155 | 认证/锁定/RBAC/越权/重放/限流/路径穿越/加密/完整性/续传、并发传输、Web UI、审计 API |
| `lsftp-client` | 83 | CLI 参数、mTLS 上下文、心跳守护、上传下载、并发任务管理（内置 Stub 服务端 + 测试 PKI） |

最近一次全量构建结果：**262 tests, 0 failures, 0 errors, 0 skipped**。
服务端集成测试使用 H2（MySQL 兼容模式）与测试证书，不依赖外部 MySQL。

### 9.2 端到端黄金路径

```bash
sh scripts/e2e-verify.sh
```

脚本自动拉起 `ca`/`db`/`server`，向 `client-a` 卷注入 1.5 MB 种子文件，然后驱动合法客户端走
注册 → 登录 → 上传（24 个分块）→ `ls` → 下载 → SHA-256 比对，全部通过输出 `E2E PASS`。
期望哈希由种子文件实时计算，因此脚本自包含、可重复运行。

该脚本只产生合法流量；**负面安全用例（重放、越权、穿越、注入、洪泛等）由 JUnit 套件与
`attacker/` 攻击套件双重验证**。

### 9.3 攻击模拟套件（`attacker/`，设计文档 §9）

纯 Python 标准库实现的攻方节点，运行在独立容器里（compose profile `attack`），
输出 `attacker/output/attack_report.txt` 与 `.json`：

```bash
sh scripts/run-attacks.sh        # 或 Windows: powershell -File scripts/run-attacks.ps1
```

| 用例 | 攻击 | 断言 |
|---|---|---|
| `smoke` | 黄金路径（对照组） | 注册/登录/分块上传/下载/断点续传/删除 + SHA-256 一致 |
| `mitm` | 无客户端证书、伪造 CA 客户端证书、伪造服务器证书、TLS 1.2 降级、明文 HTTP | 握手失败 / 客户端拒绝伪证书 / 仅 TLS 1.3 |
| `sqli` | 登录、注册、文件名、fileId 注入 | 401/400；文件名按字面存储；库仍可用 |
| `replay` | 原样重放、旧 Seq、Seq 回退、±30s 外时间戳、吊销后复用 Token | 409(4091) / 400(4001) / 401(4011) |
| `privesc` | B 读/删 A 的文件、劫持 A 的上传会话、伪造 Token、USER 读审计 API | 403(4031) / 401(4011) |
| `traversal` | `../`、绝对路径、设备名、控制字符、非法 UUID、未对齐 offset | 400(4001)，编码型名字按字面存储 |
| `tamper` | 篡改分块/哈希、整文件哈希不符、截断提交 | 400(4001)，偏移不前移，不落盘 |
| `brute` | 连续错误口令 | 5/min/IP → 4291；5 次失败 → 4231（锁定后正确口令也拒绝） |
| `flood` | 1500 帧并行洪泛（约 280 帧/秒）、70 KiB 超长帧、4 路并发上传、24 路伪 Token 连接 | 4291 / 4131 / 并发上限 2 / 洪泛后仍可用 |

套件退出码 0 表示全部攻击被拦截；`flood` 只验证应用层防护，与 §10 的口径一致。
`LOGIN_IP` 桶为 5 次/分钟，套件会按需等待令牌补充（报告中注明等待原因）。

## 10. 已知范围与限制

- 攻击模拟套件位于 `attacker/`（纯 Python 标准库，compose profile `attack`），黑盒验证
  MITM/注入/爆破/重放/越权/穿越/篡改/洪泛；结论写入 `attacker/output/attack_report.txt`。
- 不实现证书撤销（CRL/OCSP），证书有效期 365 天，撤销机制仅在设计文档中讨论。
- 仅验证**应用层** DoS 防护（令牌桶、有界队列、连接上限），不宣称抗网络层 DDoS。
- 无内置管理员引导，ADMIN 角色需手工在数据库设置（见 §5）。
- `docs/protocol.md`（报头图 + 各模块时序图）、`docs/security.md`、实验报告与演示视频
  为后续交付物，尚未生成。
- 明文 HTTP 仅用于本地测试 stub，生产路径强制 https + mTLS。
