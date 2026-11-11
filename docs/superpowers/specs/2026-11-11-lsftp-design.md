# LSFTP 安全文件传输系统 — 设计文档（实验 1B）

- 课程：《软件与系统安全》实验 1B：安全文件传输软件设计与实现
- 提交人：王文浩（202649210129088）
- 日期：2026-11-11
- 截止：2026-11-24 23:55（课程网站，ZIP 不加密）
- 状态：已经用户批准（协议承载方案 A：LSFTP over HTTPS；便携 JDK 工具链）

## 1. 实验要求映射（PDF 核对结论）

| PDF 要求 | 本设计落点 |
|---|---|
| 简单但安全的文件传输协议，多用户并发、完整传输（p33） | LSFTP 协议（§3），分块+SHA-256 端到端校验，线程池并发 |
| 抵御 MITM/DDoS/SQL 注入等（p33） | §4 威胁-防护映射；本地 Docker 验证应用层 DoS，不宣称抗网络层 DDoS |
| 长连接、显式 keep-alive、守护线程维护至手动关闭（p36-37） | HTTP/1.1 持久连接 + 客户端心跳守护线程（§7.2），代码显式设置 |
| 报告含各模块时序图 + 仿 TCP 报头图（p36-37、48） | docs/protocol.md（报头字段图 + 每模块时序图），消息编号仿 p48 样例 |
| 服务端 ACL、可读写目录以脚本体现（p45） | scripts/acl-setup.sh + 容器非 root/只读根文件系统/目录隔离（§8.3） |
| 加分：断点续传（p40） | 上传 RESUME_QUERY + 下载 offset（§3.4、3.5） |
| 加分：公钥身份验证/双向证书（p40） | mTLS：CA 签发 server/client 证书，Tomcat client-auth=need（§4.1） |
| 加分：多文件并发 + GUI（p40） | CLI TransferManager 多线程 + Web UI 传输任务页（§7） |
| 加分：按身份带宽控制 VIP（p40） | 每用户令牌桶字节限速：USER 1MB/s、VIP 10MB/s、ADMIN 不限（§6.3） |
| Windows 判卷、视频展示编译部署测试（p33） | Docker Compose 一键构建部署；便携 JDK 本地可编译 |
| 代码开源、Git 完整记录（p2） | 项目 git 仓库，逐功能提交；远程仓库提交前与用户确认 |

## 2. 总体架构

技术栈：Java 21、Spring Boot 3.4、Maven 多模块、MySQL 8.4、Thymeleaf + 原生 JS、Docker Compose。

```
lsftp/                      父 pom（Java 21、Spring Boot BOM、依赖管理）
├── lsftp-common/           协议常量、消息类型、DTO、帧编解码、SHA-256 工具（无 Spring 依赖）
├── lsftp-server/           Spring Boot：TLS/mTLS、认证、RBAC、校验、限流、并发、
│                           传输引擎、AES-GCM 加密、存储、JPA/MySQL、审计、Web UI
├── lsftp-client/           纯 Java CLI：登录/注册/ls/upload/download/resume/tasks/delete，
│                           TransferManager 并发任务、心跳守护线程、mTLS HttpClient
├── attacker/               Python 攻击套件（独立容器，无合法客户端证书）
├── docker/                 Dockerfile.server、Dockerfile.client、Dockerfile.attacker、gen-certs.sh
├── scripts/                acl-setup.sh、dev 构建脚本、压测脚本
├── docs/                   protocol.md（报头图+时序图）、security.md（威胁模型）、本报告素材
└── docker-compose.yml      ca / db / server / client-a / client-b / attacker
```

分层职责与用户架构表一一对应：Client→lsftp-client；Web UI→server 内 Thymeleaf；LSFTP→common+server 帧分发；TLS→Tomcat；Authentication/Authorization/Input Validation/Rate Limiting/Concurrency→server 过滤器链与服务层；Transfer Engine/Encryption/Integrity/Local Storage→server 存储子系统；Database→MySQL+JPA；Audit→server 审计服务；Attack Simulation→attacker；Docker Compose→部署；Security Testing→JUnit 5+压测+攻击套件。

## 3. LSFTP 协议规范

### 3.1 承载与长连接

- 承载：HTTPS（TLS 1.3，X.509，双向证书）。所有业务帧 POST 到统一端点 `/lsftp/v1/frame`，由报头 `LSFTP-Type` 分发——这是"自定义应用层协议"的体现，等价于 p46 认可的 `sizeof(json)||json||payload` 的 HTTPS 形态。
- 长连接：HTTP/1.1 持久连接。客户端使用单个共享 `java.net.http.HttpClient`（连接池复用），显式 `Connection: keep-alive`；**心跳守护线程**每 15s 发 HEARTBEAT，直到用户手动 exit 才关闭。服务端 Tomcat `keepAliveTimeout=60s`、`maxKeepAliveRequests=-1`（不限制单连接请求数）。禁止一次请求即关连接。
- 控制帧：`Content-Type: application/json`，body 为 JSON。数据帧：`application/octet-stream`，body 为原始分块字节。

### 3.2 报头字段（仿 TCP 报头，报告需画图）

| 字段 | 位置 | 宽度/格式 | 含义 |
|---|---|---|---|
| Version | LSFTP-Version | 整数，当前=1 | 协议版本 |
| Type | LSFTP-Type | 2 位十六进制 | 消息类型（§3.3） |
| Seq | LSFTP-Seq | 64bit 单调递增 | 会话内序号，防重放 |
| Timestamp | LSFTP-Timestamp | epoch 毫秒 | 时间戳窗口 ±30s |
| Token | LSFTP-Token | 256bit 随机串 | 会话令牌（注册/登录帧除外） |
| Upload-Id | LSFTP-Upload-Id | UUID | 上传/续传数据帧专用 |
| Offset | LSFTP-Offset | 64bit 字节偏移 | 分块偏移 |
| Chunk-Sha256 | LSFTP-Chunk-Sha256 | hex | 本块明文 SHA-256 |
| Payload-Length | Content-Length | 字节数 | 载荷长度（HTTP 自带） |

### 3.3 消息类型（编号仿 p48 样例并扩展）

| 名称 | 编号 | 说明 |
|---|---|---|
| REGISTER_REQUEST / RESPONSE | 00 / 01 | 注册 |
| LOGIN_REQUEST / RESPONSE | 11 / 12 | 登录，返回 Token |
| LOGOUT_REQUEST / RESPONSE | 13 / 14 | 注销，吊销 Token |
| CATALOG_REQUEST / RESPONSE | 21 / 22 | 远程文件目录 |
| FILE_REQUEST | 31 | 下载请求（fileId, offset） |
| FILE_METADATA | 32 | 下载元数据（filename,size,sha256） |
| FILE_CONTENT | 33 | 下载数据（octet-stream 流式） |
| UPLOAD_INIT | 34 | 上传初始化（filename,size,sha256）→ 返回 uploadId+receivedOffset |
| UPLOAD_CHUNK | 35 | 上传分块（头：Upload-Id/Offset/Chunk-Sha256） |
| UPLOAD_COMPLETE | 36 | 完成上传（整体 SHA-256 校验→加密→原子提交） |
| RESUME_QUERY | 37 | 续传查询（filename,size,sha256）→ 已收偏移 |
| DELETE_REQUEST / RESPONSE | 38 / 39 | 删除文件 |
| HEARTBEAT_REQUEST / RESPONSE | 40 / 41 | 心跳，维持长连接 |
| ERROR | 7F | 错误帧 {code,message} |

### 3.4 上传流程（含断点续传）

1. `UPLOAD_INIT{filename,size,sha256}` → 服务端校验文件名/配额/并发 → 建 transfer_task 与隔离临时文件 `storage/tmp/{uploadId}.part` → 返回 `{uploadId, receivedOffset}`（新传=0；同名同大小同哈希的未完成任务返回已收偏移，即续传）。
2. `UPLOAD_CHUNK`（头带 Upload-Id/Offset/Chunk-Sha256，body=64KiB 明文块，TLS 保护）→ 校验块哈希与偏移连续性 → 追加写 `.part` → 更新 receivedOffset。
3. `UPLOAD_COMPLETE{uploadId}` → 服务端流式重算 `.part` 整体 SHA-256 与 INIT 值比对 → 流式 AES-256-GCM 分块加密写 `{fileId}.enc.tmp` → 原子 `ATOMIC_MOVE` 为 `{fileId}.enc` → 元数据入 DB → 删 `.part`。
4. 中断后客户端 `RESUME_QUERY` 取回偏移继续发块。分块固定 64KiB（协议常量）。

### 3.5 下载流程（含断点续传）

`FILE_REQUEST{fileId,offset}` → 所有权/RBAC 校验 → 响应头带 FILE_METADATA（filename,size,sha256），body 为从 offset 起的解密字节流（存储按 64KiB 块独立 GCM 加密，支持块对齐随机访问）。offset 必须为 64KiB 整数倍（0 表示从头），否则 4001。客户端边收边算 SHA-256，完成后与元数据比对。offset>0 即下载续传。

### 3.6 认证与防重放

- 注册：用户名 3-32 位 `[a-zA-Z0-9_]`，密码 ≥8 位含字母数字，BCrypt（strength 12）存哈希。
- 登录：成功返回 256bit 随机 Token（DB 存 SHA-256 哈希），有效期 30min 滑动；失败计数 5 次锁定 15min。
- 防重放：注册/登录帧无会话、不校验 Seq（其防重放由 TLS 与登录限流承担）；登录后所有帧会话内 Seq 严格单调递增，服务端拒绝 `seq<=lastSeq`（ERROR 4091）；Timestamp 超出 ±30s 窗口拒绝；Token 吊销/过期即失效。
- 节点身份：mTLS 客户端证书（CN=client-a/client-b）由 CA 签发；用户身份：密码+Token。两层分离，报告说明。

### 3.7 错误码

4001 参数/文件名非法；4011 未认证/Token 失效；4031 越权；4041 资源不存在；4091 重放/序号冲突；4131 超大小/配额；4231 账户锁定；4291 限流；5001 内部错误。HTTP 状态码同步映射（400/401/403/404/409/413/423/429/500）。

## 4. 安全设计（威胁 → 防护 → 验证）

| 威胁 | 防护机制 | 攻击验证 |
|---|---|---|
| MITM/窃听 | TLS 1.3 + CA 证书链校验 + mTLS（client-auth=need） | attacker 无合法证书→握手失败；自签伪证书→客户端拒绝 |
| 传输/存储篡改 | TLS + 块/整体 SHA-256 + GCM tag | 篡改分块→哈希不符拒绝 |
| 身份伪造 | BCrypt + Token + mTLS 节点证书 | 伪 Token→4011 |
| 暴力破解 | 失败锁定 + 登录 IP 限流 | brute_test 触发 4231/4291 |
| 重放 | Seq 单调 + 时间窗 + Token | replay_test→4091 |
| SQL 注入 | JPA 参数化 + 输入白名单校验 | sqli_test 全部无效 |
| 越权 | RBAC（ADMIN/USER/VIP）+ 文件所有权校验 | B 访问 A 的 fileId→4031 |
| 路径穿越 | 文件名白名单 + UUID 存储名 + 路径规范化校验 | traversal_test→4001 |
| DoS/洪泛 | IP/用户令牌桶 + Tomcat 连接/线程上限 + 体大小/超时限制 + 有界队列 | flood_test 下合法请求仍成功 |
| 资源耗尽 | 每用户并发 Semaphore + 磁盘配额 + 有界线程池 | 并发压测 |
| 未授权目录访问 | 容器非 root + 存储目录 700 + 只读根 fs + ACL 脚本 | 容器内验证 |

### 4.1 PKI

`docker/gen-certs.sh`（openssl）：生成 CA（4096 RSA）→ 签发 server（SAN=server,localhost）、client-a、client-b（2048 RSA）→ 输出 PKCS12 keystore + truststore。attacker 只持有 CA 公钥、无客户端证书。证书有效期 365 天。撤销机制在文档说明（实验不实现 CRL）。

## 5. 数据模型（MySQL 8.4，utf8mb4，JPA 参数化）

- `users`：id, username(unique), password_hash, role(USER/VIP/ADMIN), failed_attempts, locked_until, created_at
- `files`：id(UUID), owner_id, filename, size, sha256, dek_wrapped, status, created_at
- `transfer_tasks`：id(UUID), user_id, filename, direction, total_size, received_offset, sha256, status, created_at, updated_at
- `sessions`：token_hash(PK), user_id, last_seq, expires_at, created_at
- `audit_log`：id, ts, user_id, ip, event, detail, success

初始化 schema.sql；测试用 H2（MySQL 兼容模式）。

## 6. 存储、加密与并发

### 6.1 存储布局

`storage/{userId}/{fileId}.enc`（随机 UUID，文件名只存 DB）；`storage/tmp/{uploadId}.part`（隔离临时区，未提交不可见）。目录 700、属主非 root。任何用户输入不直接拼接路径；规范化后校验必须落在 storage 根内。

### 6.2 加密与完整性

- 每文件随机 DEK（AES-256）；DEK 用主密钥 AES-GCM 包裹存 `files.dek_wrapped`；主密钥来自环境变量 `LSFTP_MASTER_KEY`（compose secret）。
- 落盘格式：64KiB 明文块 → 每块独立 GCM（随机 12B nonce）→ `[nonce|ciphertext|tag]` 顺序拼接，支持块对齐随机解密（下载续传）。
- 明文 SHA-256 存元数据；上传块级+整体校验，下载端到端校验。

### 6.3 并发与限流

- Tomcat：maxConnections=200、maxThreads=50、connectionTimeout=20s、keepAliveTimeout=60s。
- 请求体：控制帧 ≤64KiB，数据帧 ≤64KiB+开销；超限 4131。
- 令牌桶（自实现，教学可读）：IP 登录 5/min、IP 通用 60/s、用户 30/s；超限 4291。
- 传输线程池：有界队列（核心 8、最大 16、队列 100），拒绝即 4291；每用户并发上传/下载各 2（Semaphore）。
- 带宽控制：每用户字节令牌桶 USER 1MB/s、VIP 10MB/s、ADMIN 不限（加分项）。
- 磁盘配额：每用户 1GiB。

## 7. 客户端与 Web UI

### 7.1 Java CLI（lsftp-client）

纯 Java 命令行 REPL：`register/login/ls/upload/download/resume/tasks/delete/logout/exit`。配置：server URL、keystore/truststore 路径与密码（命令行参数）。mTLS `HttpClient`（HTTP/1.1）。

### 7.2 长连接守护（硬性要求）

单个共享 HttpClient 连接池；`HeartbeatDaemon`（ScheduledExecutorService）每 15s 发 HEARTBEAT；显式 `Connection: keep-alive`；exit 时才 shutdown。代码注释标明对应 p36 要求。

### 7.3 TransferManager

线程池并发多文件上传/下载；任务表（id/文件名/方向/进度/状态）；`tasks` 命令查看；失败任务可 resume。

### 7.4 Web UI（Thymeleaf + 原生 JS）

页面：登录/注册、文件管理（列表/上传/下载/删除）、传输任务（进度条轮询）、审计（ADMIN）。JS 用 fetch 走同一 LSFTP 端点与报头，Token 存 sessionStorage（自定义头天然免疫 CSRF）；分块上传用 File.slice(64KiB) 逐块发送显示进度；下载用浏览器原生流。GUI 满足"多文件并发"加分项。

## 8. 部署（Docker Compose）

### 8.1 节点

| 服务 | 镜像/构建 | 职责 |
|---|---|---|
| ca | alpine+openssl | 运行 gen-certs.sh 产出证书到 certs 卷后退出（init） |
| db | mysql:8.4 | 元数据库，健康检查，db-data 卷 |
| server | Dockerfile.server（多阶段 maven→JRE21） | LSFTP 服务端，8443，非 root，只读根 fs |
| client-a / client-b | Dockerfile.client | 交互 CLI，各持 client-a/b 证书 |
| attacker | python:3.12-alpine | 攻击套件，无客户端证书 |

自定义 bridge 网络 lsftp-net；server 依赖 db healthy + ca 完成；五角色节点 + db 基础设施。

### 8.2 构建工具链

便携 Temurin 21 + Maven 3.9.16 于 `D:\HomeWork\_tools`（用户批准）；本地 `mvn` 编译测试；Docker 多阶段构建用于部署与视频演示。

### 8.3 ACL（p45 硬性要求）

`scripts/acl-setup.sh`：创建非 root 运行用户、storage 目录 chown/chmod 700、setfacl 演示 User/Group/Mask；server 容器 entrypoint 执行；容器只读根文件系统 + 仅 storage/certs 卷可写。文档讨论 chroot/容器隔离。

## 9. 攻击模拟（attacker/，Python）

mitm_test（伪证书/无证书握手）、sqli_test、brute_test、replay_test、privesc_test、traversal_test、flood_test；各输出 PASS/FAIL 证据，汇总 attack_report.txt。flood 仅验证应用层 DoS 防护，文档明确不宣称抗网络层 DDoS。

## 10. 测试策略

- common：帧编解码、校验、哈希单测。
- server：认证/锁定/RBAC/越权/重放/限流/路径穿越/加密/完整性/续传 单元+集成（H2、MockMvc、测试证书）。
- 并发：多线程多文件上传下载 SHA-256 一致性。
- 端到端：compose 五节点，正常流程 + 攻击套件全绿。
- 可选：OWASP ZAP baseline（docker）补充扫描。

## 11. 交付物

源码（git 完整记录）、docs/protocol.md（报头图+各模块时序图）、docs/security.md、攻击报告、演示视频（用户录制）、实验报告（后续生成）、提交 ZIP `王文浩_202649210129088_EX1B`（后续包装）。

## 12. 范围裁剪（YAGNI）

不做 OAuth/2FA（Token+BCrypt+mTLS 足够）、K8s、ProtoBuf、CRL 在线撤销；Web 与 CLI 共用同一协议与认证，不做双套会话体系。