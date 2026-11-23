# LSFTP 安全文件传输系统设计文档

- 课程：《软件与系统安全》实验 1B：安全文件传输软件设计与实现
- 提交人：王文浩（202649210129088）
- 日期：2026-11-11
- 提交截止：2026-11-24 23:55

## 1. 实验要求与设计对照

本系统面向多用户并发场景下的安全文件传输。客户端提供 Java 命令行与 Web 两种界面，服务端负责认证、访问控制、加密存储和审计，两端之间以自定义的 LSFTP 应用层协议承载于 HTTPS 之上。整套运行环境由 Docker Compose 编排，并配备独立的攻击套件验证防护措施是否有效。

实验指导对协议、并发、长连接、安全防护和报告内容提出了明确要求，其中断点续传、双向证书、多文件并发与图形界面、按身份带宽控制属于加分项。下表列出各项要求在本设计中的落点。

| 实验要求 | 设计落点 |
|---|---|
| 简单但安全的文件传输协议，支持多用户并发与完整传输 | LSFTP 协议（第 3 节）；分块传输配合 SHA-256 端到端校验，线程池处理并发 |
| 抵御中间人、拒绝服务、SQL 注入等攻击 | 第 4 节的威胁与防护映射；本地 Docker 环境验证应用层 DoS 防护 |
| 长连接、显式 keep-alive，守护线程维持到手动关闭 | HTTP/1.1 持久连接与客户端心跳守护线程（第 7.2 节） |
| 报告需给出各模块时序图和仿 TCP 报头图 | docs/protocol.md 收录报头字段图与各模块时序图，消息编号参照实验指导中的示例 |
| 服务端 ACL、可读写目录以脚本体现 | scripts/acl-setup.sh，配合容器非 root 运行、只读根文件系统与目录隔离（第 8.3 节） |
| 加分项：断点续传 | 上传 RESUME_QUERY 与下载 offset（第 3.4、3.5 节） |
| 加分项：公钥身份验证 / 双向证书 | mTLS，CA 签发服务端与客户端证书，Tomcat client-auth=need（第 4.1 节） |
| 加分项：多文件并发与图形界面 | TransferManager 多线程任务与 Web 界面传输任务页（第 7 节） |
| 加分项：按身份带宽控制 VIP | 每用户字节令牌桶，USER 1MB/s、VIP 10MB/s、ADMIN 不限（第 6.3 节） |
| Windows 环境判卷，视频需展示编译、部署与测试 | Docker Compose 一键构建部署，便携 JDK 工具链本地可编译 |
| 代码开源、Git 完整记录 | 项目 Git 仓库逐功能提交 |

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

模块按职责划分：lsftp-common 只放协议常量、DTO 和帧编解码，不依赖 Spring，便于客户端与服务端共用；lsftp-server 承载 TLS/mTLS、认证与授权、输入校验、限流、传输引擎、加密存储和审计，Web 界面也由它提供；lsftp-client 是独立的纯 Java 命令行程序；attacker 作为独立容器模拟攻击。证书、镜像、ACL 和构建脚本集中在 docker/ 与 scripts/，docker-compose.yml 把 ca、db、server、client-a、client-b、attacker 编成一套环境。

以下按协议、安全、数据模型、存储与并发、客户端、部署与验证的顺序说明各部分设计。

## 3. LSFTP 协议规范

### 3.1 承载方式与长连接

LSFTP 承载在 HTTPS 之上，使用 TLS 1.3 和 X.509 双向证书。所有业务帧以 POST 发送到统一端点 `/lsftp/v1/frame`，由报头 `LSFTP-Type` 区分消息类型；在成熟传输层之上自定义帧格式，即本实验要求的应用层协议。

长连接采用 HTTP/1.1 持久连接。客户端复用单个共享 `java.net.http.HttpClient` 的连接池，显式设置 `Connection: keep-alive`，并由心跳守护线程每 15 秒发送一次 HEARTBEAT，直到用户输入 exit 才关闭连接。服务端 Tomcat 设置 `keepAliveTimeout=60s`、`maxKeepAliveRequests=-1`，不限制单连接上的请求数，也不在单次请求后关闭连接。

控制帧的 `Content-Type` 为 `application/json`，body 为 JSON；数据帧为 `application/octet-stream`，body 是原始分块字节。

### 3.2 报头字段

报头字段参照 TCP 报头的形式设计，字段图与各模块时序图见 docs/protocol.md。

| 字段 | 位置 | 宽度/格式 | 含义 |
|---|---|---|---|
| Version | LSFTP-Version | 整数，当前=1 | 协议版本 |
| Type | LSFTP-Type | 2 位十六进制 | 消息类型（第 3.3 节） |
| Seq | LSFTP-Seq | 64bit 单调递增 | 会话内序号，防重放 |
| Timestamp | LSFTP-Timestamp | epoch 毫秒 | 时间戳窗口 ±30s |
| Token | LSFTP-Token | 256bit 随机串 | 会话令牌（注册/登录帧除外） |
| Upload-Id | LSFTP-Upload-Id | UUID | 上传/续传数据帧专用 |
| Offset | LSFTP-Offset | 64bit 字节偏移 | 分块偏移 |
| Chunk-Sha256 | LSFTP-Chunk-Sha256 | hex | 本块明文 SHA-256 |
| Payload-Length | Content-Length | 字节数 | 载荷长度（HTTP 自带） |

### 3.3 消息类型

消息编号参照实验指导中的示例编排，并按需扩展。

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

1. 客户端发送 `UPLOAD_INIT{filename,size,sha256}`。服务端校验文件名、磁盘配额与并发数，建立 transfer_task 记录，并在隔离临时区创建 `storage/tmp/{uploadId}.part`，返回 `{uploadId, receivedOffset}`。新上传的偏移为 0；若存在同名、同大小、同哈希的未完成任务，则返回已接收偏移，客户端据此续传。
2. `UPLOAD_CHUNK` 的报头带 Upload-Id/Offset/Chunk-Sha256，body 为 64KiB 明文块，由 TLS 保护。服务端校验块哈希与偏移连续性后追加写入 `.part`，并更新 receivedOffset。
3. `UPLOAD_COMPLETE{uploadId}` 触发提交：服务端流式重算 `.part` 的整体 SHA-256 并与 INIT 中的值比对，再以流式 AES-256-GCM 分块加密写入 `{fileId}.enc.tmp`，通过 `ATOMIC_MOVE` 原子改名为 `{fileId}.enc`，随后写入元数据并删除 `.part`。
4. 传输中断后，客户端用 `RESUME_QUERY` 取回已接收偏移，从该处继续发送分块。分块大小在协议中固定为 64KiB。

### 3.5 下载流程（含断点续传）

`FILE_REQUEST{fileId,offset}` 先经过所有权与 RBAC 校验。响应报头返回 FILE_METADATA（filename,size,sha256），body 是从 offset 起解密后的字节流。存储按 64KiB 块独立做 GCM 加密，因此支持块对齐的随机访问；offset 必须是 64KiB 的整数倍（0 表示从头），否则返回 4001。客户端边接收边计算 SHA-256，完成后与元数据比对。offset 大于 0 即为下载续传。

### 3.6 认证与防重放

- 注册：用户名 3–32 位，限定 `[a-zA-Z0-9_]`；密码不少于 8 位且包含字母和数字，用 BCrypt（strength 12）存哈希。
- 登录：成功后返回 256bit 随机 Token，数据库只存其 SHA-256 哈希，有效期 30 分钟并滑动续期；连续失败 5 次锁定 15 分钟。
- 防重放：注册与登录帧尚未建立会话，不校验 Seq，其防重放由 TLS 和登录限流承担。登录之后的帧在会话内要求 Seq 严格单调递增，服务端拒绝 `seq<=lastSeq`（ERROR 4091）；Timestamp 超出 ±30s 窗口同样拒绝；Token 吊销或过期后立即失效。
- 节点身份由 mTLS 客户端证书保证（CN=client-a / client-b，CA 签发），用户身份由密码与 Token 保证，两层相互独立。

### 3.7 错误码

4001 参数或文件名非法；4011 未认证或 Token 失效；4031 越权；4041 资源不存在；4091 重放或序号冲突；4131 超大小或超配额；4231 账户锁定；4291 限流；5001 内部错误。HTTP 状态码同步映射为 400/401/403/404/409/413/423/429/500。

## 4. 安全设计

针对各类威胁逐项给出防护手段与对应的验证方式，攻击脚本见第 9 节。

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
| DoS/洪泛 | IP/用户令牌桶 + Tomcat 连接与线程上限 + 体大小/超时限制 + 有界队列 | flood_test 下合法请求仍成功 |
| 资源耗尽 | 每用户并发 Semaphore + 磁盘配额 + 有界线程池 | 并发压测 |
| 未授权目录访问 | 容器非 root + 存储目录 700 + 只读根 fs + ACL 脚本 | 容器内验证 |

### 4.1 证书体系

`docker/gen-certs.sh` 用 openssl 生成 4096 位 RSA 的 CA，再由它签发 server（SAN=server, localhost）、client-a、client-b 三张 2048 位 RSA 证书，输出 PKCS12 keystore 与 truststore。attacker 节点只持有 CA 公钥，没有客户端证书。证书有效期 365 天。证书撤销机制只作说明，本实验不实现 CRL。

## 5. 数据模型

数据库为 MySQL 8.4，使用 utf8mb4，访问层统一用 JPA 参数化查询。表结构如下：

- `users`：id, username(unique), password_hash, role(USER/VIP/ADMIN), failed_attempts, locked_until, created_at
- `files`：id(UUID), owner_id, filename, size, sha256, dek_wrapped, status, created_at
- `transfer_tasks`：id(UUID), user_id, filename, direction, total_size, received_offset, sha256, status, created_at, updated_at
- `sessions`：token_hash(PK), user_id, last_seq, expires_at, created_at
- `audit_log`：id, ts, user_id, ip, event, detail, success

初始化使用 schema.sql；测试时切换到 H2 的 MySQL 兼容模式。

## 6. 存储、加密与并发

### 6.1 存储布局

文件按 `storage/{userId}/{fileId}.enc` 存放，存储名是随机 UUID，原始文件名只保存在数据库里；未提交的上传放在 `storage/tmp/{uploadId}.part`，隔离存放且提交前不可见。目录权限 700，属主为非 root 用户。任何用户输入都不直接拼接进路径，路径规范化后还须校验其落在 storage 根目录之内。

### 6.2 加密与完整性

- 每个文件随机生成 DEK（AES-256），DEK 由主密钥以 AES-GCM 包裹后存入 `files.dek_wrapped`；主密钥来自环境变量 `LSFTP_MASTER_KEY`，由 compose secret 注入。
- 落盘格式为 64KiB 明文块逐块独立 GCM 加密（每块随机 12B nonce），按 `[nonce|ciphertext|tag]` 顺序拼接，因而支持块对齐的随机解密，用于下载续传。
- 明文 SHA-256 存入元数据；上传做块级与整体两级校验，下载做端到端校验。

### 6.3 并发与限流

- Tomcat：`maxConnections=200`、`maxThreads=50`、`connectionTimeout=20s`、`keepAliveTimeout=60s`。
- 请求体：控制帧 ≤64KiB，数据帧 ≤64KiB 加协议开销；超限返回 4131。
- 令牌桶自行实现：IP 登录 5/min、IP 通用 240/s、用户 200/s；超限返回 4291。请求桶只防滥用，传输速度由字节桶单独限制（VIP 10 MB/s ≈ 156 帧/秒，请求桶取该值的约 1.3 倍，既不打断合法大文件上传，又低于单会话约 280 帧/秒的处理上限，洪泛仍会被拒）。
- 传输线程池使用有界队列（核心 8、最大 16、队列 100），拒绝时返回 4291；每用户上传、下载并发各限制为 2（Semaphore）。
- 带宽按用户身份控制：USER 1MB/s、VIP 10MB/s、ADMIN 不限速。
- 每用户磁盘配额 1GiB。

## 7. 客户端与 Web 界面

### 7.1 Java 命令行客户端

lsftp-client 是纯 Java 的命令行 REPL，提供 `register/login/ls/upload/download/resume/tasks/delete/logout/exit`。服务端 URL、keystore/truststore 路径与密码通过命令行参数传入；mTLS 使用 `java.net.http.HttpClient`（HTTP/1.1）。

### 7.2 长连接与心跳

客户端只创建一个共享 HttpClient 并复用其连接池；`HeartbeatDaemon` 基于 `ScheduledExecutorService` 每 15 秒发送 HEARTBEAT；请求显式带 `Connection: keep-alive`；仅在执行 exit 时关闭连接。协议侧的长连接配置见第 3.1 节。

### 7.3 TransferManager

用线程池并发执行多个上传/下载任务，维护任务表（id、文件名、方向、进度、状态），通过 `tasks` 命令查看，失败的任务可以用 `resume` 继续。

### 7.4 Web 界面

服务端 Thymeleaf 页面配合原生 JS，提供登录/注册、文件管理（列表、上传、下载、删除）、传输任务（进度条轮询）和审计（仅 ADMIN）四类页面。JS 用 fetch 访问同一个 LSFTP 端点并携带相同报头；Token 保存在 sessionStorage，通过自定义报头发送，不依赖 Cookie，因此不需要额外的 CSRF 令牌。分块上传用 `File.slice(64KiB)` 逐块发送并显示进度，下载使用浏览器原生流。

## 8. 部署（Docker Compose）

### 8.1 节点

| 服务 | 镜像/构建 | 职责 |
|---|---|---|
| ca | alpine+openssl | 运行 gen-certs.sh 产出证书到 certs 卷后退出（init） |
| db | mysql:8.4 | 元数据库，健康检查，db-data 卷 |
| server | Dockerfile.server（多阶段 maven→JRE21） | LSFTP 服务端，8443，非 root，只读根 fs |
| client-a / client-b | Dockerfile.client | 交互 CLI，各持 client-a/b 证书 |
| attacker | python:3.12-alpine | 攻击套件，无客户端证书 |

各节点接入自定义 bridge 网络 lsftp-net；server 在 db 健康检查通过、ca 完成证书生成之后启动。

### 8.2 构建工具链

本地使用便携版 Temurin 21 与 Maven 3.9.16（放在 `D:\HomeWork\_tools`），用 `mvn` 完成编译和测试；部署与视频演示使用 Docker 多阶段构建。

### 8.3 ACL 与目录权限

`scripts/acl-setup.sh` 创建非 root 运行用户，对 storage 目录执行 chown 和 chmod 700，并用 setfacl 演示 User/Group/Mask 三类 ACL 条目；脚本由 server 容器的 entrypoint 调用。容器以只读根文件系统运行，仅 storage 与 certs 两个卷可写。

## 9. 攻击模拟

attacker/ 是纯标准库的 Python 攻击套件，作为独立容器运行且不持有合法客户端证书。包含 mitm_test（伪证书/无证书握手）、sqli_test、brute_test、replay_test、privesc_test、traversal_test、flood_test，另加 tamper_test（分块或整文件哈希篡改、截断提交）与 smoke_test（黄金路径对照组）。每项测试输出 PASS/FAIL 证据，汇总为 attack_report.txt。compose 通过 `attack` profile 提供 attacker 节点，`scripts/run-attacks.sh(.ps1)` 一键执行并输出到 `attacker/output/attack_report.txt`。

flood_test 只验证应用层的 DoS 防护，本设计不涉及网络层 DDoS 的对抗。

## 10. 测试策略

- common：帧编解码、校验、哈希的单元测试。
- server：认证、账户锁定、RBAC、越权、重放、限流、路径穿越、加密、完整性、续传的单元与集成测试（JUnit 5、H2、MockMvc、测试证书）。
- 并发：多线程多文件上传下载后的 SHA-256 一致性。
- 端到端：完整 compose 环境下的正常流程与攻击套件，要求全部通过。
- 可选：OWASP ZAP baseline（docker）补充扫描。

## 11. 交付物

源码（含完整 Git 提交记录）、docs/protocol.md（报头字段图与各模块时序图）、docs/security.md、攻击报告、演示视频、实验报告，以及提交用 ZIP 包 `王文浩_202649210129088_EX1B`。

## 12. 范围界定

以下内容不在本次设计范围内：OAuth 与 2FA（身份认证采用 Token、BCrypt 与 mTLS 的组合）、Kubernetes 部署、ProtoBuf 编码、CRL 在线撤销。Web 界面与命令行客户端共用同一套协议和认证，不另建会话体系。
