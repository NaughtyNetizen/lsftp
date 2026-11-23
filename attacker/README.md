# attacker/ — LSFTP 攻击模拟套件

《软件与系统安全》实验 1B 的攻方节点（设计文档 §9）。纯 Python 3 标准库实现，
不需要 `requests`/`cryptography` 等第三方包，可运行在 `python:3.12-alpine` 里。

目标是**证明防御有效**：每个用例先构造真实攻击流量，再断言服务端按设计拒绝，
最后把结果汇总成 `output/attack_report.txt` / `attack_report.json`。

## 1. 快速运行

```bash
# 仓库根目录，Docker Compose v2
sh scripts/run-attacks.sh          # Linux / macOS / Git Bash
pwsh scripts/run-attacks.ps1       # Windows PowerShell
```

脚本会：`ca + db + server` 构建启动 → 以 `attack` profile 运行 attacker 容器 →
打印报告。attacker 退出码 0 表示全部攻击被拦截。

手动方式：

```bash
docker compose up -d --build ca db server
docker compose --profile attack run --rm attacker
cat attacker/output/attack_report.txt
```

本地直接跑（需要 PEM 证书，即 `certs` 卷里的 `ca-cert.pem` / `client-a-cert.pem` /
`client-a-key.pem`）：

```bash
cd attacker
python run_attacks.py \
  --target https://localhost:8443 \
  --ca ./certs/ca-cert.pem \
  --cert ./certs/client-a-cert.pem --key ./certs/client-a-key.pem
```

`python run_attacks.py --list` 列出全部用例；`--only smoke,mitm` / `--skip flood`
可以裁剪。

## 2. 用例清单

| 用例 | 攻击 | 断言（防御） | 证据 |
|---|---|---|---|
| `smoke` | 无攻击：黄金路径 | 注册/登录/分块上传/目录/下载/断点/删除全部成功 | SHA-256 一致、字节一致 |
| `mitm` | 无客户端证书、伪造 CA 客户端证书、伪造服务器证书、TLS 1.2 降级、明文 HTTP | 握手失败 / 客户端拒绝伪证书 / 仅 TLS 1.3 | `SSL` 异常类型 + 协商版本 |
| `sqli` | 登录/注册/文件名/fileId 注入 `OR 1=1`、`UNION`、`DROP TABLE` | 401/400；文件名按字面存储；库仍可用 | 每个 payload 的状态码 |
| `replay` | 原样重放、旧 Seq、Seq 回退、±30s 外时间戳、吊销后复用 Token | 409(4091) / 400(4001) / 401(4011) | 每个帧的响应码 |
| `privesc` | 用户 B 下载/删除 A 的文件、写 A 的上传会话、伪造 Token、USER 读审计 API | 403(4031) / 401(4011) / 403 | 越权响应 + 所有权对照 |
| `traversal` | `../`、绝对路径、Windows 设备名、控制字符、非法 UUID、未对齐 offset | 400(4001)；编码型名字按字面存储 | 逐条状态码 + 目录核对 |
| `tamper` | 篡改分块体/块哈希、整文件哈希不符、截断提交 | 400(4001)，偏移不前移，不落盘 | 失败后再传仍可提交 |
| `brute` | 连续错误口令 | 5/min/IP → 429(4291)；5 次失败 → 423(4231)，锁定后正确口令也拒绝 | 尝试序列 |
| `flood` | 1500 帧并行洪泛（约 280 帧/秒）、70 KiB 超长帧、4 路并发上传、24 路并发伪造 Token | 429(4291)、413(4131)、并发上限=2、洪泛后仍可用 | 状态分布 + 时延 |

`flood` 只验证**应用层**防护（令牌桶、有界线程池、每用户并发信号量、帧长上限），
不宣称抗网络层 volumetric DDoS —— 与设计文档 §10 的口径一致。

## 3. 威胁模型

attacker 节点被投入与 `server` 相同的 bridge 网络，并挂载 `certs` 卷只读：

- `mitm` 用例**不使用**合法客户端证书，另外用 openssl 现场签发一套「攻击者 CA +
  同名证书」来验证双向校验；
- 其余用例模拟「终端被控/证书与账号被窃」的场景，因此持有 `client-a` 节点证书和
  一个普通 USER 账号 —— 越权、重放、遍历、注入、洪泛都发生在**合法会话之后**，
  这样才能真正检验服务端的鉴权与状态机，而不是被 TLS 挡在门外。

## 4. 登录限流与用例节奏

`LOGIN_IP` 桶是 5 次/分钟（1 token / 12 s），所以套件里的注册/登录帧会按需等待
（报告中会打印 `.. LOGIN_IP bucket exhausted, waiting 12.6s`），否则套件会被自己的
限流挡住。`brute` 用例刻意不等待，用来观察 4291/4231。

## 5. 报告

```
attacker/output/
├── attack_report.txt     # 人读，逐条 ok/FAIL + 证据
├── attack_report.json    # 机读，便于 CI 汇总
└── rogue-pki/            # mitm 用例现场生成的攻击者 CA（仅测试）
```

`output/` 已在 `.gitignore` 中排除（运行期产物）。
