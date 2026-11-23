# 浏览器访问 LSFTP（Windows）

服务端是 **TLS 1.3 + 双向证书（mTLS，`client-auth: need`）**：浏览器如果不带客户端证书，
TCP 能连上，但 TLS 握手会被服务端直接拒绝——Chrome/Edge 显示
`ERR_BAD_SSL_CLIENT_AUTH_CERT`（"拒绝证书"/"证书错误"）。所以浏览器必须同时具备：

1. 信任签发服务端证书的 **LSFTP-Root-CA**；
2. 一张由该 CA 签发、带私钥的 **客户端证书**，并在服务器要求时发送。

> 之前失败的直接原因：Windows「个人」证书库里有两张同名 `CN=client-a`（一张是 2026-11-11 旧 CA
> 签的，一张是 2026-11-21 当前 CA 签的）。两张证书的签发者名字完全相同，浏览器无法区分，
> 很可能选了旧的那张，服务端验链失败 → 拒绝证书。本目录里的 `browser.p12`（`CN=browser`）
> 是专门为浏览器签发的，名字唯一，不会重名。

## 1. 文件说明

| 文件 | 用途 |
|---|---|
| `LSFTP-Root-CA.cer` | 根 CA 公钥证书（DER），装进「受信任的根证书颁发机构」 |
| `browser.p12` | **浏览器用客户端证书**（CN=browser，口令 `changeit`），装进「个人」 |
| `install.ps1` | 一键导入 `browser.p12`（可选清理旧 `client-a`） |
| `chrome-autoselect.reg` | Chrome/Edge 自动选择 CN=browser 的策略（已导入当前用户） |
| `client-a.pfx` / `client-b.pfx` | 命令行/对照用（与容器里 client-a/client-b 同一身份） |
| `truststore.p12` | 只含 CA 的信任库，供 Java 客户端使用 |

## 2. 三步装好（当前用户，无需管理员）

```powershell
cd D:\HomeWork\05_software_cyber_security\lsftp\browser-certs

# 1) 信任根 CA（已装过可跳过；重复执行是幂等的）
Import-Certificate -FilePath .\LSFTP-Root-CA.cer -CertStoreLocation Cert:\CurrentUser\Root

# 2) 导入浏览器客户端证书
Import-PfxCertificate -FilePath .\browser.p12 -CertStoreLocation Cert:\CurrentUser\My `
    -Password (ConvertTo-SecureString 'changeit' -AsPlainText -Force)

# 3) 让 Chrome/Edge 对本站点自动选 CN=browser（已导入可跳过）
reg import .\chrome-autoselect.reg
```

或者直接双击 `install.ps1`（右键 → 使用 PowerShell 运行），它完成 1、2 两步并打印结果。

## 3. 打开浏览器

1. **完全退出** Chrome/Edge（任务栏托盘也要退出，策略与证书只在启动时读取）；
2. 访问 <https://localhost:8443/>，会跳到 `/login`；
3. 在页面里注册/登录一个普通账号（`register alice AlicePass123` → `login alice AlicePass123`），
   之后即可在文件页上传/下载/删除，`/tasks` 看传输任务，`/admin/audit` 需要 ADMIN 角色（见 README §5）。

如果浏览器弹出证书选择框，选 **browser**（不要选 client-a）。

## 4. 常见问题

| 现象 | 原因 / 处理 |
|---|---|
| `ERR_BAD_SSL_CLIENT_AUTH_CERT` | 没装客户端证书，或选了旧 `client-a`。执行第 2 步并重启浏览器 |
| `ERR_CERT_AUTHORITY_INVALID` | 没信任根 CA，执行第 1 步 |
| `ERR_SSL_PROTOCOL_ERROR` | 用 `http://` 访问，或代理/杀软拦截了 8443，改用 `https://localhost:8443` |
| 弹框里只有 client-a 没有 browser | `browser.p12` 没导入成功，看第 2 步报错 |
| Chrome 仍弹框、不想选 | 确认 `chrome-autoselect.reg` 已导入，且已完全重启浏览器；也可改用 Edge（策略一并写入） |
| 想删掉旧证书 | `certmgr.msc` → 个人 → 证书 → 删除 2026/11/11 那张 `client-a`（私钥 ACL 异常时删除会报拒绝访问，可忽略，改用 CN=browser 即可） |

## 5. 只想"点开看看"的临时方案（降低安全性，不推荐）

把服务端从强制 mTLS 改成"可选"（`want`）：浏览器不装证书也能打开页面，但数据仍要
LSFTP-Token 登录；这也意味着攻击套件的 `mitm` 用例会因此失败，**仅用于本地演示**：

```bash
# docker-compose.yml 的 server.environment 里临时加一行：
#   SERVER_SSL_CLIENTAUTH: want
docker compose up -d server
```

（`application.yml` 默认仍是 `client-auth: need`，演示完删掉该行重启即可恢复。）
