# =============================================================================
# install.ps1 - 把 LSFTP 的浏览器证书装进当前用户证书库（无需管理员）
#
#   1. 信任根 CA            -> Cert:\CurrentUser\Root
#   2. 导入浏览器客户端证书  -> Cert:\CurrentUser\My   (CN=browser, 口令 changeit)
#   3. 可选：删掉旧 CA 签发的同名 client-a（-CleanStale）
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1 -CleanStale
# =============================================================================
param([switch]$CleanStale)

$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$caFile = Join-Path $dir 'LSFTP-Root-CA.cer'
$pfxFile = Join-Path $dir 'browser.p12'
$pfxPassword = ConvertTo-SecureString 'changeit' -AsPlainText -Force

foreach ($f in @($caFile, $pfxFile)) {
    if (-not (Test-Path $f)) { throw "缺少文件：$f（请从 browser-certs 目录运行本脚本）" }
}

# --- 1. 根 CA ---------------------------------------------------------------
$ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2($caFile)
$trusted = Get-ChildItem Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $ca.Thumbprint
if ($trusted) {
    Write-Host "[1/3] 根 CA 已在受信任根中：$($ca.Subject)"
} else {
    Import-Certificate -FilePath $caFile -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
    Write-Host "[1/3] 已信任根 CA：$($ca.Subject)  ($($ca.Thumbprint))"
}

# --- 2. 浏览器客户端证书 ------------------------------------------------------
$existing = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    $_.Subject -eq 'CN=browser' -and $_.HasPrivateKey
}
if ($existing) {
    Write-Host "[2/3] 客户端证书已存在：CN=browser  ($(($existing | Select-Object -First 1).Thumbprint))"
} else {
    $imported = Import-PfxCertificate -FilePath $pfxFile -CertStoreLocation Cert:\CurrentUser\My -Password $pfxPassword
    Write-Host "[2/3] 已导入客户端证书：CN=browser  ($($imported.Thumbprint))"
}

# --- 3. 可选：清理旧 CA 签发的同名 client-a ------------------------------------
$allClientA = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=client-a' })
if ($CleanStale -and $allClientA.Count -gt 1) {
    $newest = $allClientA | Sort-Object NotBefore -Descending | Select-Object -First 1
    foreach ($cert in ($allClientA | Where-Object { $_.Thumbprint -ne $newest.Thumbprint })) {
        try {
            Remove-Item -Path ("Cert:\CurrentUser\My\" + $cert.Thumbprint) -Force
            Write-Host "[3/3] 已删除旧证书：client-a $(($cert.NotBefore).ToString('yyyy-MM-dd'))"
        } catch {
            Write-Host "[3/3] 删除 $($cert.Thumbprint) 失败（私钥 ACL）：$($_.Exception.Message)"
            Write-Host "      不影响使用：Chrome/Edge 已配置为按 CN=browser 自动选择证书。"
        }
    }
} else {
    Write-Host "[3/3] 跳过旧证书清理（加 -CleanStale 可清理同名 client-a）"
}

Write-Host ''
Write-Host '下一步：'
Write-Host '  1) 完全退出 Chrome/Edge（含托盘），重新打开；'
Write-Host '  2) 访问 https://localhost:8443/ ；'
Write-Host '  3) 在 /login 页面注册或登录一个账号即可使用文件页。'
Write-Host '  自动选择策略已写入：HKCU\Software\Policies\Google\Chrome\AutoSelectCertificateForUrls'
Write-Host '  撤销策略：reg delete "HKCU\Software\Policies\Google\Chrome\AutoSelectCertificateForUrls" /f'
