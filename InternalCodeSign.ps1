<#
Internal Windows Code Signing — 自建 CA 全套脚本（仅内网分发用，零成本）
适用：Windows 10/11 + PowerShell 5.1+（管理员运行）；signtool 需 Windows SDK。

用法（按顺序执行）：
  # 1. 在"admin 机器"上一次性建根 CA + 签发代码签名证书（密码自行替换）
  .\InternalCodeSign.ps1 -Action init -RootName "GWM Internal Code Signing Root" `
      -LeafName "GWM Dev Team Code Signing" -OutDir C:\codesign -PfxPassword 'Str0ng!Pass'

  # 2. 签名单个文件（构建机/开发机）
  .\InternalCodeSign.ps1 -Action sign -File .\app.exe `
      -Pfx C:\codesign\codesign.pfx -PfxPassword 'Str0ng!Pass'

  # 3. 验证
  .\InternalCodeSign.ps1 -Action verify -File .\app.exe

  # 4. 内网终端信任根证书（域环境用 GPO，见下方 GroupPolicy 注释）
  certutil -addstore -f Root C:\codesign\rootCA.cer

注意事项：
  * rootCA.pfx 是全部信任的根，务必离线保管（密码进保险库），泄露=任何人可伪造你的签名。
  * 根证书 10 年（只装一次 GPO），签发证书 2 年（到期换新证书，根不动、不用重推）。
  * 必须带时间戳，否则证书过期后历史签名会失效。
  * 自签证书在"外网机器"上仍会显示未知发布者、不过 SmartScreen —— 纯内网场景不影响。

实测记录（2026-12-17，Windows Server 2025 build 26100 / PowerShell 5.1 / GitHub Actions 托管 runner）：
  init 产出：root  BasicConstraints CA=true,PathLen=1（10 年）；leaf EKU=Code Signing(1.3.6.1.5.5.7.3.3), KeyUsage=DigitalSignature（2 年）
  未装根证书        -> Get-AuthenticodeSignature Status=UnknownError（链终止于不受信任的根）
  certutil -addstore -f Root -> Status=Valid，Signer=CN=GWM Dev Team Code Signing（发布者名就是证书 CN）
  signtool verify /pa /v -> exit 0，0 warning / 0 error，时间戳链到 DigiCert（到期 2037-11-04）
  改 PE 头 1 字节   -> HashMismatch
  certutil -delstore Root -> UnknownError（信任随根证书一起消失）
  只放 TrustedPublisher 不放 Root -> 仍然 UnknownError（必须进 Root 存储）

踩过的坑（改脚本前先看）：
  1) 本文件必须以 UTF-8 BOM 保存：PowerShell 5.1 无 BOM 会按 ANSI 读中文，直接 ParserError "string is missing the terminator"。
  2) codesign.pfx 用 -ChainOption EndEntityCertOnly 导出，且 sign 时带 /sha1：pfx 里若带根证书，signtool 报 "Multiple certificates were found"。
  3) 别用 certutil -user 往 CurrentUser\Root 装根证书 —— 会弹交互式安全警告，无人值守脚本会卡死；批量统一用管理员 LocalMachine\Root。
  4) 本脚本内不要写 exit：句柄/调用方脚本会被一起退出（check 分支已改为 return）。
  5) LocalMachine\Root 装好后，Cert:\CurrentUser\Root 视图里也会列出同一张证书（合并视图，正常现象）。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('init','check','sign','verify')][string]$Action,
    [string]$RootName = "GWM Internal Code Signing Root",
    [string]$LeafName = "GWM Dev Team Code Signing",
    [string]$OutDir = "C:\codesign",
    [string]$PfxPassword = "ChangeMe!2026",
    [string]$File,
    [string]$Pfx,
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"

function Find-SignTool {
    $c = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    $roots = @("${env:ProgramFiles(x86)}\Windows Kits\10\bin", "${env:ProgramFiles}\Windows Kits\10\bin")
    foreach ($r in $roots) {
        if (Test-Path $r) {
            $hit = Get-ChildItem $r -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                   Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1
            if ($hit) { return $hit.FullName }
        }
    }
    throw "signtool.exe 未找到，请安装 Windows SDK（Developer Command Prompt 里跑也可）"
}

switch ($Action) {

  'init' {
    # ---------- 1) 根 CA ----------
    $root = New-SelfSignedCertificate -Type Custom `
        -Subject "CN=$RootName" `
        -KeyAlgorithm RSA -KeyLength 4096 -HashAlgorithm SHA256 `
        -KeyUsage CertSign, CRLSign, DigitalSignature `
        -KeyExportPolicy Exportable `
        -TextExtension @("2.5.29.19={text}ca=true&pathlength=1") `
        -NotAfter (Get-Date).AddYears(10)
    Write-Host "[OK] 根证书: $($root.Thumbprint)  有效期至 $($root.NotAfter)"

    # ---------- 2) 代码签名证书（CodeSigning EKU 1.3.6.1.3.5.5.7.3.3）----------
    $leaf = New-SelfSignedCertificate -Type CodeSigningCert `
        -Subject "CN=$LeafName" `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
        -KeyUsage DigitalSignature `
        -KeyExportPolicy Exportable `
        -Signer $root `
        -NotAfter (Get-Date).AddYears(2)
    Write-Host "[OK] 代码签名证书: $($leaf.Thumbprint)  有效期至 $($leaf.NotAfter)"

    # ---------- 3) 导出 ----------
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    Export-Certificate -Cert $root -FilePath (Join-Path $OutDir "rootCA.cer") -Type CERT | Out-Null
    Export-Certificate -Cert $leaf -FilePath (Join-Path $OutDir "codesign.cer") -Type CERT | Out-Null
    Export-PfxCertificate -Cert $root -FilePath (Join-Path $OutDir "rootCA.pfx") `
        -Password (ConvertTo-SecureString $PfxPassword -AsPlainText -Force) | Out-Null
    Export-PfxCertificate -Cert $leaf -FilePath (Join-Path $OutDir "codesign.pfx") `
        -Password (ConvertTo-SecureString $PfxPassword -AsPlainText -Force) `
        -ChainOption EndEntityCertOnly | Out-Null   # 只打包签发证书，不带根（否则 signtool 会因"匹配到两张证书"而报错）
    Write-Host "[OK] 已导出到 $OutDir : rootCA.cer / rootCA.pfx / codesign.cer / codesign.pfx"

    Write-Host @"

下一步（二选一或都做）：
 A. 域内终端信任根证书（GPO，一次搞定）：
    gpmc.msc → 新建/编辑 GPO（链接到计算机 OU）
    Computer Configuration → Policies → Windows Settings → Security Settings
      → Public Key Policies → Trusted Root Certification Authorities
      → Import → $OutDir\rootCA.cer
    然后 gpupdate /force，终端 certmgr 里能看到 $RootName
    （可选）Advanced Firewall / AppLocker / WDAC 的"发布者规则"需要把 codesign.cer 放进 Trusted Publishers
 B. 单机（或没入域）： certutil -addstore -f Root $OutDir\rootCA.cer （管理员）

 构建机签名：  .\InternalCodeSign.ps1 -Action sign -File .\app.exe -Pfx $OutDir\codesign.pfx -PfxPassword '...'
 换证（2 年后）：重跑本脚本新签一张 leaf 即可，根证书无需重推；建议每年轮换一次。
"@
  }

  'check' {
    # 检查本机两个证书存储里有没有这张根证书（有用户存储也算能被信任）
    $found = $false
    foreach ($loc in 'LocalMachine','CurrentUser') {
        $hits = Get-ChildItem "Cert:\$loc\Root" -ErrorAction SilentlyContinue |
                Where-Object { $_.Subject -like "*$RootName*" }
        if ($hits) {
            $found = $true
            $hits | ForEach-Object {
                Write-Host ("[FOUND] {0}\Root  Subject={1}  Thumbprint={2}  有效期至 {3}" -f $loc, $_.Subject, $_.Thumbprint, $_.NotAfter)
            }
        } else {
            Write-Host "[MISS ] $loc\Root 中未找到匹配 '$RootName' 的证书"
        }
    }
    if (-not $found) {
        Write-Host "`n处理方式：域内 → GPO 重新下发并 gpupdate /force；单机 → 管理员运行："
        Write-Host "  certutil -addstore -f Root <路径>\rootCA.cer"
    }
    # 顺带看一眼待验证文件
    if ($File -and (Test-Path $File)) {
        $s = Get-AuthenticodeSignature -FilePath $File
        Write-Host "`n[$File] Status=$($s.Status)  发布者=$($s.SignerCertificate.Subject)  时间戳=$(if($s.TimeStamperCertificate){$s.TimeStamperCertificate.NotAfter}else{'无'})"
    }
    return          # 不要用 exit：在 CI/调用方脚本里 exit 会把整个会话退出
  }

  'sign' {
    if (-not $File -or -not $Pfx) { throw "sign 需要 -File <exe> -Pfx <codesign.pfx> [-PfxPassword]" }
    if (-not (Test-Path $File))    { throw "文件不存在: $File" }
    $signtool = Find-SignTool
    # 显式指定用 pfx 里的签发证书，避免 signtool 因"匹配到多张证书"失败
    $leafCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Pfx, $PfxPassword)
    & $signtool sign /f $Pfx /p $PfxPassword /sha1 $leafCert.Thumbprint /fd sha256 /td sha256 /tr $TimestampUrl $File
    if ($LASTEXITCODE -ne 0) { throw "signtool 失败 exit=$LASTEXITCODE" }
    Write-Host "[OK] 已签名（含 RFC3161 时间戳）: $File"
  }

  'verify' {
    if (-not $File) { throw "verify 需要 -File <exe>" }
    $s = Get-AuthenticodeSignature -FilePath $File
    $s | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
    $signtool = Find-SignTool
    & $signtool verify /pa /v $File
  }
}
