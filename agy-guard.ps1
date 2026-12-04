# agy-guard.ps1 — Windows 版 agy-guard：Antigravity 自更新后自动重打 sonar-kill 补丁
#
# 用法：
#   .\agy-guard.ps1                     # 检查 + 需要时重打（默认目标：安装目录的 language_server.exe）
#   .\agy-guard.ps1 -Target <path>      # 指定二进制（等价于 --target）
#   .\agy-guard.ps1 -Watch 600          # 每 600 秒复查一次，被自更新覆盖就自动重打（后台常驻）
#   .\agy-guard.ps1 -Run                # 打完后顺手启动 Antigravity
#
# 登录自启（不弹窗）：
#   schtasks /Create /SC ONLOGON /TN "agy-guard" /TR "powershell -NoProfile -WindowStyle Hidden -File \"%CD%\agy-guard.ps1\"" /F
#
# 逻辑与 agy-guard.sh 一致：拿当前 binary 的 sha256 和补丁元数据里记录的 sha256_after_sign 比，
# 不一致（= 被自更新整包替换）就重跑 apply。

[CmdletBinding()]
param(
    [string]$Target,
    [int]$Watch = 0,
    [switch]$Run
)

$ErrorActionPreference = 'Stop'
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $env:PYTHONIOENCODING = 'utf-8'
} catch { }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$patcher = Join-Path $here 'agy_sonar_patch.py'

function Resolve-Python {
    foreach ($c in @('python', 'python3', 'py')) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($cmd) {
            if ($c -eq 'py') { return @('py', '-3') }
            return @($cmd.Source)
        }
    }
    throw 'agy-guard: 找不到 python（需 3.8+）'
}

function Resolve-Target {
    if ($Target) { return $Target }
    if ($env:AGY_BIN) { return $env:AGY_BIN }
    $cand = Join-Path $env:LOCALAPPDATA 'Programs\antigravity\resources\bin\language_server.exe'
    if (Test-Path $cand) { return $cand }
    foreach ($b in @($env:LOCALAPPDATA, $env:PROGRAMFILES)) {
        $hit = Get-ChildItem -Path $b -Filter '*ntigravity*' -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName 'resources\bin\language_server.exe' } |
            Where-Object { Test-Path $_ } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    return $null
}

function Get-Sha256([string]$path) {
    (Get-FileHash -Path $path -Algorithm SHA256).Hash.ToLower()
}

function Test-NeedPatch([string]$path) {
    $meta = "$path.agy-sonar.json"
    if (-not (Test-Path $meta)) { return $true }
    try {
        $want = (Get-Content $meta -Raw | ConvertFrom-Json).sha256_after_sign
        if (-not $want) { return $true }
        return ((Get-Sha256 $path) -ne $want.ToLower())
    } catch { return $true }
}

function Invoke-Patch([string]$path) {
    $py = @(Resolve-Python)
    $exe = $py[0]
    $pre = @()
    if ($py.Count -gt 1) { $pre = $py[1..($py.Count - 1)] }
    & $exe @pre $patcher apply --target $path | Out-Host
    return $LASTEXITCODE
}

$target = Resolve-Target
if (-not $target -or -not (Test-Path $target)) {
    Write-Error "agy-guard: 找不到 language_server.exe（用 -Target 指定）"
    exit 127
}

function Invoke-Check {
    if (Test-NeedPatch $target) {
        Write-Host "agy-guard: 检测到二进制被更新/未打补丁，重打..." -ForegroundColor Yellow
        $rc = Invoke-Patch $target
        if ($rc -ne 0) {
            Write-Host "agy-guard: 补丁失败（rc=$rc）。若 Antigravity 正在运行，先完全退出再重试。" -ForegroundColor Red
            return $false
        }
        Write-Host "agy-guard: 已重打。" -ForegroundColor Green
    } else {
        Write-Host "agy-guard: 补丁在位（sha256 匹配）。" -ForegroundColor DarkGray
    }
    return $true
}

if ($Watch -gt 0) {
    Write-Host "agy-guard: watch 模式，每 ${Watch}s 复查 $target"
    while ($true) {
        try { Invoke-Check | Out-Null } catch { Write-Warning $_ }
        Start-Sleep -Seconds $Watch
    }
}

$ok = Invoke-Check
if ($Run -and $ok) {
    Start-Process (Join-Path $env:LOCALAPPDATA 'Programs\antigravity\Antigravity.exe')
}
if (-not $ok) { exit 1 }
