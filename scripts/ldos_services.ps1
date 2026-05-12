#Requires -Version 5.1
<#
  Windows 一键：安装依赖 / 启动 / 停止 / 重启 / 状态
  在 Cursor 终端执行（PowerShell）：
    cd <仓库根目录>
    .\scripts\ldos_services.ps1 install
    .\scripts\ldos_services.ps1 start
    .\scripts\ldos_services.ps1 stop
    .\scripts\ldos_services.ps1 restart
    .\scripts\ldos_services.ps1 status

  可选环境变量（覆盖端口）：
    $env:LDOS_BACKEND_PORT = "8034"
    $env:LDOS_FRONTEND_PORT = "3034"
#>

param(
  [Parameter(Position = 0)]
  [ValidateSet("install", "start", "stop", "restart", "status", "help")]
  [string]$Command = "help"
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Resolve-Path (Join-Path $ScriptDir "..")

$BackendDir = Join-Path $Root "ldosdetection-backend"
$FrontendDir = Join-Path $Root "admin-frontend"

$BackendPort = if ($env:LDOS_BACKEND_PORT) { $env:LDOS_BACKEND_PORT } else { "8034" }
$FrontendPort = if ($env:LDOS_FRONTEND_PORT) { $env:LDOS_FRONTEND_PORT } else { "3034" }

function Get-PythonExe {
  if (Get-Command py -ErrorAction SilentlyContinue) {
    return @{ Launcher = $true; Exe = "py" }
  }
  if (Get-Command python -ErrorAction SilentlyContinue) {
    return @{ Launcher = $false; Exe = "python" }
  }
  throw "未找到 Python。请先安装 Python 3.10+ 并勾选「Add to PATH」，或安装 Windows Python Launcher (py)。"
}

function Ensure-BackendVenv {
  $venvPython = Join-Path $BackendDir ".venv\Scripts\python.exe"
  if (Test-Path $venvPython) { return $venvPython }

  Write-Host "==> 创建后端虚拟环境 .venv ..." -ForegroundColor Cyan
  $py = Get-PythonExe
  Push-Location $BackendDir
  try {
    if ($py.Launcher) {
      & py -3 -m venv .venv
    } else {
      & python -m venv .venv
    }
  } finally {
    Pop-Location
  }
  if (-not (Test-Path $venvPython)) {
    throw "创建 .venv 失败，请检查 Python 版本（建议 3.10+）。"
  }
  return $venvPython
}

function Stop-PortListeners([int]$Port) {
  try {
    $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    foreach ($c in $conns) {
      $owningPid = $c.OwningProcess
      if ($owningPid -and $owningPid -ne 0) {
        Write-Host "  结束占用端口 $Port 的进程 pid=$owningPid" -ForegroundColor Yellow
        Stop-Process -Id $owningPid -Force -ErrorAction SilentlyContinue
      }
    }
  } catch {
    # 无权限或旧系统时忽略
  }
}

function Read-PidFile([string]$Path) {
  if (-not (Test-Path $Path)) { return $null }
  $raw = (Get-Content $Path -Raw -ErrorAction SilentlyContinue).Trim()
  if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
  $n = 0
  if ([int]::TryParse($raw, [ref]$n)) { return $n }
  return $null
}

function Stop-OneService {
  param(
    [string]$Name,
    [string]$Dir,
    [int]$Port
  )
  Write-Host "[$Name] 停止..." -ForegroundColor Cyan
  $pidFile = Join-Path $Dir "logs\dev-stack.pid"
  $savedPid = Read-PidFile $pidFile
  if ($savedPid) {
    Write-Host "  pid 文件 pid=$savedPid"
    Stop-Process -Id $savedPid -Force -ErrorAction SilentlyContinue
  }
  Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
  Stop-PortListeners $Port
  Write-Host "[$Name] 已尝试停止（端口 $Port）" -ForegroundColor Green
}

function Start-Backend {
  $venvPy = Ensure-BackendVenv
  $logDir = Join-Path $BackendDir "logs"
  New-Item -ItemType Directory -Force -Path $logDir | Out-Null
  $log = Join-Path $logDir "dev-stack.log"
  $pidFile = Join-Path $logDir "dev-stack.pid"

  $existing = Read-PidFile $pidFile
  if ($existing) {
    try {
      $p = Get-Process -Id $existing -ErrorAction SilentlyContinue
      if ($p) {
        Write-Host "[ldosdetection-backend] 已在运行 (pid=$existing)，跳过" -ForegroundColor Yellow
        return
      }
    } catch { }
  }

  $outLog = Join-Path $logDir "dev-stack.stdout.log"
  $errLog = Join-Path $logDir "dev-stack.stderr.log"
  Remove-Item $outLog, $errLog -Force -ErrorAction SilentlyContinue

  $proc = Start-Process -FilePath $venvPy `
    -WorkingDirectory $BackendDir `
    -ArgumentList @("-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", $BackendPort) `
    -WindowStyle Hidden `
    -PassThru `
    -RedirectStandardOutput $outLog `
    -RedirectStandardError $errLog

  $proc.Id | Out-File -FilePath $pidFile -Encoding ascii -NoNewline
  Write-Host "[ldosdetection-backend] 已启动 pid=$($proc.Id) 端口=$BackendPort 日志=$log / $outLog / $errLog" -ForegroundColor Green
}

function Start-Frontend {
  $logDir = Join-Path $FrontendDir "logs"
  New-Item -ItemType Directory -Force -Path $logDir | Out-Null
  $log = Join-Path $logDir "dev-stack.log"
  $pidFile = Join-Path $logDir "dev-stack.pid"

  if (-not (Test-Path (Join-Path $FrontendDir "node_modules"))) {
    throw "[admin-frontend] 未找到 node_modules，请先执行: .\scripts\ldos_services.ps1 install"
  }

  $existing = Read-PidFile $pidFile
  if ($existing) {
    try {
      $p = Get-Process -Id $existing -ErrorAction SilentlyContinue
      if ($p) {
        Write-Host "[admin-frontend] 已在运行 (pid=$existing)，跳过" -ForegroundColor Yellow
        return
      }
    } catch { }
  }

  $npm = $null
  foreach ($c in @("npm.cmd", "npm.exe", "npm")) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd) { $npm = $cmd.Source; break }
  }
  if (-not $npm) { throw "未找到 npm，请安装 Node.js LTS 并确保在 PATH 中。" }

  $outLog = Join-Path $logDir "dev-stack.stdout.log"
  $errLog = Join-Path $logDir "dev-stack.stderr.log"
  Remove-Item $outLog, $errLog -Force -ErrorAction SilentlyContinue

  $proc = Start-Process -FilePath $npm `
    -WorkingDirectory $FrontendDir `
    -ArgumentList @("run", "dev", "--", "--host", "0.0.0.0", "--port", $FrontendPort, "--strictPort") `
    -WindowStyle Hidden `
    -PassThru `
    -RedirectStandardOutput $outLog `
    -RedirectStandardError $errLog

  $proc.Id | Out-File -FilePath $pidFile -Encoding ascii -NoNewline
  Write-Host "[admin-frontend] 已启动 pid=$($proc.Id) 端口=$FrontendPort 日志=$log / $outLog / $errLog" -ForegroundColor Green
}

function Install-Deps {
  Write-Host "==> 安装依赖（工作目录: $Root）" -ForegroundColor Cyan

  $venvPy = Ensure-BackendVenv
  Write-Host "==> pip install -r requirements.txt ..." -ForegroundColor Cyan
  Push-Location $BackendDir
  try {
    & $venvPy -m pip install -U pip
    & $venvPy -m pip install -r requirements.txt
  } finally {
    Pop-Location
  }

  Write-Host "==> npm install (admin-frontend) ..." -ForegroundColor Cyan
  Push-Location $FrontendDir
  try {
    if (Get-Command npm -ErrorAction SilentlyContinue) {
      npm install
    } else {
      throw "未找到 npm，请安装 Node.js LTS。"
    }
  } finally {
    Pop-Location
  }

  Write-Host "==> 依赖安装完成。" -ForegroundColor Green
}

function Start-All {
  Write-Host "==> 启动（工作目录: $Root）" -ForegroundColor Cyan
  Start-Backend
  Start-Sleep -Seconds 1
  Start-Frontend
  Write-Host "完成。前端: http://localhost:$FrontendPort  后端: http://localhost:$BackendPort/docs" -ForegroundColor Green
}

function Stop-All {
  Write-Host "==> 停止" -ForegroundColor Cyan
  Stop-OneService "admin-frontend" $FrontendDir ([int]$FrontendPort)
  Stop-OneService "ldosdetection-backend" $BackendDir ([int]$BackendPort)
  Write-Host "全部已尝试停止。" -ForegroundColor Green
}

function Show-Status {
  Write-Host "==> 状态" -ForegroundColor Cyan
  foreach ($pair in @(
      @("ldosdetection-backend", $BackendDir, $BackendPort),
      @("admin-frontend", $FrontendDir, $FrontendPort)
    )) {
    $name, $dir, $port = $pair
    $pidFile = Join-Path $dir "logs\dev-stack.pid"
    $savedPid = Read-PidFile $pidFile
    $listen = $false
    try {
      $listen = [bool](Get-NetTCPConnection -LocalPort ([int]$port) -State Listen -ErrorAction SilentlyContinue)
    } catch { }
    Write-Host ("  {0,-24} port={1} pidfile={2} LISTEN={3}" -f $name, $port, $(if ($savedPid) { $savedPid } else { "none" }), $listen)
  }
}

function Show-Help {
  @"
LDoS-Detection-System — Windows 服务脚本

用法（在仓库根目录执行）:
  .\scripts\ldos_services.ps1 install    # 后端 venv + pip；前端 npm install
  .\scripts\ldos_services.ps1 start      # 启动后端 + 前端（后台）
  .\scripts\ldos_services.ps1 stop     # 停止（读 pid + 释放端口）
  .\scripts\ldos_services.ps1 restart  # stop 后 start
  .\scripts\ldos_services.ps1 status   # 查看端口与 pid 文件

端口（可选环境变量）:
  `$env:LDOS_BACKEND_PORT = "8034"
  `$env:LDOS_FRONTEND_PORT = "3034"

日志目录:
  ldosdetection-backend\logs\
  admin-frontend\logs\
"@ | Write-Host
}

switch ($Command) {
  "install" { Install-Deps }
  "start" { Start-All }
  "stop" { Stop-All }
  "restart" { Stop-All; Start-Sleep -Seconds 1; Start-All }
  "status" { Show-Status }
  default { Show-Help }
}
