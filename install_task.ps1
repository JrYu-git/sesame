# 安装 Windows 计划任务（当前用户，登录后运行；重启后任务仍存在）
# 用法：
#   powershell -ExecutionPolicy Bypass -File .\install_task.ps1
#   powershell -ExecutionPolicy Bypass -File .\install_task.ps1 -IntervalMinutes 6 -RunNow
param(
    [int]$IntervalMinutes = 0,
    [switch]$RunNow,
    [switch]$SimpleFallback,
    [string]$TaskName = "CampusNet-AutoAuth"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Error "找不到 python；请先安装 Python 3.9+ 并加入 PATH。"
    exit 2
}

$runPy = Join-Path $Root "run.py"
if (-not (Test-Path $runPy)) {
    Write-Error "找不到 run.py：$runPy"
    exit 2
}

$argv = @($runPy, "install-task", "--task-name", $TaskName)
if ($IntervalMinutes -gt 0) {
    $argv += @("--interval-minutes", [string]$IntervalMinutes)
}
if ($RunNow) {
    $argv += "--run-now"
}
if ($SimpleFallback) {
    $argv += "--simple-fallback"
}

& $python.Source @argv
exit $LASTEXITCODE
