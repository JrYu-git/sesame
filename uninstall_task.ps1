# 卸载 Windows 计划任务（只删任务，不删 DPAPI 凭据/日志）
# 用法：powershell -ExecutionPolicy Bypass -File .\uninstall_task.ps1
param(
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

& $python.Source (Join-Path $Root "run.py") uninstall-task --task-name $TaskName
exit $LASTEXITCODE
