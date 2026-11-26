# Windows 7x24h 后台静默计划任务注册脚本
$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $PSScriptRoot
$PythonW = Join-Path $ProjectDir ".venv\Scripts\pythonw.exe"
$MainPy = Join-Path $ProjectDir "main.py"
$TaskName = "GlobalOutageMonitorDaemon"

if (-not (Test-Path $PythonW)) {
    Write-Error "未找到虚拟环境 $PythonW ，请先创建 .venv 并安装 requirements.txt。"
}

$Action = New-ScheduledTaskAction -Execute $PythonW -Argument "`"$MainPy`" run" -WorkingDirectory $ProjectDir
$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "[OK] 已注册并后台启动计划任务 '$TaskName'！日志路径: $ProjectDir\logs\monitor.log" -ForegroundColor Green
