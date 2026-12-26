# Create a Windows desktop shortcut for the CampusNet GUI.
# No console window: the shortcut targets pythonw.exe directly.
$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$RunPy = Join-Path $Root "run.py"
$Icon = Join-Path $Root "assets\campusnet.ico"

if (-not (Test-Path -LiteralPath $RunPy)) {
    throw "run.py not found: $RunPy"
}

# Find pythonw.exe without parsing localized `python -c` output (which can be
# mojibake when the console code page differs from PowerShell's OutputEncoding).
$candidates = New-Object System.Collections.Generic.List[string]
foreach ($ver in @("314", "313", "312", "311", "310", "39")) {
    $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\Python\Python$ver\pythonw.exe"))
    $candidates.Add((Join-Path $env:ProgramFiles "Python$ver\pythonw.exe"))
}
foreach ($searchRoot in @(
    (Join-Path $env:LOCALAPPDATA "Programs\Python"),
    $env:ProgramFiles,
    "C:\"
)) {
    if (Test-Path -LiteralPath $searchRoot) {
        Get-ChildItem -LiteralPath $searchRoot -Directory -Filter "Python*" -ErrorAction SilentlyContinue |
            ForEach-Object { $candidates.Add((Join-Path $_.FullName "pythonw.exe")) }
    }
}
$cmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue
if ($cmd -and $cmd.Source) { $candidates.Add($cmd.Source) }

$pythonw = $candidates |
    Where-Object { $_ -and (Test-Path -LiteralPath $_) } |
    Select-Object -First 1
if (-not $pythonw) {
    throw "pythonw.exe was not found. Install Python 3.9+ and add it to PATH."
}

$desktop = [Environment]::GetFolderPath("Desktop")
if (-not $desktop) {
    throw "Cannot locate the current user's Desktop folder."
}
$linkPath = Join-Path $desktop "CampusNet.lnk"

# Explorer caches shortcut icons by path. Keep a copy named by the icon hash so
# a changed icon gets a fresh path and old cache entries cannot pin the old art.
$iconPath = $Icon
if (Test-Path -LiteralPath $Icon) {
    $iconHash = (Get-FileHash -LiteralPath $Icon -Algorithm SHA256).Hash.Substring(0, 8).ToLowerInvariant()
    $iconCacheDir = Join-Path $env:LOCALAPPDATA "CampusNet\icons"
    New-Item -ItemType Directory -Force -Path $iconCacheDir | Out-Null
    $iconPath = Join-Path $iconCacheDir ("campusnet-" + $iconHash + ".ico")
    Copy-Item -LiteralPath $Icon -Destination $iconPath -Force
}

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($linkPath)
$shortcut.TargetPath = $pythonw
$shortcut.Arguments = '"' + $RunPy + '" gui'
$shortcut.WorkingDirectory = $Root
$shortcut.Description = "CampusNet - Dr.COM auto authentication"
$shortcut.WindowStyle = 1
if (Test-Path -LiteralPath $iconPath) {
    $shortcut.IconLocation = $iconPath + ",0"
}
$shortcut.Save()

Write-Host "Desktop shortcut created:"
Write-Host "  $linkPath"
Write-Host "Target: $pythonw"
Write-Host "Args:   `"$RunPy`" gui"
Write-Host "Icon:   $iconPath"
