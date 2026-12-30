# Ставит «Вход по плате». Запускать от администратора, перед этим собрать: build.cmd
#   install.ps1 -AppOnly   только окно привязки, экран входа не трогает
#   install.ps1            окно и плитка на экране входа (нужна готовая привязка)
param([switch]$AppOnly)
$ErrorActionPreference = 'Stop'

$clsid = '{9CE30E85-7E79-417F-95F3-48270FAC2CEB}'
$to = Join-Path $env:ProgramFiles 'PicoLogon'
$out = Join-Path $PSScriptRoot 'out'
$auth = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Нужны права администратора.' }

# Занятый файл Windows не даёт перезаписать, но даёт переименовать.
function Put([string]$name) {
    $from = Join-Path $out $name
    $dest = Join-Path $to $name
    if (Test-Path $dest) {
        try { Remove-Item $dest -Force }
        catch { Rename-Item $dest "$name.$([DateTime]::Now.Ticks).old" }
    }
    Copy-Item $from $dest
}

foreach ($f in 'PicoLogon.exe', 'PicoLogonProvider.dll') {
    if (-not (Test-Path (Join-Path $out $f))) { throw "Нет out\$f, сначала build.cmd." }
}
New-Item $to -ItemType Directory -Force | Out-Null
Get-ChildItem $to -Filter *.old | Remove-Item -Force -ErrorAction SilentlyContinue

$exe = Join-Path $to 'PicoLogon.exe'
$agent = $false
if (Test-Path $exe) {
    $agent = [bool](Get-CimInstance Win32_Process -Filter "Name='PicoLogon.exe'" | Where-Object CommandLine -like '*--agent*')
    Start-Process $exe '--stop-agent' -Wait
}
Put 'PicoLogon.exe'

$link = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Вход по плате.lnk'))
$link.TargetPath = $exe
$link.WorkingDirectory = $to
$link.Save()

if ($agent) {
    # PS 5.1: Start-Process -Wait ждёт и дочерние процессы. Агент из --start-agent не завершается.
    Start-Process $exe '--start-agent'
    $up = $false
    for ($i = 0; $i -lt 25; $i++) {
        $up = [bool](Get-CimInstance Win32_Process -Filter "Name='PicoLogon.exe'" | Where-Object CommandLine -like '*--agent*')
        if ($up) { break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $up) { throw 'Агент не запустился.' }
}

if ($AppOnly) {
    Write-Output 'Окно «Вход по плате» стоит. Экран входа не тронут.'
    return
}

$users = 'HKLM:\SOFTWARE\PicoLogon\Users'
$sids = @(if (Test-Path $users) { Get-ChildItem $users | ForEach-Object PSChildName })
if (-not $sids) { throw 'Сначала привяжи плату в окне «Вход по плате»: без проверенной привязки экран входа не трогаю.' }

Put 'PicoLogonProvider.dll'
Remove-ItemProperty 'HKLM:\SOFTWARE\PicoLogon' 'Guard' -ErrorAction SilentlyContinue
$com = "HKLM:\SOFTWARE\Classes\CLSID\$clsid"
New-Item "$com\InprocServer32" -Force | Out-Null
Set-ItemProperty $com '(default)' 'PicoLogon'
Set-ItemProperty "$com\InprocServer32" '(default)' (Join-Path $to 'PicoLogonProvider.dll')
Set-ItemProperty "$com\InprocServer32" 'ThreadingModel' 'Apartment'
New-Item "$auth\Credential Providers\$clsid" -Force | Out-Null
Set-ItemProperty "$auth\Credential Providers\$clsid" '(default)' 'PicoLogon'
foreach ($sid in $sids) { Set-ItemProperty "$auth\LogonUI\UserTile" $sid $clsid }
Write-Output 'Плитка «Ключ» подключена к экрану входа. Пароль работает как раньше.'
