# Убирает «Вход по плате» целиком: плитку, привязку, слежение, файлы. Запускать от администратора.
#   uninstall.ps1 -ProviderOnly   только плитка с экрана входа, привязка и окно остаются
param([switch]$ProviderOnly)
$ErrorActionPreference = 'Stop'

$clsid = '{9CE30E85-7E79-417F-95F3-48270FAC2CEB}'
$password = '{60B78E88-EAD8-445C-9CFD-0B87F74EA6CD}'
$to = Join-Path $env:ProgramFiles 'PicoLogon'
$auth = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Нужны права администратора.' }

# Первой уходит плитка: если дальше что-то сорвётся, экран входа уже обычный.
Remove-Item "$auth\Credential Providers\$clsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "HKLM:\SOFTWARE\Classes\CLSID\$clsid" -Recurse -Force -ErrorAction SilentlyContinue
$tile = Get-Item "$auth\LogonUI\UserTile"
foreach ($sid in $tile.GetValueNames()) {
    if ($tile.GetValue($sid) -eq $clsid) { Set-ItemProperty $tile.PSPath $sid $password }
}
if ($ProviderOnly) {
    Write-Output 'Плитка «Ключ» убрана с экрана входа. Привязка осталась.'
    return
}

$exe = Join-Path $to 'PicoLogon.exe'
if (Test-Path $exe) { Start-Process $exe '--stop-agent' -Wait }
Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' 'PicoLogon' -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SOFTWARE\PicoLogon' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Вход по плате.lnk') -ErrorAction SilentlyContinue
Remove-Item $to -Recurse -Force -ErrorAction SilentlyContinue
if (Test-Path $to) { Write-Output "Часть файлов занята, удали $to после перезагрузки." }
Write-Output '«Вход по плате» убран. Вход по паролю работает как раньше.'
