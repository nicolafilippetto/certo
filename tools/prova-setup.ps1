# Prova dell'installer: installa, avvia l'app installata, disinstalla e controlla che non resti nulla.
param([string]$Setup = "target\release\Certo-Windows-Installer.exe")
$ErrorActionPreference = "Stop"
$app = "$env:LOCALAPPDATA\Programs\Certo"
$menu = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Certo.lnk"
$chiave = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Certo_is1"
function Esegui([string]$file) {
    $p = Start-Process $file "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" -PassThru -Wait
    if ($p.ExitCode -ne 0) { throw "$file è terminato con codice $($p.ExitCode)" }
}

Esegui $Setup
foreach ($f in "$app\certo.exe", "$app\unins000.exe", $menu) { if (!(Test-Path $f)) { throw "Manca $f" } }
$versione = (Select-String -Path Cargo.toml -Pattern '^version = "(.*)"').Matches[0].Groups[1].Value
$vista = (Get-ItemProperty $chiave).DisplayVersion
if ($vista -ne $versione) { throw "Versione mostrata: '$vista', attesa '$versione'" }
"ok: installato, versione $vista"

& "$PSScriptRoot\prova-windows.ps1" -Exe "$app\certo.exe" -Schermata "schermata-setup.png"

# Come dopo l'uso e un aggiornamento.
Set-Content "$app\certo.json" "{}"
Set-Content "$app\certo.exe.old" "x"
Esegui "$app\unins000.exe"
foreach ($i in 1..20) { if (!(Test-Path $app)) { break }; Start-Sleep -Milliseconds 500 }
foreach ($f in $app, $menu, $chiave) { if (Test-Path $f) { throw "Dopo la disinstallazione resta $f" } }
"ok: disinstallato"
