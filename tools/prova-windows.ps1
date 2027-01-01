# Prova dell'app su Windows vero: avvio, incolla di testo e di file, copia.
# Legge la finestra come farebbe un lettore di schermo (UI Automation).
param([string]$Exe = "target\release\certo.exe", [string]$Schermata = "schermata.png")
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type -Namespace W -Name U -MemberDefinition @"
[DllImport("user32.dll")] public static extern System.IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);
[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
[DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, System.UIntPtr e);
[DllImport("user32.dll")] public static extern void keybd_event(byte k, byte scan, uint f, System.UIntPtr e);
"@
$A = [System.Windows.Automation.AutomationElement]
$tutti = [System.Windows.Automation.TreeScope]::Descendants

function Foto {
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $img = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    [System.Drawing.Graphics]::FromImage($img).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
    $img.Save("$pwd\$Schermata")
}
function Testi {
    $script:p.Refresh()
    if ($script:p.HasExited) { throw "Certo si è chiuso (codice $($script:p.ExitCode))" }
    if ($script:p.MainWindowHandle -eq 0) { return @() }
    $w = $A::FromHandle($script:p.MainWindowHandle)
    @($w.FindAll($tutti, [System.Windows.Automation.Condition]::TrueCondition) | ForEach-Object {
        $_.Current.Name
        $v = $null
        if ($_.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$v)) { $v.Current.Value }
    })
}
function Aspetta([string]$testo) {
    foreach ($i in 1..40) {
        $t = Testi
        if ($t -match [regex]::Escape($testo)) { "ok: '$testo'"; return }
        Start-Sleep -Milliseconds 500
    }
    Foto
    throw "Non trovo '$testo'. Nella finestra c'è: $($t -join ' | ')"
}
function Premi([string]$nome) {
    $w = $A::FromHandle($script:p.MainWindowHandle)
    $c = New-Object System.Windows.Automation.PropertyCondition $A::NameProperty, $nome
    # I pulsanti rischiosi si sbloccano dopo qualche secondo.
    foreach ($i in 1..20) {
        $e = $w.FindFirst($tutti, $c)
        if ($e) { break }
        Start-Sleep -Milliseconds 500
    }
    if (!$e) { Foto; throw "Non trovo il pulsante '$nome'" }
    $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
}

# Come farebbe una persona: clic su un punto vuoto della finestra, poi i tasti veri.
function CtrlV {
    $h = $script:p.MainWindowHandle
    [W.U]::SetForegroundWindow($h) | Out-Null
    $r = $A::FromHandle($h).Current.BoundingRectangle
    [W.U]::SetCursorPos([int]$r.Left + 60, [int]$r.Top + 110) | Out-Null
    [W.U]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero)
    [W.U]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 700
    if ([W.U]::GetForegroundWindow() -ne $h) { Foto; throw "La finestra di Certo non è in primo piano: prova non valida" }
    foreach ($t in @(0x11, 0x1D, 0), @(0x56, 0x2F, 0), @(0x56, 0x2F, 2), @(0x11, 0x1D, 2)) {
        [W.U]::keybd_event($t[0], $t[1], $t[2], [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 80
    }
}

$dir = Join-Path $env:RUNNER_TEMP "prova"
New-Item -ItemType Directory -Force $dir | Out-Null
$ErrorActionPreference = "Continue" # openssl scrive l'avanzamento su stderr
& "C:\Program Files\Git\usr\bin\openssl.exe" req -x509 -newkey rsa:2048 -nodes -keyout "$dir\prova.key" -out "$dir\prova.crt" -subj "/CN=www.esempio.it" -addext "subjectAltName=DNS:www.esempio.it" -days 90 2>$null
$ErrorActionPreference = "Stop"

# Lingua fissa, per riconoscere i pulsanti.
Set-Content -Encoding ascii ([IO.Path]::ChangeExtension((Resolve-Path $Exe), "json")) '{"italian":true}'
$script:p = Start-Process $Exe -PassThru
try {
    Aspetta "Trascina qui certificati e chiavi"
    if ($script:p.MainWindowTitle -ne "Certo") { throw "Titolo inatteso: '$($script:p.MainWindowTitle)'" }

    Get-Content -Raw "$dir\prova.crt" | Set-Clipboard
    CtrlV
    Aspetta "testo incollato"
    Aspetta "www.esempio.it"

    Set-Clipboard -Path "$dir\prova.key"
    Premi "Incolla"
    Aspetta "prova.key"
    Aspetta "La chiave privata è quella giusta"
    Foto

    Premi "Svuota"
    Aspetta "Trascina qui certificati e chiavi"
    CtrlV
    Aspetta "prova.key"

    # Crea una richiesta e prova a chiudere senza salvarla: deve avvisare.
    Premi "Crea certificato…"
    Aspetta "Cosa ti serve?"
    [System.Windows.Forms.SendKeys]::SendWait("nuovo.esempio.it")
    Aspetta "nuovo.esempio.it"
    Premi "Crea"
    Aspetta "da salvare"
    Foto
    $script:p.CloseMainWindow() | Out-Null
    Aspetta "Non l'hai ancora salvato"
    Premi "Continua senza salvare"
    if (!$script:p.WaitForExit(10000)) { throw "Certo non si è chiuso" }
    "ok: avviso prima di chiudere"
} finally {
    if (!$script:p.HasExited) { Stop-Process $script:p }
    Remove-Item ([IO.Path]::ChangeExtension((Resolve-Path $Exe), "json")) -ErrorAction SilentlyContinue
}
"{0:N1} MB" -f ((Get-Item $Exe).Length / 1MB)
