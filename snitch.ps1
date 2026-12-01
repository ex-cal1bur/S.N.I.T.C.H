<#
   ____  _   _ ___ _____ ____ _   _
  / ___|| \ | |_ _|_   _/ ___| | | |
  \___ \|  \| || |  | || |   | |_| |
   ___) | |\  || |  | || |___|  _  |
  |____/|_| \_|___| |_| \____|_| |_|   (el chivato)
  Software Nosy Inspector That Calls out Hazards

 Analiza el software de un proveedor y lo cuenta como linPEAS: en frases
 claras con nivel [MALO] [PRECAUCIÓN] [INFO] [BIEN] y la acción a tomar.

 MODOS
   Static     (por defecto) Analiza la carpeta del proveedor sin instalar nada.
   Baseline   En la VM limpia ANTES de instalar: foto del sistema.
   Footprint  En la VM DESPUÉS de instalar: compara con el Baseline y traduce
              qué ha cambiado (servicios, puertos, permisos, SQL, CAs raíz...).

 USO
   .\snitch.ps1 -Target "D:\USB\Software"                       # todo
   .\snitch.ps1 -Target "D:\USB\Software" -Quick                # sin ClamAV/Trivy/VT/strings
   .\snitch.ps1 -Mode Baseline
   .\snitch.ps1 -Mode Footprint -SqlCreds "sa:Password1","app:app"

 HERRAMIENTAS (opcionales; se buscan en .\tools, C:\Tools, Program Files, PATH)
   Sysinternals (sigcheck, streams, autorunsc), exiftool, lessmsi, 7-Zip,
   innoextract, ClamAV (clamscan + BD), Trivy, HashMyFiles, pestudio.
   Lo que falte se sustituye por comprobaciones nativas o se avisa.

 Salida: carpeta con 00_INFORME.txt, INFORME.html, hallazgos.csv y raw\ (datos crudos).
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Target,
    [string]$Nombre,
    [string]$OutDir,
    [string]$ToolsDir,
    [ValidateSet("Static","Baseline","Footprint")]
    [string]$Mode = "Static",
    [string]$Baseline,
    [string[]]$SqlCreds,
    [switch]$NoExtract,
    [switch]$Quick,
    [switch]$NoVT,
    [switch]$NoClam,
    [switch]$NoTrivy,
    [switch]$TrivyOffline,
    [switch]$NoStrings,
    [string]$Optional          # regex extra de rutas que van en la entrega pero no se despliegan
)

if ($env:OS -ne 'Windows_NT') { Write-Host "snitch.ps1 es para Windows. En Linux usa snitch.sh" -ForegroundColor Red; return }
$ErrorActionPreference = "Continue"
$ProgressPreference    = "SilentlyContinue"
$Error.Clear()
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
if ($Quick) { $NoVT = $true; $NoClam = $true; $NoTrivy = $true; $NoStrings = $true }
$SnitchVersion = "1.0"
$Hoy = Get-Date

# =====================================================================
#  Motor de hallazgos (estilo linPEAS)
# =====================================================================
$Findings   = New-Object System.Collections.Generic.List[object]
$Cves       = New-Object System.Collections.Generic.List[object]
function Add-Cve($cve, $sev, $comp, $ver, $fix, $donde, $fuente, $url, $nota, $abs) {
    if (-not $url) { if ($cve -like 'CVE-*') { $url = "https://nvd.nist.gov/vuln/detail/$cve" } elseif ($cve -like 'GHSA-*') { $url = "https://github.com/advisories/$cve" } }
    $sv = ([string]$sev).ToUpper(); if (-not $sv) { $sv = 'UNKNOWN' }
    if ($abs) { $donde = (Get-Chain $abs).Logica }
    $Cves.Add([pscustomobject]@{ CVE=$cve; Severidad=$sv; Componente=$comp; Version=$ver; CorregidoEn=$fix; Donde=$donde; Fuente=$fuente; URL=$url; Nota=$nota; Abs=$abs })
}
# Falsos positivos conocidos de antivirus: SHA256 -> motivo. Ampliable con %USERPROFILE%\.snitch\fp_conocidos.csv (SHA256,Nombre,Motivo)
$KnownFp = @{ '0C5F9C7041D9133BE7FB247567FD1A25676C3D0A127499DF4322CA2AC2C4E2C2' = 'amcap.exe, ejemplo de captura de vídeo del SDK de DirectX 8.0 (Microsoft, 2001); firma genérica Agent' }
$fpCsv = Join-Path $env:USERPROFILE '.snitch\fp_conocidos.csv'
if ($env:USERPROFILE -and (Test-Path -LiteralPath $fpCsv)) { foreach ($r in (Import-Csv -LiteralPath $fpCsv)) { if ($r.SHA256) { $KnownFp[$r.SHA256.Trim().ToUpper()] = ("$($r.Nombre): $($r.Motivo)").Trim(': ') } } }
$DrvCve = @{ 'iqvw64e.sys'=@(,@('CVE-2015-2291','HIGH')); 'iqvw64.sys'=@(,@('CVE-2015-2291','HIGH')); 'rtcore64.sys'=@(,@('CVE-2019-16098','HIGH'))
             'dbutil_2_3.sys'=@(,@('CVE-2021-21551','HIGH')); 'gdrv.sys'=@(,@('CVE-2018-19320','CRITICAL')); 'aswarpot.sys'=@(,@('CVE-2022-26522','HIGH')) }
$NivelOrden = @{ 'MALO'=0; 'PRECAUCION'=1; 'INFO'=2; 'BIEN'=3 }
$NivelColor = @{ 'MALO'='Red'; 'PRECAUCION'='Yellow'; 'INFO'='Cyan'; 'BIEN'='Green' }
$NivelTxt   = @{ 'MALO'='MALO'; 'PRECAUCION'='PRECAUCIÓN'; 'INFO'='INFO'; 'BIEN'='BIEN' }
$script:Cat = 'General'

function Section($t) {
    $script:Cat = $t
    Write-Host ""
    Write-Host ("═" * 78) -ForegroundColor DarkGray
    Write-Host "  $t" -ForegroundColor Magenta
    Write-Host ("═" * 78) -ForegroundColor DarkGray
}
# Alcance: "Se instala" (núcleo), "Dependencia" (terceros/Microsoft que el instalador menciona),
# "Dependencia no referenciada" (terceros que ningún script menciona) y "Herramienta de soporte" (no se despliega)
$OptRx = '(?i)(^|/)(SysInternals[^/]*|Misc|Tools?|Utilities|Utils|Support|Manuals?|Docs?|Documentation|Extras?|Demos?|Samples?|Legacy|Old|WinXP|XP|Win2000|W2K)(/|$)|(windowsxp|xp_|mdac_typ|dotnetfx\.exe|NetFx20|dxsetup\.exe|wmp11|PRO2K3XP)'
if ($Optional) { $OptRx += "|$Optional" }
$ExtSrc = @{}; $PeByPath = @{}; $script:NF = $null
$Sep = [IO.Path]::DirectorySeparatorChar
function Get-Chain($p) {
    $parts = @(); $srcs = @()
    for ($k = 0; $k -lt 6; $k++) {
        if (-not $ExtDir -or -not $p -or -not $p.StartsWith("$ExtDir$Sep", [StringComparison]::OrdinalIgnoreCase)) { break }
        $top = Join-Path $ExtDir ($p.Substring($ExtDir.Length + 1).Split($Sep)[0])
        $src = $ExtSrc[$top]; if (-not $src) { break }
        $parts = @($p.Substring($top.Length).TrimStart($Sep)) + $parts; $srcs = @($src) + $srcs; $p = $src
    }
    $base = $p
    if ($Target -and $p -and $p.StartsWith("$Target$Sep", [StringComparison]::OrdinalIgnoreCase)) { $base = $p.Substring($Target.Length).TrimStart($Sep) }
    elseif ($OutDir -and $p -and $p.StartsWith("$OutDir$Sep", [StringComparison]::OrdinalIgnoreCase)) { $base = $p.Substring($OutDir.Length).TrimStart($Sep) }
    return [pscustomobject]@{ Logica = (((@($base) + $parts) -join '/') -replace '\\','/'); Srcs = $srcs }
}
$MsRedist = '(?i)(MSSQL|SQL\d{4}|SQLNCLI|SSMS|netfx|NDP\d|dotnetfx|vcredist|VC_redist|winsxs|PCUSOURCE|Microsoft SQL Server)'
$KSop = 'Herramienta de soporte'; $KDep = 'Dependencia'; $KDepNR = 'Dependencia no referenciada'; $KCore = 'Se instala'
$Tag = @{ $KSop = 'herramienta de soporte'; $KDep = 'dependencia'; $KDepNR = 'dependencia no referenciada' }
$script:Corpus = $null
function Test-DepPkg($sp) { $pe = $PeByPath[$sp]; return (($pe -and $pe.Clase -in 'Tercero','Microsoft') -or ($sp -match $MsRedist)) }
function Get-Corpus {
    if ($null -eq $script:Corpus) {
        $sb = New-Object System.Text.StringBuilder
        $ext = '.bat','.cmd','.ini','.iss','.inf','.xml','.json','.txt','.ps1','.vbs','.config','.nsi','.lst','.cfg','.prq','.sql'
        foreach ($x in $allFiles) {
            $f = $x.F; if ($ext -notcontains $f.Extension.ToLower() -or $f.Length -gt 2MB) { continue }
            if ($x.Origen -ne 'Entrega') { $dep = $false; foreach ($sp in (Get-Chain $f.FullName).Srcs) { if (Test-DepPkg $sp) { $dep = $true; break } }; if ($dep) { continue } }
            try { [void]$sb.AppendLine(([IO.File]::ReadAllText($f.FullName) -replace "`0", '').ToLower()) } catch {}
        }
        $script:Corpus = $sb.ToString()
    }
    return $script:Corpus
}
function Test-Referenced($sp) { $n = (Split-Path $sp -Leaf).ToLower(); $st = [IO.Path]::GetFileNameWithoutExtension($n); $c = Get-Corpus; return ($c.Contains($n) -or ($st.Length -ge 5 -and $c.Contains($st))) }
function Test-Optional($p) { return ((Get-Chain $p).Logica -match $OptRx) }
function Get-Kind($p) {
    $c = Get-Chain $p
    if ($c.Logica -match $OptRx) { return $KSop }
    $deps = @($c.Srcs | Where-Object { Test-DepPkg $_ })
    if (-not $deps.Count -and $c.Logica -match $MsRedist) { $deps = @($p) }
    if (-not $deps.Count) { $pe = $PeByPath[$p]; if ($pe -and $pe.Clase -eq 'Tercero') { $deps = @($p) } }
    if (-not $deps.Count) { return $KCore }
    if ($c.Logica -match $MsRedist) { return $KDep }
    foreach ($d in $deps) { if (Test-Referenced $d) { return $KDep } }
    return $KDepNR
}
function Get-Alcance($files) {
    $fl = @($files | Where-Object { $_ }); if (-not $fl.Count) { return 'General' }
    $ks = @($fl | ForEach-Object { Get-Kind $_ })
    foreach ($k in @($KCore, $KDep, $KDepNR, $KSop)) { if ($ks -contains $k) { return $k } }
}
function Add-F($Nivel, $Frase, $Accion, $Evid) {
    $al = Get-Alcance $script:NF; $script:NF = $null
    if ($al -eq $KDepNR -and $Accion) { $Accion += " Confirmar con el proveedor (o en el Footprint) si este paquete se instala: ningún script de la entrega lo menciona." }
    $Findings.Add([pscustomobject]@{ Nivel=$Nivel; Alcance=$al; Categoria=$script:Cat; Frase=$Frase; Accion=$Accion; Evidencia=[string]$Evid })
    Write-Host ("  [{0}] " -f $NivelTxt[$Nivel]) -ForegroundColor $NivelColor[$Nivel] -NoNewline
    if ($Tag.ContainsKey($al)) { Write-Host "[$($Tag[$al])] " -ForegroundColor DarkGray -NoNewline }
    Write-Host $Frase
    if ($Accion) { Write-Host "         -> $Accion" -ForegroundColor DarkGray }
    if ($Evid -and ([string]$Evid).Length -le 220) { Write-Host "         · $Evid" -ForegroundColor DarkGray }
}
function Short($list, [int]$n = 5) {
    $a = @($list | Where-Object { $_ } | Select-Object -Unique)
    if ($a.Count -le $n) { return ($a -join ', ') }
    return (($a | Select-Object -First $n) -join ', ') + " y $($a.Count - $n) más"
}
function Rel($p) { if ($p -and $Target) { return $p.Replace($Target, '.') } return $p }
function Save-Csv($data, $name) {
    $d = @($data | Where-Object { $null -ne $_ })
    if ($d.Count -eq 0) { return 0 }
    if (-not (Test-Path -LiteralPath $RawDir)) { New-Item -ItemType Directory -Force -Path $RawDir | Out-Null }
    $d | Export-Csv -LiteralPath (Join-Path $RawDir $name) -NoTypeInformation -Encoding UTF8
    return $d.Count
}
function G($o, $k) { if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { return $o[$k] }; return $o.$k }
function Read-JsonBig($path) {
    $txt = [IO.File]::ReadAllText($path)
    try {
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $js = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $js.MaxJsonLength = [int]::MaxValue
        return $js.DeserializeObject($txt)
    } catch { return ($txt | ConvertFrom-Json) }
}

# =====================================================================
#  Preparación
# =====================================================================
$Desktop = [Environment]::GetFolderPath('Desktop')
if (-not $Nombre) {
    if ($Mode -eq 'Baseline') { $Nombre = 'BASELINE' }
    elseif ($Target) { $Nombre = (Split-Path $Target.TrimEnd('\') -Leaf) -replace '[^\w\.-]','_' }
    else { $Nombre = "snitch_" + (Get-Date -Format "yyyyMMdd_HHmm") }
}
if (-not $OutDir) {
    $suf = ""; if ($Mode -eq 'Footprint') { $suf = "_FOOTPRINT" }
    $OutDir = Join-Path $Desktop "SNITCH_$Nombre$suf"
}
try {
    New-Item -ItemType Directory -Force -Path $OutDir -ErrorAction Stop | Out-Null
    $OutDir = (Resolve-Path -LiteralPath $OutDir -ErrorAction Stop).Path
    [IO.File]::WriteAllText((Join-Path $OutDir ".probe"), "ok"); Remove-Item -LiteralPath (Join-Path $OutDir ".probe") -Force
} catch {
    Write-Host "No puedo crear/escribir la carpeta de salida '$OutDir': $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Usa -OutDir C:\SNITCH\<nombre> (y revisa Acceso controlado a carpetas de Defender)" -ForegroundColor Yellow
    return
}
$RawDir = Join-Path $OutDir "raw"
New-Item -ItemType Directory -Force -Path $RawDir | Out-Null

Write-Host @"

   ____  _   _ ___ _____ ____ _   _
  / ___|| \ | |_ _|_   _/ ___| | | |    (\_/)
  \___ \|  \| || |  | || |   | |_| |    (o.o)  el chivato
   ___) | |\  || |  | || |___|  _  |    (")(")
  |____/|_| \_|___| |_| \____|_| |_|   v$SnitchVersion
  Software Nosy Inspector That Calls out Hazards

"@ -ForegroundColor Cyan
Write-Host "  LEYENDA: " -NoNewline
Write-Host "[MALO] " -ForegroundColor Red -NoNewline; Write-Host "actuar antes de instalar  " -NoNewline
Write-Host "[PRECAUCIÓN] " -ForegroundColor Yellow -NoNewline; Write-Host "condición/revisar  " -NoNewline
Write-Host "[INFO] " -ForegroundColor Cyan -NoNewline; Write-Host "contexto  " -NoNewline
Write-Host "[BIEN] " -ForegroundColor Green -NoNewline; Write-Host "control correcto"
Write-Host "  Salida: $OutDir`n" -ForegroundColor DarkGray

# =====================================================================
#  Herramientas
# =====================================================================
if (-not $ToolsDir) { $ToolsDir = Join-Path $PSScriptRoot 'tools' }
$ToolRoots = @($ToolsDir, 'C:\Tools', "$env:LOCALAPPDATA\Programs", "$env:USERPROFILE\scoop\apps", "$env:ProgramData\chocolatey\lib",
               $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
$ToolIndex = @{}
Write-Host "  Buscando herramientas..." -ForegroundColor DarkGray
foreach ($root in $ToolRoots) {
    Get-ChildItem -LiteralPath $root -Filter *.exe -File -Recurse -Depth 4 -ErrorAction Ignore | ForEach-Object {
        $k = $_.Name.ToLower(); if (-not $ToolIndex.ContainsKey($k)) { $ToolIndex[$k] = $_.FullName }
    }
}
function Find-Tool([string[]]$names) {
    foreach ($n in $names) {
        $g = Get-Command $n -ErrorAction Ignore | Select-Object -First 1
        if ($g -and (-not $Target -or -not $g.Source.StartsWith($Target, [StringComparison]::OrdinalIgnoreCase))) { return $g.Source }
    }
    foreach ($n in $names) {
        $p = $ToolIndex[$n.ToLower()]
        if ($p -and (-not $Target -or -not $p.StartsWith($Target, [StringComparison]::OrdinalIgnoreCase))) { return $p }
    }
    return $null
}
$T = [ordered]@{
    sigcheck    = Find-Tool 'sigcheck64.exe','sigcheck.exe'
    streams     = Find-Tool 'streams64.exe','streams.exe'
    autorunsc   = Find-Tool 'autorunsc64.exe','autorunsc.exe'
    exiftool    = Find-Tool 'exiftool.exe','exiftool(-k).exe'
    lessmsi     = Find-Tool 'lessmsi.exe'
    sevenzip    = Find-Tool '7z.exe'
    innoextract = Find-Tool 'innoextract.exe'
    clamscan    = Find-Tool 'clamscan.exe'
    trivy       = Find-Tool 'trivy.exe'
    hashmyfiles = Find-Tool 'HashMyFiles.exe'
    pestudio    = Find-Tool 'pestudio.exe'
}
$ToolDesc = [ordered]@{
    sigcheck='firma + VirusTotal (Sysinternals)'; streams='datos ocultos ADS (Sysinternals; si falta, nativo)'
    autorunsc='arranques automáticos en Footprint (Sysinternals)'; exiftool='metadatos de MSI/documentos'
    lessmsi='extraer MSI sin ejecutar nada (si falta: msiexec /a)'; sevenzip='abrir NSIS/CAB/ZIP/7z/RAR/ISO'
    innoextract='abrir instaladores Inno Setup'; clamscan='antivirus ClamAV (necesita BD actualizada)'
    trivy='CVEs de librerías (.NET deps.json, Java, npm, Python) y secretos'; hashmyfiles='hashes MD5/SHA1/CRC (NirSoft; nativo ya cubre SHA256)'
    pestudio='revisión manual de binarios (sin modo consola en la versión gratuita)'
}
Write-Host "  Herramientas:" -ForegroundColor White
foreach ($k in $T.Keys) {
    if ($T[$k]) { Write-Host ("   [OK]    {0,-12} {1}" -f $k, $ToolDesc[$k]) -ForegroundColor Green }
    else        { Write-Host ("   [FALTA] {0,-12} {1}" -f $k, $ToolDesc[$k]) -ForegroundColor DarkYellow }
}
$T.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Herramienta=$_.Key; Ruta=$_.Value } } | Export-Csv (Join-Path $RawDir "herramientas.csv") -NoTypeInformation -Encoding UTF8

# =====================================================================
#  loldrivers (BYOVD)
# =====================================================================
function Get-LolDb {
    $cacheDir = Join-Path $env:USERPROFILE ".snitch"
    New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null
    $lol = Join-Path $cacheDir "loldrivers.json"
    if (-not (Test-Path $lol) -or (Get-Item $lol).LastWriteTime -lt (Get-Date).AddDays(-30)) {
        foreach ($u in @("https://www.loldrivers.io/api/drivers.json",
                         "https://raw.githubusercontent.com/magicsword-io/LOLDrivers/main/loldrivers.io/content/api/drivers.json")) {
            try {
                Invoke-WebRequest $u -OutFile "$lol.tmp" -UseBasicParsing -TimeoutSec 180
                if ((Get-Item "$lol.tmp").Length -gt 1MB) { Move-Item "$lol.tmp" $lol -Force; break }
            } catch {}
        }
    }
    $db = [pscustomobject]@{ Ok=$false; Fecha=$null; Txt=''
        Hashes  = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        Nombres = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
    if (Test-Path $lol) {
        $txt = [IO.File]::ReadAllText($lol)
        foreach ($m in [regex]::Matches($txt, '"(?:SHA256|SHA1|MD5)"\s*:\s*"([0-9a-fA-F]{32,64})"')) { [void]$db.Hashes.Add($m.Groups[1].Value) }
        foreach ($m in [regex]::Matches($txt, '"(?:Filename|OriginalFilename)"\s*:\s*"([^"]+\.sys)"')) { [void]$db.Nombres.Add($m.Groups[1].Value) }
        $db.Ok = $db.Hashes.Count -gt 1000; $db.Fecha = (Get-Item $lol).LastWriteTime; $db.Txt = $txt
    }
    return $db
}
function Test-Lol($db, $hash, $name) {
    if (-not $db.Ok) { return "NO COMPROBADO" }
    if ($hash -and $db.Hashes.Contains($hash)) { return "EN LOLDRIVERS (hash)" }
    if ($name -and $db.Nombres.Contains($name)) { return "NOMBRE EN LOLDRIVERS" }
    return "limpio"
}

# =====================================================================
#  Informe final (TXT + HTML + CSV) - común a todos los modos
# =====================================================================
function Corta($f) { $t = ($f -split '(?<=\.)\s')[0]; if ($t.Length -gt 110) { $t = $t.Substring(0, 107) + '...' }; return $t.TrimEnd('.', ':') }
function Write-Report($titulo, $cobertura) {
    $ord = $Findings | Sort-Object @{E={$NivelOrden[$_.Nivel]}}, Categoria
    $nM = @($Findings | Where-Object Nivel -eq 'MALO').Count
    $mCore = @($Findings | Where-Object { $_.Nivel -eq 'MALO' -and $_.Alcance -ne $KSop }).Count
    $mExtra = $nM - $mCore
    $mNR = @($Findings | Where-Object { $_.Nivel -eq 'MALO' -and $_.Alcance -eq $KDepNR }).Count
    if ($mNR) { $nota = "$mNR puntos en rojo están en dependencias que ningún script menciona: confirmar con el proveedor o en el Footprint si se instalan."; if ($cobertura) { $cobertura = "$cobertura $nota" } else { $cobertura = $nota } }
    $nP = @($Findings | Where-Object Nivel -eq 'PRECAUCION').Count
    $nI = @($Findings | Where-Object Nivel -eq 'INFO').Count
    $nB = @($Findings | Where-Object Nivel -eq 'BIEN').Count
    if ($Mode -eq 'Baseline') { $ver = "Baseline capturado: no aplica veredicto." }
    elseif ($mCore -gt 0) { $ver = "NO APTO TAL CUAL (orientativo): $mCore puntos en rojo en lo que se instala. Pasaría a APTO CON CONDICIONES si se resuelven." }
    elseif ($mExtra -gt 0) { $ver = "APTO CON CONDICIONES (orientativo): no desplegar las $mExtra herramientas de soporte marcadas en rojo y aplicar las $nP precauciones." }
    elseif ($nP -gt 0) { $ver = "APTO CON CONDICIONES (orientativo): aplicar las $nP precauciones." }
    else { $ver = "APTO (orientativo): no se han encontrado problemas con las comprobaciones hechas." }

    $Findings | Select-Object Nivel,Alcance,Categoria,Frase,Accion,Evidencia | Export-Csv (Join-Path $OutDir "hallazgos.csv") -NoTypeInformation -Encoding UTF8

    $txt = New-Object System.Text.StringBuilder
    [void]$txt.AppendLine("SNITCH v$SnitchVersion - $titulo")
    [void]$txt.AppendLine("Fecha: $(Get-Date -Format 'yyyy-MM-dd HH:mm')   Equipo: $env:COMPUTERNAME / $env:USERNAME   Modo: $Mode")
    if ($Target) { [void]$txt.AppendLine("Objetivo: $Target") }
    [void]$txt.AppendLine(("=" * 78))
    [void]$txt.AppendLine("RESUMEN: $nM MALO | $nP PRECAUCIÓN | $nI INFO | $nB BIEN")
    [void]$txt.AppendLine("VEREDICTO: $ver")
    if ($cobertura) { [void]$txt.AppendLine("COBERTURA: $cobertura") }
    [void]$txt.AppendLine("El veredicto final lo pone el analista; esto es una ayuda, no un sustituto.")
    [void]$txt.AppendLine("")
    $acc = @($ord | Where-Object { $_.Nivel -in 'MALO','PRECAUCION' -and $_.Accion })
    if ($acc.Count) {
        [void]$txt.AppendLine("QUÉ HACER (por prioridad):")
        $i = 0
        foreach ($a in $acc) { $i++; [void]$txt.AppendLine(("  {0,2}. [{1}]{2} {3}" -f $i, $NivelTxt[$a.Nivel], $(if ($Tag.ContainsKey([string]$a.Alcance)) { " [$($Tag[$a.Alcance])]" } else { '' }), $a.Accion)); [void]$txt.AppendLine("          (motivo: $(Corta $a.Frase))") }
        [void]$txt.AppendLine("")
    }
    $SevOrd = @{ 'CRITICAL'=0; 'HIGH'=1; 'MEDIUM'=2; 'LOW'=3; 'UNKNOWN'=4 }
    $SevEs = [ordered]@{ 'CRITICAL'='críticas'; 'HIGH'='altas'; 'MEDIUM'='medias'; 'LOW'='bajas' }
    $CveCond = @{ 'CVE-2019-17571'='solo si se usa el SocketServer de log4j'; 'CVE-2022-23305'='solo con JDBCAppender configurado'; 'CVE-2022-23302'='solo con JMSSink configurado'; 'CVE-2022-23307'='solo si se usa Chainsaw'; 'CVE-2021-4104'='solo con JMSAppender configurado' }
    foreach ($x in $Cves) {
        $k = $KCore; $lg = ''
        if ($x.Abs) { $k = Get-Kind $x.Abs; $lg = "/$((Get-Chain $x.Abs).Logica)/" }
        $sc = $x.Severidad; $ct = 'se instala con el software'
        if ($k -eq $KSop) { $sc = 'LOW'; $ct = 'herramienta de soporte: no se despliega' }
        elseif ($lg -match '(?i)/(Polybase|DTS|Extensibility|SSMS|Management Studio)/') { $sc = 'LOW'; $ct = 'componente opcional de SQL Server: normalmente no se instala' }
        elseif ($CveCond.ContainsKey($x.CVE)) { if ($SevOrd[$sc] -lt $SevOrd['MEDIUM']) { $sc = 'MEDIUM' }; $ct = "$($CveCond[$x.CVE]); el kit no trae esa configuración" }
        elseif ($k -eq $KDepNR) { $ct = 'dependencia que ningún script menciona: confirmar si se instala' }
        elseif ($k -eq $KDep) { $ct = 'dependencia que despliega el instalador' }
        $x | Add-Member -NotePropertyName SevCtx -NotePropertyValue $sc -Force
        $x | Add-Member -NotePropertyName Ctx -NotePropertyValue $ct -Force
    }
    $cvL = @(foreach ($g in ($Cves | Group-Object { if ($_.CVE -like 'BYOVD*') { "$($_.CVE)|$($_.Componente)" } else { $_.CVE } })) {
        $gg = $g.Group; $top = $gg | Sort-Object @{E={ $SevOrd[$_.SevCtx] }}, @{E={ $SevOrd[$_.Severidad] }} | Select-Object -First 1
        $rutas = @($gg | ForEach-Object Donde | Where-Object { $_ } | Sort-Object -Unique)
        [pscustomobject]@{ CVE=$gg[0].CVE; Severidad=($gg | Sort-Object @{E={ $SevOrd[$_.Severidad] }} | Select-Object -First 1).Severidad
            SeveridadContexto=$top.SevCtx; Contexto=$top.Ctx
            Componente=(($gg | ForEach-Object Componente | Sort-Object -Unique) -join ' | '); Version=(($gg | ForEach-Object Version | Where-Object { $_ } | Sort-Object -Unique) -join ' | ')
            CorregidoEn=(($gg | ForEach-Object CorregidoEn | Where-Object { $_ } | Sort-Object -Unique) -join ' | '); NumRutas=$rutas.Count; Donde=($rutas -join ' | ')
            Fuente=(($gg | ForEach-Object Fuente | Sort-Object -Unique) -join ' | '); URL=$gg[0].URL; Nota=(($gg | ForEach-Object Nota | Where-Object { $_ } | Select-Object -First 1)) }
    })
    $cvL = @($cvL | Sort-Object @{E={ $SevOrd[$_.SeveridadContexto] }}, @{E={ $SevOrd[$_.Severidad] }}, Componente, CVE)
    $cc = @{}; $cx = @{}; foreach ($k in $SevOrd.Keys) { $cc[$k] = @($cvL | Where-Object Severidad -eq $k).Count; $cx[$k] = @($cvL | Where-Object SeveridadContexto -eq $k).Count }
    $cntTxt = { param($h) (($SevEs.Keys | ForEach-Object { "$($h[$_]) $($SevEs[$_])" }) -join ', ') }
    if ($cvL.Count) {
        $cvL | Export-Csv (Join-Path $OutDir "cves.csv") -NoTypeInformation -Encoding UTF8
        [void]$txt.AppendLine("CVEs CONOCIDAS: $($cvL.Count) distintas. Severidad nominal: $(& $cntTxt $cc). En contexto: $(& $cntTxt $cx). Detalle en cves.csv")
        foreach ($g in ($cvL | Group-Object Componente)) {
            $x = $g.Group
            [void]$txt.AppendLine(("  - {0} ({1}): {2} CVEs, en contexto {3} C / {4} A / {5} M / {6} B. {7}. Corregido en: {8}" -f $x[0].Componente, $(if ($x[0].Version) { $x[0].Version } else { '-' }), $x.Count, @($x | Where-Object SeveridadContexto -eq 'CRITICAL').Count, @($x | Where-Object SeveridadContexto -eq 'HIGH').Count, @($x | Where-Object SeveridadContexto -eq 'MEDIUM').Count, @($x | Where-Object SeveridadContexto -eq 'LOW').Count, $x[0].Contexto, $(if ($x[0].CorregidoEn) { $x[0].CorregidoEn } else { '-' })))
            [void]$txt.AppendLine("      $(Short ($x | ForEach-Object { $_.CVE }) 8)")
        }
        [void]$txt.AppendLine("")
    }
    foreach ($g in ($Findings | Group-Object Categoria)) {
        [void]$txt.AppendLine(("-" * 78)); [void]$txt.AppendLine("  " + $g.Name); [void]$txt.AppendLine(("-" * 78))
        foreach ($f in ($g.Group | Sort-Object @{E={$NivelOrden[$_.Nivel]}})) {
            [void]$txt.AppendLine(("[{0}]{1} {2}" -f $NivelTxt[$f.Nivel], $(if ($Tag.ContainsKey([string]$f.Alcance)) { " [$($Tag[$f.Alcance])]" } else { '' }), $f.Frase))
            if ($f.Accion)    { [void]$txt.AppendLine("      -> $($f.Accion)") }
            if ($f.Evidencia) { [void]$txt.AppendLine("      · $($f.Evidencia)") }
        }
        [void]$txt.AppendLine("")
    }
    [IO.File]::WriteAllText((Join-Path $OutDir "00_INFORME.txt"), $txt.ToString(), (New-Object System.Text.UTF8Encoding($true)))

    $E = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
    $SevCol = @{ 'CRITICAL'='#7f0000'; 'HIGH'='#c62828'; 'MEDIUM'='#ef6c00'; 'LOW'='#757575'; 'UNKNOWN'='#9e9e9e' }
    $corr = @($ord | Where-Object { $_.Nivel -in 'MALO','PRECAUCION' })
    $h = New-Object System.Text.StringBuilder
    [void]$h.Append(@"
<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>SNITCH - $(& $E $titulo)</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#f6f6f8;color:#222}h1{margin:0}h2{margin:4px 0 10px}.sub{color:#666;margin-bottom:16px}
.card{background:#fff;border-radius:8px;padding:14px 18px;margin:12px 0;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.b{display:inline-block;min-width:88px;text-align:center;border-radius:4px;padding:2px 6px;font-weight:600;font-size:12px;color:#fff}
.MALO{background:#c62828}.PRECAUCION{background:#e6a100}.INFO{background:#1e88e5}.BIEN{background:#2e7d32}
table{border-collapse:collapse;width:100%;font-size:13px}th{background:#37474f;color:#fff;text-align:left;padding:6px}td{border-bottom:1px solid #eee;padding:6px;vertical-align:top}
.e{color:#888;font-size:11px;word-break:break-all}.ver{font-size:18px;font-weight:600}a{color:#1565c0;text-decoration:none}.sv{color:#fff;border-radius:4px;padding:1px 6px;font-size:11px;font-weight:600}
</style></head><body><h1>SNITCH &middot; el chivato</h1>
<div class="sub">$(& $E $titulo) &middot; $(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; $env:COMPUTERNAME &middot; modo $Mode</div>
<div class="card"><p class="ver">$(& $E $ver)</p>
<p><span class="b MALO">MALO $mCore</span>$(if ($mExtra) { " <span class=""e"">(+$mExtra en herramientas de soporte)</span>" }) <span class="b PRECAUCION">PRECAUCIÓN $nP</span>$(if ($Mode -eq 'Static') { " &nbsp; CVEs distintas: <b>$($cvL.Count)</b>. En contexto: $(& $cntTxt $cx) <span class=""e"">(nominal: $(& $cntTxt $cc))</span>" })</p>
$(if ($cobertura) { "<p><b>Cobertura:</b> " + (& $E $cobertura) + "</p>" })<p style="color:#888">El veredicto final lo pone el analista. Detalle completo (contexto y controles correctos) en 00_INFORME.txt y hallazgos.csv.</p></div>
"@)
    foreach ($q in @(@('Proveedor','Lo tiene que corregir el proveedor'), @('Nosotros','Lo corregimos nosotros (instalación y configuración)'))) {
        $rows = @($corr | Where-Object { $r = 'Nosotros'; if ($_.Accion -match '(?i)\b(pedir|exigir|preguntar)\b[^.;]*proveedor|proveedor[^.;]*\b(actualizar|corregir|sustituir)') { $r = 'Proveedor' }; $r -eq $q[0] })
        if (-not $rows.Count) { continue }
        [void]$h.Append("<div class=""card""><h2>$($q[1]) ($($rows.Count))</h2><table><tr><th style=""width:96px"">Nivel</th><th>Problema</th><th style=""width:34%"">Acción</th></tr>")
        foreach ($f in $rows) {
            $ev = ''; if ($f.Evidencia) { $t = [string]$f.Evidencia; if ($t.Length -gt 400) { $t = $t.Substring(0,400) }; $ev = "<div class=""e"">$(& $E $t)</div>" }
            $chip = ''; if ($Tag.ContainsKey([string]$f.Alcance)) { $chip = "<div class=""e"" style=""margin-top:4px"">$($Tag[$f.Alcance])</div>" }
            [void]$h.Append("<tr><td><span class=""b $($f.Nivel)"">$($NivelTxt[$f.Nivel])</span>$chip</td><td>$(& $E $f.Frase)$ev</td><td>$(& $E $f.Accion)</td></tr>")
        }
        [void]$h.Append("</table></div>")
    }
    if ($Mode -eq 'Static') {
        if ($cvL.Count) {
            [void]$h.Append("<div class=""card""><h2>CVEs conocidas ($($cvL.Count) distintas)</h2><p class=""e"">'En contexto' baja la severidad cuando la CVE está en algo que no se despliega o necesita una configuración que el kit no trae. La nominal es la de la base de datos.</p><table><tr><th>CVE</th><th>En contexto</th><th>Nominal</th><th>Componente</th><th>Instalada</th><th>Corregida en</th><th>Dónde</th><th>Fuente</th></tr>")
            foreach ($x in $cvL) {
                $cid = & $E $x.CVE; if ($x.URL) { $cid = "<a href=""$(& $E $x.URL)"">$cid</a>" }
                $nt = ''; if ($x.Nota) { $nt = "<div class=""e"">$(& $E $x.Nota)</div>" }
                $dn = [string]$x.Donde; if ($dn.Length -gt 500) { $dn = $dn.Substring(0, 500) }; $dn = & $E $dn; if ($x.NumRutas -gt 1) { $dn += " <b>($($x.NumRutas) rutas)</b>" }
                [void]$h.Append("<tr><td>$cid$nt</td><td><span class=""sv"" style=""background:$($SevCol[$x.SeveridadContexto])"">$($x.SeveridadContexto)</span><div class=""e"">$(& $E $x.Contexto)</div></td><td><span class=""sv"" style=""background:$($SevCol[$x.Severidad]);opacity:.6"">$($x.Severidad)</span></td><td>$(& $E $x.Componente)</td><td>$(& $E $x.Version)</td><td>$(& $E $x.CorregidoEn)</td><td class=""e"">$dn</td><td>$(& $E $x.Fuente)</td></tr>")
            }
            [void]$h.Append("</table></div>")
        } else { [void]$h.Append('<div class="card"><h2>CVEs conocidas</h2><p>No se han encontrado CVEs en los componentes que SNITCH sabe cruzar (librerías con manifiesto vía Trivy, drivers vulnerables, log4j). Los binarios nativos sin manifiesto no se cruzan con CVEs.</p></div>') }
        [void]$h.Append('<p class="e">Las CVEs salen de Trivy (librerías con manifiesto: .NET deps.json, Java, npm, Python), loldrivers y reglas propias. Los binarios nativos del fabricante sin manifiesto no se cruzan con bases de CVEs.</p>')
    }
    [void]$h.Append("</body></html>")
    [IO.File]::WriteAllText((Join-Path $OutDir "INFORME.html"), $h.ToString(), (New-Object System.Text.UTF8Encoding($false)))

    $Error | Out-String -Width 300 | Out-File (Join-Path $RawDir "errores.log") -Encoding utf8
    Write-Host ""
    Write-Host ("═" * 78) -ForegroundColor DarkGray
    Write-Host "  RESUMEN: " -NoNewline
    Write-Host "$nM MALO  " -ForegroundColor Red -NoNewline; Write-Host "$nP PRECAUCIÓN  " -ForegroundColor Yellow -NoNewline
    Write-Host "$nI INFO  " -ForegroundColor Cyan -NoNewline; Write-Host "$nB BIEN" -ForegroundColor Green
    $vc = 'Green'; if ($nM) { $vc = 'Red' } elseif ($nP) { $vc = 'Yellow' }
    Write-Host "  VEREDICTO: $ver" -ForegroundColor $vc
    if ($cobertura) { Write-Host "  COBERTURA: $cobertura" -ForegroundColor DarkYellow }
    Write-Host "  Informe: $(Join-Path $OutDir '00_INFORME.txt')  |  $(Join-Path $OutDir 'INFORME.html')" -ForegroundColor DarkGray
    if ($Error.Count) { Write-Host "  Errores registrados: $($Error.Count) (raw\errores.log)" -ForegroundColor DarkGray }
}

# =====================================================================
#  BASELINE / FOOTPRINT
# =====================================================================
$WeakSids = @{ 'S-1-1-0'='Everyone'; 'S-1-5-11'='Authenticated Users'; 'S-1-5-32-545'='Users'; 'S-1-5-4'='INTERACTIVE' }
$WMASK = 0x500C0006
function Get-WeakAcl($path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { return $null }
    try { $acl = Get-Acl -LiteralPath $path } catch { return $null }
    $bad = foreach ($r in $acl.Access) {
        if ([string]$r.AccessControlType -ne 'Allow') { continue }
        try { $sid = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { continue }
        if (-not $WeakSids.ContainsKey($sid)) { continue }
        if (([int]$r.FileSystemRights -band $WMASK) -ne 0) { "$($WeakSids[$sid]): $($r.FileSystemRights)" }
    }
    if ($bad) { return (($bad | Select-Object -Unique) -join ' ; ') }
    return $null
}
function Get-BinPath($pathName) {
    if (-not $pathName) { return $null }
    $p = $pathName.Trim()
    if ($p.StartsWith('"')) { return $p.Split('"')[1] }
    if ($p -match '^(?i)(.+?\.(exe|sys|dll))(\s|$)') { return $Matches[1] }
    return ($p -split '\s')[0]
}
function Resolve-DriverPath($p) {
    if (-not $p) { return "" }
    $p = $p.Trim('"') -replace '^\\\?\?\\',''
    $p = $p -replace '^(?i)\\SystemRoot', $env:SystemRoot
    $p = $p -replace '^(?i)%SystemRoot%', $env:SystemRoot
    if ($p -match '^(?i)system32\\') { $p = Join-Path $env:SystemRoot $p }
    return $p
}
function Get-SqlInfo {
    $base = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
    $inst = Get-ItemProperty "$base\Instance Names\SQL" -ErrorAction Ignore
    if (-not $inst) { return @() }
    foreach ($p in ($inst.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
        $id = $p.Value; $root = "$base\$id"
        $lm    = (Get-ItemProperty "$root\MSSQLServer" -ErrorAction Ignore).LoginMode
        $tcp   = Get-ItemProperty "$root\MSSQLServer\SuperSocketNetLib\Tcp" -ErrorAction Ignore
        $ipall = Get-ItemProperty "$root\MSSQLServer\SuperSocketNetLib\Tcp\IPAll" -ErrorAction Ignore
        $setup = Get-ItemProperty "$root\Setup" -ErrorAction Ignore
        $svc = "MSSQL`$$($p.Name)"; if ($p.Name -eq 'MSSQLSERVER') { $svc = 'MSSQLSERVER' }
        $svcObj = Get-CimInstance Win32_Service -Filter "Name='$svc'" -ErrorAction Ignore
        $auth = "? ($lm)"; if ($lm -eq 1) { $auth = 'Windows' } elseif ($lm -eq 2) { $auth = 'MIXTA' }
        $tcpTxt = 'Deshabilitado'; if ($tcp -and $tcp.Enabled -eq 1) { $tcpTxt = 'Habilitado' }
        [pscustomobject]@{ Instancia=$p.Name; Version=$setup.Version; PatchLevel=$setup.PatchLevel; Edicion=$setup.Edition
            Autenticacion=$auth; TCP=$tcpTxt; PuertoTCP=$ipall.TcpPort; PuertoDinamico=$ipall.TcpDynamicPorts; CuentaServicio=$svcObj.StartName }
    }
}
function Get-Snapshot($lolDb) {
    $s = [ordered]@{}
    Write-Host "  · servicios";  $s['servicios'] = Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,StartName,PathName
    Write-Host "  · drivers"
    $s['drivers'] = Get-CimInstance Win32_SystemDriver | ForEach-Object {
        $p = Resolve-DriverPath $_.PathName; $h = ""; $sg = ""
        if ($p -and (Test-Path -LiteralPath $p)) { $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash; $sg = [string](Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Ignore).Status }
        [pscustomobject]@{ Name=$_.Name; State=$_.State; StartMode=$_.StartMode; Path=$p; Firma=$sg; SHA256=$h; Loldrivers=(Test-Lol $lolDb $h (Split-Path $p -Leaf)) }
    }
    Write-Host "  · puertos"
    $procs = @{}; Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_ }
    $tcpL = Get-NetTCPConnection -State Listen -ErrorAction Ignore | ForEach-Object { $pr = $procs[[int]$_.OwningProcess]
        [pscustomobject]@{ Proto='TCP'; LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; Proceso=$pr.ProcessName; Ruta=$pr.Path } }
    $udpL = Get-NetUDPEndpoint -ErrorAction Ignore | ForEach-Object { $pr = $procs[[int]$_.OwningProcess]
        [pscustomobject]@{ Proto='UDP'; LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; Proceso=$pr.ProcessName; Ruta=$pr.Path } }
    $s['puertos'] = @($tcpL) + @($udpL) | Sort-Object Proto,LocalPort -Unique
    Write-Host "  · tareas programadas"
    $s['tareas'] = Get-ScheduledTask -ErrorAction Ignore | ForEach-Object {
        $a = ($_.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() }) -join ' ; '
        [pscustomobject]@{ TaskPath=$_.TaskPath; TaskName=$_.TaskName; Usuario=$_.Principal.UserId; RunLevel=[string]$_.Principal.RunLevel; Acciones=$a } }
    Write-Host "  · firewall"
    $pf = @{}; Get-NetFirewallPortFilter -All -ErrorAction Ignore | ForEach-Object { $pf[$_.InstanceID] = $_ }
    $af = @{}; Get-NetFirewallApplicationFilter -All -ErrorAction Ignore | ForEach-Object { $af[$_.InstanceID] = $_ }
    $adf = @{}; Get-NetFirewallAddressFilter -All -ErrorAction Ignore | ForEach-Object { $adf[$_.InstanceID] = $_ }
    $s['firewall'] = Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction Ignore | ForEach-Object {
        $p = $pf[$_.Name]; $a = $af[$_.Name]; $ad = $adf[$_.Name]
        [pscustomobject]@{ Name=$_.Name; DisplayName=$_.DisplayName; Profile=[string]$_.Profile; Protocol=$p.Protocol; LocalPort=(@($p.LocalPort) -join ','); RemoteAddress=(@($ad.RemoteAddress) -join ','); Program=$a.Program } }
    Write-Host "  · programas"
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $s['programas'] = Get-ItemProperty $keys -ErrorAction Ignore | Where-Object { $_.DisplayName } | Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation
    Write-Host "  · usuarios y administradores"
    $s['usuarios'] = Get-LocalUser -ErrorAction Ignore | Select-Object Name,Enabled,PasswordRequired,PasswordExpires,Description
    try { $s['admins'] = Get-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-544') -ErrorAction Stop | Select-Object Name,ObjectClass }
    catch { $g = [ADSI]"WinNT://./$((Get-LocalGroup -SID 'S-1-5-32-544').Name),group"
            $s['admins'] = @($g.Invoke('Members')) | ForEach-Object { [pscustomobject]@{ Name=$_.GetType().InvokeMember('Name','GetProperty',$null,$_,$null); ObjectClass='' } } }
    Write-Host "  · recursos compartidos"
    $s['shares'] = Get-SmbShare -ErrorAction Ignore | ForEach-Object {
        $acc = (Get-SmbShareAccess -Name $_.Name -ErrorAction Ignore | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" }) -join ' ; '
        [pscustomobject]@{ Name=$_.Name; Path=$_.Path; Acceso=$acc } }
    Write-Host "  · Run keys"
    $runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $s['autoruns'] = foreach ($k in $runKeys) { $i = Get-ItemProperty $k -ErrorAction Ignore
        if ($i) { $i.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { [pscustomobject]@{ Clave=$k; Nombre=$_.Name; Valor=[string]$_.Value } } } }
    if ($T.autorunsc) {
        Write-Host "  · autorunsc (Sysinternals)"
        $prev = [Console]::OutputEncoding
        try { [Console]::OutputEncoding = [Text.Encoding]::Unicode; $raw = & $T.autorunsc -accepteula -nobanner -a * -c -h -s -m 2>$null } finally { [Console]::OutputEncoding = $prev }
        $s['autorunsc'] = @($raw | ForEach-Object { $_ -replace "`0", '' } | Where-Object { $_ -match '\S' } | ConvertFrom-Csv) |
            Select-Object Category,Entry,'Entry Location',Signer,'Image Path','Launch String'
    }
    Write-Host "  · certificados raíz"
    $s['certroot'] = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Ignore | Select-Object Thumbprint,Subject,Issuer,NotAfter,HasPrivateKey
    Write-Host "  · SQL Server";   $s['sql'] = Get-SqlInfo
    Write-Host "  · permisos (ACLs) y rutas de servicio"
    $acl = New-Object System.Collections.Generic.List[object]
    foreach ($sv in $s['servicios']) {
        $bin = Get-BinPath $sv.PathName; if (-not $bin) { continue }
        $raw = [string]$sv.PathName
        if (-not $raw.Trim().StartsWith('"') -and $bin -match ' ' -and $bin -notmatch '^(?i)[a-z]:\\windows\\') {
            $acl.Add([pscustomobject]@{ Objeto="servicio $($sv.Name)"; Ruta=$bin; Problema="RUTA SIN COMILLAS"; Cuenta=$sv.StartName }) }
        if ($bin -match '^(?i)[a-z]:\\windows\\') { continue }
        $w = Get-WeakAcl $bin;              if ($w) { $acl.Add([pscustomobject]@{ Objeto="servicio $($sv.Name) (ejecutable)"; Ruta=$bin; Problema=$w; Cuenta=$sv.StartName }) }
        $w = Get-WeakAcl (Split-Path $bin); if ($w) { $acl.Add([pscustomobject]@{ Objeto="servicio $($sv.Name) (carpeta)"; Ruta=(Split-Path $bin); Problema=$w; Cuenta=$sv.StartName }) }
    }
    $std = 'Windows','Program Files','Program Files (x86)','ProgramData','Users','PerfLogs','$Recycle.Bin','Recovery','System Volume Information','Documents and Settings','$WinREAgent','Config.Msi'
    $dirs = @(Get-ChildItem -LiteralPath "$env:SystemDrive\" -Directory -Force -ErrorAction Ignore | Where-Object { $std -notcontains $_.Name } | ForEach-Object { $_.FullName })
    $dirs += @($s['programas'] | Where-Object { $_.InstallLocation -and $_.InstallLocation -notmatch '^(?i)[a-z]:\\windows\\' } | ForEach-Object { $_.InstallLocation.Trim('"').TrimEnd('\') })
    foreach ($dir in ($dirs | Select-Object -Unique)) { $w = Get-WeakAcl $dir; if ($w) { $acl.Add([pscustomobject]@{ Objeto="carpeta"; Ruta=$dir; Problema=$w; Cuenta='' }) } }
    $s['acl'] = $acl
    return $s
}
function Compare-Snap($old, $new, [string[]]$keyProps) {
    $kf = { param($o) ($keyProps | ForEach-Object { [string]$o.$_ }) -join '|' }
    $o2 = @{}; foreach ($o in @($old)) { if ($o) { $o2[(& $kf $o)] = $o } }
    $n2 = @{}; foreach ($o in @($new)) { if ($o) { $n2[(& $kf $o)] = $o } }
    foreach ($k in $n2.Keys) { if (-not $o2.ContainsKey($k)) { $n2[$k] | Select-Object @{N='Cambio';E={'NUEVO'}},* } }
    foreach ($k in $o2.Keys) { if (-not $n2.ContainsKey($k)) { $o2[$k] | Select-Object @{N='Cambio';E={'ELIMINADO'}},* } }
}

if ($Mode -in 'Baseline','Footprint') {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Section "Captura del sistema ($Mode)"
    if (-not $isAdmin) { Add-F 'PRECAUCION' "Se está ejecutando SIN permisos de administrador: faltarán rutas de procesos, permisos y datos de SQL." "Repite la captura en una consola elevada." }
    $lolDb = Get-LolDb
    $snap = Get-Snapshot $lolDb
    foreach ($k in $snap.Keys) { [void](Save-Csv $snap[$k] "$k.csv") }

    if ($Mode -eq 'Baseline') {
        Add-F 'INFO' "Foto del sistema limpio guardada ($(@($snap['servicios']).Count) servicios, $(@($snap['puertos']).Count) puertos, $(@($snap['drivers']).Count) drivers)." "Haz ahora un snapshot de la VM, instala el software y ejecuta: .\snitch.ps1 -Mode Footprint -Baseline `"$OutDir`"" $OutDir
        Write-Report "Baseline del sistema" $null
        return
    }

    $claves = [ordered]@{
        servicios='Name','PathName','StartName','StartMode'; drivers='Name','Path','SHA256'; puertos='Proto','LocalAddress','LocalPort','Proceso'
        tareas='TaskPath','TaskName','Acciones'; firewall='Name','LocalPort','Program'; programas='DisplayName','DisplayVersion'
        usuarios='Name','Enabled'; admins='Name'; shares='Name','Path','Acceso'; autoruns='Clave','Nombre','Valor'
        autorunsc='Entry','Entry Location','Image Path'; certroot='Thumbprint'; sql='Instancia','Version','Autenticacion','TCP','PuertoTCP'
        acl='Objeto','Ruta','Problema'
    }
    if (-not $Baseline) { $Baseline = Join-Path $Desktop "SNITCH_BASELINE" }
    $baseRaw = $Baseline; if (Test-Path (Join-Path $Baseline "raw\servicios.csv")) { $baseRaw = Join-Path $Baseline "raw" }
    $hayBase = Test-Path (Join-Path $baseRaw "servicios.csv")
    $N = @{}
    foreach ($k in $claves.Keys) {
        $newF = Join-Path $RawDir "$k.csv"; $new = @(); if (Test-Path $newF) { $new = @(Import-Csv $newF) }
        if ($hayBase) {
            $oldF = Join-Path $baseRaw "$k.csv"; $old = @(); if (Test-Path $oldF) { $old = @(Import-Csv $oldF) }
            $d = @(Compare-Snap $old $new $claves[$k]); [void](Save-Csv $d "diff_$k.csv")
            $N[$k] = @($d | Where-Object { $_.Cambio -eq 'NUEVO' })
        } else { $N[$k] = $new }
    }
    if ($hayBase) { Add-F 'INFO' "Comparando contra el baseline de ${Baseline}: solo se comenta lo que ha cambiado con la instalación." $null $Baseline }
    else { Add-F 'PRECAUCION' "No hay baseline: esto es una foto del equipo, no lo que ha cambiado al instalar. Saldrá ruido del propio Windows." "Para el informe: restaura la VM limpia, ejecuta -Mode Baseline, instala y repite -Mode Footprint." }

    Section "Servicios y drivers nuevos"
    $svcN = @($N['servicios']); if (-not $hayBase) { $svcN = @($svcN | Where-Object { $_.PathName -notmatch '^(?i)"?[a-z]:\\windows\\' }) }
    foreach ($s in $svcN) {
        $bin = Get-BinPath $s.PathName; $sg = ""; if ($bin -and (Test-Path -LiteralPath $bin)) { $sg = [string](Get-AuthenticodeSignature -LiteralPath $bin -ErrorAction Ignore).Status }
        $cuenta = $s.StartName; if (-not $cuenta -or $cuenta -eq 'LocalSystem') { $cuenta = 'SYSTEM (máximo privilegio)' }
        if ($sg -and $sg -ne 'Valid' -and $s.StartName -match 'LocalSystem|^$') {
            Add-F 'PRECAUCION' "El servicio '$($s.DisplayName)' corre como $cuenta y su ejecutable NO está firmado ($sg)." "Pedir al proveedor binarios firmados o validar su hash; vigilar que nadie pueda sustituir ese ejecutable." $s.PathName
        } else { Add-F 'INFO' "Nuevo servicio '$($s.DisplayName)' (arranque $($s.StartMode), estado $($s.State)) que corre como $cuenta." $null $s.PathName }
    }
    foreach ($d in @($N['drivers'])) {
        if ($d.Loldrivers -like 'EN LOLDRIVERS*') { Add-F 'MALO' "El driver $($d.Name) es un driver vulnerable conocido (loldrivers): un atacante con admin puede usarlo para desactivar el EDR." "No permitir este driver; pedir versión corregida al proveedor y bloquear el hash en el EDR." $d.Path }
        elseif ($d.Firma -and $d.Firma -ne 'Valid' -and $hayBase) { Add-F 'PRECAUCION' "Se ha instalado el driver $($d.Name) con firma '$($d.Firma)'." "Comprobar por qué no tiene firma válida; Windows de 64 bits no debería cargarlo." $d.Path }
        elseif ($hayBase) { Add-F 'INFO' "Nuevo driver de kernel: $($d.Name) ($($d.StartMode))." $null $d.Path }
    }

    Section "Red: puertos y firewall"
    $prt = @($N['puertos']); if (-not $hayBase) { $prt = @($prt | Where-Object { $_.Proto -eq 'TCP' -and $_.LocalAddress -in '0.0.0.0','::' }) }
    foreach ($p in $prt) {
        if ($p.LocalAddress -in '0.0.0.0','::') {
            $lvl = 'PRECAUCION'; if ($p.Proto -eq 'TCP' -and $p.LocalPort -eq '1433') { $lvl = 'PRECAUCION' }
            Add-F $lvl "$($p.Proceso) escucha en $($p.Proto) $($p.LocalPort) en TODAS las interfaces: cualquiera en la red puede conectarse." "Limitar ese puerto en el firewall de Windows (y en el perimetral) solo a los equipos que lo necesiten." $p.Ruta
        } elseif ($p.LocalAddress -in '127.0.0.1','::1') { Add-F 'BIEN' "$($p.Proceso) escucha en $($p.Proto) $($p.LocalPort) solo en local (127.0.0.1): no accesible desde la red." $null $p.Ruta }
        else { Add-F 'INFO' "$($p.Proceso) escucha en $($p.Proto) $($p.LocalAddress):$($p.LocalPort)." $null $p.Ruta }
    }
    if ($hayBase) {
        foreach ($r in @($N['firewall'])) {
            $abierta = (-not $r.RemoteAddress -or $r.RemoteAddress -match '^Any$')
            if ($abierta) { Add-F 'PRECAUCION' "El instalador abrió el firewall: regla '$($r.DisplayName)' ($($r.Protocol) $($r.LocalPort)) para CUALQUIER origen." "Restringir la regla a las IPs/subred que lo necesiten (RemoteAddress)." "$($r.Program)" }
            else { Add-F 'INFO' "Nueva regla de firewall '$($r.DisplayName)' ($($r.Protocol) $($r.LocalPort)) limitada a $($r.RemoteAddress)." $null $r.Program }
        }
    }

    Section "Permisos, usuarios y persistencia"
    foreach ($a in @($N['acl'])) {
        if ($a.Problema -eq 'RUTA SIN COMILLAS') { Add-F 'PRECAUCION' "La ruta del $($a.Objeto) tiene espacios y no va entre comillas: si alguien puede escribir en una carpeta intermedia, puede colar un ejecutable." "Pedir al proveedor que entrecomille ImagePath o corregirlo en el registro." $a.Ruta }
        else {
            $c = $a.Cuenta; if (-not $c -or $c -eq 'LocalSystem') { $c = 'SYSTEM' }
            if ($a.Objeto -like 'servicio*' -or $a.Objeto -like 'driver*') { Add-F 'MALO' "Cualquier usuario puede modificar el $($a.Objeto), que corre como ${c}: un usuario sin privilegios puede convertirse en administrador." "Quitar escritura a Users/Authenticated Users en esa ruta (icacls `"$($a.Ruta)`" /remove:g *S-1-5-32-545 *S-1-5-11) y confirmar con el proveedor." "$($a.Ruta) -> $($a.Problema)" }
            else { Add-F 'PRECAUCION' "La carpeta $($a.Ruta) es modificable por usuarios normales ($($a.Problema))." "Si contiene ejecutables o DLLs que usen servicios/administradores, quitar permisos de escritura a Users/Authenticated Users." $a.Ruta }
        }
    }
    if ($hayBase) {
        foreach ($u in @($N['usuarios'])) { Add-F 'PRECAUCION' "El instalador ha creado el usuario local '$($u.Name)' (habilitado: $($u.Enabled))." "Averiguar su contraseña y para qué sirve; cambiarla y deshabilitarlo si no es necesario." $u.Description }
        foreach ($m in @($N['admins'])) { Add-F 'MALO' "'$($m.Name)' ha sido añadido al grupo de Administradores locales." "Confirmar con el proveedor si es imprescindible; si no, retirarlo." $null }
        foreach ($sh in @($N['shares'])) {
            if ($sh.Acceso -match 'Everyone:Full|Todos:Full') { Add-F 'MALO' "Nueva carpeta compartida '$($sh.Name)' con control total para Everyone." "Restringir el recurso a los usuarios/equipos necesarios." "$($sh.Path) $($sh.Acceso)" }
            else { Add-F 'PRECAUCION' "Nueva carpeta compartida '$($sh.Name)' ($($sh.Acceso))." "Revisar quién necesita acceso." $sh.Path }
        }
        foreach ($r in @($N['autoruns'])) { Add-F 'INFO' "Se ejecuta al iniciar sesión: '$($r.Nombre)'." $null $r.Valor }
        foreach ($r in @($N['autorunsc'])) {
            if ($r.Signer -notmatch '^\(Verified\)') { Add-F 'PRECAUCION' "Arranque automático sin firma verificada: $($r.Entry) ($($r.Category))." "Comprobar origen del binario y su hash." "$($r.'Image Path')" }
        }
        foreach ($t in @($N['tareas'])) { $lvl = 'INFO'; if ($t.Usuario -match 'SYSTEM') { $lvl = 'INFO' }; Add-F $lvl "Nueva tarea programada '$($t.TaskName)' que corre como $($t.Usuario)." $null $t.Acciones }
        foreach ($c in @($N['certroot'])) {
            $pk = ""; if ($c.HasPrivateKey -eq 'True') { $pk = " Además la CLAVE PRIVADA de esa CA está en este equipo." }
            Add-F 'PRECAUCION' "El instalador ha añadido una CA RAÍZ de confianza: $($c.Subject).$pk Si esa CA es la misma en todas las instalaciones del proveedor, quien tenga su clave puede suplantar webs y servicios ante este equipo." "Preguntar al proveedor si la CA se genera en cada instalación; si es común, pedir alternativa o limitarla." "Huella $($c.Thumbprint), caduca $($c.NotAfter)"
        }
        foreach ($p in @($N['programas'])) { Add-F 'INFO' "Instalado: $($p.DisplayName) $($p.DisplayVersion) ($($p.Publisher))." $null $p.InstallLocation }
    }

    Section "SQL Server"
    $sqlAll = @(Import-Csv (Join-Path $RawDir "sql.csv") -ErrorAction Ignore)
    if (-not $sqlAll.Count) { Add-F 'INFO' "No hay instancias de SQL Server en este equipo." $null $null }
    foreach ($i in $sqlAll) {
        if ($i.Autenticacion -eq 'MIXTA') { Add-F 'PRECAUCION' "La instancia $($i.Instancia) acepta usuarios SQL (autenticación mixta), no solo cuentas de Windows." "Si el software lo exige, usar contraseñas fuertes y únicas en todos los logins SQL." $null }
        if ($i.TCP -eq 'Habilitado') { Add-F 'PRECAUCION' "La instancia $($i.Instancia) acepta conexiones por red (TCP $($i.PuertoTCP)$($i.PuertoDinamico))." "Limitar el puerto en el firewall a los equipos de la aplicación." $null }
        if ($i.CuentaServicio -match 'LocalSystem') { Add-F 'PRECAUCION' "SQL Server ($($i.Instancia)) corre como LocalSystem." "Usar la cuenta virtual por defecto (NT Service\MSSQL...) o una cuenta de servicio dedicada." $null }
        $pv = [string]$i.PatchLevel
        if ($pv -match '^15\.0\.2000\.' -or $pv -match '^16\.0\.1000\.' -or $pv -match '^14\.0\.1000\.') { Add-F 'MALO' "SQL Server $($i.Instancia) está en versión RTM ($pv), sin ningún parche de seguridad acumulado." "Aplicar la última actualización de seguridad (GDR/CU) de esa versión antes de poner el equipo en red." $pv }
        elseif ($pv -match '^(1[0-3])\.') { Add-F 'MALO' "SQL Server $($i.Instancia) ($pv) es una versión sin soporte de Microsoft." "Migrar a una versión soportada (2019 o 2022 con parches)." $pv }
        else { Add-F 'INFO' "SQL Server $($i.Instancia) versión $pv ($($i.Edicion))." "Comprobar que es la última GDR/CU publicada." $pv }
    }
    if ($SqlCreds -and $sqlAll.Count) {
        foreach ($i in $sqlAll) {
            $srv = ".\$($i.Instancia)"; if ($i.Instancia -eq 'MSSQLSERVER') { $srv = "localhost" }
            foreach ($c in $SqlCreds) {
                $u, $pw = $c.Split(':', 2)
                $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
                $b['Data Source'] = $srv; $b['User ID'] = $u; $b['Password'] = $pw; $b['Connect Timeout'] = 5; $b['Pooling'] = $false
                $cn = New-Object System.Data.SqlClient.SqlConnection -ArgumentList $b.ConnectionString
                try {
                    $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = "SELECT IS_SRVROLEMEMBER('sysadmin')"; $sa = $cmd.ExecuteScalar(); $cn.Close()
                    if ([string]$sa -eq '1') { Add-F 'MALO' "Se entra en SQL Server ($($i.Instancia)) con '$u' / '$pw' y es administrador total (sysadmin). Con acceso al puerto, cualquiera controla la base de datos y puede ejecutar comandos en el equipo." "Cambiar la contraseña de '$u' (y de todos los logins con la misma clave), restringir el puerto y pedir al proveedor el procedimiento soportado." "$srv $u" }
                    else { Add-F 'PRECAUCION' "Se entra en SQL Server ($($i.Instancia)) con '$u' / '$pw' (sin sysadmin)." "Cambiar esa contraseña por una fuerte y única." "$srv $u" }
                } catch { Add-F 'BIEN' "La credencial '$u' / '$pw' NO funciona en $($i.Instancia)." $null $_.Exception.Message }
            }
        }
    }
    Write-Report "Footprint tras instalar" $null
    return
}

# =====================================================================
#  MODO STATIC
# =====================================================================
if (-not $Target) { $Target = Read-Host "Ruta de la carpeta del software a analizar" }
$Target = (Resolve-Path -LiteralPath $Target.Trim('"').TrimEnd('\') -ErrorAction Ignore).Path
if (-not $Target -or -not (Test-Path -LiteralPath $Target -PathType Container)) { Write-Host "No existe la carpeta indicada." -ForegroundColor Red; return }
if (($OutDir + '\').StartsWith($Target + '\', [StringComparison]::OrdinalIgnoreCase)) { Write-Host "La salida no puede estar dentro de la carpeta analizada." -ForegroundColor Red; return }
$ExtDir = Join-Path $OutDir "extraido"

$hashCache = @{}
function Get-H($path) {
    if (-not $hashCache.ContainsKey($path)) {
        $h = Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Ignore
        $hashCache[$path] = $(if ($h) { $h.Hash } else { "ERROR" })
    }
    return $hashCache[$path]
}
function Test-MZ($path) {
    try { $fs = [IO.File]::OpenRead($path); try { $b = New-Object byte[] 2; $n = $fs.Read($b, 0, 2) } finally { $fs.Close() }
          return ($n -eq 2 -and $b[0] -eq 0x4D -and $b[1] -eq 0x5A) } catch { return $false }
}
function Get-PeInfo($path) {
    try {
        $fs = [IO.File]::OpenRead($path)
        try {
            $br = New-Object IO.BinaryReader($fs)
            $fs.Position = 0x3C; $lfanew = $br.ReadInt32()
            if ($lfanew -le 0 -or $lfanew -gt ($fs.Length - 256)) { return $null }
            $fs.Position = $lfanew; if ($br.ReadUInt32() -ne 0x00004550) { return $null }
            $machine = $br.ReadUInt16(); $nsec = $br.ReadUInt16(); $ts = $br.ReadUInt32(); [void]$br.ReadUInt64(); $optSize = $br.ReadUInt16(); $chars = $br.ReadUInt16()
            $opt = $fs.Position; $magic = $br.ReadUInt16(); $is64 = ($magic -eq 0x20b)
            $fs.Position = $opt + 68; $subsys = $br.ReadUInt16(); $dllch = $br.ReadUInt16()
            $dd = $opt + 96; if ($is64) { $dd = $opt + 112 }
            $fs.Position = $dd + 8; $impRva = $br.ReadUInt32()
            $fs.Position = $dd + 14 * 8; $clr = $br.ReadUInt32()
            $fs.Position = $opt + $optSize
            $names = @(); $secs = @()
            for ($i = 0; $i -lt [Math]::Min([int]$nsec, 40); $i++) {
                $names += ([Text.Encoding]::ASCII.GetString($br.ReadBytes(8))).Trim([char]0)
                $vs = $br.ReadUInt32(); $va = $br.ReadUInt32(); $rs = $br.ReadUInt32(); $rp = $br.ReadUInt32(); $fs.Position += 16
                $secs += ,@([int64]$va, [int64][Math]::Max($vs, $rs), [int64]$rp)
            }
            $dlls = @()
            if ($impRva) {
                $off = $null; foreach ($sx in $secs) { if ($impRva -ge $sx[0] -and $impRva -lt ($sx[0] + $sx[1])) { $off = $impRva - $sx[0] + $sx[2]; break } }
                if ($null -ne $off -and $off -lt $fs.Length) {
                    for ($k = 0; $k -lt 256; $k++) {
                        $fs.Position = $off + $k * 20; [void]$br.ReadUInt32(); [void]$br.ReadUInt64(); $nmRva = $br.ReadUInt32(); $ft = $br.ReadUInt32()
                        if ($nmRva -eq 0 -and $ft -eq 0) { break }
                        $no = $null; foreach ($sx in $secs) { if ($nmRva -ge $sx[0] -and $nmRva -lt ($sx[0] + $sx[1])) { $no = $nmRva - $sx[0] + $sx[2]; break } }
                        if ($null -ne $no -and $no -lt $fs.Length) { $fs.Position = $no; $bs = $br.ReadBytes(128); $z = [Array]::IndexOf($bs, [byte]0); if ($z -lt 0) { $z = $bs.Length }; $dlls += ([Text.Encoding]::ASCII.GetString($bs, 0, $z)).ToLower() }
                    }
                }
            }
        } finally { $fs.Close() }
    } catch { return $null }
    $arch = switch ($machine) { 0x14c {'x86'} 0x8664 {'x64'} 0xAA64 {'ARM64'} default {('0x{0:X}' -f $machine)} }
    $fecha = $null; $d = ([DateTime]'1970-01-01').AddSeconds($ts)
    if ($d -gt [DateTime]'1995-01-01' -and $d -lt $Hoy.AddDays(2)) { $fecha = $d }
    $packer = ($names | Where-Object { $_ -match '^(?i)(UPX\d|\.aspack|\.adata|\.MPRESS\d|\.themida|\.vmp\d|\.enigma\d|\.petite|\.nsp\d|\.packed|PEC2|\.perplex)$' }) -join ','
    [pscustomobject]@{ Arch=$arch; Fecha=$fecha; EsDll=(($chars -band 0x2000) -ne 0); ASLR=(($dllch -band 0x40) -ne 0); DEP=(($dllch -band 0x100) -ne 0)
                       CFG=(($dllch -band 0x4000) -ne 0); DotNet=($clr -ne 0); Packer=$packer; Subsistema=$subsys; Dlls=(($dlls | Select-Object -Unique) -join ';') }
}
function Get-Magic($path) {
    try { $fs = [IO.File]::OpenRead($path); try { $b = New-Object byte[] 4; [void]$fs.Read($b, 0, 4) } finally { $fs.Close() }; return (($b | ForEach-Object { '{0:X2}' -f $_ }) -join '') } catch { return '' }
}
function Get-PkgType($f) {
    switch ($f.Extension.ToLower()) {
        '.msi'  { return 'MSI' }
        '.msp'  { return 'MSP' }
        '.cab'  { return 'CAB' }
        '.zip'  { return 'ZIP' }
        '.7z'   { return '7Z' }
        '.rar'  { return 'RAR' }
        '.iso'  { return 'ISO' }
        '.msix' { return 'MSIX' }
        '.appx' { return 'MSIX' }
        '.jar'  { return 'JAR' }
        '.war'  { return 'JAR' }
    }
    if ($f.Extension.ToLower() -ne '.exe') { return $null }
    try {
        $len = [int][Math]::Min($f.Length, 16MB)
        $fs = [IO.File]::OpenRead($f.FullName); try { $buf = New-Object byte[] $len; [void]$fs.Read($buf, 0, $len) } finally { $fs.Close() }
        $s = [Text.Encoding]::ASCII.GetString($buf)
    } catch { return $null }
    if ($s -match 'Nullsoft')           { return 'NSIS' }
    if ($s -match 'Inno Setup')         { return 'INNO' }
    if ($s -match '\.wixburn')          { return 'WIX-BURN' }
    if ($s -match 'InstallShield')      { return 'INSTALLSHIELD' }
    if ($s -match 'Advanced Installer') { return 'ADVANCED-INSTALLER' }
    if ($f.Length -gt 2MB)              { return 'EXE' }
    return $null
}
function Get-MsiTable($msi, $table) {
    try {
        $inst = New-Object -ComObject WindowsInstaller.Installer
        $db = $inst.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $inst, @($msi, 0))
        $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT * FROM ``$table``"))
        $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
        $cols = $view.GetType().InvokeMember('ColumnInfo', 'GetProperty', $null, $view, @(0))
        $nc = $cols.GetType().InvokeMember('FieldCount', 'GetProperty', $null, $cols, $null)
        $names = for ($c = 1; $c -le $nc; $c++) { $cols.GetType().InvokeMember('StringData', 'GetProperty', $null, $cols, @($c)) }
        $out = @()
        while ($true) {
            $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
            if ($null -eq $rec) { break }
            $o = [ordered]@{}
            for ($c = 1; $c -le $nc; $c++) { $o[$names[$c-1]] = $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @($c)) }
            $out += [pscustomobject]$o
        }
        $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null)
        return $out
    } catch { return @() }
}
function Expand-Pkg($file, $tipo, $dest) {
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    if ($tipo -eq 'MSI') {
        if ($T.lessmsi) {
            & $T.lessmsi x $file.FullName ($dest.TrimEnd('\') + '\') | Out-Null
            if ((Get-ChildItem -LiteralPath $dest -Recurse -File -ErrorAction Ignore | Select-Object -First 1)) { return "extraído (lessmsi)" }
        }
        $p = Start-Process msiexec.exe -ArgumentList @('/a', "`"$($file.FullName)`"", '/qn', "TARGETDIR=`"$dest`"") -Wait -PassThru -WindowStyle Hidden
        if ($p.ExitCode -eq 0) { return "extraído (msiexec /a)" } else { return "fallo msiexec /a ($($p.ExitCode))" }
    }
    if ($tipo -eq 'INNO') {
        if (-not $T.innoextract) { return "NO ABIERTO: falta innoextract" }
        & $T.innoextract -s -d $dest $file.FullName | Out-Null
        if ($LASTEXITCODE -eq 0) { return "extraído (innoextract)" } else { return "fallo innoextract ($LASTEXITCODE)" }
    }
    if ($tipo -eq 'INSTALLSHIELD')      { return "NO ABIERTO: InstallShield (probar 'setup.exe /a', unshield en Linux, o Footprint)" }
    if ($tipo -eq 'WIX-BURN')           { return "NO ABIERTO: WiX Burn (dark.exe -x o Footprint)" }
    if ($tipo -eq 'ADVANCED-INSTALLER') { return "NO ABIERTO: Advanced Installer (setup.exe /extract o Footprint)" }
    if ($tipo -eq 'JAR')                { return "no abierto (JAR: lo cubre Trivy)" }
    if (-not $T.sevenzip) { return "NO ABIERTO: falta 7-Zip" }
    if ($tipo -eq 'EXE') {
        $o = & $T.sevenzip l -pnopass $file.FullName 2>$null
        $t = @($o | Select-String '^Type = (.+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value.Trim() })
        if (-not ($t | Where-Object { $_ -ne 'PE' })) { Remove-Item $dest -Force -ErrorAction Ignore; return "no es contenedor" }
    }
    & $T.sevenzip x -y -bso0 -bse0 -bsp0 -pnopass "-o$dest" $file.FullName | Out-Null
    if ($LASTEXITCODE -le 1) { return "extraído (7z)" }
    if ($tipo -eq 'CAB' -and (Get-Magic $file.FullName) -eq '49536328') { return "NO ABIERTO: CAB de InstallShield (unshield en Linux o Footprint)" }
    return "fallo 7z ($LASTEXITCODE)"
}

# ---------------------------------------------------------------------
Section "1. Entrega y cadena de custodia"
$tgtFiles = @(Get-ChildItem -LiteralPath $Target -Recurse -File -Force)
$manif = foreach ($f in $tgtFiles) { [pscustomobject]@{ Ruta=$f.FullName.Substring($Target.Length).TrimStart('\'); Bytes=$f.Length; SHA256=(Get-H $f.FullName) } }
[void](Save-Csv $manif "manifiesto_sha256.csv")
$tamMB = [math]::Round((($tgtFiles | Measure-Object Length -Sum).Sum) / 1MB, 1)
$mainInst = $tgtFiles | Where-Object { $_.Name -match '^(setup|install|autorun)\.exe$' -or $_.Extension -eq '.msi' } | Sort-Object { $_.FullName.Split('\').Count }, Length | Select-Object -First 1
Add-F 'INFO' "La entrega tiene $($tgtFiles.Count) ficheros ($tamMB MB). Hash SHA256 de todos en raw\manifiesto_sha256.csv." "Comparar el SHA256 del instalador/ZIP con el que publique el proveedor por un canal oficial (no VirusTotal)." $(if ($mainInst) { "Instalador principal probable: $(Rel $mainInst.FullName) SHA256 $(Get-H $mainInst.FullName)" })
if ($T.hashmyfiles) {
    & $T.hashmyfiles /folder $Target /scomma (Join-Path $RawDir "hashmyfiles.csv") | Out-Null
    Add-F 'INFO' "HashMyFiles: hashes MD5/SHA1/CRC32 adicionales en raw\hashmyfiles.csv." $null $null
}
$ads = @()
if ($T.streams) {
    $prev = [Console]::OutputEncoding
    try { [Console]::OutputEncoding = [Text.Encoding]::Unicode; $sr = & $T.streams -accepteula -nobanner -s $Target 2>$null } finally { [Console]::OutputEncoding = $prev }
    $cur = $null
    foreach ($l in ($sr | ForEach-Object { $_ -replace "`0", '' })) {
        if ($l -match '^\S.*:\s*$') { $cur = $l.TrimEnd(':').Trim() }
        elseif ($l -match '^\s+:([^:]+):\$DATA\s+(\d+)') { $ads += [pscustomobject]@{ Fichero=$cur; Stream=$Matches[1]; Bytes=[int64]$Matches[2] } }
    }
} else {
    foreach ($f in $tgtFiles) { Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction Ignore | Where-Object { $_.Stream -ne ':$DATA' } |
        ForEach-Object { $ads += [pscustomobject]@{ Fichero=$f.FullName; Stream=$_.Stream; Bytes=$_.Length } } }
}
[void](Save-Csv $ads "ads.csv")
$motw = @($ads | Where-Object { $_.Stream -eq 'Zone.Identifier' })
$adsRaros = @($ads | Where-Object { $_.Stream -notin 'Zone.Identifier','SmartScreen' })
if ($adsRaros.Count) { Add-F 'PRECAUCION' "$($adsRaros.Count) ficheros llevan datos ocultos en flujos alternativos (ADS), algo poco habitual en un instalador." "Revisar el contenido de esos flujos (Get-Content -Stream <nombre>) antes de instalar." (Short ($adsRaros | ForEach-Object { "$(Rel $_.Fichero):$($_.Stream)" })) }
if ($motw.Count) {
    $url = ""; try { $url = ((Get-Content -LiteralPath $motw[0].Fichero -Stream Zone.Identifier -ErrorAction Ignore) | Where-Object { $_ -match '^(HostUrl|ReferrerUrl)=' }) -join ' ' } catch {}
    Add-F 'INFO' "$($motw.Count) ficheros tienen la marca 'descargado de internet' (Mark of the Web)." $null $url
}

# ---------------------------------------------------------------------
Section "2. Instaladores y paquetes"
$pkgRows = New-Object System.Collections.Generic.List[object]
$msiList = New-Object System.Collections.Generic.List[object]
$pkgSeen = @{}
$queue = $tgtFiles
for ($depth = 1; $depth -le 3; $depth++) {
    $next = @(); $i = 0
    foreach ($f in $queue) {
        $tipo = Get-PkgType $f; if (-not $tipo) { continue }
        $ph = Get-H $f.FullName; if ($pkgSeen.ContainsKey($ph)) { continue }; $pkgSeen[$ph] = 1
        $i++
        if ($tipo -eq 'MSI') { $msiList.Add($f) }
        $estado = "no abierto (-NoExtract)"
        if (-not $NoExtract) {
            $dest = Join-Path $ExtDir ("{0}_{1:D3}_{2}" -f $depth, $i, ($f.BaseName -replace '[^\w\.-]','_'))
            if ($dest.Length -gt 180) { $dest = Join-Path $ExtDir ("{0}_{1:D3}" -f $depth, $i) }
            $estado = Expand-Pkg $f $tipo $dest
            $ExtSrc[$dest] = $f.FullName
            if ($estado -like 'extraído*' -and (Test-Path $dest)) { $next += @(Get-ChildItem -LiteralPath $dest -Recurse -File -Force) }
        }
        $pkgRows.Add([pscustomobject]@{ Nivel=$depth; Tipo=$tipo; MB=[math]::Round($f.Length/1MB,1); Estado=$estado; Ruta=$f.FullName })
    }
    if ($NoExtract -or $next.Count -eq 0) { break }
    $queue = $next
}
[void](Save-Csv $pkgRows "paquetes.csv")
$abiertos = @($pkgRows | Where-Object { $_.Estado -like 'extraído*' })
$cerrados = @($pkgRows | Where-Object { $_.Tipo -ne 'JAR' -and ($_.Estado -like 'NO ABIERTO*' -or $_.Estado -like 'fallo*' -or $_.Estado -like 'no abierto (-NoExtract)') })
$cerradosImp = @($cerrados | Where-Object { $_.Ruta -notmatch '\\(MSSQL|SQL\d{4}|SSMS|vcredist|VC_redist|DotNet|NDP\d|dotnetfx)' })
Add-F 'INFO' "Se han encontrado $($pkgRows.Count) instaladores/paquetes; $($abiertos.Count) abiertos para analizar su contenido." $null (Short ($pkgRows | Group-Object Tipo | ForEach-Object { "$($_.Name): $($_.Count)" }) 12)
if ($cerradosImp.Count) {
    Add-F 'PRECAUCION' "$($cerradosImp.Count) paquetes del fabricante NO se han podido abrir: el análisis estático no cubre lo que hay dentro." "Instalar la herramienta que falte (7-Zip, innoextract) o analizarlos tras instalar con -Mode Footprint." (Short ($cerradosImp | ForEach-Object { "$(Rel $_.Ruta) [$($_.Estado)]" }) 6)
}
if ($cerrados.Count -gt $cerradosImp.Count) { Add-F 'INFO' "Otros $($cerrados.Count - $cerradosImp.Count) paquetes sin abrir son redistribuibles de Microsoft (SQL, .NET, VC++): se valoran por versión." $null $null }
if (@($pkgRows | Where-Object { $_.Estado -eq 'extraído (msiexec /a)' }).Count) { Add-F 'INFO' "Algunos MSI se han abierto con 'msiexec /a' (instalación administrativa), que puede ejecutar acciones del MSI. Con lessmsi no se ejecuta nada." "Instalar lessmsi para futuros análisis." $null }

# Tablas MSI (nativo, COM de Windows Installer)
$svcMsi = @(); $caMsi = @(); $propMsi = @()
foreach ($m in $msiList) {
    foreach ($r in (Get-MsiTable $m.FullName 'ServiceInstall')) { $svcMsi += [pscustomobject]@{ MSI=$m.Name; Nombre=$r.DisplayName; Servicio=$r.Name; Inicio=$r.StartType; Cuenta=$r.StartName; Args=$r.Arguments } }
    foreach ($r in (Get-MsiTable $m.FullName 'CustomAction')) { $caMsi += [pscustomobject]@{ MSI=$m.Name; Accion=$r.Action; Tipo=[int]$r.Type; Origen=$r.Source; Destino=$r.Target } }
    foreach ($r in (Get-MsiTable $m.FullName 'Property')) { if ($r.Property -match '(?i)pass|pwd|secret|apikey|token' -and $r.Value -and $r.Value -notmatch '^\[.*\]$') { $propMsi += [pscustomobject]@{ MSI=$m.Name; Propiedad=$r.Property; Valor=$r.Value } } }
}
[void](Save-Csv $svcMsi "msi_servicios.csv"); [void](Save-Csv $caMsi "msi_customactions.csv"); [void](Save-Csv $propMsi "msi_propiedades_sensibles.csv")
$MsMsi = '(?i)^(SQL|MSODBC|MSOLEDB|SQLNCLI|SSMS|netfx|NDP|dotnet|vc_?red|vs_|windowsdesktop|aspnetcore|Microsoft)'
$svcMsiF = @($svcMsi | Where-Object { $_.MSI -notmatch $MsMsi } | Sort-Object Nombre, Servicio, Cuenta -Unique)
$caMsi = @($caMsi | Sort-Object MSI, Accion -Unique)
foreach ($s in $svcMsiF) {
    $ini = switch ([string]$s.Inicio) { '2' {'automático'} '3' {'manual'} '4' {'deshabilitado'} default { $s.Inicio } }
    $cta = $s.Cuenta; if (-not $cta -or $cta -match 'LocalSystem') { $cta = 'SYSTEM' }
    Add-F 'INFO' "El MSI $($s.MSI) instala el servicio '$($s.Nombre)' (inicio $ini) que correrá como $cta." $(if ($cta -eq 'SYSTEM') { "Comprobar en el Footprint que su carpeta no es modificable por usuarios." }) "$($s.Servicio) $($s.Args)"
}
$caRiesgo = @($caMsi | Where-Object { ($_.Tipo -band 0x3F) -in 2,5,6,18,21,22,34,37,38,50,53,54 -and $_.MSI -notmatch $MsMsi })
foreach ($g in ($caRiesgo | Group-Object MSI)) {
    $scr = @($g.Group | Where-Object { ($_.Tipo -band 0x3F) -in 5,6,21,22,37,38,53,54 })
    $sys = @($g.Group | Where-Object { ($_.Tipo -band 0x800) -and ($_.Tipo -band 0x400) })
    $txt = "El MSI $($g.Name) ejecuta $($g.Count) acciones personalizadas (programas o scripts) durante la instalación"
    if ($scr.Count) { $txt += ", $($scr.Count) de ellas en VBScript/JScript" }
    if ($sys.Count) { $txt += ", $($sys.Count) como SYSTEM" }
    Add-F $(if ($scr.Count) { 'PRECAUCION' } else { 'INFO' }) "$txt." $(if ($scr.Count) { "Revisar qué hacen esos scripts (raw\msi_customactions.csv) o vigilarlos en sandbox/Footprint." }) (Short ($g.Group | ForEach-Object { "$($_.Accion): $($_.Destino)" }) 4)
}
foreach ($p in $propMsi) { Add-F 'MALO' "El MSI $($p.MSI) trae un valor sensible por defecto en la propiedad $($p.Propiedad)." "Cambiar ese valor tras instalar y pedir al proveedor que no lo incluya en el paquete." "$($p.Propiedad)=$($p.Valor)" }

# ---------------------------------------------------------------------
$scopes = @([pscustomobject]@{ Path=$Target; Origen='Entrega' })
if (Test-Path $ExtDir) { $scopes += [pscustomobject]@{ Path=(Resolve-Path $ExtDir).Path; Origen='Extraído' } }
$allFiles = New-Object System.Collections.Generic.List[object]
foreach ($sc in $scopes) {
    $list = $tgtFiles; if ($sc.Origen -ne 'Entrega') { $list = @(Get-ChildItem -LiteralPath $sc.Path -Recurse -File -Force) }
    foreach ($f in $list) { $allFiles.Add([pscustomobject]@{ F=$f; Origen=$sc.Origen }) }
}

Section "3. Binarios: firma digital y protecciones"
Write-Host "  (inventariando binarios, puede tardar...)" -ForegroundColor DarkGray
$PeExt = '.exe','.dll','.sys','.ocx','.cpl','.scr','.drv','.ax','.efi','.com','.mui','.tlb','.olb','.acm','.tsp','.pyd','.node','.winmd','.msstyles','.rll','.ds','.vxd','.ime','.flt','.sfx'
$Terceros = 'Serilog|Newtonsoft|Swashbuckle|ZZZ Projects|Stefan Prodan|Trolltech|Qt Company|Perforce|Sysinternals|Realtek|Intel|Dell|eMPIA|ASIX|SafeNet|Thales|Rainbow|Flexera|Macrovision|InstallShield|Sony|Belkin|Prolific|Hipp, Wyrick|SQLite|Mistachkin|Oracle|Java|Python|Adobe|Igor Pavlov|NVIDIA|AMD|Logitech|Silicon Lab|FTDI|Wibu|Progress Software|Magnitude|Wiesemann'
$n = 0
$peData = @(foreach ($x in $allFiles) {
    $f = $x.F
    if (-not (Test-MZ $f.FullName)) { continue }
    $n++; if ($n % 200 -eq 0) { Write-Host -NoNewline "." }
    $vi = $f.VersionInfo
    $num = ""; if ($vi -and ($vi.FileMajorPart -or $vi.FileMinorPart -or $vi.FileBuildPart -or $vi.FilePrivatePart)) { $num = "{0}.{1}.{2}.{3}" -f $vi.FileMajorPart,$vi.FileMinorPart,$vi.FileBuildPart,$vi.FilePrivatePart }
    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Ignore
    $signer = ""; if ($sig -and $sig.SignerCertificate) { $signer = $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }
    $pi = Get-PeInfo $f.FullName
    $comp = ([string]$vi.CompanyName).Trim()
    $clase = 'Fabricante'
    if ("$comp|$signer|$($vi.ProductName)" -match 'Microsoft|^\.NET|\.NET Foundation') { $clase = 'Microsoft' }
    elseif ("$comp|$signer" -match $Terceros) { $clase = 'Tercero' }
    [pscustomobject]@{
        Origen=$x.Origen; Clase=$clase; Nombre=$f.Name; Version=$num; FileVersion=([string]$vi.FileVersion).Trim(); ProductVersion=([string]$vi.ProductVersion).Trim()
        Producto=([string]$vi.ProductName).Trim(); Company=$comp; OriginalFilename=([string]$vi.OriginalFilename).Trim()
        Firma=[string]$sig.Status; Firmante=$signer
        Arch=$pi.Arch; Compilado=$(if ($pi -and $pi.Fecha) { $pi.Fecha.ToString('yyyy-MM-dd') } else { '' }); ASLR=$pi.ASLR; DEP=$pi.DEP; CFG=$pi.CFG; DotNet=$pi.DotNet; EsDll=$pi.EsDll; Packer=$pi.Packer; Dlls=$pi.Dlls
        ExtNoPE=$(if ($x.Origen -eq 'Entrega' -and $PeExt -notcontains $f.Extension.ToLower()) { 'SI' } else { '' }); Bytes=$f.Length; SHA256=(Get-H $f.FullName); Ruta=$f.FullName
    }
})
Write-Host ""
[void](Save-Csv $peData "binarios.csv")
foreach ($pp in $peData) { $PeByPath[$pp.Ruta] = $pp }
$nTotal = $peData.Count
$peData = @($peData | Group-Object SHA256, { $_.Nombre.ToLower() } | ForEach-Object { $_.Group | Sort-Object @{E={ $_.Ruta -match '(?i)(MSSQL|SQL\d{4}|SQLNCLI|SSMS|netfx|NDP\d|dotnetfx|vcredist|VC_redist|winsxs|PCUSOURCE|Microsoft SQL Server)' }}, @{E={ $_.Origen -ne 'Entrega' }} | Select-Object -First 1 })
$fab = @($peData | Where-Object Clase -eq 'Fabricante')
$vendor = ($fab | Where-Object { $_.Company } | Group-Object Company | Sort-Object Count -Descending | Select-Object -First 1).Name
if (-not $vendor) { $vendor = 'el fabricante' }
Add-F 'INFO' "$($peData.Count) binarios Windows distintos ($nTotal contando copias): $($fab.Count) propios del fabricante (principal: $vendor), $(@($peData | Where-Object Clase -eq 'Tercero').Count) de terceros y $(@($peData | Where-Object Clase -eq 'Microsoft').Count) de Microsoft." $null "Detalle en raw\binarios.csv"

$rotos = @($peData | Where-Object { $_.Firma -eq 'HashMismatch' })
if ($rotos.Count) { Add-F 'MALO' "$($rotos.Count) binarios tienen la firma ROTA: se han modificado después de firmarse." "No instalar hasta que el proveedor explique el motivo; comparar con su hash oficial." (Short ($rotos | ForEach-Object { Rel $_.Ruta })) }
$noConf = @($peData | Where-Object { $_.Firma -in 'NotTrusted','UnknownError' -and $_.Nombre -notmatch '\.(vxd|386)$' })
if ($noConf.Count) { Add-F 'PRECAUCION' "$($noConf.Count) binarios tienen una firma que Windows no puede validar (certificado no confiable o formato raro)." "Revisar el certificado de esos ficheros con sigcheck -i." (Short ($noConf | ForEach-Object { Rel $_.Ruta })) }
$fabNo = @($fab | Where-Object { $_.Firma -eq 'NotSigned' })
$fabSi = @($fab | Where-Object { $_.Firma -eq 'Valid' })
if ($fabNo.Count) {
    $exes = @($fabNo | Where-Object { -not $_.EsDll -and $_.Nombre -match '\.exe$' })
    $script:NF = @($fabNo | ForEach-Object Ruta); Add-F 'PRECAUCION' "$($fabNo.Count) binarios propios del fabricante NO están firmados ($($exes.Count) ejecutables). Sin firma no hay forma de saber si alguien los ha modificado." "Pedir al proveedor binarios firmados o, como mínimo, el hash oficial de cada versión." (Short ($exes + $fabNo | ForEach-Object { $_.Nombre }) 8)
}
if ($fabSi.Count) { Add-F 'BIEN' "$($fabSi.Count) binarios del fabricante tienen firma válida ($(Short ($fabSi | ForEach-Object { $_.Firmante }) 3))." $null $null }
$msBad = @($peData | Where-Object { $_.Clase -eq 'Microsoft' -and $_.Firma -ne 'Valid' -and $_.Nombre -notmatch '\.(tlb|olb|mui)$' })
$msOk  = @($peData | Where-Object { $_.Clase -eq 'Microsoft' -and $_.Firma -eq 'Valid' })
if ($msOk.Count) { Add-F 'BIEN' "$($msOk.Count) componentes de Microsoft con firma válida." $null $null }
if ($msBad.Count) { Add-F 'INFO' "$($msBad.Count) ficheros que dicen ser de Microsoft no tienen firma (suelen ser redistribuibles muy antiguos)." "Comprobar que no se instalan sobre los del sistema." (Short ($msBad | ForEach-Object { Rel $_.Ruta }) 4) }
$ren = @($peData | Where-Object { $_.ExtNoPE -eq 'SI' })
if ($ren.Count) { Add-F 'PRECAUCION' "$($ren.Count) ficheros son ejecutables de Windows aunque su extensión no lo parece." "Comprobar qué son; es una técnica para colar binarios." (Short ($ren | ForEach-Object { Rel $_.Ruta })) }

$fabExe = @($fab | Where-Object { $_.Nombre -match '\.(exe|dll)$' -and $_.Arch })
$sinProt = @($fabExe | Where-Object { -not $_.ASLR -or -not $_.DEP })
if ($fabExe.Count) {
    if ($sinProt.Count) { $script:NF = @($sinProt | ForEach-Object Ruta); Add-F 'PRECAUCION' "$($sinProt.Count) de $($fabExe.Count) binarios del fabricante no tienen ASLR o DEP (protecciones básicas que dificultan explotar fallos de memoria). Es una nota de hardening, no una vulnerabilidad." "Pedir al proveedor que compile con /DYNAMICBASE y /NXCOMPAT." (Short ($sinProt | ForEach-Object { $_.Nombre }) 6) }
    else { Add-F 'BIEN' "Todos los binarios del fabricante tienen ASLR y DEP activados." $null $null }
}
$pack = @($peData | Where-Object { $_.Packer })
if ($pack.Count) { $script:NF = @($pack | ForEach-Object Ruta); Add-F 'PRECAUCION' "$($pack.Count) binarios están empaquetados/ofuscados ($(Short ($pack | ForEach-Object { $_.Packer }) 3)): esconden su código y los antivirus los miran peor." "Normal en protectores de licencias; detonarlos en un sandbox antes de validar." (Short ($pack | ForEach-Object { Rel $_.Ruta })) }
$viejos = @($fabExe | Where-Object { $_.Compilado -and ([DateTime]$_.Compilado) -lt $Hoy.AddYears(-10) })
if ($viejos.Count) { $script:NF = @($viejos | ForEach-Object Ruta); Add-F 'PRECAUCION' "$($viejos.Count) binarios del fabricante se compilaron hace más de 10 años: probablemente no reciben mantenimiento de seguridad." "Preguntar al proveedor si esos módulos siguen soportados." (Short ($viejos | Sort-Object Compilado | ForEach-Object { "$($_.Nombre) ($($_.Compilado))" }) 6) }
$x86 = @($fabExe | Where-Object { $_.Arch -eq 'x86' -and -not $_.DotNet })
if ($fabExe.Count -and $x86.Count -eq $fabExe.Count) { Add-F 'INFO' "Todos los binarios nativos del fabricante son de 32 bits." $null $null }

# sigcheck (VirusTotal)
$sigRows = @()
if ($T.sigcheck -and -not $NoVT) {
    Write-Host "  (sigcheck + VirusTotal por hash...)" -ForegroundColor DarkGray
    foreach ($sc in $scopes) {
        $prev = [Console]::OutputEncoding
        try { [Console]::OutputEncoding = [Text.Encoding]::Unicode; $raw = & $T.sigcheck -accepteula -nobanner -a -h -c -e -s -v -vt $sc.Path 2>$null } finally { [Console]::OutputEncoding = $prev }
        $sigRows += @($raw | ForEach-Object { $_ -replace "`0", '' } | Where-Object { $_ -match '\S' } | ConvertFrom-Csv)
    }
    [void](Save-Csv $sigRows "sigcheck.csv")
}

Section "4. Drivers de kernel"
$lolDb = Get-LolDb
$drv = @($peData | Where-Object { $_.Nombre -match '\.sys$' } | ForEach-Object { $_ | Add-Member -NotePropertyName Lol -NotePropertyValue (Test-Lol $lolDb $_.SHA256 $_.Nombre) -PassThru -Force })
[void](Save-Csv ($drv | Select-Object Origen,Nombre,Version,Company,Firma,Firmante,Arch,Compilado,Lol,SHA256,Ruta) "drivers.csv")
if (-not $drv.Count) { Add-F 'BIEN' "El software no incluye drivers de kernel." $null $null }
else {
    $hits = @($drv | Where-Object { $_.Lol -like 'EN LOLDRIVERS*' })
    $nom  = @($drv | Where-Object { $_.Lol -like 'NOMBRE*' })
    if (-not $lolDb.Ok) { Add-F 'PRECAUCION' "No se ha podido cargar la base de loldrivers: los drivers no se han comprobado contra drivers vulnerables conocidos." "Copiar loldrivers.json a $env:USERPROFILE\.snitch\ y repetir." $null }
    foreach ($d in $hits) {
        $lst = $DrvCve[$d.Nombre.ToLower()]
        $lid = ''; $pos = $lolDb.Txt.IndexOf($d.SHA256.ToLower()); if ($pos -lt 0) { $pos = $lolDb.Txt.IndexOf($d.SHA256) }
        if ($pos -gt 0) { $ip = $lolDb.Txt.LastIndexOf('"Id"', $pos); if ($ip -ge 0 -and $lolDb.Txt.Substring($ip, 60) -match '"Id"\s*:\s*"([0-9a-f-]{36})"') { $lid = $Matches[1] } }
        if ($lst) { foreach ($c in $lst) { Add-Cve $c[0] $c[1] "Driver $($d.Nombre) ($($d.Company))" $d.Version "no instalar / versión corregida del fabricante" (Rel $d.Ruta) 'loldrivers' $null 'Driver vulnerable conocido (BYOVD)' $d.Ruta } }
        else { $u = $null; if ($lid) { $u = "https://www.loldrivers.io/drivers/$lid/" }; Add-Cve 'BYOVD (sin CVE)' 'HIGH' "Driver $($d.Nombre) ($($d.Company))" $d.Version '' (Rel $d.Ruta) 'loldrivers' $u 'Listado en loldrivers sin CVE asignada' $d.Ruta }
    }
    if (-not $lolDb.Ok) { }
    elseif ($hits.Count) { $script:NF = @($hits | ForEach-Object Ruta); Add-F 'MALO' "$($hits.Count) drivers son drivers VULNERABLES conocidos (loldrivers/BYOVD): sirven a un atacante para desactivar el EDR desde el kernel." "No instalar el paquete que trae estos drivers; si hace falta, pedir versión corregida y bloquear sus hashes en el EDR." (Short ($hits | ForEach-Object { Rel $_.Ruta })) }
    else { Add-F 'BIEN' "Ninguno de los $($drv.Count) drivers está en loldrivers (BD del $($lolDb.Fecha.ToString('yyyy-MM-dd')))." $null $null }
    if ($nom.Count) { Add-F 'PRECAUCION' "$($nom.Count) drivers se llaman igual que drivers vulnerables conocidos (hash distinto)." "Comprobar la versión exacta en loldrivers.io." (Short ($nom | ForEach-Object { $_.Nombre })) }
    $dNo = @($drv | Where-Object { $_.Firma -ne 'Valid' })
    if ($dNo.Count) { $script:NF = @($dNo | ForEach-Object Ruta); Add-F 'PRECAUCION' "$($dNo.Count) drivers no tienen firma válida: Windows de 64 bits no debería cargarlos (o son de 32 bits/heredados)." "Instalar solo los drivers del hardware que se vaya a usar; descartar el resto de la carpeta." (Short ($dNo | ForEach-Object { $_.Nombre }) 6) }
    $dOld = @($drv | Where-Object { $_.Compilado -and ([DateTime]$_.Compilado) -lt $Hoy.AddYears(-10) })
    if ($dOld.Count) { $script:NF = @($dOld | ForEach-Object Ruta); Add-F 'PRECAUCION' "$($dOld.Count) drivers tienen más de 10 años." "Descartarlos si el hardware no se usa; los drivers antiguos son la vía típica de BYOVD." (Short ($dOld | ForEach-Object { "$($_.Nombre) ($($_.Compilado))" }) 6) }
}

# ---------------------------------------------------------------------
Section "5. Componentes y obsolescencia"
function Add-EOL($nombre, $eolDate, $ficheros, $extra, $sev = 'MALO') {
    $d = [DateTime]$eolDate
    $ev = Short ($ficheros | ForEach-Object { (Get-Chain $_.Ruta).Logica }) 3
    $files = @($ficheros | ForEach-Object { $_.Ruta })
    if ((Get-Alcance $files) -eq $KSop) {
        if ($d -lt $Hoy) {
            $dirs = Short ($files | ForEach-Object { $l = (Get-Chain $_).Logica; $l.Substring(0, [Math]::Max(0, $l.LastIndexOf('/'))) }) 2
            $script:NF = $files; Add-F 'PRECAUCION' "$nombre está fuera de soporte desde $($d.ToString('dd/MM/yyyy')), pero solo aparece en herramientas de soporte o extras de la entrega.$extra" "No desplegar esa carpeta/paquete ($dirs): no hace falta para que funcione el software." $ev
        }
        return
    }
    $script:NF = $files
    if ($d -lt $Hoy) { Add-F $sev "$nombre está fuera de soporte desde $($d.ToString('dd/MM/yyyy')): ya no recibe parches de seguridad.$extra" "Pedir al proveedor una versión sobre un componente soportado; mientras, aislar el equipo y restringir su exposición de red." $ev }
    elseif ($d -lt $Hoy.AddMonths(12)) { $script:NF = $files; Add-F 'PRECAUCION' "$nombre deja de tener soporte el $($d.ToString('dd/MM/yyyy')).$extra" "Pedir al proveedor su plan de actualización." $ev }
}
$byName = { param($rx) @($peData | Where-Object { $_.Nombre -match $rx }) }
$VendorDlls = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($pp in ($peData | Where-Object { $_.Clase -eq 'Fabricante' -and $_.Dlls })) { if (-not (Test-Optional $pp.Ruta)) { foreach ($dl in ($pp.Dlls -split ';')) { if ($dl) { [void]$VendorDlls.Add($dl) } } } }
# .NET (runtime incluido por la app)
$clr = @(& $byName '^(coreclr\.dll|System\.Private\.CoreLib\.dll)$' | Where-Object { $_.Clase -ne 'Microsoft' -or $_.Ruta -notmatch '\\(Microsoft SQL Server|dotnet)\\' })
foreach ($g in ($clr | Group-Object { ($_.Version -split '\.')[0..1] -join '.' })) {
    $map = @{ '4.700'=@('.NET Core 3.x','2022-12-13'); '5.0'=@('.NET 5','2022-05-10'); '6.0'=@('.NET 6','2024-11-12'); '7.0'=@('.NET 7','2024-05-14'); '8.0'=@('.NET 8','2026-11-10'); '9.0'=@('.NET 9','2026-11-10'); '10.0'=@('.NET 10','2028-11-14') }
    $k = $g.Name; if ($k -like '4.700*') { $k = '4.700' }
    if ($map.ContainsKey($k)) {
        $apps = Short ($g.Group | ForEach-Object { Split-Path (Split-Path $_.Ruta) -Leaf }) 4
        Add-EOL "El runtime $($map[$k][0]) que lleva incluido la aplicación ($apps)" $map[$k][1] $g.Group " Al ir incluido en la app, Windows Update NO lo actualiza."
    }
}
# SQL Server
foreach ($s in (& $byName '^sqlservr\.exe$')) {
    $maj = [int](($s.ProductVersion -split '\.')[0])
    $sqlEol = @{ 10='2019-07-09'; 11='2022-07-12'; 12='2024-07-09'; 13='2026-07-14'; 14='2027-10-12'; 15='2030-01-08'; 16='2033-01-11' }
    $sqlNom = @{ 10='SQL Server 2008'; 11='SQL Server 2012'; 12='SQL Server 2014'; 13='SQL Server 2016'; 14='SQL Server 2017'; 15='SQL Server 2019'; 16='SQL Server 2022' }
    if ($sqlEol.ContainsKey($maj)) { Add-EOL "$($sqlNom[$maj]) ($($s.ProductVersion))" $sqlEol[$maj] @($s) "" }
}
$sqlV = @(& $byName '^sqlservr\.exe$' | ForEach-Object { $_.ProductVersion } | Select-Object -Unique)
$rtm = @($sqlV | Where-Object { $_ -match '^(15\.0\.2000|16\.0\.1000|14\.0\.1000)\.' })
if ($rtm.Count) { Add-F 'PRECAUCION' "El instalador de SQL Server trae la versión RTM ($($rtm -join ', ')), sin parches acumulados." "Tras instalar, aplicar la última actualización de seguridad (GDR/CU) y comprobarlo en el Footprint." $null }
# Librerías nativas con fin de vida conocido
$rules = @(
    @{ N='OpenSSL 1.0.x';      R='^(libeay32|ssleay32|libcrypto-1_0|libssl-1_0).*\.dll$'; V='';       D='2019-12-31' }
    @{ N='OpenSSL 1.1.1';      R='^(libcrypto|libssl)-1_1.*\.dll$';                     V='';       D='2023-09-11' }
    @{ N='OpenSSL 3.0';        R='^(libcrypto|libssl)-3.*\.dll$';                        V='^3\.0\.'; D='2026-09-07' }
    @{ N='OpenSSL 3.1';        R='^(libcrypto|libssl)-3.*\.dll$';                        V='^3\.1\.'; D='2025-03-14' }
    @{ N='OpenSSL 3.2';        R='^(libcrypto|libssl)-3.*\.dll$';                        V='^3\.2\.'; D='2025-11-23' }
    @{ N='OpenSSL 3.3';        R='^(libcrypto|libssl)-3.*\.dll$';                        V='^3\.3\.'; D='2026-04-09' }
    @{ N='OpenSSL 3.4';        R='^(libcrypto|libssl)-3.*\.dll$';                        V='^3\.4\.'; D='2026-10-22' }
    @{ N='Qt 4';               R='^Qt(Core|Gui|Network)4\.dll$';                         V='';       D='2015-12-31' }
    @{ N='Python 2';           R='^python2\d\.dll$';                                     V='';       D='2020-01-01' }
    @{ N='Python 3.7';         R='^python37\.dll$';                                      V='';       D='2023-06-27' }
    @{ N='Python 3.8';         R='^python38\.dll$';                                      V='';       D='2024-10-07' }
    @{ N='Python 3.9';         R='^python39\.dll$';                                      V='';       D='2025-10-31' }
    @{ N='Python 3.10';        R='^python310\.dll$';                                     V='';       D='2026-10-31' }
    @{ N='Adobe Flash';        R='^(flash\d*.*\.ocx|swflash\.ocx|NPSWF.*\.dll)$';        V='ADOBE';  D='2020-12-31' }
    @{ N='Visual C++ 2005';    R='^msvc[pr]80\.dll$';                                    V='';       D='2016-04-12' }
    @{ N='Visual C++ 2008';    R='^msvc[pr]90\.dll$';                                    V='';       D='2018-04-10' }
    @{ N='Visual C++ 2010';    R='^msvc[pr]100\.dll$';                                   V='';       D='2020-07-14' }
    @{ N='Visual C++ 2012';    R='^msvc[pr]110\.dll$';                                   V='';       D='2023-01-10' }
    @{ N='Visual C++ 2013';    R='^msvc[pr]120\.dll$';                                   V='';       D='2024-04-09' }
    @{ N='WinPcap';            R='^(wpcap|packet)\.dll$';                                V='^4\.';   D='2018-03-08' }
)
foreach ($r in $rules) {
    if ($r.V -eq 'ADOBE') { $hit = @(& $byName $r.R | Where-Object { "$($_.Company)|$($_.Producto)" -match '(?i)adobe|macromedia|shockwave' }) }
    else { $hit = @(& $byName $r.R | Where-Object { -not $r.V -or $_.Version -match $r.V -or $_.FileVersion -match $r.V }) }
    if ($hit.Count) {
        $inst = @($hit | Where-Object { $l = (Get-Chain $_.Ruta).Logica; $l -notmatch '/(Polybase|DTS|Extensibility|SSMS|Management Studio)/' -and $l -notmatch '(?i)(MSSQL|SQL\d{4}|SQLNCLI|SSMS|netfx|NDP\d|dotnetfx|vcredist|VC_redist|winsxs|PCUSOURCE|Microsoft SQL Server)' })
        if ($inst.Count -and $r.N -like 'Visual C++*') {
            $usados = @($inst | Where-Object { $VendorDlls.Contains($_.Nombre) })
            $resto  = @($inst | Where-Object { -not $VendorDlls.Contains($_.Nombre) })
            if ($usados.Count) { Add-EOL "$($r.N) ($($usados.Count) ficheros), cargado por binarios del fabricante" $r.D $usados "" 'MALO' }
            if ($resto.Count)  { Add-EOL "$($r.N) ($($resto.Count) ficheros, sin binario del fabricante que lo cargue)" $r.D $resto "" 'PRECAUCION' }
        }
        elseif ($inst.Count) { Add-EOL "$($r.N) ($($inst.Count) ficheros)" $r.D $inst "" 'MALO' }
        else { Add-F 'INFO' "$($r.N) aparece solo dentro de instaladores de Microsoft (SQL Server, .NET, redistribuibles) o en componentes opcionales que normalmente no se instalan." "Confirmar en el Footprint que no quedan instalados." (Short ($hit | ForEach-Object { Rel $_.Ruta }) 2) }
    }
}
$zlib = @(& $byName '^zlib(1|wapi)?\.dll$' | Where-Object { $_.Version -and [version]($_.Version) -lt [version]'1.2.13.0' })
if ($zlib.Count) { Add-F 'INFO' "zlib $(Short ($zlib | ForEach-Object { $_.Version }) 2) tiene CVEs conocidas (p.ej. CVE-2022-37434)." "Solo relevante si ese componente se instala y procesa datos externos." (Short ($zlib | ForEach-Object { Rel $_.Ruta }) 2) }
$jars = @($allFiles | Where-Object { $_.F.Name -match '^log4j' })
$l4s = @($jars | Where-Object { $_.F.Name -match '^log4j-core-2\.(\d|1[0-6])(\.\d+)*\.jar$' -or $_.F.Name -match '^log4j-core-2\.17\.0\.jar$' })
$l41 = @($jars | Where-Object { $_.F.Name -match '^log4j-1\.' })
foreach ($j in $l4s) { foreach ($c in @(@('CVE-2021-44228','CRITICAL'),@('CVE-2021-45046','CRITICAL'),@('CVE-2021-45105','MEDIUM'),@('CVE-2021-44832','MEDIUM'))) {
    Add-Cve $c[0] $c[1] 'Apache log4j-core' ($j.F.Name -replace '^log4j-core-|\.jar$','') '2.17.1' (Rel $j.F.FullName) 'regla SNITCH' $null '' $j.F.FullName } }
foreach ($j in $l41) { $nt = ''; if ($j.F.FullName -match '\\(DTS|Polybase)\\') { $nt = 'Solo en componente opcional de SQL Server' }
    foreach ($c in @(@('CVE-2019-17571','CRITICAL'),@('CVE-2022-23305','CRITICAL'),@('CVE-2022-23302','HIGH'),@('CVE-2022-23307','HIGH'),@('CVE-2021-4104','HIGH'))) {
    Add-Cve $c[0] $c[1] 'Apache log4j 1.x (sin soporte)' ($j.F.Name -replace '^log4j-|\.jar$','') 'migrar a log4j 2.17.1+ / reload4j' (Rel $j.F.FullName) 'regla SNITCH' $null $nt $j.F.FullName } }
if ($l4s.Count) { Add-F 'MALO' "Incluye log4j-core vulnerable a Log4Shell (CVE-2021-44228 y siguientes)." "Exigir log4j 2.17.1 o superior." (Short ($l4s | ForEach-Object { Rel $_.F.FullName })) }
if ($l41.Count) {
    $opt = @($l41 | Where-Object { $_.F.FullName -match '\\(DTS|Polybase)\\' })
    if ($opt.Count -eq $l41.Count) { Add-F 'INFO' "log4j 1.x (sin soporte desde 2015) aparece solo en componentes opcionales de SQL Server (DTS/PolyBase)." "Confirmar en el Footprint que no se instalan." (Short ($l41 | ForEach-Object { $_.F.Name }) 2) }
    else { Add-F 'PRECAUCION' "Incluye log4j 1.x, sin soporte desde 2015 y con CVEs sin parche (CVE-2019-17571, CVE-2021-4104, CVE-2022-23305...)." "Pedir al proveedor migrar a log4j 2.17.1+ o reload4j." (Short ($l41 | ForEach-Object { Rel $_.F.FullName })) }
}
# Paquetes heredados / doble uso / acceso remoto
$legacy = @($allFiles | Where-Object { $_.Origen -eq 'Entrega' -and $_.F.Name -match '(?i)(windowsxp|xp_|mdac_typ|dotnetfx\.exe|NetFx20|dxsetup\.exe|wmp11|PRO2K3XP)' })
if ($legacy.Count) { $script:NF = @($legacy | ForEach-Object { $_.F.FullName }); Add-F 'PRECAUCION' "La entrega incluye instaladores de la era Windows XP (.NET 2.0, MDAC, DirectX 9, WMP 11, drivers XP...)." "No instalarlos: en Windows 10/11 sobran y algunos rebajan la seguridad del equipo. Instalar solo lo necesario." (Short ($legacy | ForEach-Object { Rel $_.F.FullName }) 5) }
$sysi = @($peData | Where-Object { $_.Company -match 'Sysinternals' -or $_.Producto -match 'Sysinternals' })
if ($sysi.Count) { $script:NF = @($sysi | ForEach-Object Ruta); Add-F 'PRECAUCION' "La entrega incluye herramientas Sysinternals ($(Short ($sysi | ForEach-Object { $_.Nombre }) 4)). Son legítimas pero de doble uso (las usan también los atacantes)." "No desplegar esa carpeta en el equipo final." $null }
$remote = @($peData | Where-Object { "$($_.Nombre)|$($_.Producto)|$($_.Company)" -match '(?i)TeamViewer|AnyDesk|UltraVNC|TightVNC|RealVNC|winvnc|ScreenConnect|Radmin|LogMeIn|Ammyy|RustDesk|Splashtop|DameWare' })
if ($remote.Count) { $script:NF = @($remote | ForEach-Object Ruta); Add-F 'MALO' "Incluye software de ACCESO REMOTO ($(Short ($remote | ForEach-Object { $_.Producto } ) 3))." "Confirmar con el proveedor si es su vía de soporte; si se acepta, que pase por la VPN corporativa y con aprobación por sesión. Si no, no instalarlo." (Short ($remote | ForEach-Object { Rel $_.Ruta }) 3) }
$sentinel = @($peData | Where-Object { $_.Nombre -match '^(lservnt\.exe|hasplms\.exe|aksmon|CodeMeter\.exe)$' } | Sort-Object SHA256 -Unique)
foreach ($s in $sentinel) { $script:NF = @($s.Ruta); Add-F 'PRECAUCION' "Incluye un gestor de licencias que escucha por red ($($s.Nombre) $($s.Version) - $($s.Producto))." "Limitar su puerto en el firewall (Sentinel RMS: UDP/TCP 5093; HASP: 1947) a los equipos que comparten licencia." (Rel $s.Ruta) }
$swag = @($peData | Where-Object { $_.Nombre -match '^Swashbuckle\.AspNetCore\.SwaggerUI\.dll$' })
if ($swag.Count) { Add-F 'PRECAUCION' "Algún servicio web del fabricante incluye Swagger UI (documentación interactiva de la API)." "Comprobar tras instalar que /swagger no es accesible en producción." (Short ($swag | ForEach-Object { Split-Path (Split-Path $_.Ruta) -Leaf }) 3) }
$web = @($peData | Where-Object { $_.Nombre -match '^Microsoft\.AspNetCore\.Server\.Kestrel\.Core\.dll$' })
if ($web.Count) { Add-F 'INFO' "Incluye servicios web propios (ASP.NET Core/Kestrel) en: $(Short ($web | ForEach-Object { Split-Path (Split-Path $_.Ruta) -Leaf }) 4)." "En el Footprint, mirar en qué puerto escuchan y si usan HTTPS." $null }

# Trivy
if ($T.trivy -and -not $NoTrivy) {
    Write-Host "  (Trivy: CVEs de librerías y secretos...)" -ForegroundColor DarkGray
    $tj = Join-Path $RawDir "trivy.json"
    $targs = @('fs', '--scanners', 'vuln,secret', '--format', 'json', '--output', $tj, '--quiet')
    if ($TrivyOffline) { $targs += @('--skip-db-update', '--offline-scan') }
    foreach ($sc in $scopes) {
        $out = Join-Path $RawDir "trivy_$($sc.Origen).json"
        $targs[6] = $out
        & $T.trivy @targs $sc.Path 2>$null | Out-Null
    }
    $tv = @(); $tsec = @()
    foreach ($jf in (Get-ChildItem $RawDir -Filter 'trivy_*.json' -ErrorAction Ignore)) {
        $troot = $Target; if ($jf.Name -notmatch 'Entrega') { $troot = $ExtDir }
        $j = Read-JsonBig $jf.FullName
        foreach ($res in @(G $j 'Results')) {
            foreach ($v in @(G $res 'Vulnerabilities')) { if ($v) { $tl = [string](G $v 'Title'); if ($tl.Length -gt 140) { $tl = $tl.Substring(0,140) }; $tv += [pscustomobject]@{ Abs=(Join-Path $troot ([string](G $res 'Target'))); Target=(G $res 'Target'); Pkg=(G $v 'PkgName'); Ver=(G $v 'InstalledVersion'); Fix=(G $v 'FixedVersion'); Sev=(G $v 'Severity'); CVE=(G $v 'VulnerabilityID'); URL=(G $v 'PrimaryURL'); Titulo=$tl } } }
            foreach ($s in @(G $res 'Secrets')) { if ($s) { $tsec += [pscustomobject]@{ Target=(G $res 'Target'); Regla=(G $s 'RuleID'); Sev=(G $s 'Severity'); Titulo=(G $s 'Title') } } }
        }
    }
    $tv = @($tv | Sort-Object Target, Pkg, Ver, CVE -Unique); $tsec = @($tsec | Sort-Object Target, Regla -Unique)
    [void](Save-Csv $tv "trivy_vulns.csv"); [void](Save-Csv $tsec "trivy_secretos.csv")
    foreach ($v in $tv) { Add-Cve $v.CVE $v.Sev $v.Pkg $v.Ver $v.Fix $v.Target 'Trivy' $v.URL $v.Titulo $v.Abs }
    if (-not (Get-ChildItem $RawDir -Filter 'trivy_*.json' -ErrorAction Ignore)) { Add-F 'PRECAUCION' "Trivy no ha generado resultados (¿sin base de datos de vulnerabilidades o sin internet?)." "Ejecutar 'trivy fs --download-db-only' con internet una vez y repetir con -TrivyOffline." $null }
    elseif (-not $tv.Count) { Add-F 'BIEN' "Trivy no encuentra CVEs en las librerías que reconoce (.NET deps.json, Java, npm, Python)." $null $null }
    else {
        foreach ($g in ($tv | Group-Object Pkg, Ver | Sort-Object { -(@($_.Group | Where-Object Sev -eq 'CRITICAL').Count * 100 + @($_.Group | Where-Object Sev -eq 'HIGH').Count) } | Select-Object -First 15)) {
            $c = @($g.Group | Where-Object Sev -eq 'CRITICAL').Count; $hh = @($g.Group | Where-Object Sev -eq 'HIGH').Count
            if (($c + $hh) -eq 0) { continue }
            $p = $g.Group[0]; $fix = ($g.Group | Where-Object Fix | Select-Object -First 1).Fix
            $script:NF = @($g.Group | ForEach-Object Abs); Add-F $(if ($c) { 'MALO' } else { 'PRECAUCION' }) "La librería $($p.Pkg) $($p.Ver) tiene $($g.Count) vulnerabilidad$(if ($g.Count -ne 1) {'es'}) conocida$(if ($g.Count -ne 1) {'s'}) ($c crítica$(if ($c -ne 1) {'s'}), $hh alta$(if ($hh -ne 1) {'s'}))." $(if ($fix) { "Pedir al proveedor actualizarla (corregido en $fix)." } else { "Pedir al proveedor sustituirla o justificar que no es explotable." }) "$(Rel $p.Target) | $(Short ($g.Group | ForEach-Object { $_.CVE }) 4)"
        }
    }
    foreach ($s in $tsec) { Add-F $(if ($s.Sev -in 'CRITICAL','HIGH') { 'MALO' } else { 'PRECAUCION' }) "Trivy detecta un secreto: $($s.Titulo)." "Revisar el fichero y, si es real, pedir al proveedor que lo retire y rote la clave." (Rel $s.Target) }
} elseif (-not $NoTrivy) { Add-F 'INFO' "Trivy no está disponible: no se han buscado CVEs en librerías .NET/Java/npm/Python." "Instalar Trivy (github.com/aquasecurity/trivy) para cubrirlo." $null }

# ---------------------------------------------------------------------
Section "6. Scripts, configuración y credenciales"
$DumpExt = @('.bat','.cmd','.ps1','.psm1','.vbs','.vbe','.js','.jse','.wsf','.hta','.iss','.nsi','.inf','.ini','.cfg','.conf','.config','.sql','.reg','.properties')
$ScanExt = $DumpExt + @('.xml','.json','.yml','.yaml','.txt','.manifest','.env')
$reglas = @(
    @{ T='Credencial';   R='(?i)\b(pass(word|wd)?|pwd|sapwd|secret|api[_-]?key|access[_-]?key|token|client[_-]?secret|connectionstring)\b["'']?\s*[:=]\s*["'']?[^\s"'';<>]{3,}' }
    @{ T='Credencial';   R='(?i)(osql|sqlcmd|isql|bcp)(\.exe)?"?\s.*\s-P\s*\S+' }
    @{ T='Credencial';   R='(?i)\bWITH\s+PASSWORD\s*=\s*N?''[^'']+''' }
    @{ T='Credencial';   R='(?i)(user id|uid)\s*=\s*[^;]+;\s*(password|pwd)\s*=\s*[^;"]+' }
    @{ T='Credencial';   R='(?i)\bnet\s+user\s+\S+\s+\S+' }
    @{ T='Credencial';   R='-----BEGIN [A-Z ]*PRIVATE KEY-----' }
    @{ T='Credencial';   R='(?i)AutoAdminLogon|DefaultPassword' }
    @{ T='SQL';          R='(?i)SECURITYMODE\s*=\s*"?SQL|TCPENABLED\s*=\s*1|CHECK_POLICY\s*=\s*OFF|CHECK_EXPIRATION\s*=\s*OFF|xp_cmdshell|sp_addsrvrolemember|ALTER\s+SERVER\s+ROLE\s+sysadmin' }
    @{ T='Permisos';     R='(?i)\b(icacls|cacls|xcacls|takeown)\b.*(S-1-1-0|Everyone|Todos|S-1-5-11|S-1-5-32-545|\bUsers\b|Usuarios)' }
    @{ T='Firewall';     R='(?i)netsh\s+(adv)?firewall|New-NetFirewallRule|Set-NetFirewallProfile' }
    @{ T='SeguridadSO';  R='(?i)EnableLUA|ConsentPromptBehavior|bcdedit|testsigning|nointegritychecks|DisableAntiSpyware|DisableRealtimeMonitoring|Set-MpPreference|Add-MpPreference' }
    @{ T='Persistencia'; R='(?i)schtasks\s+/create|CurrentVersion\\Run|\bsc(\.exe)?\s+(create|config)\b|New-Service' }
    @{ T='Cuentas';      R='(?i)net\s+localgroup\s+(administrators|administradores)|Add-LocalGroupMember' }
    @{ T='Descarga';     R='(?i)(https?|ftp)://[^\s"''<>]+\.(exe|msi|ps1|dll|zip|bat)\b|Invoke-WebRequest|DownloadFile|bitsadmin|certutil\s+-urlcache' }
)
$sw = New-Object System.IO.StreamWriter((Join-Path $RawDir "scripts_dump.txt"), $false, (New-Object System.Text.UTF8Encoding($true)))
$hits = New-Object System.Collections.Generic.List[object]
foreach ($x in $allFiles) {
    $f = $x.F; $ext = $f.Extension.ToLower()
    if ($ScanExt -notcontains $ext -or $f.Length -gt 2MB) { continue }
    if ($f.Name -match '-Help\.xml$') { continue }
    try { $txt = [IO.File]::ReadAllText($f.FullName) } catch { continue }
    if (($DumpExt -contains $ext -or $f.Name -like 'appsettings*.json') -and $f.Length -le 512KB) { $sw.WriteLine(""); $sw.WriteLine("==================== $($f.FullName) ===================="); $sw.WriteLine($txt) }
    $ln = 0
    foreach ($line in ($txt -split "`r?`n")) {
        $ln++
        if ($line.Length -gt 2000 -or $line -match '<maml:|<command:|<dev:|publicKeyToken') { continue }
        foreach ($r in $reglas) { if ($line -match $r.R) { $t = $line.Trim(); if ($t.Length -gt 250) { $t = $t.Substring(0, 250) }
            $hits.Add([pscustomobject]@{ Tipo=$r.T; Fichero=$f.FullName; Linea=$ln; Texto=$t; Origen=$x.Origen }) } }
    }
}
$sw.Close()
[void](Save-Csv $hits "hallazgos_scripts.csv")
$hitsF = @($hits | Where-Object { $_.Fichero -notmatch '\\(Microsoft SQL Server|SQL\d{4}Ex_Setup\\(x64|x86|PCUSOURCE|redist)|SSMS)' })
$cred = @($hitsF | Where-Object Tipo -eq 'Credencial' | Sort-Object Texto -Unique)
if ($cred.Count) {
    $pw = @($cred | ForEach-Object { if ($_.Texto -match "(?i)(?:PASSWORD\s*=\s*N?'([^']+)'|-P\s*(\S+)|SAPWD=""?([^""\s]+))") { $Matches[1] + $Matches[2] + $Matches[3] } } | Where-Object { $_ -and $_ -notmatch '^(%[^%]*%?|\$\w+|\[.*\]|%\d)$' } | Select-Object -Unique)
    $frase = "Hay $($cred.Count) líneas con contraseñas o claves EN CLARO en los scripts/configuración del instalador"
    if ($pw.Count) { $frase += " (valores: $(Short $pw 4))" }
    if ($pw.Count -lt $cred.Count -and $pw.Count -gt 0) { $frase += ". Varias cuentas comparten la misma contraseña" }
    $script:NF = @($cred | ForEach-Object Fichero); Add-F 'MALO' "$frase. Si son valores de fábrica, serán iguales en todas las instalaciones del proveedor." "Cambiar todas esas contraseñas tras instalar (con el procedimiento del proveedor para no romper la aplicación) y comprobarlo con -Mode Footprint -SqlCreds." (Short ($cred | ForEach-Object { "$(Split-Path $_.Fichero -Leaf):$($_.Linea) $($_.Texto)" }) 6)
}
$sqlc = @($hitsF | Where-Object Tipo -eq 'SQL')
if ($sqlc | Where-Object { $_.Texto -match '(?i)SECURITYMODE\s*=\s*"?SQL' }) { Add-F 'PRECAUCION' "El instalador configura SQL Server con autenticación mixta (usuarios SQL además de Windows)." "Si es imprescindible, contraseñas fuertes y únicas; idealmente usar autenticación de Windows." $null }
if ($sqlc | Where-Object { $_.Texto -match '(?i)TCPENABLED\s*=\s*1' }) { Add-F 'PRECAUCION' "El instalador abre SQL Server a la red (TCP habilitado)." "Restringir el puerto 1433 en el firewall a los equipos de la aplicación." $null }
if ($sqlc | Where-Object { $_.Texto -match '(?i)CHECK_POLICY\s*=\s*OFF' }) { $script:NF = @($sqlc | Where-Object { $_.Texto -match 'CHECK_POLICY' } | ForEach-Object Fichero); Add-F 'MALO' "El instalador DESACTIVA la política de contraseñas de SQL Server (CHECK_POLICY = OFF): permite claves triviales y sin bloqueo por intentos." "Reactivar CHECK_POLICY tras cambiar las contraseñas." (Short ($sqlc | Where-Object { $_.Texto -match 'CHECK_POLICY' } | ForEach-Object { Split-Path $_.Fichero -Leaf })) }
if ($sqlc | Where-Object { $_.Texto -match '(?i)xp_cmdshell' }) { Add-F 'MALO' "Los scripts SQL usan/activan xp_cmdshell (ejecutar comandos del sistema desde SQL)." "Confirmar con el proveedor; si no es imprescindible, mantenerlo desactivado." $null }
$perm = @($hitsF | Where-Object Tipo -eq 'Permisos')
if ($perm.Count) { $script:NF = @($perm | ForEach-Object Fichero); Add-F 'PRECAUCION' "$($perm.Count) comandos cambian permisos de carpetas dando acceso a Everyone/Users." "Revisar que no den ESCRITURA a usuarios sobre carpetas con ejecutables." (Short ($perm | ForEach-Object { "$(Split-Path $_.Fichero -Leaf): $($_.Texto)" }) 2) }
$so = @($hitsF | Where-Object Tipo -eq 'SeguridadSO')
if ($so.Count) { $script:NF = @($so | ForEach-Object Fichero); Add-F 'MALO' "Los scripts tocan protecciones del sistema (UAC, Defender, firma de drivers...)." "No ejecutar esos pasos; pedir al proveedor alternativa que no rebaje la seguridad." (Short ($so | ForEach-Object { "$(Split-Path $_.Fichero -Leaf): $($_.Texto)" }) 3) }
$fw = @($hitsF | Where-Object Tipo -eq 'Firewall')
if ($fw.Count) { $script:NF = @($fw | ForEach-Object Fichero); Add-F 'PRECAUCION' "Los scripts modifican el firewall de Windows." "Revisar qué puertos abren y a quién." (Short ($fw | ForEach-Object { $_.Texto }) 3) }
$cu = @($hitsF | Where-Object Tipo -eq 'Cuentas')
if ($cu.Count) { $script:NF = @($cu | ForEach-Object Fichero); Add-F 'MALO' "Los scripts añaden cuentas al grupo de Administradores." "No permitirlo sin justificación del proveedor." (Short ($cu | ForEach-Object { $_.Texto }) 3) }
$de = @($hitsF | Where-Object Tipo -eq 'Descarga')
if ($de.Count) { $script:NF = @($de | ForEach-Object Fichero); Add-F 'PRECAUCION' "Los scripts descargan cosas de internet durante la instalación." "Comprobar origen y que se haga por HTTPS; en un equipo sin internet fallará." (Short ($de | ForEach-Object { $_.Texto }) 3) }
$pe2 = @($hitsF | Where-Object Tipo -eq 'Persistencia')
if ($pe2.Count) { Add-F 'INFO' "Los scripts crean servicios, tareas o arranques automáticos." $null (Short ($pe2 | ForEach-Object { "$(Split-Path $_.Fichero -Leaf): $($_.Texto)" }) 3) }
if (-not ($cred.Count + $sqlc.Count + $perm.Count + $so.Count + $cu.Count)) { Add-F 'BIEN' "No se han encontrado contraseñas en claro ni cambios peligrosos de configuración en los scripts." $null $null }
$cfg = @($allFiles | Where-Object { $_.F.Name -like 'appsettings*.json' })
if ($cfg.Count) { Add-F 'INFO' "Hay $($cfg.Count) ficheros appsettings*.json (configuración de servicios .NET): volcados en raw\scripts_dump.txt." "Revisar en ellos puertos (Kestrel/Urls), URLs externas, claves y si 'Swagger'/'Development' está activo en producción." (Short ($cfg | ForEach-Object { Rel $_.F.FullName }) 4) }

# Certificados
$CertExt = '.pfx','.p12','.pem','.key','.crt','.cer','.der','.p7b','.jks','.keystore'
$certs = @(foreach ($x in $allFiles) { $f = $x.F; if ($CertExt -notcontains $f.Extension.ToLower()) { continue }
    $priv = ''; if ($f.Extension.ToLower() -in '.pfx','.p12','.jks','.keystore') { $priv = 'CONTENEDOR' } elseif ($f.Length -lt 1MB) { try { if ([IO.File]::ReadAllText($f.FullName) -match 'PRIVATE KEY') { $priv = 'CLAVE' } } catch {} }
    [pscustomobject]@{ Fichero=$f.Name; Priv=$priv; Ruta=$f.FullName } })
[void](Save-Csv $certs "certificados.csv")
$cK = @($certs | Where-Object Priv -eq 'CLAVE'); $cC = @($certs | Where-Object Priv -eq 'CONTENEDOR')
if ($cK.Count) { $script:NF = @($cK | ForEach-Object Ruta); Add-F 'MALO' "La entrega incluye $($cK.Count) CLAVES PRIVADAS en claro: serán las mismas en todas las instalaciones del proveedor." "Pedir al proveedor que el certificado se genere en cada instalación." (Short ($cK | ForEach-Object { Rel $_.Ruta })) }
if ($cC.Count) { $script:NF = @($cC | ForEach-Object Ruta); Add-F 'PRECAUCION' "La entrega incluye $($cC.Count) almacenes de certificados (.pfx/.p12/.jks) que pueden llevar clave privada." "Comprobar si contienen clave privada y si es común a todos los clientes." (Short ($cC | ForEach-Object { Rel $_.Ruta })) }
$rootInst = @($peData | Where-Object { $_.Nombre -match '(?i)root.*cert|cert.*root|InstallCert' })
if ($rootInst.Count) { Add-F 'PRECAUCION' "El software trae una utilidad para instalar un certificado raíz en el equipo ($(Short ($rootInst | ForEach-Object { $_.Nombre }) 2))." "En el Footprint, ver qué CA se añade y preguntar al proveedor si es única por instalación." $null }

# ---------------------------------------------------------------------
Section "7. Red: a dónde habla el software"
if (-not $NoStrings) {
    Write-Host "  (buscando URLs e IPs en binarios del fabricante...)" -ForegroundColor DarkGray
    $latin = [Text.Encoding]::GetEncoding(28591); $uni = [Text.Encoding]::Unicode
    $reUrl = [regex]'(?i)\b(?:https?|ftp|wss?)://(?:[a-z0-9-]+\.)+[a-z]{2,24}(?::\d{1,5})?(?:/[^\s"''<>\x00-\x1f\x7f-\xff\\^`{|}]*)?'
    $reIp  = [regex]'(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])'
    $noise = [regex]'(?i)(microsoft\.com|windows\.com|windowsupdate|msdn|aka\.ms|w3\.org|xmlsoap|schemas\.|digicert|verisign|symantec|globalsign|sectigo|usertrust|comodo|entrust|thawte|godaddy|ocsp\.|crl\.|\.crl\b|\.crt\b|purl\.org|openxmlformats|ns\.adobe|apache\.org|gnu\.org|unicode\.org|ietf\.org|iana\.org|github\.com|facebook|twitter|instagram|soundcloud|fb\.me|swagger\.io|example\.(com|org)|newtonsoft|sqlite\.org|serilog|nuget\.org|dotnet|exslt\.org|iec\.ch|icu-project|mozilla\.org|xml\.org|openssl\.org)'
    $api = @{ 'inyección de código en otros procesos'='VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC'
              'captura de teclado'='GetAsyncKeyState|GetKeyboardState'
              'descarga de ficheros de internet'='URLDownloadToFile|InternetOpenUrl'
              'detección de depuradores'='IsDebuggerPresent|CheckRemoteDebuggerPresent' }
    $urls = @{}; $ips = @{}; $apiHits = @{}
    function NVer($v) { return ((@($v.Trim() -split '[.,]\s*') | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [string][int64]$_ }) -join '.') }
    $AllVers = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($x in $peData) { foreach ($v in @($x.Version, $x.FileVersion, $x.ProductVersion)) { foreach ($mv in [regex]::Matches([string]$v, '\d+(?:[.,]\s?\d+){1,3}')) { [void]$AllVers.Add((NVer $mv.Value)) } } }
    $verCtx = [regex]'(?i)(ver(sion)?|build|rev(ision)?|\bv|release|driverver)[\s:=._,-]*$|,\s*$'
    function Test-VerLike($ip, $text, $idx, $pe) {
        $n = NVer $ip; if ($AllVers.Contains($n)) { return $true }
        $mm = (($n -split '\.')[0..1]) -join '.'
        foreach ($v in @($pe.Version, $pe.FileVersion, $pe.ProductVersion)) { if ($v -and (NVer $v).StartsWith("$mm.")) { return $true } }
        $st = [Math]::Max(0, $idx - 32); $before = ($text.Substring($st, $idx - $st) -replace "`0", '').TrimEnd()
        return $verCtx.IsMatch($before)
    }
    foreach ($p in @($peData | Where-Object { $_.Clase -ne 'Microsoft' -and $_.Bytes -lt 64MB })) {
        try { $b = [IO.File]::ReadAllBytes($p.Ruta) } catch { continue }
        $t1 = $latin.GetString($b); $t2 = $uni.GetString($b)
        foreach ($t in @($t1, $t2)) {
            foreach ($m in $reUrl.Matches($t)) { $v = $m.Value.TrimEnd('.', ',', ')', ';', "'"); if ($noise.IsMatch($v)) { continue }; if (-not $urls[$v]) { $urls[$v] = @{} }; $urls[$v][$p.Nombre] = 1 }
            foreach ($m in $reIp.Matches($t)) { $v = $m.Value; if (Test-VerLike $v $t $m.Index $p) { continue }; if (-not $ips[$v]) { $ips[$v] = @{} }; $ips[$v][$p.Nombre] = 1 }
        }
        if ($p.Clase -eq 'Fabricante') { foreach ($k in $api.Keys) { if ($t1 -match $api[$k]) { if (-not $apiHits[$k]) { $apiHits[$k] = @() }; $apiHits[$k] += $p.Nombre } } }
    }
    function Test-IpPublic($ip) {
        if ($ip.Split('.') | Where-Object { $_.Length -gt 1 -and $_.StartsWith('0') }) { return $false }
        $o = $ip.Split('.') | ForEach-Object { [int]$_ }
        if ($o[1] -eq 0 -and $o[2] -eq 0) { return $false }
        if ($o[0] -lt 11 -or $o[0] -eq 127 -or $o[0] -ge 224) { return $false }
        if (($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) -or ($o[0] -eq 192 -and $o[1] -eq 168) -or ($o[0] -eq 169 -and $o[1] -eq 254) -or ($o[0] -eq 100 -and $o[1] -ge 64 -and $o[1] -le 127)) { return $false }
        if (($o[0] -eq 192 -and $o[1] -eq 0 -and $o[2] -eq 2) -or ($o[0] -eq 198 -and $o[1] -eq 51 -and $o[2] -eq 100) -or ($o[0] -eq 203 -and $o[1] -eq 0 -and $o[2] -eq 113)) { return $false }
        if ($o[2] -eq 0 -and $o[3] -eq 0) { return $false }
        return $true
    }
    function Test-IpPrivate($ip) { $o = $ip.Split('.') | ForEach-Object { [int]$_ }; return (($o[0] -eq 10 -and $o[1] -gt 0) -or ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) -or ($o[0] -eq 192 -and $o[1] -eq 168)) }
    $ipRows = foreach ($k in $ips.Keys) { [pscustomobject]@{ IP=$k; Publica=(Test-IpPublic $k); Privada=(Test-IpPrivate $k); Ficheros=(($ips[$k].Keys) -join ', ') } }
    $urlRows = foreach ($k in $urls.Keys) { [pscustomobject]@{ URL=$k; Ficheros=(($urls[$k].Keys) -join ', ') } }
    [void](Save-Csv $ipRows "red_ips.csv"); [void](Save-Csv $urlRows "red_urls.csv")
    $pub = @($ipRows | Where-Object Publica); $priv = @($ipRows | Where-Object Privada)
    if ($pub.Count) { Add-F 'PRECAUCION' "Hay $($pub.Count) IPs públicas escritas dentro de binarios del fabricante o terceros ($(Short ($pub | ForEach-Object { $_.IP }) 4))." "Comprobar en sandbox/Footprint si el software se conecta a ellas y bloquearlas si no es necesario." (Short ($pub | ForEach-Object { "$($_.IP) en $($_.Ficheros)" }) 4) }
    if ($priv.Count) { Add-F 'INFO' "Hay IPs internas fijas en binarios ($(Short ($priv | ForEach-Object { $_.IP }) 4)): restos de la red del fabricante o configuración por defecto." $null (Short ($priv | ForEach-Object { "$($_.IP) en $($_.Ficheros)" }) 3) }
    $http = @($urlRows | Where-Object { $_.URL -match '^(?i)http://' -and $_.URL -notmatch '(?i)localhost|127\.0\.0\.1|0\.0\.0\.0' })
    $cdn  = @($urlRows | Where-Object { $_.URL -match '(?i)cdnjs|code\.jquery|bootstrapcdn|jsdelivr|unpkg|googleapis\.com/ajax|cloudflare' })
    if ($cdn.Count) { Add-F 'PRECAUCION' "La interfaz web del fabricante carga librerías JavaScript desde internet ($(Short ($cdn | ForEach-Object { ([uri]$_.URL).Host }) 3)): en un equipo sin internet fallará y si el CDN se compromete se ejecuta código ajeno." "Pedir al proveedor que sirva esas librerías en local." (Short ($cdn | ForEach-Object { $_.URL }) 4) }
    if ($http.Count) { Add-F 'PRECAUCION' "Hay $($http.Count) direcciones http:// (sin cifrar) en binarios ($(Short ($http | ForEach-Object { ([uri]$_.URL).Host }) 4))." "Comprobar si se usan para algo real (actualizaciones, licencias, envío de datos) y exigir HTTPS." (Short ($http | ForEach-Object { $_.URL }) 4) }
    $otros = @($urlRows | Where-Object { $_.URL -notin $http.URL -and $_.URL -notin $cdn.URL })
    if ($otros.Count) { Add-F 'INFO' "Otros $($otros.Count) dominios en binarios: $(Short ($otros | ForEach-Object { ([uri]$_.URL).Host } | Select-Object -Unique) 8)." $null "raw\red_urls.csv" }
    foreach ($k in $apiHits.Keys) {
        $lvl = 'INFO'; if ($k -match 'inyección') { $lvl = 'PRECAUCION' }
        Add-F $lvl "Binarios del fabricante con funciones de $k ($(Short $apiHits[$k] 4))." $(if ($lvl -eq 'PRECAUCION') { "Normal en protectores de licencia/depuración; confirmar comportamiento en un sandbox." }) $null
    }
} else { Add-F 'INFO' "Búsqueda de URLs/IPs omitida (-NoStrings/-Quick)." $null $null }

# ---------------------------------------------------------------------
Section "8. Antivirus y reputación"
if ($T.clamscan -and -not $NoClam) {
    Write-Host "  (ClamAV escaneando, también dentro de ZIP/CAB/MSI/NSIS...)" -ForegroundColor DarkGray
    $clamOut = @()
    foreach ($sc in $scopes) { $clamOut += & $T.clamscan -r -i --stdout --max-filesize=2000M --max-scansize=4000M --alert-encrypted=no $sc.Path 2>&1 }
    $clamOut | Out-File (Join-Path $RawDir "clamav.txt") -Encoding utf8
    $found = @($clamOut | Where-Object { $_ -match ' FOUND$' })
    $scanned = ($clamOut | Where-Object { $_ -match '^Scanned files:\s*(\d+)' } | ForEach-Object { [int]($_ -replace '\D','') } | Measure-Object -Sum).Sum
    if ($clamOut -match 'No supported database files found|cli_loaddb') { Add-F 'PRECAUCION' "ClamAV no tiene base de firmas: el escaneo no se ha hecho." "Ejecutar freshclam (o copiar main.cvd/daily.cvd/bytecode.cvd a la carpeta database de ClamAV) y repetir." $null }
    elseif ($found.Count) {
        $reales = @(); $dudosos = @(); $conocidos = @()
        foreach ($l in ($found | Select-Object -Unique)) {
            if ($l -notmatch '^(.*): (\S+) FOUND$') { continue }
            $fp = $Matches[1]; $sig = $Matches[2]; $pe = $PeByPath[$fp]
            $hh = Get-H $fp; if ($KnownFp.ContainsKey($hh)) { $conocidos += [pscustomobject]@{ Ruta=$fp; Sig=$sig; Hash=$hh; Motivo=$KnownFp[$hh] }; continue }
            $ms = $pe -and ($pe.Clase -eq 'Microsoft' -or $pe.Company -match '(?i)microsoft')
            $gen = $sig -match '(?i)\.(Agent|Heur\w*|Generic|Gen|Packed|PUA|Malware)[.-]|Heuristics?\.'
            $o = [pscustomobject]@{ Ruta=$fp; Sig=$sig; PE=$pe }
            if ($gen -and ($ms -or ($pe -and $pe.Firma -eq 'Valid'))) { $dudosos += $o } else { $reales += $o }
        }
        if ($reales.Count) { $script:NF = @($reales | ForEach-Object Ruta); Add-F 'MALO' "ClamAV detecta $($reales.Count) ficheros como malware: $(Short ($reales | ForEach-Object Sig) 3)." "No instalar. Detonar esos ficheros en un sandbox y confirmar con el proveedor (puede ser un falso positivo de empaquetador)." (Short ($reales | ForEach-Object { (Get-Chain $_.Ruta).Logica }) 4) }
        foreach ($g in ($conocidos | Group-Object Hash)) {
            $x = $g.Group[0]; $copias = ''; if ($g.Count -gt 1) { $copias = " ($($g.Count) copias)" }
            $script:NF = @($g.Group | ForEach-Object Ruta)
            Add-F 'INFO' "ClamAV marca $(Split-Path $x.Ruta -Leaf)$copias con $($x.Sig), pero es un falso positivo conocido: $($x.Motivo)." $null "SHA256 $($x.Hash) | $(Short ($g.Group | ForEach-Object { (Get-Chain $_.Ruta).Logica }) 4) | raw\clamav.txt es la salida cruda de ClamAV y lo sigue listando"
        }
        if ($conocidos.Count -and -not $reales.Count -and -not $dudosos.Count) { Add-F 'BIEN' "Quitando los falsos positivos conocidos, ClamAV no detecta malware en $scanned ficheros." $null $null }
        foreach ($x in $dudosos) {
            $desc = $x.PE.Producto; if (-not $desc) { $desc = $x.PE.Company }; if ($x.PE.Compilado) { $desc += ", $($x.PE.Compilado)" }
            $script:NF = @($x.Ruta); Add-F 'PRECAUCION' "A CONFIRMAR: ClamAV marca $(Split-Path $x.Ruta -Leaf) ($desc) con una firma genérica ($($x.Sig)). Huele a falso positivo." "Consultar el SHA256 $($x.PE.SHA256) en VirusTotal; aunque salga limpio, si no hace falta para el software, no desplegarlo." (Get-Chain $x.Ruta).Logica
        }
    }
    else { Add-F 'BIEN' "ClamAV no detecta malware conocido en $scanned ficheros (incluido el contenido de paquetes). Ojo: no detectar no es garantía de limpio." $null $null }
} elseif (-not $NoClam) { Add-F 'INFO' "ClamAV no está disponible: sin escaneo antivirus local." "Instalar ClamAV (clamav.net) con su base de firmas." $null }
if ($sigRows.Count) {
    $vtCol = ($sigRows | Select-Object -First 1).PSObject.Properties.Name | Where-Object { $_ -match '^VT detection' } | Select-Object -First 1
    if ($vtCol) {
        $vtHit = @($sigRows | Where-Object { $_.$vtCol -match '^(\d+)\|' -and [int]$Matches[1] -gt 0 })
        $vtOk  = @($sigRows | Where-Object { $_.$vtCol -match '^0\|' })
        $vtUnk = @($sigRows | Where-Object { $_.$vtCol -match 'Unknown' })
        $vtErr = @($sigRows | Where-Object { $_.$vtCol -and $_.$vtCol -notmatch '^\d+\|\d+' -and $_.$vtCol -notmatch 'Unknown|n/a' })
        if ($vtErr.Count -gt ($sigRows.Count / 2)) { Add-F 'INFO' "VirusTotal no respondió (la VM probablemente no tiene salida a internet)." "Consultar los hashes de raw\manifiesto_sha256.csv desde un equipo con internet." $null }
        else {
            foreach ($v in $vtHit) { $nn = [int](($v.$vtCol -split '\|')[0]); Add-F $(if ($nn -ge 5) { 'MALO' } else { 'PRECAUCION' }) "VirusTotal: $(Split-Path $v.Path -Leaf) tiene $($v.$vtCol) detecciones." $(if ($nn -ge 5) { "No instalar hasta analizarlo en un sandbox." } else { "Pocas detecciones: probable falso positivo heurístico; confirmar en un sandbox." }) $v.Path }
            if (-not $vtHit.Count -and $vtOk.Count) { Add-F 'BIEN' "VirusTotal: $($vtOk.Count) binarios conocidos y sin detecciones." $null $null }
            if ($vtUnk.Count) { Add-F 'INFO' "$($vtUnk.Count) binarios no los conoce VirusTotal (normal en software médico poco distribuido)." $null $null }
        }
    }
} elseif ($NoVT) { Add-F 'INFO' "VirusTotal omitido (-NoVT/-Quick)." $null $null }
elseif (-not $T.sigcheck) { Add-F 'INFO' "sigcheck no está disponible: sin consulta a VirusTotal." "Añadir Sysinternals Suite a .\tools." $null }

# ---------------------------------------------------------------------
Section "9. Metadatos (exiftool) y revisión manual"
if ($T.exiftool) {
    $docs = @($allFiles | Where-Object { $_.F.Extension -match '^\.(msi|pdf|docx?|xlsx?|pptx?|chm|rtf)$' } | ForEach-Object { $_.F.FullName } | Select-Object -First 400)
    if ($docs.Count) {
        $argf = Join-Path $RawDir "exif_args.txt"; [IO.File]::WriteAllLines($argf, [string[]]$docs, (New-Object System.Text.UTF8Encoding($false)))
        $ej = & $T.exiftool -j -q -q -charset filename=utf8 -@ $argf 2>$null
        $ej | Out-File (Join-Path $RawDir "exiftool.json") -Encoding utf8
        $meta = @(); try { $meta = @(($ej -join "`n") | ConvertFrom-Json) } catch {}
        $aut = @($meta | ForEach-Object { $_.Author; $_.Creator; $_.LastModifiedBy } | Where-Object { $_ -and $_ -notmatch '^(Microsoft|Windows User|Usuario|Administrator|Admin)$' } | Select-Object -Unique)
        if ($aut.Count) { Add-F 'INFO' "Autores/herramientas en metadatos de MSI y documentos: $(Short $aut 6)." "Útil para atribuir la autoría del paquete; no es un riesgo." $null }
        $msiMeta = @($meta | Where-Object { $_.FileName -match '\.msi$' } | ForEach-Object { "$($_.FileName): $($_.Subject) $($_.Comments) [$($_.Author)]" })
        if ($msiMeta.Count) { Add-F 'INFO' "MSI incluidos: $(Short $msiMeta 5)" $null $null }
    }
} else { Add-F 'INFO' "exiftool no está disponible: sin revisión de metadatos de MSI/documentos." $null $null }
$manual = @($fabNo | Where-Object { $_.Nombre -match '\.exe$' } | Sort-Object Bytes -Descending | Select-Object -First 10)
if ($manual.Count) {
    $p = "Revisar a mano (pestudio o sandbox) los ejecutables propios sin firma más relevantes: $(Short ($manual | ForEach-Object { $_.Nombre }) 10)."
    if ($T.pestudio) { $p += " pestudio está instalado ($($T.pestudio)); su versión gratuita no tiene modo consola." }
    Add-F 'INFO' $p $null $null
}

# ---------------------------------------------------------------------
$cob = $null
if ($cerradosImp.Count) { $cob = "$($cerradosImp.Count) paquetes del fabricante sin abrir: el veredicto no cubre su contenido (ver Instaladores y paquetes)." }
Write-Report "Análisis estático de $(Split-Path $Target -Leaf)" $cob
Write-Host "  Siguiente: -Mode Baseline en la VM limpia -> instalar -> -Mode Footprint (con -SqlCreds si hay SQL)." -ForegroundColor DarkGray
