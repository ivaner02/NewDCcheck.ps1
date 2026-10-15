# ============================================================
# Registro (log) de actividad
# ============================================================
# Sin $PSScriptRoot (ejecución en memoria desde el lanzador) el log va a ProgramData, común a todos los administradores
$script:LogFolder = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'Logs' } else { Join-Path $env:ProgramData 'ConfigNuevoDC\Logs' }
$script:LogFile = Join-Path $script:LogFolder "ConfigNuevoDC_$(Get-Date -Format 'yyyyMMdd').log"
$script:LogWarningShown = $false

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Level,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Message
    )
    try {
        if (-not (Test-Path -Path $script:LogFolder)) {
            New-Item -Path $script:LogFolder -ItemType Directory -Force -ErrorAction Stop | Out-Null
        }
        $line = '{0} [{1,-6}] [{2}\{3}@{4} PID {5}] {6}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level,
            $env:USERDOMAIN, $env:USERNAME, $env:COMPUTERNAME, $PID, $Message
        Add-Content -Path $script:LogFile -Value $line -Encoding UTF8 -ErrorAction Stop
    }
    catch {
        if (-not $script:LogWarningShown) {
            $script:LogWarningShown = $true
            Write-Host "Aviso: no se puede escribir en el log '$script:LogFile': $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

# ============================================================
# Comprobaciones previas
# ============================================================
function Test-Prerequisites {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        Write-Host "ERROR: el módulo 'ActiveDirectory' no está disponible en este equipo." -ForegroundColor Red
        Write-Host "Instálalo con: Install-WindowsFeature RSAT-AD-PowerShell (en el DC) o vía RSAT en cliente." -ForegroundColor Red
        Write-Log ERROR "Comprobación previa fallida: el módulo ActiveDirectory no está disponible."
        return $false
    }
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo cargar el módulo 'ActiveDirectory': $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "Comprobación previa fallida: no se pudo cargar el módulo ActiveDirectory: $($_.Exception.Message)"
        return $false
    }
    Write-Log INFO "Módulo ActiveDirectory cargado."

    $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentIdentity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host "ERROR: este script debe ejecutarse en una consola elevada (Ejecutar como administrador)." -ForegroundColor Red
        Write-Log ERROR "Comprobación previa fallida: la consola no se está ejecutando como administrador."
        return $false
    }
    Write-Log INFO "Comprobaciones previas superadas (módulo AD disponible, consola elevada)."
    return $true
}

# ============================================================
# Resolución de grupos privilegiados por SID conocido
# ============================================================
function Get-PrivilegedGroupSet {
    param(
        [Parameter(Mandatory)]$Domain,
        [Parameter(Mandatory)][bool]$IsForestRoot
    )

    $sid = $Domain.DomainSID.Value
    $definitions = [ordered]@{
        'Domain Admins'               = "$sid-512"
        'Administrators'              = 'S-1-5-32-544'
        'Group Policy Creator Owners' = "$sid-520"
    }
    # Enterprise Admins y Schema Admins solo existen en el dominio raíz del bosque
    if ($IsForestRoot) {
        $definitions['Enterprise Admins'] = "$sid-519"
        $definitions['Schema Admins']     = "$sid-518"
    }

    $groups = [ordered]@{}
    foreach ($key in $definitions.Keys) {
        try {
            $groups[$key] = Get-ADGroup -Identity $definitions[$key] -Properties GroupScope -ErrorAction Stop
        }
        catch {
            Write-Host "Aviso: no se encontró el grupo '$key' (SID $($definitions[$key])): $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Log AVISO "No se encontró el grupo '$key' (SID $($definitions[$key])): $($_.Exception.Message)"
        }
    }
    return $groups
}

# ============================================================
# Utilidades comunes
# ============================================================
function Write-Status {
    param(
        [Parameter(Mandatory)][ValidateSet('OK', 'AVISO', 'FALLO', 'INFO')][string]$Status,
        [Parameter(Mandatory)][string]$Message,
        [int]$Indent = 2
    )
    $colors = @{ OK = 'Green'; AVISO = 'Yellow'; FALLO = 'Red'; INFO = 'DarkGray' }
    Write-Host ("{0}{1}: {2}" -f (' ' * $Indent), $Status, $Message) -ForegroundColor $colors[$Status]
    Write-Log -Level $Status -Message $Message
}

function Read-YesNo {
    param([Parameter(Mandatory)][string]$Prompt, [switch]$DefaultYes)
    if ($DefaultYes) {
        $answer = Read-Host "$Prompt (S/n)"
        return ([string]::IsNullOrWhiteSpace($answer) -or $answer -match '^[sS]')
    }
    return ((Read-Host "$Prompt (S/N)") -match '^[sS]')
}

# Máscara de una zona de búsqueda inversa. Las zonas in-addr.arpa van por octetos completos. 
function Read-ReverseZonePrefix {
    while ($true) {
        $answer = (Read-Host "    Máscara de la zona inversa: 24, 16 u 8 [Enter = 24, N = no crearla]").Trim().TrimStart('/')
        if ([string]::IsNullOrEmpty($answer)) { return 24 }
        if ($answer -match '^[nN]') { return $null }
        if ($answer -in '8', '16', '24') { return [int]$answer }
        Write-Host "    Valor no válido: las zonas inversas solo admiten /24, /16 u /8." -ForegroundColor Red
    }
}

# Muestra las OUs del dominio numeradas y devuelve el DN elegido (Enter = contenedor Users).
# Se excluye la OU Domain Controllers: no debe contener cuentas de usuario.
function Read-TargetOU {
    param([Parameter(Mandatory)]$Domain)
    try {
        $ous = @(Get-ADOrganizationalUnit -Filter * -Properties CanonicalName -ErrorAction Stop |
            Where-Object { $_.DistinguishedName -ne $Domain.DomainControllersContainer } |
            Sort-Object CanonicalName)
    }
    catch {
        Write-Host "ERROR: no se pudo obtener la lista de OUs: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo obtener la lista de OUs: $($_.Exception.Message)"
        return $null
    }

    Write-Host "Ubicación de la cuenta:"
    Write-Host "   0. Contenedor 'Users' (por defecto; no es una OU: no admite GPOs ni delegación)" -ForegroundColor DarkGray
    for ($i = 0; $i -lt $ous.Count; $i++) {
        # CanonicalName: dominio/OU/SubOU -> se quita el dominio para que sea más legible
        $path = $ous[$i].CanonicalName.Substring($ous[$i].CanonicalName.IndexOf('/') + 1)
        Write-Host ("  {0,2}. {1}" -f ($i + 1), $path)
    }
    if ($ous.Count -eq 0) {
        Write-Host "  (no hay OUs creadas en el dominio)" -ForegroundColor DarkGray
    }

    while ($true) {
        $answer = Read-Host "Número de la OU destino [Enter = 0]"
        if ([string]::IsNullOrWhiteSpace($answer) -or $answer.Trim() -eq '0') { return $Domain.UsersContainer }
        $number = 0
        if ([int]::TryParse($answer.Trim(), [ref]$number) -and $number -ge 1 -and $number -le $ous.Count) {
            return $ous[$number - 1].DistinguishedName
        }
        Write-Host "Valor no válido: escribe un número entre 0 y $($ous.Count)." -ForegroundColor Red
        Write-Log AVISO "OU destino: valor no válido '$answer'."
    }
}

function Get-RegistryValueOrNull {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
    try { return Get-ItemPropertyValue -Path $Path -Name $Name -ErrorAction Stop }
    catch { return $null }
}

# Nombre legible de un grupo a partir de su SID; si no se puede traducir, se devuelve el SID
function Get-GroupLabel {
    param([Parameter(Mandatory)][string]$Sid)
    try {
        return ([Security.Principal.SecurityIdentifier]$Sid).Translate([Security.Principal.NTAccount]).Value
    }
    catch {
        return $Sid
    }
}

# Los grupos que no se pueden leer se añaden a -Failures: así quien llama sabe que el resultado está incompleto
function Get-RecursiveUserDNs {
    param(
        [string[]]$GroupSids,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Failures
    )
    $set = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($groupSid in $GroupSids) {
        try {
            Get-ADGroupMember -Identity $groupSid -Recursive -ErrorAction Stop |
                Where-Object { $_.objectClass -eq 'user' } |
                ForEach-Object { [void]$set.Add($_.distinguishedName) }
        }
        catch {
            $groupLabel = Get-GroupLabel $groupSid
            $Failures.Add($groupLabel)
            Write-Log AVISO "No se pudieron leer los miembros del grupo '$groupLabel' ($groupSid): $($_.Exception.Message)"
        }
    }
    return , $set
}

# FQDN de este equipo. No se usa $env:COMPUTERNAME porque es el nombre NetBIOS, que se corta a 15 caracteres.
function Get-LocalFqdn {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    return "$($cs.DNSHostName).$($cs.Domain)"
}

# Desfase horario contra un servidor con w32tm /stripchart /dataonly (salida independiente del idioma)
function Get-NtpOffset {
    param([Parameter(Mandatory)][string]$Computer)
    $output = & w32tm /stripchart "/computer:$Computer" /samples:1 /dataonly 2>&1
    Write-Log INFO "Ejecutado: w32tm /stripchart /computer:$Computer /samples:1 /dataonly"
    $offset = $null
    foreach ($line in $output) {
        # Formato de muestra: "13:45:26, +00.0012345s"
        $m = [regex]::Match([string]$line, ',\s*([+-]?\d+[.,]\d+)s\s*$')
        if ($m.Success) {
            $parsed = 0.0
            if ([double]::TryParse(($m.Groups[1].Value -replace ',', '.'), [Globalization.NumberStyles]::Float,
                    [Globalization.CultureInfo]::InvariantCulture, [ref]$parsed)) {
                $offset = $parsed
            }
        }
    }
    Write-Log INFO "Desfase NTP contra '$Computer': $(if ($null -eq $offset) { "no medido ($([string]($output | Select-Object -Last 1)))" } else { "$offset s" })"
    return [PSCustomObject]@{
        Offset   = $offset
        LastLine = [string]($output | Select-Object -Last 1)
    }
}

# ============================================================
# Generación de contraseña aleatoria fuerte (RNG criptográfico)
# ============================================================
function New-StrongPassword {
    [CmdletBinding()]
    param(
        [int]$Length = 24
    )

    # Se excluyen caracteres ambiguos (I, l, O, 0, 1) para reducir errores de transcripción
    $upper   = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $lower   = 'abcdefghijkmnopqrstuvwxyz'
    $digits  = '23456789'
    $symbols = '!@#$%^&*()-_=+[]{}'
    $all     = $upper + $lower + $digits + $symbols

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

    function Get-RandomIndex([int]$max) {
        $bytes = New-Object byte[] 4
        $rng.GetBytes($bytes)
        return [BitConverter]::ToUInt32($bytes, 0) % $max
    }

    $chars = New-Object System.Collections.Generic.List[char]
    $chars.Add($upper[(Get-RandomIndex $upper.Length)])
    $chars.Add($lower[(Get-RandomIndex $lower.Length)])
    $chars.Add($digits[(Get-RandomIndex $digits.Length)])
    $chars.Add($symbols[(Get-RandomIndex $symbols.Length)])

    for ($i = $chars.Count; $i -lt $Length; $i++) {
        $chars.Add($all[(Get-RandomIndex $all.Length)])
    }

    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $j = Get-RandomIndex ($i + 1)
        $tmp = $chars[$i]
        $chars[$i] = $chars[$j]
        $chars[$j] = $tmp
    }

    $rng.Dispose()
    return -join $chars
}

# ============================================================
# Obtención de contraseña: aleatoria o manual
# ============================================================
function Get-NewUserPassword {
    Write-Host ""
    Write-Host "¿Cómo quieres definir la contraseña del nuevo usuario?"
    Write-Host " 1. Generar contraseña aleatoria fuerte (será mostrada en pantalla)"
    Write-Host " 2. Introducirla manualmente"
    $opt = Read-Host "Selecciona una opción"
    Write-Log INFO "Contraseña del nuevo usuario: opción seleccionada '$opt'."

    switch ($opt) {
        '1' {
            $plain  = New-StrongPassword -Length 24
            $secure = ConvertTo-SecureString $plain -AsPlainText -Force
            Write-Log ACCION "Contraseña aleatoria de 24 caracteres generada y mostrada en pantalla (su valor no se registra)."
            Write-Host ""
            Write-Host "Contraseña generada (guárdala ahora, no volverá a mostrarse):" -ForegroundColor Yellow
            Write-Host $plain -ForegroundColor Cyan
            Write-Host ""
            $null = Read-Host "Pulsa Enter cuando la hayas guardado para continuar"
            Write-Log INFO "El operador confirmó haber guardado la contraseña generada."
            return $secure
        }
        '2' {
            do {
                $secure1 = Read-Host "Introduce la contraseña" -AsSecureString
                $secure2 = Read-Host "Confirma la contraseña" -AsSecureString

                $bstr1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure1)
                $bstr2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure2)
                $plain1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr1)
                $plain2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr2)
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1)
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr2)

                $valid = $true
                if ($plain1 -ne $plain2) {
                    Write-Host "Las contraseñas no coinciden. Inténtalo de nuevo." -ForegroundColor Red
                    Write-Log AVISO "Contraseña manual: las dos contraseñas introducidas no coinciden."
                    $valid = $false
                }
                elseif ([string]::IsNullOrEmpty($plain1)) {
                    Write-Host "La contraseña no puede estar vacía. Inténtalo de nuevo." -ForegroundColor Red
                    Write-Log AVISO "Contraseña manual: se ha introducido una contraseña vacía."
                    $valid = $false
                }
                $plain1 = $null
                $plain2 = $null
            } while (-not $valid)
            Write-Log ACCION "Contraseña introducida manualmente y confirmada (su valor no se registra)."
            return $secure1
        }
        default {
            Write-Host "Opción no válida." -ForegroundColor Red
            Write-Log AVISO "Contraseña del nuevo usuario: opción no válida '$opt'."
            return Get-NewUserPassword
        }
    }
}

# ============================================================
# Tarea 1: validaciones de salud / replicación del DC
# ============================================================
function Test-DCHealth {
    [CmdletBinding()]
    param()

    $result = [PSCustomObject]@{
        Success  = $true
        Errors   = New-Object System.Collections.Generic.List[string]
        Warnings = New-Object System.Collections.Generic.List[string]
    }

    Write-Host ""
    Write-Host "=== Validaciones de salud y replicación del DC ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de las validaciones de salud y replicación del DC."

    foreach ($tool in @('dcdiag', 'repadmin', 'w32tm')) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            $result.Success = $false
            $result.Errors.Add("No se encontró el binario '$tool' en PATH. ¿Se ejecuta esto en un DC?")
            Write-Log ERROR "No se encontró el binario '$tool' en PATH."
        }
    }
    if (-not $result.Success) {
        Write-Host "ERROR: faltan herramientas base (dcdiag/repadmin/w32tm)." -ForegroundColor Red
        Write-Log ERROR "Validaciones de salud canceladas: faltan herramientas base (dcdiag/repadmin/w32tm)."
        return $result
    }

    # --- 1. dcdiag ------------------------------------------------------
    $blockingTests = @('Advertising', 'NetLogons', 'Services', 'SysVolCheck', 'MachineAccount', 'RidManager', 'FsmoCheck')
    $warningTests  = @('SystemLog', 'DFSREvent', 'KccEvent')

    Write-Host "`n[1/4] Ejecutando dcdiag..." -ForegroundColor DarkCyan
    foreach ($test in ($blockingTests + $warningTests)) {
        $isBlocking = $test -in $blockingTests
        $testLines = & dcdiag /q "/test:$test" 2>&1 | Where-Object { "$_" -match '\S' }

        if (-not $testLines) {
            Write-Host "  OK: $test" -ForegroundColor Green
            Write-Log OK "dcdiag: prueba '$test' superada."
            continue
        }

        if ($isBlocking) {
            $result.Success = $false
            $result.Errors.Add("dcdiag: la prueba '$test' ha fallado (ver detalle impreso arriba).")
            Write-Host "  FALLO: $test" -ForegroundColor Red
            $testLines | ForEach-Object { Write-Host "    $_" -ForegroundColor Red }
            Write-Log FALLO "dcdiag: la prueba '$test' ha fallado: $($testLines -join ' | ')"
        }
        else {
            $result.Warnings.Add("dcdiag: la prueba '$test' ha encontrado eventos de error/aviso recientes (no bloqueante).")
            Write-Host "  AVISO: $test (eventos recientes, no bloqueante)" -ForegroundColor Yellow
            $testLines | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow }
            Write-Log AVISO "dcdiag: la prueba '$test' tiene eventos recientes (no bloqueante): $($testLines -join ' | ')"
        }
    }

    # --- 2. Replicación (cmdlets nativos de AD) --------------------------
    Write-Host "`n[2/4] Comprobando replicación entrante de todos los DCs del dominio ..." -ForegroundColor DarkCyan
    $staleThreshold = (Get-Date).AddHours(-24)
    $dcs = @()
    try {
        $dcs = @(Get-ADDomainController -Filter * -ErrorAction Stop | Select-Object -ExpandProperty HostName)
        Write-Log INFO "DCs del dominio ($($dcs.Count)): $($dcs -join ', ')"
    }
    catch {
        $result.Success = $false
        $result.Errors.Add("No se pudo obtener la lista de DCs del dominio: $($_.Exception.Message)")
        Write-Host "  ERROR: no se pudo obtener la lista de DCs del dominio." -ForegroundColor Red
        Write-Log ERROR "No se pudo obtener la lista de DCs del dominio: $($_.Exception.Message)"
    }

    if ($dcs.Count -eq 1) {
        $result.Warnings.Add("El dominio tiene un único DC ($($dcs[0])): no hay replicación que validar ni redundancia.")
        Write-Host "  AVISO: solo hay un DC en el dominio; no hay replicación que validar." -ForegroundColor Yellow
        Write-Log AVISO "Solo hay un DC en el dominio ($($dcs[0])): no hay replicación que validar."
    }
    elseif ($dcs.Count -gt 1) {
        $replRows = New-Object System.Collections.Generic.List[object]
        $replFailures = 0
        foreach ($dc in $dcs) {
            try {
                $metadata = @(Get-ADReplicationPartnerMetadata -Target $dc -Partition * -ErrorAction Stop)
            }
            catch {
                $replFailures++
                $result.Success = $false
                $result.Errors.Add("No se pudo consultar la replicación de '$dc' (¿apagado o inaccesible?): $($_.Exception.Message)")
                Write-Host "  ERROR: no se pudo consultar '$dc': $($_.Exception.Message)" -ForegroundColor Red
                Write-Log ERROR "No se pudo consultar la replicación de '$dc': $($_.Exception.Message)"
                continue
            }

            if ($metadata.Count -eq 0) {
                $result.Warnings.Add("'$dc' no tiene partners de replicación entrantes.")
                Write-Log AVISO "'$dc' no tiene partners de replicación entrantes."
                continue
            }

            foreach ($p in $metadata) {
                $partnerName = ($p.Partner -split ',')[1] -replace '^CN=', ''
                $replRows.Add([PSCustomObject]@{
                    Destino   = $dc.Split('.')[0]
                    Origen    = $partnerName
                    Particion = $p.Partition
                    Fallos    = $p.ConsecutiveReplicationFailures
                    Resultado = $p.LastReplicationResult
                    UltimoOK  = $p.LastReplicationSuccess
                })

                if ($p.LastReplicationResult -ne 0 -or $p.ConsecutiveReplicationFailures -gt 0) {
                    $replFailures++
                    $result.Success = $false
                    $result.Errors.Add("Replicación fallida $partnerName -> $($dc.Split('.')[0]) ($($p.Partition)): código $($p.LastReplicationResult), $($p.ConsecutiveReplicationFailures) fallos consecutivos, último éxito $($p.LastReplicationSuccess).")
                    Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                }
                elseif ($null -eq $p.LastReplicationSuccess -or $p.LastReplicationSuccess -lt $staleThreshold) {
                    $result.Warnings.Add("Sin replicación correcta en las últimas 24 h: $partnerName -> $($dc.Split('.')[0]) ($($p.Partition)), último éxito: $($p.LastReplicationSuccess).")
                    Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
                }
            }
        }

        if ($replRows.Count -gt 0) {
            $replRows | Format-Table -AutoSize | Out-String -Width 250 | Write-Host
        }
        if ($replFailures -gt 0) {
            Write-Host "  FALLOS DE REPLICACIÓN DETECTADOS: $replFailures (ver resumen final)." -ForegroundColor Red
            Write-Log FALLO "Se han detectado $replFailures fallo(s) de replicación."
        }
        else {
            Write-Host "  OK: sin fallos de replicación en $($dcs.Count) DCs." -ForegroundColor Green
            Write-Log OK "Sin fallos de replicación en $($dcs.Count) DCs."
        }

        Write-Host "  repadmin /replsummary (informativo):" -ForegroundColor DarkGray
        & repadmin /replsummary 2>&1 | Where-Object { "$_" -match '\S' } | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
        Write-Log INFO "Ejecutado: repadmin /replsummary (informativo)."
    }

    # --- 3. Sincronización horaria --------------------------------------
    Write-Host "`n[3/4] Comprobando sincronización horaria (w32tm) ..." -ForegroundColor DarkCyan
    $pdc = $null
    $localFqdn = $null
    try {
        $pdc = (Get-ADDomain -ErrorAction Stop).PDCEmulator
        $localFqdn = Get-LocalFqdn
    }
    catch { }
    Write-Log INFO "Emulador PDC del dominio: $(if ($pdc) { $pdc } else { 'no determinado' }) | este equipo: $(if ($localFqdn) { $localFqdn } else { 'no determinado' })"

    if (-not $pdc -or -not $localFqdn) {
        $result.Warnings.Add("No se pudo determinar el emulador PDC o el nombre de este equipo para medir el desfase horario.")
        Write-Host "  AVISO: no se pudo determinar el emulador PDC o el nombre de este equipo." -ForegroundColor Yellow
        Write-Log AVISO "No se pudo determinar el emulador PDC o el nombre de este equipo para medir el desfase horario."
    }
    elseif ($pdc -eq $localFqdn) {
        $source = ([string](& w32tm /query /source 2>&1 | Select-Object -First 1)).Trim()
        # Reloj local o proveedor de Hyper-V: el PDC no tiene una referencia externa
        if ($source -match 'Local CMOS Clock|Free-running System Clock|VM IC Time') {
            $result.Warnings.Add("Este DC es el emulador PDC y no sincroniza con un NTP externo. Fuente horaria: '$source' (opción 6 del menú).")
            Write-Host "  AVISO: este DC es el emulador PDC. Fuente horaria: '$source' (debería ser un NTP externo fiable, opción 6 del menú)." -ForegroundColor Yellow
            Write-Log AVISO "Este DC es el emulador PDC y no sincroniza con un NTP externo. Fuente horaria: '$source'."
        }
        else {
            Write-Host "  OK: este DC es el emulador PDC y sincroniza con '$source'." -ForegroundColor Green
            Write-Log OK "Este DC es el emulador PDC y sincroniza con '$source'."
        }
    }
    else {
        $ntp = Get-NtpOffset -Computer $pdc
        $offsetSeconds = $ntp.Offset

        if ($null -eq $offsetSeconds) {
            $result.Warnings.Add("No se pudo medir el desfase horario contra el PDC ($pdc): $($ntp.LastLine)")
            Write-Host "  AVISO: no se pudo medir el desfase horario contra $pdc." -ForegroundColor Yellow
            Write-Log AVISO "No se pudo medir el desfase horario contra el PDC ($pdc): $($ntp.LastLine)"
        }
        elseif ([Math]::Abs($offsetSeconds) -gt 300) {
            $result.Success = $false
            $result.Errors.Add("Desfase horario de ${offsetSeconds}s respecto al PDC supera el umbral de tolerancia Kerberos (300s por defecto).")
            Write-Host "  ERROR: desfase de ${offsetSeconds}s respecto a $pdc (umbral Kerberos: 300s)." -ForegroundColor Red
            Write-Log FALLO "Desfase horario de ${offsetSeconds}s respecto a $pdc (umbral Kerberos: 300s)."
        }
        else {
            Write-Host "  OK: desfase horario ${offsetSeconds}s respecto a $pdc (dentro de tolerancia)." -ForegroundColor Green
            Write-Log OK "Desfase horario de ${offsetSeconds}s respecto a $pdc (dentro de tolerancia)."
        }
    }

    # --- 4. Estado de SYSVOL --------------------------------------------
    Write-Host "`n[4/4] Comprobando estado de replicación de SYSVOL ..." -ForegroundColor DarkCyan
    try {
        $sysvolReady = Get-ItemPropertyValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SysvolReady' -ErrorAction Stop
        if ($sysvolReady -ne 1) {
            $result.Success = $false
            $result.Errors.Add("SYSVOL no está marcado como listo (SysvolReady=$sysvolReady). El DC puede no estar sirviendo GPOs/scripts de logon.")
            Write-Host "  ERROR: SysvolReady = $sysvolReady (esperado: 1)." -ForegroundColor Red
            Write-Log FALLO "SYSVOL no está listo (SysvolReady=$sysvolReady)."
        }
        else {
            Write-Host "  OK: SYSVOL listo (SysvolReady=1)." -ForegroundColor Green
            Write-Log OK "SYSVOL listo (SysvolReady=1)."
        }
    }
    catch {
        $result.Warnings.Add("No se pudo leer SysvolReady: $($_.Exception.Message)")
        Write-Host "  AVISO: no se pudo leer el estado de SYSVOL." -ForegroundColor Yellow
        Write-Log AVISO "No se pudo leer SysvolReady: $($_.Exception.Message)"
    }

    # --- Informativo no bloqueante: FSMO y espacio en disco -------------
    Write-Host "`nInformación adicional (no bloqueante):" -ForegroundColor DarkCyan
    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
        Write-Host "  FSMO dominio -> PDC: $($domain.PDCEmulator) | RID: $($domain.RIDMaster) | Infra: $($domain.InfrastructureMaster)"
        Write-Host "  FSMO bosque  -> Schema: $($forest.SchemaMaster) | Naming: $($forest.DomainNamingMaster)"
        Write-Log INFO "FSMO -> PDC: $($domain.PDCEmulator) | RID: $($domain.RIDMaster) | Infra: $($domain.InfrastructureMaster) | Schema: $($forest.SchemaMaster) | Naming: $($forest.DomainNamingMaster)"
    }
    catch {
        $result.Warnings.Add("No se pudo consultar la ubicación de los roles FSMO: $($_.Exception.Message)")
        Write-Log AVISO "No se pudo consultar la ubicación de los roles FSMO: $($_.Exception.Message)"
    }

    try {
        $sysDrive = $env:SystemDrive.TrimEnd(':')
        $vol = Get-Volume -DriveLetter $sysDrive -ErrorAction Stop
        $freePct = [Math]::Round(($vol.SizeRemaining / $vol.Size) * 100, 1)
        Write-Host "  Espacio libre en unidad del sistema (${sysDrive}:): $freePct %"
        Write-Log INFO "Espacio libre en la unidad del sistema (${sysDrive}:): $freePct %"
        if ($freePct -lt 10) {
            $result.Warnings.Add("Menos del 10% de espacio libre en la unidad del sistema ($freePct%).")
            Write-Log AVISO "Menos del 10% de espacio libre en la unidad del sistema ($freePct%)."
        }
    }
    catch {
        $result.Warnings.Add("No se pudo comprobar el espacio en disco: $($_.Exception.Message)")
        Write-Log AVISO "No se pudo comprobar el espacio en disco: $($_.Exception.Message)"
    }

    # --- Resumen ----------------------------------------------------------
    Write-Host ""
    Write-Host "=== Resumen de validaciones ===" -ForegroundColor Cyan
    if ($result.Success) {
        Write-Host "Resultado: OK - sin fallos críticos." -ForegroundColor Green
        Write-Log OK "Validaciones de salud finalizadas: sin fallos críticos."
    }
    else {
        Write-Host "Resultado: FALLOS CRÍTICOS ENCONTRADOS" -ForegroundColor Red
        $result.Errors | ForEach-Object { Write-Host " - $_" -ForegroundColor Red }
        Write-Log FALLO "Validaciones de salud finalizadas con $($result.Errors.Count) fallo(s) crítico(s)."
    }
    if ($result.Warnings.Count -gt 0) {
        Write-Host "Avisos (no bloqueantes):" -ForegroundColor Yellow
        $result.Warnings | ForEach-Object { Write-Host " - $_" -ForegroundColor Yellow }
        Write-Log AVISO "Validaciones de salud finalizadas con $($result.Warnings.Count) aviso(s) no bloqueante(s)."
    }
    Write-Host ""

    return $result
}

# ============================================================
# Tarea 3: habilitar la Papelera de Reciclaje de Active Directory
# ============================================================
function Enable-ADRecycleBinTask {
    Write-Host ""
    Write-Host "=== Habilitar Papelera de Reciclaje de Active Directory ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la tarea: habilitar la Papelera de Reciclaje de AD."

    try {
        $forest = Get-ADForest -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo consultar el bosque: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar el bosque: $($_.Exception.Message)"
        return
    }

    if ([int]$forest.ForestMode -lt 4) {
        Write-Host "ERROR: el nivel funcional del bosque ($($forest.ForestMode)) no soporta la Papelera de Reciclaje." -ForegroundColor Red
        Write-Host "Se requiere Windows Server 2008 R2 o superior." -ForegroundColor Red
        Write-Log ERROR "El nivel funcional del bosque ($($forest.ForestMode)) no soporta la Papelera de Reciclaje."
        return
    }

    try {
        $feature = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo consultar el estado de la característica: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar el estado de la Papelera de Reciclaje: $($_.Exception.Message)"
        return
    }

    if ($feature.EnabledScopes -and $feature.EnabledScopes.Count -gt 0) {
        Write-Host "La Papelera de Reciclaje ya está habilitada en este bosque." -ForegroundColor Green
        Write-Log INFO "La Papelera de Reciclaje ya estaba habilitada. Ámbitos: $($feature.EnabledScopes -join '; ')"
        Write-Host "Ámbitos habilitados:"
        $feature.EnabledScopes | ForEach-Object { Write-Host " - $_" }
        return
    }

    Write-Host "AVISO IMPORTANTE:" -ForegroundColor Yellow
    Write-Host " - Esta operación es IRREVERSIBLE: una vez habilitada, no se puede deshabilitar." -ForegroundColor Yellow
    Write-Host " - Se aplica a nivel de BOSQUE completo ($($forest.Name)), no solo a este dominio." -ForegroundColor Yellow
    Write-Host " - Requiere que todos los DCs del bosque estén en Windows Server 2008 R2 o superior." -ForegroundColor Yellow
    Write-Host ""
    $confirm = Read-Host "Escribe CONFIRMAR (en mayúsculas) para continuar, cualquier otra cosa cancela"
    Write-Log INFO "Confirmación para habilitar la Papelera de Reciclaje: respuesta '$confirm'."

    if ($confirm -cne 'CONFIRMAR') {
        Write-Host "Operación cancelada." -ForegroundColor Yellow
        Write-Log INFO "Habilitación de la Papelera de Reciclaje cancelada por el operador."
        return
    }

    try {
        Write-Log ACCION "Habilitando la Papelera de Reciclaje en el bosque $($forest.Name) (operación irreversible)."
        Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' `
            -Scope ForestOrConfigurationSet `
            -Target $forest.Name `
            -Confirm:$false `
            -WarningAction SilentlyContinue `
            -ErrorAction Stop
        Write-Host "Papelera de Reciclaje habilitada correctamente en el bosque $($forest.Name)." -ForegroundColor Green
        Write-Log OK "Papelera de Reciclaje habilitada correctamente en el bosque $($forest.Name)."
        Write-Host "Nota: la propagación a todos los DCs depende del intervalo de replicación de cada site." -ForegroundColor DarkGray
    }
    catch {
        Write-Host "ERROR al habilitar la Papelera de Reciclaje: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "Error al habilitar la Papelera de Reciclaje: $($_.Exception.Message)"
    }
}

# ============================================================
# Tarea 4: auditoría de miembros de grupos privilegiados
# ============================================================
function Get-PrivilegedGroupAudit {
    Write-Host ""
    Write-Host "=== Auditoría de miembros de grupos privilegiados ===" -ForegroundColor Cyan
    Write-Host "(LastLogonDate puede tener hasta ~9-14 días de desfase por diseño de AD)" -ForegroundColor DarkGray
    Write-Log INFO "Inicio de la auditoría de miembros de grupos privilegiados."

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo consultar dominio/bosque: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar dominio/bosque: $($_.Exception.Message)"
        return
    }
    $isForestRoot = ($domain.DNSRoot -eq $forest.RootDomain)

    if (-not $isForestRoot) {
        Write-Host "Aviso: este no es el dominio raíz; 'Enterprise Admins' y 'Schema Admins' no existen aquí y se omiten." -ForegroundColor Yellow
        Write-Log AVISO "No es el dominio raíz: se omiten 'Enterprise Admins' y 'Schema Admins'."
    }
    $groupsToAudit = Get-PrivilegedGroupSet -Domain $domain -IsForestRoot $isForestRoot

    foreach ($grpKey in $groupsToAudit.Keys) {
        $group = $groupsToAudit[$grpKey]
        Write-Host ""
        Write-Host "--- $grpKey ($($group.Name)) ---" -ForegroundColor Cyan
        Write-Log INFO "Auditando el grupo '$grpKey' ($($group.Name))."

        try {
            $members = Get-ADGroupMember -Identity $group -Recursive -ErrorAction Stop
        }
        catch {
            try {
                $members = Get-ADGroupMember -Identity $group -ErrorAction Stop
                Write-Host "  (No se pudo expandir recursivamente: se muestran solo miembros directos)" -ForegroundColor DarkGray
                Write-Log AVISO "Grupo '$grpKey': no se pudo expandir recursivamente; se usan solo miembros directos."
            }
            catch {
                Write-Host "  ERROR al listar miembros: $($_.Exception.Message)" -ForegroundColor Red
                Write-Log ERROR "Grupo '$grpKey': error al listar miembros: $($_.Exception.Message)"
                continue
            }
        }

        if (-not $members) {
            Write-Host "  (sin miembros)" -ForegroundColor DarkGray
            Write-Log INFO "Grupo '$grpKey': sin miembros."
            continue
        }

        $rows = foreach ($m in $members) {
            if ($m.objectClass -eq 'user') {
                try {
                    $u = Get-ADUser -Identity $m.DistinguishedName -Properties LastLogonDate, Enabled, PasswordLastSet, PasswordNeverExpires -ErrorAction Stop
                    [PSCustomObject]@{
                        Nombre               = $u.Name
                        SamAccountName       = $u.SamAccountName
                        Habilitada           = $u.Enabled
                        UltimoLogon          = $u.LastLogonDate
                        UltimoCambioPassword = $u.PasswordLastSet
                        PassNuncaExpira      = $u.PasswordNeverExpires
                    }
                }
                catch {
                    [PSCustomObject]@{
                        Nombre = $m.Name; SamAccountName = $m.SamAccountName
                        Habilitada = 'N/D'; UltimoLogon = 'N/D'; UltimoCambioPassword = 'N/D'; PassNuncaExpira = 'N/D'
                    }
                }
            }
            else {
                [PSCustomObject]@{
                    Nombre = "$($m.Name) [$($m.objectClass)]"; SamAccountName = $m.SamAccountName
                    Habilitada = '-'; UltimoLogon = '-'; UltimoCambioPassword = '-'; PassNuncaExpira = '-'
                }
            }
        }

        $rows | Format-Table -AutoSize | Out-String | Write-Host
        Write-Log INFO "Grupo '$grpKey': $(@($rows).Count) miembro(s): $(@($rows | ForEach-Object { $_.SamAccountName }) -join ', ')"

        foreach ($r in $rows) {
            if ($r.UltimoLogon -is [datetime] -and $r.UltimoLogon -lt (Get-Date).AddDays(-90)) {
                Write-Host "  AVISO: '$($r.SamAccountName)' sin login registrado desde hace más de 90 días ($($r.UltimoLogon))." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' sin login desde hace más de 90 días ($($r.UltimoLogon))."
            }
            elseif ($r.Habilitada -eq $true -and $null -eq $r.UltimoLogon) {
                Write-Host "  AVISO: '$($r.SamAccountName)' está habilitada y no tiene ningún inicio de sesión registrado." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' habilitada y sin ningún inicio de sesión registrado."
            }
            if ($r.Habilitada -eq $false) {
                Write-Host "  AVISO: '$($r.SamAccountName)' está deshabilitada pero sigue en el grupo (limpieza pendiente)." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' deshabilitada pero sigue en el grupo."
            }
            if ($r.PassNuncaExpira -eq $true) {
                Write-Host "  AVISO: '$($r.SamAccountName)' tiene la contraseña configurada para no expirar nunca." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' tiene la contraseña configurada para no expirar nunca."
            }
        }
    }
    Write-Log INFO "Auditoría de grupos privilegiados finalizada."
}

# ============================================================
# Tarea 2: creación de usuario administrativo "adm.solitium"
# ============================================================
function New-PrivilegedAdminUser {
    $samAccountName = 'adm.solitium'
    Write-Log INFO "Inicio de la tarea: crear el usuario administrativo '$samAccountName'."

    Write-Host ""
    Write-Host "Ejecutando validaciones previas obligatorias (Test-DCHealth) antes de crear la cuenta..." -ForegroundColor Cyan
    $health = Test-DCHealth
    if (-not $health.Success) {
        Write-Host ""
        Write-Host "SE CANCELA la creación del usuario: hay fallos críticos sin resolver (ver detalle arriba)." -ForegroundColor Red
        Write-Host "Corrige la replicación/estado del DC (opción 1 del menú para repetir el diagnóstico) y vuelve a intentarlo." -ForegroundColor Red
        Write-Log FALLO "Creación de '$samAccountName' cancelada: las validaciones de salud tienen fallos críticos."
        return
    }

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo consultar el dominio/bosque: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar el dominio/bosque: $($_.Exception.Message)"
        return
    }

    if (Get-ADUser -Filter "SamAccountName -eq '$samAccountName'" -ErrorAction SilentlyContinue) {
        Write-Host "El usuario '$samAccountName' ya existe. Se cancela esta tarea." -ForegroundColor Red
        Write-Log AVISO "El usuario '$samAccountName' ya existe. Tarea cancelada."
        return
    }

    $isForestRoot = ($domain.DNSRoot -eq $forest.RootDomain)

    Write-Host ""
    Write-Host "=== Creación de usuario administrativo: $samAccountName ===" -ForegroundColor Cyan
    Write-Host "Dominio           : $($domain.DNSRoot)"
    Write-Host "Bosque            : $($forest.Name)"
    Write-Host "¿Dominio raíz?    : $isForestRoot"
    Write-Log INFO "Dominio: $($domain.DNSRoot) | Bosque: $($forest.Name) | Dominio raíz: $isForestRoot"
    Write-Host ""

    $ouPath = Read-TargetOU -Domain $domain
    if (-not $ouPath) {
        Write-Log ERROR "Creación de '$samAccountName' cancelada: no se pudo obtener la lista de OUs."
        return
    }
    Write-Log INFO "OU destino seleccionada: $ouPath"

    $addForestGroups = $false
    if ($isForestRoot) {
        Write-Host ""
        Write-Host "'Enterprise Admins' y 'Schema Admins' dan control sobre todo el bosque. Microsoft recomienda dejarlos vacíos" -ForegroundColor Yellow
        Write-Host "y añadir cuentas solo de forma puntual, cuando se necesiten." -ForegroundColor Yellow
        $addForestGroups = Read-YesNo "¿Añadir también '$samAccountName' a 'Enterprise Admins' y 'Schema Admins'?" -DefaultYes
        Write-Log INFO "Añadir '$samAccountName' a 'Enterprise Admins' y 'Schema Admins': $(if ($addForestGroups) { 'sí' } else { 'no' })."
    }

    $securePwd = Get-NewUserPassword

    try {
        Write-Log ACCION "Creando la cuenta '$samAccountName' (deshabilitada) en $ouPath."
        New-ADUser `
            -Name $samAccountName `
            -SamAccountName $samAccountName `
            -UserPrincipalName "$samAccountName@$($domain.DNSRoot)" `
            -Path $ouPath `
            -Enabled $false `
            -ChangePasswordAtLogon $false `
            -PasswordNeverExpires $true `
            -Description "Cuenta administrativa secundaria - creada $(Get-Date -Format 'yyyy-MM-dd HH:mm') por $env:USERNAME" `
            -ErrorAction Stop
        Write-Log OK "Cuenta '$samAccountName' creada (deshabilitada) en $ouPath."
    }
    catch {
        Write-Host "ERROR al crear el usuario: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "Error al crear el usuario '$samAccountName': $($_.Exception.Message)"
        return
    }

    try {
        Set-ADAccountPassword -Identity $samAccountName -Reset -NewPassword $securePwd -ErrorAction Stop
        Write-Log ACCION "Contraseña asignada a '$samAccountName'."
        Enable-ADAccount -Identity $samAccountName -ErrorAction Stop
        Write-Log ACCION "Cuenta '$samAccountName' habilitada."
        Write-Host "Usuario creado correctamente en: $ouPath" -ForegroundColor Green
    }
    catch {
        Write-Host "ERROR al asignar la contraseña o habilitar la cuenta: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "Error al asignar la contraseña o habilitar '$samAccountName': $($_.Exception.Message)"
        try {
            Write-Log ACCION "Eliminando la cuenta a medio crear '$samAccountName'."
            Remove-ADUser -Identity $samAccountName -Confirm:$false -ErrorAction Stop
            Write-Host "Se ha eliminado la cuenta a medio crear. Puedes reintentar la tarea." -ForegroundColor Yellow
            Write-Log OK "Cuenta a medio crear '$samAccountName' eliminada."
        }
        catch {
            Write-Host "No se pudo eliminar la cuenta a medio crear ($samAccountName); bórrala manualmente: $($_.Exception.Message)" -ForegroundColor Red
            Write-Log ERROR "No se pudo eliminar la cuenta a medio crear '$samAccountName': $($_.Exception.Message)"
        }
        return
    }

    try {
        Set-ADAccountControl -Identity $samAccountName -AccountNotDelegated $true -ErrorAction Stop
        Write-Host "Marcada como 'no delegable' (cuenta sensible)." -ForegroundColor Green
        Write-Log ACCION "Cuenta '$samAccountName' marcada como 'no delegable'."
    }
    catch {
        Write-Host "Aviso: no se pudo marcar la cuenta como no delegable: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Log AVISO "No se pudo marcar '$samAccountName' como no delegable: $($_.Exception.Message)"
    }

    if (-not $isForestRoot) {
        Write-Host "Aviso: este dominio no es la raíz del bosque; 'Enterprise Admins' y 'Schema Admins'" -ForegroundColor Yellow
        Write-Host "solo existen en el dominio raíz y no se añadirán automáticamente desde aquí." -ForegroundColor Yellow
        Write-Log AVISO "No es el dominio raíz: no se añade '$samAccountName' a 'Enterprise Admins' ni 'Schema Admins'."
    }
    # Get-PrivilegedGroupSet solo incluye Enterprise Admins y Schema Admins si se le indica dominio raíz
    $groupsToAdd = Get-PrivilegedGroupSet -Domain $domain -IsForestRoot ($isForestRoot -and $addForestGroups)

    foreach ($grpKey in $groupsToAdd.Keys) {
        $adGroup = $groupsToAdd[$grpKey]
        try {
            Add-ADGroupMember -Identity $adGroup -Members $samAccountName -ErrorAction Stop
            Write-Host " + Añadido a '$($adGroup.Name)'" -ForegroundColor Green
            Write-Log ACCION "'$samAccountName' añadido al grupo '$($adGroup.Name)'."
        }
        catch {
            Write-Host " - No se pudo añadir a '$($adGroup.Name)': $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Log AVISO "No se pudo añadir '$samAccountName' al grupo '$($adGroup.Name)': $($_.Exception.Message)"
        }
    }

    Write-Host ""
    Write-Host "=== Resumen de grupos actuales ===" -ForegroundColor Cyan
    try {
        (Get-ADUser $samAccountName -Properties MemberOf).MemberOf |
            ForEach-Object { (Get-ADGroup $_).Name } |
            Sort-Object |
            ForEach-Object { Write-Host " - $_" }
        Write-Log INFO "Grupos actuales de '$samAccountName': $(@((Get-ADUser $samAccountName -Properties MemberOf).MemberOf | ForEach-Object { (Get-ADGroup $_).Name } | Sort-Object) -join ', ')"
    }
    catch {
        Write-Host "No se pudo leer la pertenencia a grupos: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Log AVISO "No se pudo leer la pertenencia a grupos de '$samAccountName': $($_.Exception.Message)"
    }
    Write-Log INFO "Fin de la tarea de creación del usuario '$samAccountName'."
}

# ============================================================
# Tarea 5: comprobaciones de DNS
# ============================================================
function Test-DnsConfiguration {
    Write-Host ""
    Write-Host "=== Comprobaciones de DNS ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de las comprobaciones de DNS."

    if (-not (Get-Module -ListAvailable -Name DnsServer)) {
        Write-Host "ERROR: el módulo 'DnsServer' no está disponible. ¿Está instalado el rol DNS en este DC?" -ForegroundColor Red
        Write-Log ERROR "El módulo DnsServer no está disponible."
        return
    }

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
        $thisDc = Get-ADDomainController -Identity (Get-LocalFqdn) -ErrorAction Stop
        $allDcs = @(Get-ADDomainController -Filter * -ErrorAction Stop)
    }
    catch {
        Write-Host "ERROR: no se pudo consultar el dominio o sus DCs: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar el dominio o sus DCs: $($_.Exception.Message)"
        return
    }

    $ownIPs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        Select-Object -ExpandProperty IPAddress)
    $dcByIp = @{}
    foreach ($dc in $allDcs) {
        if ($dc.IPv4Address) { $dcByIp[$dc.IPv4Address] = $dc.HostName }
    }
    $otherDcCount = @($allDcs | Where-Object { $_.HostName -ne $thisDc.HostName }).Count
    $adapters = @(Get-NetIPConfiguration | Where-Object { $_.IPv4Address -and $_.NetAdapter.Status -eq 'Up' })

    # --- 1. Servidores DNS de las tarjetas de red -------------------------
    Write-Host "`n[1/4] Servidores DNS configurados en las tarjetas de red" -ForegroundColor DarkCyan
    foreach ($adapter in $adapters) {
        $servers = @((Get-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
        Write-Host "  Interfaz '$($adapter.InterfaceAlias)' (IP: $($adapter.IPv4Address.IPAddress -join ', '))"
        Write-Log INFO "Interfaz '$($adapter.InterfaceAlias)' (IP: $($adapter.IPv4Address.IPAddress -join ', ')): servidores DNS = $($servers -join ', ')"

        if ($servers.Count -eq 0) {
            Write-Status FALLO "no tiene servidores DNS configurados." -Indent 4
            continue
        }

        $hasSelf = $false
        $hasExternal = $false
        for ($i = 0; $i -lt $servers.Count; $i++) {
            $server = $servers[$i]
            if ($server -like '127.*' -or $server -in $ownIPs) {
                $kind = 'este DC'; $color = 'Green'; $hasSelf = $true
            }
            elseif ($dcByIp.ContainsKey($server)) {
                $kind = "DC del dominio ($($dcByIp[$server]))"; $color = 'Green'
            }
            else {
                $kind = 'NO es un DC del dominio'; $color = 'Red'; $hasExternal = $true
            }
            Write-Host ("    {0}. {1,-15} -> {2}" -f ($i + 1), $server, $kind) -ForegroundColor $color
        }
        $firstIsSelf = $servers[0] -like '127.*' -or $servers[0] -in $ownIPs

        $correct = $true
        if ($hasExternal) {
            $correct = $false
            Write-Status FALLO "hay servidores que no son DCs (router, DNS público...). Un DC solo debe usar DNS de AD; los nombres externos se resuelven con reenviadores." -Indent 4
        }
        if ($otherDcCount -gt 0) {
            if ($firstIsSelf) {
                $correct = $false
                Write-Status AVISO "el DNS preferido es este mismo DC. Con varios DCs se recomienda poner otro DC primero y este DC (127.0.0.1) al final, para que no arranque aislado." -Indent 4
            }
            if (-not $hasSelf) {
                $correct = $false
                Write-Status AVISO "este DC no aparece en la lista. Se recomienda añadir 127.0.0.1 como último servidor." -Indent 4
            }
        }
        elseif (-not $hasSelf) {
            $correct = $false
            Write-Status FALLO "es el único DC del dominio y no apunta a sí mismo (127.0.0.1 o su propia IP)." -Indent 4
        }
        if ($correct) {
            Write-Status OK "configuración correcta." -Indent 4
        }
    }

    # --- 2. Reenviadores ---------------------------------------------------
    Write-Host "`n[2/4] Reenviadores del servidor DNS" -ForegroundColor DarkCyan
    try {
        $forwarders = Get-DnsServerForwarder -ErrorAction Stop
        $forwarderIps = @($forwarders.IPAddress | ForEach-Object { "$_" })

        if ($forwarderIps.Count -eq 0) {
            if ($forwarders.UseRootHint) {
                Write-Status AVISO "no hay reenviadores: los nombres de Internet se resuelven con las sugerencias de raíz (root hints). Funciona, pero es más lento y requiere salida directa a Internet por el puerto 53."
            }
            else {
                Write-Status FALLO "no hay reenviadores ni sugerencias de raíz: el DC no podrá resolver nombres de Internet."
            }
        }
        else {
            foreach ($ip in $forwarderIps) {
                $stopwatch = [Diagnostics.Stopwatch]::StartNew()
                try {
                    Resolve-DnsName -Name 'www.microsoft.com' -Type A -Server $ip -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null
                    Write-Status OK "$ip responde ($($stopwatch.ElapsedMilliseconds) ms)."
                }
                catch {
                    Write-Status FALLO "$ip no responde: $($_.Exception.Message)"
                }
                if ($ip -in $ownIPs -or $dcByIp.ContainsKey($ip)) {
                    Write-Status AVISO "$ip es un DC del propio dominio: usarlo como reenviador puede provocar bucles de resolución."
                }
            }
            Write-Status INFO "Usar sugerencias de raíz si fallan los reenviadores: $(if ($forwarders.UseRootHint) { 'Sí' } else { 'No' }) | Tiempo de espera: $($forwarders.Timeout) s"
        }
    }
    catch {
        Write-Status FALLO "no se pudieron leer los reenviadores: $($_.Exception.Message)"
    }

    # --- 3. Zonas de búsqueda inversa --------------------------------------
    Write-Host "`n[3/4] Zonas de búsqueda inversa" -ForegroundColor DarkCyan
    $reverseZones = $null
    try {
        $reverseZones = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { $_.IsReverseLookupZone -and -not $_.IsAutoCreated })
    }
    catch {
        Write-Status FALLO "no se pudieron leer las zonas DNS: $($_.Exception.Message)"
    }

    if ($null -ne $reverseZones) {
        if ($reverseZones.Count -gt 0) {
            $reverseZones |
                Select-Object @{ n = 'Zona'; e = { $_.ZoneName } }, @{ n = 'IntegradaAD'; e = { $_.IsDsIntegrated } },
                              @{ n = 'Replicacion'; e = { $_.ReplicationScope } }, @{ n = 'Actualizacion'; e = { $_.DynamicUpdate } } |
                Format-Table -AutoSize | Out-String | Write-Host
        }
        else {
            Write-Status INFO "no hay zonas de búsqueda inversa creadas."
        }

        $checkedZones = @{}
        foreach ($adapter in $adapters) {
            foreach ($address in $adapter.IPv4Address) {
                $octets = $address.IPAddress.Split('.')
                $zone24 = "$($octets[2]).$($octets[1]).$($octets[0]).in-addr.arpa"
                if ($checkedZones.ContainsKey($zone24)) { continue }
                $checkedZones[$zone24] = $true

                $justCreated = $false
                $covering = $reverseZones |
                    Where-Object { $zone24 -eq $_.ZoneName -or $zone24.EndsWith(".$($_.ZoneName)") } |
                    Select-Object -First 1
                if ($covering) {
                    Write-Status OK "$($address.IPAddress)/$($address.PrefixLength) está cubierta por la zona '$($covering.ZoneName)'."
                }
                else {
                    Write-Status AVISO "no existe ninguna zona inversa que cubra $($address.IPAddress)/$($address.PrefixLength)."
                    $prefix = Read-ReverseZonePrefix
                    if ($null -eq $prefix) {
                        Write-Log INFO "El operador decidió no crear una zona inversa para $($address.IPAddress)."
                        continue
                    }
                    $zoneOctets = $prefix / 8
                    $reversed = $octets[0..($zoneOctets - 1)]
                    [array]::Reverse($reversed)
                    $zoneName = ($reversed -join '.') + '.in-addr.arpa'
                    $networkId = (($octets[0..($zoneOctets - 1)] + @('0') * (4 - $zoneOctets)) -join '.') + "/$prefix"
                    Write-Log INFO "Máscara elegida para la zona inversa de $($address.IPAddress): /$prefix ($zoneName)."
                    if ($address.PrefixLength -lt $prefix) {
                        Write-Status INFO "la red de la tarjeta (/$($address.PrefixLength)) es mayor que la zona (/$prefix): solo se cubrirá $networkId; el resto de la red necesitaría sus propias zonas." -Indent 4
                    }
                    if (Read-YesNo "    ¿Crear la zona inversa $zoneName (red $networkId, integrada en AD, replicación a todo el dominio, solo actualizaciones seguras)?") {
                        try {
                            Write-Log ACCION "Creando la zona inversa $zoneName (red $networkId, integrada en AD, actualizaciones seguras)."
                            Add-DnsServerPrimaryZone -NetworkId $networkId -ReplicationScope Domain -DynamicUpdate Secure -ErrorAction Stop
                            Write-Status OK "zona $zoneName creada."
                            & ipconfig /registerdns | Out-Null
                            Write-Status INFO "Se ha lanzado 'ipconfig /registerdns' para registrar el PTR del DC (puede tardar unos minutos)."
                            $justCreated = $true
                        }
                        catch {
                            Write-Status FALLO "no se pudo crear la zona: $($_.Exception.Message)"
                        }
                    }
                    else {
                        Write-Log INFO "El operador decidió no crear la zona inversa $zoneName."
                    }
                }

                if ($covering) {
                    try {
                        $ptr = @(Resolve-DnsName -Name $address.IPAddress -Type PTR -Server 127.0.0.1 -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'PTR' })
                        Write-Status OK "PTR de $($address.IPAddress) -> $($ptr.NameHost -join ', ')"
                    }
                    catch {
                        Write-Status AVISO "no hay registro PTR para $($address.IPAddress). Ejecuta 'ipconfig /registerdns' en este DC."
                    }
                }
                elseif (-not $justCreated) {
                    Write-Status INFO "Sin zona inversa no se puede registrar el PTR de $($address.IPAddress)."
                }
            }
        }
    }

    # --- 4. Registros SRV y alias de localización de AD --------------------
    Write-Host "`n[4/4] Registros SRV y alias de localización de AD" -ForegroundColor DarkCyan
    $dnsRoot = $domain.DNSRoot
    $rootDomain = $forest.RootDomain
    $myHost = $thisDc.HostName

    foreach ($zone in @($dnsRoot, "_msdcs.$rootDomain")) {
        try {
            $zoneInfo = Get-DnsServerZone -Name $zone -ErrorAction Stop
            if ("$($zoneInfo.DynamicUpdate)" -eq 'Secure') {
                Write-Status OK "zona '$zone': solo actualizaciones dinámicas seguras."
            }
            else {
                Write-Status AVISO "zona '$zone': actualizaciones dinámicas = $($zoneInfo.DynamicUpdate). Lo recomendado es 'Secure' (solo seguras)."
            }
        }
        catch {
            # _msdcs puede no existir como zona propia en dominios migrados desde Windows 2000
            Write-Status INFO "la zona '$zone' no está alojada como zona propia en este servidor."
        }
    }

    $srvChecks = @(
        @{ Name = "_ldap._tcp.dc._msdcs.$dnsRoot";                        Desc = 'Localizador de DCs (LDAP)';     ExpectSelf = $true }
        @{ Name = "_kerberos._tcp.dc._msdcs.$dnsRoot";                    Desc = 'Localizador de KDC (Kerberos)'; ExpectSelf = $true }
        @{ Name = "_ldap._tcp.$($thisDc.Site)._sites.dc._msdcs.$dnsRoot"; Desc = "DCs del sitio '$($thisDc.Site)'"; ExpectSelf = $true }
        @{ Name = "_ldap._tcp.$dnsRoot";                                  Desc = 'LDAP del dominio';              ExpectSelf = $true }
        @{ Name = "_kerberos._tcp.$dnsRoot";                              Desc = 'Kerberos del dominio';          ExpectSelf = $true }
        @{ Name = "_kpasswd._tcp.$dnsRoot";                               Desc = 'Cambio de contraseña Kerberos'; ExpectSelf = $true }
        @{ Name = "_ldap._tcp.pdc._msdcs.$dnsRoot";                       Desc = 'Emulador PDC';                  ExpectSelf = ($domain.PDCEmulator -eq $myHost) }
        @{ Name = "_gc._tcp.$rootDomain";                                 Desc = 'Catálogo global';               ExpectSelf = [bool]$thisDc.IsGlobalCatalog }
    )

    $srvProblems = $false
    foreach ($check in $srvChecks) {
        try {
            $records = @(Resolve-DnsName -Name $check.Name -Type SRV -Server 127.0.0.1 -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'SRV' })
        }
        catch {
            $records = @()
        }
        $targets = @($records | ForEach-Object { $_.NameTarget })

        if ($targets.Count -eq 0) {
            $srvProblems = $true
            Write-Status FALLO "$($check.Desc): no existe el registro $($check.Name)."
        }
        elseif ($check.ExpectSelf -and $targets -notcontains $myHost) {
            $srvProblems = $true
            Write-Status FALLO "$($check.Desc): este DC no está registrado (destinos: $($targets -join ', '))."
        }
        else {
            Write-Status OK "$($check.Desc): $($targets -join ', ')"
        }
    }

    # Alias CNAME <GUID de NTDS Settings>._msdcs.<raíz>: los DCs lo usan para localizarse al replicar
    $alias = $null
    try {
        $ntdsGuid = (Get-ADObject -Identity $thisDc.NTDSSettingsObjectDN -Properties objectGUID -ErrorAction Stop).objectGUID
        $alias = "$ntdsGuid._msdcs.$rootDomain"
        $cname = Resolve-DnsName -Name $alias -Type CNAME -Server 127.0.0.1 -DnsOnly -ErrorAction Stop |
            Where-Object { $_.Type -eq 'CNAME' } | Select-Object -First 1
        if ($cname -and $cname.NameHost -eq $myHost) {
            Write-Status OK "Alias de replicación: $alias -> $($cname.NameHost)"
        }
        else {
            $srvProblems = $true
            Write-Status FALLO "el alias de replicación $alias no apunta a este DC ($($cname.NameHost))."
        }
    }
    catch {
        $srvProblems = $true
        Write-Status FALLO "no se encontró el alias de replicación $alias : $($_.Exception.Message)"
    }

    if ($srvProblems) {
        Write-Host ""
        Write-Status INFO "Para volver a registrar los registros del DC: 'nltest /dsregdns' o 'Restart-Service Netlogon'. Comprueba también que las zonas admitan actualizaciones dinámicas seguras."
    }
    Write-Log INFO "Comprobaciones de DNS finalizadas."
}

# ============================================================
# Tarea 6: configuración NTP
# ============================================================
function Set-NtpConfigurationTask {
    Write-Host ""
    Write-Host "=== Configuración NTP ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la tarea: configuración NTP."

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $localFqdn = Get-LocalFqdn
    }
    catch {
        Write-Host "ERROR: no se pudo consultar el dominio o el nombre de este equipo: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar el dominio o el nombre de este equipo: $($_.Exception.Message)"
        return
    }

    $pdc = $domain.PDCEmulator
    $isPdc = $pdc -eq $localFqdn
    $w32Params = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    $syncType = Get-RegistryValueOrNull -Path $w32Params -Name 'Type'
    $ntpServers = Get-RegistryValueOrNull -Path $w32Params -Name 'NtpServer'
    $source = ([string](& w32tm /query /source 2>&1 | Select-Object -First 1)).Trim()
    $typeDesc = switch ($syncType) {
        'NT5DS'   { 'jerarquía del dominio' }
        'NTP'     { 'servidores NTP manuales' }
        'AllSync' { 'jerarquía del dominio y servidores manuales' }
        'NoSync'  { 'sin sincronización' }
        default   { 'desconocido' }
    }

    Write-Host "Rol de este DC        : $(if ($isPdc) { 'Emulador PDC (referencia horaria del dominio)' } else { "DC secundario (PDC: $pdc)" })"
    Write-Host "Tipo de sincronización: $syncType ($typeDesc)"
    Write-Host "Servidores NTP config.: $ntpServers"
    Write-Host "Fuente actual         : $source"
    Write-Log INFO "NTP: es PDC = $isPdc | tipo = $syncType | NtpServer = '$ntpServers' | fuente actual = '$source'"

    $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $vmicEnabled = Get-RegistryValueOrNull -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\VMICTimeProvider' -Name 'Enabled'
    # El estado del servicio vmictimesync no sirve: en Server 2025 sigue en marcha aunque se desactive en el host.
    # Lo fiable es la fuente horaria real: si es el proveedor de Hyper-V, el host está dando la hora.
    if ($computerSystem.Manufacturer -eq 'Microsoft Corporation' -and $computerSystem.Model -eq 'Virtual Machine' -and
        $vmicEnabled -eq 1 -and $source -match 'VM IC Time') {
        Write-Host ""
        Write-Status AVISO "este DC es una VM de Hyper-V con el proveedor de hora del host activo (VMICTimeProvider): el host puede sobrescribir la hora. Desactiva 'Sincronización de hora' en los servicios de integración de la VM."
    }

    if (-not $isPdc) {
        Write-Host ""
        $sourceHost = ($source -split '[,\s]')[0]
        if ($syncType -eq 'NT5DS' -and $sourceHost.Split('.')[0] -eq $pdc.Split('.')[0]) {
            Write-Status OK "sincroniza con el emulador PDC ($pdc) a través de la jerarquía del dominio."
        }
        else {
            if ($syncType -ne 'NT5DS') {
                Write-Status AVISO "el tipo de sincronización es '$syncType': un DC que no es PDC debe seguir la jerarquía del dominio (NT5DS)."
            }
            else {
                Write-Status AVISO "sigue la jerarquía del dominio, pero la fuente actual es '$source' en lugar del PDC ($pdc)."
            }
            if (Read-YesNo "¿Restablecer la sincronización por jerarquía del dominio (recomendado)?") {
                Write-Log ACCION "Ejecutando: w32tm /config /syncfromflags:domhier /reliable:no /update"
                & w32tm /config /syncfromflags:domhier /reliable:no /update | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Write-Log ACCION "Ejecutando: w32tm /resync /rediscover"
                    & w32tm /resync /rediscover | Out-Null
                    $newSource = ([string](& w32tm /query /source 2>&1 | Select-Object -First 1)).Trim()
                    Write-Status OK "configuración aplicada. Fuente actual: $newSource"
                }
                else {
                    Write-Status FALLO "w32tm /config devolvió el código $LASTEXITCODE."
                }
            }
            else {
                Write-Log INFO "El operador decidió no restablecer la sincronización por jerarquía del dominio."
            }
        }

        $ntp = Get-NtpOffset -Computer $pdc
        if ($null -eq $ntp.Offset) {
            Write-Status AVISO "no se pudo medir el desfase contra $pdc ($($ntp.LastLine))."
        }
        elseif ([Math]::Abs($ntp.Offset) -gt 300) {
            Write-Status FALLO "desfase de $($ntp.Offset) s respecto al PDC (Kerberos tolera 300 s)."
        }
        else {
            Write-Status OK "desfase de $($ntp.Offset) s respecto al PDC."
        }
        Write-Status INFO "El NTP externo solo se configura en el emulador PDC ($pdc)."
        return
    }

    # --- Este DC es el emulador PDC ----------------------------------------
    Write-Host ""
    if ($syncType -ne 'NTP') {
        $origin = if ($source -match 'VM IC Time') {
            'toma la hora del host Hyper-V (VMICTimeProvider)'
        } elseif ($source -match 'Local CMOS Clock|Free-running System Clock') {
            'toma la hora de su propio reloj'
        } else {
            "toma la hora de '$source'"
        }
        Write-Status AVISO "el PDC no usa un servidor NTP externo (tipo '$syncType'): $origin y todo el dominio hereda cualquier desviación."
    }
    elseif ([string]::IsNullOrWhiteSpace($ntpServers)) {
        Write-Status AVISO "el tipo es NTP pero no hay ningún servidor configurado en NtpServer."
    }
    else {
        $firstPeer = (@($ntpServers -split '\s+' | Where-Object { $_ }) | Select-Object -First 1) -replace ',0x[0-9a-fA-F]+$', ''
        $ntp = Get-NtpOffset -Computer $firstPeer
        if ($null -eq $ntp.Offset) {
            Write-Status AVISO "no se pudo contactar con $firstPeer ($($ntp.LastLine)). Revisa que el firewall permita la salida UDP 123."
        }
        else {
            Write-Status OK "desfase de $($ntp.Offset) s respecto a $firstPeer."
        }
    }

    Write-Host ""
    if (-not (Read-YesNo "¿Configurar servidores NTP externos en el PDC?")) {
        Write-Log INFO "El operador decidió no configurar servidores NTP externos en el PDC."
        return
    }

    $defaultPeers = 'hora.roa.es es.pool.ntp.org'
    Write-Host "  Servidores sugeridos para España:"
    Write-Host "    hora.roa.es      -> Real Instituto y Observatorio de la Armada (hora oficial de España)"
    Write-Host "    es.pool.ntp.org  -> NTP Pool Project, servidores ubicados en España (respaldo)"
    $peerInput = Read-Host "Servidores separados por espacios [Enter = $defaultPeers]"
    if ([string]::IsNullOrWhiteSpace($peerInput)) {
        $peerInput = $defaultPeers
    }
    $peers = @($peerInput -split '[\s;]+' | Where-Object { $_ } | ForEach-Object { $_ -replace ',0x[0-9a-fA-F]+$', '' })
    Write-Log INFO "Servidores NTP elegidos: $($peers -join ', ')"

    Write-Host "  Comprobando conectividad NTP (UDP 123)..."
    $reachable = 0
    foreach ($peer in $peers) {
        $ntp = Get-NtpOffset -Computer $peer
        if ($null -eq $ntp.Offset) {
            Write-Status AVISO "$peer no responde ($($ntp.LastLine))." -Indent 4
        }
        else {
            $reachable++
            Write-Status OK "$peer responde, desfase $($ntp.Offset) s." -Indent 4
            if ([Math]::Abs($ntp.Offset) -gt 300) {
                Write-Status AVISO "el reloj del PDC está desviado más de 5 minutos: al sincronizar habrá un salto de hora que puede afectar momentáneamente a Kerberos." -Indent 4
            }
        }
    }
    if ($reachable -eq 0 -and -not (Read-YesNo "Ningún servidor responde (¿firewall bloqueando UDP 123?). ¿Aplicar la configuración igualmente?")) {
        Write-Log INFO "Configuración NTP cancelada: ningún servidor responde y el operador no quiso continuar."
        return
    }

    # 0x8 = modo cliente, el recomendado para servidores NTP públicos
    $peerList = ($peers | ForEach-Object { "$_,0x8" }) -join ' '
    Write-Host "  Se ejecutará: w32tm /config /manualpeerlist:`"$peerList`" /syncfromflags:manual /reliable:yes /update" -ForegroundColor DarkGray
    if (-not (Read-YesNo "¿Aplicar?")) {
        Write-Log INFO "Configuración NTP externa cancelada por el operador."
        Write-Host "Operación cancelada." -ForegroundColor Yellow
        return
    }

    Write-Log ACCION "Ejecutando: w32tm /config /manualpeerlist:`"$peerList`" /syncfromflags:manual /reliable:yes /update"
    & w32tm /config "/manualpeerlist:$peerList" /syncfromflags:manual /reliable:yes /update | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Status FALLO "w32tm /config devolvió el código $LASTEXITCODE."
        return
    }
    Write-Log ACCION "Ejecutando: w32tm /resync /rediscover"
    & w32tm /resync /rediscover | Out-Null
    $newSource = ([string](& w32tm /query /source 2>&1 | Select-Object -First 1)).Trim()
    Write-Status OK "configuración aplicada. Fuente actual: $newSource"
    Write-Status INFO "La primera sincronización puede tardar unos minutos; compruébalo con 'w32tm /query /status'."
    Write-Status INFO "Si el rol PDC pasa a otro DC, configura allí el NTP externo y devuelve este a la jerarquía: w32tm /config /syncfromflags:domhier /reliable:no /update"
    Write-Status INFO "Más info: https://learn.microsoft.com/troubleshoot/windows-server/active-directory/configure-authoritative-time-server"
}

# ============================================================
# Tarea 7: revisión de seguridad de Active Directory (solo lectura)
# ============================================================
function Test-ADSecurityPosture {
    Write-Host ""
    Write-Host "=== Seguridad de Active Directory (solo lectura: no se realiza ningún cambio) ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la revisión de seguridad de AD (solo lectura)."

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
        $rootDse = Get-ADRootDSE -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo consultar dominio/bosque: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar dominio/bosque: $($_.Exception.Message)"
        return
    }
    $isForestRoot = ($domain.DNSRoot -eq $forest.RootDomain)
    $sid = $domain.DomainSID.Value
    $now = Get-Date

    $refs = @{
        Kerberoast    = 'https://attack.mitre.org/techniques/T1558/003/ | https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview'
        AsRep         = 'https://attack.mitre.org/techniques/T1558/004/ | https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-account-attributes'
        UnsecureAttr  = 'https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-account-attributes'
        Delegation    = 'https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#unsecure-kerberos-delegation'
        NotDelegated  = 'https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#ensure-privileged-accounts-are-not-delegated'
        ProtectedUsrs = 'https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/protected-users-security-group'
        AdminSD       = 'https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory'
        Operators     = 'https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#locate-accounts-in-built-in-operator-groups'
        Krbtgt        = 'https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#change-password-for-krbtgt-account | https://learn.microsoft.com/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password'
        BuiltinAdmin  = 'https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#change-password-of-built-in-domain-administrator-account'
        Guest         = 'https://learn.microsoft.com/defender-for-identity/built-in-active-directory-guest-account-is-enabled'
        Stale         = 'https://learn.microsoft.com/defender-for-identity/security-posture-assessments/accounts#remove-stale-active-directory-accounts'
        PwdPolicy     = 'https://learn.microsoft.com/azure/governance/policy/samples/guest-configuration-baseline-windows#security-settings---account-policies'
        Lockout       = 'https://learn.microsoft.com/services-hub/microsoft-engage-center/health/remediation-steps-ad/set-the-account-lockout-threshold-to-the-recommended-value'
        Maq           = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain'
        PreWin2000    = 'https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#pre-windows-2000-compatible-access'
        AnonLdap      = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/anonymous-ldap-operations-active-directory-disabled'
        Gpp           = 'https://learn.microsoft.com/security-updates/securitybulletins/2014/ms14-025'
        RecycleBin    = 'https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-'
        Spooler       = 'https://learn.microsoft.com/defender-for-identity/security-posture-assessments/identity-infrastructure#disable-print-spooler-service-on-domain-controllers'
        Smb1          = 'https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3'
        SmbSigning    = 'https://learn.microsoft.com/troubleshoot/windows-server/networking/overview-server-message-block-signing'
        LdapSigning   = 'https://learn.microsoft.com/windows-server/identity/manage-ldap-signing-group-policy'
        ChannelBind   = 'https://learn.microsoft.com/windows-server/identity/ad-ds/ldap-channel-binding'
        Ntlm          = 'https://learn.microsoft.com/troubleshoot/windows-server/windows-security/audit-domain-controller-ntlmv1'
    }

    $findings = New-Object System.Collections.Generic.List[object]
    function Add-Finding {
        param($Categoria, $Estado, $Comprobacion, $Actual, $Recomendado, $Riesgo, $Referencia)
        $findings.Add([PSCustomObject]@{
            Categoria    = $Categoria
            Estado       = $Estado
            Comprobacion = $Comprobacion
            Actual       = $Actual
            Recomendado  = $Recomendado
            Riesgo       = $Riesgo
            Referencia   = $Referencia
        })
    }
    function Format-NameList {
        param([string[]]$Names, [int]$Max = 8)
        $sorted = @($Names | Sort-Object)
        if ($sorted.Count -le $Max) { return ($sorted -join ', ') }
        return (($sorted[0..($Max - 1)] -join ', ') + " y $($sorted.Count - $Max) más")
    }

    Write-Host "Recopilando información del dominio..." -ForegroundColor DarkGray
    try {
        $users = @(Get-ADUser -Filter * -ErrorAction Stop -Properties ServicePrincipalName, DoesNotRequirePreAuth, PasswordNotRequired,
            AllowReversiblePasswordEncryption, TrustedForDelegation, AdminCount, AccountNotDelegated, PasswordLastSet, LastLogonDate, whenCreated)
        $computers = @(Get-ADComputer -Filter * -ErrorAction Stop -Properties TrustedForDelegation, PrimaryGroupID, LastLogonDate, whenCreated)
        Write-Log INFO "Leídos $($users.Count) usuarios y $($computers.Count) equipos del dominio."
    }
    catch {
        Write-Host "ERROR: no se pudieron leer usuarios/equipos: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudieron leer usuarios/equipos: $($_.Exception.Message)"
        return
    }

    # Comprobación que no se ha podido hacer: se marca como AVISO para que nunca parezca un OK
    function Add-UnavailableFinding {
        param($Categoria, $Comprobacion, [string[]]$FailedGroups, $Referencia)
        Add-Finding $Categoria 'AVISO' $Comprobacion `
            "Información no accesible (no se pudieron leer los grupos: $($FailedGroups -join ', '))" `
            'Revisar los permisos y la conexión con AD, y repetir la revisión.' `
            'Esta comprobación no se ha podido hacer: el resultado real es desconocido.' `
            $Referencia
    }

    $privilegedGroups = Get-PrivilegedGroupSet -Domain $domain -IsForestRoot $isForestRoot
    $privilegedFailures = New-Object System.Collections.Generic.List[string]
    $privilegedDNs = Get-RecursiveUserDNs -GroupSids @($privilegedGroups.Values | ForEach-Object { $_.SID.Value }) -Failures $privilegedFailures
    # Grupos protegidos por AdminSDHolder (para detectar adminCount huérfanos)
    $protectedSids = @("$sid-512", 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-552')
    if ($isForestRoot) { $protectedSids += @("$sid-518", "$sid-519") }
    $protectedFailures = New-Object System.Collections.Generic.List[string]
    $protectedDNs = Get-RecursiveUserDNs -GroupSids $protectedSids -Failures $protectedFailures
    $protectedUsersFailures = New-Object System.Collections.Generic.List[string]
    $protectedUsersDNs = Get-RecursiveUserDNs -GroupSids @("$sid-525") -Failures $protectedUsersFailures

    $enabledUsers = @($users | Where-Object { $_.Enabled })
    $staleLimit = $now.AddDays(-90)

    # ---------------- Cuentas y Kerberos ----------------
    if ($privilegedFailures.Count -gt 0) {
        Add-UnavailableFinding 'Kerberos' 'Cuentas privilegiadas con SPN (Kerberoasting)' $privilegedFailures $refs.Kerberoast
        Add-UnavailableFinding 'Kerberos' 'Cuentas de usuario con SPN' $privilegedFailures $refs.Kerberoast
    }
    else {
        $spnPriv = @($enabledUsers | Where-Object { $_.ServicePrincipalName.Count -gt 0 -and $privilegedDNs.Contains($_.DistinguishedName) -and $_.SamAccountName -ne 'krbtgt' })
        Add-Finding 'Kerberos' $(if ($spnPriv) { 'FALLO' } else { 'OK' }) 'Cuentas privilegiadas con SPN (Kerberoasting)' `
            $(if ($spnPriv) { "$($spnPriv.Count) cuenta(s): $(Format-NameList $spnPriv.SamAccountName)" } else { 'Ninguna' }) `
            'Ninguna cuenta privilegiada con SPN. Ejecutar los servicios con gMSA o con cuentas sin privilegios.' `
            'Cualquier usuario del dominio puede pedir un ticket de servicio para un SPN y crackear offline la contraseña de la cuenta. Si es privilegiada, se compromete el dominio.' `
            $refs.Kerberoast

        $spnUsers = @($enabledUsers | Where-Object { $_.ServicePrincipalName.Count -gt 0 -and -not $privilegedDNs.Contains($_.DistinguishedName) -and $_.SamAccountName -ne 'krbtgt' })
        Add-Finding 'Kerberos' $(if ($spnUsers) { 'AVISO' } else { 'OK' }) 'Cuentas de usuario con SPN' `
            $(if ($spnUsers) { "$($spnUsers.Count) cuenta(s): $(Format-NameList $spnUsers.SamAccountName)" } else { 'Ninguna' }) `
            'Usar gMSA para servicios. Si no es posible, contraseñas de 25+ caracteres y cifrado AES.' `
            'Kerberoasting: las contraseñas débiles de cuentas de servicio se pueden crackear offline sin generar bloqueos.' `
            $refs.Kerberoast
    }

    $asrep = @($enabledUsers | Where-Object { $_.DoesNotRequirePreAuth })
    Add-Finding 'Kerberos' $(if ($asrep) { 'FALLO' } else { 'OK' }) 'Cuentas sin preautenticación Kerberos (AS-REP Roasting)' `
        $(if ($asrep) { "$($asrep.Count) cuenta(s): $(Format-NameList $asrep.SamAccountName)" } else { 'Ninguna' }) `
        "Desactivar 'No requerir preautenticación Kerberos' en todas las cuentas." `
        'Sin preautenticación, cualquiera puede pedir un AS-REP de la cuenta y crackear su contraseña offline, incluso sin credenciales del dominio.' `
        $refs.AsRep

    $unconstrainedComputers = @($computers | Where-Object { $_.Enabled -and $_.TrustedForDelegation -and $_.PrimaryGroupID -notin 516, 521 })
    $unconstrainedUsers = @($enabledUsers | Where-Object { $_.TrustedForDelegation })
    $unconstrained = @($unconstrainedComputers.Name) + @($unconstrainedUsers.SamAccountName) | Where-Object { $_ }
    Add-Finding 'Kerberos' $(if ($unconstrained) { 'FALLO' } else { 'OK' }) 'Delegación Kerberos sin restricciones (fuera de los DCs)' `
        $(if ($unconstrained) { "$(@($unconstrained).Count) objeto(s): $(Format-NameList $unconstrained)" } else { 'Ninguno' }) `
        'Ningún equipo ni usuario (salvo los DCs) con delegación sin restricciones. Usar delegación restringida o basada en recursos.' `
        'Un servidor con delegación sin restricciones guarda el TGT de quien se conecta. Si se compromete (o se fuerza a un DC a autenticarse contra él, p. ej. vía Print Spooler), el atacante obtiene credenciales de administrador o del propio DC.' `
        $refs.Delegation

    $notSensitiveFailures = @($privilegedFailures) + @($protectedUsersFailures)
    if ($notSensitiveFailures.Count -gt 0) {
        Add-UnavailableFinding 'Kerberos' "Cuentas privilegiadas sin 'La cuenta es confidencial y no se puede delegar'" $notSensitiveFailures $refs.NotDelegated
    }
    else {
        $privNotSensitive = @($enabledUsers | Where-Object { $privilegedDNs.Contains($_.DistinguishedName) -and -not $_.AccountNotDelegated -and -not $protectedUsersDNs.Contains($_.DistinguishedName) })
        Add-Finding 'Kerberos' $(if ($privNotSensitive) { 'AVISO' } else { 'OK' }) "Cuentas privilegiadas sin 'La cuenta es confidencial y no se puede delegar'" `
            $(if ($privNotSensitive) { "$($privNotSensitive.Count) cuenta(s): $(Format-NameList $privNotSensitive.SamAccountName)" } else { 'Todas marcadas o en Protected Users' }) `
            "Marcar 'La cuenta es confidencial y no se puede delegar' en todas las cuentas privilegiadas." `
            'Un servicio con delegación puede suplantar a la cuenta privilegiada ante cualquier otro servicio del dominio.' `
            $refs.NotDelegated
    }

    if ($protectedUsersFailures.Count -gt 0) {
        Add-UnavailableFinding 'Cuentas' "Uso del grupo 'Protected Users'" $protectedUsersFailures $refs.ProtectedUsrs
    }
    else {
        $protectedUsersCount = $protectedUsersDNs.Count
        Add-Finding 'Cuentas' $(if ($protectedUsersCount -eq 0) { 'AVISO' } else { 'OK' }) "Uso del grupo 'Protected Users'" `
            "$protectedUsersCount miembro(s)" `
            'Añadir las cuentas de administración de personas (nunca cuentas de servicio ni de equipo), tras probar que funcionan con Kerberos AES.' `
            'Sin esta protección, las credenciales de los administradores pueden quedar en caché (NTLM, Digest, CredSSP) y robarse de la memoria de los equipos donde inician sesión.' `
            $refs.ProtectedUsrs
    }

    $pwdNotRequired = @($enabledUsers | Where-Object { $_.PasswordNotRequired })
    Add-Finding 'Cuentas' $(if ($pwdNotRequired) { 'FALLO' } else { 'OK' }) "Cuentas con 'Contraseña no requerida' (PASSWD_NOTREQD)" `
        $(if ($pwdNotRequired) { "$($pwdNotRequired.Count) cuenta(s): $(Format-NameList $pwdNotRequired.SamAccountName)" } else { 'Ninguna' }) `
        'Quitar el indicador en todas las cuentas: Set-ADAccountControl -PasswordNotRequired $false.' `
        'La cuenta puede tener una contraseña vacía aunque la directiva del dominio lo prohíba.' `
        $refs.UnsecureAttr

    $reversible = @($enabledUsers | Where-Object { $_.AllowReversiblePasswordEncryption })
    Add-Finding 'Cuentas' $(if ($reversible) { 'FALLO' } else { 'OK' }) 'Cuentas con contraseña de cifrado reversible' `
        $(if ($reversible) { "$($reversible.Count) cuenta(s): $(Format-NameList $reversible.SamAccountName)" } else { 'Ninguna' }) `
        'Desactivar el cifrado reversible y cambiar la contraseña de esas cuentas.' `
        'La contraseña se guarda de forma recuperable en texto claro: quien obtenga la base de datos de AD (p. ej. con DCSync) la lee directamente.' `
        $refs.UnsecureAttr

    if ($protectedFailures.Count -gt 0) {
        Add-UnavailableFinding 'Cuentas' 'Cuentas con adminCount=1 que ya no son privilegiadas' $protectedFailures $refs.AdminSD
    }
    else {
        $orphanAdminCount = @($enabledUsers | Where-Object { $_.AdminCount -eq 1 -and -not $protectedDNs.Contains($_.DistinguishedName) -and $_.SamAccountName -ne 'krbtgt' })
        Add-Finding 'Cuentas' $(if ($orphanAdminCount) { 'AVISO' } else { 'OK' }) 'Cuentas con adminCount=1 que ya no son privilegiadas' `
            $(if ($orphanAdminCount) { "$($orphanAdminCount.Count) cuenta(s): $(Format-NameList $orphanAdminCount.SamAccountName)" } else { 'Ninguna' }) `
            'Poner adminCount a 0 y restaurar la herencia de permisos en esas cuentas.' `
            'Conservan los permisos de AdminSDHolder sin herencia: las delegaciones normales no se les aplican y suelen quedar fuera de las revisiones. Indican además antiguos administradores.' `
            $refs.AdminSD
    }

    $operatorMembers = @()
    $operatorFailures = New-Object System.Collections.Generic.List[string]
    foreach ($operatorSid in 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551') {
        try {
            $operatorGroup = Get-ADGroup -Identity $operatorSid -ErrorAction Stop
            $operatorMembers += @(Get-ADGroupMember -Identity $operatorGroup -ErrorAction Stop | ForEach-Object { "$($_.SamAccountName) ($($operatorGroup.Name))" })
        }
        catch {
            $groupLabel = Get-GroupLabel $operatorSid
            $operatorFailures.Add($groupLabel)
            Write-Log AVISO "No se pudieron leer los miembros del grupo '$groupLabel' ($operatorSid): $($_.Exception.Message)"
        }
    }
    if ($operatorFailures.Count -gt 0) {
        Add-UnavailableFinding 'Cuentas' 'Miembros de grupos de operadores (Cuentas, Servidores, Impresión, Copia)' $operatorFailures $refs.Operators
    }
    else {
        Add-Finding 'Cuentas' $(if ($operatorMembers) { 'AVISO' } else { 'OK' }) 'Miembros de grupos de operadores (Cuentas, Servidores, Impresión, Copia)' `
            $(if ($operatorMembers) { Format-NameList $operatorMembers } else { 'Vacíos' }) `
            'Dejar estos grupos vacíos y delegar solo los permisos concretos necesarios.' `
            'Sus miembros pueden iniciar sesión en los DCs, cargar controladores o leer la base de datos de AD desde una copia: es una vía conocida para escalar a administrador del dominio.' `
            $refs.Operators
    }

    $krbtgt = $users | Where-Object { $_.SID.Value -eq "$sid-502" }
    if ($krbtgt -and $krbtgt.PasswordLastSet) {
        $krbtgtAge = [int]($now - $krbtgt.PasswordLastSet).TotalDays
        Add-Finding 'Cuentas' $(if ($krbtgtAge -gt 180) { 'AVISO' } else { 'OK' }) 'Antigüedad de la contraseña de krbtgt' `
            "$krbtgtAge días (último cambio: $($krbtgt.PasswordLastSet))" `
            'Cambiarla al menos cada 180 días, dos veces seguidas con al menos 10 horas entre cambios.' `
            'Con el hash de krbtgt se pueden forjar tickets Kerberos válidos para cualquier cuenta (Golden Ticket) mientras no se cambie.' `
            $refs.Krbtgt
    }

    $builtinAdmin = $users | Where-Object { $_.SID.Value -eq "$sid-500" }
    if ($builtinAdmin -and $builtinAdmin.PasswordLastSet) {
        $adminAge = [int]($now - $builtinAdmin.PasswordLastSet).TotalDays
        Add-Finding 'Cuentas' $(if ($adminAge -gt 180) { 'AVISO' } else { 'OK' }) "Contraseña del Administrador integrado ($($builtinAdmin.SamAccountName))" `
            "$adminAge días (habilitada: $($builtinAdmin.Enabled))" `
            'Cambiarla al menos cada 180 días y usar cuentas nominativas para la administración diaria.' `
            'Es el objetivo más atacado: siempre existe, no se bloquea por intentos fallidos y suele tener una contraseña antigua.' `
            $refs.BuiltinAdmin
    }

    $guest = $users | Where-Object { $_.SID.Value -eq "$sid-501" }
    if ($guest) {
        Add-Finding 'Cuentas' $(if ($guest.Enabled) { 'FALLO' } else { 'OK' }) "Cuenta Invitado integrada ($($guest.SamAccountName))" `
            $(if ($guest.Enabled) { 'Habilitada' } else { 'Deshabilitada' }) `
            'Deshabilitada.' `
            'Permite acceso al dominio sin credenciales conocidas.' `
            $refs.Guest
    }

    $staleUsers = @($enabledUsers | Where-Object { $_.whenCreated -lt $staleLimit -and ($null -eq $_.LastLogonDate -or $_.LastLogonDate -lt $staleLimit) })
    Add-Finding 'Cuentas' $(if ($staleUsers) { 'AVISO' } else { 'OK' }) 'Usuarios habilitados sin inicio de sesión en 90 días' `
        $(if ($staleUsers) { "$($staleUsers.Count) cuenta(s): $(Format-NameList $staleUsers.SamAccountName)" } else { 'Ninguno' }) `
        'Deshabilitar y, tras un periodo de observación, eliminar las cuentas sin uso.' `
        'Las cuentas olvidadas son objetivos fáciles: nadie nota si se usan y suelen conservar permisos antiguos.' `
        $refs.Stale

    $staleComputers = @($computers | Where-Object { $_.Enabled -and $_.whenCreated -lt $staleLimit -and ($null -eq $_.LastLogonDate -or $_.LastLogonDate -lt $staleLimit) })
    Add-Finding 'Cuentas' $(if ($staleComputers) { 'AVISO' } else { 'OK' }) 'Equipos habilitados sin actividad en 90 días' `
        $(if ($staleComputers) { "$($staleComputers.Count) equipo(s): $(Format-NameList $staleComputers.Name)" } else { 'Ninguno' }) `
        'Deshabilitar y eliminar los equipos retirados.' `
        'Una cuenta de equipo abandonada puede reutilizarse para autenticarse en el dominio.' `
        $refs.Stale

    # ---------------- Directivas del dominio ----------------
    try {
        $policy = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
        Add-Finding 'Directivas del dominio' $(if ($policy.MinPasswordLength -lt 14) { 'AVISO' } else { 'OK' }) 'Longitud mínima de contraseña' `
            "$($policy.MinPasswordLength) caracteres" '14 caracteres o más.' `
            'Las contraseñas cortas caen rápido en ataques de diccionario y fuerza bruta.' $refs.PwdPolicy
        Add-Finding 'Directivas del dominio' $(if (-not $policy.ComplexityEnabled) { 'FALLO' } else { 'OK' }) 'Complejidad de contraseña' `
            $(if ($policy.ComplexityEnabled) { 'Habilitada' } else { 'Deshabilitada' }) 'Habilitada.' `
            'Permite contraseñas triviales.' $refs.PwdPolicy
        Add-Finding 'Directivas del dominio' $(if ($policy.LockoutThreshold -eq 0) { 'FALLO' } else { 'OK' }) 'Umbral de bloqueo de cuenta' `
            $(if ($policy.LockoutThreshold -eq 0) { '0 (las cuentas nunca se bloquean)' } else { "$($policy.LockoutThreshold) intentos" }) `
            'Entre 5 y 10 intentos (la línea base de Microsoft usa 10), con duración de bloqueo de 15 minutos o más.' `
            'Sin bloqueo se puede probar contraseñas contra cualquier cuenta de forma ilimitada (fuerza bruta, password spraying).' $refs.Lockout
        Add-Finding 'Directivas del dominio' $(if ($policy.ReversibleEncryptionEnabled) { 'FALLO' } else { 'OK' }) 'Cifrado reversible en la directiva del dominio' `
            $(if ($policy.ReversibleEncryptionEnabled) { 'Habilitado' } else { 'Deshabilitado' }) 'Deshabilitado.' `
            'Todas las contraseñas nuevas se guardan de forma recuperable en texto claro.' $refs.UnsecureAttr
    }
    catch {
        Write-Status AVISO "no se pudo leer la directiva de contraseñas: $($_.Exception.Message)"
    }

    $maqCheck = 'Equipos que puede unir al dominio un usuario normal (ms-DS-MachineAccountQuota)'
    $maqRecommended = '0, delegando la creación de equipos solo a un grupo concreto sobre una OU.'
    $maqRisk = 'Cualquier usuario puede crear cuentas de equipo, que se usan como pieza en ataques de escalada (delegación basada en recursos, relay Kerberos/NTLM).'
    $maq = $null
    $maqError = $null
    try {
        $maq = (Get-ADObject -Identity $domain.DistinguishedName -Properties 'ms-DS-MachineAccountQuota' -ErrorAction Stop).'ms-DS-MachineAccountQuota'
    }
    catch {
        $maqError = $_.Exception.Message
        Write-Log AVISO "No se pudo leer ms-DS-MachineAccountQuota: $maqError"
    }
    if ($null -eq $maq) {
        $maqActual = if ($maqError) { "Información no accesible ($maqError)" } else { 'Información no accesible (el atributo no tiene valor)' }
        Add-Finding 'Directivas del dominio' 'AVISO' $maqCheck $maqActual $maqRecommended $maqRisk $refs.Maq
    }
    else {
        Add-Finding 'Directivas del dominio' $(if ($maq -gt 0) { 'AVISO' } else { 'OK' }) $maqCheck "$maq" $maqRecommended $maqRisk $refs.Maq
    }

    try {
        $preWin2000 = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member -ErrorAction Stop
        $anonMembers = @($preWin2000.member | Where-Object { $_ -match '^CN=(S-1-5-7|S-1-1-0),' })
        Add-Finding 'Directivas del dominio' $(if ($anonMembers) { 'FALLO' } else { 'OK' }) "Grupo '$($preWin2000.Name)'" `
            $(if ($anonMembers) { "Contiene Anónimo y/o Todos ($($anonMembers.Count))" } else { 'Sin Anónimo ni Todos' }) `
            "Quitar 'Inicio de sesión anónimo' (S-1-5-7) y 'Todos' (S-1-1-0); dejar solo 'Usuarios autenticados'." `
            'Permite enumerar usuarios y grupos del dominio sin credenciales.' $refs.PreWin2000
    }
    catch {
        Write-Status AVISO "no se pudo leer el grupo de compatibilidad pre-Windows 2000: $($_.Exception.Message)"
    }

    try {
        $dsService = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$($rootDse.configurationNamingContext)" -Properties dSHeuristics -ErrorAction Stop
        $heuristics = [string]$dsService.dSHeuristics
        $anonLdap = $heuristics.Length -ge 7 -and $heuristics[6] -eq '2'
        Add-Finding 'Directivas del dominio' $(if ($anonLdap) { 'FALLO' } else { 'OK' }) 'Operaciones LDAP anónimas (dSHeuristics)' `
            $(if ($anonLdap) { "Permitidas (dSHeuristics = $heuristics)" } else { 'Deshabilitadas' }) `
            'Deshabilitadas (7.º carácter de dSHeuristics distinto de 2).' `
            'Cualquiera en la red puede consultar el directorio sin autenticarse.' $refs.AnonLdap
    }
    catch {
        Write-Status AVISO "no se pudo leer dSHeuristics: $($_.Exception.Message)"
    }

    $policiesPath = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies"
    if (Test-Path $policiesPath) {
        $gppHits = @(Get-ChildItem -Path $policiesPath -Recurse -Filter *.xml -ErrorAction SilentlyContinue |
            Select-String -Pattern 'cpassword="[^"]+"' -List |
            ForEach-Object {
                $gpoGuid = ($_.Path -split '\\') | Where-Object { $_ -match '^\{[0-9A-Fa-f-]+\}$' } | Select-Object -First 1
                "$gpoGuid\$(Split-Path $_.Path -Leaf)"
            })
        Add-Finding 'Directivas del dominio' $(if ($gppHits) { 'FALLO' } else { 'OK' }) 'Contraseñas en Preferencias de directiva de grupo (cpassword en SYSVOL)' `
            $(if ($gppHits) { "$($gppHits.Count) archivo(s): $(Format-NameList $gppHits)" } else { 'Ninguna' }) `
            'Eliminar esas preferencias de las GPOs y cambiar las contraseñas que contenían.' `
            'La clave de cifrado de cpassword es pública: cualquier usuario del dominio puede leer SYSVOL y descifrarlas.' $refs.Gpp
    }

    try {
        $recycleBin = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction Stop
        $recycleEnabled = $recycleBin.EnabledScopes.Count -gt 0
        Add-Finding 'Directivas del dominio' $(if ($recycleEnabled) { 'OK' } else { 'AVISO' }) 'Papelera de reciclaje de AD' `
            $(if ($recycleEnabled) { 'Habilitada' } else { 'Deshabilitada' }) 'Habilitada (opción 3 del menú).' `
            'Sin ella, recuperar un objeto borrado por error o por un atacante exige una restauración autoritativa desde copia.' $refs.RecycleBin
    }
    catch {
        Write-Status AVISO "no se pudo consultar la Papelera de reciclaje: $($_.Exception.Message)"
    }

    # ---------------- Configuración de este DC ----------------
    $spooler = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    $spoolerState = if (-not $spooler) { 'OK' } elseif ($spooler.Status -eq 'Running') { 'FALLO' } elseif ("$($spooler.StartType)" -ne 'Disabled') { 'AVISO' } else { 'OK' }
    Add-Finding 'Configuración de este DC' $spoolerState 'Servicio de cola de impresión (Print Spooler)' `
        $(if ($spooler) { "Estado: $($spooler.Status), inicio: $($spooler.StartType)" } else { 'No instalado' }) `
        'Detenido y deshabilitado en los DCs (por GPO).' `
        'Cualquier usuario autenticado puede forzar al DC a autenticarse contra otro equipo (PrinterBug) y exponer la credencial de la cuenta del DC; además ha tenido vulnerabilidades críticas como PrintNightmare.' $refs.Spooler

    try {
        $smbConfig = Get-SmbServerConfiguration -ErrorAction Stop
        Add-Finding 'Configuración de este DC' $(if ($smbConfig.EnableSMB1Protocol) { 'FALLO' } else { 'OK' }) 'Protocolo SMBv1' `
            $(if ($smbConfig.EnableSMB1Protocol) { 'Habilitado' } else { 'Deshabilitado' }) 'Deshabilitado.' `
            'Protocolo obsoleto con vulnerabilidades graves explotadas de forma masiva (p. ej. EternalBlue/WannaCry).' $refs.Smb1
        Add-Finding 'Configuración de este DC' $(if ($smbConfig.RequireSecuritySignature) { 'OK' } else { 'FALLO' }) 'Firma SMB obligatoria en el servidor' `
            $(if ($smbConfig.RequireSecuritySignature) { 'Requerida' } else { 'No requerida' }) 'Requerida.' `
            'Sin firma, el tráfico SMB hacia el DC (SYSVOL, NETLOGON) puede manipularse o retransmitirse (NTLM relay).' $refs.SmbSigning
    }
    catch {
        Write-Status AVISO "no se pudo leer la configuración SMB: $($_.Exception.Message)"
    }

    $ntdsParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    $ldapIntegrity = Get-RegistryValueOrNull -Path $ntdsParams -Name 'LDAPServerIntegrity'
    Add-Finding 'Configuración de este DC' $(if ($ldapIntegrity -eq 2) { 'OK' } else { 'AVISO' }) 'Firma LDAP obligatoria' `
        $(if ($null -eq $ldapIntegrity) { 'No configurada (valor por defecto del sistema)' } elseif ($ldapIntegrity -eq 2) { 'Requerida (2)' } else { "No requerida ($ldapIntegrity)" }) `
        "Requerida (2), por GPO 'Controlador de dominio: requisitos de firma de servidor LDAP'. Antes, revisar los eventos 2889 para detectar clientes sin firma." `
        'Las conexiones LDAP sin firmar pueden interceptarse y modificarse (man-in-the-middle) o usarse en ataques de relay.' $refs.LdapSigning

    $channelBinding = Get-RegistryValueOrNull -Path $ntdsParams -Name 'LdapEnforceChannelBinding'
    Add-Finding 'Configuración de este DC' $(if ($channelBinding -eq 2) { 'OK' } else { 'AVISO' }) 'Enlace de canal LDAP (channel binding)' `
        $(switch ($channelBinding) { 2 { 'Siempre (2)' } 1 { 'Cuando se admita (1)' } 0 { 'Nunca (0)' } default { 'No configurado (valor por defecto del sistema)' } }) `
        'Siempre (2), tras comprobar con los eventos de auditoría que todos los clientes lo admiten.' `
        'Sin channel binding, las autenticaciones sobre LDAPS pueden retransmitirse desde otra conexión (NTLM relay).' $refs.ChannelBind

    $lmLevel = Get-RegistryValueOrNull -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LmCompatibilityLevel'
    # Windows Server 2025 (compilación 26100) ya no incluye NTLMv1
    $lmDefault = if ([Environment]::OSVersion.Version.Build -ge 26100) {
        'No configurado (por defecto 3: el DC acepta LM; NTLMv1 ya no existe en Windows Server 2025)'
    } else {
        'No configurado (por defecto 3: el DC acepta LM y NTLMv1)'
    }
    Add-Finding 'Configuración de este DC' $(if ($lmLevel -eq 5) { 'OK' } else { 'AVISO' }) 'Nivel de autenticación LAN Manager' `
        $(if ($null -eq $lmLevel) { $lmDefault } else { "$lmLevel" }) `
        '5: enviar solo NTLMv2 y rechazar LM y NTLM. Antes, auditar el uso de NTLMv1.' `
        'LM y NTLMv1 son criptográficamente débiles: sus respuestas se pueden crackear o retransmitir con facilidad.' $refs.Ntlm

    # ---------------- Informe ----------------
    Write-Host ""
    foreach ($group in ($findings | Group-Object Categoria)) {
        Write-Host "--- $($group.Name) ---" -ForegroundColor Cyan
        foreach ($f in $group.Group) {
            if ($f.Estado -eq 'OK') {
                Write-Status OK "$($f.Comprobacion) -> $($f.Actual)"
                continue
            }
            Write-Status $f.Estado $f.Comprobacion
            Write-Host "      Estado actual : $($f.Actual)"
            Write-Host "      Recomendado   : $($f.Recomendado)"
            Write-Host "      Riesgo        : $($f.Riesgo)"
            Write-Log $f.Estado "Detalle de '$($f.Comprobacion)': actual = $($f.Actual) | recomendado = $($f.Recomendado)"
            $urls = @($f.Referencia -split '\s*\|\s*')
            Write-Host "      Más info      : $($urls[0])" -ForegroundColor DarkCyan
            foreach ($url in ($urls | Select-Object -Skip 1)) {
                Write-Host "                      $url" -ForegroundColor DarkCyan
            }
        }
        Write-Host ""
    }

    $fails = @($findings | Where-Object { $_.Estado -eq 'FALLO' }).Count
    $warns = @($findings | Where-Object { $_.Estado -eq 'AVISO' }).Count
    $oks   = @($findings | Where-Object { $_.Estado -eq 'OK' }).Count
    Write-Host "=== Resumen: $fails fallo(s), $warns aviso(s), $oks correcto(s) ===" -ForegroundColor Cyan
    Write-Log INFO "Revisión de seguridad finalizada: $fails fallo(s), $warns aviso(s), $oks correcto(s)."
    Write-Host "No se ha modificado nada: corrige cada punto siguiendo su enlace de referencia." -ForegroundColor DarkGray

    if (Read-YesNo "¿Exportar el informe a CSV?") {
        Write-Log ACCION "Exportando el informe de seguridad a CSV."
        $folder = [Environment]::GetFolderPath('Desktop')
        if (-not $folder -or -not (Test-Path $folder)) { $folder = $env:TEMP }
        $csvPath = Join-Path $folder "SeguridadAD_$($domain.DNSRoot)_$(Get-Date -Format 'yyyyMMdd_HHmm').csv"
        try {
            $findings | Export-Csv -Path $csvPath -NoTypeInformation -Delimiter ';' -Encoding UTF8 -ErrorAction Stop
            Write-Status OK "informe guardado en $csvPath"
        }
        catch {
            Write-Status FALLO "no se pudo guardar el informe: $($_.Exception.Message)"
        }
    }
}

# ============================================================
# Tarea 8: comprobación de la copia de seguridad de Active Directory (solo lectura)
# ============================================================
function Test-ADBackupStatus {
    Write-Host ""
    Write-Host "=== Copia de seguridad de Active Directory (solo lectura: no se realiza ningún cambio) ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la comprobación de la copia de seguridad de AD (solo lectura)."

    try {
        $rootDse = Get-ADRootDSE -ErrorAction Stop
        $localFqdn = Get-LocalFqdn
    }
    catch {
        Write-Host "ERROR: no se pudo consultar el directorio: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar el directorio: $($_.Exception.Message)"
        return
    }

    $tombstoneDays = 60
    try {
        $dsService = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$($rootDse.configurationNamingContext)" -Properties tombstoneLifetime -ErrorAction Stop
        if ($dsService.tombstoneLifetime) { $tombstoneDays = [int]$dsService.tombstoneLifetime }
    }
    catch {
        Write-Log AVISO "No se pudo leer tombstoneLifetime: se asumen $tombstoneDays días. $($_.Exception.Message)"
    }
    Write-Host "Vida útil de los tombstones: $tombstoneDays días (una copia más antigua no se puede restaurar)." -ForegroundColor DarkGray
    Write-Log INFO "Vida útil de los tombstones: $tombstoneDays días."

    Write-Host "`nÚltima copia registrada por Active Directory (por partición)" -ForegroundColor DarkCyan
    $backupProblems = $false
    foreach ($nc in $rootDse.namingContexts) {
        try {
            $meta = Get-ADReplicationAttributeMetadata -Object $nc -Server $localFqdn -Properties dSASignature -ErrorAction Stop |
                Where-Object { $_.AttributeName -eq 'dSASignature' } | Select-Object -First 1
            $created = (Get-ADObject -Identity $nc -Server $localFqdn -Properties whenCreated -ErrorAction Stop).whenCreated
        }
        catch {
            $backupProblems = $true
            Write-Status AVISO "${nc}: no se pudo leer la metadata ($($_.Exception.Message))."
            continue
        }

        $lastBackup = $null
        if ($meta -and ($meta.LastOriginatingChangeTime - $created).TotalHours -gt 1) {
            $lastBackup = $meta.LastOriginatingChangeTime
        }

        if (-not $lastBackup) {
            $backupProblems = $true
            Write-Status FALLO "${nc}: nunca se ha hecho una copia."
            continue
        }
        $age = [int]((Get-Date) - $lastBackup).TotalDays
        if ($age -gt $tombstoneDays) {
            $backupProblems = $true
            Write-Status FALLO "${nc}: $lastBackup (hace $age días; supera la vida útil de los tombstones, no es restaurable)."
        }
        elseif ($age -gt 7) {
            $backupProblems = $true
            Write-Status AVISO "${nc}: $lastBackup (hace $age días)."
        }
        else {
            Write-Status OK "${nc}: $lastBackup (hace $age días)."
        }
    }

    Write-Host ""
    if ($backupProblems) {
        Write-Status AVISO "haz una copia de este DC con Veeam, con 'Application-aware processing' activado en el trabajo."
        Write-Host "    - El trabajo necesita credenciales de invitado con permisos de administrador del dominio (o PowerShell Direct en Hyper-V)"
        Write-Host "      para que Veeam use VSS dentro del DC."
        Write-Host "    - Sin Application-aware processing la copia no es coherente para AD y no queda registrada aquí. Si ya hay un trabajo"
        Write-Host "      de Veeam y esta comprobación no ve la copia, revisa esa opción y los avisos de VSS del trabajo."
        Write-Host "    - Programa la copia al menos una vez al día: una copia de más de $tombstoneDays días no se puede restaurar."
    }
    else {
        Write-Status OK "todas las particiones tienen una copia de los últimos 7 días."
    }
    Write-Log INFO "Comprobación de la copia de seguridad de AD finalizada."
}

# ============================================================
# Menú principal
# ============================================================
function Show-Menu {
    Clear-Host
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host "  CONSOLA DE ADMINISTRACIÓN - CONTROLADOR DE DOMINIO" -ForegroundColor Cyan
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host " 1. Ejecutar validaciones de salud / replicación del DC"
    Write-Host " 2. Crear usuario administrador (adm.solitium) [ejecuta validaciones antes, bloqueante]"
    Write-Host " 3. Habilitar Papelera de Reciclaje de Active Directory"
    Write-Host " 4. Auditar miembros de grupos privilegiados"
    Write-Host " 5. Comprobaciones de DNS"
    Write-Host " 6. Configuración NTP"
    Write-Host " 7. Revisión de seguridad de Active Directory [solo lectura]"
    Write-Host " 8. Comprobar la copia de seguridad de Active Directory [solo lectura]"
    Write-Host " 0. Salir"
    Write-Host "=================================================="
}

function Start-AdminConsole {
    trap { Write-Log ERROR "Error no controlado: $($_.Exception.Message) ($($_.InvocationInfo.PositionMessage -replace '\s+', ' '))"; break }
    Write-Log INFO "===== Inicio de sesión de ConfigNuevoDC.ps1 | log: $script:LogFile ====="
    if (-not (Test-Prerequisites)) {
        Write-Log ERROR "Fin de la sesión: no se cumplen las comprobaciones previas."
        Write-Host "Log de esta sesión: $script:LogFile" -ForegroundColor Cyan
        return
    }

    $continuar = $true
    while ($continuar) {
        Show-Menu
        $choice = Read-Host "Selecciona una tarea"
        Write-Log INFO "Menú principal: opción seleccionada '$choice'."

        switch ($choice) {
            '1' { Test-DCHealth | Out-Null }
            '2' { New-PrivilegedAdminUser }
            '3' { Enable-ADRecycleBinTask }
            '4' { Get-PrivilegedGroupAudit }
            '5' { Test-DnsConfiguration }
            '6' { Set-NtpConfigurationTask }
            '7' { Test-ADSecurityPosture }
            '8' { Test-ADBackupStatus }
            '0' { $continuar = $false }
            default { Write-Host "Opción no válida." -ForegroundColor Red }
        }

        if ($continuar -and $choice -ne '0') {
            Write-Host ""
            $again = Read-Host "¿Volver al menú principal? (S/N)"
            if ($again -notmatch '^[sS]') {
                Write-Log INFO "El operador decidió no volver al menú principal."
                $continuar = $false
            }
        }
    }

    Write-Log INFO "===== Fin de sesión de ConfigNuevoDC.ps1 ====="
    Write-Host "Saliendo..." -ForegroundColor Cyan
    Write-Host "Log de esta sesión: $script:LogFile" -ForegroundColor Cyan
}

Start-AdminConsole