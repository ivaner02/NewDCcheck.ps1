# ============================================================
# Registro (log) de actividad
# ============================================================
# Sin $PSScriptRoot (ejecución en memoria desde el lanzador) el log va a ProgramData, común a todos los administradores
$script:LogFolder = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'Logs' } else { Join-Path $env:ProgramData 'ConfigNuevoDC\Logs' }
$script:LogFile = Join-Path $script:LogFolder "ConfigNuevoDC_$(Get-Date -Format 'yyyyMMdd').log"
$script:LogWarningShown = $false
# Ejecutado en memoria, el ámbito 'script' es el global de la ventana y sobrevive al script: lo que se guarda por sesión
# se vacía aquí para que un segundo lanzamiento en la misma ventana no reutilice lo del anterior
$script:RunContext = $null
$script:RunContextRetry = $null
$script:OsInfo = $null

# Resumen de la sesión (opción 10 y al salir): lo que ha averiguado cada tarea, en una sección por tarea que se
# sustituye al repetirla; los cambios hechos; el último resultado de cada puerto probado y el motivo de cada DC caído
$script:SessionSections = @{}
$script:SessionChanges = New-Object System.Collections.Generic.List[object]
# Opciones interrumpidas por un error que la tarea no había previsto (se capturan en el menú)
$script:SessionTaskErrors = New-Object System.Collections.Generic.List[object]
$script:SessionPorts = @{}
$script:SessionDownReasons = @{}
# Sección de la tarea en curso que recoge sus avisos (Write-Status) y sus FALLO y ERROR (Write-Log)
$script:SessionCaptureKey = $null

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Level,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Message
    )
    if ($script:SessionCaptureKey -and $Level -in 'FALLO', 'ERROR') { Add-SessionLine -Key $script:SessionCaptureKey -Level $Level -Text $Message }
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
    # Desde Windows Server 2016 (PowerShell 5.1 de serie) están todas las opciones. En versiones anteriores, el modo limitado
    # (solo la opción 2) necesita PowerShell 3.0 o posterior: 2012 trae la 3.0 y 2012 R2, la 4.0. Con la 2.0 (2008 R2 sin
    # WMF) el script no llega a ejecutarse: PowerShell no puede ni leerlo.
    $osInfo = Get-OsInfo
    $minimum = if ($osInfo.Build -gt 0 -and $osInfo.Build -lt $script:FirstFullBuild) { [version]'3.0' } else { [version]'5.1' }
    if ($PSVersionTable.PSVersion -lt $minimum) {
        Write-Host "ERROR: en $($osInfo.Caption) este script necesita PowerShell $minimum y este equipo tiene la versión $($PSVersionTable.PSVersion)." -ForegroundColor Red
        Write-Host "Instala Windows Management Framework $minimum o posterior (la 5.1 necesita .NET Framework 4.5.2 o posterior y reiniciar)." -ForegroundColor Red
        Write-Log ERROR "Comprobación previa fallida: PowerShell $($PSVersionTable.PSVersion) (se necesita $minimum)."
        return $false
    }

    # Con AppLocker o WDAC la consola puede quedar en modo de lenguaje restringido: fallarían en silencio
    # la comprobación de puertos (todos los DCs parecerían caídos), la Papelera (LDAP directo) y la contraseña manual
    $languageMode = "$($ExecutionContext.SessionState.LanguageMode)"
    if ($languageMode -ne 'FullLanguage') {
        Write-Host "ERROR: PowerShell está en modo de lenguaje '$languageMode' (por AppLocker o WDAC) y este script necesita 'FullLanguage'." -ForegroundColor Red
        Write-Host "Ejecútalo desde una ruta permitida por la directiva o fírmalo con un certificado de confianza." -ForegroundColor Red
        Write-Log ERROR "Comprobación previa fallida: modo de lenguaje '$languageMode' (se necesita FullLanguage)."
        return $false
    }

    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        Write-Host "ERROR: el módulo 'ActiveDirectory' no está disponible en este equipo." -ForegroundColor Red
        Write-Host "Instálalo con: Install-WindowsFeature RSAT-AD-PowerShell (en el DC) o vía RSAT en cliente." -ForegroundColor Red
        Write-Log ERROR "Comprobación previa fallida: el módulo ActiveDirectory no está disponible."
        return $false
    }

    $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentIdentity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host "ERROR: este script debe ejecutarse en una consola elevada (Ejecutar como administrador)." -ForegroundColor Red
        Write-Log ERROR "Comprobación previa fallida: la consola no se está ejecutando como administrador."
        return $false
    }

    # Los cmdlets de AD hablan con el servicio ADWS (Servicios web de Active Directory). Si el de este DC está parado,
    # buscan otro DC: las comprobaciones describirían ese otro DC y la cuenta no se podría crear aquí.
    $adws = Get-Service -Name ADWS -ErrorAction SilentlyContinue
    if ($adws -and $adws.Status -ne 'Running') {
        $adwsStartType = Get-ServiceStartType -Service $adws
        Write-Host "AVISO: el servicio 'Servicios web de Active Directory' (ADWS) de este DC está '$($adws.Status)' (inicio: $adwsStartType)." -ForegroundColor Yellow
        Write-Host "       Sin él, los cmdlets de AD consultan otro DC y la cuenta no se puede crear en este." -ForegroundColor Yellow
        Write-Log AVISO "El servicio ADWS de este DC está '$($adws.Status)' (inicio: $adwsStartType)."
        $startPrompt = if ($adwsStartType -eq 'Disabled') { '¿Arrancar el servicio ADWS ahora (y pasarlo a inicio automático)?' } else { '¿Arrancar el servicio ADWS ahora?' }
        if (Read-YesNo $startPrompt -DefaultYes) {
            try {
                Write-Log ACCION "Arrancando el servicio ADWS."
                if ($adwsStartType -eq 'Disabled') { Set-Service -Name ADWS -StartupType Automatic -ErrorAction Stop }
                Start-Service -Name ADWS -ErrorAction Stop
                # El servicio tarda unos segundos en atender en el puerto 9389
                $deadline = (Get-Date).AddSeconds(60)
                $adwsListening = Test-TcpPort -ComputerName 'localhost' -Port 9389
                while (-not $adwsListening -and (Get-Date) -lt $deadline) {
                    Start-Sleep -Seconds 3
                    $adwsListening = Test-TcpPort -ComputerName 'localhost' -Port 9389
                }
                if ($adwsListening) { Write-Status OK "servicio ADWS en marcha." -Indent 0 }
                else { Write-Status INFO "servicio ADWS arrancado, pero aún no responde en el puerto 9389." -Indent 0 }
                Add-SessionChange "Servicio ADWS de este DC arrancado$(if ($adwsStartType -eq 'Disabled') { ' y pasado a inicio automático' })."
            }
            catch {
                Write-Status FALLO "no se pudo arrancar ADWS: $($_.Exception.Message)" -Indent 0
            }
        }
        else {
            Write-Log INFO "El operador decidió no arrancar el servicio ADWS."
        }
    }

    # El módulo se carga después de revisar ADWS: en PowerShell 3.0 y 4.0, con ADWS parado, la carga falla y no se
    # llegaría a ofrecer arrancarlo
    $load = Import-ADModule
    if ($load.Error) {
        Write-Host "ERROR: no se pudo cargar el módulo 'ActiveDirectory': $($load.Error)" -ForegroundColor Red
        Write-Log ERROR "Comprobación previa fallida: no se pudo cargar el módulo ActiveDirectory: $($load.Error)"
        return $false
    }
    $adwsRunning = $adws -and (Get-Service -Name ADWS -ErrorAction SilentlyContinue).Status -eq 'Running'
    if (-not $load.Ready -and $adwsRunning) {
        # ADWS en marcha que aún no atiende el directorio: pasa durante un par de minutos después de arrancar el DC
        # o el servicio (evento 1202 de ADWS y, cuando ya lo atiende, el 1200). Se espera en lugar de parar.
        $bootText = ''
        try {
            $uptime = (Get-Date) - (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
            if ($uptime.TotalMinutes -lt 30) { $bootText = " (este DC arrancó hace $(Format-Age $uptime))" }
        }
        catch { }
        $waitText = if ($script:AdwsWaitSeconds -ge 120) { "$([int]($script:AdwsWaitSeconds / 60)) minutos" } else { "$($script:AdwsWaitSeconds) s" }
        Write-Host "AVISO: los Servicios web de Active Directory (ADWS) de este DC están en marcha, pero aún no atienden el directorio$bootText." -ForegroundColor Yellow
        Write-Host "       Es normal durante unos minutos después de arrancar el DC o el servicio." -ForegroundColor Yellow
        Write-Log AVISO "ADWS está en marcha pero aún no atiende el directorio$bootText. Se espera hasta $waitText."
        Write-Host "       Esperando hasta $waitText (Ctrl+C para salir)" -NoNewline -ForegroundColor Yellow
        $waitStart = Get-Date
        $deadline = $waitStart.AddSeconds($script:AdwsWaitSeconds)
        while (-not $load.Ready -and -not $load.Error -and (Get-Date) -lt $deadline) {
            Start-Sleep -Seconds $script:AdwsRetrySeconds
            Write-Host '.' -NoNewline -ForegroundColor Yellow
            $load = Import-ADModule -Reload
        }
        Write-Host ''
        $waited = [int]((Get-Date) - $waitStart).TotalSeconds
        if ($load.Ready) {
            Write-Status OK "ADWS ya atiende el directorio (al cabo de $waited s)." -Indent 0
        }
        elseif ($load.Error) {
            Write-Host "ERROR: no se pudo cargar el módulo 'ActiveDirectory': $($load.Error)" -ForegroundColor Red
            Write-Log ERROR "Comprobación previa fallida: no se pudo cargar el módulo ActiveDirectory: $($load.Error)"
            return $false
        }
        else {
            $reason = "sigue sin atender el directorio al cabo de $waited s"
            Write-Host "ERROR: ADWS $reason." -ForegroundColor Red
            Write-Host "Revisa los eventos de ADWS (Visor de eventos > Registros de aplicaciones y servicios > Active Directory Web Services):" -ForegroundColor Red
            Write-Host "el 1202 indica que aún no atiende el directorio y el 1200, que ya lo atiende. Si no cambia, reinicia el servicio" -ForegroundColor Red
            Write-Host "(Restart-Service ADWS), espera un par de minutos y vuelve a ejecutar el script." -ForegroundColor Red
            Write-Log ERROR "Comprobación previa fallida: ADWS $reason."
            return $false
        }
    }
    elseif (-not $load.Ready) {
        # Sin ADWS en este equipo, o parado: el módulo busca otro DC con ADWS y ninguno ha respondido
        $cause = if ($adws) { 'el servicio ADWS de este DC está parado y ningún otro DC ha respondido por ADWS (puerto 9389)' }
                 else { 'ningún DC ha respondido por los Servicios web de Active Directory (ADWS, puerto 9389)' }
        $remedy = if ($adws) { 'Arranca ADWS (Start-Service ADWS)' } else { 'Comprueba que hay un DC accesible con ADWS en marcha' }
        if (-not $load.Loaded) {
            Write-Host "ERROR: no se pudo cargar el módulo 'ActiveDirectory': $cause." -ForegroundColor Red
            Write-Host "$remedy, espera un par de minutos y vuelve a ejecutar el script." -ForegroundColor Red
            Write-Log ERROR "Comprobación previa fallida: no se pudo cargar el módulo ActiveDirectory: $cause."
            return $false
        }
        Write-Host "AVISO: $cause. Las opciones que consultan AD fallarán." -ForegroundColor Yellow
        Write-Host "       $remedy y vuelve a ejecutar el script." -ForegroundColor Yellow
        Write-Log AVISO "Módulo ActiveDirectory cargado sin la unidad AD: $cause."
    }
    Write-Log INFO "Módulo ActiveDirectory cargado."
    Write-Log INFO "Comprobaciones previas superadas (módulo AD disponible, consola elevada)."
    return $true
}

# Espera máxima a que ADWS atienda el directorio en las comprobaciones previas, y cada cuánto se reintenta (segundos)
$script:AdwsWaitSeconds = 300
$script:AdwsRetrySeconds = 10

# Carga el módulo ActiveDirectory. Al cargarse, crea la unidad AD: contra el ADWS de este DC o, si no está en marcha
# o el equipo no es un DC, contra el de otro DC. Si ADWS no atiende el directorio, en PowerShell 3.0 y 4.0 la carga
# falla (InitializeDefaultDrives) y en la 5.1 termina con una advertencia y sin la unidad AD:. Devuelve Ready (el
# módulo puede usar ADWS), Loaded (el módulo está cargado) y Error (otro error al cargarlo).
# -Reload lo descarga antes: si ya estaba cargado sin la unidad AD:, cargarlo otra vez no hace nada.
function Import-ADModule {
    param([switch]$Reload)
    $state = [PSCustomObject]@{ Ready = $false; Loaded = $false; Error = $null }
    if ($Reload) { Remove-Module -Name ActiveDirectory -Force -ErrorAction SilentlyContinue }
    try {
        Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    }
    catch {
        # El nombre de la operación no se traduce: vale en cualquier idioma
        if ("$($_.Exception.Message)" -notmatch 'InitializeDefaultDrives') { $state.Error = $_.Exception.Message }
        return $state
    }
    $state.Loaded = $true
    # Con ADPS_LoadDefaultDrive = 0 el módulo no crea la unidad AD: a propósito; entonces se da por bueno
    $state.Ready = $env:ADPS_LoadDefaultDrive -eq '0' -or
                   [bool](Get-PSDrive -Name AD -PSProvider ActiveDirectory -ErrorAction SilentlyContinue)
    return $state
}

# Versiones de Windows Server (número de compilación) en las que se ha probado el script, como DC escribible y como RODC,
# en dominios raíz e hijo, con PowerShell 5.1
$script:TestedBuilds = @(14393, 17763, 20348, 26100)
$script:TestedVersionsText = 'Windows Server 2016, 2019, 2022 y 2025'
# Antes de Windows Server 2016 el script funciona en modo limitado: solo crea la cuenta (opción 2), para tenerla nada más
# llegar a un entorno antiguo; el resto se hace en el DC nuevo. Probado en Windows Server 2012 R2 con PowerShell 4.0.
$script:FirstFullBuild = 14393
$script:LegacyTestedBuilds = @(9600)
$script:LegacyOptions = @('2', '10', '0')

# Sistema operativo de este equipo. Se lee una vez por sesión.
function Get-OsInfo {
    if ($script:OsInfo) { return $script:OsInfo }
    # Caption: nombre completo y compilación. ShortName: 'Windows Server 2012 R2' en un servidor de versión conocida; el
    # nombre completo varía con el idioma y la edición ('Evaluación de Windows Server 2012 R2 Standard')
    $info = [PSCustomObject]@{ ShortName = 'sistema no identificado'; Caption = 'sistema no identificado'; Build = 0; ProductType = 0 }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $name = ($os.Caption -replace '^Microsoft\s+', '').Trim()
        $info.Caption = "$name (compilación $($os.BuildNumber))"
        $info.Build = [int]$os.BuildNumber
        $info.ProductType = [int]$os.ProductType
        $versionName = Get-ServerVersionName -Build $info.Build
        $info.ShortName = if ($info.ProductType -ne 1 -and $versionName) { "Windows Server $versionName" } else { $name }
    }
    catch {
        Write-Log AVISO "No se pudo leer la versión del sistema operativo: $($_.Exception.Message)"
    }
    $script:OsInfo = $info
    return $info
}

# Tipo de inicio de un servicio (Automatic, Manual, Disabled...). ServiceController.StartType necesita .NET 4.6.1, que
# no está de serie antes de Windows Server 2016: entonces se lee en WMI, donde 'Auto' equivale a 'Automatic'.
function Get-ServiceStartType {
    param([Parameter(Mandatory)]$Service)
    if ($null -ne $Service.StartType) { return "$($Service.StartType)" }
    try {
        $mode = (Get-CimInstance -ClassName Win32_Service -Filter "Name='$($Service.Name)'" -ErrorAction Stop).StartMode
        if ($mode -eq 'Auto') { return 'Automatic' }
        return "$mode"
    }
    catch {
        return 'desconocido'
    }
}

# Une una lista como en un texto: 'a', 'a y b', 'a, b y c'
function Join-SpanishList {
    param([string[]]$Items)
    $list = @($Items | Where-Object { $_ })
    if ($list.Count -le 1) { return ($list -join '') }
    return "$($list[0..($list.Count - 2)] -join ', ') y $($list[-1])"
}

# Nombre de una versión de Windows Server por su número de compilación; $null si no es una conocida
function Get-ServerVersionName {
    param([int]$Build)
    $names = @{
        3790 = '2003'; 6001 = '2008'; 6002 = '2008'; 6003 = '2008'; 7600 = '2008 R2'; 7601 = '2008 R2'; 9200 = '2012'; 9600 = '2012 R2'
        14393 = '2016'; 17763 = '2019'; 20348 = '2022'; 26100 = '2025'
    }
    return $names[$Build]
}

# Dónde se ejecuta el script y con qué permisos. Se calcula una vez por sesión.
# Los grupos salen del token de la sesión (incluye grupos anidados): un cambio de pertenencia
# no cuenta hasta volver a iniciar sesión, igual que para el resto de herramientas de Windows.
# Si alguna consulta falla (p. ej., un fallo pasajero de ADWS), el contexto queda marcado como incompleto y se vuelve
# a calcular pasados 30 s: así un fallo al arrancar no deja bloqueada la opción 2 toda la sesión.
function Get-RunContext {
    if ($script:RunContext -and (-not $script:RunContext.Incomplete -or (Get-Date) -lt $script:RunContextRetry)) { return $script:RunContext }
    $context = [PSCustomObject]@{
        Incomplete      = $false
        Computer        = $env:COMPUTERNAME
        IsDC            = $false
        IsRODC          = $false
        IsWritableDC    = $false
        DomainAdmin     = $false
        EnterpriseAdmin = $false
        SchemaAdmin     = $false
        # Sistema operativo, si es una de las versiones en las que se ha probado el script y si es anterior a
        # Windows Server 2016 (modo limitado: solo la opción 2)
        OsName          = 'sistema no identificado'
        OsCaption       = 'sistema no identificado'
        OsBuild         = 0
        OsTested        = $false
        LegacyOs        = $false
    }
    $os = Get-OsInfo
    $context.OsName = $os.ShortName
    $context.OsCaption = $os.Caption
    $context.OsBuild = $os.Build
    $context.OsTested = $os.Build -in $script:TestedBuilds
    $context.LegacyOs = $os.Build -gt 0 -and $os.Build -lt $script:FirstFullBuild
    try {
        $context.Computer = Get-LocalFqdn
        $context.IsDC = $os.ProductType -eq 2
        if ($context.IsDC) {
            $context.IsRODC = [bool](Get-ADDomainController -Identity $context.Computer -ErrorAction Stop).IsReadOnly
        }
        $context.IsWritableDC = $context.IsDC -and -not $context.IsRODC
    }
    catch {
        $context.Incomplete = $true
        Write-Log AVISO "No se pudo determinar si este equipo es un DC escribible: $($_.Exception.Message)"
    }
    try {
        $tokenSids = @([Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value })
        $localDomain = Get-ADDomain -ErrorAction Stop
        $domainSid = $localDomain.DomainSID.Value
        $context.DomainAdmin = $tokenSids -contains "$domainSid-512"
        # Enterprise Admins y Schema Admins pertenecen al dominio raíz del bosque. Su SID se lee, si se puede, en el
        # objeto de confianza con el raíz que hay en este dominio: consultar el raíz con el localizador espera ~40 s
        # si su DNS no responde (p. ej., un dominio hijo cuyo DNS solo reenvía a un DC del raíz que está apagado)
        $rootDomain = (Get-ADForest -ErrorAction Stop).RootDomain
        $rootSid = $null
        if ($rootDomain -eq $localDomain.DNSRoot) { $rootSid = $domainSid }
        else {
            $trust = Get-ADObject -LDAPFilter "(&(objectClass=trustedDomain)(trustPartner=$rootDomain))" -Properties securityIdentifier -ErrorAction SilentlyContinue |
                Select-Object -First 1
            if ($trust.securityIdentifier) { $rootSid = (New-Object Security.Principal.SecurityIdentifier($trust.securityIdentifier, 0)).Value }
        }
        if (-not $rootSid) { $rootSid = (Get-ADDomain -Identity $rootDomain -Server $rootDomain -ErrorAction Stop).DomainSID.Value }
        $context.EnterpriseAdmin = $tokenSids -contains "$rootSid-519"
        $context.SchemaAdmin = $tokenSids -contains "$rootSid-518"
    }
    catch {
        $context.Incomplete = $true
        Write-Log AVISO "No se pudieron determinar los grupos del usuario: $($_.Exception.Message)"
    }
    Write-Log INFO ("Contexto: equipo {0} | DC={1} RODC={2} | Domain Admins={3} Enterprise Admins={4} Schema Admins={5}{6}" -f
        $context.Computer, $context.IsDC, $context.IsRODC, $context.DomainAdmin, $context.EnterpriseAdmin, $context.SchemaAdmin,
        $(if ($context.Incomplete) { ' | incompleto: se volverá a leer' }))
    $script:RunContextRetry = (Get-Date).AddSeconds(30)
    $script:RunContext = $context
    return $context
}

# Comprueba los requisitos de una tarea antes de empezar, para no fallar a medias.
# Enterprise Admins cuenta como administrador de cualquier dominio del bosque (es miembro de sus Administradores).
function Test-TaskRequirement {
    param(
        [Parameter(Mandatory)][string]$Task,
        [switch]$OnDC,
        [switch]$WritableDC,
        [switch]$DomainAdmin,
        [switch]$EnterpriseAdmin,
        # Sección del resumen de la sesión donde se anota el motivo (las tareas que recogen solas sus fallos no la necesitan)
        [string]$SessionKey
    )
    $context = Get-RunContext
    $missing = @()
    if (($OnDC -or $WritableDC) -and -not $context.IsDC) {
        $missing += 'ejecutarse en un controlador de dominio (este equipo no lo es)'
    }
    elseif ($WritableDC -and $context.IsRODC) {
        $missing += 'un DC escribible (este es un DC de solo lectura, RODC)'
    }
    if ($DomainAdmin -and -not ($context.DomainAdmin -or $context.EnterpriseAdmin)) {
        $missing += "pertenecer a 'Domain Admins' (Admins. del dominio)"
    }
    if ($EnterpriseAdmin -and -not $context.EnterpriseAdmin) {
        $missing += "pertenecer a 'Enterprise Admins' (Administradores de empresas)"
    }
    if ($missing.Count -eq 0) { return $true }
    Write-Host ""
    Write-Host "No se puede ejecutar '$Task': requiere $($missing -join ' y ')." -ForegroundColor Red
    Write-Log FALLO "Tarea '$Task' no ejecutada: requiere $($missing -join ' y ')."
    if ($SessionKey) { Add-SessionLine -Key $SessionKey -Level FALLO -Text "No se ha ejecutado: requiere $($missing -join ' y ')." }
    return $false
}

# Transcripción de PowerShell activada por directiva: todo lo que se muestra en pantalla queda en un archivo de texto
function Get-TranscriptionPolicy {
    foreach ($root in 'HKLM:', 'HKCU:') {
        $path = "$root\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"
        if ((Get-RegistryValueOrNull -Path $path -Name 'EnableTranscripting') -eq 1) {
            $folder = Get-RegistryValueOrNull -Path $path -Name 'OutputDirectory'
            return [PSCustomObject]@{ Folder = $(if ($folder) { $folder } else { 'Documentos del usuario' }) }
        }
    }
    return $null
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
    # Los FALLO llegan al resumen a través de Write-Log
    if ($script:SessionCaptureKey -and $Status -eq 'AVISO') { Add-SessionLine -Key $script:SessionCaptureKey -Level 'AVISO' -Text $Message }
    Write-Log -Level $Status -Message $Message
}

function Read-YesNo {
    param([Parameter(Mandatory)][string]$Prompt, [switch]$DefaultYes)
    if ($DefaultYes) {
        $answer = Read-Host "$Prompt (S/n)"
        return ([string]::IsNullOrWhiteSpace($answer) -or $answer -match '^\s*[sS]')
    }
    return ((Read-Host "$Prompt (S/N)") -match '^\s*[sS]')
}

# Si una tecla cuenta como "cualquier tecla" para volver al menú. No cuentan Mayús, Ctrl, Alt, AltGr, Windows, la tecla
# de menú contextual, Pausa, los bloqueos (Mayús, Num, Despl) ni las teclas multimedia y del navegador, solas o con Ctrl o Alt
# pulsadas: así, cambiar de ventana (Alt+Tab) o pulsar Mayús no vuelve al menú, que borra la pantalla con el resultado.
# $Key es un KeyInfo de $Host.UI.RawUI.ReadKey().
function Test-MenuKey {
    param([Parameter(Mandatory)]$Key)
    $ignored = @(16..20) + @(91..93) + @(144, 145) + @(166..183)
    if ($Key.VirtualKeyCode -eq 0 -or $Key.VirtualKeyCode -in $ignored) { return $false }
    if ("$($Key.ControlKeyState)" -match 'CtrlPressed|AltPressed') { return $false }
    return $true
}

# Espera a que se pulse una tecla para volver al menú. Solo la consola de PowerShell (también en Windows Terminal) lee
# teclas sueltas; en ISE, en una sesión remota o en otro host, o si la lectura falla, se pide Enter.
function Wait-AnyKey {
    param([string]$Action = 'volver al menú')
    if ($Host.Name -eq 'ConsoleHost') {
        try {
            $rawUI = $Host.UI.RawUI
            # Descarta lo pulsado mientras se ejecutaba la tarea (p. ej., Enter durante una espera): si no, se volvería
            # al menú en el acto y la pantalla se borraría antes de leer el resultado
            $rawUI.FlushInputBuffer()
            Write-Host "Pulsa cualquier tecla para $Action..." -NoNewline
            do { $key = $rawUI.ReadKey('NoEcho,IncludeKeyDown') } until (Test-MenuKey $key)
            Write-Host ''
            return
        }
        catch {
            Write-Host ''
            Write-Log INFO "No se pudo leer una tecla suelta ($($_.Exception.Message)): se pide Enter."
        }
    }
    $null = Read-Host "Pulsa Enter para $Action"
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
    param([Parameter(Mandatory)]$Domain, [Parameter(Mandatory)][string]$Server)
    try {
        # Del mismo DC donde se creará la cuenta: una OU recién creada en otro DC puede no existir aún aquí
        $ous = @(Get-ADOrganizationalUnit -Filter * -Properties CanonicalName -Server $Server -ErrorAction Stop |
            Where-Object { $_.DistinguishedName -ne $Domain.DomainControllersContainer } |
            Sort-Object CanonicalName)
    }
    catch {
        Write-Host "ERROR: no se pudo obtener la lista de OUs: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo obtener la lista de OUs: $($_.Exception.Message)"
        return $null
    }

    # Por defecto, donde está el grupo Domain Admins (RID 512): el contenedor 'Users' en un dominio sin modificar,
    # o la OU de administración si la organización ha movido allí sus grupos privilegiados
    $defaultPath = $Domain.UsersContainer
    $adminsName = 'Domain Admins'
    try {
        $adminsGroup = Get-ADGroup -Identity "$($Domain.DomainSID)-512" -Server $Server -ErrorAction Stop
        $adminsName = $adminsGroup.Name
        $defaultPath = $adminsGroup.DistinguishedName -replace '^(?:\\.|[^,])+,', ''
    }
    catch {
        Write-Log AVISO "No se pudo localizar el grupo Domain Admins; ubicación por defecto: $defaultPath. $($_.Exception.Message)"
    }
    $defaultLabel = if ($defaultPath -eq $Domain.UsersContainer) {
        "Contenedor 'Users', junto a '$adminsName' (por defecto; no es una OU: no admite GPOs ni delegación)"
    }
    else {
        $canonical = try { (Get-ADObject -Identity $defaultPath -Properties CanonicalName -Server $Server -ErrorAction Stop).CanonicalName } catch { $defaultPath }
        "$($canonical.Substring($canonical.IndexOf('/') + 1)), junto a '$adminsName' (por defecto)"
    }

    Write-Host "Ubicación de la cuenta:"
    Write-Host "   0. $defaultLabel" -ForegroundColor DarkGray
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
        if ([string]::IsNullOrWhiteSpace($answer) -or $answer.Trim() -eq '0') { return $defaultPath }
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
    # Sin Get-ItemPropertyValue, que no existe antes de PowerShell 5.0 (modo limitado)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name }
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

# Miembros de un grupo leídos por LDAP en este DC, para cuando Get-ADGroupMember falla. En un RODC, Get-ADGroupMember
# consulta además un DC escribible: si ese DC deja de responder con la consola abierta, puede fallar en todos los grupos.
# Recursivo con LDAP_MATCHING_RULE_IN_CHAIN; incluye los miembros por grupo principal (primaryGroupID), que no figuran
# en 'member'. Los miembros de otros dominios no se pueden leer aquí: se devuelven sin expandir, como 'otro dominio'.
function Get-GroupMembersLdap {
    param([Parameter(Mandatory)][string]$Identity, [switch]$Recursive)
    $domain = Get-ADDomain -ErrorAction Stop
    $group = Get-ADGroup -Identity $Identity -Properties member -ErrorAction Stop
    $properties = 'sAMAccountName', 'objectSid', 'member'
    $members = New-Object System.Collections.Generic.List[object]
    $groups = @($group)
    if ($Recursive) {
        $nested = @(Get-ADObject -LDAPFilter "(memberOf:1.2.840.113556.1.4.1941:=$($group.DistinguishedName))" -Properties $properties -ErrorAction Stop)
        $nested | ForEach-Object { $members.Add($_) }
        $groups += @($nested | Where-Object { $_.objectClass -eq 'group' })
    }
    foreach ($g in $groups) {
        foreach ($dn in @($g.member)) {
            if ($dn -like "*,$($domain.DistinguishedName)") {
                # En la búsqueda recursiva ya están todos los de este dominio
                if (-not $Recursive) { $members.Add((Get-ADObject -Identity $dn -Properties $properties -ErrorAction Stop)) }
            }
            else {
                $name = ($dn -split '(?<!\\),')[0] -replace '^CN=', ''
                $members.Add([PSCustomObject]@{ Name = $name; SamAccountName = $null; DistinguishedName = $dn; objectClass = 'otro dominio' })
            }
        }
        # Grupo principal: el primaryGroupID de una cuenta es el RID de un grupo de su propio dominio
        $groupSid = if ($g.SID) { "$($g.SID)" } else { "$($g.objectSid)" }
        if ($groupSid -like "$($domain.DomainSID.Value)-*") {
            Get-ADObject -LDAPFilter "(primaryGroupID=$($groupSid.Split('-')[-1]))" -Properties $properties -ErrorAction Stop |
                ForEach-Object { $members.Add($_) }
        }
    }
    # Como Get-ADGroupMember -Recursive: sin los grupos intermedios
    $members | Where-Object { -not $Recursive -or $_.objectClass -ne 'group' } | Sort-Object DistinguishedName -Unique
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
            $members = try { Get-ADGroupMember -Identity $groupSid -Recursive -ErrorAction Stop }
                       catch {
                           Write-Log AVISO "Get-ADGroupMember ha fallado con el grupo '$(Get-GroupLabel $groupSid)' ($groupSid): $($_.Exception.Message). Se leen sus miembros por LDAP en este DC."
                           Get-GroupMembersLdap -Identity $groupSid -Recursive
                       }
            $members | Where-Object { $_.objectClass -eq 'user' } | ForEach-Object { [void]$set.Add($_.distinguishedName) }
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
# Se usa el sufijo DNS principal, que es el que el DC registra como dNSHostName en AD: con un espacio de nombres
# disjunto no coincide con el dominio de AD (Win32_ComputerSystem.Domain) y ese nombre no resolvería.
function Get-LocalFqdn {
    $ipProperties = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    if ($ipProperties.HostName -and $ipProperties.DomainName) {
        return "$($ipProperties.HostName).$($ipProperties.DomainName)"
    }
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    return "$($cs.DNSHostName).$($cs.Domain)"
}

# Dominio DNS de un nombre de equipo (lo que va tras el primer punto); $null si es un nombre corto
function Get-HostDomain {
    param([string]$HostName)
    if ($HostName -match '^[^.]+\.(.+)$') { return $Matches[1] }
    return $null
}

# Comprueba si un equipo acepta conexiones en un puerto TCP. Con un DC apagado, los cmdlets de AD y DNS
# esperan 20-60 s antes de fallar; esta comprobación tarda como máximo $TimeoutMs.
function Test-TcpPort {
    param([Parameter(Mandatory)][string]$ComputerName, [int]$Port = 9389, [int]$TimeoutMs = 2000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($ComputerName, $Port)
        $open = $task.Wait($TimeoutMs) -and $client.Connected
    }
    catch {
        $open = $false
    }
    finally {
        # Close y no Dispose: TcpClient.Dispose() no es público hasta .NET 4.6 (2012 R2 trae la 4.5.1)
        $client.Close()
    }
    # Para el resumen de la sesión: cuenta el último intento con cada equipo y puerto
    $script:SessionPorts["$($ComputerName.ToLowerInvariant())|$Port"] = [PSCustomObject]@{ Host = $ComputerName; Port = $Port; Open = $open; Time = Get-Date }
    return $open
}

# Estado de un DC visto desde este equipo:
#  'Up'     responde en ADWS (9389), que es lo que usan los cmdlets de AD;
#  'NoADWS' responde por LDAP (389) pero no por ADWS: está encendido, pero un cortafuegos (habitual entre segmentos,
#           que suelen dejar pasar solo RPC, LDAP, Kerberos y DNS) o el servicio ADWS parado impiden usar los cmdlets;
#  'Down'   no responde en ninguno de los dos: apagado, sin red o bloqueado por completo.
function Get-DCReachability {
    param([Parameter(Mandatory)][string]$ComputerName)
    if (Test-TcpPort -ComputerName $ComputerName -Port 9389) { return 'Up' }
    if (Test-TcpPort -ComputerName $ComputerName -Port 389) { return 'NoADWS' }
    return 'Down'
}

# Motivo que se muestra para un DC que no responde. Si su nombre no se resuelve en DNS desde aquí, puede estar encendido:
# pasa, por ejemplo, en un dominio hijo cuyo DNS solo reenvía las consultas del dominio raíz a un DC que está apagado.
function Get-DCDownReason {
    param([Parameter(Mandatory)][string]$ComputerName)
    $resolved = $false
    try {
        $lookup = [System.Net.Dns]::GetHostAddressesAsync($ComputerName)
        $resolved = $lookup.Wait(5000) -and $lookup.Result.Count -gt 0
    }
    catch { }
    $reason = if ($resolved) { 'apagado, sin red o bloqueado por un cortafuegos' }
              else { 'su nombre no se resuelve en DNS desde este DC, así que puede estar encendido: revisa los reenviadores o la delegación DNS hacia su dominio (opción 5)' }
    if (-not $resolved) { Write-Log INFO "El nombre de '$ComputerName' no se resuelve en DNS desde este DC." }
    $script:SessionDownReasons[$ComputerName.ToLowerInvariant()] = $reason
    return $reason
}

# Hora de arranque de un equipo; la de un equipo remoto se lee por WinRM (5985). $null si no se puede leer.
function Get-BootTime {
    param([Parameter(Mandatory)][string]$ComputerName, [string]$LocalFqdn)
    try {
        if ($ComputerName -eq $LocalFqdn) {
            return (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
        }
        if (-not (Test-TcpPort -ComputerName $ComputerName -Port 5985)) {
            Write-Log INFO "No se pudo leer la hora de arranque de '$ComputerName': no responde por WinRM (5985)."
            return $null
        }
        return (Get-CimInstance -ClassName Win32_OperatingSystem -ComputerName $ComputerName -OperationTimeoutSec 10 -ErrorAction Stop).LastBootUpTime
    }
    catch {
        Write-Log INFO "No se pudo leer la hora de arranque de '$ComputerName': $($_.Exception.Message)"
        return $null
    }
}

function Format-Age {
    param([Parameter(Mandatory)][TimeSpan]$Span)
    if ($Span.TotalDays -ge 1) { return '{0:N1} días' -f $Span.TotalDays }
    if ($Span.TotalHours -ge 1) { return '{0:N1} h' -f $Span.TotalHours }
    return '{0} min' -f [int][Math]::Max(0, $Span.TotalMinutes)
}

# Vida útil de los objetos eliminados del bosque, en días. Un DC que pasa más tiempo sin replicar
# no debe volver a conectarse: reintroduciría objetos ya eliminados (objetos persistentes).
function Get-TombstoneLifetime {
    try {
        $configNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
        $value = (Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$configNC" -Properties tombstoneLifetime -ErrorAction Stop).tombstoneLifetime
        if ($value) { return [int]$value }
    }
    catch {
        Write-Log INFO "No se pudo leer tombstoneLifetime: $($_.Exception.Message)"
    }
    # Sin valor definido, AD aplica 60 días (los bosques creados desde Windows Server 2003 SP1 lo fijan en 180)
    return 60
}

# Fuente horaria de este equipo (w32tm /query /source). Si w32tm falla (p. ej., con el servicio de hora parado), su
# salida es un texto de error y el código de salida no es 0: entonces Source queda vacío y el texto va en Error,
# para no tomar el error por el nombre de la fuente.
function Get-TimeSource {
    $text = ([string](& w32tm /query /source 2>&1 | Select-Object -First 1)).Trim()
    if ($LASTEXITCODE -eq 0) { return [PSCustomObject]@{ Source = $text; Error = $null } }
    Write-Log AVISO "w32tm /query /source ha fallado (código $LASTEXITCODE): $text"
    return [PSCustomObject]@{ Source = ''; Error = $(if ($text) { $text } else { "código $LASTEXITCODE" }) }
}

# Lee la fuente horaria hasta que cumpla la condición o pasen $Seconds: tras 'w32tm /resync /rediscover'
# la fuente puede tardar unos segundos en cambiar
function Wait-TimeSource {
    param([Parameter(Mandatory)][scriptblock]$Condition, [int]$Seconds = 20)
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $source = (Get-TimeSource).Source
        if (& $Condition $source) { break }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    return $source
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

# Vuelve a replicar una partición desde el origen que indican sus metadatos (repadmin /replicate: el destino solo
# trae los cambios pendientes) y devuelve los metadatos actualizados, o $null si no se pudo reintentar
function Invoke-PartitionReplicationRetry {
    param([Parameter(Mandatory)][string]$Destination, [Parameter(Mandatory)]$Metadata)
    try {
        $serverDn = $Metadata.Partner -replace '^CN=NTDS Settings,', ''
        $source = (Get-ADObject -Identity $serverDn -Server $Destination -Properties dNSHostName -ErrorAction Stop).dNSHostName
        # repadmin replica por RPC: basta con que el origen esté encendido, aunque no tenga ADWS accesible
        if (-not $source -or (Get-DCReachability -ComputerName $source) -eq 'Down') { return $null }
        Write-Log ACCION "Ejecutando: repadmin /replicate $Destination $source $($Metadata.Partition) (el último intento falló con el código $($Metadata.LastReplicationResult))."
        $output = & repadmin /replicate $Destination $source $Metadata.Partition 2>&1
        Write-Log INFO "repadmin /replicate: $(@($output | Where-Object { "$_" -match '\S' }) -join ' | ')"
        return Get-ADReplicationPartnerMetadata -Target $Destination -Partition $Metadata.Partition -ErrorAction Stop |
            Where-Object { $_.Partner -eq $Metadata.Partner } | Select-Object -First 1
    }
    catch {
        Write-Log INFO "No se pudo reintentar la replicación de $($Metadata.Partition) en $Destination : $($_.Exception.Message)"
        return $null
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
    $transcription = Get-TranscriptionPolicy
    if ($transcription) {
        Write-Host "AVISO: la transcripción de PowerShell está activada por directiva (carpeta: $($transcription.Folder))." -ForegroundColor Yellow
        Write-Host "       Una contraseña generada se muestra en pantalla y quedaría en texto claro en esa transcripción." -ForegroundColor Yellow
        Write-Host "       Recomendado: la opción 2 (manual); lo que se escribe en ella no queda en la transcripción." -ForegroundColor Yellow
        Write-Log AVISO "Transcripción de PowerShell activada por directiva (carpeta: $($transcription.Folder)): se recomienda la contraseña manual."
        Write-Host ""
    }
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
                # -cne: -ne no distingue mayúsculas y daría por iguales 'Clave1' y 'clave1'
                if ($plain1 -cne $plain2) {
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
# Claves AES de las cuentas (inicio de sesión en DCs actualizados)
# ============================================================
# Las actualizaciones de Windows desde julio de 2026 (KB5073381, CVE-2026-20833) dejan todos los DCs, de 2012 a 2025, en
# modo de cumplimiento: el KDC no acepta RC4 para las cuentas sin msDS-SupportedEncryptionTypes. Una cuenta solo tiene
# claves AES si su contraseña se cambió en un DC con Windows Server 2008 o posterior: una contraseña que viene de los
# tiempos de Windows Server 2003 (a menudo, la del Administrador integrado) solo tiene claves RC4, y la cuenta no puede
# iniciar sesión en un DC actualizado aunque la contraseña sea correcta (comprobado en el laboratorio el 13/11: sin el modo
# de cumplimiento entra; con él, "La credencial no es válida"). Un DC 2025 nuevo siempre llega actualizado: por eso el
# fallo aparece al llegar a él. Además, un DC 2025 no emite tickets de inicio de sesión (TGT) cifrados con RC4: si krbtgt,
# que cifra los tickets de todo el dominio, no tiene claves AES, falla el inicio de sesión de todas las cuentas en él.
# Las claves no se pueden leer sin permisos de replicación de secretos: se deduce con datos que lee cualquier usuario.
#  - El grupo 'Read-only Domain Controllers' (RID 521) se crea al llegar el primer DC Windows Server 2008 o posterior.
#    Una contraseña anterior a esa fecha se da por SIN claves AES, aunque se cambiara en un DC 2008 que aún no tenía el
#    rol de emulador PDC: así un DC 2003 actualizado después a 2008 no da un falso "sí". Si el grupo no existe, el
#    dominio nunca ha tenido un DC 2008 o posterior y ninguna cuenta tiene claves AES.
#  - Fecha de corte: el nivel funcional del dominio no puede ser 2008 o superior mientras quede un DC anterior. Si el nivel
#    actual es 2008 o superior, la fecha de su último cambio (metadatos de replicación de msDS-Behavior-Version) es
#    posterior a la retirada del último DC anterior a 2008: una contraseña cambiada después tiene claves AES seguro.
#  - Entre las dos fechas (o desde la primera, si el nivel aún es anterior a 2008) convivieron DCs antiguos y nuevos. Con
#    -CheckOrigin se mira en los metadatos de replicación (unicodePwd) en qué DC se cambió la contraseña:
#      DC que sigue en el dominio, anterior a 2008 -> 'No';
#      DC 2008 o posterior que ya lo era al cambiarla -> 'Yes';
#      DC ya retirado, o actualizado de versión después del cambio -> 'Doubt': no se puede saber qué versión tenía.
#    'Doubt' se trata como si faltaran: regenerar las claves con la misma contraseña no tiene coste, y un falso "sí"
#    dejaría la cuenta sin poder iniciar sesión en los DCs actualizados.
$script:AesKrbtgtManualUrl = 'https://learn.microsoft.com/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password'
$script:AesRc4Url = 'https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos'
#  - Cuentas migradas desde otro dominio (tienen sIDHistory): si la herramienta de migración (ADMT) copió también la
#    contraseña, llega como hash y el DC no genera claves AES, aunque la fecha de la contraseña sea reciente. No se
#    puede distinguir de un cambio normal: si la contraseña es de los $script:AesMigrationDays días siguientes a la
#    creación de la cuenta en este dominio, queda como 'Doubt'. Una contraseña posterior se da por cambiada por el
#    usuario. No se detecta una copia de contraseñas hecha más tarde.
$script:AesMigrationDays = 30
$script:AesBaselines = @{}
$script:AesDsaLevels = @{}
# Cuentas (SID) cuyas claves se han regenerado en esta sesión con la opción 11: ya las tienen, diga lo que diga la deducción
$script:AesRegenerated = @{}
# Estado de la cuenta que ejecuta el script y de krbtgt (cabecera del menú); se lee al arrancar
$script:AesStatus = $null

# Fechas de referencia de un dominio para las claves AES:
#  Date: llegada del primer DC Windows Server 2008 o posterior (creación del grupo RID 521); $null si nunca ha tenido uno.
#  Cutoff: último cambio del nivel funcional del dominio, si es 2008 o superior; $null si es anterior o no se pudo leer.
#  Level: nivel funcional actual del dominio (-1 si no se pudo leer).
# Known = $false si no se pudo leer Date (no se guarda: se vuelve a intentar).
function Get-AesKeyBaseline {
    param([Parameter(Mandatory)][string]$DomainSid, [string]$Server)
    if ($script:AesBaselines.ContainsKey($DomainSid)) { return $script:AesBaselines[$DomainSid] }
    $baseline = [PSCustomObject]@{ Known = $true; Date = $null; Cutoff = $null; Level = -1 }
    $srv = @{ ErrorAction = 'Stop' }
    if ($Server) { $srv.Server = $Server }
    try {
        $baseline.Date = (Get-ADGroup -Identity "$DomainSid-521" -Properties whenCreated @srv).whenCreated
    }
    catch {
        if ($_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') {
            Write-Log INFO "No se pudo leer el grupo 'Read-only Domain Controllers' ($DomainSid-521): $($_.Exception.Message)"
            $baseline.Known = $false
            return $baseline
        }
        Write-Log INFO "El dominio $DomainSid no tiene el grupo 'Read-only Domain Controllers': nunca ha tenido un DC Windows Server 2008 o posterior."
    }
    try {
        $domainDn = (Get-ADDomain -Identity $DomainSid @srv).DistinguishedName
        $baseline.Level = [int](Get-ADObject -Identity $domainDn -Properties 'msDS-Behavior-Version' @srv).'msDS-Behavior-Version'
        if ($baseline.Level -ge 3) {
            $baseline.Cutoff = (Get-ADReplicationAttributeMetadata -Object $domainDn -Properties 'msDS-Behavior-Version' @srv |
                Where-Object { $_.AttributeName -eq 'msDS-Behavior-Version' } | Select-Object -First 1).LastOriginatingChangeTime
        }
    }
    catch {
        Write-Log INFO "No se pudo leer el nivel funcional del dominio $DomainSid ni cuándo cambió: $($_.Exception.Message)"
    }
    Write-Log INFO ("Claves AES, fechas de referencia del dominio {0}: primer DC 2008 o posterior = {1} | nivel funcional {2}, 2008 o superior desde = {3}" -f
        $DomainSid, $(if ($baseline.Date) { $baseline.Date.ToString('g') } else { 'nunca' }), $baseline.Level, $(if ($baseline.Cutoff) { $baseline.Cutoff.ToString('g') } else { '-' }))
    $script:AesBaselines[$DomainSid] = $baseline
    return $baseline
}

# Nivel de un DC (msDS-Behavior-Version de su NTDS Settings) y desde cuándo lo tiene (cambia al promoverlo y al
# actualizarlo de versión). Se guarda por sesión: varias cuentas suelen apuntar al mismo DC.
function Get-AesDsaInfo {
    param([Parameter(Mandatory)][string]$DsaDn, [string]$Server)
    if ($script:AesDsaLevels.ContainsKey($DsaDn)) { return $script:AesDsaLevels[$DsaDn] }
    $srv = @{ ErrorAction = 'Stop' }
    if ($Server) { $srv.Server = $Server }
    $info = [PSCustomObject]@{
        Name       = (($DsaDn -split '(?<!\\),')[1]) -replace '^CN=', ''
        Level      = [int](Get-ADObject -Identity $DsaDn -Properties 'msDS-Behavior-Version' @srv).'msDS-Behavior-Version'
        LevelSince = $null
    }
    try {
        $info.LevelSince = (Get-ADReplicationAttributeMetadata -Object $DsaDn -Properties 'msDS-Behavior-Version' @srv |
            Where-Object { $_.AttributeName -eq 'msDS-Behavior-Version' } | Select-Object -First 1).LastOriginatingChangeTime
    }
    catch { Write-Log INFO "No se pudo leer desde cuándo tiene su nivel el DC $($info.Name): $($_.Exception.Message)" }
    $script:AesDsaLevels[$DsaDn] = $info
    return $info
}

# Claves AES de una cuenta. $Account: objeto de Get-ADUser con PasswordLastSet y msDS-SupportedEncryptionTypes.
# State: 'Yes', 'No', 'Doubt' (no se puede asegurar: se trata como 'No') o 'Unknown' (no se pudo comprobar);
# Short: texto breve para la cabecera del menú; Reason: explicación.
# Rc4Only: configurada (msDS-SupportedEncryptionTypes) para usar solo RC4 o DES, sin los bits de AES (0x8 y 0x10).
function Get-AccountAesKeyState {
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)]$Baseline, [string]$Server, [switch]$CheckOrigin, [switch]$IsKrbtgt)
    $types = $Account.'msDS-SupportedEncryptionTypes'
    $state = [PSCustomObject]@{
        Name              = $Account.SamAccountName
        DistinguishedName = $Account.DistinguishedName
        PasswordLastSet   = $Account.PasswordLastSet
        State             = 'Yes'
        Short             = 'sí'
        Reason            = $null
        Rc4Only           = ($null -ne $types -and [int]$types -ne 0 -and ([int]$types -band 0x18) -eq 0)
    }
    $setDate = if ($Account.PasswordLastSet) { $Account.PasswordLastSet.ToString('dd/MM/yyyy') }
    if (-not $Baseline.Known) {
        $state.State = 'Unknown'; $state.Short = 'sin comprobar'
        $state.Reason = 'no se pudo leer cuándo llegó al dominio el primer DC Windows Server 2008 o posterior'
    }
    elseif (-not $Account.PasswordLastSet) {
        $state.State = 'Unknown'; $state.Short = 'sin comprobar'
        $state.Reason = 'la cuenta no tiene fecha de contraseña (tiene que cambiarla en el próximo inicio de sesión)'
    }
    elseif ($Baseline.Cutoff -and $Account.PasswordLastSet -ge $Baseline.Cutoff) {
        # Cambiada cuando el nivel funcional ya era 2008 o superior: no quedaba ningún DC anterior a 2008. Va antes que la
        # fecha del grupo 521: en un dominio creado ya con ese nivel, krbtgt puede tener una contraseña unos segundos
        # anterior a la creación de ese grupo, y no por eso le faltan las claves AES.
    }
    elseif (-not $Baseline.Date) {
        $state.State = 'No'; $state.Short = "NO (contraseña del $setDate)"
        $state.Reason = "contraseña del $setDate, y el dominio nunca ha tenido un DC Windows Server 2008 o posterior"
    }
    elseif ($Account.PasswordLastSet -lt $Baseline.Date) {
        $state.State = 'No'; $state.Short = "NO (contraseña del $setDate)"
        $state.Reason = "contraseña del $setDate, anterior al primer DC Windows Server 2008 o posterior del dominio ($($Baseline.Date.ToString('dd/MM/yyyy')))"
    }
    elseif ($CheckOrigin) {
        $coexistence = 'cuando aún podía haber DCs anteriores a Windows Server 2008'
        try {
            $params = @{ ErrorAction = 'Stop' }
            if ($Server) { $params.Server = $Server }
            $meta = Get-ADReplicationAttributeMetadata -Object $Account.DistinguishedName -Properties unicodePwd @params |
                Where-Object { $_.AttributeName -eq 'unicodePwd' } | Select-Object -First 1
            $dsaDn = "$($meta.LastOriginatingChangeDirectoryServerIdentity)"
            if (-not $dsaDn) {
                # También con un DC ya retirado: en 2012 R2 (probado) los metadatos no traen su NTDS Settings eliminado ('ADEL:')
                $state.State = 'Doubt'; $state.Short = 'dudoso (DC de origen desconocido o retirado)'
                $state.Reason = "contraseña del $setDate, $coexistence, y no se sabe en qué DC se cambió (puede que ya no exista)"
            }
            elseif ($dsaDn -match 'ADEL:') {
                # DC ya retirado: su NTDS Settings está eliminado ('\0ADEL:' en el nombre) y no se sabe qué versión tenía
                $dcName = (($dsaDn -split '(?<!\\),')[1]) -replace '^CN=', '' -replace '\\0ADEL:.*$', ''
                $state.State = 'Doubt'; $state.Short = "dudoso (cambiada en $dcName, ya retirado)"
                $state.Reason = "contraseña del $setDate, cambiada en $dcName, un DC ya retirado, ${coexistence}: no se puede saber qué versión tenía"
            }
            else {
                $dsa = Get-AesDsaInfo -DsaDn $dsaDn -Server $Server
                if ($dsa.Level -lt 3) {
                    $state.State = 'No'; $state.Short = "NO (cambiada en $($dsa.Name), anterior a 2008)"
                    $state.Reason = "contraseña del $setDate, cambiada en $($dsa.Name), un DC anterior a Windows Server 2008"
                }
                elseif ($dsa.LevelSince -and $Account.PasswordLastSet -lt $dsa.LevelSince) {
                    # El DC cambió de nivel después: pudo ser un DC 2003 actualizado más tarde
                    $state.State = 'Doubt'; $state.Short = "dudoso (cambiada en $($dsa.Name) antes de actualizarlo)"
                    $state.Reason = "contraseña del $setDate, cambiada en $($dsa.Name), que se actualizó de versión después ($($dsa.LevelSince.ToString('dd/MM/yyyy'))): no se sabe si entonces era anterior a Windows Server 2008"
                }
            }
        }
        catch {
            Write-Log INFO "No se pudo leer en qué DC se cambió la contraseña de '$($Account.SamAccountName)': $($_.Exception.Message)"
            $state.State = 'Doubt'; $state.Short = 'dudoso (DC de origen sin leer)'
            $state.Reason = "contraseña del $setDate, $coexistence, y no se pudo leer en qué DC se cambió"
        }
    }
    else {
        $state.State = 'Doubt'; $state.Short = 'dudoso (sin comprobar el DC)'
        $state.Reason = "contraseña del $setDate, de cuando aún podía haber DCs anteriores a Windows Server 2008; no se ha comprobado en qué DC se cambió"
    }
    $accountSid = "$($Account.SID)"
    if ($accountSid -and $script:AesRegenerated.ContainsKey($accountSid)) {
        # Regeneradas en esta sesión con la opción 11
        $state.State = 'Yes'; $state.Short = 'sí'; $state.Reason = $null
    }
    elseif ($state.State -eq 'Yes' -and -not $IsKrbtgt -and @($Account.SIDHistory | Where-Object { $_ }).Count -gt 0 -and $Account.whenCreated -and
            $Account.PasswordLastSet -and $Account.PasswordLastSet -le $Account.whenCreated.AddDays($script:AesMigrationDays)) {
        # Cuenta migrada desde otro dominio cuya contraseña es de la época de la migración: pudo llegar copiada, sin claves AES
        $state.State = 'Doubt'; $state.Short = 'dudoso (cuenta migrada de otro dominio)'
        $state.Reason = "cuenta migrada desde otro dominio (tiene sIDHistory) y su contraseña, del $setDate, es de la época de la migración (cuenta creada aquí el $($Account.whenCreated.ToString('dd/MM/yyyy'))): si se copió con la cuenta, no tiene claves AES"
    }
    return $state
}

# Claves AES de la cuenta que ejecuta el script y de krbtgt del dominio de este equipo (cabecera del menú y avisos del
# arranque). Se lee al arrancar y otra vez después de regenerar las claves.
function Update-SessionAesStatus {
    $context = Get-RunContext
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $unknown = { param([string]$Text) [PSCustomObject]@{ Name = $null; DistinguishedName = $null; PasswordLastSet = $null; State = 'Unknown'; Short = 'sin comprobar'; Reason = $Text; Rc4Only = $false } }
    $status = [PSCustomObject]@{ UserName = $identity.Name; UserSid = $identity.User.Value; UserInLocalDomain = $false; User = $null; Krbtgt = $null }
    $properties = @('PasswordLastSet', 'msDS-SupportedEncryptionTypes', 'SIDHistory', 'whenCreated')
    # En un DC, contra el propio DC: es donde se regeneran las claves y lo primero que verá el cambio
    $local = @{ ErrorAction = 'Stop' }
    if ($context.IsDC) { $local.Server = $context.Computer }
    $domainSid = $null
    try {
        $domainSid = (Get-ADDomain @local).DomainSID.Value
        $userDomainSid = "$($identity.User.AccountDomainSid)"
        if ($userDomainSid -eq $domainSid) {
            $status.UserInLocalDomain = $true
            $userParams = $local
        }
        elseif ($env:USERDNSDOMAIN -and $userDomainSid) {
            # Cuenta de otro dominio del bosque: se lee en su dominio. Antes se comprueba que responde: con sus DCs
            # apagados o su DNS inaccesible, la consulta esperaría unos 40 s en cada arranque
            if (-not (Test-TcpPort -ComputerName $env:USERDNSDOMAIN -Port 9389)) { throw "su dominio ($env:USERDNSDOMAIN) no responde por ADWS (9389)" }
            $userParams = @{ ErrorAction = 'Stop'; Server = $env:USERDNSDOMAIN }
        }
        else { $userParams = $null }
        if ($userParams) {
            $account = Get-ADUser -Identity $identity.User.Value -Properties $properties @userParams
            $baseline = Get-AesKeyBaseline -DomainSid $userDomainSid -Server $userParams.Server
            $status.User = Get-AccountAesKeyState -Account $account -Baseline $baseline -Server $userParams.Server -CheckOrigin
        }
        else { $status.User = & $unknown 'no es una cuenta de dominio' }
    }
    catch {
        $message = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        $status.User = & $unknown "no se pudo leer la cuenta: $message"
        Write-Log AVISO "Claves AES: no se pudo leer la cuenta '$($identity.Name)': $message"
    }
    try {
        if (-not $domainSid) { throw 'no se pudo leer el dominio de este equipo' }
        $krbtgt = Get-ADUser -Identity "$domainSid-502" -Properties $properties @local
        $status.Krbtgt = Get-AccountAesKeyState -Account $krbtgt -Baseline (Get-AesKeyBaseline -DomainSid $domainSid -Server $local.Server) -Server $local.Server -CheckOrigin -IsKrbtgt
    }
    catch {
        $message = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        $status.Krbtgt = & $unknown "no se pudo leer krbtgt: $message"
        Write-Log AVISO "Claves AES: no se pudo leer krbtgt: $message"
    }
    Write-Log INFO ("Claves AES: {0} = {1}{2} | krbtgt = {3}{4}" -f $status.UserName, $status.User.State, $(if ($status.User.Reason) { " ($($status.User.Reason))" }),
        $status.Krbtgt.State, $(if ($status.Krbtgt.Reason) { " ($($status.Krbtgt.Reason))" }))
    $script:AesStatus = $status
    return $status
}

# Línea de la cabecera del menú: "Claves AES (login en DCs actualizados): DOMINIO\usuario sí | krbtgt sí". El resultado de cada
# cuenta, con un color que se vea de un vistazo: 'sí' en verde, 'NO' en blanco sobre rojo, 'dudoso' en negro sobre
# amarillo (como la opción 11) y 'sin comprobar' en gris.
function Show-AesHeaderLine {
    $status = $script:AesStatus
    if (-not $status) { return }
    # krbtgt en una segunda línea alineada: en la ventana estándar (100 columnas), con el nombre de la cuenta y la fecha,
    # una sola línea se cortaría
    $label = ' Claves AES (login en DCs actualizados):'
    # Si la cuenta y su resultado no caben junto a la etiqueta (nombres de dominio largos), cada cuenta va en su línea
    $width = 120
    try { if ($Host.UI.RawUI.BufferSize.Width -gt 0) { $width = $Host.UI.RawUI.BufferSize.Width } } catch { }
    $userText = if ($status.User) { $status.User.Short } else { 'sin comprobar' }
    $fits = ($label.Length + $status.UserName.Length + $userText.Length + 5) -lt $width
    $indent = if ($fits) { ' ' * $label.Length } else { '  ' }
    Write-Host $label -NoNewline -ForegroundColor DarkGray
    if (-not $fits) { Write-Host ''; Write-Host $indent -NoNewline }
    Write-AesHeaderState -Name $status.UserName -State $status.User
    Write-Host ''
    Write-Host $indent -NoNewline
    Write-AesHeaderState -Name 'krbtgt' -State $status.Krbtgt
    Write-Host ''
}

function Write-AesHeaderState {
    param([string]$Name, $State)
    Write-Host " $Name " -NoNewline -ForegroundColor Gray
    $text = if ($State) { $State.Short } else { 'sin comprobar' }
    switch ($(if ($State) { $State.State } else { 'Unknown' })) {
        'Yes' { Write-Host $text -NoNewline -ForegroundColor Green }
        'No' { Write-Host " $text " -NoNewline -ForegroundColor White -BackgroundColor DarkRed }
        'Doubt' { Write-Host " $text " -NoNewline -ForegroundColor Black -BackgroundColor Yellow }
        default { Write-Host $text -NoNewline -ForegroundColor DarkGray }
    }
}

# Cómo regenerar las claves de krbtgt. El script no lo hace: afecta a los tickets de todo el dominio.
function Show-KrbtgtAesGuidance {
    param([string]$Reason, [int]$Indent = 0, [switch]$Doubt)
    $pad = ' ' * $Indent
    if ($Doubt) {
        Write-Host "${pad}AVISO: no se puede asegurar que la cuenta krbtgt de este dominio tenga claves AES: $Reason." -ForegroundColor Yellow
        Write-Host "${pad}       Ante la duda, conviene restablecerla una vez: es seguro si se hace una sola vez y la replicación funciona." -ForegroundColor Yellow
    }
    else {
        Write-Host "${pad}AVISO: la cuenta krbtgt de este dominio no tiene claves AES: $Reason." -ForegroundColor Yellow
    }
    Write-Host "${pad}       krbtgt cifra los tickets de inicio de sesión de todo el dominio: un DC con Windows Server 2025 no podrá" -ForegroundColor Yellow
    Write-Host "${pad}       emitirlos y fallará el inicio de sesión de todas las cuentas. Corrígelo antes de promover un DC 2025:" -ForegroundColor Yellow
    Write-Host "${pad}        1. Comprueba que la replicación funciona (opción 1 del menú, en un DC con Windows Server 2016 o posterior)."
    Write-Host "${pad}        2. Restablece la contraseña de krbtgt UNA vez, en un DC escribible con Windows Server 2008 o posterior (este,"
    Write-Host "${pad}           si no es un RODC): Usuarios y equipos de Active Directory > Ver >"
    Write-Host "${pad}           Características avanzadas > Users > krbtgt > Restablecer contraseña. Lo que escribas da igual: AD pone una"
    Write-Host "${pad}           contraseña aleatoria y genera sus claves AES."
    Write-Host "${pad}        3. Espera a que el cambio replique a todos los DCs y repite esta comprobación."
    Write-Host "${pad}        No la restablezcas una segunda vez antes de 10 horas: invalidaría los tickets en vigor y fallarían inicios de sesión"
    Write-Host "${pad}        en todo el dominio. El script no lo hace por ti por eso mismo."
    Write-Host "${pad}       Manual de Microsoft: $script:AesKrbtgtManualUrl" -ForegroundColor DarkCyan
    Write-Log AVISO "krbtgt $(if ($Doubt) { 'puede no tener' } else { 'no tiene' }) claves AES ($Reason): se muestra el procedimiento para restablecerla."
}

# Si la cuenta que ejecuta el script necesita regenerar sus claves AES, también si es dudoso (opción 11 del menú, solo
# visible entonces)
function Test-AesRegenerationNeeded {
    return [bool]($script:AesStatus -and $script:AesStatus.User -and $script:AesStatus.User.State -in 'No', 'Doubt')
}

# Por qué no se pueden regenerar desde aquí las claves de la cuenta que ejecuta el script; $null si se puede.
# Solo en un DC escribible: el restablecimiento se hace en este DC, que sí genera las claves AES (el script solo se
# ejecuta en Windows Server 2012 o posterior). Desde otro equipo podría ir a un DC antiguo del dominio, que no las genera.
function Get-AesRegenerationBlocker {
    $context = Get-RunContext
    if (-not $script:AesStatus.UserInLocalDomain) { return 'tu cuenta es de otro dominio: ejecuta el script en un DC escribible de ese dominio' }
    if (-not $context.IsWritableDC) { return 'hay que hacerlo en un DC escribible' }
    if (-not ($context.DomainAdmin -or $context.EnterpriseAdmin)) { return "hace falta pertenecer a 'Domain Admins'" }
    return $null
}

# Opción 11: regenera las claves AES de la cuenta que ejecuta el script volviendo a poner su misma contraseña en este DC.
# Antes comprueba la contraseña contra este DC: si no es la actual, la cuenta no se toca, así que un error al teclear no
# puede cambiarla. Es un restablecimiento hecho por un administrador: no se aplica el historial de contraseñas, pero sí
# la longitud y la complejidad de la directiva actual. Funciona en modo limitado (Windows Server 2012 R2, PowerShell 4.0).
# Devuelve $true si se han regenerado.
function Invoke-AesKeyRegeneration {
    Write-Host ""
    Write-Host "=== Regenerar las claves AES de tu cuenta (login en DCs actualizados) ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la tarea: regenerar las claves AES de la cuenta que ejecuta el script."
    $status = $script:AesStatus
    $context = Get-RunContext
    if (-not (Test-AesRegenerationNeeded)) {
        Write-Host "Tu cuenta ya tiene claves AES: no hay nada que regenerar." -ForegroundColor Green
        return $false
    }
    $stateText = if ($status.User.State -eq 'Doubt') { 'No se puede asegurar que tenga claves AES' } else { 'Sin claves AES' }
    Write-Host "Cuenta: $($status.UserName). $($stateText): $($status.User.Reason)." -ForegroundColor Yellow
    $blocker = Get-AesRegenerationBlocker
    if ($blocker) {
        Write-Host "No se pueden regenerar desde aquí: $blocker." -ForegroundColor Red
        Write-Host "Alternativa: cambia la contraseña por una nueva en un DC con Windows Server 2008 o posterior (también genera las claves AES)." -ForegroundColor Yellow
        Write-Log FALLO "Claves AES de '$($status.UserName)' no regeneradas: $blocker."
        return $false
    }
    $server = $context.Computer
    Write-Host ""
    Write-Host "Se regeneran sin cambiar la contraseña: se pide la actual, se comprueba contra este DC ($server) y se vuelve a"
    Write-Host "poner la misma. El DC genera entonces las claves AES."
    Write-Host " - Los servicios, tareas y sesiones que usen la cuenta no se ven afectados: la contraseña es la misma."
    Write-Host " - Solo cambia la fecha de la contraseña: su caducidad vuelve a contar desde hoy."
    Write-Host " - Si la contraseña no cumple la directiva actual (longitud, complejidad), no se puede volver a poner: habrá que cambiarla."
    Write-Host ""
    if (-not (Read-YesNo "¿Regenerar las claves AES de tu cuenta ($($status.UserName)) con la misma contraseña?")) {
        Write-Log INFO "El operador decidió no regenerar las claves AES de '$($status.UserName)'."
        return $false
    }

    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $valid = $false
    $secure = $null
    for ($attempt = 1; $attempt -le 3 -and -not $valid; $attempt++) {
        $secure = Read-Host "Contraseña actual de $($status.UserName) (Enter sin escribir nada = cancelar)" -AsSecureString
        if ($secure.Length -eq 0) { break }
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $principalContext = New-Object System.DirectoryServices.AccountManagement.PrincipalContext([System.DirectoryServices.AccountManagement.ContextType]::Domain, $server)
            try { $valid = $principalContext.ValidateCredentials($status.User.Name, [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)) }
            finally { $principalContext.Dispose() }
        }
        catch {
            Write-Host "ERROR: no se pudo comprobar la contraseña contra $($server): $($_.Exception.Message)" -ForegroundColor Red
            Write-Log ERROR "Claves AES: no se pudo comprobar la contraseña de '$($status.UserName)' contra $($server): $($_.Exception.Message)"
            return $false
        }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        if (-not $valid) {
            Write-Host "No es la contraseña actual de la cuenta (intento $attempt de 3; cada intento fallido cuenta para el bloqueo de la cuenta)." -ForegroundColor Red
            Write-Log AVISO "Claves AES: la contraseña introducida para '$($status.UserName)' no es la actual (intento $attempt de 3)."
        }
    }
    if (-not $valid) {
        Write-Host "No se han regenerado las claves AES." -ForegroundColor Yellow
        Write-Log INFO "Claves AES de '$($status.UserName)': regeneración cancelada (contraseña no comprobada)."
        return $false
    }

    try {
        Write-Log ACCION "Restableciendo la contraseña de '$($status.UserName)' con su mismo valor en $server para generar sus claves AES (el valor no se registra)."
        Set-ADAccountPassword -Identity $status.UserSid -Server $server -Reset -NewPassword $secure -ErrorAction Stop
    }
    catch {
        if ($_.Exception.GetType().Name -eq 'ADPasswordComplexityException') {
            Write-Host "La directiva de contraseñas actual no admite esta contraseña (longitud, complejidad o historial): no se puede volver a poner." -ForegroundColor Red
            Write-Host "Cámbiala por una nueva que la cumpla, en este DC (Ctrl+Alt+Supr > Cambiar una contraseña): también genera las claves AES." -ForegroundColor Red
        }
        else {
            Write-Host "ERROR al restablecer la contraseña: $($_.Exception.Message)" -ForegroundColor Red
        }
        Write-Log ERROR "Claves AES: no se pudo restablecer la contraseña de '$($status.UserName)' con su mismo valor: $($_.Exception.Message)"
        return $false
    }
    finally { $secure = $null }
    $script:AesRegenerated[$status.UserSid] = $true
    Add-SessionChange "Claves AES de '$($status.UserName)' regeneradas en $server (misma contraseña; cambia solo su fecha)."
    $status = Update-SessionAesStatus
    if ($status.User.State -eq 'Yes') {
        Write-Status OK "claves AES generadas para $($status.UserName) en $server (misma contraseña). La opción 11 desaparece del menú." -Indent 0
    }
    else {
        Write-Status AVISO "contraseña restablecida, pero la comprobación aún no la da por buena ($($status.User.Reason))." -Indent 0
    }
    Write-Status INFO "Llegarán a los demás DCs con la replicación: compruébala antes de iniciar sesión en un DC actualizado (por ejemplo, un Windows Server 2025 nuevo)."
    Write-Status INFO "Las sesiones ya abiertas siguen con sus tickets anteriores hasta que se cierren."
    return $true
}

# Texto que remite a la opción 11, o explica por qué no se puede usar aquí
function Get-AesRegenerationHint {
    $blocker = Get-AesRegenerationBlocker
    if ($blocker) { return "No se pueden regenerar desde aquí ($blocker): cambia la contraseña en un DC con Windows Server 2008 o posterior." }
    return 'Regenéralas sin cambiar la contraseña con la opción 11 del menú (resaltada).'
}

# Avisos del arranque sobre las claves AES (debajo de los del contexto). Devuelve $true si ha mostrado alguno.
function Show-AesStartupWarnings {
    $status = $script:AesStatus
    if (-not $status) { return $false }
    $shown = $false
    if ($status.User -and $status.User.State -eq 'No') {
        $shown = $true
        Write-Host ""
        Write-Host "AVISO: tu cuenta ($($status.UserName)) no tiene claves AES: $($status.User.Reason)." -ForegroundColor Yellow
        Write-Host "       Los DCs actualizados desde julio de 2026 no aceptan RC4: no podrás iniciar sesión en ellos aunque la contraseña sea correcta." -ForegroundColor Yellow
        Write-Host "       $(Get-AesRegenerationHint)" -ForegroundColor Yellow
        Write-Log AVISO "La cuenta '$($status.UserName)' no tiene claves AES: $($status.User.Reason)."
    }
    elseif ($status.User -and $status.User.State -eq 'Doubt') {
        $shown = $true
        Write-Host ""
        Write-Host "AVISO: no se puede asegurar que tu cuenta ($($status.UserName)) tenga claves AES: $($status.User.Reason)." -ForegroundColor Yellow
        Write-Host "       Si no las tiene, no podrás iniciar sesión en los DCs actualizados desde julio de 2026. Ante la duda, regenéralas: no cambia la contraseña." -ForegroundColor Yellow
        Write-Host "       $(Get-AesRegenerationHint)" -ForegroundColor Yellow
        Write-Log AVISO "No se puede asegurar que la cuenta '$($status.UserName)' tenga claves AES: $($status.User.Reason)."
    }
    if ($status.Krbtgt -and $status.Krbtgt.State -in 'No', 'Doubt') {
        $shown = $true
        Write-Host ""
        Show-KrbtgtAesGuidance -Reason $status.Krbtgt.Reason -Doubt:($status.Krbtgt.State -eq 'Doubt')
    }
    return $shown
}

# Cuentas del dominio de este equipo sin claves AES o dudosas, para las opciones 7 y 9. krbtgt, el Administrador
# integrado y las cuentas privilegiadas se revisan siempre por el DC donde se cambió su contraseña. El resto de cuentas
# habilitadas, también si las de la época de convivencia con DCs anteriores a 2008 son como mucho $MaxOriginChecks (una
# consulta por cuenta); si son más, solo por la fecha y quedan como dudosas.
# -Users y -PrivilegedDNs: si quien llama ya los tiene (opción 7); si no, se leen aquí.
function Get-AesKeyReport {
    param($Users, $PrivilegedDNs, [int]$MaxOriginChecks = 500)
    $context = Get-RunContext
    $params = @{ ErrorAction = 'Stop' }
    if ($context.IsDC) { $params.Server = $context.Computer }
    $domain = Get-ADDomain @params
    $sid = $domain.DomainSID.Value
    $baseline = Get-AesKeyBaseline -DomainSid $sid -Server $params.Server
    $properties = @('PasswordLastSet', 'msDS-SupportedEncryptionTypes', 'userAccountControl', 'SIDHistory', 'whenCreated')
    if (-not $Users) {
        # Sin las cuentas de confianza entre dominios (INTERDOMAIN_TRUST_ACCOUNT, 0x800): las gestiona Windows
        $Users = @(Get-ADUser -Filter 'Enabled -eq $true' -Properties $properties @params | Where-Object { -not ($_.userAccountControl -band 0x800) })
    }
    $privilegedFailures = New-Object System.Collections.Generic.List[string]
    if (-not $PrivilegedDNs) {
        $isForestRoot = (Get-ADForest @params).RootDomain -eq $domain.DNSRoot
        $groups = Get-PrivilegedGroupSet -Domain $domain -IsForestRoot $isForestRoot
        $PrivilegedDNs = Get-RecursiveUserDNs -GroupSids @($groups.Values | ForEach-Object { $_.SID.Value }) -Failures $privilegedFailures
    }
    $report = [PSCustomObject]@{
        Baseline           = $baseline
        Krbtgt             = $null
        Privileged         = New-Object System.Collections.Generic.List[object]
        PrivilegedDoubt    = New-Object System.Collections.Generic.List[object]
        Others             = New-Object System.Collections.Generic.List[object]
        OthersDoubt        = New-Object System.Collections.Generic.List[object]
        OriginChecked      = $true
        Rc4Only            = New-Object System.Collections.Generic.List[string]
        PrivilegedFailures = $privilegedFailures
        OldDcs             = @()
    }
    $krbtgt = Get-ADUser -Identity "$sid-502" -Properties $properties @params
    $report.Krbtgt = Get-AccountAesKeyState -Account $krbtgt -Baseline $baseline -Server $params.Server -CheckOrigin -IsKrbtgt
    # Cuentas de la época de convivencia: las únicas en las que importa en qué DC se cambió la contraseña
    $inWindow = @($Users | Where-Object { $_.PasswordLastSet -and $baseline.Date -and $_.PasswordLastSet -ge $baseline.Date -and
        -not ($baseline.Cutoff -and $_.PasswordLastSet -ge $baseline.Cutoff) }).Count
    $report.OriginChecked = $inWindow -le $MaxOriginChecks
    if ($inWindow -gt 0) {
        $checkText = if ($report.OriginChecked) { "las $inWindow contraseñas" } else { "las contraseñas privilegiadas (hay $inWindow, demasiadas para revisarlas todas: el resto queda como dudoso)" }
        Write-Host "  Revisando en qué DC se cambiaron $checkText de la época de convivencia con DCs anteriores a 2008..." -ForegroundColor DarkGray
    }
    foreach ($user in $Users) {
        $important = $PrivilegedDNs.Contains($user.DistinguishedName) -or "$($user.SID)" -eq "$sid-500"
        $state = Get-AccountAesKeyState -Account $user -Baseline $baseline -Server $params.Server -CheckOrigin:($important -or $report.OriginChecked)
        if ($state.Rc4Only) { $report.Rc4Only.Add($user.SamAccountName) }
        switch ($state.State) {
            'No' { if ($important) { $report.Privileged.Add($state) } else { $report.Others.Add($state) } }
            'Doubt' { if ($important) { $report.PrivilegedDoubt.Add($state) } else { $report.OthersDoubt.Add($state) } }
        }
    }
    # DCs de este dominio anteriores a Windows Server 2008: las contraseñas que se cambien en ellos no tendrán claves AES
    try {
        $configNC = (Get-ADRootDSE @params).configurationNamingContext
        $report.OldDcs = @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=nTDSDSA)' -Properties 'msDS-Behavior-Version', 'msDS-HasDomainNCs', 'hasMasterNCs' @params |
            Where-Object { [int]$_.'msDS-Behavior-Version' -lt 3 -and (@($_.'msDS-HasDomainNCs') + @($_.hasMasterNCs)) -contains $domain.DistinguishedName } |
            ForEach-Object { (($_.DistinguishedName -split '(?<!\\),')[1]) -replace '^CN=', '' })
    }
    catch {
        Write-Log INFO "No se pudieron leer los DCs anteriores a Windows Server 2008: $($_.Exception.Message)"
    }
    Write-Log INFO ("Claves AES: krbtgt = {0} | privilegiadas sin claves: {1}, dudosas: {2} | otras sin claves: {3}, dudosas: {4} | solo RC4/DES: {5} | DCs anteriores a 2008: {6}" -f
        $report.Krbtgt.State, $report.Privileged.Count, $report.PrivilegedDoubt.Count, $report.Others.Count, $report.OthersDoubt.Count, $report.Rc4Only.Count,
        $(if ($report.OldDcs) { $report.OldDcs -join ', ' } else { 'ninguno' }))
    return $report
}

# Texto de una lista de cuentas sin claves AES: 'usuario (contraseña del dd/MM/yyyy)', hasta $Max
function Format-AesAccountList {
    param($States, [int]$Max = 8)
    $items = @($States | Sort-Object Name | ForEach-Object { if ($_.PasswordLastSet) { "$($_.Name) ($($_.PasswordLastSet.ToString('dd/MM/yyyy')))" } else { $_.Name } })
    if ($items.Count -le $Max) { return ($items -join ', ') }
    return (($items[0..($Max - 1)] -join ', ') + " y $($items.Count - $Max) más")
}

# ============================================================
# Tarea 1: validaciones de salud / replicación del DC
# ============================================================
# Secciones 'Salud' y 'DCs' del resumen de la sesión, a partir del resultado de Test-DCHealth y del estado de cada DC
function Set-HealthSessionSection {
    param([Parameter(Mandatory)]$Result, [hashtable]$DcState = @{}, $RoleHolders)
    Reset-SessionSection -Key 'Salud'
    if ($Result.Success) { Add-SessionLine -Key 'Salud' -Level OK -Text 'Sin fallos críticos.' }
    foreach ($text in $Result.Errors) { Add-SessionLine -Key 'Salud' -Level FALLO -Text $text }
    foreach ($text in $Result.Warnings) { Add-SessionLine -Key 'Salud' -Level AVISO -Text $text }
    if ($DcState.Count -eq 0 -and -not $RoleHolders) { return }

    Reset-SessionSection -Key 'DCs'
    $up = @($DcState.Keys | Where-Object { $DcState[$_] -eq 'Up' } | Sort-Object)
    $noAdws = @($DcState.Keys | Where-Object { $DcState[$_] -eq 'NoADWS' } | Sort-Object)
    $down = @($DcState.Keys | Where-Object { $DcState[$_] -eq 'Down' } | Sort-Object)
    if ($up.Count -gt 0) { Add-SessionLine -Key 'DCs' -Level OK -Text "Responden: $($up -join ', ')." }
    if ($noAdws.Count -gt 0) {
        Add-SessionLine -Key 'DCs' -Level AVISO -Text "Responden por LDAP (389) pero no por ADWS (9389): $($noAdws -join ', '). Están encendidos, pero los cmdlets de AD no pueden consultarlos desde aquí (cortafuegos o servicio ADWS parado)."
    }
    foreach ($dc in $down) {
        $reason = $script:SessionDownReasons[$dc.ToLowerInvariant()]
        Add-SessionLine -Key 'DCs' -Level AVISO -Text "No responde: $dc$(if ($reason) { " ($reason)" })."
    }
    if ($RoleHolders) {
        $byHolder = [ordered]@{}
        foreach ($role in $RoleHolders.Keys) {
            $holder = if ($RoleHolders[$role]) { $RoleHolders[$role] } else { 'sin titular' }
            if (-not $byHolder.Contains($holder)) { $byHolder[$holder] = @() }
            $byHolder[$holder] += $role
        }
        $text = @($byHolder.Keys | ForEach-Object { "$($byHolder[$_] -join ', ') en $_" }) -join '; '
        Add-SessionLine -Key 'DCs' -Level INFO -Text "Roles FSMO: $text."
    }
}

function Test-DCHealth {
    [CmdletBinding()]
    param()

    $result = [PSCustomObject]@{
        Success         = $true
        Errors          = New-Object System.Collections.Generic.List[string]
        Warnings        = New-Object System.Collections.Generic.List[string]
        # Titulares de roles FSMO que no responden, con sus roles: la opción 2 da este motivo al cancelar
        RoleHoldersDown = New-Object System.Collections.Generic.List[string]
        # dcdiag Advertising falla porque el DC no se anuncia como servidor de hora: la opción 2 remite a la opción 6
        TimeNotAdvertised = $false
        PdcEmulator       = $null
        # Titulares caídos (o roles sin titular) que solo tienen roles del bosque: maestro de esquema y de nombres de
        # dominio. Cada uno añade un único fallo a Errors. Crear una cuenta no necesita esos roles: si son los únicos
        # fallos, la opción 2 continúa con un aviso.
        ForestRoleHoldersDown = New-Object System.Collections.Generic.List[string]
        # Los fallos de conexión de la replicación coinciden con un arranque conjunto reciente de los DCs
        BulkStart         = $false
        # Minutos desde que arrancó este DC, si son menos de 15 (servicios aún arrancando); $null en otro caso
        RecentBootMinutes = $null
    }

    Write-Host ""
    Write-Host "=== Validaciones de salud y replicación del DC ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de las validaciones de salud y replicación del DC."

    if (-not (Test-TaskRequirement -Task 'Validaciones de salud y replicación' -OnDC)) {
        $result.Success = $false
        $result.Errors.Add('Las validaciones de salud solo se pueden ejecutar en un controlador de dominio.')
        Set-HealthSessionSection -Result $result
        return $result
    }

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
        Set-HealthSessionSection -Result $result
        return $result
    }

    # Tras arrancar, ADWS, la hora y DFSR tardan unos minutos en estar listos: hasta entonces fallan dcdiag Advertising,
    # FsmoCheck y las consultas con los cmdlets de AD
    $uptime = try { (Get-Date) - (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { $null }
    if ($uptime -and $uptime.TotalMinutes -lt 15) {
        $result.RecentBootMinutes = [int]$uptime.TotalMinutes
        $result.Warnings.Add("Este DC arrancó hace $([int]$uptime.TotalMinutes) min: hasta que terminan de arrancar sus servicios (ADWS, hora, DFSR) algunas pruebas pueden fallar. Si hay fallos, repite la opción 1 en unos minutos.")
        Write-Host "  AVISO: este DC arrancó hace $([int]$uptime.TotalMinutes) min: hasta que terminan de arrancar sus servicios (ADWS, hora, DFSR) algunas pruebas pueden fallar." -ForegroundColor Yellow
        Write-Host "         Si hay fallos, repite la opción 1 en unos minutos." -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
    }

    # --- 1. Titulares de los roles FSMO y dcdiag ---------------------------
    # Con el titular de un rol apagado, dcdiag RidManager y FsmoCheck tardan 20-45 s en fallar. Se comprueba antes
    # si responden: un titular caído es un fallo crítico (no se crean cuentas sin él) y esas dos pruebas se omiten,
    # porque solo repetirían el mismo fallo.
    Write-Host "`n[1/4] Comprobando los titulares de los roles FSMO y ejecutando dcdiag..." -ForegroundColor DarkCyan
    $roleHolders = [ordered]@{}
    try {
        $domainInfo = Get-ADDomain -ErrorAction Stop
        $forestInfo = Get-ADForest -ErrorAction Stop
        $roleHolders['emulador PDC'] = $domainInfo.PDCEmulator
        $result.PdcEmulator = $domainInfo.PDCEmulator
        $roleHolders['maestro RID'] = $domainInfo.RIDMaster
        $roleHolders['maestro de infraestructura'] = $domainInfo.InfrastructureMaster
        $roleHolders['maestro de esquema'] = $forestInfo.SchemaMaster
        $roleHolders['maestro de nombres de dominio'] = $forestInfo.DomainNamingMaster
    }
    catch {
        $result.Warnings.Add("No se pudo consultar qué DCs tienen los roles FSMO: $($_.Exception.Message)")
        Write-Host "  AVISO: no se pudo consultar qué DCs tienen los roles FSMO." -ForegroundColor Yellow
        Write-Log AVISO "No se pudo consultar qué DCs tienen los roles FSMO: $($_.Exception.Message)"
    }
    $roleConsequences = @{
        'emulador PDC'                  = 'sin él falla el encadenamiento de contraseñas y el dominio pierde su referencia horaria'
        'maestro RID'                   = 'sin él los DCs no pueden renovar su bloque de identificadores para crear objetos'
        'maestro de infraestructura'    = 'sin él no se actualizan las referencias a objetos de otros dominios'
        'maestro de esquema'            = 'sin él no se puede modificar el esquema'
        'maestro de nombres de dominio' = 'sin él no se pueden añadir ni quitar dominios ni habilitar la Papelera de Reciclaje'
    }
    # Roles del bosque: crear una cuenta no los necesita (ver ForestRoleHoldersDown)
    $forestRoles = @('maestro de esquema', 'maestro de nombres de dominio')
    # Un rol sin titular (apunta a un DC eliminado sin traspasar antes sus roles) no se puede comprobar por puerto
    foreach ($role in @($roleHolders.Keys | Where-Object { -not $roleHolders[$_] })) {
        $result.Success = $false
        $result.RoleHoldersDown.Add("sin titular ($role)")
        $result.Errors.Add("El rol FSMO '$role' no tiene un titular válido: suele pasar cuando su DC se eliminó sin traspasar antes los roles. Hay que tomarlo en un DC que funcione (Move-ADDirectoryServerOperationMasterRole -Force).")
        if ($role -in $forestRoles) { $result.ForestRoleHoldersDown.Add("sin titular ($role)") }
        Write-Host "  FALLO: el rol FSMO '$role' no tiene un titular válido (¿su DC se eliminó sin traspasar antes los roles?)." -ForegroundColor Red
        Write-Host "         - $($role): $($roleConsequences[$role])." -ForegroundColor Red
        Write-Host "         Tómalo en un DC que funcione (Move-ADDirectoryServerOperationMasterRole -Force)." -ForegroundColor Red
        Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
    }
    # Estado de cada DC consultado en esta validación; la sección de replicación lo reutiliza
    $dcState = @{}
    foreach ($holder in @($roleHolders.Values | Where-Object { $_ } | Sort-Object -Unique)) {
        $dcState[$holder] = Get-DCReachability -ComputerName $holder
        if ($dcState[$holder] -eq 'Up') { continue }
        $roles = @($roleHolders.Keys | Where-Object { $roleHolders[$_] -eq $holder })
        if ($dcState[$holder] -eq 'NoADWS') {
            # Está encendido: los roles funcionan. Solo falla la consulta con los cmdlets de AD.
            $result.Warnings.Add("El titular de los roles FSMO ($($roles -join ', ')) $holder responde por LDAP (389) pero no por ADWS (9389): está encendido, pero un cortafuegos o el servicio 'Servicios web de Active Directory' parado impiden consultarlo con los cmdlets de AD.")
            Write-Host "  AVISO: el titular de los roles FSMO $holder responde por LDAP (389) pero no por ADWS (9389): $($roles -join ', ')." -ForegroundColor Yellow
            Write-Host "         Está encendido y los roles funcionan. Revisa el cortafuegos o el servicio 'Servicios web de Active Directory' de ese DC." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            continue
        }
        $result.Success = $false
        $result.RoleHoldersDown.Add("$holder ($($roles -join ', '))")
        $result.Errors.Add("El titular de los roles FSMO ($($roles -join ', ')) $holder no responde (ni por LDAP, 389, ni por ADWS, 9389). Arráncalo o, si no va a volver, toma sus roles en otro DC.")
        if (@($roles | Where-Object { $_ -notin $forestRoles }).Count -eq 0) { $result.ForestRoleHoldersDown.Add("$holder ($($roles -join ', '))") }
        Write-Host "  FALLO: el titular de los roles FSMO $holder no responde (ni por LDAP, 389, ni por ADWS, 9389): $($roles -join ', ')." -ForegroundColor Red
        $downReason = Get-DCDownReason -ComputerName $holder
        if ($downReason -notlike 'apagado*') { Write-Host "         Nota: $downReason." -ForegroundColor Red }
        $roles | ForEach-Object { Write-Host "         - $($_): $($roleConsequences[$_])." -ForegroundColor Red }
        Write-Host "         Arráncalo o, si no va a volver, toma sus roles en otro DC (Move-ADDirectoryServerOperationMasterRole -Force)." -ForegroundColor Red
        Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
    }
    if ($roleHolders.Count -gt 0 -and $result.RoleHoldersDown.Count -eq 0 -and @($dcState.Values | Where-Object { $_ -ne 'Up' }).Count -eq 0) {
        Write-Host "  OK: responden los titulares de los roles FSMO ($(@($roleHolders.Values | Sort-Object -Unique | ForEach-Object { $_.Split('.')[0] }) -join ', '))." -ForegroundColor Green
        Write-Log OK "Responden los titulares de los roles FSMO: $(@($roleHolders.Values | Sort-Object -Unique) -join ', ')."
    }
    $ridMasterDown = $roleHolders.Contains('maestro RID') -and (-not $roleHolders['maestro RID'] -or $dcState[$roleHolders['maestro RID']] -eq 'Down')
    $pdcDown = $roleHolders.Contains('emulador PDC') -and (-not $roleHolders['emulador PDC'] -or $dcState[$roleHolders['emulador PDC']] -eq 'Down')

    $blockingTests = @('Advertising', 'NetLogons', 'Services', 'SysVolCheck', 'MachineAccount', 'RidManager', 'FsmoCheck')
    $warningTests  = @('SystemLog', 'DFSREvent', 'KccEvent')

    # FsmoCheck localiza el PDC, un GC, un KDC y un servidor de hora: un titular caído que solo tiene roles del bosque
    # no la hace fallar (en un dominio hijo tarda menos de 1 s con el titular del bosque apagado)
    $domainRoleHolderDown = $result.RoleHoldersDown.Count -gt $result.ForestRoleHoldersDown.Count
    foreach ($test in ($blockingTests + $warningTests)) {
        $skipReason = if ($test -eq 'RidManager' -and $ridMasterDown) { 'el maestro RID no responde' }
                      elseif ($test -eq 'FsmoCheck' -and $domainRoleHolderDown) { 'un titular de roles FSMO del dominio no responde' }
        if ($skipReason) {
            Write-Host "  OMITIDA: $test ($skipReason; ver el fallo de arriba)." -ForegroundColor DarkGray
            Write-Log INFO "dcdiag: prueba '$test' omitida: $skipReason."
            continue
        }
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
            # Texto de dcdiag en español e inglés: "no se está anunciando como un servidor horario" / "is not advertising as a time server"
            if ($test -eq 'Advertising' -and ($testLines -match 'servidor horario|time server')) { $result.TimeNotAdvertised = $true }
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
    # Los metadatos de replicación identifican cada origen por su NTDS Settings. Su nombre corto es el del objeto
    # servidor (NetBIOS, máximo 15 caracteres), que no coincide con el del DNS si el nombre del equipo es más largo.
    $ntdsToHost = @{}
    $rodcs = @()
    try {
        $dcObjects = @(Get-ADDomainController -Filter * -ErrorAction Stop)
        $dcs = @($dcObjects | ForEach-Object { $_.HostName })
        $rodcs = @($dcObjects | Where-Object { $_.IsReadOnly } | ForEach-Object { $_.HostName })
        foreach ($dcObject in $dcObjects) {
            if ($dcObject.NTDSSettingsObjectDN) { $ntdsToHost[$dcObject.NTDSSettingsObjectDN] = $dcObject.HostName }
        }
        Write-Log INFO "DCs del dominio ($($dcs.Count)): $($dcs -join ', ')"
    }
    catch {
        $result.Success = $false
        $result.Errors.Add("No se pudo obtener la lista de DCs del dominio: $($_.Exception.Message)")
        Write-Host "  ERROR: no se pudo obtener la lista de DCs del dominio." -ForegroundColor Red
        Write-Log ERROR "No se pudo obtener la lista de DCs del dominio: $($_.Exception.Message)"
    }

    # Con un único DC no hay replicación dentro del dominio, pero sí la de las particiones del bosque (configuración,
    # esquema y DNS del bosque) que recibe de los DCs de otros dominios
    $singleDcForest = $dcs.Count -eq 1 -and $forestInfo -and @($forestInfo.Domains).Count -eq 1
    if ($dcs.Count -eq 1) {
        $result.Warnings.Add("El dominio tiene un único DC ($($dcs[0])): no hay redundancia.")
        Write-Host "  AVISO: solo hay un DC en el dominio: no hay redundancia." -ForegroundColor Yellow
        Write-Log AVISO "Solo hay un DC en el dominio ($($dcs[0])): no hay redundancia."
    }
    if ($dcs.Count -gt 0) {
        # Un DC que no responde se valora aparte, por la última replicación correcta que ven los demás:
        # por debajo de $offlineWarnDays se considera apagado, sin red o tras un cortafuegos (aviso, no bloquea); a partir de ahí es un fallo.
        # $offlineWarnDays debe quedar muy por debajo de la vida útil de los objetos eliminados.
        $offlineWarnDays = 7
        foreach ($dc in $dcs) {
            if (-not $dcState.ContainsKey($dc)) { $dcState[$dc] = Get-DCReachability -ComputerName $dc }
        }
        $unreachable = @($dcs | Where-Object { $dcState[$_] -eq 'Down' })
        if ($unreachable.Count -gt 0) {
            Write-Log AVISO "DCs que no responden (ni LDAP ni ADWS): $($unreachable -join ', ')"
        }
        # Encendidos pero sin ADWS accesible: su replicación desde ellos se valora con normalidad (en los demás DCs),
        # pero su replicación entrante no se puede leer desde aquí
        $noAdws = @($dcs | Where-Object { $dcState[$_] -eq 'NoADWS' })
        $localForRepl = try { Get-LocalFqdn } catch { $null }
        foreach ($dc in $noAdws) {
            if ($dc -eq $localForRepl) {
                # El propio DC: sin su replicación revisada no se valida nada, y la opción 2 no podría crear la cuenta aquí
                $result.Success = $false
                $result.Errors.Add("No se puede revisar la replicación de este DC: su servicio 'Servicios web de Active Directory' (ADWS) no responde en el puerto 9389. Arráncalo (Start-Service ADWS) y repite la opción 1.")
                Write-Host "  FALLO: el servicio ADWS de este DC no responde en el puerto 9389: no se puede revisar su replicación." -ForegroundColor Red
                Write-Host "         Arráncalo (Start-Service ADWS) y repite la opción 1." -ForegroundColor Red
                Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                continue
            }
            $result.Warnings.Add("'$dc' responde por LDAP (389) pero no por ADWS (9389): no se puede revisar desde aquí su replicación entrante. Revisa el cortafuegos o el servicio 'Servicios web de Active Directory' de ese DC, o ejecuta allí la opción 1.")
            Write-Host "  AVISO: '$dc' responde por LDAP (389) pero no por ADWS (9389): no se puede revisar desde aquí su replicación entrante." -ForegroundColor Yellow
            Write-Host "         Revisa el cortafuegos o el servicio 'Servicios web de Active Directory' de ese DC, o ejecuta allí la opción 1." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }

        $replRows = New-Object System.Collections.Generic.List[object]
        # Última replicación correcta desde cada DC origen, vista por los DCs de este dominio (FQDN -> fecha)
        $lastSuccessBySource = @{}
        $replFailures = 0
        $partnerCount = 0
        # Orígenes de otros dominios que no responden: se valoran como los DCs de este dominio que no responden
        $externalDown = New-Object System.Collections.Generic.List[string]
        # Fallos de conexión que siguen tras el reintento: índice en Errors y origen
        $connectionFailures = New-Object System.Collections.Generic.List[object]
        # 1722: servidor RPC no disponible; 1256: sistema remoto no disponible; 1727: llamada RPC fallida;
        # 8524: fallo de búsqueda DNS del origen; 1908: no se encontró el DC; 1355: el dominio no existe o no se pudo
        # contactar; 1753: el asignador de extremos no tiene el servicio (el origen aún no había arrancado AD).
        # 1908 es el habitual tras arrancar todos los DCs a la vez (corte de luz, reinicio del host).
        $connectionErrors = @(1722, 1256, 1727, 8524, 1908, 1355, 1753)
        foreach ($dc in ($dcs | Where-Object { $dcState[$_] -eq 'Up' })) {
            try {
                $metadata = @(Get-ADReplicationPartnerMetadata -Target $dc -Partition * -ErrorAction Stop)
            }
            catch {
                $replFailures++
                $result.Success = $false
                $result.Errors.Add("No se pudo consultar la replicación de '$dc' (¿apagado o inaccesible?): $($_.Exception.Message)")
                Write-Host "  ERROR: no se pudo consultar '$dc': $($_.Exception.Message)" -ForegroundColor Red
                Write-Log ERROR "No se pudo consultar la replicación de '$dc': $($_.Exception.Message)"
                # Justo después de arrancar, ADWS acepta conexiones antes de poder atenderlas
                $connectionFailures.Add([PSCustomObject]@{ Index = $result.Errors.Count - 1; Source = $dc; Code = $null })
                continue
            }

            if ($metadata.Count -eq 0) {
                # El único DC de un bosque de un solo dominio no replica con nadie
                if ($singleDcForest) { continue }
                $result.Warnings.Add("'$dc' no tiene partners de replicación entrantes.")
                Write-Log AVISO "'$dc' no tiene partners de replicación entrantes."
                continue
            }

            foreach ($p in $metadata) {
                $partnerCount++
                # Un origen de otro dominio (particiones de configuración, esquema y DNS del bosque) no está en la tabla:
                # su nombre DNS se lee de su objeto servidor, en la partición de configuración
                if (-not $ntdsToHost.ContainsKey($p.Partner)) {
                    $ntdsToHost[$p.Partner] = try {
                        (Get-ADObject -Identity ($p.Partner -replace '^CN=NTDS Settings,', '') -Properties dNSHostName -ErrorAction Stop).dNSHostName
                    }
                    catch { $null }
                }
                $partnerHost = $ntdsToHost[$p.Partner]
                $partnerName = if ($partnerHost) { $partnerHost.Split('.')[0] } else { ($p.Partner -split ',')[1] -replace '^CN=', '' }
                if ($partnerHost -and -not $dcState.ContainsKey($partnerHost)) {
                    $dcState[$partnerHost] = Get-DCReachability -ComputerName $partnerHost
                }
                $partnerIsDown = $partnerHost -and $dcState[$partnerHost] -eq 'Down'
                if ($partnerIsDown -and $partnerHost -notin $dcs -and $partnerHost -notin $externalDown) {
                    $externalDown.Add($partnerHost)
                    Write-Log AVISO "Origen de replicación de otro dominio que no responde (ni LDAP ni ADWS): $partnerHost"
                }

                # Un error de conexión puede ser antiguo: si el origen estuvo apagado y la partición no ha tenido cambios
                # desde que volvió, los metadatos conservan el intento fallido hasta la siguiente replicación periódica
                # (hasta 1 h). Si el origen responde ahora, se replica de nuevo esa partición y se valora el resultado nuevo.
                if ($p.LastReplicationResult -in $connectionErrors -and -not $partnerIsDown) {
                    $retried = Invoke-PartitionReplicationRetry -Destination $dc -Metadata $p
                    if ($retried) {
                        $oldResult = $p.LastReplicationResult
                        $p = $retried
                        if ($p.LastReplicationResult -eq 0) {
                            Write-Host "  OK: $partnerName -> $($dc.Split('.')[0]) ($($p.Partition)): el último intento había fallado (código $oldResult) cuando el origen no respondía; replicado de nuevo correctamente." -ForegroundColor Green
                            Write-Log OK "Replicación $partnerName -> $dc ($($p.Partition)) correcta al reintentarla (el último intento había fallado con el código $oldResult)."
                        }
                    }
                }

                $replRows.Add([PSCustomObject]@{
                    Destino   = $dc.Split('.')[0]
                    Origen    = $partnerName
                    Particion = $p.Partition
                    Fallos    = $p.ConsecutiveReplicationFailures
                    Resultado = $p.LastReplicationResult
                    UltimoOK  = $p.LastReplicationSuccess
                })
                if ($partnerHost -and $p.LastReplicationSuccess -and
                    (-not $lastSuccessBySource.ContainsKey($partnerHost) -or $p.LastReplicationSuccess -gt $lastSuccessBySource[$partnerHost])) {
                    $lastSuccessBySource[$partnerHost] = $p.LastReplicationSuccess
                }

                # La replicación desde un DC que no responde la valora el bloque de DCs que no responden
                if ($partnerIsDown) { continue }

                if ($p.LastReplicationResult -ne 0 -or $p.ConsecutiveReplicationFailures -gt 0) {
                    $replFailures++
                    $result.Success = $false
                    $result.Errors.Add("Replicación fallida $partnerName -> $($dc.Split('.')[0]) ($($p.Partition)): código $($p.LastReplicationResult), $($p.ConsecutiveReplicationFailures) fallos consecutivos, último éxito $($p.LastReplicationSuccess).")
                    Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                    if ($p.LastReplicationResult -in $connectionErrors) {
                        $connectionFailures.Add([PSCustomObject]@{ Index = $result.Errors.Count - 1; Source = $partnerHost; Code = $p.LastReplicationResult })
                    }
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

        $downSources = @($unreachable) + @($externalDown)
        if ($downSources.Count -gt 0) {
            $tombstoneDays = Get-TombstoneLifetime
            foreach ($dc in $downSources) {
                # Un RODC nunca es origen de replicación de otro DC: no hay "última replicación correcta desde él"
                if ($dc -in $rodcs) {
                    $downReason = Get-DCDownReason -ComputerName $dc
                    $result.Warnings.Add("El DC de solo lectura '$dc' no responde (ni por LDAP, 389, ni por ADWS, 9389): $downReason. Un RODC no replica hacia otros DCs, así que desde aquí no se sabe desde cuándo. Si lleva más de $tombstoneDays días sin replicar, no debe volver a conectarse.")
                    Write-Host "  AVISO: el DC de solo lectura '$dc' no responde (ni por LDAP, 389, ni por ADWS, 9389): $downReason." -ForegroundColor Yellow
                    Write-Host "         Un RODC no replica hacia otros DCs, así que desde aquí no se sabe desde cuándo. No bloquea; si lleva más de $tombstoneDays días sin replicar, no debe volver a conectarse." -ForegroundColor Yellow
                    Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
                    continue
                }
                $lastSeen = $lastSuccessBySource[$dc]
                if (-not $lastSeen) {
                    $replFailures++
                    $result.Success = $false
                    $result.Errors.Add("'$dc' no responde y ningún DC accesible tiene registrada una replicación correcta desde él.")
                    Write-Host "  FALLO: '$dc' no responde y ningún DC accesible tiene registrada una replicación correcta desde él." -ForegroundColor Red
                    Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                    continue
                }
                $age = (Get-Date) - $lastSeen
                $detail = "última replicación correcta desde él hace $(Format-Age $age) ($($lastSeen.ToString('g')))"
                if ($age.TotalDays -lt $offlineWarnDays) {
                    $downReason = Get-DCDownReason -ComputerName $dc
                    $result.Warnings.Add("'$dc' no responde (ni por LDAP, 389, ni por ADWS, 9389): $downReason; $detail.")
                    Write-Host "  AVISO: '$dc' no responde (ni por LDAP, 389, ni por ADWS, 9389): $downReason; $detail." -ForegroundColor Yellow
                    if ($roleHolders.Values -contains $dc) {
                        Write-Host "         Por la replicación no bloquearía hasta los $offlineWarnDays días, pero tiene roles FSMO: se valoran aparte (ver el fallo de los titulares de roles)." -ForegroundColor Yellow
                    }
                    else {
                        Write-Host "         No bloquea mientras sean menos de $offlineWarnDays días. Cuando vuelva, replicará los cambios pendientes." -ForegroundColor Yellow
                    }
                    Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
                }
                elseif ($age.TotalDays -lt $tombstoneDays) {
                    $replFailures++
                    $result.Success = $false
                    $result.Errors.Add("'$dc' no responde; $detail (más de $offlineWarnDays días). Si llega a $tombstoneDays días sin replicar, no podrá volver a conectarse.")
                    Write-Host "  FALLO: '$dc' no responde; $detail." -ForegroundColor Red
                    Write-Host "         Recupéralo antes de llegar a $tombstoneDays días sin replicar (vida útil de los objetos eliminados) o retíralo del dominio." -ForegroundColor Red
                    Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                }
                else {
                    $replFailures++
                    $result.Success = $false
                    $result.Errors.Add("'$dc' lleva $(Format-Age $age) sin replicar: supera la vida útil de los objetos eliminados ($tombstoneDays días). No debe volver a conectarse; hay que retirarlo con una limpieza de metadatos.")
                    Write-Host "  FALLO: '$dc' lleva $(Format-Age $age) sin replicar, más que la vida útil de los objetos eliminados ($tombstoneDays días)." -ForegroundColor Red
                    Write-Host "         No lo vuelvas a conectar: reintroduciría objetos eliminados. Retíralo con una limpieza de metadatos." -ForegroundColor Red
                    Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                }
            }
        }

        # Arranque conjunto (corte de luz, reinicio del host de virtualización): cada DC intenta replicar antes de que
        # los demás estén listos y AD no reintenta hasta la siguiente replicación periódica (hasta 1 h). Si todos los
        # DCs que responden arrancaron hace menos de $bulkStartMinutes, los fallos de conexión que siguen tras el
        # reintento se marcan como del arranque. Siguen bloqueando: la replicación aún no funciona.
        if ($connectionFailures.Count -gt 0) {
            $bulkStartMinutes = 60
            $localForBoot = $localForRepl
            $bootHosts = @(@($dcs | Where-Object { $dcState[$_] -ne 'Down' }) +
                           @($connectionFailures | ForEach-Object { $_.Source } | Where-Object { $_ -and $dcState[$_] -ne 'Down' }) |
                           Sort-Object -Unique)
            $bootAges = @{}
            foreach ($bootHost in $bootHosts) {
                $bootTime = Get-BootTime -ComputerName $bootHost -LocalFqdn $localForBoot
                if ($bootTime) { $bootAges[$bootHost] = ((Get-Date) - $bootTime).TotalMinutes }
            }
            $unknownBoot = @($bootHosts | Where-Object { -not $bootAges.ContainsKey($_) })
            Write-Log INFO "Arranque de los DCs (minutos): $(@($bootAges.Keys | ForEach-Object { '{0}={1:N0}' -f $_, $bootAges[$_] }) -join ', ')$(if ($unknownBoot) { " | sin leer: $($unknownBoot -join ', ')" })"
            $newestBoot = ($bootAges.Values | Measure-Object -Minimum).Minimum
            $oldestBoot = ($bootAges.Values | Measure-Object -Maximum).Maximum
            # "A la vez": todos los que se han podido leer arrancaron hace menos de $bulkStartMinutes y con menos de
            # $bulkSpreadMinutes de diferencia. Un DC que aún está arrancando puede no contestar por WinRM (p. ej., sin el
            # KDC de su dominio): basta con este DC y al menos otro.
            $bulkSpreadMinutes = 10
            if ($bootAges.Count -ge 2 -and $localForBoot -and $bootAges.ContainsKey($localForBoot) -and $oldestBoot -lt $bulkStartMinutes -and
                ($oldestBoot - $newestBoot) -le $bulkSpreadMinutes) {
                $result.BulkStart = $true
                $codes = @($connectionFailures | ForEach-Object { $_.Code } | Where-Object { $_ } | Sort-Object -Unique)
                $what = @(
                    if ($codes) { "los fallos de conexión de la replicación (código $($codes -join ', '))" }
                    if (@($connectionFailures | Where-Object { -not $_.Code }).Count -gt 0) { 'los DCs cuya replicación aún no se puede consultar' }
                ) -join ' y '
                foreach ($failure in $connectionFailures) {
                    $result.Errors[$failure.Index] += ' Probablemente por el arranque conjunto reciente de los DCs.'
                }
                $notRead = if ($unknownBoot) { " (no se ha podido leer en $($unknownBoot -join ', '): probablemente aún está arrancando)" }
                $ago = if ([int]$newestBoot -eq [int]$oldestBoot) { "hace $([int]$oldestBoot) min" } else { "hace entre $([int]$newestBoot) y $([int]$oldestBoot) min" }
                $result.Warnings.Add("Los $($bootAges.Count) DCs consultados arrancaron a la vez $ago$($notRead): $what son, probablemente, del arranque. Espera unos minutos y repite la opción 1, o fuerza la replicación con 'repadmin /syncall /AdeP' en cada DC con fallos.")
                Write-Host "  AVISO: los $($bootAges.Count) DCs consultados arrancaron a la vez $ago (arranque conjunto, p. ej. tras un corte de luz)$($notRead)." -ForegroundColor Yellow
                Write-Host "         Probablemente, $what se deben al arranque: los DCs aún están poniendo en marcha sus servicios o intentaron replicar antes de que los demás estuvieran listos." -ForegroundColor Yellow
                Write-Host "         Siguen bloqueando porque al reintentarlos ahora no se han resuelto. Espera unos minutos y repite la opción 1, o fuerza la replicación con 'repadmin /syncall /AdeP' en cada DC con fallos." -ForegroundColor Yellow
                Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            }
            else {
                # Sin arranque conjunto: se señala el DC concreto que acaba de arrancar (p. ej., uno solo reiniciado)
                $recentSources = @{}
                foreach ($failure in $connectionFailures) {
                    if ($failure.Source -and $bootAges.ContainsKey($failure.Source) -and $bootAges[$failure.Source] -lt 15) {
                        $result.Errors[$failure.Index] += " '$($failure.Source)' arrancó hace $([int]$bootAges[$failure.Source]) min: puede que sus servicios aún no estén listos; repite la opción 1 en unos minutos."
                        $recentSources[$failure.Source] = [int]$bootAges[$failure.Source]
                    }
                }
                foreach ($recentSource in $recentSources.Keys) {
                    Write-Host "  AVISO: '$recentSource' arrancó hace $($recentSources[$recentSource]) min: puede que sus servicios aún no estén listos. Repite la opción 1 en unos minutos." -ForegroundColor Yellow
                    Write-Log AVISO "'$recentSource' arrancó hace $($recentSources[$recentSource]) min: los fallos de conexión con él pueden deberse a que sus servicios aún no están listos."
                }
            }
        }

        $checkedCount = $dcs.Count - $unreachable.Count - $noAdws.Count
        if ($replFailures -gt 0) {
            Write-Host "  FALLOS DE REPLICACIÓN DETECTADOS: $replFailures (ver resumen final)." -ForegroundColor Red
            Write-Log FALLO "Se han detectado $replFailures fallo(s) de replicación."
        }
        elseif ($partnerCount -eq 0 -and $singleDcForest) {
            Write-Host "  INFO: es el único DC del bosque: no hay replicación que validar." -ForegroundColor DarkGray
            Write-Log INFO "Es el único DC del bosque: no hay replicación que validar."
        }
        elseif ($dcs.Count -eq 1) {
            Write-Host "  OK: sin fallos en la replicación que este DC recibe de los demás dominios del bosque." -ForegroundColor Green
            Write-Log OK "Sin fallos en la replicación que $($dcs[0]) recibe de los demás dominios del bosque."
        }
        elseif ($unreachable.Count -gt 0 -or $noAdws.Count -gt 0) {
            Write-Host "  OK: sin fallos de replicación en $(if ($checkedCount -eq 1) { 'el único DC que se ha podido revisar' } else { "los $checkedCount DCs que se han podido revisar" })." -ForegroundColor Green
            Write-Log OK "Sin fallos de replicación en los $checkedCount DCs revisados ($($unreachable.Count) no responden, $($noAdws.Count) sin ADWS accesible)."
        }
        else {
            Write-Host "  OK: sin fallos de replicación en $($dcs.Count) DCs." -ForegroundColor Green
            Write-Log OK "Sin fallos de replicación en $($dcs.Count) DCs."
        }

        # repadmin intenta contactar con todos los DCs: con alguno apagado tarda mucho y no aporta nada nuevo
        if ($downSources.Count -eq 0) {
            Write-Host "  repadmin /replsummary (informativo):" -ForegroundColor DarkGray
            & repadmin /replsummary 2>&1 | Where-Object { "$_" -match '\S' } | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
            Write-Log INFO "Ejecutado: repadmin /replsummary (informativo)."
        }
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
        $timeSource = Get-TimeSource
        $source = $timeSource.Source
        $sourceHost = ($source -split '[,\s]')[0]
        # El PDC del dominio raíz toma la hora de un NTP externo; el de un dominio secundario, de un DC del dominio superior
        $isRootDomain = -not $domainInfo -or -not $forestInfo -or $domainInfo.DNSRoot -eq $forestInfo.RootDomain
        $expectedSource = if ($isRootDomain) { 'debería ser un NTP externo fiable' } else { "debería tomarla de un DC del dominio superior ($($domainInfo.ParentDomain)) por la jerarquía" }
        # Un DC de este mismo dominio como fuente: la jerarquía está invertida (suele pasar tras traspasar el rol PDC)
        $sourceIsDomainDc = @($dcs | Where-Object { $_ -ne $localFqdn -and $_ -eq $sourceHost }).Count -gt 0
        if ($timeSource.Error) {
            $result.Warnings.Add("Este DC es el emulador PDC y no se pudo leer su fuente horaria (w32tm: $($timeSource.Error)). Comprueba que el servicio Hora de Windows (w32time) está en marcha.")
            Write-Host "  AVISO: este DC es el emulador PDC y no se pudo leer su fuente horaria (w32tm: $($timeSource.Error))." -ForegroundColor Yellow
            Write-Host "         Comprueba que el servicio Hora de Windows (w32time) está en marcha." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        # Reloj local o proveedor de Hyper-V: el PDC no tiene una referencia externa
        elseif ($source -match 'Local CMOS Clock|Free-running System Clock|VM IC Time') {
            $result.Warnings.Add("Este DC es el emulador PDC y toma la hora de '$source': $expectedSource (opción 6 del menú).")
            Write-Host "  AVISO: este DC es el emulador PDC. Fuente horaria: '$source' ($expectedSource, opción 6 del menú)." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        elseif ($sourceIsDomainDc) {
            $result.Warnings.Add("Este DC es el emulador PDC, pero toma la hora de otro DC de su dominio ('$source'): la jerarquía horaria está invertida, algo habitual justo después de traspasar el rol PDC. Configura la hora con la opción 6 del menú, primero en este DC y después en '$sourceHost'.")
            Write-Host "  AVISO: este DC es el emulador PDC, pero toma la hora de otro DC de su dominio ('$source'): la jerarquía horaria está invertida." -ForegroundColor Yellow
            Write-Host "         Suele pasar justo después de traspasar el rol PDC. Usa la opción 6 del menú, primero en este DC y después en '$sourceHost'." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        elseif (-not $isRootDomain -and (Get-HostDomain $sourceHost) -ne $domainInfo.ParentDomain) {
            $result.Warnings.Add("Este DC es el emulador PDC de un dominio secundario y toma la hora de '$source': $expectedSource (opción 6 del menú).")
            Write-Host "  AVISO: este DC es el emulador PDC de un dominio secundario y toma la hora de '$source' ($expectedSource, opción 6 del menú)." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        # w32tm sigue mostrando como fuente el DC del dominio superior aunque esté apagado
        elseif (-not $isRootDomain -and $(if ($dcState.ContainsKey($sourceHost)) { $dcState[$sourceHost] } else { Get-DCReachability -ComputerName $sourceHost }) -eq 'Down') {
            $result.Warnings.Add("Este DC es el emulador PDC de un dominio secundario y toma la hora de '$sourceHost' (dominio superior), que no responde: mantiene la hora por su cuenta hasta que vuelva. Para que busque otro DC del dominio superior: w32tm /resync /rediscover.")
            Write-Host "  AVISO: este DC es el emulador PDC y toma la hora de '$sourceHost' (dominio superior), que no responde: mantiene la hora por su cuenta hasta que vuelva." -ForegroundColor Yellow
            Write-Host "         Para que busque otro DC del dominio superior: w32tm /resync /rediscover" -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        else {
            Write-Host "  OK: este DC es el emulador PDC y sincroniza con '$source'." -ForegroundColor Green
            Write-Log OK "Este DC es el emulador PDC y sincroniza con '$source'."
        }
    }
    elseif ($pdcDown) {
        $result.Warnings.Add("No se mide el desfase horario: el emulador PDC ($pdc) no responde. Este DC mantiene la hora por su cuenta hasta que vuelva.")
        Write-Host "  AVISO: el emulador PDC ($pdc) no responde: no se mide el desfase. Este DC mantiene la hora por su cuenta hasta que vuelva." -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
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
        $sysvolReady = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SysvolReady' -ErrorAction Stop).SysvolReady
        if ($sysvolReady -ne 1) {
            $result.Success = $false
            $result.Errors.Add("SYSVOL no está marcado como listo (SysvolReady=$sysvolReady). El DC puede no estar sirviendo GPOs/scripts de logon.")
            Write-Host "  ERROR: SysvolReady = $sysvolReady (esperado: 1)." -ForegroundColor Red
            # En un DC recién promovido, SYSVOL se publica cuando termina su primera sincronización con otro DC
            Write-Host "         En un DC recién promovido, SYSVOL no se publica hasta que termina su primera sincronización con otro DC." -ForegroundColor Red
            Write-Host "         Revisa el registro 'DFS Replication': 4614 (esperando la sincronización inicial), 4604 (completada) y, en el DC de origen, 2213 (replicación detenida)." -ForegroundColor Red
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
    # SYSVOL replicado con FRS (dominios que vienen de Windows Server 2003 sin migrar a DFSR): FRS está obsoleto y en
    # un dominio así no se pueden promover DCs con Windows Server 2019 o posterior
    $dfsrSysvol = Get-CimInstance -Namespace 'root/microsoftdfs' -ClassName DfsrReplicatedFolderInfo -Filter "ReplicatedFolderName='SYSVOL Share'" -ErrorAction SilentlyContinue
    $ntfrs = Get-Service -Name NtFrs -ErrorAction SilentlyContinue
    if (-not $dfsrSysvol -and $ntfrs.Status -eq 'Running') {
        $result.Warnings.Add("SYSVOL se replica con FRS, que está obsoleto: migra a DFSR (dfsrmig) antes de retirar los DCs antiguos. En un dominio con FRS no se pueden promover DCs con Windows Server 2019 o posterior.")
        Write-Host "  AVISO: SYSVOL se replica con FRS, que está obsoleto. Migra a DFSR (dfsrmig) antes de retirar los DCs antiguos:" -ForegroundColor Yellow
        Write-Host "         en un dominio con FRS no se pueden promover DCs con Windows Server 2019 o posterior." -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
    }
    else {
        Write-Log INFO "Replicación de SYSVOL: $(if ($dfsrSysvol) { "DFSR (estado $($dfsrSysvol.State))" } else { 'no determinada' })."
    }

    # --- Informativo no bloqueante: FSMO y espacio en disco -------------
    Write-Host "`nInformación adicional (no bloqueante):" -ForegroundColor DarkCyan
    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
        Write-Host "  FSMO dominio -> PDC: $($domain.PDCEmulator) | RID: $($domain.RIDMaster) | Infra: $($domain.InfrastructureMaster)"
        Write-Host "  FSMO bosque  -> Schema: $($forest.SchemaMaster) | Naming: $($forest.DomainNamingMaster)"
        Write-Log INFO "FSMO -> PDC: $($domain.PDCEmulator) | RID: $($domain.RIDMaster) | Infra: $($domain.InfrastructureMaster) | Schema: $($forest.SchemaMaster) | Naming: $($forest.DomainNamingMaster)"
        # El DC que vaya a sustituir a otros debe ser catálogo global: sin él, los inicios de sesión y las búsquedas en
        # el bosque dependen de otro DC. Tras activarlo, tarda en recibir las particiones de los demás dominios.
        $localRootDse = Get-ADRootDSE -ErrorAction Stop
        if ($localRootDse.isGlobalCatalogReady -ne 'TRUE') {
            $isGc = try { [bool](Get-ADDomainController -Identity (Get-LocalFqdn) -ErrorAction Stop).IsGlobalCatalog } catch { $false }
            $gcText = if ($isGc) { 'Este DC es catálogo global, pero aún no ha terminado de recibir las particiones del bosque (isGlobalCatalogReady = FALSE).' }
                      else { 'Este DC no es catálogo global. Si va a sustituir a otros DCs, conviene que lo sea (en un bosque de un solo dominio, todos los DCs deberían serlo).' }
            $result.Warnings.Add($gcText)
            Write-Host "  AVISO: $gcText" -ForegroundColor Yellow
            Write-Log AVISO $gcText
        }
        else {
            Write-Host "  Catálogo global: sí"
        }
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

    Set-HealthSessionSection -Result $result -DcState $dcState -RoleHolders $roleHolders
    return $result
}

# ============================================================
# Tarea 3: habilitar la Papelera de Reciclaje de Active Directory
# ============================================================
function Enable-ADRecycleBinTask {
    Write-Host ""
    Write-Host "=== Habilitar Papelera de Reciclaje de Active Directory ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la tarea: habilitar la Papelera de Reciclaje de AD."
    Reset-SessionSection -Key 'Papelera' -Capture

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

    # El cambio se hace en el maestro de nombres de dominio: se consulta allí para no depender
    # de que la habilitación hecha desde otro DC haya replicado ya a este
    $namingMaster = $forest.DomainNamingMaster
    # Con el maestro apagado, la consulta espera ~40 s antes de fallar
    $namingState = Get-DCReachability -ComputerName $namingMaster
    # Sin ADWS accesible (cortafuegos entre segmentos) se consulta por LDAP; la habilitación ya va por LDAP
    $useLdap = $namingState -eq 'NoADWS'
    if ($useLdap) {
        Write-Status INFO "el maestro de nombres de dominio ($namingMaster) no responde por ADWS (9389): se consulta por LDAP (389)." -Indent 0
    }
    if ($namingState -eq 'Down') {
        Write-Status AVISO "el maestro de nombres de dominio ($namingMaster) no responde (ni por LDAP, 389, ni por ADWS, 9389): la Papelera de Reciclaje solo se puede consultar y habilitar en él."
        Write-Status INFO "Arráncalo y repite esta opción o, si no va a volver, toma el rol de maestro de nombres en otro DC. La opción 7 muestra el estado de la Papelera según este DC." -Indent 4
        return
    }
    try {
        $state = Get-RecycleBinState -Server $namingMaster -UseLdap:$useLdap
    }
    catch {
        Write-Host "ERROR: no se pudo consultar el estado de la característica en el maestro de nombres de dominio ($namingMaster): $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar el estado de la Papelera de Reciclaje en $namingMaster : $($_.Exception.Message)"
        return
    }

    if ($state.Active) {
        Write-Host "La Papelera de Reciclaje ya está habilitada en este bosque (consultado en $namingMaster)." -ForegroundColor Green
        Write-Log INFO "La Papelera de Reciclaje ya estaba habilitada. Ámbitos: $($state.Feature.EnabledScopes -join '; ')"
        Write-Host "Ámbitos habilitados:"
        $state.Feature.EnabledScopes | ForEach-Object { Write-Host " - $_" }
        Add-SessionLine -Key 'Papelera' -Level OK -Text "Habilitada y activa en el bosque $($forest.Name) (consultado en $namingMaster)."
        return
    }
    if ($state.Enabled) {
        Write-Host "La Papelera de Reciclaje ya está habilitada en este bosque; la activación aún se está completando en $namingMaster (suele tardar de segundos a pocos minutos)." -ForegroundColor Green
        Write-Log INFO "La Papelera de Reciclaje ya estaba habilitada (activación pendiente de completarse en $namingMaster)."
        Add-SessionLine -Key 'Papelera' -Level OK -Text "Habilitada en el bosque $($forest.Name); la activación aún se estaba completando en $namingMaster."
        Show-RecycleBinPendingHint -Forest $forest
        return
    }

    # Con los roles repartidos, puede estar ya activa en el maestro de esquema sin haber llegado aún al de nombres
    if (Test-RecycleBinActiveOnSchemaMaster -Forest $forest) {
        Write-Host "La Papelera de Reciclaje ya está habilitada en este bosque, pero aún no ha llegado a $namingMaster." -ForegroundColor Green
        Write-Log INFO "La Papelera de Reciclaje está activa en el maestro de esquema ($($forest.SchemaMaster)) y pendiente de replicarse a $namingMaster."
        Add-SessionLine -Key 'Papelera' -Level OK -Text "Habilitada en el bosque $($forest.Name): activa en el maestro de esquema ($($forest.SchemaMaster)) y pendiente de llegar al de nombres ($namingMaster)."
        Show-RecycleBinPendingHint -Forest $forest
        return
    }

    Write-Host "La Papelera de Reciclaje no está habilitada en este bosque."
    if (-not (Test-TaskRequirement -Task 'Habilitar la Papelera de Reciclaje' -EnterpriseAdmin)) {
        Add-SessionLine -Key 'Papelera' -Level AVISO -Text "No está habilitada en el bosque $($forest.Name)."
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
        Add-SessionLine -Key 'Papelera' -Level AVISO -Text "No está habilitada en el bosque $($forest.Name): el operador canceló la habilitación."
        return
    }

    try {
        Write-Log ACCION "Habilitando la Papelera de Reciclaje en el bosque $($forest.Name) (operación irreversible)."
        # Operación 'enableOptionalFeature' del RootDSE en el maestro de nombres de dominio.
        # Enable-ADOptionalFeature devuelve "El servidor ha devuelto una referencia" cuando el maestro de nombres
        # y el de esquema están en DCs distintos; la operación del RootDSE funciona en ese caso.
        $rootDse = [ADSI]"LDAP://$namingMaster/RootDSE"
        $null = $rootDse.Put('enableOptionalFeature', "CN=Partitions,$($state.ConfigNC):$($state.Feature.FeatureGUID)")
        $null = $rootDse.SetInfo()
        Write-Log OK "Operación de habilitación aceptada por $namingMaster."
        # El cambio ya está hecho: se anota antes de consultar, para que un fallo de la consulta no lo deje sin anotar
        Add-SessionChange "Papelera de Reciclaje habilitada en el bosque $($forest.Name) (en $namingMaster)."

        # La operación queda registrada al momento, pero la característica puede tardar en figurar como activa.
        # Un error al consultar no cambia el resultado: se sigue con el último estado leído.
        $deadline = (Get-Date).AddSeconds(60)
        do {
            Start-Sleep -Seconds 3
            try { $state = Get-RecycleBinState -Server $namingMaster -UseLdap:$useLdap }
            catch { Write-Log INFO "No se pudo consultar el estado de la Papelera tras habilitarla: $($_.Exception.Message)" }
        } until ($state.Active -or (Get-Date) -gt $deadline)
        if ($state.Active) {
            Write-Host "Papelera de Reciclaje habilitada correctamente en el bosque $($forest.Name) (en $namingMaster)." -ForegroundColor Green
            Write-Log OK "Papelera de Reciclaje habilitada y activa en el bosque $($forest.Name) (en $namingMaster)."
            Add-SessionLine -Key 'Papelera' -Level OK -Text "Habilitada en esta sesión y activa en el bosque $($forest.Name) (en $namingMaster)."
        }
        else {
            Write-Host "Papelera de Reciclaje habilitada en el bosque $($forest.Name) (en $namingMaster); la activación aún se está completando. Compruébalo en unos minutos con esta opción o con la 7." -ForegroundColor Green
            Write-Log OK "Papelera de Reciclaje habilitada en $namingMaster; activación pendiente de completarse tras 60 s."
            Add-SessionLine -Key 'Papelera' -Level OK -Text "Habilitada en esta sesión en el bosque $($forest.Name) (en $namingMaster); la activación aún se estaba completando."
            Show-RecycleBinPendingHint -Forest $forest
        }
        Write-Host "Nota: la propagación a todos los DCs depende del intervalo de replicación de cada site." -ForegroundColor DarkGray
    }
    catch {
        # Si otro operador la habilitó mientras se pedía la confirmación, el error es "ya existe":
        # se vuelve a consultar en lugar de interpretar el texto del error, que depende del idioma
        $errorMessage = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
        # Justo después de una habilitación hay unos segundos en los que aún no figura en ningún sitio
        $recheck = $null
        $deadline = (Get-Date).AddSeconds(15)
        do {
            $recheck = try { Get-RecycleBinState -Server $namingMaster -UseLdap:$useLdap } catch { $null }
            if (-not $recheck.Enabled) { Start-Sleep -Seconds 3 }
        } until ($recheck.Enabled -or (Get-Date) -gt $deadline)
        if ($recheck.Enabled) {
            Write-Host "La Papelera de Reciclaje ya estaba habilitada en el bosque $($forest.Name) (se habilitó mientras se pedía la confirmación)." -ForegroundColor Green
            Write-Log INFO "La Papelera de Reciclaje ya estaba habilitada al intentar habilitarla (mensaje: $errorMessage)."
            Add-SessionLine -Key 'Papelera' -Level OK -Text "Habilitada en el bosque $($forest.Name): ya lo estaba al intentar habilitarla."
        }
        else {
            Write-Host "ERROR al habilitar la Papelera de Reciclaje: $errorMessage" -ForegroundColor Red
            Write-Log ERROR "Error al habilitar la Papelera de Reciclaje: $errorMessage"
        }
    }
}

# Con el maestro de nombres y el de esquema en DCs distintos, el maestro de nombres devuelve una referencia y es el de
# esquema quien escribe el cambio en CN=Partitions; el maestro de nombres lo recibe al replicar la configuración.
# Devuelve $true si la Papelera ya está activa en el maestro de esquema y este es distinto del de nombres.
function Test-RecycleBinActiveOnSchemaMaster {
    param([Parameter(Mandatory)]$Forest)
    $schemaMaster = $Forest.SchemaMaster
    if (-not $schemaMaster -or $schemaMaster -eq $Forest.DomainNamingMaster) { return $false }
    $schemaState = Get-DCReachability -ComputerName $schemaMaster
    if ($schemaState -eq 'Down') { return $false }
    try { return [bool](Get-RecycleBinState -Server $schemaMaster -UseLdap:($schemaState -eq 'NoADWS')).Active } catch { return $false }
}

# Explica qué falta cuando ya está activa en el maestro de esquema y cómo forzarlo.
function Show-RecycleBinPendingHint {
    param([Parameter(Mandatory)]$Forest)
    if (-not (Test-RecycleBinActiveOnSchemaMaster -Forest $Forest)) { return }
    $namingMaster = $Forest.DomainNamingMaster
    $schemaMaster = $Forest.SchemaMaster
    # La partición de configuración es la misma en todo el bosque: se lee en este DC
    $configNC = (Get-ADRootDSE -ErrorAction SilentlyContinue).configurationNamingContext
    Write-Status INFO "Ya está activa en el maestro de esquema ($schemaMaster): con los roles repartidos, es él quien escribe el cambio y el maestro de nombres lo recibe al replicar la configuración." -Indent 4
    Write-Status INFO "Se completará con la próxima replicación (dentro del sitio, como mucho en una hora). Para no esperar: repadmin /replicate $namingMaster $schemaMaster `"$configNC`"" -Indent 4
    Write-Status INFO "La primera vez tras habilitarla esa orden puede fallar con el error 8594 (el enlace de replicación se renegocia): repítela pasados unos segundos." -Indent 4
}

# Estado de la Papelera en un DC. La habilitación se completa por pasos: primero figura en el NTDS Settings
# del maestro de nombres, después en el ámbito del bosque (CN=Partitions) y por último en el resto de DCs.
# 'Enabled': ya se ha habilitado (aunque no haya terminado). 'Active': figura ya en el ámbito del bosque.
# -UseLdap: por LDAP directo (389), para un DC que no tiene ADWS accesible (p. ej., un cortafuegos entre segmentos que
# solo deja pasar los puertos de replicación). Devuelve los mismos datos que con los cmdlets.
function Get-RecycleBinState {
    param([Parameter(Mandatory)][string]$Server, [switch]$UseLdap)
    if ($UseLdap) {
        $rootDse = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Server/RootDSE")
        try {
            $configNC = [string]$rootDse.Properties['configurationNamingContext'].Value
            if (-not $configNC) { throw "no se pudo leer RootDSE en $Server por LDAP." }
            $featureDn = "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$configNC"
            $featureEntry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Server/$featureDn")
            $partitionsEntry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Server/CN=Partitions,$configNC")
            try {
                # EnabledScopes de Get-ADOptionalFeature es el vínculo inverso msDS-EnabledFeatureBL
                $featureEntry.RefreshCache(@('msDS-EnabledFeatureBL', 'msDS-OptionalFeatureGUID', 'distinguishedName'))
                $partitionsEntry.RefreshCache(@('msDS-EnabledFeature'))
                $feature = [PSCustomObject]@{
                    DistinguishedName = [string]$featureEntry.Properties['distinguishedName'].Value
                    FeatureGUID       = New-Object Guid (, [byte[]]$featureEntry.Properties['msDS-OptionalFeatureGUID'].Value)
                    EnabledScopes     = @($featureEntry.Properties['msDS-EnabledFeatureBL'] | ForEach-Object { "$_" })
                }
                $partitionFeatures = @($partitionsEntry.Properties['msDS-EnabledFeature'] | ForEach-Object { "$_" })
            }
            finally { $featureEntry.Dispose(); $partitionsEntry.Dispose() }
        }
        finally { $rootDse.Dispose() }
    }
    else {
        $feature = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -Server $Server -ErrorAction Stop
        $configNC = (Get-ADRootDSE -Server $Server -ErrorAction Stop).configurationNamingContext
        $partitionFeatures = @((Get-ADObject "CN=Partitions,$configNC" -Server $Server -Properties 'msDS-EnabledFeature' -ErrorAction Stop).'msDS-EnabledFeature')
    }
    $partitionsDn = "CN=Partitions,$configNC"
    $scopes = @($feature.EnabledScopes | ForEach-Object { "$_" })
    return [PSCustomObject]@{
        Feature  = $feature
        ConfigNC = $configNC
        Active   = ($scopes -contains $partitionsDn) -or ($partitionFeatures -contains $feature.DistinguishedName)
        Enabled  = ($scopes.Count -gt 0) -or ($partitionFeatures -contains $feature.DistinguishedName)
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
    Reset-SessionSection -Key 'Grupos' -Capture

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

    # Para el resumen de la sesión: miembros por grupo y cuentas con cada tipo de aviso (sin repetir entre grupos)
    $memberCounts = [ordered]@{}
    $findings = [ordered]@{
        'Sin inicio de sesión en más de 90 días'           = New-Object System.Collections.Generic.List[string]
        'Habilitadas y sin ningún inicio de sesión'        = New-Object System.Collections.Generic.List[string]
        'Deshabilitadas, pero aún en grupos privilegiados' = New-Object System.Collections.Generic.List[string]
        'Con contraseña que no caduca nunca'               = New-Object System.Collections.Generic.List[string]
    }
    foreach ($grpKey in $groupsToAudit.Keys) {
        $group = $groupsToAudit[$grpKey]
        Write-Host ""
        Write-Host "--- $grpKey ($($group.Name)) ---" -ForegroundColor Cyan
        Write-Log INFO "Auditando el grupo '$grpKey' ($($group.Name))."

        try {
            $members = Get-ADGroupMember -Identity $group -Recursive -ErrorAction Stop
        }
        catch {
            $gagmError = $_.Exception.Message
            try {
                $members = Get-GroupMembersLdap -Identity $group.SID.Value -Recursive
                Write-Host "  (Get-ADGroupMember ha fallado: $($gagmError.TrimEnd('.')). Se han leído los miembros por LDAP en este DC; los de otros dominios no se expanden.)" -ForegroundColor DarkGray
                Write-Log AVISO "Grupo '$grpKey': Get-ADGroupMember ha fallado ($gagmError); miembros leídos por LDAP en este DC."
            }
            catch {
                Write-Host "  ERROR al listar miembros: $gagmError" -ForegroundColor Red
                Write-Log ERROR "Grupo '$grpKey': error al listar miembros: $gagmError | por LDAP: $($_.Exception.Message)"
                $memberCounts[$grpKey] = 'sin leer'
                continue
            }
        }

        if (-not $members) {
            Write-Host "  (sin miembros)" -ForegroundColor DarkGray
            Write-Log INFO "Grupo '$grpKey': sin miembros."
            $memberCounts[$grpKey] = 0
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
        Write-Log INFO "Grupo '$grpKey': $(@($rows).Count) miembro(s): $(@($rows | ForEach-Object { if ($_.SamAccountName) { $_.SamAccountName } else { $_.Nombre } }) -join ', ')"
        $memberCounts[$grpKey] = @($rows).Count

        foreach ($r in $rows) {
            $kinds = @()
            if ($r.UltimoLogon -is [datetime] -and $r.UltimoLogon -lt (Get-Date).AddDays(-90)) {
                Write-Host "  AVISO: '$($r.SamAccountName)' sin login registrado desde hace más de 90 días ($($r.UltimoLogon))." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' sin login desde hace más de 90 días ($($r.UltimoLogon))."
                $kinds += 'Sin inicio de sesión en más de 90 días'
            }
            elseif ($r.Habilitada -eq $true -and $null -eq $r.UltimoLogon) {
                Write-Host "  AVISO: '$($r.SamAccountName)' está habilitada y no tiene ningún inicio de sesión registrado." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' habilitada y sin ningún inicio de sesión registrado."
                $kinds += 'Habilitadas y sin ningún inicio de sesión'
            }
            if ($r.Habilitada -eq $false) {
                Write-Host "  AVISO: '$($r.SamAccountName)' está deshabilitada pero sigue en el grupo (limpieza pendiente)." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' deshabilitada pero sigue en el grupo."
                $kinds += 'Deshabilitadas, pero aún en grupos privilegiados'
            }
            if ($r.PassNuncaExpira -eq $true) {
                Write-Host "  AVISO: '$($r.SamAccountName)' tiene la contraseña configurada para no expirar nunca." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' tiene la contraseña configurada para no expirar nunca."
                $kinds += 'Con contraseña que no caduca nunca'
            }
            foreach ($kind in $kinds) {
                if ($findings[$kind] -notcontains $r.SamAccountName) { $findings[$kind].Add($r.SamAccountName) }
            }
        }
    }
    $countText = @($memberCounts.Keys | ForEach-Object { "$_ $($memberCounts[$_])" }) -join ', '
    Add-SessionLine -Key 'Grupos' -Level INFO -Text "Miembros, incluidos los de grupos anidados: $countText."
    foreach ($kind in $findings.Keys) {
        if ($findings[$kind].Count -gt 0) { Add-SessionLine -Key 'Grupos' -Level AVISO -Text "$($kind): $($findings[$kind] -join ', ')." }
    }
    Write-Log INFO "Auditoría de grupos privilegiados finalizada."
}

# ============================================================
# Tarea 2: creación de usuario administrativo "adm.solitium"
# ============================================================
# Busca una cuenta en todos los DCs escribibles del dominio: creada en otro DC, puede no haber replicado aún a este
# (entre sitios, hasta el siguiente intervalo de replicación). Crearla otra vez dejaría dos cuentas con el mismo nombre.
function Find-AccountOnDCs {
    param([Parameter(Mandatory)][string]$SamAccountName)
    $foundOn = New-Object System.Collections.Generic.List[string]
    $notChecked = New-Object System.Collections.Generic.List[string]
    $dcs = @(Get-ADDomainController -Filter { IsReadOnly -eq $false } -ErrorAction Stop | Select-Object -ExpandProperty HostName)
    $domainDn = (Get-ADDomain -ErrorAction Stop).DistinguishedName
    foreach ($dc in $dcs) {
        $state = Get-DCReachability -ComputerName $dc
        if ($state -eq 'Down') {
            $notChecked.Add($dc)
            continue
        }
        try {
            if ($state -eq 'Up') {
                $found = [bool](Get-ADUser -Server $dc -Filter "SamAccountName -eq '$SamAccountName'" -ErrorAction Stop)
            }
            else {
                # Sin ADWS accesible se busca por LDAP directo (389), con las credenciales de la sesión
                $root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/$domainDn")
                $searcher = New-Object System.DirectoryServices.DirectorySearcher($root, "(&(objectClass=user)(sAMAccountName=$SamAccountName))")
                try { $found = $null -ne $searcher.FindOne() }
                finally { $searcher.Dispose(); $root.Dispose() }
                Write-Log INFO "'$dc' no tiene ADWS accesible: '$SamAccountName' se ha buscado por LDAP."
            }
            if ($found) { $foundOn.Add($dc) }
        }
        catch {
            Write-Log INFO "No se pudo buscar '$SamAccountName' en '$dc': $($_.Exception.Message)"
            $notChecked.Add($dc)
        }
    }
    Write-Log INFO "Búsqueda de '$SamAccountName' en $($dcs.Count) DC(s): encontrada en [$($foundOn -join ', ')], sin comprobar en [$($notChecked -join ', ')]."
    return [PSCustomObject]@{ FoundOn = @($foundOn); NotChecked = @($notChecked) }
}

function New-PrivilegedAdminUser {
    $samAccountName = 'adm.solitium'
    Write-Log INFO "Inicio de la tarea: crear el usuario administrativo '$samAccountName'."
    Reset-SessionSection -Key 'Cuenta'

    if (-not (Test-TaskRequirement -Task "Crear el usuario '$samAccountName'" -WritableDC -DomainAdmin -SessionKey 'Cuenta')) { return }
    $legacy = (Get-RunContext).LegacyOs
    # Fallos críticos de las validaciones que el operador decide pasar por alto (0 si no hay)
    $overrideCount = 0

    Write-Host ""
    Write-Host "Ejecutando validaciones previas obligatorias (Test-DCHealth) antes de crear la cuenta..." -ForegroundColor Cyan
    if ($legacy) {
        Write-Host "Modo limitado: donde las validaciones remitan a las opciones 1, 5 o 6, aquí repite la opción 2 o corrige el problema a mano." -ForegroundColor DarkGray
        Write-Host "Esas opciones se usan en el DC nuevo, con Windows Server 2016 o posterior." -ForegroundColor DarkGray
    }
    $health = Test-DCHealth
    # Si los únicos fallos son titulares caídos con roles del bosque (esquema, nombres de dominio), se continúa:
    # crear la cuenta y añadirla a sus grupos no usa esos roles. Cada titular así añade un único fallo a Errors.
    $forestRolesOnly = -not $health.Success -and $health.ForestRoleHoldersDown.Count -gt 0 -and
                       $health.Errors.Count -eq $health.ForestRoleHoldersDown.Count
    if ($forestRolesOnly) {
        Write-Host ""
        Write-Status AVISO "no responde el titular de roles del bosque: $($health.ForestRoleHoldersDown -join '; ')."
        Write-Status INFO "Crear la cuenta no necesita esos roles: se continúa. Arranca ese DC o, si no va a volver, toma sus roles en otro DC." -Indent 4
        Add-SessionLine -Key 'Cuenta' -Level AVISO -Text "Se ha seguido sin el titular de los roles del bosque, que no responde: $($health.ForestRoleHoldersDown -join '; ')."
    }
    elseif (-not $health.Success) {
        Write-Host ""
        # Solo los titulares de roles del dominio bloquean por sí mismos; los del bosque, no (ver arriba)
        $domainRoleHoldersDown = @($health.RoleHoldersDown | Where-Object { $_ -notin $health.ForestRoleHoldersDown })
        if ($domainRoleHoldersDown.Count -gt 0) {
            Write-Host "SE CANCELA la creación del usuario: el titular de los roles FSMO no responde: $($domainRoleHoldersDown -join '; ')." -ForegroundColor Red
            Write-Host "No se crean cuentas privilegiadas con un titular de roles caído. Arráncalo o, si no va a volver, toma sus roles en otro DC y vuelve a intentarlo." -ForegroundColor Red
            if ($health.Errors.Count -gt $domainRoleHoldersDown.Count) {
                Write-Host "Además hay otros fallos críticos (ver el resumen de arriba)." -ForegroundColor Red
            }
            Write-Log FALLO "Creación de '$samAccountName' cancelada: el titular de los roles FSMO no responde: $($domainRoleHoldersDown -join '; ')."
            Add-SessionLine -Key 'Cuenta' -Level FALLO -Text "Cancelada: el titular de los roles FSMO del dominio no responde: $($domainRoleHoldersDown -join '; ')."
            return
        }
        # Los demás fallos no impiden crear la cuenta en este DC. Al llegar a un entorno que no se conoce (p. ej., para tener
        # la cuenta antes de migrar) puede haber fallos que no se pueden corregir antes: se explican y se pide confirmación.
        # En modo limitado no hay opciones 1 ni 6: las indicaciones remiten a los comandos.
        if ($health.TimeNotAdvertised) {
            Write-Host "FALLO: este DC no se anuncia como servidor de hora (dcdiag Advertising)." -ForegroundColor Red
            $pdc = $health.PdcEmulator
            $isPdc = $false
            if ($pdc) { try { $isPdc = $pdc -eq (Get-LocalFqdn) } catch { } }
            if ($null -ne $health.RecentBootMinutes) {
                # Tras arrancar, el servicio de hora no se anuncia hasta sincronizar (en el laboratorio, entre 5 y 20 min)
                Write-Host "Este DC arrancó hace $($health.RecentBootMinutes) min: el servicio de hora no se anuncia hasta que se sincroniza. Espera unos minutos y vuelve a intentarlo." -ForegroundColor Red
                if ($legacy) { Write-Host "Si a los 20 min de arrancar sigue igual, revisa la hora de este DC (w32tm /query /status)." -ForegroundColor Red }
                else { Write-Host "Si a los 20 min de arrancar sigue igual, revisa la hora con la opción 6 del menú (Configuración NTP)." -ForegroundColor Red }
            }
            else {
                Write-Host "Suele ser porque no tiene una fuente horaria fiable; por ejemplo, justo después de traspasar el emulador PDC." -ForegroundColor Red
                $pdcText = if ($pdc) { "el emulador PDC ($pdc)" } else { 'el emulador PDC' }
                if ($legacy -and $isPdc) {
                    Write-Host "Este DC es el emulador PDC: configura en él un NTP externo (w32tm /config /manualpeerlist:<servidores> /syncfromflags:manual /reliable:yes /update) y vuelve a intentarlo." -ForegroundColor Red
                }
                elseif ($legacy) {
                    Write-Host "Configura primero $pdcText con un NTP externo y después este DC con la jerarquía del dominio (w32tm /config /syncfromflags:domhier /update). Luego vuelve a intentarlo." -ForegroundColor Red
                }
                elseif ($isPdc) {
                    Write-Host "Este DC es el emulador PDC: configura en él un NTP externo con la opción 6 del menú (Configuración NTP) y vuelve a intentarlo." -ForegroundColor Red
                }
                else {
                    Write-Host "Usa la opción 6 del menú (Configuración NTP): primero en $pdcText, con un NTP externo, y después en este DC. Luego vuelve a intentarlo." -ForegroundColor Red
                }
            }
            if ($health.Errors.Count -gt 1) {
                Write-Host "Además hay otros fallos críticos (ver el resumen de arriba)." -ForegroundColor Red
            }
            $failureText = 'este DC no se anuncia como servidor de hora (dcdiag Advertising)'
            $bootNote = if ($null -ne $health.RecentBootMinutes) { " Arrancó hace $($health.RecentBootMinutes) min: espera unos minutos y repítela." }
                        elseif ($legacy) { ' Revisa la hora con w32tm.' }
                        else { ' Revisa la hora con la opción 6.' }
            $cancelText = "Cancelada: este DC no se anuncia como servidor de hora (dcdiag Advertising).$bootNote"
        }
        else {
            Write-Host "FALLO: hay fallos críticos sin resolver (ver detalle arriba)." -ForegroundColor Red
            if ($health.BulkStart) {
                Write-Host "Los fallos de replicación parecen del arranque conjunto reciente de los DCs: espera unos minutos (o fuerza 'repadmin /syncall /AdeP') y vuelve a intentarlo." -ForegroundColor Red
            }
            if ($legacy) { Write-Host "Corrige la replicación o el estado del DC y repite la opción 2, que vuelve a ejecutar las validaciones." -ForegroundColor Red }
            else { Write-Host "Corrige la replicación/estado del DC (opción 1 del menú para repetir el diagnóstico) y vuelve a intentarlo." -ForegroundColor Red }
            $failureText = 'las validaciones de salud tienen fallos críticos'
            $bulkNote = if ($health.BulkStart) { ' Parecen del arranque conjunto reciente de los DCs: espera unos minutos y repítela.' }
            $cancelText = "Cancelada: las validaciones de salud tienen fallos críticos (ver 'Salud y replicación').$bulkNote"
        }
        Write-Host ""
        Write-Host "Puedes crearla en este DC de todos modos, pero:" -ForegroundColor Yellow
        Write-Host "  - si la replicación falla, tardará en llegar a los demás DCs o no llegará, y en ellos no podrás iniciar sesión con ella;" -ForegroundColor Yellow
        Write-Host "  - si la hora no está bien sincronizada, el inicio de sesión con Kerberos puede fallar." -ForegroundColor Yellow
        Write-Host "Lo recomendable es corregir los fallos y repetir la opción." -ForegroundColor Yellow
        $answer = Read-Host "Para crearla pese a los fallos, escribe CREAR (cualquier otra respuesta la cancela)"
        if ("$answer".Trim() -cne 'CREAR') {
            Write-Host "SE CANCELA la creación del usuario." -ForegroundColor Red
            Write-Log FALLO "Creación de '$samAccountName' cancelada: $failureText."
            Add-SessionLine -Key 'Cuenta' -Level FALLO -Text $cancelText
            return
        }
        $overrideCount = $health.Errors.Count
        Write-Log ACCION "El operador confirma crear '$samAccountName' pese a $overrideCount fallo(s) crítico(s) de las validaciones: $($health.Errors -join ' | ')"
    }

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
        # Todas las operaciones de la cuenta van contra este DC: sin -Server, cada cmdlet usa el DC que le dé
        # el localizador, y la contraseña o los grupos podrían ir a un DC al que la cuenta aún no ha replicado
        $dcServer = Get-LocalFqdn
    }
    catch {
        Write-Host "ERROR: no se pudo consultar el dominio/bosque: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar el dominio/bosque: $($_.Exception.Message)"
        Add-SessionLine -Key 'Cuenta' -Level ERROR -Text "No se pudo consultar el dominio o el bosque: $($_.Exception.Message)"
        return
    }

    try {
        $existing = Find-AccountOnDCs -SamAccountName $samAccountName
    }
    catch {
        Write-Host "ERROR: no se pudo obtener la lista de DCs para comprobar si '$samAccountName' ya existe: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo comprobar si '$samAccountName' ya existe: $($_.Exception.Message)"
        Add-SessionLine -Key 'Cuenta' -Level ERROR -Text "No se pudo comprobar si ya existía: $($_.Exception.Message)"
        return
    }
    if ($existing.FoundOn.Count -gt 0) {
        Write-Host "El usuario '$samAccountName' ya existe en: $($existing.FoundOn -join ', '). Se cancela esta tarea." -ForegroundColor Red
        if ($existing.FoundOn -notcontains $dcServer) {
            Write-Host "Todavía no ha replicado a este DC: espera a la replicación antes de revisarla aquí." -ForegroundColor Yellow
        }
        Write-Log AVISO "El usuario '$samAccountName' ya existe en: $($existing.FoundOn -join ', '). Tarea cancelada."
        Add-SessionLine -Key 'Cuenta' -Level INFO -Text "Ya existe en: $($existing.FoundOn -join ', '). No se ha creado otra."
        return
    }
    if ($existing.NotChecked.Count -gt 0) {
        Write-Status AVISO "no se ha podido comprobar en $($existing.NotChecked -join ', ') (no responde: apagado, sin red o bloqueado por un cortafuegos). Si alguien creó allí '$samAccountName' y aún no ha replicado, quedaría duplicada."
        if (-not (Read-YesNo "¿Crear la cuenta igualmente?")) {
            Write-Log INFO "Creación de '$samAccountName' cancelada: hay DCs sin comprobar y el operador no quiso continuar."
            Add-SessionLine -Key 'Cuenta' -Level INFO -Text "Cancelada por el operador: no se pudo comprobar si ya existía en $($existing.NotChecked -join ', ')."
            return
        }
        Write-Log INFO "El operador decide crear '$samAccountName' aunque no se ha podido comprobar en: $($existing.NotChecked -join ', ')."
        Add-SessionLine -Key 'Cuenta' -Level AVISO -Text "No se pudo comprobar si ya existía en $($existing.NotChecked -join ', '), que no responde: el operador decidió crearla igualmente."
    }

    $isForestRoot = ($domain.DNSRoot -eq $forest.RootDomain)

    Write-Host ""
    Write-Host "=== Creación de usuario administrativo: $samAccountName ===" -ForegroundColor Cyan
    Write-Host "Dominio           : $($domain.DNSRoot)"
    Write-Host "Bosque            : $($forest.Name)"
    Write-Host "¿Dominio raíz?    : $isForestRoot"
    Write-Log INFO "Dominio: $($domain.DNSRoot) | Bosque: $($forest.Name) | Dominio raíz: $isForestRoot"
    Write-Host ""

    $ouPath = Read-TargetOU -Domain $domain -Server $dcServer
    if (-not $ouPath) {
        Write-Log ERROR "Creación de '$samAccountName' cancelada: no se pudo obtener la lista de OUs."
        Add-SessionLine -Key 'Cuenta' -Level ERROR -Text 'Cancelada: no se pudo obtener la lista de OUs.'
        return
    }
    Write-Log INFO "OU destino seleccionada: $ouPath"

    $addForestGroups = $false
    if ($isForestRoot -and -not (Get-RunContext).EnterpriseAdmin) {
        Write-Host ""
        Write-Host "No perteneces a 'Enterprise Admins': no se puede añadir '$samAccountName' a 'Enterprise Admins' ni a 'Schema Admins'." -ForegroundColor Yellow
        Write-Log AVISO "El usuario actual no es Enterprise Admin: no se ofrece añadir '$samAccountName' a 'Enterprise Admins' y 'Schema Admins'."
    }
    elseif ($isForestRoot) {
        Write-Host ""
        Write-Host "'Enterprise Admins' y 'Schema Admins' dan control sobre todo el bosque. Microsoft recomienda dejarlos vacíos" -ForegroundColor Yellow
        Write-Host "y añadir cuentas solo de forma puntual, cuando se necesiten." -ForegroundColor Yellow
        $addForestGroups = Read-YesNo "¿Añadir también '$samAccountName' a 'Enterprise Admins' y 'Schema Admins'?" -DefaultYes
        Write-Log INFO "Añadir '$samAccountName' a 'Enterprise Admins' y 'Schema Admins': $(if ($addForestGroups) { 'sí' } else { 'no' })."
    }

    $securePwd = Get-NewUserPassword

    try {
        Write-Log ACCION "Creando la cuenta '$samAccountName' (deshabilitada) en $ouPath, en $dcServer."
        New-ADUser `
            -Server $dcServer `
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
        Add-SessionLine -Key 'Cuenta' -Level ERROR -Text "Error al crear la cuenta en $ouPath : $($_.Exception.Message)"
        return
    }

    try {
        Set-ADAccountPassword -Identity $samAccountName -Server $dcServer -Reset -NewPassword $securePwd -ErrorAction Stop
        Write-Log ACCION "Contraseña asignada a '$samAccountName'."
        Enable-ADAccount -Identity $samAccountName -Server $dcServer -ErrorAction Stop
        Write-Log ACCION "Cuenta '$samAccountName' habilitada."
        Write-Host "Usuario creado correctamente en: $ouPath" -ForegroundColor Green
    }
    catch {
        $setupError = $_.Exception.Message
        Write-Host "ERROR al asignar la contraseña o habilitar la cuenta: $setupError" -ForegroundColor Red
        Write-Log ERROR "Error al asignar la contraseña o habilitar '$samAccountName': $setupError"
        try {
            Write-Log ACCION "Eliminando la cuenta a medio crear '$samAccountName'."
            Remove-ADUser -Identity $samAccountName -Server $dcServer -Confirm:$false -ErrorAction Stop
            Write-Host "Se ha eliminado la cuenta a medio crear. Puedes reintentar la tarea." -ForegroundColor Yellow
            Write-Log OK "Cuenta a medio crear '$samAccountName' eliminada."
            Add-SessionLine -Key 'Cuenta' -Level ERROR -Text "Error al asignar la contraseña o habilitar la cuenta: $($setupError.TrimEnd('.')). Se ha eliminado la cuenta a medio crear."
        }
        catch {
            Write-Host "No se pudo eliminar la cuenta a medio crear ($samAccountName); bórrala manualmente: $($_.Exception.Message)" -ForegroundColor Red
            Write-Log ERROR "No se pudo eliminar la cuenta a medio crear '$samAccountName': $($_.Exception.Message)"
            Add-SessionLine -Key 'Cuenta' -Level ERROR -Text "Error al asignar la contraseña o habilitar la cuenta: $($setupError.TrimEnd('.')). No se pudo eliminar la cuenta a medio crear, que sigue deshabilitada en $ouPath : bórrala a mano."
            Add-SessionChange "Cuenta '$samAccountName' creada a medias (deshabilitada) en $ouPath : bórrala a mano."
        }
        return
    }

    # Avisos de la cuenta ya creada, para el resumen de la sesión
    $accountWarnings = New-Object System.Collections.Generic.List[string]
    try {
        Set-ADAccountControl -Identity $samAccountName -Server $dcServer -AccountNotDelegated $true -ErrorAction Stop
        Write-Host "Marcada como 'no delegable' (cuenta sensible)." -ForegroundColor Green
        Write-Log ACCION "Cuenta '$samAccountName' marcada como 'no delegable'."
    }
    catch {
        Write-Host "Aviso: no se pudo marcar la cuenta como no delegable: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Log AVISO "No se pudo marcar '$samAccountName' como no delegable: $($_.Exception.Message)"
        $accountWarnings.Add("No se pudo marcar como 'no delegable': $($_.Exception.Message)")
    }

    if (-not $isForestRoot) {
        Write-Host "Aviso: este dominio no es la raíz del bosque; 'Enterprise Admins' y 'Schema Admins'" -ForegroundColor Yellow
        Write-Host "solo existen en el dominio raíz y no se añadirán automáticamente desde aquí." -ForegroundColor Yellow
        Write-Log AVISO "No es el dominio raíz: no se añade '$samAccountName' a 'Enterprise Admins' ni 'Schema Admins'."
    }
    # Get-PrivilegedGroupSet solo incluye Enterprise Admins y Schema Admins si se le indica dominio raíz
    $groupsToAdd = Get-PrivilegedGroupSet -Domain $domain -IsForestRoot ($isForestRoot -and $addForestGroups)

    $addedGroups = New-Object System.Collections.Generic.List[string]
    foreach ($grpKey in $groupsToAdd.Keys) {
        $adGroup = $groupsToAdd[$grpKey]
        try {
            Add-ADGroupMember -Identity $adGroup -Members $samAccountName -Server $dcServer -ErrorAction Stop
            Write-Host " + Añadido a '$($adGroup.Name)'" -ForegroundColor Green
            Write-Log ACCION "'$samAccountName' añadido al grupo '$($adGroup.Name)'."
            $addedGroups.Add($adGroup.Name)
        }
        catch {
            Write-Host " - No se pudo añadir a '$($adGroup.Name)': $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Log AVISO "No se pudo añadir '$samAccountName' al grupo '$($adGroup.Name)': $($_.Exception.Message)"
            $accountWarnings.Add("No se pudo añadir al grupo '$($adGroup.Name)': $($_.Exception.Message)")
        }
    }
    $groupsText = if ($addedGroups.Count -gt 0) { $addedGroups -join ', ' } else { 'ninguno' }
    Add-SessionLine -Key 'Cuenta' -Level OK -Text "Creada y habilitada en $ouPath (en $dcServer). Grupos: $groupsText."
    if ($overrideCount -gt 0) {
        Add-SessionLine -Key 'Cuenta' -Level AVISO -Text "Creada pese a $overrideCount fallo(s) crítico(s) de las validaciones, por decisión del operador: corrígelos ('Salud y replicación') y comprueba que la cuenta llega a los demás DCs."
    }
    foreach ($warning in $accountWarnings) { Add-SessionLine -Key 'Cuenta' -Level AVISO -Text $warning }
    if (-not $isForestRoot) {
        Add-SessionLine -Key 'Cuenta' -Level INFO -Text "No se ha añadido a 'Enterprise Admins' ni 'Schema Admins': solo existen en el dominio raíz del bosque."
    }
    elseif (-not $addForestGroups) {
        $reason = if ((Get-RunContext).EnterpriseAdmin) { 'lo ha decidido el operador' } else { "el usuario actual no pertenece a 'Enterprise Admins'" }
        Add-SessionLine -Key 'Cuenta' -Level INFO -Text "No se ha añadido a 'Enterprise Admins' ni 'Schema Admins': $reason."
    }
    Add-SessionChange "Cuenta '$samAccountName' creada en $ouPath (en $dcServer), en los grupos: $groupsText$(if ($overrideCount -gt 0) { " (pese a $overrideCount fallo(s) crítico(s) de las validaciones)" })."

    Write-Host ""
    Write-Host "=== Resumen de grupos actuales ===" -ForegroundColor Cyan
    try {
        $currentGroups = @((Get-ADUser $samAccountName -Server $dcServer -Properties MemberOf -ErrorAction Stop).MemberOf |
            ForEach-Object { (Get-ADGroup $_ -Server $dcServer -ErrorAction Stop).Name } |
            Sort-Object)
        $currentGroups | ForEach-Object { Write-Host " - $_" }
        Write-Log INFO "Grupos actuales de '$samAccountName': $($currentGroups -join ', ')"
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
# Zonas inversas que existen fuera del servidor DNS local. Una zona creada en otro DC tarda en llegar aquí:
# primero la replicación de AD (segundos o minutos) y después el sondeo de AD del servidor DNS (cada 3 minutos).
# Se buscan en AD (particiones DNS del dominio y del bosque, y el contenedor heredado de System) y en el DNS de los demás DCs.
# También en las particiones de los demás dominios del bosque (Source = 'OtherDomain'): esas zonas no llegarán nunca
# a este DC, porque solo se replican a los DNS de su dominio.
function Get-PendingReverseZones {
    param([Parameter(Mandatory)]$Domain, [Parameter(Mandatory)]$Forest, [string[]]$OtherDCs = @())
    $rootDn = 'DC=' + ($Forest.RootDomain -replace '\.', ',DC=')
    $zoneFilter = '(&(objectClass=dnsZone)(name=*.in-addr.arpa))'
    $containers = @(
        "CN=MicrosoftDNS,DC=DomainDnsZones,$($Domain.DistinguishedName)"
        "CN=MicrosoftDNS,DC=ForestDnsZones,$rootDn"
        "CN=MicrosoftDNS,CN=System,$($Domain.DistinguishedName)"
    )
    $zones = @()
    foreach ($container in $containers) {
        try {
            # Las zonas borradas se renombran a "..Deleted-<zona>" hasta que desaparecen
            $zones += Get-ADObject -SearchBase $container -SearchScope OneLevel -LDAPFilter $zoneFilter -ErrorAction Stop |
                Where-Object { $_.Name -notlike '..*' } |
                ForEach-Object { [PSCustomObject]@{ Zone = $_.Name; Source = 'AD'; Domain = $Domain.DNSRoot } }
        }
        catch {
            Write-Log INFO "No se pudieron leer las zonas DNS de '$container': $($_.Exception.Message)"
        }
    }
    # Particiones DNS de los demás dominios: se leen en uno de sus DCs, localizado por su NTDS Settings en la
    # configuración (lectura local) para no esperar al localizador si el dominio no tiene ningún DC encendido
    $configNC = try { (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext } catch { $null }
    foreach ($otherDomain in @($Forest.Domains | Where-Object { $_ -ne $Domain.DNSRoot })) {
        $otherDn = 'DC=' + ($otherDomain -replace '\.', ',DC=')
        $otherHosts = @()
        try {
            $otherHosts = @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter "(&(objectClass=nTDSDSA)(|(msDS-HasDomainNCs=$otherDn)(hasMasterNCs=$otherDn)))" -ErrorAction Stop |
                ForEach-Object { (Get-ADObject -Identity ($_.DistinguishedName -replace '^CN=NTDS Settings,', '') -Properties dNSHostName -ErrorAction Stop).dNSHostName } |
                Where-Object { $_ })
        }
        catch {
            Write-Log INFO "No se pudieron obtener los DCs del dominio '$otherDomain': $($_.Exception.Message)"
        }
        $otherServer = $otherHosts | Where-Object { Test-TcpPort -ComputerName $_ -Port 9389 } | Select-Object -First 1
        if (-not $otherServer) {
            Write-Log INFO "No se consultan las zonas DNS del dominio '$otherDomain': ninguno de sus DCs responde por ADWS (9389)."
            continue
        }
        foreach ($container in "CN=MicrosoftDNS,DC=DomainDnsZones,$otherDn", "CN=MicrosoftDNS,CN=System,$otherDn") {
            try {
                $zones += Get-ADObject -Server $otherServer -SearchBase $container -SearchScope OneLevel -LDAPFilter $zoneFilter -ErrorAction Stop |
                    Where-Object { $_.Name -notlike '..*' } |
                    ForEach-Object { [PSCustomObject]@{ Zone = $_.Name; Source = 'OtherDomain'; Domain = $otherDomain } }
            }
            catch {
                Write-Log INFO "No se pudieron leer las zonas DNS de '$container' en '$otherServer': $($_.Exception.Message)"
            }
        }
    }
    foreach ($dc in $OtherDCs) {
        # Los cmdlets de DnsServer usan WinRM (5985): con el DC apagado, o con su servicio DNS (53) parado,
        # esperarían unos 20 s antes de fallar
        if (-not (Test-TcpPort -ComputerName $dc -Port 5985) -or -not (Test-TcpPort -ComputerName $dc -Port 53)) {
            Write-Log INFO "No se consultan las zonas del servidor DNS de '$dc': no responde."
            continue
        }
        try {
            $zones += Get-DnsServerZone -ComputerName $dc -ErrorAction Stop |
                Where-Object { $_.IsReverseLookupZone -and -not $_.IsAutoCreated } |
                ForEach-Object { [PSCustomObject]@{ Zone = $_.ZoneName; Source = $dc; Domain = $Domain.DNSRoot } }
        }
        catch {
            Write-Log INFO "No se pudieron leer las zonas del servidor DNS de '$dc': $($_.Exception.Message)"
        }
    }
    return $zones
}

# IPv4 de los DCs de los demás dominios del bosque (IP -> nombre). Los nombres se leen en la configuración del bosque
# (lectura local) y se resuelven por DNS con un tiempo máximo por DC.
function Get-OtherDomainDcAddresses {
    param([Parameter(Mandatory)][string]$DomainDn)
    $map = @{}
    try {
        $configNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
        $hosts = @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=nTDSDSA)' -Properties 'msDS-HasDomainNCs', 'hasMasterNCs' -ErrorAction Stop |
            Where-Object { (@($_.'msDS-HasDomainNCs') + @($_.hasMasterNCs)) -notcontains $DomainDn } |
            ForEach-Object { (Get-ADObject -Identity ($_.DistinguishedName -replace '^CN=NTDS Settings,', '') -Properties dNSHostName -ErrorAction Stop).dNSHostName } |
            Where-Object { $_ })
    }
    catch {
        Write-Log INFO "No se pudieron leer los DCs de los demás dominios del bosque: $($_.Exception.Message)"
        return $map
    }
    foreach ($dcHost in $hosts) {
        try {
            $lookup = [System.Net.Dns]::GetHostAddressesAsync($dcHost)
            if ($lookup.Wait(3000)) {
                $lookup.Result | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $map["$_"] = $dcHost }
            }
        }
        catch {
            Write-Log INFO "No se pudo resolver '$dcHost': $($_.Exception.Message)"
        }
    }
    return $map
}

# Comprueba el PTR de una IP en el DNS local y, si falta, ofrece registrarlo con ipconfig /registerdns.
# -Server: dirección en la que atiende el DNS de este DC (127.0.0.1 salvo que no escuche ahí).
function Test-PtrRecord {
    param([Parameter(Mandatory)][string]$IPAddress, [string]$Server = '127.0.0.1')
    $ptr = @(Resolve-DnsName -Name $IPAddress -Type PTR -Server $Server -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'PTR' })
    if ($ptr) {
        Write-Status OK "PTR de $IPAddress -> $($ptr.NameHost -join ', ')"
        return
    }
    Write-Status AVISO "no hay registro PTR para $IPAddress."
    if (-not (Read-YesNo "    ¿Ejecutar 'ipconfig /registerdns' para registrarlo?")) {
        Write-Log INFO "El operador decidió no registrar el PTR de $IPAddress."
        return
    }
    Write-Log ACCION "Ejecutando 'ipconfig /registerdns' para registrar el PTR de $IPAddress."
    & ipconfig /registerdns | Out-Null
    Add-SessionChange "Registro DNS del DC renovado (ipconfig /registerdns) para crear el PTR de $IPAddress."
    # El registro es asíncrono y puede hacerse en otro DC; se espera hasta 30 s a que aparezca aquí
    for ($i = 0; $i -lt 6 -and -not $ptr; $i++) {
        Start-Sleep -Seconds 5
        $ptr = @(Resolve-DnsName -Name $IPAddress -Type PTR -Server $Server -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'PTR' })
    }
    if ($ptr) {
        Write-Status OK "PTR de $IPAddress registrado -> $($ptr.NameHost -join ', ')"
    }
    else {
        Write-Status INFO "el PTR de $IPAddress aún no aparece: el registro puede tardar unos minutos. Repite esta comprobación más tarde."
    }
}

function Test-DnsConfiguration {
    Write-Host ""
    Write-Host "=== Comprobaciones de DNS ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de las comprobaciones de DNS."
    Reset-SessionSection -Key 'DNS' -Capture

    if (-not (Test-TaskRequirement -Task 'Comprobaciones de DNS' -OnDC)) { return }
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
    # DCs de los demás dominios del bosque: el DNS de un DC de un dominio hijo puede ser un DC del raíz (y al revés).
    # Sus IP solo se resuelven si algún servidor DNS configurado no es de este dominio.
    $otherDomainDcByIp = $null
    $otherDcCount = @($allDcs | Where-Object { $_.HostName -ne $thisDc.HostName }).Count
    $adapters = @(Get-NetIPConfiguration | Where-Object { $_.IPv4Address -and $_.NetAdapter.Status -eq 'Up' })

    # El módulo DnsServer viene con las herramientas de administración, no con el rol: un DC puede no ser servidor DNS
    # (el DNS está en otros DCs o en otro producto). Entonces no hay reenviadores ni zonas locales que revisar, y los
    # registros se consultan en un servidor DNS de las tarjetas de red. Además, el DNS local puede no escuchar en
    # 127.0.0.1 (lista de direcciones restringida): se busca la dirección propia en la que atiende.
    $dnsService = Get-Service -Name DNS -ErrorAction SilentlyContinue
    $localDns = $dnsService -and $dnsService.Status -eq 'Running'
    $dnsQueryServer = $null
    if ($localDns) {
        $dnsQueryServer = @('127.0.0.1') + $ownIPs | Where-Object { Test-TcpPort -ComputerName $_ -Port 53 -TimeoutMs 1000 } | Select-Object -First 1
        if ($dnsQueryServer -and $dnsQueryServer -ne '127.0.0.1') {
            Write-Status INFO "el servidor DNS de este DC no atiende en 127.0.0.1: los registros se consultan en $dnsQueryServer." -Indent 0
        }
    }
    else {
        $dnsServiceText = if ($dnsService) { "está '$($dnsService.Status)'" } else { 'no está instalado' }
        Write-Status AVISO "el servicio Servidor DNS de este DC $($dnsServiceText): no se revisan reenviadores ni zonas, y los registros se consultan en el primer servidor DNS de las tarjetas de red que responda." -Indent 0
    }
    # Servidores DNS de las tarjetas que han respondido, por si el DNS no está en este DC
    $respondingDnsServers = New-Object System.Collections.Generic.List[string]

    # --- 1. Servidores DNS de las tarjetas de red -------------------------
    Write-Host "`n[1/4] Servidores DNS configurados en las tarjetas de red" -ForegroundColor DarkCyan
    foreach ($adapter in $adapters) {
        $servers = @((Get-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
        Write-Host "  Interfaz '$($adapter.InterfaceAlias)' (IP: $($adapter.IPv4Address.IPAddress -join ', '))"
        Write-Log INFO "Interfaz '$($adapter.InterfaceAlias)' (IP: $($adapter.IPv4Address.IPAddress -join ', ')): servidores DNS = $($servers -join ', ')"

        if ($servers.Count -eq 0) {
            # Sin IPv4: puede tener solo DNS IPv6 (::1 es este DC). fec0:0:0:ffff::1-3 son los valores por defecto, no configurados.
            $servers6 = @((Get-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses |
                Where-Object { $_ -and $_ -notlike 'fec0:0:0:ffff::*' })
            if ($servers6.Count -gt 0) {
                $selfText = if ($servers6 -contains '::1') { ' (::1 es este DC)' } else { '' }
                Write-Status AVISO "solo tiene servidores DNS IPv6: $($servers6 -join ', ')$selfText. Esta comprobación revisa solo los IPv4; añade 127.0.0.1 y la IPv4 de otro DC para que el DC no dependa solo de IPv6." -Indent 4
                Write-Log AVISO "Interfaz '$($adapter.InterfaceAlias)': solo servidores DNS IPv6 ($($servers6 -join ', '))."
            }
            else {
                Write-Status FALLO "no tiene servidores DNS configurados." -Indent 4
            }
            continue
        }

        $hasSelf = $false
        $hasExternal = $false
        $notResponding = New-Object System.Collections.Generic.List[int]
        $negativeAnswer = @{}
        for ($i = 0; $i -lt $servers.Count; $i++) {
            $server = $servers[$i]
            $isDomainDns = $true
            if ($server -like '127.*' -or $server -in $ownIPs) {
                $kind = 'este DC'; $color = 'Green'; $hasSelf = $true
            }
            elseif ($dcByIp.ContainsKey($server)) {
                $kind = "DC del dominio ($($dcByIp[$server]))"; $color = 'Green'
            }
            else {
                if ($null -eq $otherDomainDcByIp) { $otherDomainDcByIp = Get-OtherDomainDcAddresses -DomainDn $domain.DistinguishedName }
                if ($otherDomainDcByIp.ContainsKey($server)) {
                    $kind = "DC de otro dominio del bosque ($($otherDomainDcByIp[$server]))"; $color = 'Green'
                }
                else {
                    $kind = 'NO es un DC del bosque'; $color = 'Red'; $hasExternal = $true; $isDomainDns = $false
                }
            }

            # Un servidor de la lista que no responde retrasa cada consulta del DC hasta que pasa al siguiente
            $answer = ''
            if ($isDomainDns) {
                $stopwatch = [Diagnostics.Stopwatch]::StartNew()
                try {
                    Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$($domain.DNSRoot)" -Type SRV -Server $server -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null
                    $answer = " | responde ($($stopwatch.ElapsedMilliseconds) ms)"
                    $respondingDnsServers.Add($server)
                }
                catch {
                    $color = 'Red'
                    $notResponding.Add($i)
                    # 9001-9005 y 9501 (formato, fallo del servidor, no existe, no implementado, rechazada, sin registros):
                    # el servidor contesta, pero no resuelve este dominio (p. ej., un DC de otro dominio sin reenvío hacia este)
                    $code = $_.Exception.NativeErrorCode
                    if (($code -ge 9001 -and $code -le 9005) -or $code -eq 9501) {
                        $answer = ' | responde, pero NO RESUELVE este dominio'
                        $negativeAnswer[$i] = $_.Exception.Message
                        Write-Log AVISO "El servidor DNS $server ($kind) responde, pero no resuelve el dominio: $($_.Exception.Message)"
                    }
                    else {
                        $answer = ' | NO RESPONDE'
                        Write-Log AVISO "El servidor DNS $server ($kind) no responde: $($_.Exception.Message)"
                    }
                }
            }
            Write-Host ("    {0}. {1,-15} -> {2}{3}" -f ($i + 1), $server, $kind, $answer) -ForegroundColor $color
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

        $isForestDc = { param($ip) $dcByIp.ContainsKey($ip) -or ($otherDomainDcByIp -and $otherDomainDcByIp.ContainsKey($ip)) }
        $domainDnsCount = @($servers | Where-Object { $_ -like '127.*' -or $_ -in $ownIPs -or (& $isForestDc $_) }).Count
        if ($notResponding.Count -gt 0) {
            $correct = $false
            # Si el que no responde es un DC: ¿está caído entero o solo su servicio DNS?
            $reason = @(foreach ($index in $notResponding) {
                $server = $servers[$index]
                if ($negativeAnswer.ContainsKey($index)) { "$server (responde, pero no resuelve este dominio: $($negativeAnswer[$index]))" }
                elseif (& $isForestDc $server) {
                    if ((Get-DCReachability -ComputerName $server) -ne 'Down') { "$server (el DC responde, pero su servicio DNS no)" }
                    else { "$server (el DC no responde: apagado, sin red o bloqueado por un cortafuegos)" }
                }
                else { "$server (servicio DNS de este DC)" }
            })
            if ($notResponding.Count -ge $domainDnsCount) {
                Write-Status FALLO "ningún servidor DNS de la lista resuelve este dominio: $($reason -join '; '). El DC no puede localizar otros DCs." -Indent 4
            }
            elseif ($negativeAnswer.ContainsKey(0)) {
                # Una respuesta negativa se da por buena: el cliente DNS no pregunta al siguiente servidor
                Write-Status FALLO "el servidor DNS preferido no resuelve este dominio: $($reason[0]). El cliente DNS da por buena esa respuesta y no pregunta a los siguientes: este DC no localiza los DCs de su dominio." -Indent 4
            }
            elseif ($notResponding -contains 0) {
                Write-Status AVISO "el servidor DNS preferido no responde: $($reason[0]). Cada consulta espera a que falle antes de pasar al siguiente, lo que ralentiza replicación, Kerberos y Netlogon." -Indent 4
            }
            else {
                Write-Status AVISO "no sirven de respaldo: $($reason -join '; '). Si falla el preferido, este DC no podrá localizar los DCs de su dominio con ellos." -Indent 4
            }
        }
        if ($correct) {
            Write-Status OK "configuración correcta." -Indent 4
        }
    }

    # --- 2. Reenviadores ---------------------------------------------------
    Write-Host "`n[2/4] Reenviadores del servidor DNS" -ForegroundColor DarkCyan
    try {
        if (-not $localDns) { throw (New-Object System.InvalidOperationException 'sin servidor DNS local') }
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
        if (-not $localDns) { Write-Status INFO "no se revisan: el servicio Servidor DNS de este DC no está en marcha." }
        else { Write-Status FALLO "no se pudieron leer los reenviadores: $($_.Exception.Message)" }
    }

    # --- 3. Zonas de búsqueda inversa --------------------------------------
    Write-Host "`n[3/4] Zonas de búsqueda inversa" -ForegroundColor DarkCyan
    $reverseZones = $null
    if (-not $localDns) {
        Write-Status INFO "no se revisan: el servicio Servidor DNS de este DC no está en marcha. Compruébalas con la opción 5 en un DC con DNS."
    }
    else {
        try {
            $reverseZones = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { $_.IsReverseLookupZone -and -not $_.IsAutoCreated })
        }
        catch {
            Write-Status FALLO "no se pudieron leer las zonas DNS: $($_.Exception.Message)"
        }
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
        $otherDcNames = @($allDcs | Where-Object { $_.HostName -ne $thisDc.HostName } | ForEach-Object { $_.HostName })
        $pendingZones = @(Get-PendingReverseZones -Domain $domain -Forest $forest -OtherDCs $otherDcNames)

        $checkedZones = @{}
        foreach ($adapter in $adapters) {
            foreach ($address in $adapter.IPv4Address) {
                $octets = $address.IPAddress.Split('.')
                $zone24 = "$($octets[2]).$($octets[1]).$($octets[0]).in-addr.arpa"
                if ($checkedZones.ContainsKey($zone24)) { continue }
                $checkedZones[$zone24] = $true

                $justCreated = $false
                $covering = $reverseZones |
                    Where-Object { $zone24 -eq $_.ZoneName -or $zone24 -like "*.$($_.ZoneName)" } |
                    Select-Object -First 1
                # -like y no EndsWith, que distingue mayúsculas ('...IN-ADDR.ARPA')
                $matchingZones = @($pendingZones | Where-Object { $zone24 -eq $_.Zone -or $zone24 -like "*.$($_.Zone)" })
                # Si está en AD y en otro DC, se informa de AD: es lo que queda más cerca de cargarse aquí
                $pendingZone = $matchingZones | Where-Object { $_.Source -ne 'OtherDomain' } |
                    Sort-Object { $_.Source -ne 'AD' } |
                    Select-Object -First 1
                # Zona de otro dominio con ámbito de dominio: no llegará nunca a este DC
                $otherDomainZone = $matchingZones | Where-Object { $_.Source -eq 'OtherDomain' } | Select-Object -First 1
                if ($covering) {
                    Write-Status OK "$($address.IPAddress)/$($address.PrefixLength) está cubierta por la zona '$($covering.ZoneName)'."
                    if ($otherDomainZone) {
                        Write-Status AVISO "el dominio '$($otherDomainZone.Domain)' tiene otra zona para esta red ('$($otherDomainZone.Zone)'), con replicación solo a ese dominio: son dos copias distintas y los PTR de cada dominio van a la suya."
                        Write-Status INFO "Conviene dejar una sola, con replicación a todo el bosque (Set-DnsServerPrimaryZone -Name <zona> -ReplicationScope Forest), y eliminar la otra." -Indent 4
                    }
                }
                elseif ($pendingZone.Source -eq 'AD') {
                    Write-Status AVISO "la zona '$($pendingZone.Zone)' ya existe en AD (creada en otro DC), pero este servidor DNS aún no la ha cargado. Lo hará solo en unos 3 minutos; no hace falta crearla."
                    Write-Log INFO "Zona inversa '$($pendingZone.Zone)' presente en AD y pendiente de cargar en el DNS local."
                }
                elseif ($pendingZone) {
                    Write-Status AVISO "la zona '$($pendingZone.Zone)' ya existe en $($pendingZone.Source), pero aún no ha llegado a este DC. Llegará con la replicación de AD: en el mismo sitio, en unos minutos; entre sitios distintos, según el calendario del vínculo entre sitios (por defecto, cada 180 minutos). No hace falta crearla."
                    Write-Log INFO "Zona inversa '$($pendingZone.Zone)' presente en $($pendingZone.Source) y pendiente de replicar a este DC."
                }
                elseif ($otherDomainZone) {
                    Write-Status AVISO "la zona '$($otherDomainZone.Zone)' ya existe, pero en el dominio '$($otherDomainZone.Domain)' y con replicación solo a ese dominio: los DNS de este dominio no la cargarán."
                    Write-Status INFO "No crees otra: serían dos copias distintas y los PTR de cada dominio irían a la suya. Si esta red la usan varios dominios, cambia esa zona a replicación a todo el bosque en un DC de '$($otherDomainZone.Domain)': Set-DnsServerPrimaryZone -Name '$($otherDomainZone.Zone)' -ReplicationScope Forest" -Indent 4
                    Write-Log INFO "Zona inversa '$($otherDomainZone.Zone)' presente en el dominio '$($otherDomainZone.Domain)' con ámbito de dominio: no se ofrece crear otra."
                }
                else {
                    Write-Status AVISO "no existe ninguna zona inversa que cubra $($address.IPAddress)/$($address.PrefixLength)."
                    $context = Get-RunContext
                    if (-not $context.IsWritableDC -or -not ($context.DomainAdmin -or $context.EnterpriseAdmin)) {
                        Write-Status INFO "no se ofrece crearla: hace falta un DC escribible y pertenecer a 'Domain Admins'." -Indent 4
                        continue
                    }
                    # En un bosque con varios dominios, una red puede tener equipos de más de uno: la zona se replica a
                    # todo el bosque para que la carguen los DNS de todos (basta con 'Domain Admins' de cualquier dominio)
                    $scope = if (@($forest.Domains).Count -gt 1) { 'Forest' } else { 'Domain' }
                    $scopeLabel = if ($scope -eq 'Forest') { 'replicación a todo el bosque, que tiene varios dominios' } else { 'replicación a todo el dominio' }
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
                    if (Read-YesNo "    ¿Crear la zona inversa $zoneName (red $networkId, integrada en AD, $scopeLabel, solo actualizaciones seguras)?") {
                        try {
                            Write-Log ACCION "Creando la zona inversa $zoneName (red $networkId, integrada en AD, $scopeLabel, actualizaciones seguras)."
                            Add-DnsServerPrimaryZone -NetworkId $networkId -ReplicationScope $scope -DynamicUpdate Secure -ErrorAction Stop
                            Write-Status OK "zona $zoneName creada."
                            Add-SessionChange "Zona inversa $zoneName creada (red $networkId, $scopeLabel)."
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
                    if ($dnsQueryServer) { Test-PtrRecord -IPAddress $address.IPAddress -Server $dnsQueryServer }
                    else { Write-Status AVISO "no se comprueba el PTR de $($address.IPAddress): el servidor DNS de este DC no atiende en el puerto 53 de ninguna de sus direcciones." }
                }
                elseif ($pendingZone) {
                    Write-Status INFO "El PTR de $($address.IPAddress) se podrá comprobar cuando la zona esté cargada (repite la opción 5 en unos minutos)."
                }
                elseif ($otherDomainZone) {
                    Write-Status INFO "Mientras esa zona solo se replique a '$($otherDomainZone.Domain)', este DC no puede registrar en ella el PTR de $($address.IPAddress)."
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
    $isRodc = [bool]$thisDc.IsReadOnly
    $site = $thisDc.Site

    # En un RODC las zonas son copias de solo lectura (sin actualizaciones dinámicas): el ajuste real está en los DCs
    # escribibles. Se consulta el servidor DNS del primero que responda (los cmdlets de DnsServer usan WinRM, 5985).
    $writableDnsServer = $null
    if ($isRodc) {
        $writableDnsServer = $allDcs | Where-Object { -not $_.IsReadOnly } | ForEach-Object { $_.HostName } |
            Where-Object { (Test-TcpPort -ComputerName $_ -Port 5985) -and (Test-TcpPort -ComputerName $_ -Port 53) } |
            Select-Object -First 1
    }
    # Sin servidor DNS local no hay zonas que revisar aquí
    foreach ($zone in @(if ($localDns) { $dnsRoot, "_msdcs.$rootDomain" })) {
        try {
            $zoneInfo = Get-DnsServerZone -Name $zone -ErrorAction Stop
            if ($zoneInfo.IsReadOnly) {
                $writableZone = $null
                if ($writableDnsServer) {
                    try { $writableZone = Get-DnsServerZone -Name $zone -ComputerName $writableDnsServer -ErrorAction Stop }
                    catch { Write-Log INFO "No se pudo leer la zona '$zone' en '$writableDnsServer': $($_.Exception.Message)" }
                }
                if (-not $writableZone) {
                    Write-Status INFO "zona '$zone': copia de solo lectura en este RODC; las actualizaciones dinámicas las atiende un DC escribible. Revisa este ajuste con la opción 5 en un DC escribible."
                }
                elseif ("$($writableZone.DynamicUpdate)" -eq 'Secure') {
                    Write-Status OK "zona '$zone': copia de solo lectura en este RODC; en $writableDnsServer, solo actualizaciones dinámicas seguras."
                }
                else {
                    Write-Status AVISO "zona '$zone': en $writableDnsServer, actualizaciones dinámicas = $($writableZone.DynamicUpdate). Lo recomendado es 'Secure' (solo seguras); cámbialo en un DC escribible."
                }
                continue
            }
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

    # Un RODC solo registra los registros de su sitio (y ningún _kpasswd): los genéricos deben existir, con los DCs
    # escribibles, pero sin él. Se comprueban además sus registros de Kerberos y de catálogo global del sitio.
    $srvChecks = @(
        @{ Name = "_ldap._tcp.dc._msdcs.$dnsRoot";                        Desc = 'Localizador de DCs (LDAP)';     ExpectSelf = -not $isRodc }
        @{ Name = "_kerberos._tcp.dc._msdcs.$dnsRoot";                    Desc = 'Localizador de KDC (Kerberos)'; ExpectSelf = -not $isRodc }
        @{ Name = "_ldap._tcp.$site._sites.dc._msdcs.$dnsRoot";           Desc = "DCs del sitio '$site'";         ExpectSelf = $true }
        @{ Name = "_ldap._tcp.$dnsRoot";                                  Desc = 'LDAP del dominio';              ExpectSelf = -not $isRodc }
        @{ Name = "_kerberos._tcp.$dnsRoot";                              Desc = 'Kerberos del dominio';          ExpectSelf = -not $isRodc }
        @{ Name = "_kpasswd._tcp.$dnsRoot";                               Desc = 'Cambio de contraseña Kerberos'; ExpectSelf = -not $isRodc }
        @{ Name = "_ldap._tcp.pdc._msdcs.$dnsRoot";                       Desc = 'Emulador PDC';                  ExpectSelf = ($domain.PDCEmulator -eq $myHost) }
        @{ Name = "_gc._tcp.$rootDomain";                                 Desc = 'Catálogo global';               ExpectSelf = [bool]$thisDc.IsGlobalCatalog -and -not $isRodc }
    )
    if ($isRodc) {
        Write-Status INFO "este DC es de solo lectura (RODC): solo registra los registros de su sitio ('$site'). Los genéricos deben apuntar a los DCs escribibles, sin él."
        $srvChecks += @{ Name = "_kerberos._tcp.$site._sites.dc._msdcs.$dnsRoot"; Desc = "KDC del sitio '$site'"; ExpectSelf = $true }
        if ($thisDc.IsGlobalCatalog) {
            $srvChecks += @{ Name = "_gc._tcp.$site._sites.$rootDomain"; Desc = "Catálogo global del sitio '$site'"; ExpectSelf = $true }
        }
    }

    # Dónde se consultan los registros: el DNS de este DC o, si no lo tiene, el primer DNS de las tarjetas que respondió
    if (-not $dnsQueryServer) {
        $dnsQueryServer = $respondingDnsServers | Select-Object -First 1
        if ($dnsQueryServer) { Write-Status INFO "registros consultados en el servidor DNS $dnsQueryServer." }
    }
    if (-not $dnsQueryServer) {
        Write-Status FALLO "no hay ningún servidor DNS que responda al que consultar los registros de localización de AD (ver el apartado 1)."
        Write-Log INFO "Comprobaciones de DNS finalizadas."
        return
    }

    $srvProblems = $false
    foreach ($check in $srvChecks) {
        try {
            $records = @(Resolve-DnsName -Name $check.Name -Type SRV -Server $dnsQueryServer -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'SRV' })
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
        $cname = Resolve-DnsName -Name $alias -Type CNAME -Server $dnsQueryServer -DnsOnly -ErrorAction Stop |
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
    Reset-SessionSection -Key 'NTP' -Capture

    # En un equipo que no es DC cambiaría la hora de ese equipo como si fuera un DC
    if (-not (Test-TaskRequirement -Task 'Configuración NTP' -OnDC)) { return }

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
        $localFqdn = Get-LocalFqdn
    }
    catch {
        Write-Host "ERROR: no se pudo consultar el dominio o el nombre de este equipo: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar el dominio o el nombre de este equipo: $($_.Exception.Message)"
        return
    }

    $pdc = $domain.PDCEmulator
    if (-not $pdc) {
        Write-Status FALLO "el rol de emulador PDC no tiene un titular válido: no se puede revisar ni configurar la hora del dominio." -Indent 0
        Write-Status INFO "La opción 1 da el detalle. Toma el rol en un DC que funcione (Move-ADDirectoryServerOperationMasterRole -Force) y repite esta opción."
        return
    }
    $isPdc = $pdc -eq $localFqdn
    # Solo el PDC del dominio raíz del bosque usa NTP externo; en un dominio secundario, el PDC toma la hora de un DC
    # del dominio superior, y los demás DCs, del PDC de su dominio o de un DC del dominio superior
    $isRootDomain = $domain.DNSRoot -eq $forest.RootDomain
    $parentDomain = $domain.ParentDomain
    $w32Params = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    $syncType = Get-RegistryValueOrNull -Path $w32Params -Name 'Type'
    $ntpServers = Get-RegistryValueOrNull -Path $w32Params -Name 'NtpServer'
    $timeSource = Get-TimeSource
    $source = $timeSource.Source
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
    Write-Host "Fuente actual         : $(if ($timeSource.Error) { 'no se pudo leer' } else { $source })"
    Write-Log INFO "NTP: es PDC = $isPdc | tipo = $syncType | NtpServer = '$ntpServers' | fuente actual = '$source'"
    if ($timeSource.Error) {
        # Sin la fuente no se puede valorar la configuración, y cambiarla con el servicio parado no la aplicaría
        Write-Host ""
        Write-Status FALLO "no se pudo leer la fuente horaria de este DC (w32tm: $($timeSource.Error))." -Indent 0
        Write-Status INFO "Comprueba que el servicio Hora de Windows está en marcha (Get-Service w32time; Start-Service w32time) y repite esta opción."
        return
    }
    Add-SessionLine -Key 'NTP' -Level INFO -Text "$(if ($isPdc) { 'Es el emulador PDC' } else { "No es el emulador PDC ($pdc)" }); sincronización $syncType ($typeDesc); fuente al empezar: '$source'."

    $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $vmicEnabled = Get-RegistryValueOrNull -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\VMICTimeProvider' -Name 'Enabled'
    # El estado del servicio vmictimesync no sirve: en Server 2025 sigue en marcha aunque se desactive en el host.
    # Lo fiable es la fuente horaria real: si es el proveedor de Hyper-V, el host está dando la hora.
    if ($computerSystem.Manufacturer -eq 'Microsoft Corporation' -and $computerSystem.Model -eq 'Virtual Machine' -and
        $vmicEnabled -eq 1 -and $source -match 'VM IC Time') {
        Write-Host ""
        Write-Status AVISO "este DC es una VM de Hyper-V con el proveedor de hora del host activo (VMICTimeProvider): el host puede sobrescribir la hora. Desactiva 'Sincronización de hora' en los servicios de integración de la VM."
    }
    # En VMware la sincronización no aparece como fuente de w32tm: la hace VMware Tools por su cuenta
    if ($computerSystem.Manufacturer -match 'VMware') {
        Write-Host ""
        $toolbox = Join-Path $env:ProgramFiles 'VMware\VMware Tools\VMwareToolboxCmd.exe'
        if (Test-Path -Path $toolbox) {
            $vmwareSync = ([string](& $toolbox timesync status 2>&1 | Select-Object -First 1)).Trim()
            Write-Log INFO "VMware Tools, sincronización periódica de hora: '$vmwareSync'."
            if ($vmwareSync -match '^Enabled') {
                Write-Status AVISO "este DC es una VM de VMware con la sincronización periódica de hora de VMware Tools activada: el host puede sobrescribir la hora. Desactívala con: `"$toolbox`" timesync disable"
            }
            else {
                Write-Status OK "VMware Tools no sincroniza la hora periódicamente."
            }
            Write-Status INFO "Aun así, VMware ajusta la hora en algunos eventos (vMotion, restaurar una instantánea, reanudar la VM). En un DC conviene desactivarlo también en la configuración avanzada de la VM (parámetros time.synchronize.*)." -Indent 4
        }
        else {
            Write-Status AVISO "este DC es una VM de VMware, pero no se encontró VMware Tools en '$toolbox': no se ha podido comprobar si el host sincroniza la hora."
        }
    }

    if (-not $isPdc) {
        Write-Host ""
        $sourceHost = ($source -split '[,\s]')[0]
        # La hora va por UDP 123: basta con que el PDC esté encendido, aunque no tenga ADWS accesible
        $pdcUp = (Get-DCReachability -ComputerName $pdc) -ne 'Down'
        if ($syncType -eq 'NT5DS' -and -not $isRootDomain -and (Get-HostDomain $sourceHost) -eq $parentDomain) {
            # w32tm sigue mostrando la fuente aunque esté apagada
            if ((Get-DCReachability -ComputerName $sourceHost) -ne 'Down') {
                Write-Status OK "sincroniza con un DC del dominio superior ('$source') a través de la jerarquía del dominio."
            }
            else {
                Write-Status AVISO "la fuente configurada es un DC del dominio superior ('$sourceHost'), pero no responde: este DC mantiene la hora por su cuenta hasta que vuelva."
                Write-Status INFO "Para que busque otro DC: w32tm /resync /rediscover." -Indent 4
            }
        }
        elseif ($syncType -eq 'NT5DS' -and $sourceHost.Split('.')[0] -eq $pdc.Split('.')[0]) {
            if ($pdcUp) {
                Write-Status OK "sincroniza con el emulador PDC ($pdc) a través de la jerarquía del dominio."
            }
            else {
                # w32tm sigue mostrando el PDC como fuente aunque esté apagado
                Write-Status AVISO "la fuente configurada es el emulador PDC ($pdc), pero no responde: este DC mantiene la hora por su cuenta hasta que vuelva."
                Write-Status INFO "Si el PDC no va a volver pronto, toma el rol PDC en otro DC y configura allí el NTP externo (opción 6 en ese DC)." -Indent 4
            }
        }
        else {
            if ($syncType -ne 'NT5DS') {
                Write-Status AVISO "el tipo de sincronización es '$syncType': un DC que no es PDC debe seguir la jerarquía del dominio (NT5DS)."
            }
            else {
                Write-Status AVISO "sigue la jerarquía del dominio, pero la fuente actual es '$source' en lugar del PDC ($pdc)."
            }
            # Tras traspasar el rol PDC, el PDC nuevo suele tomar la hora de este DC (el PDC anterior). Si este DC vuelve
            # a la jerarquía antes de que el PDC tenga NTP externo, ninguno de los dos tiene una fuente fiable.
            if ($pdcUp) {
                # 'w32tm /query /computer:<PDC>' tarda ~21 s (consulta RPC); por WinRM tarda menos de 1 s
                $pdcSource = $null
                if (Test-TcpPort -ComputerName $pdc -Port 5985) {
                    try {
                        $pdcSource = Invoke-Command -ComputerName $pdc -ErrorAction Stop -ScriptBlock {
                            ([string](& w32tm.exe /query /source 2>&1 | Select-Object -First 1)).Trim()
                        }
                    }
                    catch {
                        Write-Log INFO "No se pudo consultar por WinRM la fuente horaria del PDC ($pdc): $($_.Exception.Message)"
                    }
                }
                Write-Log INFO "Fuente horaria del PDC ($pdc): '$pdcSource'."
                $localShort = $localFqdn.Split('.')[0]
                if (-not $pdcSource) {
                    Write-Status INFO "no se ha podido consultar la fuente horaria del PDC ($pdc) por WinRM (5985). Si el PDC aún toma la hora de este DC o de su propio reloj, configura primero el NTP externo en él (opción 6 allí)." -Indent 4
                }
                elseif ($pdcSource -match 'Local CMOS Clock|Free-running System Clock|VM IC Time' -or ($pdcSource -split '[,\s.]')[0] -eq $localShort) {
                    Write-Status AVISO "el PDC ($pdc) aún no tiene una fuente horaria fiable (su fuente es '$pdcSource'). Configura primero el NTP externo en él (opción 6 allí) y después restablece este DC."
                    Write-Status INFO "Si lo restableces antes, este DC se quedará sin una fuente fiable, dejará de anunciarse como servidor de hora (dcdiag Advertising fallará) y la opción 2 quedará bloqueada en él hasta que el PDC tenga NTP externo." -Indent 4
                }
            }
            else {
                Write-Status AVISO "el emulador PDC ($pdc) no responde: si restableces la jerarquía ahora, este DC se quedará sin una fuente de la que tomar la hora."
            }
            if (Read-YesNo "¿Restablecer la sincronización por jerarquía del dominio (recomendado)?") {
                Write-Log ACCION "Ejecutando: w32tm /config /syncfromflags:domhier /reliable:no /update"
                & w32tm /config /syncfromflags:domhier /reliable:no /update | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Write-Log ACCION "Ejecutando: w32tm /resync /rediscover"
                    & w32tm /resync /rediscover | Out-Null
                    $newSource = Wait-TimeSource -Condition { param($s) $s -and $s -notmatch 'Local CMOS Clock|Free-running System Clock|VM IC Time' }
                    Write-Log INFO "Fuente horaria tras restablecer la jerarquía: '$newSource'."
                    Add-SessionChange "Hora: este DC vuelve a sincronizar por la jerarquía del dominio (fuente después del cambio: '$newSource')."
                    if ($newSource -and $newSource -notmatch 'Local CMOS Clock|Free-running System Clock|VM IC Time') {
                        Write-Status OK "configuración aplicada: ahora toma la hora de '$newSource'."
                    }
                    else {
                        Write-Status AVISO "configuración aplicada, pero sigue sin un DC del que tomar la hora (fuente: '$newSource')."
                        Write-Status INFO "Suele pasar cuando el PDC ($pdc) tampoco tiene una fuente fiable, por ejemplo justo después de traspasar el rol PDC: configura el NTP externo en el PDC (opción 6 allí) y repite esta opción." -Indent 4
                    }
                }
                else {
                    Write-Status FALLO "w32tm /config devolvió el código $LASTEXITCODE."
                }
            }
            else {
                Write-Log INFO "El operador decidió no restablecer la sincronización por jerarquía del dominio."
            }
        }

        $ntp = if ($pdcUp) { Get-NtpOffset -Computer $pdc }
        if (-not $pdcUp) {
            Write-Status INFO "No se mide el desfase: el PDC ($pdc) no responde."
        }
        elseif ($null -eq $ntp.Offset) {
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
    if (-not $isRootDomain) {
        $sourceHost = ($source -split '[,\s]')[0]
        # El PDC del dominio raíz solo se nombra si se puede preguntar a un DC del raíz que responda: con el localizador
        # (-Server <dominio raíz>) y el DNS del raíz inaccesible, la consulta espera unos 40 s
        $sourceIsParentDc = $syncType -eq 'NT5DS' -and (Get-HostDomain $sourceHost) -eq $parentDomain
        $sourceState = if ($sourceIsParentDc) { Get-DCReachability -ComputerName $sourceHost }
        $rootPdc = $null
        if ($sourceState -eq 'Up' -and (Get-HostDomain $sourceHost) -eq $forest.RootDomain) {
            $rootPdc = try { (Get-ADDomain -Identity $forest.RootDomain -Server $sourceHost -ErrorAction Stop).PDCEmulator } catch { $null }
        }
        # w32tm sigue mostrando como fuente el DC del dominio superior aunque esté apagado; medir el desfase contra él
        # esperaría unos 30 s antes de fallar
        if ($sourceIsParentDc -and $sourceState -eq 'Down') {
            Write-Status AVISO "es el emulador PDC de un dominio secundario y toma la hora de un DC del dominio superior ('$sourceHost') por la jerarquía, pero ese DC no responde ($(Get-DCDownReason -ComputerName $sourceHost)): este DC mantiene la hora por su cuenta hasta que vuelva."
            Write-Status INFO "Para que busque otro DC del dominio superior: w32tm /resync /rediscover. Si ese DC no va a volver, retíralo del dominio superior." -Indent 4
        }
        elseif ($sourceIsParentDc) {
            Write-Status OK "es el emulador PDC de un dominio secundario y toma la hora de un DC del dominio superior ('$source') por la jerarquía: es lo correcto."
            $ntp = Get-NtpOffset -Computer $sourceHost
            if ($null -eq $ntp.Offset) {
                Write-Status AVISO "no se pudo medir el desfase contra $sourceHost ($($ntp.LastLine))."
            }
            elseif ([Math]::Abs($ntp.Offset) -gt 300) {
                Write-Status FALLO "desfase de $($ntp.Offset) s respecto a $sourceHost (Kerberos tolera 300 s)."
            }
            else {
                Write-Status OK "desfase de $($ntp.Offset) s respecto a $sourceHost."
            }
        }
        else {
            Write-Status AVISO "es el emulador PDC de un dominio secundario: debe tomar la hora de un DC del dominio superior ($parentDomain) por la jerarquía, no de un NTP externo ni de su propio reloj (tipo '$syncType', fuente '$source')."
            if (Read-YesNo "¿Restablecer la sincronización por jerarquía del dominio (recomendado)?") {
                Write-Log ACCION "Ejecutando: w32tm /config /syncfromflags:domhier /reliable:no /update"
                & w32tm /config /syncfromflags:domhier /reliable:no /update | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Write-Log ACCION "Ejecutando: w32tm /resync /rediscover"
                    & w32tm /resync /rediscover | Out-Null
                    # Sin GetNewClosure: el bloque se evalúa dentro de Wait-TimeSource y ve $parentDomain y Get-HostDomain
                    $newSource = Wait-TimeSource -Condition { param($s) (Get-HostDomain (($s -split '[,\s]')[0])) -eq $parentDomain }
                    Write-Log INFO "Fuente horaria tras restablecer la jerarquía: '$newSource'."
                    Add-SessionChange "Hora: este DC vuelve a sincronizar por la jerarquía del dominio (fuente después del cambio: '$newSource')."
                    if ((Get-HostDomain (($newSource -split '[,\s]')[0])) -eq $parentDomain) {
                        Write-Status OK "configuración aplicada: ahora toma la hora de '$newSource'."
                    }
                    else {
                        Write-Status AVISO "configuración aplicada, pero la fuente aún es '$newSource'. Puede tardar unos minutos: repite esta opción para confirmarlo."
                    }
                }
                else {
                    Write-Status FALLO "w32tm /config devolvió el código $LASTEXITCODE."
                }
            }
            else {
                Write-Log INFO "El operador decidió no restablecer la sincronización por jerarquía en el PDC de un dominio secundario."
            }
        }
        Write-Status INFO "El NTP externo solo se configura en el emulador PDC del dominio raíz del bosque$(if ($rootPdc) { " ($rootPdc)" })."
        return
    }
    if ($syncType -ne 'NTP') {
        $origin = if ($source -match 'VM IC Time') {
            'toma la hora del host Hyper-V (VMICTimeProvider)'
        } elseif ($source -match 'Local CMOS Clock|Free-running System Clock') {
            'toma la hora de su propio reloj'
        } else {
            "toma la hora de '$source'"
        }
        Write-Status AVISO "el PDC no usa un servidor NTP externo (tipo '$syncType'): $origin y todo el dominio hereda cualquier desviación."
        if ($source -notmatch 'VM IC Time|Local CMOS Clock|Free-running System Clock') {
            Write-Status INFO "Que el PDC tome la hora de otro DC suele pasar justo después de traspasar el rol PDC: configura aquí el NTP externo y devuelve el PDC anterior a la jerarquía (opción 6 en ese DC)." -Indent 4
        }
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
    # Solo nombres o direcciones IP; también se aceptan comas o ';' como separador (no la ',0x…' de los indicadores de w32tm)
    $peerPattern = '^([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+)$'
    do {
        $peerInput = Read-Host "Servidores separados por espacios [Enter = $defaultPeers]"
        if ([string]::IsNullOrWhiteSpace($peerInput)) {
            $peerInput = $defaultPeers
        }
        $peers = @($peerInput -split '[\s;]+|,(?!0x)' | Where-Object { $_ } | ForEach-Object { $_ -replace ',0x[0-9a-fA-F]+$', '' })
        $badPeers = @($peers | Where-Object { $_ -notmatch $peerPattern })
        if ($badPeers.Count -gt 0) {
            Write-Status AVISO "no es un nombre ni una dirección IP: $($badPeers -join ', '). Escribe solo nombres o direcciones, separados por espacios." -Indent 4
        }
    } while ($badPeers.Count -gt 0)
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
    $peerPattern = ($peers | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $newSource = Wait-TimeSource -Condition { param($s) $s -match $peerPattern }.GetNewClosure()
    Write-Log INFO "Fuente horaria tras configurar el NTP externo: '$newSource'."
    Add-SessionChange "Hora: NTP externo configurado en el emulador PDC ($($peers -join ', ')); fuente después del cambio: '$newSource'."
    if ($newSource -match $peerPattern) {
        Write-Status OK "configuración aplicada: ahora toma la hora de '$newSource'."
    }
    else {
        Write-Status AVISO "configuración aplicada, pero la fuente aún es '$newSource'. La primera sincronización puede tardar unos minutos: repite esta opción para confirmarlo."
    }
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
    # Sin recoger avisos sueltos: al final se anota el resultado de cada comprobación
    Reset-SessionSection -Key 'Seguridad'

    # Parte de la revisión lee la configuración local del DC (servicios, SMB, LDAP)
    if (-not (Test-TaskRequirement -Task 'Revisión de seguridad de AD' -OnDC -SessionKey 'Seguridad')) { return }

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
        $rootDse = Get-ADRootDSE -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo consultar dominio/bosque: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo consultar dominio/bosque: $($_.Exception.Message)"
        Add-SessionLine -Key 'Seguridad' -Level ERROR -Text "No se pudo consultar el dominio o el bosque: $($_.Exception.Message)"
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
            AllowReversiblePasswordEncryption, TrustedForDelegation, AdminCount, AccountNotDelegated, PasswordLastSet, LastLogonDate, whenCreated,
            userAccountControl, 'msDS-SupportedEncryptionTypes', SIDHistory)
        # Cuentas de confianza con otros dominios (INTERDOMAIN_TRUST_ACCOUNT, 0x800, p. ej. 'HIJO$'): las crea y gestiona
        # Windows, con PASSWD_NOTREQD y una contraseña aleatoria que cambia sola. No son cuentas de usuario: no se revisan.
        $trustAccounts = @($users | Where-Object { $_.userAccountControl -band 0x800 })
        $users = @($users | Where-Object { -not ($_.userAccountControl -band 0x800) })
        $computers = @(Get-ADComputer -Filter * -ErrorAction Stop -Properties TrustedForDelegation, PrimaryGroupID, LastLogonDate, whenCreated)
        Write-Log INFO "Leídos $($users.Count) usuarios y $($computers.Count) equipos del dominio$(if ($trustAccounts) { "; se excluyen las cuentas de confianza entre dominios: $($trustAccounts.SamAccountName -join ', ')" })."
    }
    catch {
        Write-Host "ERROR: no se pudieron leer usuarios/equipos: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudieron leer usuarios/equipos: $($_.Exception.Message)"
        Add-SessionLine -Key 'Seguridad' -Level ERROR -Text "No se pudieron leer los usuarios y equipos: $($_.Exception.Message)"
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
    # Key Admins y Enterprise Key Admins están protegidos desde Windows Server 2016; en dominios anteriores no existen
    # y se omiten, para que su ausencia no deje la comprobación como "no accesible"
    foreach ($keyAdminsSid in @("$sid-526") + @(if ($isForestRoot) { "$sid-527" })) {
        try {
            $null = Get-ADGroup -Identity $keyAdminsSid -ErrorAction Stop
            $protectedSids += $keyAdminsSid
        }
        catch {
            Write-Log INFO "No se incluye entre los protegidos el grupo con SID $keyAdminsSid (no existe en dominios anteriores a Windows Server 2016): $($_.Exception.Message)"
        }
    }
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
            $groupMembers = try { Get-ADGroupMember -Identity $operatorGroup -ErrorAction Stop }
                            catch {
                                Write-Log AVISO "Get-ADGroupMember ha fallado con el grupo '$($operatorGroup.Name)': $($_.Exception.Message). Se leen sus miembros por LDAP en este DC."
                                Get-GroupMembersLdap -Identity $operatorSid
                            }
            $operatorMembers += @($groupMembers | ForEach-Object { "$(if ($_.SamAccountName) { $_.SamAccountName } else { $_.Name }) ($($operatorGroup.Name))" })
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

    # Claves AES: sin ellas, la cuenta no puede iniciar sesión en los DCs actualizados desde julio de 2026
    $aesRisk = 'Los DCs actualizados desde julio de 2026 no aceptan RC4 (KB5073381), sea cual sea su versión de Windows Server: sin claves AES, la cuenta no puede iniciar sesión en ellos aunque la contraseña sea correcta. Un Windows Server 2025 nuevo siempre llega actualizado.'
    try {
        $aes = Get-AesKeyReport -Users $enabledUsers -PrivilegedDNs $(if ($privilegedFailures.Count -eq 0) { $privilegedDNs })
        # Sin la fecha del primer DC 2008 no se puede valorar ninguna cuenta: que no parezca un OK
        if (-not $aes.Baseline.Known) { throw 'no se pudo leer cuándo llegó al dominio el primer DC Windows Server 2008 o posterior' }
        $krbtgtAesState = switch ($aes.Krbtgt.State) { 'Yes' { 'OK' } 'No' { 'FALLO' } default { 'AVISO' } }
        $krbtgtAesText = switch ($aes.Krbtgt.State) {
            'Yes' { 'Tiene claves AES' }
            'No' { "Sin claves AES: $($aes.Krbtgt.Reason)" }
            'Doubt' { "No se puede asegurar que tenga claves AES: $($aes.Krbtgt.Reason)" }
            default { "Sin comprobar: $($aes.Krbtgt.Reason)" }
        }
        Add-Finding 'Kerberos' $krbtgtAesState 'Claves AES de krbtgt (login en DCs actualizados y Windows Server 2025)' $krbtgtAesText `
            'Restablecer su contraseña una vez en un DC con Windows Server 2008 o posterior y esperar a que replique; no repetirlo antes de 10 horas (procedimiento en el enlace).' `
            'krbtgt cifra los tickets de inicio de sesión de todo el dominio: sin claves AES, un DC con Windows Server 2025 no puede emitirlos y falla el inicio de sesión de todas las cuentas.' `
            $script:AesKrbtgtManualUrl
        # Dudosas: no se puede saber si tienen claves AES (contraseña cambiada en un DC ya retirado o actualizado después)
        $privilegedAesText = @(
            if ($aes.Privileged.Count -gt 0) { "sin claves: $(Format-AesAccountList $aes.Privileged)" }
            if ($aes.PrivilegedDoubt.Count -gt 0) { "dudosas: $(Format-AesAccountList $aes.PrivilegedDoubt)" }
        ) -join ' | '
        $privilegedAesState = if ($aes.Privileged.Count -gt 0) { 'FALLO' } elseif ($aes.PrivilegedDoubt.Count -gt 0) { 'AVISO' } else { 'OK' }
        Add-Finding 'Kerberos' $privilegedAesState 'Cuentas privilegiadas sin claves AES o dudosas (login en DCs actualizados)' `
            $(if ($privilegedAesText) { $privilegedAesText } else { 'Ninguna' }) `
            'Cambiar su contraseña en un DC con Windows Server 2008 o posterior; ante la duda, también. Basta con volver a poner la misma: para la cuenta que ejecuta el script, opción 11 del menú.' `
            $aesRisk $script:AesRc4Url
        $othersAesText = @(
            if ($aes.Others.Count -gt 0) { "sin claves ($($aes.Others.Count)): $(Format-AesAccountList $aes.Others)" }
            if ($aes.OthersDoubt.Count -gt 0) { "dudosas ($($aes.OthersDoubt.Count))$(if (-not $aes.OriginChecked) { ', sin revisar en qué DC se cambiaron por ser demasiadas' }): $(Format-AesAccountList $aes.OthersDoubt)" }
        ) -join ' | '
        Add-Finding 'Kerberos' $(if ($othersAesText) { 'AVISO' } else { 'OK' }) 'Otras cuentas habilitadas sin claves AES o dudosas' `
            $(if ($othersAesText) { $othersAesText } else { 'Ninguna' }) `
            'Cambiar su contraseña antes de la migración: los DCs nuevos llegan actualizados (o deshabilitar las que ya no se usen).' `
            $aesRisk $script:AesRc4Url
        Add-Finding 'Kerberos' $(if ($aes.Rc4Only.Count -gt 0) { 'AVISO' } else { 'OK' }) 'Cuentas configuradas para usar solo RC4 o DES (msDS-SupportedEncryptionTypes)' `
            $(if ($aes.Rc4Only.Count -gt 0) { "$($aes.Rc4Only.Count) cuenta(s): $(Format-NameList $aes.Rc4Only)" } else { 'Ninguna' }) `
            'Incluir AES en msDS-SupportedEncryptionTypes (0x18) o borrar el valor, comprobando antes que el servicio que usa la cuenta admite AES.' `
            'No usan AES aunque tengan las claves: los servicios con esas cuentas fallarán cuando los DCs dejen de aceptar RC4.' $script:AesRc4Url
    }
    catch {
        Write-Log AVISO "No se pudieron revisar las claves AES: $($_.Exception.Message)"
        Add-Finding 'Kerberos' 'AVISO' 'Claves AES de las cuentas (login en DCs actualizados)' "Información no accesible ($($_.Exception.Message))" `
            'Revisar la conexión con AD y repetir la revisión.' "Esta comprobación no se ha podido hacer: el resultado real es desconocido. $aesRisk" $script:AesRc4Url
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

    # Dos DCs que crean la misma cuenta antes de replicar dejan dos objetos con el mismo nombre de inicio de sesión;
    # AD renombra uno con "CNF:" al replicar, pero no corrige el sAMAccountName repetido
    $duplicateSam = @($users | Group-Object SamAccountName | Where-Object { $_.Count -gt 1 } | ForEach-Object { "$($_.Name) ($($_.Count))" })
    $conflictObjects = @(@($users) + @($computers) | Where-Object { $_.Name -match 'CNF:' } | ForEach-Object { ($_.Name -split "`n")[0] })
    $duplicateState = if ($duplicateSam) { 'FALLO' } elseif ($conflictObjects) { 'AVISO' } else { 'OK' }
    $duplicateText = @(
        if ($duplicateSam) { "nombres de inicio de sesión repetidos: $(Format-NameList $duplicateSam)" }
        if ($conflictObjects) { "objetos en conflicto (CNF): $(Format-NameList $conflictObjects)" }
    ) -join ' | '
    Add-Finding 'Cuentas' $duplicateState 'Cuentas duplicadas por conflictos de replicación' `
        $(if ($duplicateText) { $duplicateText } else { 'Ninguna' }) `
        'Revisar cada caso y eliminar el objeto sobrante (normalmente el renombrado con CNF:), comprobando antes sus grupos.' `
        'Con el nombre de inicio de sesión repetido, la autenticación falla o usa una cuenta distinta de la esperada, y la cuenta sobrante conserva sus permisos.' `
        ''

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

    $gppCheck = 'Contraseñas en Preferencias de directiva de grupo (cpassword en SYSVOL)'
    $gppRisk = 'La clave de cifrado de cpassword es pública: cualquier usuario del dominio puede leer SYSVOL y descifrarlas.'
    $policiesPath = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies"
    if (Test-Path $policiesPath) {
        # Las carpetas o archivos que no se pueden leer se cuentan: si faltan, el resultado no es completo
        $gppListErrors = @(); $gppReadErrors = @()
        $gppHits = @(Get-ChildItem -Path $policiesPath -Recurse -Filter *.xml -ErrorAction SilentlyContinue -ErrorVariable gppListErrors |
            Select-String -Pattern 'cpassword="[^"]+"' -List -ErrorAction SilentlyContinue -ErrorVariable gppReadErrors |
            ForEach-Object {
                $gpoGuid = ($_.Path -split '\\') | Where-Object { $_ -match '^\{[0-9A-Fa-f-]+\}$' } | Select-Object -First 1
                "$gpoGuid\$(Split-Path $_.Path -Leaf)"
            })
        $gppErrors = @($gppListErrors) + @($gppReadErrors)
        if ($gppErrors.Count -gt 0) {
            Write-Log AVISO "Búsqueda de cpassword en SYSVOL incompleta: $($gppErrors.Count) error(es) de lectura; el primero: $($gppErrors[0].Exception.Message)"
        }
        $gppState = if ($gppHits) { 'FALLO' } elseif ($gppErrors.Count -gt 0) { 'AVISO' } else { 'OK' }
        $gppActual = if ($gppHits) { "$($gppHits.Count) archivo(s): $(Format-NameList $gppHits)" } else { 'Ninguna' }
        if ($gppErrors.Count -gt 0) { $gppActual += " (búsqueda incompleta: $($gppErrors.Count) carpeta(s) o archivo(s) no se pudieron leer)" }
        Add-Finding 'Directivas del dominio' $gppState $gppCheck $gppActual `
            $(if ($gppHits) { 'Eliminar esas preferencias de las GPOs y cambiar las contraseñas que contenían.' } elseif ($gppErrors.Count -gt 0) { 'Revisar los permisos de lectura de SYSVOL y repetir la revisión.' } else { 'Ninguna contraseña en las preferencias de las GPOs.' }) `
            $gppRisk $refs.Gpp
    }
    else {
        Write-Log AVISO "No se pudo acceder a $policiesPath para buscar cpassword."
        Add-Finding 'Directivas del dominio' 'AVISO' $gppCheck "Información no accesible (no se pudo abrir $policiesPath)" `
            'Revisar el acceso a SYSVOL desde este DC y repetir la revisión.' `
            "Esta comprobación no se ha podido hacer: el resultado real es desconocido. $gppRisk" $refs.Gpp
    }

    try {
        # Se consulta en el maestro de nombres, donde se habilita (por LDAP si no tiene ADWS accesible); si no responde,
        # en este DC (puede ir con retraso)
        $recycleServer = $forest.DomainNamingMaster
        $namingState = Get-DCReachability -ComputerName $recycleServer
        if ($namingState -eq 'Down') {
            $recycleServer = Get-LocalFqdn
            Write-Log AVISO "El maestro de nombres de dominio ($($forest.DomainNamingMaster)) no responde: la Papelera se consulta en este DC."
        }
        $recycleState = Get-RecycleBinState -Server $recycleServer -UseLdap:($namingState -eq 'NoADWS')
        $recycleEnabled = $recycleState.Enabled
        $recycleNote = if ($recycleServer -ne $forest.DomainNamingMaster) { ' (consultado en este DC: el maestro de nombres no responde)' } else { '' }
        if ($recycleEnabled -and -not $recycleState.Active) { $recycleNote += ' (activación en curso)' }
        elseif (-not $recycleEnabled -and (Test-RecycleBinActiveOnSchemaMaster -Forest $forest)) {
            $recycleEnabled = $true
            $recycleNote += ' (activa en el maestro de esquema; pendiente de replicarse al maestro de nombres)'
        }
        Add-Finding 'Directivas del dominio' $(if ($recycleEnabled) { 'OK' } else { 'AVISO' }) 'Papelera de reciclaje de AD' `
            "$(if ($recycleEnabled) { 'Habilitada' } else { 'Deshabilitada' })$recycleNote" 'Habilitada (opción 3 del menú).' `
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
            if ($f.Referencia) {
                $urls = @($f.Referencia -split '\s*\|\s*')
                Write-Host "      Más info      : $($urls[0])" -ForegroundColor DarkCyan
                foreach ($url in ($urls | Select-Object -Skip 1)) {
                    Write-Host "                      $url" -ForegroundColor DarkCyan
                }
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
    foreach ($f in @($findings | Where-Object { $_.Estado -ne 'OK' } | Sort-Object { $_.Estado -ne 'FALLO' })) {
        Add-SessionLine -Key 'Seguridad' -Level $f.Estado -Text "$($f.Comprobacion): $($f.Actual)"
    }
    Add-SessionLine -Key 'Seguridad' -Level INFO -Text "$oks comprobación(es) correcta(s). El detalle y las referencias, en la opción 7 o en su CSV."

    if (Read-YesNo "¿Exportar el informe a CSV?") {
        Write-Log ACCION "Exportando el informe de seguridad a CSV."
        $folder = [Environment]::GetFolderPath('Desktop')
        if (-not $folder -or -not (Test-Path $folder)) { $folder = $env:TEMP }
        $csvPath = Join-Path $folder "SeguridadAD_$($domain.DNSRoot)_$(Get-Date -Format 'yyyyMMdd_HHmm').csv"
        try {
            $findings | Export-Csv -Path $csvPath -NoTypeInformation -Delimiter ';' -Encoding UTF8 -ErrorAction Stop
            Write-Status OK "informe guardado en $csvPath"
            Add-SessionLine -Key 'Seguridad' -Level INFO -Text "Informe exportado a $csvPath"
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
    Reset-SessionSection -Key 'Copia' -Capture

    if (-not (Test-TaskRequirement -Task 'Comprobación de la copia de seguridad' -OnDC)) { return }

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
        # Umbrales sobre los días sin redondear; la antigüedad, en días u horas ("hace 1 días" con [int] y 0,6 días)
        $ageSpan = (Get-Date) - $lastBackup
        $age = Format-Age $ageSpan
        if ($ageSpan.TotalDays -gt $tombstoneDays) {
            $backupProblems = $true
            Write-Status FALLO "${nc}: $lastBackup (hace $age; supera la vida útil de los tombstones, no es restaurable)."
        }
        elseif ($ageSpan.TotalDays -gt 7) {
            $backupProblems = $true
            Write-Status AVISO "${nc}: $lastBackup (hace $age)."
        }
        else {
            Write-Status OK "${nc}: $lastBackup (hace $age)."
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
        Add-SessionLine -Key 'Copia' -Level OK -Text 'Todas las particiones tienen una copia de los últimos 7 días.'
    }
    Write-Log INFO "Comprobación de la copia de seguridad de AD finalizada."
}

# ============================================================
# Tarea 9: compatibilidad del entorno (solo lectura)
# ============================================================
# Nivel funcional (msDS-Behavior-Version) -> versión de Windows Server. 2019 y 2022 no añadieron nivel: usan el de 2016.
function Get-FunctionalLevelName {
    param([int]$Level)
    $names = @{ 0 = '2000'; 1 = '2003 (provisional)'; 2 = '2003'; 3 = '2008'; 4 = '2008 R2'; 5 = '2012'; 6 = '2012 R2'; 7 = '2016'; 10 = '2025' }
    if ($names.ContainsKey($Level)) { return "Windows Server $($names[$Level])" }
    return "nivel $Level"
}

# Versión de .NET Framework 4.x a partir del valor Release del registro
function Get-DotNetVersionName {
    param([int]$Release)
    # Pares (valor mínimo, versión), de mayor a menor. No vale una tabla [ordered]: con claves numéricas, $tabla[n] es la posición n.
    $versions = @(@(533320, '4.8.1'), @(528040, '4.8'), @(461808, '4.7.2'), @(461308, '4.7.1'), @(460798, '4.7'), @(394802, '4.6.2'),
                  @(394254, '4.6.1'), @(393295, '4.6'), @(379893, '4.5.2'), @(378675, '4.5.1'), @(378389, '4.5'))
    foreach ($version in $versions) { if ($Release -ge $version[0]) { return $version[1] } }
    return 'anterior a 4.5'
}

# Cómo se replica SYSVOL en un dominio. La migración de FRS a DFSR (dfsrmig) guarda su estado global en msDFSR-Flags:
# 16 = Prepared, 32 = Redirected, 48 = Eliminated (terminada). Un dominio creado ya con DFSR puede no tener el atributo.
function Get-SysvolReplicationState {
    param([Parameter(Mandatory)][string]$DomainDn)
    $flags = $null; $hasDfsr = $false; $hasFrs = $false
    try { $flags = (Get-ADObject -Identity "CN=DFSR-GlobalSettings,CN=System,$DomainDn" -Properties 'msDFSR-Flags' -ErrorAction Stop).'msDFSR-Flags' } catch { }
    try { $hasDfsr = [bool](Get-ADObject -Identity "CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,$DomainDn" -ErrorAction Stop) } catch { }
    try { $hasFrs = [bool](Get-ADObject -Identity "CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,$DomainDn" -ErrorAction Stop) } catch { }
    if ($flags -eq 48) { return 'DFSR' }
    if ($flags -eq 32) { return 'Redirected' }
    if ($flags -eq 16) { return 'Prepared' }
    if ($hasFrs) { return 'FRS' }
    if ($hasDfsr) { return 'DFSR' }
    return 'Desconocido'
}

# Bosque, dominios y DCs, leídos en la partición de configuración de este DC (réplica local: no hace falta que respondan
# los demás DCs). La versión de Windows de cada DC está en su objeto de equipo, en la partición de su dominio: la de los
# DCs de otros dominios se pide a un DC de ese dominio que responda por ADWS; si no responde ninguno, queda sin leer.
function Get-ForestInventory {
    $configNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
    $forestLevel = [int](Get-ADObject -Identity "CN=Partitions,$configNC" -Properties 'msDS-Behavior-Version' -ErrorAction Stop).'msDS-Behavior-Version'
    $forestName = (Get-ADForest -ErrorAction Stop).Name
    $domains = @(Get-ADObject -SearchBase "CN=Partitions,$configNC" -LDAPFilter '(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=2))' -Properties nCName, dnsRoot, 'msDS-Behavior-Version' -ErrorAction Stop |
        ForEach-Object { [PSCustomObject]@{ Name = "$(@($_.dnsRoot)[0])"; DistinguishedName = "$($_.nCName)"; Level = [int]$_.'msDS-Behavior-Version' } } |
        Sort-Object Name)
    $dsas = @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=nTDSDSA)' -ErrorAction Stop `
        -Properties 'msDS-HasDomainNCs', hasMasterNCs, 'msDS-hasFullReplicaNCs', options, 'msDS-isRODC', 'msDS-Behavior-Version')
    $dcs = New-Object System.Collections.Generic.List[object]
    foreach ($dsa in $dsas) {
        $serverDn = $dsa.DistinguishedName -replace '^CN=NTDS Settings,', ''
        $hostName = try { (Get-ADObject -Identity $serverDn -Properties dNSHostName -ErrorAction Stop).dNSHostName } catch { $null }
        if (-not $hostName) { $hostName = ($serverDn -split '(?<!\\),')[0] -replace '^CN=', '' }
        # Un DC de Windows 2000 no tiene msDS-HasDomainNCs; su dominio está en hasMasterNCs (en un RODC, en msDS-hasFullReplicaNCs)
        $ncs = @($dsa.'msDS-HasDomainNCs') + @($dsa.hasMasterNCs) + @($dsa.'msDS-hasFullReplicaNCs')
        $domainName = @($domains | Where-Object { $ncs -contains $_.DistinguishedName } | ForEach-Object { $_.Name }) | Select-Object -First 1
        $dcs.Add([PSCustomObject]@{
            HostName = $hostName
            Domain   = $domainName
            IsRodc   = [bool]$dsa.'msDS-isRODC'
            IsGC     = ([int]$dsa.options -band 1) -eq 1
            Level    = [int]$dsa.'msDS-Behavior-Version'
            OsName   = $null
            OsBuild  = 0
        })
    }

    $localDomain = Get-ADDomain -ErrorAction Stop
    foreach ($domain in $domains) {
        $server = $null
        if ($domain.Name -ne $localDomain.DNSRoot) {
            $server = @($dcs | Where-Object { $_.Domain -eq $domain.Name } | ForEach-Object { $_.HostName }) |
                Where-Object { Test-TcpPort -ComputerName $_ -Port 9389 } | Select-Object -First 1
            if (-not $server) {
                Write-Log INFO "No se lee la versión de Windows de los DCs de '$($domain.Name)': ninguno responde por ADWS (9389)."
                continue
            }
        }
        try {
            $params = @{ Filter = '*'; ErrorAction = 'Stop' }
            if ($server) { $params.Server = $server }
            foreach ($dcObject in @(Get-ADDomainController @params)) {
                $dc = $dcs | Where-Object { $_.HostName -eq $dcObject.HostName } | Select-Object -First 1
                if (-not $dc) { continue }
                $dc.OsName = $dcObject.OperatingSystem
                if ("$($dcObject.OperatingSystemVersion)" -match '\((\d+)\)') { $dc.OsBuild = [int]$Matches[1] }
            }
        }
        catch {
            Write-Log INFO "No se pudo leer la versión de Windows de los DCs de '$($domain.Name)': $($_.Exception.Message)"
        }
    }

    return [PSCustomObject]@{
        ForestName  = $forestName
        ForestLevel = $forestLevel
        Domains     = $domains
        LocalDomain = $localDomain.DNSRoot
        Sysvol      = Get-SysvolReplicationState -DomainDn $localDomain.DistinguishedName
        Dcs         = @($dcs | Sort-Object Domain, HostName)
    }
}

# Conclusiones sobre la compatibilidad y la migración, a partir del inventario. No consulta nada: solo evalúa.
# Requisitos para promover un DC (Microsoft): Windows Server 2016 necesita nivel funcional del bosque 2003 o superior;
# 2019 y 2022, 2008 o superior; 2025, 2016 o superior en el dominio y en el bosque. Desde 2019, además, SYSVOL con DFSR.
function Get-CompatibilityNotes {
    param([Parameter(Mandatory)]$Inventory)
    $notes = New-Object System.Collections.Generic.List[object]
    $localDomain = $Inventory.Domains | Where-Object { $_.Name -eq $Inventory.LocalDomain } | Select-Object -First 1
    $levelText = "dominio $(Get-FunctionalLevelName $localDomain.Level), bosque $(Get-FunctionalLevelName $Inventory.ForestLevel)"
    $effectiveLevel = [Math]::Min([int]$localDomain.Level, [int]$Inventory.ForestLevel)

    # --- DCs nuevos que admite el dominio ---
    $sysvolBlocks = $Inventory.Sysvol -in 'FRS', 'Prepared', 'Redirected'
    $targets = @(
        [PSCustomObject]@{ Name = '2016'; MinLevel = 2; NeedsDfsr = $false }
        [PSCustomObject]@{ Name = '2019'; MinLevel = 3; NeedsDfsr = $true }
        [PSCustomObject]@{ Name = '2022'; MinLevel = 3; NeedsDfsr = $true }
        [PSCustomObject]@{ Name = '2025'; MinLevel = 7; NeedsDfsr = $true }
    )
    $allowed = @($targets | Where-Object { $effectiveLevel -ge $_.MinLevel -and -not ($_.NeedsDfsr -and $sysvolBlocks) } | ForEach-Object { $_.Name })
    if ($allowed.Count -gt 0) {
        $notes.Add([PSCustomObject]@{ Level = 'OK'; Text = "En el dominio $($Inventory.LocalDomain) se pueden promover DCs con Windows Server $(Join-SpanishList $allowed)." })
    }
    $levelBlocked = @($targets | Where-Object { $effectiveLevel -lt $_.MinLevel })
    foreach ($group in ($levelBlocked | Group-Object MinLevel)) {
        $names = Join-SpanishList @($group.Group | ForEach-Object { $_.Name })
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "No se pueden promover DCs con Windows Server $($names): el nivel funcional del dominio y del bosque debe ser al menos $(Get-FunctionalLevelName ([int]$group.Name)) (ahora: $levelText)." })
    }
    $frsBlocked = @($targets | Where-Object { $_.NeedsDfsr -and $sysvolBlocks -and $effectiveLevel -ge $_.MinLevel } | ForEach-Object { $_.Name })
    if ($Inventory.Sysvol -eq 'FRS') {
        $blockedText = if ($frsBlocked) { " No se pueden promover DCs con Windows Server $(Join-SpanishList $frsBlocked) hasta migrar a DFSR." } else { '' }
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "SYSVOL se replica con FRS, que está obsoleto: migra a DFSR (dfsrmig) antes de retirar los DCs antiguos.$blockedText" })
    }
    elseif ($Inventory.Sysvol -in 'Prepared', 'Redirected') {
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "La migración de SYSVOL de FRS a DFSR está a medias (estado $($Inventory.Sysvol)): termínala (dfsrmig /setglobalstate 3) antes de promover DCs con Windows Server 2019 o posterior." })
    }
    elseif ($Inventory.Sysvol -eq 'Desconocido') {
        $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "No se ha podido determinar si SYSVOL se replica con FRS o con DFSR: compruébalo con 'dfsrmig /getglobalstate' (con FRS no se pueden promover DCs con Windows Server 2019 o posterior)." })
    }

    # --- DCs actuales: soporte de Microsoft y ADWS ---
    $endOfSupport = @{ '2003' = 'julio de 2015'; '2008' = 'enero de 2020'; '2008 R2' = 'enero de 2020'; '2012' = 'octubre de 2023'; '2012 R2' = 'octubre de 2023' }
    foreach ($dc in $Inventory.Dcs) {
        $version = Get-ServerVersionName -Build $dc.OsBuild
        if (-not $version -and $dc.Level -le 6) { $version = (Get-FunctionalLevelName $dc.Level) -replace '^Windows Server ', '' }
        if ($version -and $endOfSupport.ContainsKey($version)) {
            $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "$($dc.HostName): Windows Server $version, sin soporte de Microsoft (sin actualizaciones de seguridad) desde $($endOfSupport[$version])." })
        }
        elseif ($version -eq '2016') {
            $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "$($dc.HostName): Windows Server 2016, con soporte de Microsoft hasta enero de 2027." })
        }
        # ADWS llegó con Windows Server 2008 R2: en los anteriores no está instalado de serie
        if ($dc.Level -le 3) {
            $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "$($dc.HostName): no tiene ADWS de serie (llegó con Windows Server 2008 R2), así que los cmdlets de AD no pueden consultarlo. El script lo consulta por LDAP cuando puede." })
        }
    }

    # --- Niveles funcionales: hasta dónde se pueden subir con los DCs actuales ---
    $levelNotes = 0
    foreach ($domain in $Inventory.Domains) {
        $domainDcs = @($Inventory.Dcs | Where-Object { $_.Domain -eq $domain.Name })
        if ($domainDcs.Count -eq 0) { continue }
        $maxLevel = [int]($domainDcs | Measure-Object -Property Level -Minimum).Minimum
        if ($maxLevel -gt $domain.Level) {
            $levelNotes++
            $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "El dominio $($domain.Name) está en el nivel $(Get-FunctionalLevelName $domain.Level) y todos sus DCs admiten $(Get-FunctionalLevelName $maxLevel): se puede subir (Set-ADDomainMode) cuando no queden DCs anteriores por añadir." })
        }
        elseif ($domain.Level -lt 7) {
            $levelNotes++
            $olderText = Join-SpanishList @($domainDcs | Where-Object { $_.Level -lt 7 } | ForEach-Object { $_.HostName })
            $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "El dominio $($domain.Name) está en el nivel $(Get-FunctionalLevelName $domain.Level). Para subirlo a Windows Server 2016 hay que retirar o actualizar antes: $olderText." })
        }
    }
    if (@($Inventory.Dcs).Count -gt 0) {
        $forestMax = [int]($Inventory.Dcs | Measure-Object -Property Level -Minimum).Minimum
        if ($forestMax -gt $Inventory.ForestLevel) {
            $levelNotes++
            $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "El bosque $($Inventory.ForestName) está en el nivel $(Get-FunctionalLevelName $Inventory.ForestLevel) y todos sus DCs admiten $(Get-FunctionalLevelName $forestMax): se puede subir (Set-ADForestMode) cuando todos los dominios estén en ese nivel." })
        }
    }
    if ($levelNotes -eq 0) {
        $notes.Add([PSCustomObject]@{ Level = 'OK'; Text = 'El bosque y sus dominios están en el nivel funcional más alto que admiten sus DCs actuales.' })
    }
    if ($Inventory.ForestLevel -lt 4) {
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "La Papelera de Reciclaje (opción 3) necesita el nivel funcional del bosque Windows Server 2008 R2 o superior (ahora: $(Get-FunctionalLevelName $Inventory.ForestLevel))." })
    }
    return $notes
}

function Test-EnvironmentCompatibility {
    Write-Host ""
    Write-Host "=== Compatibilidad del entorno (solo lectura: no se realiza ningún cambio) ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la comprobación de compatibilidad del entorno."
    Reset-SessionSection -Key 'Compat'
    Write-Host "El script se ha probado en $script:TestedVersionsText, como DC escribible y como RODC, en dominios raíz e hijo, con PowerShell 5.1." -ForegroundColor DarkGray

    # --- 1. Este equipo ---
    Write-Host "`n[1/4] Este equipo" -ForegroundColor DarkCyan
    $context = Get-RunContext
    $release = [int](Get-RegistryValueOrNull -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name 'Release')
    $machineText = "$($context.OsCaption), PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor), .NET Framework $(Get-DotNetVersionName $release)"
    if ($context.OsTested) {
        Write-Status OK "$($machineText): versión probada."
        Add-SessionLine -Key 'Compat' -Level OK -Text "Este equipo: $($machineText): versión probada."
    }
    else {
        Write-Status AVISO "$($machineText): versión NO probada. Revisa los resultados con atención."
        Add-SessionLine -Key 'Compat' -Level AVISO -Text "Este equipo: $($machineText): versión no probada."
    }

    # --- 2. Bosque y dominios ---
    Write-Host "`n[2/4] Bosque y dominios" -ForegroundColor DarkCyan
    try {
        $inventory = Get-ForestInventory
    }
    catch {
        Write-Host "  ERROR: no se pudo leer la configuración del bosque: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo leer la configuración del bosque: $($_.Exception.Message)"
        Add-SessionLine -Key 'Compat' -Level ERROR -Text "No se pudo leer la configuración del bosque: $($_.Exception.Message)"
        return
    }
    $sysvolText = @{ DFSR = 'DFSR'; FRS = 'FRS (obsoleto)'; Prepared = 'migrando de FRS a DFSR (Prepared)'; Redirected = 'migrando de FRS a DFSR (Redirected)'; Desconocido = 'no determinado' }
    Write-Host "  Bosque $($inventory.ForestName): nivel funcional $(Get-FunctionalLevelName $inventory.ForestLevel)"
    foreach ($domain in $inventory.Domains) {
        $line = "  Dominio $($domain.Name): nivel funcional $(Get-FunctionalLevelName $domain.Level)"
        if ($domain.Name -eq $inventory.LocalDomain) { $line += " | SYSVOL: $($sysvolText[$inventory.Sysvol]) (dominio de este equipo)" }
        Write-Host $line
    }
    Write-Log INFO "Bosque $($inventory.ForestName) nivel $($inventory.ForestLevel) | dominios: $(@($inventory.Domains | ForEach-Object { "$($_.Name)=$($_.Level)" }) -join ', ') | SYSVOL: $($inventory.Sysvol)"

    # --- 3. Controladores de dominio ---
    Write-Host "`n[3/4] Controladores de dominio" -ForegroundColor DarkCyan
    # Hasta 'Windows Server' inclusive: en algunos idiomas el nombre empieza por la edición ('Evaluación de Windows Server 2012 R2 Standard')
    $inventory.Dcs | Select-Object @{ n = 'DC'; e = { $_.HostName } }, @{ n = 'Dominio'; e = { $_.Domain } },
        @{ n = 'Tipo'; e = { "$(if ($_.IsRodc) { 'RODC' } else { 'escribible' })$(if ($_.IsGC) { ', GC' })" } },
        @{ n = 'Windows'; e = { if ($_.OsName) { "$($_.OsName -replace '^.*?Windows Server\s*', '') ($($_.OsBuild))" } else { 'sin leer' } } },
        @{ n = 'NivelMax'; e = { (Get-FunctionalLevelName $_.Level) -replace '^Windows Server ', '' } } |
        Format-Table -AutoSize | Out-String -Width 250 | Write-Host
    Write-Log INFO "DCs: $(@($inventory.Dcs | ForEach-Object { "$($_.HostName) [$($_.Domain); RODC=$($_.IsRodc); GC=$($_.IsGC); nivel=$($_.Level); $($_.OsName) $($_.OsBuild)]" }) -join ' | ')"
    Write-Host "  NivelMax: nivel funcional más alto que admite cada DC (con Windows Server 2019 y 2022, el de 2016)." -ForegroundColor DarkGray
    if (@($inventory.Dcs | Where-Object { -not $_.OsName }).Count -gt 0) {
        Write-Host "  'sin leer': ningún DC de ese dominio responde por ADWS (9389)." -ForegroundColor DarkGray
    }

    # --- 4. Claves AES ---
    Write-Host "`n[4/4] Claves AES de las cuentas de $($inventory.LocalDomain) (login en DCs actualizados)" -ForegroundColor DarkCyan
    Write-Host "  Los DCs actualizados desde julio de 2026 no aceptan RC4: una cuenta sin claves AES no podrá iniciar sesión en ellos." -ForegroundColor DarkGray
    try {
        $aes = Get-AesKeyReport
        $aesNotes = New-Object System.Collections.Generic.List[object]
        if (-not $aes.Baseline.Known) {
            $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = 'No se pudo leer cuándo llegó al dominio el primer DC Windows Server 2008 o posterior: el resultado de las cuentas es incompleto.' })
        }
        elseif (-not $aes.Baseline.Date) {
            $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = 'El dominio nunca ha tenido un DC Windows Server 2008 o posterior: ninguna cuenta tiene claves AES. Hay que cambiar las contraseñas en el DC nuevo antes de la migración: los DCs actualizados no aceptan RC4.' })
        }
        else {
            $aesNotes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "Primer DC Windows Server 2008 o posterior del dominio: $($aes.Baseline.Date.ToString('dd/MM/yyyy')). Las contraseñas anteriores no tienen claves AES." })
            if ($aes.Baseline.Cutoff) {
                $aesNotes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "Nivel funcional del dominio en 2008 o superior desde el $($aes.Baseline.Cutoff.ToString('dd/MM/yyyy')): las contraseñas posteriores tienen claves AES seguro. Las de entre las dos fechas dependen del DC en que se cambiaron." })
            }
            else {
                $aesNotes.Add([PSCustomObject]@{ Level = 'INFO'; Text = 'El nivel funcional del dominio es anterior a 2008 (o no se pudo leer): no hay una fecha a partir de la cual asegurarlo. Las contraseñas cambiadas en DCs ya retirados quedan como dudosas.' })
            }
        }
        switch ($aes.Krbtgt.State) {
            'Yes' { $aesNotes.Add([PSCustomObject]@{ Level = 'OK'; Text = 'krbtgt tiene claves AES.' }) }
            'Doubt' { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "krbtgt: no se puede asegurar que tenga claves AES ($($aes.Krbtgt.Reason)). Si no las tiene, fallaría el inicio de sesión de todas las cuentas en un DC 2025. Procedimiento: $script:AesKrbtgtManualUrl" }) }
            default { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "krbtgt: sin claves AES o sin comprobar ($($aes.Krbtgt.Reason)): fallaría el inicio de sesión de todas las cuentas en un DC 2025. Procedimiento: $script:AesKrbtgtManualUrl" }) }
        }
        if ($aes.PrivilegedFailures.Count -gt 0) {
            $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "No se pudieron leer los grupos $($aes.PrivilegedFailures -join ', '): las cuentas privilegiadas pueden estar incompletas." })
        }
        if ($aes.Privileged.Count -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Cuentas privilegiadas sin claves AES: $(Format-AesAccountList $aes.Privileged). Cambia su contraseña antes de migrar (basta con volver a poner la misma)." }) }
        if ($aes.PrivilegedDoubt.Count -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Cuentas privilegiadas con claves AES dudosas: $(Format-AesAccountList $aes.PrivilegedDoubt). Ante la duda, cambia su contraseña (basta con volver a poner la misma)." }) }
        if ($aes.Privileged.Count -eq 0 -and $aes.PrivilegedDoubt.Count -eq 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'OK'; Text = 'Todas las cuentas privilegiadas habilitadas tienen claves AES.' }) }
        if ($aes.Others.Count -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Otras cuentas habilitadas sin claves AES ($($aes.Others.Count)): $(Format-AesAccountList $aes.Others)." }) }
        if ($aes.OthersDoubt.Count -gt 0) {
            $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Otras cuentas habilitadas con claves AES dudosas ($($aes.OthersDoubt.Count))$(if (-not $aes.OriginChecked) { ', sin revisar en qué DC se cambiaron (demasiadas)' }): $(Format-AesAccountList $aes.OthersDoubt)." })
        }
        if ($aes.Rc4Only.Count -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Cuentas configuradas para usar solo RC4 o DES ($($aes.Rc4Only.Count)): $(Join-SpanishList @($aes.Rc4Only | Sort-Object | Select-Object -First 8))$(if ($aes.Rc4Only.Count -gt 8) { ' y más (detalle en la opción 7)' })." }) }
        if ($aes.OldDcs) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Las contraseñas que se cambien en $(Join-SpanishList $aes.OldDcs) (anterior a Windows Server 2008) no tendrán claves AES: cámbialas en un DC más nuevo." }) }
        foreach ($note in $aesNotes) {
            Write-Status $note.Level $note.Text
            Add-SessionLine -Key 'Compat' -Level $note.Level -Text "Claves AES: $($note.Text)"
        }
        if (Test-AesRegenerationNeeded) {
            $ownText = if ($script:AesStatus.User.State -eq 'Doubt') { 'puede no tener claves AES' } else { 'no tiene claves AES' }
            Write-Status INFO "Tu cuenta ($($script:AesStatus.UserName)) $ownText. $(Get-AesRegenerationHint)" -Indent 4
        }
        if ($aes.Krbtgt.State -in 'No', 'Doubt') { Show-KrbtgtAesGuidance -Reason $aes.Krbtgt.Reason -Indent 2 -Doubt:($aes.Krbtgt.State -eq 'Doubt') }
    }
    catch {
        Write-Status AVISO "no se pudieron revisar las claves AES: $($_.Exception.Message)"
        Add-SessionLine -Key 'Compat' -Level AVISO -Text "Claves AES: no se pudieron revisar ($($_.Exception.Message))."
    }

    # --- Conclusiones ---
    Write-Host "`nConclusiones para la migración" -ForegroundColor DarkCyan
    foreach ($note in (Get-CompatibilityNotes -Inventory $inventory)) {
        Write-Status $note.Level $note.Text
        Add-SessionLine -Key 'Compat' -Level $note.Level -Text $note.Text
    }
    Write-Log INFO "Comprobación de compatibilidad del entorno finalizada."
}

# ============================================================
# Resumen de la sesión
# ============================================================
# Secciones del resumen, en el orden en que se muestran: opción del menú que las rellena y título
$script:SessionSectionOrder = [ordered]@{
    Salud     = @{ Option = '1'; Title = 'Salud y replicación' }
    DCs       = @{ Option = '1'; Title = 'Estado de los DCs y roles FSMO' }
    Cuenta    = @{ Option = '2'; Title = 'Cuenta administrativa (adm.solitium)' }
    Papelera  = @{ Option = '3'; Title = 'Papelera de Reciclaje' }
    Grupos    = @{ Option = '4'; Title = 'Grupos privilegiados' }
    DNS       = @{ Option = '5'; Title = 'DNS' }
    NTP       = @{ Option = '6'; Title = 'Hora (NTP)' }
    Seguridad = @{ Option = '7'; Title = 'Seguridad de AD' }
    Copia     = @{ Option = '8'; Title = 'Copia de seguridad de AD' }
    Compat    = @{ Option = '9'; Title = 'Compatibilidad del entorno' }
}

# Empieza (o vuelve a empezar) la sección de una tarea: cada ejecución describe el estado en ese momento.
# Con -Capture, los avisos y fallos que muestra la tarea se anotan solos en la sección.
function Reset-SessionSection {
    param([Parameter(Mandatory)][string]$Key, [switch]$Capture)
    $script:SessionSections[$Key] = [PSCustomObject]@{ Time = Get-Date; Lines = (New-Object System.Collections.Generic.List[object]) }
    $script:SessionCaptureKey = if ($Capture) { $Key } else { $null }
}

function Add-SessionLine {
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Level, [Parameter(Mandatory)][string]$Text)
    if (-not $script:SessionSections.ContainsKey($Key)) { return }
    $script:SessionSections[$Key].Lines.Add([PSCustomObject]@{ Level = $Level; Text = $Text })
}

function Add-SessionChange {
    param([Parameter(Mandatory)][string]$Text)
    $script:SessionChanges.Add([PSCustomObject]@{ Time = Get-Date; Text = $Text })
}

function Get-SessionCounts {
    $lines = @($script:SessionSections.Values | ForEach-Object { $_.Lines })
    $failures = @($lines | Where-Object { $_.Level -eq 'FALLO' -or $_.Level -eq 'ERROR' }).Count + $script:SessionTaskErrors.Count
    $warnings = @($lines | Where-Object { $_.Level -eq 'AVISO' }).Count
    return [PSCustomObject]@{ Tasks = $script:SessionSections.Count + $script:SessionTaskErrors.Count; Failures = $failures; Warnings = $warnings; Changes = $script:SessionChanges.Count }
}

# Lo que han averiguado y cambiado las tareas de esta sesión. No repite ninguna comprobación: cada sección lleva la
# hora en que se obtuvo, porque el estado puede haber cambiado después. Con -ToLog también queda en el log.
function Show-SessionSummary {
    param([switch]$ToLog)
    $script:SessionCaptureKey = $null
    $colors = @{ OK = 'Green'; AVISO = 'Yellow'; FALLO = 'Red'; ERROR = 'Red'; INFO = 'DarkGray' }
    $emit = {
        param([string]$Text, [string]$Color)
        if ($Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
        if ($ToLog) { Write-Log INFO "Resumen | $($Text.Trim())" }
    }
    $context = Get-RunContext
    $role = if ($context.IsRODC) { 'RODC' } elseif ($context.IsDC) { 'DC escribible' } else { 'no es un DC' }
    Write-Host ""
    & $emit '=== Resumen de la sesión ===' 'Cyan'
    & $emit " Equipo: $($context.Computer) ($role) | $($context.OsCaption)" 'DarkGray'
    if ($script:SessionSections.Count -eq 0 -and $script:SessionChanges.Count -eq 0 -and $script:SessionTaskErrors.Count -eq 0) {
        & $emit ' No se ha ejecutado ninguna tarea en esta sesión.' 'DarkGray'
        return
    }
    if ($script:SessionTaskErrors.Count -gt 0) {
        Write-Host ""
        & $emit 'Opciones interrumpidas por un error no previsto (revisa en el log qué llegaron a hacer):' 'Red'
        foreach ($taskError in $script:SessionTaskErrors) { & $emit "  $($taskError.Time.ToString('HH:mm'))  opción $($taskError.Option): $($taskError.Text)" 'Red' }
    }

    Write-Host ""
    if ($script:SessionChanges.Count -gt 0) {
        & $emit 'Cambios hechos en esta sesión:' 'Cyan'
        foreach ($change in $script:SessionChanges) { & $emit "  $($change.Time.ToString('HH:mm'))  $($change.Text)" }
    }
    else {
        & $emit 'Cambios hechos en esta sesión: ninguno.' 'DarkGray'
    }

    foreach ($key in $script:SessionSectionOrder.Keys) {
        if (-not $script:SessionSections.ContainsKey($key)) { continue }
        $section = $script:SessionSections[$key]
        $info = $script:SessionSectionOrder[$key]
        $failCount = @($section.Lines | Where-Object { $_.Level -eq 'FALLO' -or $_.Level -eq 'ERROR' }).Count
        $warnCount = @($section.Lines | Where-Object { $_.Level -eq 'AVISO' }).Count
        $verdict = if ($failCount -gt 0) { "$failCount fallo(s)$(if ($warnCount -gt 0) { " y $warnCount aviso(s)" })" }
                   elseif ($warnCount -gt 0) { "$warnCount aviso(s)" }
                   else { 'sin avisos ni fallos' }
        $color = if ($failCount -gt 0) { 'Red' } elseif ($warnCount -gt 0) { 'Yellow' } else { 'Green' }
        Write-Host ""
        & $emit "$($info.Title) (opción $($info.Option), a las $($section.Time.ToString('HH:mm'))): $verdict" $color
        foreach ($line in $section.Lines) {
            & $emit ('  {0,-5}  {1}' -f $line.Level, $line.Text) $colors[$line.Level]
        }
    }

    # Último intento con cada equipo y puerto: un puerto que respondió después no aparece
    $closed = @($script:SessionPorts.Values | Where-Object { -not $_.Open } | Sort-Object Host, Port)
    if ($closed.Count -gt 0) {
        $portNames = @{ 9389 = 'ADWS'; 389 = 'LDAP'; 5985 = 'WinRM'; 53 = 'DNS' }
        Write-Host ""
        & $emit 'Puertos que no han respondido (último intento con cada uno):' 'Yellow'
        foreach ($group in ($closed | Group-Object Host)) {
            $ports = @($group.Group | ForEach-Object { if ($portNames.ContainsKey($_.Port)) { "$($_.Port) ($($portNames[$_.Port]))" } else { "$($_.Port)" } }) -join ', '
            $last = ($group.Group | Sort-Object Time | Select-Object -Last 1).Time
            & $emit "  $($group.Name): $ports, a las $($last.ToString('HH:mm'))" 'Yellow'
        }
        & $emit '  ADWS: cmdlets de AD | LDAP: consultas directas y replicación | WinRM: lecturas remotas (hora de arranque, DNS de otros DCs) | DNS: servicio DNS' 'DarkGray'
    }

    # Una opción puede rellenar varias secciones (la 1, 'Salud' y 'DCs'): cuenta como ejecutada si tiene alguna
    $runOptions = @($script:SessionSections.Keys | Where-Object { $script:SessionSectionOrder.Contains($_) } | ForEach-Object { $script:SessionSectionOrder[$_].Option }) +
                  @($script:SessionTaskErrors | ForEach-Object { $_.Option })
    $notRun = @($script:SessionSectionOrder.Values | ForEach-Object { $_.Option } | Where-Object { $_ -notin $runOptions } | Sort-Object -Unique)
    # En modo limitado solo cuenta la opción 2: las demás no se pueden ejecutar
    if ($context.LegacyOs) { $notRun = @($notRun | Where-Object { $_ -in $script:LegacyOptions }) }
    if ($notRun.Count -gt 0) {
        Write-Host ""
        if ($notRun.Count -eq 1) { & $emit "Sin datos de la opción $($notRun[0]): no se ha ejecutado en esta sesión." 'DarkGray' }
        else { & $emit "Sin datos de las opciones $(Join-SpanishList $notRun): no se han ejecutado en esta sesión." 'DarkGray' }
    }
}

# ============================================================
# Menú principal
# ============================================================
function Show-Menu {
    Clear-Host
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host "  CONSOLA DE ADMINISTRACIÓN - CONTROLADOR DE DOMINIO" -ForegroundColor Cyan
    Write-Host "==================================================" -ForegroundColor Cyan
    $context = Get-RunContext
    $role = if ($context.IsRODC) { 'DC de solo lectura (RODC)' } elseif ($context.IsDC) { 'DC escribible' } else { 'NO es un DC' }
    $rights = @(
        if ($context.DomainAdmin) { 'Domain Admins' }
        if ($context.EnterpriseAdmin) { 'Enterprise Admins' }
        if ($context.SchemaAdmin) { 'Schema Admins' }
    )
    Write-Host " Equipo  : $($context.Computer) ($role)" -ForegroundColor DarkGray
    Write-Host " Permisos: $(if ($rights) { $rights -join ', ' } else { 'ninguno de administración del dominio' })" -ForegroundColor DarkGray
    if ($context.Incomplete) {
        Write-Host " AVISO: no se ha podido leer del todo el tipo de DC o los permisos (detalle en el log); se vuelve a intentar al mostrar el menú." -ForegroundColor Yellow
    }
    if ($context.LegacyOs) {
        Write-Host " Sistema : $($context.OsCaption), PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor): MODO LIMITADO" -ForegroundColor Yellow
    }
    elseif ($context.OsTested) {
        Write-Host " Sistema : $($context.OsCaption), PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor): versión probada" -ForegroundColor DarkGray
    }
    else {
        Write-Host " Sistema : $($context.OsCaption), PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor): versión NO probada (probado en $script:TestedVersionsText)" -ForegroundColor Yellow
    }
    Show-AesHeaderLine
    Write-Host "--------------------------------------------------"
    # Lo que no se puede hacer desde aquí se indica en la propia opción, en gris, para no descubrirlo a mitad de la tarea
    $notDc = if (-not $context.IsDC) { 'no disponible: este equipo no es un DC' }
    $createLimit = if ($notDc) { $notDc }
                   elseif ($context.IsRODC) { 'no disponible en un RODC: requiere un DC escribible' }
                   elseif (-not ($context.DomainAdmin -or $context.EnterpriseAdmin)) { "requiere 'Domain Admins'" }
    $recycleLimit = if (-not $context.EnterpriseAdmin) { "solo consulta: habilitarla requiere 'Enterprise Admins'" }
    $dnsLimit = if ($notDc) { $notDc }
                elseif ($context.IsRODC) { 'en un RODC solo comprueba: las zonas son de solo lectura' }
    $createItem = @{ Text = ' 2. Crear usuario administrador (adm.solitium) [ejecuta antes las validaciones; si fallan, pide confirmación]'; Limit = $createLimit; Unavailable = $true }
    $summaryItem = @{ Text = '10. Resumen de la sesión: lo averiguado y cambiado por las tareas ejecutadas'; Limit = $null }
    if ($context.LegacyOs) {
        # Modo limitado: el aviso va junto a las opciones, para que no se busquen las que no están
        Write-Host " MODO LIMITADO: $($context.OsName) es anterior a Windows Server 2016." -ForegroundColor Yellow
        Write-Host " Solo se puede crear la cuenta adm.solitium (opción 2). Las opciones 1 y 3 a 9 necesitan" -ForegroundColor Yellow
        Write-Host " Windows Server 2016 o posterior: ejecútalas en el DC nuevo cuando esté promovido." -ForegroundColor Yellow
        Write-Host "--------------------------------------------------"
        $menuItems = @($createItem, $summaryItem)
    }
    else {
        $menuItems = @(
            @{ Text = ' 1. Ejecutar validaciones de salud / replicación del DC'; Limit = $notDc }
            $createItem
            @{ Text = ' 3. Habilitar Papelera de Reciclaje de Active Directory'; Limit = $recycleLimit }
            @{ Text = ' 4. Auditar miembros de grupos privilegiados'; Limit = $null }
            @{ Text = ' 5. Comprobaciones de DNS'; Limit = $dnsLimit; Unavailable = [bool]$notDc }
            @{ Text = ' 6. Configuración NTP'; Limit = $notDc }
            @{ Text = ' 7. Revisión de seguridad de Active Directory [solo lectura]'; Limit = $notDc }
            @{ Text = ' 8. Comprobar la copia de seguridad de Active Directory [solo lectura]'; Limit = $notDc }
            @{ Text = ' 9. Compatibilidad del entorno: versiones, niveles funcionales y bloqueos de migración [solo lectura]'; Limit = $null }
            $summaryItem
        )
    }
    foreach ($item in $menuItems) {
        if (-not $item.Limit) { Write-Host $item.Text; continue }
        # Las que no se pueden ejecutar, en gris; las que solo tienen una parte limitada, con la nota en gris
        if ($item.Limit -eq $notDc -or $item.Unavailable) { Write-Host "$($item.Text) [$($item.Limit)]" -ForegroundColor DarkGray }
        else { Write-Host $item.Text -NoNewline; Write-Host " [$($item.Limit)]" -ForegroundColor DarkGray }
    }
    # Opción 11: solo si la cuenta que ejecuta el script no tiene claves AES; resaltada, también en modo limitado
    if (Test-AesRegenerationNeeded) {
        $aesBlocker = Get-AesRegenerationBlocker
        Write-Host "11. >> Regenerar las claves AES de tu cuenta (login en DCs actualizados) <<" -ForegroundColor Black -BackgroundColor Yellow -NoNewline
        if ($aesBlocker) { Write-Host " [no disponible: $aesBlocker]" -ForegroundColor DarkGray } else { Write-Host '' }
    }
    Write-Host " 0. Salir"
    $counts = Get-SessionCounts
    if ($counts.Tasks -gt 0 -or $counts.Changes -gt 0) {
        Write-Host "--------------------------------------------------"
        $countsColor = if ($counts.Failures -gt 0) { 'Red' } elseif ($counts.Warnings -gt 0) { 'Yellow' } else { 'DarkGray' }
        Write-Host " En esta sesión: $($counts.Failures) fallo(s), $($counts.Warnings) aviso(s) y $($counts.Changes) cambio(s) (opción 10)" -ForegroundColor $countsColor
    }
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

    # Aviso inicial de lo que no estará disponible, para no descubrirlo a mitad de una tarea
    $context = Get-RunContext
    if ($context.LegacyOs) {
        Write-Log AVISO "Modo limitado: $($context.OsCaption) es anterior a Windows Server 2016; solo está disponible la creación de la cuenta (opción 2)."
        $limits = @(
            "MODO LIMITADO: este equipo tiene $($context.OsName), anterior a Windows Server 2016. Solo se puede crear la cuenta adm.solitium (opción 2); el resto de opciones necesitan Windows Server 2016 o posterior: ejecútalas en el DC nuevo cuando esté promovido"
            if ($context.OsBuild -notin $script:LegacyTestedBuilds) { 'el modo limitado solo se ha probado en Windows Server 2012 R2: revisa los resultados con atención' }
            if (-not $context.IsDC) { 'este equipo no es un DC: no hay ninguna tarea disponible (la opción 2 requiere un DC escribible)' }
            elseif ($context.IsRODC) { 'este DC es de solo lectura (RODC): no se puede crear la cuenta' }
            if (-not ($context.DomainAdmin -or $context.EnterpriseAdmin)) { "no perteneces a 'Domain Admins': no podrás crear la cuenta" }
            if (-not $context.EnterpriseAdmin) { "no perteneces a 'Enterprise Admins': no podrás añadir la cuenta a 'Enterprise Admins' y 'Schema Admins'" }
        )
    }
    else {
        $limits = @(
            if ($context.IsDC -and -not $context.OsTested) { "este DC tiene $($context.OsCaption) y el script solo se ha probado en $script:TestedVersionsText: revisa los resultados con atención. La opción 9 muestra la compatibilidad del entorno" }
            if (-not $context.IsDC) { 'este equipo no es un DC: solo funcionarán las opciones 4, 9 y 10' }
            elseif ($context.IsRODC) { 'este DC es de solo lectura (RODC): no se pueden crear cuentas ni zonas DNS' }
            if (-not ($context.DomainAdmin -or $context.EnterpriseAdmin)) { "no perteneces a 'Domain Admins': no podrás crear la cuenta ni zonas DNS" }
            if (-not $context.EnterpriseAdmin) { "no perteneces a 'Enterprise Admins': no podrás habilitar la Papelera ni añadir la cuenta a 'Enterprise Admins' y 'Schema Admins'" }
        )
    }
    # Claves AES de la cuenta que ejecuta el script y de krbtgt: cabecera del menú, avisos y opción 11.
    # Un error no previsto aquí no debe impedir arrancar la consola: se anota y se sigue sin esa línea.
    try { $null = Update-SessionAesStatus }
    catch {
        $script:AesStatus = $null
        Write-Log ERROR "No se pudieron comprobar las claves AES al arrancar: $($_.Exception.Message) ($($_.InvocationInfo.PositionMessage -replace '\s+', ' '))"
        Write-Host "AVISO: no se pudieron comprobar las claves AES de tu cuenta ni de krbtgt: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    if ($limits) {
        Write-Host ""
        $limits | ForEach-Object { Write-Host "AVISO: $_." -ForegroundColor Yellow }
    }
    $aesShown = Show-AesStartupWarnings
    if ($limits -or $aesShown) {
        $null = Read-Host "Pulsa Enter para continuar"
    }

    $continuar = $true
    while ($continuar) {
        Show-Menu
        $choice = "$(Read-Host "Selecciona una tarea")".Trim()
        Write-Log INFO "Menú principal: opción seleccionada '$choice'."

        if ($context.LegacyOs -and $choice -in '1', '3', '4', '5', '6', '7', '8', '9') {
            Write-Host "La opción $choice no está disponible en modo limitado ($($context.OsName)): solo la 2 (crear la cuenta), la 10$(if (Test-AesRegenerationNeeded) { ', la 11' }) y la 0." -ForegroundColor Red
            Write-Log AVISO "Opción $choice no disponible en modo limitado."
        }
        else {
            # Un error que la tarea no haya previsto no cierra la consola: se muestra, queda en el log y en el resumen,
            # y se vuelve al menú. Sin este try, el trap de arriba terminaría la sesión sin mostrar el resumen.
            try {
                switch ($choice) {
                    '1' { Test-DCHealth | Out-Null }
                    '2' { New-PrivilegedAdminUser }
                    '3' { Enable-ADRecycleBinTask }
                    '4' { Get-PrivilegedGroupAudit }
                    '5' { Test-DnsConfiguration }
                    '6' { Set-NtpConfigurationTask }
                    '7' { Test-ADSecurityPosture }
                    '8' { Test-ADBackupStatus }
                    '9' { Test-EnvironmentCompatibility }
                    '10' { Show-SessionSummary }
                    # Solo existe mientras la cuenta no tenga claves AES (se muestra resaltada en el menú)
                    '11' {
                        if (Test-AesRegenerationNeeded) { $null = Invoke-AesKeyRegeneration }
                        else { Write-Host "Opción no válida." -ForegroundColor Red }
                    }
                    '0' { $continuar = $false }
                    default { Write-Host "Opción no válida." -ForegroundColor Red }
                }
            }
            catch {
                $taskError = $_
                Write-Host ""
                Write-Host "ERROR no previsto en la opción $($choice): $($taskError.Exception.Message)" -ForegroundColor Red
                Write-Host "La tarea se ha interrumpido; lo que hubiera hecho hasta ese momento está en el log. La consola sigue abierta." -ForegroundColor Red
                $script:SessionCaptureKey = $null
                Write-Log ERROR "Error no controlado en la opción $($choice): $($taskError.Exception.Message) ($($taskError.InvocationInfo.PositionMessage -replace '\s+', ' '))"
                $script:SessionTaskErrors.Add([PSCustomObject]@{ Time = Get-Date; Option = $choice; Text = $taskError.Exception.Message })
            }
        }
        # Lo que se muestre fuera de una tarea no va a su sección del resumen
        $script:SessionCaptureKey = $null

        # Para salir, la opción 0 del menú
        if ($continuar) {
            Write-Host ""
            Wait-AnyKey
        }
    }

    if ($script:SessionSections.Count -gt 0 -or $script:SessionChanges.Count -gt 0 -or $script:SessionTaskErrors.Count -gt 0) { Show-SessionSummary -ToLog }
    Write-Log INFO "===== Fin de sesión de ConfigNuevoDC.ps1 ====="
    Write-Host ""
    Write-Host "Saliendo..." -ForegroundColor Cyan
    Write-Host "Log de esta sesión: $script:LogFile" -ForegroundColor Cyan
}

Start-AdminConsole