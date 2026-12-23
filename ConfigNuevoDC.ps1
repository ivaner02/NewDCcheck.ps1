# ============================================================
# Registro (log) de actividad
# ============================================================
# Sin $PSScriptRoot (ejecución en memoria desde el lanzador) el log va a ProgramData, común a todos los administradores
$script:LogFolder = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'Logs' } else { Join-Path $env:ProgramData 'ConfigNuevoDC\Logs' }
$script:LogFile = Join-Path $script:LogFolder "ConfigNuevoDC_$(Get-Date -Format 'yyyyMMdd').log"
$script:LogWarningShown = $false
# Líneas que no se han podido escribir todavía (otra sesión tenía el archivo abierto): van con la siguiente
$script:LogPending = New-Object 'System.Collections.Generic.List[string]'
# Ejecutado en memoria, el ámbito 'script' es el global de la ventana y sobrevive al script: lo que se guarda por sesión
# se vacía aquí para que un segundo lanzamiento en la misma ventana no reutilice lo del anterior
$script:RunContext = $null
$script:RunContextRetry = $null
$script:OsInfo = $null
# Perfil de red de la tarjeta principal (cabecera del menú y opción 101), DCs del dominio anteriores a este (opción 102)
# e indicios de DCs retirados (opción 103)
$script:NetworkProfile = $null
$script:OlderDcs = $null
$script:OlderDcsRetryAt = $null
$script:RetiredDcState = $null
# Nombre de este DC para las consultas de AD (Get-LocalDcServer) y direcciones ya resueltas (Resolve-HostAddress)
$script:LocalDcServer = $null
$script:HostAddresses = @{}

# Resumen de la sesión (opción R y al salir): lo que ha averiguado cada tarea, en una sección por tarea que se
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
        $script:LogPending.Add($line)
        # Con el registro inaccesible no se acumula sin límite
        if ($script:LogPending.Count -gt 2000) { $script:LogPending.RemoveAt(0) }
        # Dos sesiones a la vez en el mismo DC escriben en el mismo archivo: se reintenta si la otra lo tiene abierto. Tras un
        # fallo definitivo, un solo intento por línea, para no ralentizar cada mensaje
        $attempts = if ($script:LogWarningShown) { 1 } else { 15 }
        for ($attempt = 1; $attempt -le $attempts; $attempt++) {
            try {
                Add-Content -Path $script:LogFile -Value $script:LogPending.ToArray() -Encoding UTF8 -ErrorAction Stop
                $script:LogPending.Clear()
                break
            }
            catch {
                if ($attempt -eq $attempts -or $_.Exception.GetBaseException() -isnot [System.IO.IOException]) { throw }
                Start-Sleep -Milliseconds (Get-Random -Minimum 15 -Maximum 60)
            }
        }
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
    # PowerShell 6 y 7 pueden cargar el módulo de AD en modo de compatibilidad, que devuelve copias de los objetos y no los
    # objetos: las opciones darían resultados que no se han probado
    if ($PSVersionTable.PSVersion.Major -gt 5) {
        Write-Host "ERROR: este script necesita Windows PowerShell 5.1 y esta consola es PowerShell $($PSVersionTable.PSVersion)." -ForegroundColor Red
        Write-Host "Abre 'Windows PowerShell' (powershell.exe) como administrador y ejecútalo allí." -ForegroundColor Red
        Write-Log ERROR "Comprobación previa fallida: PowerShell $($PSVersionTable.PSVersion) (se necesita Windows PowerShell 5.1)."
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
        $adwsText = "$(Get-ServiceStateName "$($adws.Status)") (inicio $(switch ($adwsStartType) { 'Automatic' { 'automático' } 'Manual' { 'manual' } 'Disabled' { 'deshabilitado' } default { $adwsStartType } }))"
        Write-Host "AVISO: el servicio 'Servicios web de Active Directory' (ADWS) de este DC está $adwsText." -ForegroundColor Yellow
        Write-Host "       Sin él, los cmdlets de AD consultan otro DC y la cuenta no se puede crear en este." -ForegroundColor Yellow
        Write-Log AVISO "El servicio ADWS de este DC está $adwsText."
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
    if ($load.LocalOnly) {
        Write-Host "AVISO: este DC aún no se anuncia como DC (el localizador de DCs no lo encuentra): se trabaja con su propio ADWS." -ForegroundColor Yellow
        Write-Host "       Suele ser SYSVOL sin publicar (DC recién promovido o FRS esperando a otro DC): $(Get-HealthOptionText) dice por qué." -ForegroundColor Yellow
        Write-Log AVISO "Este DC no se anuncia (módulo de AD sin la unidad AD:): se trabaja con su propio ADWS."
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
# La unidad AD: se crea con el localizador de DCs: no aparece mientras este DC no se anuncia (SYSVOL sin publicar: recién
# promovido o FRS esperando a otro DC), aunque su ADWS atienda el directorio. Entonces se pregunta al propio DC y, si
# responde, el módulo vale (LocalOnly; 12/12, laboratorio legado: antes se esperaban 5 min y el script se cerraba).
function Import-ADModule {
    param([switch]$Reload)
    $state = [PSCustomObject]@{ Ready = $false; Loaded = $false; Error = $null; LocalOnly = $false }
    if ($Reload) { Remove-Module -Name ActiveDirectory -Force -ErrorAction SilentlyContinue }
    $wasLoaded = [bool](Get-Module -Name ActiveDirectory)
    try {
        Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    }
    catch {
        # El nombre de la operación no se traduce: vale en cualquier idioma
        if ("$($_.Exception.Message)" -notmatch 'InitializeDefaultDrives') { $state.Error = $_.Exception.Message; return $state }
        # PowerShell 3.0 y 4.0: sin la unidad AD: la carga falla. Si el ADWS de este DC atiende el directorio, se carga sin
        # crearla (ADPS_LoadDefaultDrive = 0, solo en este proceso)
        if (-not (Test-LocalDcDirectory)) { return $state }
        $env:ADPS_LoadDefaultDrive = '0'
        try { Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue }
        catch { return $state }
        # Solo hace falta durante la carga: si se quedara, el siguiente lanzamiento en esta ventana no comprobaría ADWS
        finally { Remove-Item Env:\ADPS_LoadDefaultDrive -ErrorAction SilentlyContinue }
        $state.Loaded = $true; $state.Ready = $true; $state.LocalOnly = $true
        return $state
    }
    $state.Loaded = $true
    if ($env:ADPS_LoadDefaultDrive -eq '0') {
        # Alguien ha configurado el equipo para que el módulo no cree la unidad AD:. Su falta no dice nada: se pregunta al directorio
        $state.Ready = Test-LocalDcDirectory
        if (-not $state.Ready) { try { $null = ActiveDirectory\Get-ADRootDSE -ErrorAction Stop; $state.Ready = $true } catch { } }
        return $state
    }
    $state.Ready = [bool](Get-PSDrive -Name AD -PSProvider ActiveDirectory -ErrorAction SilentlyContinue)
    if (-not $state.Ready -and (Test-LocalDcDirectory)) {
        # Cargado antes en esta ventana (otro lanzamiento del script): la falta de la unidad AD: puede ser de entonces, no de
        # ahora. Se carga de nuevo para saberlo
        if ($wasLoaded -and -not $Reload) { return Import-ADModule -Reload }
        $state.Ready = $true; $state.LocalOnly = $true
    }
    return $state
}

# ¿Atiende el directorio el ADWS de este DC? Se le pregunta a él directamente (Get-LocalDcServer): la unidad AD: y las
# consultas sin servidor usan el localizador de DCs, que falla mientras este DC no se anuncia aunque su ADWS responda
function Test-LocalDcDirectory {
    $localDc = Get-LocalDcServer
    if (-not $localDc) { return $false }
    if (-not (Get-Command -Name Get-ADRootDSE -Module ActiveDirectory -ErrorAction SilentlyContinue)) {
        # PowerShell 3.0/4.0 con la carga fallida: aún sin cmdlets; basta con que ADWS escuche en el 9389
        return [bool](Test-TcpPort -ComputerName $localDc -Port 9389)
    }
    try { $null = ActiveDirectory\Get-ADRootDSE -Server $localDc -ErrorAction Stop; return $true } catch { return $false }
}

# Versiones de Windows Server (número de compilación) en las que se ha probado el script, como DC escribible y como RODC,
# en dominios raíz e hijo, con PowerShell 5.1
$script:TestedBuilds = @(14393, 17763, 20348, 26100)
$script:TestedVersionsText = 'Windows Server 2016, 2019, 2022 y 2025'
# Antes de Windows Server 2016 el script funciona en modo limitado: crea la cuenta (opción 2), para tenerla nada más
# llegar a un entorno antiguo, y analiza las dependencias de ese DC (opción 102); el resto se hace en el DC nuevo. Las
# opciones variables (100 en adelante) aparecen también en modo limitado cuando hacen falta. Probado en Windows Server
# 2012 R2 con PowerShell 4.0.
$script:FirstFullBuild = 14393
$script:LegacyTestedBuilds = @(9600)
$script:LegacyOptions = @('2', '100', '101', '102', 'R', '0')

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
        # Sin guardarlo: un fallo pasajero de WMI al arrancar dejaría este equipo como "no es un DC" toda la sesión
        Write-Log AVISO "No se pudo leer la versión del sistema operativo: $($_.Exception.Message)"
        return $info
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

# Une una lista como en un texto: 'a', 'a y b', 'a, b y c'. Con -Max, solo los primeros: 'a, b y 5 más'
function Join-SpanishList {
    param([string[]]$Items, [int]$Max = 0)
    $list = @($Items | Where-Object { $_ })
    if ($Max -gt 0 -and $list.Count -gt $Max) { return "$($list[0..($Max - 1)] -join ', ') y $($list.Count - $Max) más" }
    if ($list.Count -le 1) { return ($list -join '') }
    # 'e' delante del sonido i: 'www e intranet'
    $and = if ("$($list[-1])" -match "^['`"]?h?i(?!e)") { 'e' } else { 'y' }
    return "$($list[0..($list.Count - 2)] -join ', ') $and $($list[-1])"
}

# Tipo de una zona DNS, como lo llama la consola de DNS en español
function Get-ZoneTypeText {
    param([string]$Type)
    $names = @{ Primary = 'principal'; Secondary = 'secundaria'; Stub = 'de rutas internas'; Forwarder = 'reenviador condicional' }
    if ($names.ContainsKey($Type)) { return $names[$Type] }
    return $Type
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
        # Administradores del dominio (el grupo integrado, S-1-5-32-544) sin pasar por Domain Admins. CanManageDomain: puede
        # administrar el dominio por cualquiera de los tres grupos
        BuiltinAdmin    = $false
        CanManageDomain = $false
        # Sistema operativo, si es una de las versiones en las que se ha probado el script y si es anterior a
        # Windows Server 2016 (modo limitado: solo la opción 2)
        OsName          = 'sistema no identificado'
        OsCaption       = 'sistema no identificado'
        OsBuild         = 0
        OsTested        = $false
        LegacyOs        = $false
    }
    $os = Get-OsInfo
    # Sin la versión tampoco se sabe si es un DC: se volverá a leer
    if ($os.Build -eq 0) { $context.Incomplete = $true }
    $context.OsName = $os.ShortName
    $context.OsCaption = $os.Caption
    $context.OsBuild = $os.Build
    $context.OsTested = $os.Build -in $script:TestedBuilds
    $context.LegacyOs = $os.Build -gt 0 -and $os.Build -lt $script:FirstFullBuild
    try {
        $context.Computer = Get-LocalFqdn
        $context.IsDC = $os.ProductType -eq 2
        if ($context.IsDC) {
            # Al propio DC (sin -Server falla si aún no se anuncia; Get-LocalDcServer)
            $context.IsRODC = [bool](Get-ADDomainController -Identity $context.Computer -Server $context.Computer -ErrorAction Stop).IsReadOnly
        }
        $context.IsWritableDC = $context.IsDC -and -not $context.IsRODC
    }
    catch {
        $context.Incomplete = $true
        Write-Log AVISO "No se pudo determinar si este equipo es un DC escribible: $($_.Exception.Message)"
    }
    try {
        $tokenSids = @([Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value })
        # En un DC escribible, ese grupo es el del dominio, con los mismos permisos sobre sus objetos que Domain Admins. En un
        # RODC también está quien administra solo ese servidor, y en un equipo miembro es el grupo local: ahí no cuenta
        $context.BuiltinAdmin = $context.IsWritableDC -and $tokenSids -contains 'S-1-5-32-544'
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
            $dcParam = Get-LocalDcParam
            $trust = Get-ADObject -LDAPFilter "(&(objectClass=trustedDomain)(trustPartner=$rootDomain))" -Properties securityIdentifier @dcParam -ErrorAction SilentlyContinue |
                Select-Object -First 1
            # El módulo de AD lo devuelve ya como SecurityIdentifier; por si llegara en binario, también se convierte
            $trustSid = $trust.securityIdentifier
            if ($trustSid -is [Security.Principal.SecurityIdentifier]) { $rootSid = $trustSid.Value }
            elseif ($trustSid) {
                try { $rootSid = (New-Object Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$trustSid), 0).Value } catch { $rootSid = $null }
            }
        }
        if (-not $rootSid) { $rootSid = (Get-ADDomain -Identity $rootDomain -Server $rootDomain -ErrorAction Stop).DomainSID.Value }
        $context.EnterpriseAdmin = $tokenSids -contains "$rootSid-519"
        $context.SchemaAdmin = $tokenSids -contains "$rootSid-518"
    }
    catch {
        $context.Incomplete = $true
        Write-Log AVISO "No se pudieron determinar los grupos del usuario: $($_.Exception.Message)"
    }
    $context.CanManageDomain = $context.DomainAdmin -or $context.EnterpriseAdmin -or $context.BuiltinAdmin
    Write-Log INFO ("Contexto: equipo {0} | DC={1} RODC={2} | Domain Admins={3} Enterprise Admins={4} Schema Admins={5} Administradores={6}{7}" -f
        $context.Computer, $context.IsDC, $context.IsRODC, $context.DomainAdmin, $context.EnterpriseAdmin, $context.SchemaAdmin, $context.BuiltinAdmin,
        $(if ($context.Incomplete) { ' | incompleto: se volverá a leer' }))
    $script:RunContextRetry = (Get-Date).AddSeconds(30)
    $script:RunContext = $context
    return $context
}

# Comprueba los requisitos de una tarea antes de empezar, para no fallar a medias.
# Enterprise Admins cuenta como administrador de cualquier dominio del bosque (es miembro de sus Administradores), y quien
# está en el grupo Administradores del dominio, también (Get-RunContext).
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
    if ($DomainAdmin -and -not $context.CanManageDomain) {
        $missing += "pertenecer a 'Domain Admins' (Admins. del dominio)"
    }
    if ($EnterpriseAdmin -and -not $context.EnterpriseAdmin) {
        $missing += "pertenecer a 'Enterprise Admins' (Administradores de empresas)"
    }
    if ($missing.Count -eq 0) { return $true }
    Write-Host ""
    Write-Host "No se puede ejecutar esta tarea ($Task): requiere $($missing -join ' y ')." -ForegroundColor Red
    Write-Log FALLO "Tarea no ejecutada ($Task): requiere $($missing -join ' y ')."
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
        [Parameter(Mandatory)][bool]$IsForestRoot,
        [System.Collections.Generic.List[string]]$Failures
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
            Write-Host "Aviso: no se pudo leer el grupo '$key' (SID $($definitions[$key])): $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Log AVISO "No se pudo leer el grupo '$key' (SID $($definitions[$key])): $($_.Exception.Message)"
            if ($null -ne $Failures) { $Failures.Add($key) }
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
# Se excluyen la OU Domain Controllers y las que cuelgan de ella: no deben contener cuentas de usuario.
function Read-TargetOU {
    param([Parameter(Mandatory)]$Domain, [Parameter(Mandatory)][string]$Server)
    try {
        # Del mismo DC donde se creará la cuenta: una OU recién creada en otro DC puede no existir aún aquí
        $ous = @(Get-ADOrganizationalUnit -Filter * -Properties CanonicalName -Server $Server -ErrorAction Stop |
            Where-Object { $_.DistinguishedName -ne $Domain.DomainControllersContainer -and
                           -not $_.DistinguishedName.EndsWith(",$($Domain.DomainControllersContainer)", [StringComparison]::OrdinalIgnoreCase) } |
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
        Write-Host "Valor no válido: $(if ($ous.Count -gt 0) { "escribe un número entre 0 y $($ous.Count)" } else { 'pulsa Enter para usar la ubicación por defecto' })." -ForegroundColor Red
        Write-Log AVISO "OU destino: valor no válido '$answer'."
    }
}

function Get-RegistryValueOrNull {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
    # Sin Get-ItemPropertyValue, que no existe antes de PowerShell 5.0 (modo limitado)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name }
    catch { return $null }
}

# Lo que un DC exige a las conexiones LDAP, a partir de su registro y su compilación. Comprobado en el laboratorio (21/12):
# desde Windows Server 2025 (26100), sin valores en el registro la firma es obligatoria. LDAPServerEnforceIntegrity manda, y
# solo con 0 decide el valor de siempre, LDAPServerIntegrity (2 = obligatoria). El enlace de canal vale 'cuando se admita'
# si no se configura; en las versiones anteriores, 'nunca'.
function Get-LdapSecurityState {
    param($Integrity, $Enforce, $ChannelBinding, [int]$Build)
    $modern = $Build -ge 26100
    $byLevel = "$Integrity" -eq '2'
    $required = $byLevel -or ($modern -and "$Enforce" -ne '0')
    $signingText = if ($modern -and "$Enforce" -ne '0') { "Requerida ($(if ($null -eq $Enforce) { 'valor por defecto desde Windows Server 2025' } else { "LDAPServerEnforceIntegrity = $Enforce" }))" }
        elseif ($byLevel) { 'Requerida (2)' }
        elseif ($modern) { 'No requerida (LDAPServerEnforceIntegrity = 0 quita la exigencia de Windows Server 2025)' }
        elseif ($null -eq $Integrity) { 'No requerida (sin configurar: valor por defecto del sistema)' }
        else { "No requerida ($Integrity)" }
    $channel = if ($null -ne $ChannelBinding) { [int]$ChannelBinding } elseif ($modern) { 1 } else { 0 }
    $channelText = switch ($channel) { 2 { 'Siempre (2)' } 1 { 'Cuando se admita (1)' } 0 { 'Nunca (0)' } default { "$channel" } }
    if ($null -eq $ChannelBinding) { $channelText = "$($channelText -replace ' \(\d\)$', '') (sin configurar: valor por defecto del sistema)" }
    return [PSCustomObject]@{ SigningRequired = $required; SigningText = $signingText; ChannelBinding = $channel; ChannelText = $channelText }
}

# Nombre legible de un grupo a partir de su SID; si no se puede traducir, se devuelve el SID
function Get-GroupLabel {
    param([Parameter(Mandatory)][string]$Sid)
    # Con el dominio de la cuenta apagado, traducirlo puede tardar varios segundos: no se repite en 5 minutos
    if (-not $script:SidLabels) { $script:SidLabels = @{} }
    $known = $script:SidLabels[$Sid]
    if ($known -and ($known.Label -ne $Sid -or $known.At -gt (Get-Date).AddMinutes(-5))) { return $known.Label }
    $label = try { ([Security.Principal.SecurityIdentifier]$Sid).Translate([Security.Principal.NTAccount]).Value } catch { $Sid }
    $script:SidLabels[$Sid] = [PSCustomObject]@{ Label = $label; At = Get-Date }
    return $label
}

# Miembro de un grupo que no es de este bosque: 'Externa' (cuenta de otro bosque, por una confianza), 'Abierta' (Todos, Usuarios
# autentificados y las demás que incluyen a cualquiera), 'Windows' (otras identidades del sistema) o '' si es de este. Pueden
# llegar sin DN, solo con el SID
function Get-ForeignMemberKind {
    param([Parameter(Mandatory)]$Member)
    $dn = "$($Member.DistinguishedName)"
    if ($dn -and $dn -notmatch '^CN=S-1-[^,]*,CN=ForeignSecurityPrincipals,') { return '' }
    $sidText = if ($dn) { ($dn -split ',')[0].Substring(3) } elseif ($Member.SID) { "$($Member.SID)" } else { "$($Member.Name)" }
    # Todos, Red, Interactivo, Inicio de sesión anónimo, Usuarios autentificados, Terminal Server, Interactivo remoto, Esta
    # organización, Autenticación NTLM e Identidad afirmada por la autoridad de autenticación
    if (@('S-1-1-0', 'S-1-5-2', 'S-1-5-4', 'S-1-5-7', 'S-1-5-11', 'S-1-5-13', 'S-1-5-14', 'S-1-5-15', 'S-1-5-64-10', 'S-1-18-1') -contains $sidText) { return 'Abierta' }
    if ($sidText -match '^S-1-' -and $sidText -notlike 'S-1-5-21-*') { return 'Windows' }
    return 'Externa'
}

# Identidades de Windows (Todos, Usuarios autentificados...) en un grupo, también dentro de sus grupos anidados.
# Get-ADGroupMember -Recursive no las devuelve ni avisa: con una sola, el grupo parecía vacío (22/12, laboratorio de confianza)
function Get-WindowsIdentityMembers {
    param([Parameter(Mandatory)][string]$GroupDn)
    @(Get-ADObject -LDAPFilter "(&(objectClass=foreignSecurityPrincipal)(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-LdapFilterText $GroupDn)))" -Properties objectSid -ErrorAction Stop |
        Where-Object { @('Abierta', 'Windows') -contains (Get-ForeignMemberKind $_) })
}

# Nombre de un miembro de un grupo. De una cuenta de otro bosque (por una confianza), Get-ADGroupMember solo da el SID, sin
# clase ni DN, y por LDAP su objeto se llama como el SID: se traduce, si su dominio contesta
function Get-MemberLabel {
    param([Parameter(Mandatory)]$Member)
    if ($Member.SamAccountName) { return "$($Member.SamAccountName)" }
    if ("$($Member.Name)" -match '^S-1-[\d-]+$') { return Get-GroupLabel "$($Member.Name)" }
    if (-not $Member.Name -and $Member.SID) { return Get-GroupLabel "$($Member.SID)" }
    return "$($Member.Name)"
}

# Usuarios con el perfil o la carpeta particular de Escritorio remoto en un servidor (\\$Names\...). AD los guarda en
# userParameters, con cada byte escrito como dos cifras hexadecimales: no se pueden buscar con un filtro LDAP
function Get-TerminalProfileUsers {
    param([Parameter(Mandatory)][string[]]$Names)
    $patterns = foreach ($name in $Names) {
        @("\\$name\".ToCharArray() | ForEach-Object {
            $upper = '{0:x2}' -f [int][char]::ToUpperInvariant($_); $lower = '{0:x2}' -f [int][char]::ToLowerInvariant($_)
            # En las propiedades en Unicode (CtxWFProfilePathW), cada letra lleva además un byte a cero
            "$(if ($upper -eq $lower) { $upper } else { "(?:$upper|$lower)" })(?:00)?"
        }) -join ''
    }
    $regex = New-Object System.Text.RegularExpressions.Regex -ArgumentList (@($patterns) -join '|'), ([System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
    @(Get-ADUser -LDAPFilter '(userParameters=*)' -Properties userParameters -ErrorAction Stop |
        Where-Object { $regex.IsMatch([Text.Encoding]::ASCII.GetString([Text.Encoding]::Unicode.GetBytes("$($_.userParameters)"))) })
}

# Texto preparado para ir dentro de un filtro LDAP (RFC 4515): un DN o un nombre con paréntesis, asterisco o barra lo rompería
function ConvertTo-LdapFilterText {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    return $Text -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29'
}

# Dominio (nombre DNS) al que pertenece un objeto, por su DN
function Get-DomainOfDn {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$DistinguishedName)
    return @(($DistinguishedName -split '(?<!\\),') | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.'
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
        $nested = @(Get-ADObject -LDAPFilter "(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-LdapFilterText $group.DistinguishedName))" -Properties $properties -ErrorAction Stop)
        $nested | ForEach-Object { $members.Add($_) }
        $groups += @($nested | Where-Object { $_.objectClass -eq 'group' })
    }
    foreach ($g in $groups) {
        foreach ($dn in @($g.member | Where-Object { $_ })) {
            # Por el dominio exacto: el DN de una cuenta de un dominio hijo también termina en el de este
            if ((Get-DomainOfDn $dn) -eq $domain.DNSRoot) {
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

# Clases de cuenta que pueden iniciar sesión y, por tanto, usar los privilegios de un grupo: además de los usuarios, las
# cuentas de servicio administradas (MSA y gMSA), los inetOrgPerson y los equipos
$script:AccountClasses = @('user', 'inetOrgPerson', 'computer', 'msDS-ManagedServiceAccount', 'msDS-GroupManagedServiceAccount', 'msDS-DelegatedManagedServiceAccount')

# Los grupos que no se pueden leer se añaden a -Failures: así quien llama sabe que el resultado está incompleto. También los
# que tienen miembros de otro dominio que no se han podido expandir.
# -Classes: clases de cuenta que interesan (por defecto, solo personas: usuarios e inetOrgPerson)
# -Server: DC de otro dominio, para sus grupos
# -Unchecked: recibe los nombres de los miembros de otro bosque, que aquí no se pueden comprobar
function Get-RecursiveUserDNs {
    param(
        [string[]]$GroupSids,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Failures,
        [string[]]$Classes = @('user', 'inetOrgPerson'),
        [string]$Server,
        [System.Collections.Generic.List[string]]$Unchecked
    )
    $set = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $srv = @{}; if ($Server) { $srv.Server = $Server }
    foreach ($groupSid in $GroupSids) {
        try {
            $members = try { Get-ADGroupMember -Identity $groupSid -Recursive -ErrorAction Stop @srv }
                       catch {
                           # La lectura por LDAP es para los grupos de este dominio
                           if ($Server) { throw }
                           Write-Log AVISO "Get-ADGroupMember ha fallado con el grupo '$(Get-GroupLabel $groupSid)' ($groupSid): $($_.Exception.Message). Se leen sus miembros por LDAP en este DC."
                           Get-GroupMembersLdap -Identity $groupSid -Recursive
                       }
            $members | Where-Object { $_.objectClass -in $Classes -and $_.DistinguishedName } | ForEach-Object { [void]$set.Add($_.distinguishedName) }
            # Las de otro bosque no se pueden comprobar aquí: quedan en el log y las lista la opción 4
            $external = @($members | Where-Object { $_ -and (Get-ForeignMemberKind $_) -eq 'Externa' } | ForEach-Object { Get-MemberLabel $_ })
            if ($external.Count -gt 0) { Write-Log INFO "Grupo '$(Get-GroupLabel $groupSid)': $($external.Count) miembro(s) de otro bosque o dominio de confianza, que no se comprueban aquí: $($external -join '; ')" }
            if ($null -ne $Unchecked) { foreach ($label in $external) { if (-not $Unchecked.Contains($label)) { $Unchecked.Add($label) } } }
            $foreign = @($members | Where-Object { $_.objectClass -eq 'otro dominio' -and $_.DistinguishedName -notmatch ',CN=ForeignSecurityPrincipals,' })
            if ($foreign.Count -gt 0) {
                $groupLabel = Get-GroupLabel $groupSid
                $Failures.Add("$groupLabel (sus miembros de otro dominio)")
                Write-Log AVISO "Grupo '$groupLabel': $($foreign.Count) miembros de otro dominio sin leer: $(@($foreign | ForEach-Object { $_.DistinguishedName }) -join '; ')"
            }
        }
        catch {
            $groupLabel = Get-GroupLabel $groupSid
            $Failures.Add($groupLabel)
            Write-Log AVISO "No se pudieron leer los miembros del grupo '$groupLabel' ($groupSid): $($_.Exception.Message)"
        }
    }
    return , $set
}

# Miembros de Enterprise Admins y Schema Admins del dominio raíz, para un dominio secundario: esos grupos no existen en él,
# pero sus usuarios pueden pertenecer a ellos y son tan privilegiados como los suyos. Conjunto vacío en el dominio raíz.
function Get-ForestAdminDNs {
    param([Parameter(Mandatory)]$Domain, [Parameter(Mandatory)]$Forest,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Failures)
    $empty = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    if ($Domain.DNSRoot -eq $Forest.RootDomain) { return , $empty }
    try {
        $rootServer = Get-ServerForDn -DistinguishedName "DC=$($Forest.RootDomain -replace '\.', ',DC=')" -LocalDomain $Domain.DNSRoot -Cache @{}
        if (-not $rootServer) { throw "ningún DC de $($Forest.RootDomain) responde" }
        $rootSid = (Get-ADDomain -Identity $Forest.RootDomain -Server $rootServer -ErrorAction Stop).DomainSID.Value
        return , (Get-RecursiveUserDNs -GroupSids @("$rootSid-519", "$rootSid-518") -Failures $Failures -Server $rootServer)
    }
    catch {
        $Failures.Add("Enterprise Admins y Schema Admins de $($Forest.RootDomain)")
        Write-Log AVISO "No se pudieron leer los administradores del dominio raíz: $($_.Exception.Message)"
        return , $empty
    }
}

# Si un grupo existe en el dominio: $true, $false o $null si no se ha podido leer. Un grupo que no existe (los que llegaron
# con versiones posteriores de Windows Server) no es lo mismo que uno que no se puede leer.
function Test-AdGroupExists {
    param([Parameter(Mandatory)][string]$Sid)
    try {
        $null = Get-ADGroup -Identity $Sid -ErrorAction Stop
        return $true
    }
    catch {
        if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') { return $false }
        Write-Log AVISO "No se pudo leer el grupo con SID ${Sid}: $($_.Exception.Message)"
        return $null
    }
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

# $true si un equipo es un DC de ese dominio del bosque: por su nombre o, si los equipos usan un sufijo DNS distinto del
# dominio, por su objeto en Sitios y servicios (réplica local)
function Test-DCOfDomain {
    param([string]$HostName, [string]$DomainName)
    if (-not $HostName -or -not $DomainName) { return $false }
    # El sufijo no basta si este DC también lo usa: los de los dos dominios se llaman igual
    if ((Get-HostDomain $HostName) -eq $DomainName -and (Get-HostDomain (Get-LocalFqdn)) -ne $DomainName) { return $true }
    try {
        $configNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
        $domainDn = "$((Get-ADObject -SearchBase "CN=Partitions,$configNC" -LDAPFilter "(&(objectClass=crossRef)(dnsRoot=$(ConvertTo-LdapFilterText $DomainName))(systemFlags:1.2.840.113556.1.4.803:=2))" -Properties nCName -ErrorAction Stop | Select-Object -First 1).nCName)"
        if (-not $domainDn) { return $false }
        foreach ($server in @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter "(&(objectClass=server)(dNSHostName=$(ConvertTo-LdapFilterText $HostName)))" -ErrorAction Stop)) {
            $settings = @(Get-ADObject -SearchBase $server.DistinguishedName -LDAPFilter '(objectClass=nTDSDSA)' -Properties 'msDS-HasDomainNCs' -ErrorAction Stop)
            if (@($settings | ForEach-Object { $_.'msDS-HasDomainNCs' }) -contains $domainDn) { return $true }
        }
    }
    catch { Write-Log INFO "No se pudo comprobar si '$HostName' es un DC de $($DomainName): $($_.Exception.Message)" }
    return $false
}

# Nombre de este equipo si es un DC; '' si no lo es. Las consultas de AD sin servidor usan el localizador de DCs, que
# falla ("Unable to find a default server") mientras este DC no se anuncia (SYSVOL sin publicar: recién promovido, FRS
# esperando a otro DC tras una restauración), aunque su ADWS responda; justo cuando más falta hace la opción 1 (12/12,
# laboratorio legado). En un DC que se anuncia, el localizador devuelve el propio DC: preguntarle a él da lo mismo.
function Get-LocalDcServer {
    if ($null -eq $script:LocalDcServer) {
        # Un fallo pasajero no se guarda: se vuelve a leer la próxima vez
        try {
            $isDc = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType -eq 2
            $script:LocalDcServer = if ($isDc) { Get-LocalFqdn } else { '' }
        }
        catch { $script:LocalDcServer = $null; return '' }
    }
    return $script:LocalDcServer
}

# Get-ADDomain sin -Identity, -Server ni -Current devuelve el dominio de la cuenta que ejecuta el script, no el de este
# equipo: con una cuenta de otro dominio del bosque (la del raíz en un DC del hijo), las opciones leerían el dominio de la
# cuenta. Esta función tapa al cmdlet en todo el script y en ese caso pide el del equipo; con cualquiera de esos tres
# parámetros hace lo mismo que el cmdlet. Con una cuenta del propio dominio, el resultado es el mismo (10/12).
# En un DC pregunta primero al propio DC y, si no responde, al localizador (Get-LocalDcServer, 12/12).
function Get-ADDomain {
    [CmdletBinding()]
    param([Parameter(Position = 0)][object]$Identity, [string]$Server, [object]$Current, [System.Management.Automation.PSCredential]$Credential, [object]$AuthType)
    $parameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $parameters[$key] = $PSBoundParameters[$key] }
    if (-not ($parameters.ContainsKey('Identity') -or $parameters.ContainsKey('Server') -or $parameters.ContainsKey('Current'))) {
        $localDc = Get-LocalDcServer
        if ($localDc) {
            $onLocal = $parameters.Clone(); $onLocal['Server'] = $localDc; $onLocal['ErrorAction'] = 'Stop'
            try { return ActiveDirectory\Get-ADDomain @onLocal } catch { }
        }
        $parameters['Current'] = 'LocalComputer'
    }
    ActiveDirectory\Get-ADDomain @parameters
}

# Get-ADForest: igual que Get-ADDomain, en un DC primero el propio DC (mismo bosque) y, si no responde, el localizador
function Get-ADForest {
    [CmdletBinding()]
    param([Parameter(Position = 0)][object]$Identity, [string]$Server, [object]$Current, [System.Management.Automation.PSCredential]$Credential, [object]$AuthType)
    $parameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $parameters[$key] = $PSBoundParameters[$key] }
    if (-not ($parameters.ContainsKey('Identity') -or $parameters.ContainsKey('Server') -or $parameters.ContainsKey('Current'))) {
        $localDc = Get-LocalDcServer
        if ($localDc) {
            $onLocal = $parameters.Clone(); $onLocal['Server'] = $localDc; $onLocal['ErrorAction'] = 'Stop'
            try { return ActiveDirectory\Get-ADForest @onLocal } catch { }
        }
    }
    ActiveDirectory\Get-ADForest @parameters
}

# Get-ADRootDSE: igual, en un DC primero el propio DC (su RootDSE, p. ej. isGlobalCatalogReady, es el que interesa)
# Sin -Server, el localizador de DCs falla en un DC que aún no se anuncia (SYSVOL sin publicar) o pregunta a otro: primero,
# al propio DC. Los que no tienen nombre DNS (alta o retirada a medias) se quitan de la lista: no se pueden consultar y
# casi todo lo que viene después usa el nombre. La opción 1 pide la lista con -Server, sin filtrar, y avisa de ellos.
function Get-ADDomainController {
    [CmdletBinding()]
    param([Parameter(Position = 0)][object]$Identity, [object]$Filter, [string]$Server, [switch]$Discover, [string]$DomainName, [string]$SiteName,
          [switch]$ForceDiscover, [object]$Service, [switch]$Writable, [System.Management.Automation.PSCredential]$Credential, [object]$AuthType)
    $parameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $parameters[$key] = $PSBoundParameters[$key] }
    if ($parameters.ContainsKey('Filter')) { $parameters['Filter'] = "$Filter" }
    $dcs = $null
    if (-not $Server -and -not $Discover) {
        $localDc = Get-LocalDcServer
        if ($localDc) {
            $onLocal = $parameters.Clone(); $onLocal['Server'] = $localDc; $onLocal['ErrorAction'] = 'Stop'
            try { $dcs = @(ActiveDirectory\Get-ADDomainController @onLocal) } catch { $dcs = $null }
        }
        if ($null -eq $dcs) { $dcs = @(ActiveDirectory\Get-ADDomainController @parameters) }
        $nameless = @($dcs | Where-Object { -not $_.HostName })
        if ($nameless.Count -gt 0) { Write-Log AVISO "DCs sin nombre DNS en AD, que no se consultan: $(@($nameless | ForEach-Object { "$($_.Name)" }) -join ', ') (la opción 1 lo muestra)." }
        $dcs = @($dcs | Where-Object { $_.HostName })
        # Un RODC preparado al que no se ha unido ningún servidor no es un equipo: consultarlo solo da esperas y avisos falsos
        if ($parameters.ContainsKey('Filter') -and @($dcs | Where-Object { $_.IsReadOnly }).Count -gt 0) {
            $unoccupied = Get-UnoccupiedRodcDns
            if ($unoccupied.Count -gt 0) { $dcs = @($dcs | Where-Object { -not $unoccupied.Contains("$($_.ComputerObjectDN)") }) }
        }
        return $dcs
    }
    ActiveDirectory\Get-ADDomainController @parameters
}

# Servidor por defecto de las demás consultas de AD (Get-ADObject, Get-ADUser...): el propio DC, por el mismo motivo. Solo
# si su ADWS responde; si no, el que dé el localizador, como siempre. Se revisa al arrancar y antes de cada tarea.
function Update-DefaultAdServer {
    $localDc = Get-LocalDcServer
    $names = 'Get-ADObject', 'Get-ADUser', 'Get-ADGroup', 'Get-ADComputer', 'Get-ADGroupMember', 'Get-ADReplicationSite', 'Get-ADReplicationSubnet'
    $defaults = @{}
    if ($localDc -and (Test-TcpPort -ComputerName $localDc -Port 9389)) { foreach ($name in $names) { $defaults["$($name):Server"] = $localDc } }
    $script:PSDefaultParameterValues = $defaults
}

function Get-ADRootDSE {
    [CmdletBinding()]
    param([string]$Server, [System.Management.Automation.PSCredential]$Credential, [object]$AuthType, [string[]]$Properties)
    $parameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $parameters[$key] = $PSBoundParameters[$key] }
    if (-not $parameters.ContainsKey('Server')) {
        $localDc = Get-LocalDcServer
        if ($localDc) {
            $onLocal = $parameters.Clone(); $onLocal['Server'] = $localDc; $onLocal['ErrorAction'] = 'Stop'
            try { return ActiveDirectory\Get-ADRootDSE @onLocal } catch { }
        }
    }
    ActiveDirectory\Get-ADRootDSE @parameters
}

# Parámetros para preguntar al propio DC en los cmdlets de AD que no tienen contenedor (vacío si no es un DC)
function Get-LocalDcParam {
    $localDc = Get-LocalDcServer
    if ($localDc) { return @{ Server = $localDc } }
    return @{}
}

# DN de las cuentas de RODC preparadas (instalación en dos fases) a las que todavía no se ha unido ningún servidor: están
# deshabilitadas y nunca han tenido contraseña (al unir el servidor, la promoción cambia las dos cosas). Uno que ha funcionado
# tiene además versión de Windows e inicio de sesión: se exige que falten. AzureADKerberos, el objeto de Microsoft Entra, no
# entra: no tiene objeto de servidor. Si no se puede leer, la lista sale vacía y todo se comprueba como un DC más.
function Get-UnoccupiedRodcDns {
    param([string]$Server)
    $dns = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $params = if ($Server) { @{ Server = $Server } } else { Get-LocalDcParam }
    try {
        $query = @{
            LDAPFilter = '(&(primaryGroupID=521)(pwdLastSet=0)(userAccountControl:1.2.840.113556.1.4.803:=2)(!(operatingSystem=*))(!(lastLogonTimestamp=*)))'
            Properties = 'OperatingSystem', 'LastLogonDate', 'serverReferenceBL'; ErrorAction = 'Stop'
        }
        # Al propio DC y, si no responde, al localizador (como la lista de DCs)
        $accounts = @(try { Get-ADComputer @query @params } catch { if (-not $Server -and $params.Count -gt 0) { Get-ADComputer @query } else { throw } })
        foreach ($account in $accounts) {
            if ($account.OperatingSystem -or $account.LastLogonDate -or "$($account.Name)" -eq 'AzureADKerberos') { continue }
            if (@($account.serverReferenceBL | Where-Object { $_ }).Count -gt 0) { [void]$dns.Add("$($account.DistinguishedName)") }
        }
    }
    catch { Write-Log INFO "No se pudieron buscar los RODC preparados y sin usar: $($_.Exception.Message)" }
    return , $dns
}
function Get-PreparedRodcText {
    param([Parameter(Mandatory)][string[]]$Names)
    if ($Names.Count -eq 1) { "$($Names[0]) es un RODC preparado al que todavía no se ha unido ningún servidor: no se comprueba. Si ya no se va a promover, borra su cuenta." }
    else { "$(Join-SpanishList $Names) son RODC preparados a los que todavía no se ha unido ningún servidor: no se comprueban. Si ya no se van a promover, borra sus cuentas." }
}

# Direcciones IP de un equipo (vacío si no se resuelve en 5 s). Se guardan un minuto (15 s si no se resuelve): cada DC se
# prueba en varios puertos seguidos y, con el primer servidor DNS caído, cada consulta tardaría segundos.
function Resolve-HostAddress {
    param([Parameter(Mandatory)][string]$ComputerName)
    $literal = $null
    if ([System.Net.IPAddress]::TryParse($ComputerName, [ref]$literal)) { return $literal }
    $key = $ComputerName.ToLowerInvariant()
    $saved = $script:HostAddresses[$key]
    if (-not $saved -or (Get-Date) -ge $saved.Expires) {
        $found = @()
        try {
            $lookup = [System.Net.Dns]::GetHostAddressesAsync($ComputerName)
            if ($lookup.Wait(5000)) { $found = @($lookup.Result) }
        }
        catch { }
        $saved = [PSCustomObject]@{ Addresses = $found; Expires = (Get-Date).AddSeconds($(if ($found.Count -gt 0) { 60 } else { 15 })) }
        $script:HostAddresses[$key] = $saved
    }
    return $saved.Addresses
}

# Comprueba si un equipo acepta conexiones en un puerto TCP. Con un DC apagado, los cmdlets de AD y DNS
# esperan 20-60 s antes de fallar; esta comprobación tarda unos 5 s como máximo, más la resolución del nombre.
# Prueba todas sus direcciones a la vez (una IPv6 o una segunda tarjeta inalcanzable no tapan a la buena) y repite una vez
# si no hay respuesta: con un solo intento, un enlace lento daba por caído a un DC vivo. Un rechazo es concluyente.
function Test-TcpPort {
    param([Parameter(Mandatory)][string]$ComputerName, [int]$Port = 9389, [int]$TimeoutMs = 2000)
    $open = $false
    # Windows tarda unos 2 s en dar por rechazado un puerto cerrado: con ese margen, el rechazo llega y no hace falta repetir
    $limitMs = $TimeoutMs + 500
    $addresses = @(Resolve-HostAddress -ComputerName $ComputerName)
    for ($attempt = 1; $attempt -le 2 -and -not $open -and $addresses.Count -gt 0; $attempt++) {
        $probes = @(foreach ($address in $addresses) {
            try {
                $client = New-Object System.Net.Sockets.TcpClient -ArgumentList $address.AddressFamily
                [PSCustomObject]@{ Address = $address; Client = $client; Task = $client.ConnectAsync($address, $Port) }
            }
            catch { }
        })
        try {
            $clock = [System.Diagnostics.Stopwatch]::StartNew()
            while ($true) {
                # Las pendientes, antes que las terminadas: una que conecta entre las dos líneas no debe quedar en tierra de nadie
                # (22/12, laboratorio antiguo: un DC en marcha salía como que no responde)
                $pending = @($probes | Where-Object { -not $_.Task.IsCompleted })
                if (@($probes | Where-Object { $_.Task.Status -eq 'RanToCompletion' }).Count -gt 0) { $open = $true; break }
                $left = $limitMs - [int]$clock.ElapsedMilliseconds
                if ($pending.Count -eq 0 -or $left -le 0) { break }
                [void][System.Threading.Tasks.Task]::WaitAny([System.Threading.Tasks.Task[]]@($pending | ForEach-Object { $_.Task }), $left)
            }
            # Solo se repite con las que no han contestado nada
            $addresses = @($probes | Where-Object {
                -not ($_.Task.IsFaulted -and $_.Task.Exception.GetBaseException() -is [System.Net.Sockets.SocketException] -and
                      $_.Task.Exception.GetBaseException().SocketErrorCode -eq 'ConnectionRefused')
            } | ForEach-Object { $_.Address })
        }
        finally {
            # Close y no Dispose: TcpClient.Dispose() no es público hasta .NET 4.6 (2012 R2 trae la 4.5.1)
            foreach ($probe in $probes) { $probe.Client.Close() }
        }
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
    $resolved = @(Resolve-HostAddress -ComputerName $ComputerName).Count -gt 0
    $reason = if ($resolved) { 'apagado, sin red o bloqueado por un cortafuegos' }
              else { 'su nombre no se resuelve en DNS desde este DC, así que puede estar encendido: revisa los reenviadores o la delegación DNS hacia su dominio (opción 5)' }
    if (-not $resolved) { Write-Log INFO "El nombre de '$ComputerName' no se resuelve en DNS desde este DC." }
    $script:SessionDownReasons[$ComputerName.ToLowerInvariant()] = $reason
    return $reason
}

# Si un DC tiene una versión de Windows sin el menú completo (anterior a Windows Server 2016). Sin nombre, este equipo. Los
# avisos que mandan a otra opción lo necesitan: en esos DCs solo están la 2 y las variables.
$script:LegacyDcs = @{}
function Test-LegacyDc {
    param([string]$HostName)
    if (-not $HostName) { $build = (Get-OsInfo).Build; return ($build -gt 0 -and $build -lt $script:FirstFullBuild) }
    $key = "$HostName".TrimEnd('.').ToLowerInvariant()
    if (-not $script:LegacyDcs.ContainsKey($key)) {
        $build = 0
        try {
            $dcParam = Get-LocalDcParam
            # Por su cuenta de equipo: vale también para un DC que no responde
            $account = @(Get-ADComputer -LDAPFilter "(dNSHostName=$(ConvertTo-LdapFilterText $key))" -Properties OperatingSystemVersion @dcParam -ErrorAction Stop) | Select-Object -First 1
            if ("$($account.OperatingSystemVersion)" -match '\((\d+)\)') { $build = [int]$Matches[1] }
        }
        catch { Write-Log INFO "No se pudo leer la versión de Windows de '$HostName': $($_.Exception.Message)"; return $false }
        $script:LegacyDcs[$key] = $build -gt 0 -and $build -lt $script:FirstFullBuild
    }
    return $script:LegacyDcs[$key]
}

# Cómo corregir la hora de un DC: la opción 6 o, en una versión de Windows sin ella, el comando. Con -External, el NTP
# externo (emulador PDC del dominio raíz); sin él, la jerarquía del dominio.
function Get-TimeFixText {
    param([string]$HostName, [switch]$External)
    if (-not (Test-LegacyDc $HostName)) { if ($HostName) { return 'opción 6 allí' } else { return 'opción 6 del menú' } }
    if ($External) { return 'w32tm /config /manualpeerlist:"servidor1,0x8 servidor2,0x8" /syncfromflags:manual /reliable:yes /update' }
    return 'w32tm /config /syncfromflags:domhier /reliable:no /update'
}

# Opción que ejecuta las validaciones de salud: la 1 o, en una versión de Windows sin ella, la 2 (las hace antes de crear la
# cuenta)
function Get-HealthOptionText {
    param([string]$HostName)
    if (Test-LegacyDc $HostName) { return 'la opción 2 (hace las mismas validaciones)' }
    return 'la opción 1'
}

# Un desfase horario en segundos: '0,012 s', '3,5 s' o '900 s'
function Format-TimeOffset {
    param([Parameter(Mandatory)][double]$Seconds)
    $size = [Math]::Abs($Seconds)
    return "$($Seconds.ToString($(if ($size -ge 60) { '0' } elseif ($size -ge 1) { '0.0' } else { '0.000' }))) s"
}

# Estado de un servicio de Windows, en español
function Get-ServiceStateName {
    param([string]$State)
    switch -Regex ($State) {
        '^Running$' { return 'en marcha' }
        '^Stopped$' { return 'parado' }
        '^Start ?Pending$' { return 'arrancando' }
        '^Stop ?Pending$' { return 'parándose' }
        '^Paused$' { return 'en pausa' }
        default { return $State }
    }
}

# Actualizaciones dinámicas de una zona DNS, en español
function Get-DynamicUpdateName {
    param([string]$Value)
    switch ($Value) {
        'Secure' { return 'solo segura' }
        'NonsecureAndSecure' { return 'segura y no segura' }
        'None' { return 'no' }
        default { return $Value }
    }
}

# Carpeta de este DC que está detrás de un recurso compartido suyo (SYSVOL, NETLOGON)
function Get-LocalSharePath {
    param([Parameter(Mandatory)][string]$Name)
    try { return (Get-SmbShare -Name $Name -ErrorAction Stop).Path }
    catch {
        if ("$($_.CategoryInfo.Category)" -eq 'ObjectNotFound') { throw "este DC no comparte ahora la carpeta $Name" }
        throw
    }
}

# Un intervalo en días ('7 días') o, si no son días enteros, en horas
function Format-Interval {
    param([Parameter(Mandatory)][TimeSpan]$Span)
    if ($Span.TotalDays -ge 1 -and $Span.TotalDays -eq [Math]::Floor($Span.TotalDays)) { return "$([int]$Span.TotalDays) $(if ($Span.TotalDays -eq 1) { 'día' } else { 'días' })" }
    return "$([Math]::Round($Span.TotalHours, 1)) h"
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
    if ($Span.TotalMinutes -lt 1) { return 'menos de 1 min' }
    return '{0} min' -f [int]$Span.TotalMinutes
}

# '1 vez' o 'N veces'
function Format-Times {
    param([int]$Count)
    if ($Count -eq 1) { return '1 vez' }
    return "$Count veces"
}

# Vida útil de los objetos eliminados del bosque, en días. Un DC que pasa más tiempo sin replicar
# no debe volver a conectarse: reintroduciría objetos ya eliminados (objetos persistentes).
# $null si no se ha podido leer: con un valor supuesto, un DC o una copia de seguridad válidos parecerían caducados.
function Get-TombstoneLifetime {
    try {
        $configNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
        $dcParam = Get-LocalDcParam
        $value = (Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$configNC" -Properties tombstoneLifetime @dcParam -ErrorAction Stop).tombstoneLifetime
        if ($value) { return [int]$value }
    }
    catch {
        Write-Log AVISO "No se pudo leer tombstoneLifetime: $($_.Exception.Message)"
        return $null
    }
    # Sin valor definido, AD aplica 60 días (los bosques creados desde Windows Server 2003 SP1 lo fijan en 180)
    return 60
}

# Fuente horaria de este equipo (w32tm /query /source). Si w32tm falla (p. ej., con el servicio de hora parado), su
# salida es un texto de error y el código de salida no es 0: entonces Source queda vacío y el texto va en Error,
# para no tomar el error por el nombre de la fuente.
# La salida se guarda entera antes de tomar la primera línea: 'exe | Select-Object -First 1' corta la tubería y, según lo
# que tarde el programa en terminar, PowerShell 5.1 deja -1 como código aunque haya ido bien (21/12: hasta 10 de 12
# lecturas dadas por fallidas en la consola de un DC; en una sesión remota no ocurre).
function Get-TimeSource {
    $output = @(& w32tm /query /source 2>&1)
    $code = $LASTEXITCODE
    $text = "$(@($output | Where-Object { "$_" -match '\S' }) | Select-Object -First 1)".Trim()
    if ($code -eq 0 -and $text) { return [PSCustomObject]@{ Source = $text; Error = $null } }
    if ($code -eq 0) { $text = 'w32tm no ha devuelto ninguna fuente' }
    Write-Log AVISO "w32tm /query /source ha fallado (código $code): $text"
    return [PSCustomObject]@{ Source = ''; Error = $(if ($text) { $text } else { "código $code" }) }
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

# Desfase horario contra un servidor con w32tm /stripchart /dataonly (salida independiente del idioma). NTP va por UDP: si
# se pierde la primera muestra, se piden dos más antes de darlo por no medido.
function Get-NtpOffset {
    param([Parameter(Mandatory)][string]$Computer)
    $offset = $null
    foreach ($samples in 1, 2) {
        $output = @(& w32tm /stripchart "/computer:$Computer" "/samples:$samples" /period:1 /dataonly 2>&1)
        Write-Log INFO "Ejecutado: w32tm /stripchart /computer:$Computer /samples:$samples /period:1 /dataonly"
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
        if ($null -ne $offset) { break }
    }
    $lastLine = [string]($output | Select-Object -Last 1)
    Write-Log INFO "Desfase NTP contra '$Computer': $(if ($null -eq $offset) { "no medido ($lastLine)" } else { "$offset s" })"
    return [PSCustomObject]@{
        Offset = $offset
        # El desfase para mostrarlo: w32tm da siete decimales
        Text   = $(if ($null -ne $offset) { Format-TimeOffset $offset })
        # Por qué no se ha podido medir. 0x800705B4: se ha agotado el tiempo de espera ("09:23:34, error: 0x800705B4")
        # 0x80072AF9: ese nombre no existe
        Reason = $(if ($null -ne $offset) { '' } elseif ($lastLine -match '0x800705B4') { 'no contesta por NTP, UDP 123' } elseif ($lastLine -match '0x80072AF9') { 'su nombre no se resuelve en el DNS' } elseif ($lastLine -match '^\s*\d{1,2}:\d\d:\d\d,\s*(.+)$') { $Matches[1] } elseif ("$lastLine".Trim()) { "$lastLine".Trim() } else { 'w32tm no ha dado ningún resultado' })
    }
}

# Por qué un equipo del bosque no sirve de referencia al emulador PDC del dominio raíz: los demás DCs del bosque y los
# miembros toman la hora de este dominio, así que se seguirían el uno al otro. '' si no es ninguno de ellos (un NTP propio
# con nombre en esta zona, p. ej.)
function Get-CircularTimeReason {
    param([Parameter(Mandatory)][string]$HostName)
    try {
        $dcParam = Get-LocalDcParam
        # Puesto por su IP o por su nombre corto: se busca a qué DC del dominio corresponde
        $peerDc = Get-ADDomainController -Filter * @dcParam -ErrorAction Stop | Where-Object { $_.HostName -and @("$($_.Name)", "$($_.IPv4Address)", "$($_.IPv6Address)") -contains $HostName } | Select-Object -First 1
        if ($peerDc) { $HostName = "$($peerDc.HostName)" }
        $nameFilter = "(dNSHostName=$(ConvertTo-LdapFilterText $HostName))"
        $configNC = (Get-ADRootDSE @dcParam -ErrorAction Stop).configurationNamingContext
        foreach ($server in @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter "(&(objectClass=server)$nameFilter)" @dcParam -ErrorAction Stop)) {
            if (@(Get-ADObject -SearchBase $server.DistinguishedName -LDAPFilter '(objectClass=nTDSDSA)' @dcParam -ErrorAction Stop).Count -gt 0) { return 'un DC del bosque, que toma la hora de este dominio' }
        }
        $account = @(Get-ADComputer -LDAPFilter $nameFilter -Properties OperatingSystem @dcParam -ErrorAction Stop) | Select-Object -First 1
        if ($account -and "$($account.OperatingSystem)" -like 'Windows*') { return 'un miembro de este dominio que no es DC y que, salvo que tenga su propio NTP, toma la hora de él' }
        # Un miembro de otro dominio del bosque: su cuenta no está en este DC
        $suffix = ($HostName -split '\.', 2)[1]
        if (-not $account -and $suffix -and $suffix -ne (Get-ADDomain @dcParam -ErrorAction Stop).DNSRoot -and @((Get-ADForest @dcParam -ErrorAction Stop).Domains) -contains $suffix -and (Test-TcpPort -ComputerName $suffix -Port 9389)) {
            $account = @(Get-ADComputer -LDAPFilter $nameFilter -Properties OperatingSystem -Server $suffix -ErrorAction Stop) | Select-Object -First 1
            if ($account -and "$($account.OperatingSystem)" -like 'Windows*') { return "un miembro del dominio $suffix que no es DC y que, salvo que tenga su propio NTP, toma la hora de este dominio" }
        }
    }
    catch { Write-Log INFO "No se pudo comprobar qué es '$HostName', la fuente horaria: $($_.Exception.Message)" }
    return ''
}

# Un DC sin orígenes de replicación. Recién promovido, recién arrancado o recién retirado el DC del que replicaba, AD le crea
# sus conexiones en unos 15 minutos: hasta una hora es un aviso y, después, una avería. Devuelve Level y Text.
function Get-NoSourceReport {
    param([Parameter(Mandatory)][string]$ComputerName, [string]$LocalFqdn, [string]$NtdsDn, $RetiredSources, [switch]$OwnPartition)
    $what = if ($OwnPartition) { "'$ComputerName' no tiene orígenes de replicación para la partición de su dominio: no recibe los cambios de usuarios, equipos ni contraseñas" }
            else { "'$ComputerName' no tiene orígenes de replicación: no recibe cambios de ningún otro DC" }
    $limit = (Get-Date).AddHours(-1)
    $promoted = if ($NtdsDn) { try { (Get-ADObject -Identity $NtdsDn -Properties whenCreated -ErrorAction Stop).whenCreated } catch { Write-Log INFO "No se pudo leer cuándo se promovió '$ComputerName': $($_.Exception.Message)"; $null } }
    $boot = Get-BootTime -ComputerName $ComputerName -LocalFqdn $LocalFqdn
    $lastRetired = @($RetiredSources | ForEach-Object { $_.LastReplicationSuccess } | Where-Object { $_ } | Sort-Object -Descending) | Select-Object -First 1
    $recent = if ($promoted -and $promoted -gt $limit) { "se promovió hace $(Format-Age ((Get-Date) - $promoted))" }
              elseif ($boot -and $boot -gt $limit) { "arrancó hace $(Format-Age ((Get-Date) - $boot))" }
              elseif ($lastRetired -and $lastRetired -gt $limit) { 'el DC del que replicaba se acaba de retirar' }
    if ($recent) {
        return [PSCustomObject]@{ Level = 'AVISO'; Text = "$what. Es normal por ahora ($recent): AD crea sus conexiones en unos 15 minutos (repadmin /kcc $ComputerName las pide ya). Repite $(Get-HealthOptionText) dentro de un rato." }
    }
    $fix = "Pide las conexiones con repadmin /kcc $ComputerName y, si sigue igual, revisa los sitios y sus vínculos en Sitios y servicios de AD."
    if (-not $boot) { return [PSCustomObject]@{ Level = 'AVISO'; Text = "$what. No se ha podido leer cuándo arrancó: si lleva encendido más de una hora, es una avería. $fix" } }
    return [PSCustomObject]@{ Level = 'FALLO'; Text = "$what, y arrancó hace $(Format-Age ((Get-Date) - $boot)): AD ya debería haber creado sus conexiones. $fix" }
}

# Replicación entrante de un DC: una entrada por partición y origen, con las propiedades de Get-ADReplicationPartnerMetadata.
# Ese cmdlet no siempre devuelve las particiones DNS (DomainDnsZones y ForestDnsZones), aunque repadmin las muestre: las que faltan
# se leen del atributo msDS-NCReplInboundNeighbors de cada una, en el propio DC (22/12, laboratorio legado)
function Get-InboundReplication {
    param([Parameter(Mandatory)][string]$ComputerName, [string]$Partition)
    # -EnumerationServer: sin él, el cmdlet busca un servidor con el localizador de DCs y falla si ningún DC se anuncia
    # (SYSVOL sin publicar), aunque el destino responda (12/12, laboratorio legado)
    $items = @(Get-ADReplicationPartnerMetadata -Target $ComputerName -EnumerationServer $ComputerName -Partition $(if ($Partition) { $Partition } else { '*' }) -ErrorAction Stop)
    $script:UnreadPartitions = @()   # las que no se han podido leer en esta llamada: no es lo mismo que no tener orígenes
    $contexts = @(if ($Partition) { $Partition } else { (Get-ADRootDSE -Server $ComputerName -ErrorAction Stop).namingContexts })
    foreach ($context in @($contexts | Where-Object { $_ -and @($items | ForEach-Object { "$($_.Partition)" }) -notcontains $_ })) {
        try {
            $head = Get-ADObject -Server $ComputerName -SearchBase $context -SearchScope Base -LDAPFilter '(objectClass=*)' -Properties 'msDS-NCReplInboundNeighbors' -ErrorAction Stop
            foreach ($value in @($head.'msDS-NCReplInboundNeighbors' | Where-Object { $_ })) {
                $neighbor = ([xml]("$value".Trim([char]0, ' ', "`r", "`n"))).DS_REPL_NEIGHBOR
                $when = $null
                # 1601: nunca
                if ("$($neighbor.ftimeLastSyncSuccess)" -match '^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z?$' -and "$($neighbor.ftimeLastSyncSuccess)" -notlike '1601*') {
                    $when = [datetime]::ParseExact($Matches[1], 'yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
                }
                # Los códigos del tipo 0x8009xxxx pueden venir sin signo: 2148074274 es -2146893022
                $code = [int64]$neighbor.dwLastSyncResult
                if ($code -gt [int]::MaxValue) { $code -= 4294967296 }
                $items += [PSCustomObject]@{
                    Partition = "$($neighbor.pszNamingContext)"; Partner = "$($neighbor.pszSourceDsaDN)"; LastReplicationSuccess = $when
                    LastReplicationResult = [int]$code; ConsecutiveReplicationFailures = [int64]$neighbor.cNumConsecutiveSyncFailures
                }
            }
        }
        catch {
            $script:UnreadPartitions += "$context"
            Write-Host "  INFO: no se pudo leer la replicación de $context en ${ComputerName}: $($_.Exception.Message)" -ForegroundColor DarkGray
            Write-Log INFO "No se pudo leer la replicación de $context en ${ComputerName}: $($_.Exception.Message)"
        }
    }
    return $items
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
        return Get-InboundReplication -ComputerName $Destination -Partition $Metadata.Partition |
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
# Muestra la contraseña que acaba de generar Get-NewUserPassword ($plain, de quien la llama)
function Show-GeneratedPassword { $Host.UI.WriteLine($plain) }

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
    # Lo escrito puede ser la propia contraseña, pegada antes de tiempo: no se registra
    Write-Log INFO "Contraseña del nuevo usuario: opción seleccionada: $(if ($opt -in '1', '2') { $opt } else { 'no válida' })."

    switch ($opt) {
        '1' {
            $plain  = New-StrongPassword -Length 24
            # Sin pasarla como parámetro a ningún cmdlet (tampoco a Write-Host): con el registro de módulos activado por directiva,
            # PowerShell anota los parámetros en el registro de eventos
            $secure = New-Object System.Security.SecureString
            foreach ($char in $plain.ToCharArray()) { $secure.AppendChar($char) }
            Write-Log ACCION "Contraseña aleatoria de 24 caracteres generada y mostrada en pantalla (su valor no se registra)."
            Write-Host ""
            Write-Host "Contraseña generada (guárdala ahora, no volverá a mostrarse):" -ForegroundColor Yellow
            Show-GeneratedPassword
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
            Write-Log AVISO "Contraseña del nuevo usuario: opción no válida."
            return Get-NewUserPassword
        }
    }
}

# ============================================================
# Claves AES de las cuentas (inicio de sesión en DCs actualizados)
# ============================================================
# Las actualizaciones de Windows desde julio de 2026 (KB5073381, CVE-2026-20833) traen un modo de cumplimiento en el que el
# KDC no acepta RC4 para las cuentas sin msDS-SupportedEncryptionTypes. En el laboratorio, un 2025 con ese modo forzado
# rechazó una cuenta sin AES (13/11), y un 2016 con la acumulativa de 12/2026 la aceptó (12/12): los textos dicen "puede
# rechazar" en 2025 o con el modo de cumplimiento, a petición del usuario (12/12). Una cuenta solo tiene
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
#  - krbtgt tiene su propia regla. Con el nivel funcional anterior a 2008 el KDC cifra los TGT con RC4 aunque krbtgt tenga
#    claves AES -> 'No' (hay que subir el nivel; al subirlo de 2003 a 2008, Windows la restablece sola). Contraseña
#    anterior al último cambio de nivel -> 'Doubt' (caso real del 10/12/2026: nivel 2016, krbtgt de 2018, deducción "sí"
#    y evento 42 del KDC), salvo que el dominio se creara ya con su nivel actual. Comprobado en el laboratorio legado (12/12).
#  - Lo que ve el KDC manda sobre la deducción (Update-AesStateFromKdc), si es posterior al último cambio de contraseña:
#    para krbtgt, el cifrado del TGT de los eventos 4768 (en todos los DCs 2008 o posteriores); las claves disponibles de
#    los 4768 (desde las actualizaciones de 2025) y el evento 42 del KDC ("carece de claves seguras para la cuenta").
#    Solo se leen los registros de los DCs: no hacen falta permisos de replicación.
$script:AesKrbtgtManualUrl = 'https://learn.microsoft.com/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password'
$script:AesRc4Url = 'https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos'
# Reinicializar SYSVOL con FRS (BurFlags D4/D2, KB290762): opción 1 con SysvolReady=0 en un dominio con FRS
$script:FrsBurFlagsUrl = 'https://learn.microsoft.com/troubleshoot/windows-server/networking/use-burflags-to-reinitialize-frs'
# Sincronización autoritativa y no autoritativa de SYSVOL con DFSR (KB2218556, el equivalente de D4/D2 en FRS)
$script:DfsrAuthoritativeUrl = 'https://support.microsoft.com/kb/2218556'
#  - Cuentas migradas desde otro dominio (tienen sIDHistory): si la herramienta de migración (ADMT) copió también la
#    contraseña, llega como hash y el DC no genera claves AES, aunque la fecha de la contraseña sea reciente. No se
#    puede distinguir de un cambio normal: si la contraseña es de los $script:AesMigrationDays días siguientes a la
#    creación de la cuenta en este dominio, queda como 'Doubt'. Una contraseña posterior se da por cambiada por el
#    usuario. No se detecta una copia de contraseñas hecha más tarde.
$script:AesMigrationDays = 30
$script:AesBaselines = @{}
$script:AesDsaLevels = @{}
# Cuentas (SID) cuyas claves se han regenerado en esta sesión con la opción 100: ya las tienen, diga lo que diga la deducción
$script:AesRegenerated = @{}
# Estado de la cuenta que ejecuta el script y de krbtgt (cabecera del menú); se lee al arrancar
$script:AesStatus = $null

# Fechas de referencia de un dominio para las claves AES:
#  Date: llegada del primer DC Windows Server 2008 o posterior (creación del grupo RID 521); $null si nunca ha tenido uno.
#  Cutoff: último cambio del nivel funcional del dominio, si es 2008 o superior; $null si es anterior o no se pudo leer.
#  Level: nivel funcional actual del dominio (-1 si no se pudo leer).
#  LevelSinceCreation: el nivel no ha cambiado desde que se creó el dominio (su último cambio es de las horas de la
#  creación y, si se puede leer, su versión en los metadatos de replicación es 1): todas las contraseñas de krbtgt son
#  de ese nivel. La versión sola no basta: en un dominio creado con el nivel 2000 y subido una sola vez también es 1.
# Known = $false si no se pudo leer Date. Una lectura incompleta no se guarda: se vuelve a intentar.
function Get-AesKeyBaseline {
    param([Parameter(Mandatory)][string]$DomainSid, [string]$Server)
    if ($script:AesBaselines.ContainsKey($DomainSid)) { return $script:AesBaselines[$DomainSid] }
    $baseline = [PSCustomObject]@{ Known = $true; Date = $null; Cutoff = $null; Level = -1; LevelSinceCreation = $false }
    $srv = @{ ErrorAction = 'Stop' }
    if ($Server) { $srv.Server = $Server }
    $complete = $true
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
        $domainObject = Get-ADObject -Identity $domainDn -Properties 'msDS-Behavior-Version', whenCreated @srv
        $baseline.Level = [int]$domainObject.'msDS-Behavior-Version'
        if ($baseline.Level -ge 3) {
            # -Server es obligatorio en este cmdlet: sin él, PowerShell lo preguntaría en mitad de la ejecución
            if (-not $Server) { throw 'no se sabe en qué DC leer los metadatos de replicación' }
            $levelMeta = Get-ADReplicationAttributeMetadata -Object $domainDn -Properties 'msDS-Behavior-Version' @srv |
                Where-Object { $_.AttributeName -eq 'msDS-Behavior-Version' } | Select-Object -First 1
            $baseline.Cutoff = $levelMeta.LastOriginatingChangeTime
            # Sin cambios desde la creación: la promoción del primer DC fija el nivel unos minutos después de crear el dominio, y
            # la versión de sus metadatos es 1 (cada subida de nivel la aumenta: comprobado el 12/12 en el laboratorio legado)
            $firstVersion = -not ("$($levelMeta.Version)" -match '^\d+$') -or [int]$levelMeta.Version -le 1
            $baseline.LevelSinceCreation = [bool]($firstVersion -and $baseline.Cutoff -and $domainObject.whenCreated -and $baseline.Cutoff -le $domainObject.whenCreated.AddHours(2))
            if (-not $baseline.Cutoff) { $complete = $false }
        }
    }
    catch {
        $complete = $false
        Write-Log INFO "No se pudo leer el nivel funcional del dominio $DomainSid ni cuándo cambió: $($_.Exception.Message)"
    }
    Write-Log INFO ("Claves AES, fechas de referencia del dominio {0}: primer DC 2008 o posterior = {1} | nivel funcional {2}, último cambio = {3}{4}" -f
        $DomainSid, $(if ($baseline.Date) { $baseline.Date.ToString('dd/MM/yyyy HH:mm') } else { 'nunca' }), $baseline.Level, $(if ($baseline.Cutoff) { $baseline.Cutoff.ToString('dd/MM/yyyy HH:mm') } else { '-' }),
        $(if ($baseline.LevelSinceCreation) { ' (sin cambios desde la creación del dominio)' }))
    if ($complete) { $script:AesBaselines[$DomainSid] = $baseline }
    return $baseline
}

# Nivel de un DC (msDS-Behavior-Version de su NTDS Settings) y desde cuándo lo tiene (cambia al promoverlo y al
# actualizarlo de versión). Se guarda por sesión: varias cuentas suelen apuntar al mismo DC. Una lectura incompleta solo
# vale un minuto (LevelSince = $null): lo justo para no repetirla con cada cuenta.
function Get-AesDsaInfo {
    param([Parameter(Mandatory)][string]$DsaDn, [string]$Server)
    if ($script:AesDsaLevels.ContainsKey($DsaDn)) {
        $cached = $script:AesDsaLevels[$DsaDn]
        if ($cached.LevelSince -or ((Get-Date) - $cached.Read).TotalSeconds -lt 60) { return $cached }
    }
    $srv = @{ ErrorAction = 'Stop' }
    if ($Server) { $srv.Server = $Server }
    $info = [PSCustomObject]@{
        Name       = (($DsaDn -split '(?<!\\),')[1]) -replace '^CN=', ''
        Level      = [int](Get-ADObject -Identity $DsaDn -Properties 'msDS-Behavior-Version' @srv).'msDS-Behavior-Version'
        LevelSince = $null
        Read       = Get-Date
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
# Short: resultado con el motivo resumido (la cabecera solo muestra el resultado y la opción); Reason: explicación.
# Rc4Only: configurada (msDS-SupportedEncryptionTypes) para usar solo RC4 o DES, sin los bits de AES (0x8 y 0x10).
# Source: 'Deducción' o 'KDC' (Update-AesStateFromKdc). NeedsLevel: krbtgt sin claves por el nivel funcional (hay que
# subirlo antes de restablecerla).
# Las cuentas que tienen que cambiar la contraseña en el próximo inicio de sesión no tienen fecha (pwdLastSet = 0): se lee
# en los metadatos de replicación cuándo se puso la que tienen (con -CheckOrigin).
function Get-AccountAesKeyState {
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)]$Baseline, [string]$Server, [switch]$CheckOrigin, [switch]$IsKrbtgt)
    $setOn = $Account.PasswordLastSet
    $createdWithLevel = [bool](-not $setOn -and $Baseline.Cutoff -and $Account.whenCreated -and $Account.whenCreated -ge $Baseline.Cutoff)
    if (-not $setOn -and -not $createdWithLevel -and $CheckOrigin) {
        try {
            if (-not $Server) { throw 'no se sabe en qué DC leer los metadatos de replicación' }
            $setOn = (Get-ADReplicationAttributeMetadata -Object $Account.DistinguishedName -Properties unicodePwd -Server $Server -ErrorAction Stop |
                Where-Object { $_.AttributeName -eq 'unicodePwd' } | Select-Object -First 1).LastOriginatingChangeTime
        }
        catch { Write-Log INFO "No se pudo leer cuándo se puso la contraseña de '$($Account.SamAccountName)': $($_.Exception.Message)" }
    }
    $types = $Account.'msDS-SupportedEncryptionTypes'
    $state = [PSCustomObject]@{
        Name              = $Account.SamAccountName
        DistinguishedName = $Account.DistinguishedName
        PasswordLastSet   = $setOn
        DateText          = $null
        State             = 'Yes'
        Short             = 'sí'
        Reason            = $null
        Rc4Only           = ($null -ne $types -and [int]$types -ne 0 -and ([int]$types -band 0x18) -eq 0)
        Source            = 'Deducción'
        NeedsLevel        = $false
    }
    # Si la contraseña y la fecha con la que se compara son del mismo día, las dos con su hora
    $sameDay = $setOn -and @($Baseline.Date, $Baseline.Cutoff | Where-Object { $_ -and $_.Date -eq $setOn.Date }).Count -gt 0
    $dateFormat = if ($sameDay) { 'dd/MM/yyyy HH:mm' } else { 'dd/MM/yyyy' }
    $setDate = if ($setOn) { $setOn.ToString($dateFormat) }
    $state.DateText = $setDate
    if (-not $Baseline.Known) {
        $state.State = 'Unknown'; $state.Short = 'sin comprobar'
        $state.Reason = 'no se pudo leer cuándo llegó al dominio el primer DC Windows Server 2008 o posterior'
    }
    elseif ($createdWithLevel) {
        # Creada cuando el nivel funcional ya era 2008 o superior: su contraseña, sea de cuando sea, también es de entonces
    }
    elseif (-not $setOn) {
        $state.State = 'Unknown'; $state.Short = 'sin comprobar'
        $state.Reason = 'no se sabe de cuándo es su contraseña (tiene que cambiarla en el próximo inicio de sesión)'
    }
    elseif ($Baseline.Cutoff -and $setOn -ge $Baseline.Cutoff) {
        # Cambiada cuando el nivel funcional ya era 2008 o superior: no quedaba ningún DC anterior a 2008. Va antes que la
        # fecha del grupo 521: en un dominio creado ya con ese nivel, krbtgt puede tener una contraseña unos segundos
        # anterior a la creación de ese grupo, y no por eso le faltan las claves AES.
    }
    elseif ($IsKrbtgt) {
        # Comprobado en el laboratorio legado (12/12): un DC 2008 o posterior da claves AES a krbtgt también con el nivel
        # 2003, pero con ese nivel el KDC no las usa (TGT con RC4); al subirlo de 2003 a 2008, Windows restablece krbtgt sola
        # y los TGT pasan a AES; subirlo después (2008 R2...) ya no la restablece. Caso real del 10/12 sin explicar (nivel
        # 2016, krbtgt de 2018 y evento 42): con una contraseña anterior al último cambio de nivel, se trata como dudosa.
        # Lo que ve el KDC (cifrado del TGT, claves del 4768 y evento 42) manda sobre esto.
        $levelRule = 'con un nivel funcional anterior a 2008 el KDC no usa claves AES para krbtgt, y una contraseña de krbtgt anterior al cambio de nivel puede no tenerlas'
        if ($Baseline.Level -lt 0) {
            $state.State = 'Doubt'; $state.Short = 'dudoso (nivel funcional sin leer)'
            $state.Reason = "contraseña del $setDate; no se pudo leer el nivel funcional del dominio, y $levelRule"
        }
        elseif ($Baseline.Level -lt 3) {
            $state.State = 'No'; $state.Short = 'NO (nivel funcional anterior a 2008)'; $state.NeedsLevel = $true
            $state.Reason = 'el nivel funcional del dominio es anterior a Windows Server 2008: con él, el KDC cifra los tickets de inicio de sesión con RC4 aunque krbtgt tenga claves AES'
        }
        elseif ($Baseline.Cutoff -and $setOn -ge $Baseline.Cutoff.AddMinutes(-2)) {
            # Restablecida por Windows al subir el nivel de 2003 a 2008 (en el mismo segundo que el cambio de nivel)
        }
        elseif ($Baseline.LevelSinceCreation) {
            # Dominio creado ya con su nivel actual (2008 o superior): todas sus contraseñas se pusieron con ese nivel
        }
        elseif (-not $Baseline.Date -or $setOn -lt $Baseline.Date.AddHours(-2)) {
            # Con un margen de 2 horas: en un dominio nuevo, krbtgt puede ser unos segundos anterior al grupo que da la fecha
            $state.State = 'No'; $state.Short = "NO (contraseña del $setDate)"
            $state.Reason = "contraseña del $setDate, anterior al primer DC Windows Server 2008 o posterior del dominio$(if ($Baseline.Date) { " ($($Baseline.Date.ToString($dateFormat)))" })"
        }
        elseif (-not $Baseline.Cutoff) {
            $state.State = 'Doubt'; $state.Short = 'dudoso (cambio de nivel sin leer)'
            $state.Reason = "contraseña del $setDate; no se pudo leer cuándo cambió el nivel funcional del dominio, y $levelRule"
        }
        else {
            $state.State = 'Doubt'; $state.Short = 'dudoso (anterior al último cambio de nivel)'
            $state.Reason = "contraseña del $setDate, anterior al último cambio del nivel funcional del dominio ($($Baseline.Cutoff.ToString($dateFormat))): $levelRule, y no se sabe qué nivel había entonces"
        }
    }
    elseif (-not $Baseline.Date) {
        $state.State = 'No'; $state.Short = "NO (contraseña del $setDate)"
        $state.Reason = "contraseña del $setDate, y el dominio nunca ha tenido un DC Windows Server 2008 o posterior"
    }
    elseif ($setOn -lt $Baseline.Date) {
        $state.State = 'No'; $state.Short = "NO (contraseña del $setDate)"
        $state.Reason = "contraseña del $setDate, anterior al primer DC Windows Server 2008 o posterior del dominio ($($Baseline.Date.ToString($dateFormat)))"
    }
    elseif ($CheckOrigin) {
        $coexistence = 'cuando aún podía haber DCs anteriores a Windows Server 2008'
        try {
            if (-not $Server) { throw 'no se sabe en qué DC leer los metadatos de replicación' }
            $meta = Get-ADReplicationAttributeMetadata -Object $Account.DistinguishedName -Properties unicodePwd -Server $Server -ErrorAction Stop |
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
                elseif (-not $dsa.LevelSince) {
                    $state.State = 'Doubt'; $state.Short = "dudoso (cambiada en $($dsa.Name), sin saber desde cuándo tiene su versión)"
                    $state.Reason = "contraseña del $setDate, cambiada en $($dsa.Name), ${coexistence}: no se pudo leer desde cuándo tiene ese DC su versión de Windows"
                }
                elseif ($setOn -lt $dsa.LevelSince) {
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
        # Regeneradas en esta sesión con la opción 100
        $state.State = 'Yes'; $state.Short = 'sí'; $state.Reason = $null
    }
    elseif ($state.State -eq 'Yes' -and -not $IsKrbtgt -and @($Account.SIDHistory | Where-Object { $_ }).Count -gt 0 -and $Account.whenCreated -and
            (-not $setOn -or $setOn -le $Account.whenCreated.AddDays($script:AesMigrationDays))) {
        # Cuenta migrada desde otro dominio cuya contraseña es de la época de la migración: pudo llegar copiada, sin claves AES
        $state.State = 'Doubt'; $state.Short = 'dudoso (cuenta migrada de otro dominio)'
        $state.Reason = "cuenta migrada desde otro dominio (tiene sIDHistory) y su contraseña$(if ($setDate) { ", del $setDate," }) puede ser de la época de la migración (cuenta creada aquí el $($Account.whenCreated.ToString('dd/MM/yyyy'))): si se copió con la cuenta, no tiene claves AES"
    }
    return $state
}

# Claves que ve el KDC de un DC, leídas en sus propios registros (solo lectura). Autónomo (la opción 10 lo ejecuta también
# en los demás DCs por WinRM) y compatible con PowerShell 3.0:
#  - Eventos 4768 correctos (registro de seguridad). Desde las actualizaciones de 2025 (Windows Server 2019 o posterior,
#    y 2016 con la de enero de 2025) traen las claves disponibles de la cuenta que pide el ticket y las del servicio, que
#    en un 4768 es krbtgt. Los campos se buscan por su nombre en el XML del evento (no depende del idioma) y después se
#    leen por posición en los eventos de la misma versión.
#  - Cifrado del ticket de inicio de sesión (TGT) en esos mismos 4768 (TicketEncryptionType, en todas las versiones del
#    evento desde Windows Server 2008): el TGT se cifra con la clave de krbtgt, así que un ticket con AES demuestra que
#    krbtgt tiene claves AES y que el KDC las usa. Uno con RC4 no demuestra lo contrario (21/12, 9 DCs): si el equipo que
#    entra solo ofrece RC4, los DCs sin las actualizaciones de 2025 anotan RC4 aunque el ticket vaya con AES256, y un
#    2025 lo emite con RC4 aunque krbtgt tenga claves AES. Por eso se guarda el ticket con AES más reciente, y de los RC4
#    solo cuántos hay y de cuántas cuentas.
#  - Evento 42 del KDC (registro System, KB5021131): "carece de claves seguras para la cuenta X".
# -Accounts: cuentas (sAMAccountName) cuyas claves interesan; -AllAccounts: todas las que aparezcan.
# Devuelve, del evento más reciente de cada cuenta (nombre en minúsculas): Accounts[nombre] y Krbtgt con Time y Keys
# (texto del evento, p. ej. 'RC4, AES128-SHA96, AES256-SHA96'); KrbtgtTicket con Time, Code (0x12...) y Name del cifrado
# del TGT con AES más reciente ($null si no hay); LegacyTickets con Time (el más reciente), Name, Count y Accounts
# (nombres) de los TGT sin AES; Weak[nombre] con Time (el más reciente) y Times (eventos 42); Audit4768: hay eventos 4768
# correctos; KeyFields: traen las claves; Since: fecha del 4768 más antiguo que se ha leído.
$script:KdcKeyEvidenceCollector = {
    param([int]$Days = 7, [int]$MaxEvents = 300, [int]$WeakDays = 90, [bool]$AllAccounts = $false, [string[]]$Accounts = @())
    $errors = New-Object System.Collections.Generic.List[string]
    $wanted = @{}
    foreach ($a in @($Accounts)) { if ($a) { $wanted[$a.ToLowerInvariant()] = $true } }
    $found = @{}
    $krbtgt = $null
    $ticket = $null
    $legacy = $null
    $since = $null
    $ticketNames = @{ 1 = 'DES-CBC-CRC'; 3 = 'DES-CBC-MD5'; 17 = 'AES128'; 18 = 'AES256'; 19 = 'AES128-SHA256'; 20 = 'AES256-SHA384'; 23 = 'RC4'; 24 = 'RC4-EXP' }
    $keyFields = $false
    $ms = [int64]$Days * 86400000
    $events = @()
    try {
        $events = @(Get-WinEvent -LogName Security -MaxEvents $MaxEvents -ErrorAction Stop `
            -FilterXPath "*[System[EventID=4768 and TimeCreated[timediff(@SystemTime) <= $ms]] and EventData[Data[@Name='Status']='0x0']]")
    }
    catch { if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*') { $errors.Add("eventos 4768: $($_.Exception.Message)") } }
    $layouts = @{}
    foreach ($e in $events) {
        $version = "$($e.Version)"
        if (-not $layouts.ContainsKey($version)) {
            $names = @(([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { "$($_.Name)" })
            $layout = @{ User = -1; Account = -1; Service = -1; Ticket = -1 }
            for ($i = 0; $i -lt $names.Count; $i++) {
                if ($names[$i] -eq 'TargetUserName') { $layout.User = $i }
                elseif ($names[$i] -eq 'TicketEncryptionType') { $layout.Ticket = $i }
                elseif ($names[$i] -match '^Account.*Keys$') { $layout.Account = $i }
                elseif ($names[$i] -match '^Service.*Keys$') { $layout.Service = $i }
            }
            $layouts[$version] = $layout
        }
        $layout = $layouts[$version]
        $values = $e.Properties
        $since = $e.TimeCreated
        if (-not $ticket -and $layout.Ticket -ge 0) {
            # Llega como número (18) o como texto ('0x12'); 0xFFFFFFFF (sin ticket) no se convierte a [int] y se descarta
            $raw = $values[$layout.Ticket].Value
            $code = -1
            if ($raw -is [string]) {
                if ("$raw".Trim() -match '^0x([0-9a-fA-F]{1,8})$') { $code = [Convert]::ToInt64($Matches[1], 16) }
                elseif ("$raw".Trim() -match '^\d+$') { $code = [int64]"$raw".Trim() }
            }
            elseif ($null -ne $raw) { try { $code = [int64]$raw } catch { $code = -1 } }
            if ($code -gt 0 -and $code -lt 256) {
                $codeName = if ($ticketNames.ContainsKey([int]$code)) { $ticketNames[[int]$code] } else { '0x{0:X2}' -f [int]$code }
                if ($code -ge 17 -and $code -le 20) { $ticket = New-Object PSObject -Property @{ Time = $e.TimeCreated; Code = [int]$code; Name = $codeName } }
                else {
                    if (-not $legacy) { $legacy = @{ Time = $e.TimeCreated; Name = $codeName; Count = 0; Accounts = @{} } }
                    $legacy.Count++
                    if ($layout.User -ge 0) { $legacy.Accounts[("$($values[$layout.User].Value)" -split '@')[0].ToLowerInvariant()] = $true }
                }
            }
        }
        # Sin los campos de claves (DC sin las actualizaciones de 2025): los eventos anteriores (llegan del más reciente al
        # más antiguo) tampoco los traen; con un TGT con AES ya visto, no hace falta seguir
        if ($layout.Account -lt 0 -and $layout.Service -lt 0) { if ($ticket) { break } else { continue } }
        $keyFields = $true
        if ($layout.Service -ge 0 -and -not $krbtgt) {
            $keys = "$($values[$layout.Service].Value)".Trim()
            if ($keys -and $keys -ne '-') { $krbtgt = New-Object PSObject -Property @{ Time = $e.TimeCreated; Keys = $keys } }
        }
        if ($layout.Account -ge 0 -and $layout.User -ge 0) {
            $name = ("$($values[$layout.User].Value)" -split '@')[0].ToLowerInvariant()
            if (($AllAccounts -or $wanted.ContainsKey($name)) -and -not $found.ContainsKey($name)) {
                $keys = "$($values[$layout.Account].Value)".Trim()
                if ($keys -and $keys -ne '-') { $found[$name] = New-Object PSObject -Property @{ Time = $e.TimeCreated; Keys = $keys } }
            }
        }
        # Los eventos llegan del más reciente al más antiguo: con lo que se busca ya visto, no hace falta seguir
        if ($krbtgt -and $ticket -and -not $AllAccounts -and @($wanted.Keys | Where-Object { -not $found.ContainsKey($_) }).Count -eq 0) { break }
    }
    $weak = @{}
    $weakMs = [int64]$WeakDays * 86400000
    try {
        $weakEvents = @(Get-WinEvent -LogName System -MaxEvents 500 -ErrorAction Stop -FilterXPath "*[System[EventID=42 and TimeCreated[timediff(@SystemTime) <= $weakMs]]]" |
            Where-Object { $_.ProviderName -match 'Kdc|Key-Distribution' })
        foreach ($e in $weakEvents) {
            # "...para la cuenta krbtgt." / "...for account: krbtgt." y, si el mensaje no se puede leer, el primer dato del evento
            $name = if ("$($e.Message)" -match '(?:account|cuenta):?\s+([^\s:]+?)\.?(\s|$)') { $Matches[1] } elseif ($e.Properties.Count -gt 0) { "$($e.Properties[0].Value)" } else { '' }
            $name = ("$name".Trim() -split '\\')[-1].ToLowerInvariant()
            if (-not $name) { continue }
            if ($weak.ContainsKey($name)) { $weak[$name].Times = [int]$weak[$name].Times + 1 }
            else { $weak[$name] = New-Object PSObject -Property @{ Time = $e.TimeCreated; Times = 1 } }
        }
    }
    catch { if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*') { $errors.Add("eventos 42 del KDC: $($_.Exception.Message)") } }
    New-Object PSObject -Property @{
        # El nombre DNS: COMPUTERNAME es el NetBIOS, cortado a 15 caracteres
        Computer = "$([System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().HostName)"
        Audit4768 = ($events.Count -gt 0); KeyFields = $keyFields; Krbtgt = $krbtgt; KrbtgtTicket = $ticket
        LegacyTickets = $(if ($legacy) { New-Object PSObject -Property @{ Time = $legacy.Time; Name = $legacy.Name; Count = $legacy.Count; Accounts = @($legacy.Accounts.Keys) } })
        Accounts = $found; Weak = $weak; Errors = $errors.ToArray(); Since = $since
    }
}

# Lo que ve el KDC de este DC (solo en un DC escribible: un RODC usa su propia cuenta krbtgt_NNNNN y solo tiene las
# claves de las cuentas que guarda). $null si no es un DC escribible o no se pudo leer.
function Get-KdcKeyEvidence {
    param([string[]]$Accounts = @(), [switch]$AllAccounts, [int]$MaxEvents = 300)
    $context = Get-RunContext
    if (-not $context.IsWritableDC) { return $null }
    try { $evidence = & $script:KdcKeyEvidenceCollector 7 $MaxEvents 90 ([bool]$AllAccounts) $Accounts }
    catch {
        Write-Log INFO "Claves AES: no se pudieron leer los registros del KDC de este DC: $($_.Exception.Message)"
        return $null
    }
    foreach ($failed in @($evidence.Errors)) { if ($failed) { Write-Log INFO "Claves AES: no se pudieron leer los $failed" } }
    Write-Log INFO ("Claves AES según el KDC de este DC: eventos 4768 {0}{5} | krbtgt: {1} | último TGT con AES: {2} | cuentas vistas: {3} | evento 42: {4}" -f
        $(if (-not $evidence.Audit4768) { 'sin eventos (¿auditoría de Kerberos desactivada?)' } elseif ($evidence.KeyFields) { 'con las claves disponibles' } else { 'sin las claves (falta la actualización de 2025, o es Windows Server 2012 o 2012 R2)' }),
        $(if ($evidence.Krbtgt) { "$($evidence.Krbtgt.Keys) ($($evidence.Krbtgt.Time.ToString('dd/MM/yyyy HH:mm')))" } else { '-' }),
        "$(if ($evidence.KrbtgtTicket) { "$($evidence.KrbtgtTicket.Name) ($($evidence.KrbtgtTicket.Time.ToString('dd/MM/yyyy HH:mm')))" } else { '-' })$(if ($evidence.LegacyTickets) { ", y $($evidence.LegacyTickets.Count) sin AES más recientes, de $(@($evidence.LegacyTickets.Accounts).Count) cuenta(s)" })",
        @($evidence.Accounts.Keys).Count,
        $(if (@($evidence.Weak.Keys).Count -gt 0) { @($evidence.Weak.Keys | ForEach-Object { "$_ ($($evidence.Weak[$_].Time.ToString('dd/MM/yyyy HH:mm')))" }) -join ', ' } else { 'ninguno' }),
        $(if ($evidence.Since) { ", leídos desde el $($evidence.Since.ToString('dd/MM/yyyy HH:mm'))" }))
    return $evidence
}

# Desde cuándo hay datos del KDC de este DC: el registro de seguridad puede guardar solo unas horas y se lee un máximo de
# eventos, así que una cuenta que no aparece no significa nada
function Get-KdcEvidenceSinceText {
    param($Evidence)
    if (-not $Evidence -and (Get-RunContext).IsRODC) { return 'un RODC usa su propia cuenta krbtgt: en un DC escribible sí se comprueba' }
    if (-not $Evidence) { return 'el registro del KDC no se ha podido consultar en este equipo' }
    if (-not $Evidence.Since -and @($Evidence.Errors | Where-Object { $_ -and "$_" -notlike 'eventos 42*' }).Count -gt 0) { return 'no se pudo leer el registro de seguridad de este DC' }
    if (-not $Evidence.Since) { return 'sin eventos 4768 en el registro de este DC' }
    return "datos del registro de este DC desde el $($Evidence.Since.ToString('dd/MM/yyyy HH:mm'))"
}

# TGT sin AES de este número de cuentas distintas, y ninguno con AES: ya no parece cosa de los equipos que entran
$script:AesLegacyTicketAccounts = 3

# Corrige el estado deducido de una cuenta con lo que ve el KDC, si es posterior a su último cambio de contraseña: lo
# que registra el KDC manda sobre la deducción por fechas. Si hay varias pruebas, gana la más reciente.
# krbtgt: demuestran que tiene claves AES las claves del evento 4768 (DCs con las actualizaciones de 2025) o un TGT con
# AES, y que no las tiene, esas mismas claves o el evento 42. Los TGT con RC4 no demuestran nada: si no hay otra cosa y son
# de varias cuentas, queda como dudosa.
function Update-AesStateFromKdc {
    param($State, $Evidence, [switch]$IsKrbtgt)
    if (-not $State -or -not $Evidence -or -not $State.PasswordLastSet -or -not $State.Name) { return $State }
    $since = $State.PasswordLastSet
    $name = "$($State.Name)".ToLowerInvariant()
    $kdc = "el KDC de $($Evidence.Computer)"
    $best = $null
    $weak = $Evidence.Weak[$name]
    if ($weak -and $weak.Time -ge $since) {
        $best = @{ Time = $weak.Time; State = 'No'; Short = 'NO (evento 42 del KDC)'
                   Reason = "$kdc registró el $($weak.Time.ToString('dd/MM/yyyy HH:mm')) el evento 42 (carece de claves seguras para ella) después de su último cambio de contraseña ($($since.ToString('dd/MM/yyyy')))" }
    }
    $seen = if ($IsKrbtgt) { $Evidence.Krbtgt } else { $Evidence.Accounts[$name] }
    # Con el nivel funcional anterior a 2008, krbtgt puede tener claves AES y el KDC no usarlas: ahí solo vale un TGT con AES
    if ($seen -and $State.NeedsLevel -and "$($seen.Keys)" -match 'AES') { $seen = $null }
    if ($seen -and $seen.Time -ge $since -and (-not $best -or $seen.Time -gt $best.Time)) {
        $when = $seen.Time.ToString('dd/MM/yyyy HH:mm')
        if ("$($seen.Keys)" -match 'AES') {
            $best = @{ Time = $seen.Time; State = 'Yes'; Short = 'sí (comprobado en el KDC)'; Reason = $null }
        }
        else {
            $best = @{ Time = $seen.Time; State = 'No'; Short = 'NO (el KDC no tiene claves AES)'
                       Reason = "$kdc solo tiene claves $($seen.Keys) (evento 4768 del $when, posterior a su último cambio de contraseña del $($since.ToString('dd/MM/yyyy')))" }
        }
        $best.KeyText = "$($seen.Keys)"
    }
    # krbtgt: el TGT con AES más reciente demuestra que tiene claves AES y que el KDC las usa. No quita un "sin claves AES"
    # igual o más reciente (no debería darse: sin la clave no se puede cifrar con ella; ante datos contradictorios, lo prudente)
    $ticket = if ($IsKrbtgt) { $Evidence.KrbtgtTicket }
    if ($ticket -and $ticket.Time -ge $since -and $weak -and $best -and $best.Time -eq $weak.Time -and $ticket.Time -gt $weak.Time) {
        # El evento 42 dice que no las tiene y el ticket, que sí, con la misma contraseña: no se da por bueno (decidido el 23/12)
        $best = @{ Time = $ticket.Time; State = 'Doubt'; Short = 'dudoso (el KDC da datos contradictorios)'; KeyText = "TGT con $($ticket.Name)"
                   Reason = "$kdc registró el $($weak.Time.ToString('dd/MM/yyyy HH:mm')) el evento 42 (carece de claves seguras para ella) y el $($ticket.Time.ToString('dd/MM/yyyy HH:mm')) un ticket con $($ticket.Name), con la misma contraseña ($($since.ToString('dd/MM/yyyy')))" }
    }
    elseif ($ticket -and $ticket.Time -ge $since -and (-not $best -or $ticket.Time -gt $best.Time)) {
        $best = @{ Time = $ticket.Time; State = 'Yes'; Short = 'sí (comprobado en el KDC)'; Reason = $null
                   KeyText = "TGT con $($ticket.Name)$(if ($seen -and $seen.Time -eq $ticket.Time) { "; claves $($seen.Keys)" })" }
    }
    if (-not $best) {
        # Solo TGT sin AES: lo decide el equipo que entra, así que no cambian el estado. De varias cuentas y sin ninguno con
        # AES, un "sí" deducido por las fechas deja de ser seguro
        $legacy = if ($IsKrbtgt) { $Evidence.LegacyTickets }
        if ($legacy -and $legacy.Time -ge $since) {
            $legacyAccounts = @($legacy.Accounts).Count
            Write-Log INFO "Claves AES de '$($State.Name)': $kdc solo ha registrado tickets de inicio de sesión sin AES ($($legacy.Count) con $($legacy.Name), de $legacyAccounts cuenta(s)); no demuestra que le falten."
            if ($State.State -eq 'Yes' -and $legacyAccounts -ge $script:AesLegacyTicketAccounts) {
                $State.State = 'Doubt'; $State.Short = 'dudoso (el KDC solo registra tickets con RC4)'; $State.Source = 'KDC'
                $State.Reason = "por las fechas debería tenerlas, pero los tickets de inicio de sesión que ha registrado $kdc ($($legacy.Count), de $legacyAccounts cuentas) van todos con $($legacy.Name)"
            }
        }
        return $State
    }
    if ($State.State -ne $best.State) {
        $stateNames = @{ Yes = 'sí'; No = 'no'; Doubt = 'dudoso'; Unknown = 'sin comprobar' }
        Write-Log INFO "Claves AES de '$($State.Name)': la deducción daba '$($stateNames[$State.State])'$(if ($State.Reason) { " ($($State.Reason))" }); $kdc da '$($stateNames[$best.State])'$(if ($best.KeyText) { " (claves: $($best.KeyText))" })."
    }
    $State.State = $best.State; $State.Short = $best.Short; $State.Reason = $best.Reason; $State.Source = 'KDC'
    if ($best.State -eq 'Yes') { $State.NeedsLevel = $false }
    return $State
}

# DC en el que leer las claves AES: en un DC, él mismo (es donde se regeneran las claves y lo primero que verá el cambio);
# en otro equipo, el que dé el localizador, porque los metadatos de replicación solo se leen en un DC concreto. $null si no
# se encuentra ninguno.
function Get-AesReadServer {
    $context = Get-RunContext
    if ($context.IsDC) { return $context.Computer }
    try {
        $found = "$(@((Get-ADDomainController -Discover -Service ADWS -ErrorAction Stop).HostName)[0])"
        if ($found) { return $found }
    }
    catch { Write-Log INFO "Claves AES: no se encontró un DC con ADWS: $($_.Exception.Message)" }
    return $null
}

# Claves AES de la cuenta que ejecuta el script y de krbtgt del dominio de este equipo (cabecera del menú y avisos del
# arranque). Se lee al arrancar y otra vez después de regenerar las claves.
function Update-SessionAesStatus {
    # Las fechas de referencia se vuelven a leer en cada pasada: el nivel funcional puede haber subido con la consola abierta
    $script:AesBaselines = @{}
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $unknown = { param([string]$Text) [PSCustomObject]@{ Name = $null; DistinguishedName = $null; PasswordLastSet = $null; State = 'Unknown'; Short = 'sin comprobar'; Reason = $Text; Rc4Only = $false } }
    $status = [PSCustomObject]@{ UserName = $identity.Name; UserSid = $identity.User.Value; UserInLocalDomain = $false; User = $null; Krbtgt = $null }
    $properties = @('PasswordLastSet', 'msDS-SupportedEncryptionTypes', 'SIDHistory', 'whenCreated')
    $local = @{ ErrorAction = 'Stop' }
    $readServer = Get-AesReadServer
    if ($readServer) { $local.Server = $readServer }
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
            # Los metadatos de replicación (fecha de corte del nivel funcional y DC de origen de la contraseña) solo se
            # leen en un DC concreto: con el nombre del dominio, Get-ADReplicationAttributeMetadata falla ("representa un
            # nombre de bosque o dominio") y la deducción se queda sin fecha de corte
            $userServer = $env:USERDNSDOMAIN
            try { $userServer = "$((Get-ADDomainController -DomainName $env:USERDNSDOMAIN -Discover -Service ADWS -ErrorAction Stop).HostName)" }
            catch { Write-Log INFO "Claves AES: no se encontró un DC de $env:USERDNSDOMAIN con ADWS; se consulta el dominio: $($_.Exception.Message)" }
            $userParams = @{ ErrorAction = 'Stop'; Server = $userServer }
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
    # Lo que ve el KDC de este DC manda sobre la deducción (la cuenta, solo si es de este dominio: el KDC solo emite tickets
    # de inicio de sesión a las suyas)
    $evidence = Get-KdcKeyEvidence -Accounts @(if ($status.UserInLocalDomain -and $status.User.Name) { $status.User.Name })
    if ($evidence) {
        if ($status.UserInLocalDomain) { $status.User = Update-AesStateFromKdc -State $status.User -Evidence $evidence }
        $status.Krbtgt = Update-AesStateFromKdc -State $status.Krbtgt -Evidence $evidence -IsKrbtgt
    }
    Write-Log INFO ("Claves AES: {0} = {1}{2} | krbtgt = {3}{4}" -f $status.UserName, $status.User.State, $(if ($status.User.Reason) { " ($($status.User.Reason))" }),
        $status.Krbtgt.State, $(if ($status.Krbtgt.Reason) { " ($($status.Krbtgt.Reason))" }))
    $script:AesStatus = $status
    return $status
}

# Línea de la cabecera del menú: "Claves AES (login en DCs actualizados): DOMINIO\usuario sí | krbtgt sí". Solo el
# resultado, con un color que se vea de un vistazo ('sí' en verde, 'NO' en blanco sobre rojo, 'dudoso' en negro sobre
# amarillo, como la opción 100, y 'sin comprobar' en gris) y, si hay que hacer algo, la opción donde se hace: la 100 para
# la cuenta y la 9 para krbtgt (procedimiento). El motivo, con sus fechas, va en el aviso del arranque y en esas opciones.
function Show-AesHeaderLine {
    $status = $script:AesStatus
    if (-not $status) { return }
    # krbtgt en una segunda línea alineada
    $label = ' Claves AES (login en DCs actualizados):'
    # Si la cuenta y su resultado no caben junto a la etiqueta (nombres de dominio largos), cada cuenta va en su línea
    $width = 120
    try { if ($Host.UI.RawUI.BufferSize.Width -gt 0) { $width = $Host.UI.RawUI.BufferSize.Width } } catch { }
    $fits = ($label.Length + $status.UserName.Length + ' sin comprobar (opción 100)'.Length + 2) -lt $width
    $indent = if ($fits) { ' ' * $label.Length } else { '  ' }
    Write-Host $label -NoNewline -ForegroundColor DarkGray
    if (-not $fits) { Write-Host ''; Write-Host $indent -NoNewline }
    Write-AesHeaderState -Name $status.UserName -State $status.User -Option '100'
    Write-Host ''
    Write-Host $indent -NoNewline
    # En modo limitado no hay opción 9: el procedimiento de krbtgt está en el aviso del arranque
    Write-AesHeaderState -Name 'krbtgt' -State $status.Krbtgt -Option $(if (-not (Get-RunContext).LegacyOs) { '9' })
    Write-Host ''
}

function Write-AesHeaderState {
    param([string]$Name, $State, [string]$Option)
    Write-Host " $Name " -NoNewline -ForegroundColor Gray
    $value = if ($State) { $State.State } else { 'Unknown' }
    switch ($value) {
        'Yes' { Write-Host 'sí' -NoNewline -ForegroundColor Green }
        'No' { Write-Host ' NO ' -NoNewline -ForegroundColor White -BackgroundColor DarkRed }
        'Doubt' { Write-Host ' dudoso ' -NoNewline -ForegroundColor Black -BackgroundColor Yellow }
        default { Write-Host 'sin comprobar' -NoNewline -ForegroundColor DarkGray }
    }
    if ($Option -and $value -in 'No', 'Doubt') { Write-Host " (opción $Option)" -NoNewline -ForegroundColor Gray }
}

# Cómo regenerar las claves de krbtgt. El script no lo hace: afecta a los tickets de todo el dominio.
function Show-KrbtgtAesGuidance {
    param([string]$Reason, [int]$Indent = 0, [switch]$Doubt, [switch]$RaiseLevel)
    $pad = ' ' * $Indent
    if ($Doubt) {
        Write-Host "${pad}AVISO: no se puede asegurar que la cuenta krbtgt de este dominio tenga claves AES: $Reason." -ForegroundColor Yellow
        Write-Host "${pad}       Ante la duda, conviene restablecerla una vez: es seguro si se hace una sola vez y la replicación funciona." -ForegroundColor Yellow
    }
    elseif ($RaiseLevel) {
        Write-Host "${pad}AVISO: el KDC de este dominio no usa claves AES para krbtgt: $Reason." -ForegroundColor Yellow
    }
    else {
        Write-Host "${pad}AVISO: la cuenta krbtgt de este dominio no tiene claves AES: $Reason." -ForegroundColor Yellow
    }
    $dcs2025 = @(try { Get-ADDomainController -Filter * -ErrorAction Stop | Where-Object { "$($_.OperatingSystem)" -match '2025' } | ForEach-Object { "$($_.HostName)".Split('.')[0] } } catch { })
    Write-Host "${pad}       krbtgt cifra los tickets de inicio de sesión de todo el dominio: un DC con Windows Server 2025 no $(if ($dcs2025.Count -gt 0) { 'puede' } else { 'podrá' })" -ForegroundColor Yellow
    if ($dcs2025.Count -gt 0) { Write-Host "${pad}       emitirlos$(if ($Doubt) { ' si no las tiene' }), y en este dominio ya hay $(if ($dcs2025.Count -eq 1) { 'uno' } else { 'varios' }) ($(Join-SpanishList $dcs2025 -Max 5)). Corrígelo cuanto antes:" -ForegroundColor Yellow }
    else { Write-Host "${pad}       emitirlos y fallará el inicio de sesión de todas las cuentas. Corrígelo antes de promover un DC 2025:" -ForegroundColor Yellow }
    if ($RaiseLevel) {
        # Con el nivel anterior a 2008 el KDC no usa claves AES para los TGT. Al subirlo de 2003 a 2008, Windows restablece
        # krbtgt sola (laboratorio legado, 12/12): después basta con comprobarlo
        Write-Host "${pad}        0. Sube antes el nivel funcional del dominio a Windows Server 2008 o superior (Set-ADDomainMode; todos sus DCs"
        Write-Host "${pad}           tienen que ser 2008 o posteriores). No se puede volver al de 2003: comprueba antes que la replicación funciona."
        Write-Host "${pad}           Al subirlo desde 2003, Windows restablece krbtgt sola: espera a que replique y repite esta comprobación."
        Write-Host "${pad}           Sigue con los pasos 1 a 3 solo si sigue saliendo."
    }
    Write-Host "${pad}        1. Comprueba que la replicación funciona (opción 1 del menú, en un DC con Windows Server 2016 o posterior)."
    Write-Host "${pad}        2. Restablece la contraseña de krbtgt UNA vez, en un DC escribible con Windows Server 2008 o posterior (este,"
    Write-Host "${pad}           si no es un RODC): Usuarios y equipos de Active Directory > Ver >"
    Write-Host "${pad}           Características avanzadas > Users > krbtgt > Restablecer contraseña. Lo que escribas da igual: AD pone una"
    Write-Host "${pad}           contraseña aleatoria y genera sus claves AES."
    Write-Host "${pad}        3. Espera a que el cambio replique a todos los DCs y repite esta comprobación."
    Write-Host "${pad}        No la restablezcas una segunda vez antes de 10 horas: invalidaría los tickets en vigor y fallarían inicios de sesión"
    Write-Host "${pad}        en todo el dominio. El script no lo hace por ti por eso mismo."
    Write-Host "${pad}       Manual de Microsoft: $script:AesKrbtgtManualUrl" -ForegroundColor DarkCyan
    Write-Log AVISO "krbtgt: $(if ($Doubt) { 'puede no tener claves AES' } elseif ($RaiseLevel) { 'el KDC de este dominio no usa sus claves AES' } else { 'no tiene claves AES' }) ($Reason): se muestra el procedimiento para $(if ($RaiseLevel) { 'subir el nivel funcional y, si hace falta, ' })restablecerla."
}

# Si la cuenta que ejecuta el script necesita regenerar sus claves AES, también si es dudoso (opción 100 del menú, solo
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
    if (-not $context.CanManageDomain) { return "hace falta pertenecer a 'Domain Admins'" }
    return $null
}

# Nombre con el que se comprueba la contraseña: 'usuario@dominio'. Con el nombre corto se valida por NTLM, y una cuenta
# de Protected Users no lo tiene: la contraseña correcta se rechazaría siempre (probado el 21/12). Si ese nombre es el UPN
# de otra cuenta se comprobaría la contraseña de esa otra: entonces, el corto.
function Get-AesLoginName {
    param($User, [string]$UserSid, [string]$Server)
    try {
        $name = "$($User.Name)@$((Get-ADDomain -Server $Server -ErrorAction Stop).DNSRoot)"
        $others = @(Get-ADObject -LDAPFilter "(userPrincipalName=$(ConvertTo-LdapFilterText $name))" -Properties objectSid -Server $Server -ErrorAction Stop |
            Where-Object { "$($_.objectSid)" -ne $UserSid })
        if ($others.Count -eq 0) { return $name }
        Write-Log INFO "Claves AES: '$name' es el nombre de inicio de sesión de otra cuenta ($($others[0].DistinguishedName)): se usa '$($User.Name)'."
    }
    catch { Write-Log INFO "Claves AES: no se pudo formar el nombre completo de '$($User.Name)': $($_.Exception.Message)" }
    return $User.Name
}

# Opción 100: regenera las claves AES de la cuenta que ejecuta el script volviendo a poner su misma contraseña en este DC.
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
    $loginName = Get-AesLoginName -User $status.User -UserSid $status.UserSid -Server $server
    $valid = $false
    $secure = $null
    for ($attempt = 1; $attempt -le 3 -and -not $valid; $attempt++) {
        $secure = Read-Host "Contraseña actual de $($status.UserName) (Enter sin escribir nada = cancelar)" -AsSecureString
        if ($secure.Length -eq 0) { break }
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $principalContext = New-Object System.DirectoryServices.AccountManagement.PrincipalContext([System.DirectoryServices.AccountManagement.ContextType]::Domain, $server)
            try { $valid = $principalContext.ValidateCredentials($loginName, [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)) }
            finally { $principalContext.Dispose() }
        }
        catch {
            Write-Host "ERROR: no se pudo comprobar la contraseña contra $($server): $($_.Exception.Message)" -ForegroundColor Red
            Write-Log ERROR "Claves AES: no se pudo comprobar la contraseña de '$($status.UserName)' contra $($server): $($_.Exception.Message)"
            return $false
        }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        if (-not $valid) {
            Write-Host "$server no acepta esa contraseña: no es la actual, o la cuenta tiene una restricción (caducada, bloqueada, horas o equipos permitidos, tarjeta inteligente)." -ForegroundColor Red
            Write-Host "Intento $attempt de 3; cada contraseña equivocada cuenta para el bloqueo de la cuenta." -ForegroundColor Red
            Write-Log AVISO "Claves AES: $server no acepta la contraseña introducida para '$($status.UserName)' (intento $attempt de 3)."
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
        Write-Status OK "claves AES generadas para $($status.UserName) en $server (misma contraseña). La opción 100 desaparece del menú." -Indent 0
    }
    else {
        Write-Status AVISO "contraseña restablecida, pero la comprobación aún no la da por buena ($($status.User.Reason))." -Indent 0
    }
    Write-Status INFO "Llegarán a los demás DCs con la replicación: compruébala antes de iniciar sesión en un DC actualizado (por ejemplo, un Windows Server 2025 nuevo)."
    Write-Status INFO "Las sesiones ya abiertas siguen con sus tickets anteriores hasta que se cierren."
    return $true
}

# Texto que remite a la opción 100, o explica por qué no se puede usar aquí
function Get-AesRegenerationHint {
    $blocker = Get-AesRegenerationBlocker
    if ($blocker) { return "No se pueden regenerar desde aquí ($blocker): cambia la contraseña en un DC con Windows Server 2008 o posterior." }
    return 'Regenéralas sin cambiar la contraseña con la opción 100 del menú (resaltada).'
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
        Write-Host "       Un DC Windows Server 2025, o uno en el modo de cumplimiento de KB5073381, puede rechazar RC4: en él no podrías iniciar" -ForegroundColor Yellow
        Write-Host "       sesión aunque la contraseña sea correcta (un 2016 actualizado aún la acepta)." -ForegroundColor Yellow
        Write-Host "       $(Get-AesRegenerationHint)" -ForegroundColor Yellow
        Write-Log AVISO "La cuenta '$($status.UserName)' no tiene claves AES: $($status.User.Reason)."
    }
    elseif ($status.User -and $status.User.State -eq 'Doubt') {
        $shown = $true
        Write-Host ""
        Write-Host "AVISO: no se puede asegurar que tu cuenta ($($status.UserName)) tenga claves AES: $($status.User.Reason)." -ForegroundColor Yellow
        Write-Host "       Si no las tiene, un DC Windows Server 2025, o uno en el modo de cumplimiento de KB5073381, puede rechazar su inicio de" -ForegroundColor Yellow
        Write-Host "       sesión. Ante la duda, regenéralas: no cambia la contraseña." -ForegroundColor Yellow
        Write-Host "       $(Get-AesRegenerationHint)" -ForegroundColor Yellow
        Write-Log AVISO "No se puede asegurar que la cuenta '$($status.UserName)' tenga claves AES: $($status.User.Reason)."
    }
    if ($status.Krbtgt -and $status.Krbtgt.State -in 'No', 'Doubt') {
        $shown = $true
        Write-Host ""
        Show-KrbtgtAesGuidance -Reason $status.Krbtgt.Reason -Doubt:($status.Krbtgt.State -eq 'Doubt') -RaiseLevel:([bool]$status.Krbtgt.NeedsLevel)
    }
    return $shown
}

# Cuentas de otros dominios con privilegios en este (en un dominio hijo, al menos los administradores del raíz): las opciones 7
# y 9 no las revisan. Texto para decirlo; '' si no hay ninguna
function Get-ForeignPrivilegedText {
    param([AllowEmptyCollection()][string[]]$DistinguishedNames)
    $names = @($DistinguishedNames | Where-Object { $_ } | ForEach-Object { "$((($_ -split '(?<!\\),')[0] -replace '^CN=', '') -replace '\\(.)', '$1') (de $(Get-DomainOfDn $_))" } | Sort-Object -Unique)
    if ($names.Count -eq 0) { return '' }
    if ($names.Count -eq 1) { return "1 cuenta de otro dominio tiene privilegios en este y aquí no se revisa: $($names[0]). Revísala con esta opción en un DC de su dominio." }
    return "$($names.Count) cuentas de otros dominios tienen privilegios en este y aquí no se revisan: $(Join-SpanishList $names -Max 8). Revísalas con esta opción en un DC de su dominio."
}

# Cuentas del dominio de este equipo sin claves AES o dudosas, para las opciones 7 y 9. krbtgt, el Administrador
# integrado y las cuentas privilegiadas se revisan siempre por el DC donde se cambió su contraseña. El resto de cuentas
# habilitadas, también si las de la época de convivencia con DCs anteriores a 2008 son como mucho $MaxOriginChecks (una
# consulta por cuenta); si son más, solo por la fecha y quedan como dudosas.
# -Users y -PrivilegedDNs: si quien llama ya los tiene (opción 7); si no, se leen aquí.
function Get-AesKeyReport {
    param($Users, $PrivilegedDNs, [int]$MaxOriginChecks = 500)
    $context = Get-RunContext
    $script:AesBaselines = @{}
    $params = @{ ErrorAction = 'Stop' }
    $readServer = Get-AesReadServer
    if ($readServer) { $params.Server = $readServer }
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
        $forest = Get-ADForest @params
        $groups = Get-PrivilegedGroupSet -Domain $domain -IsForestRoot ($forest.RootDomain -eq $domain.DNSRoot) -Failures $privilegedFailures
        $PrivilegedDNs = Get-RecursiveUserDNs -GroupSids @($groups.Values | ForEach-Object { $_.SID.Value }) -Failures $privilegedFailures
        foreach ($dn in (Get-ForestAdminDNs -Domain $domain -Forest $forest -Failures $privilegedFailures)) { [void]$PrivilegedDNs.Add($dn) }
    }
    # Las de otros dominios no están en $Users: se cuentan, para que la lista no parezca completa
    $foreignPrivileged = @($PrivilegedDNs | Where-Object { (Get-DomainOfDn $_) -ne $domain.DNSRoot })
    $report = [PSCustomObject]@{
        Baseline           = $baseline
        Krbtgt             = $null
        Privileged         = New-Object System.Collections.Generic.List[object]
        PrivilegedDoubt    = New-Object System.Collections.Generic.List[object]
        PrivilegedUnknown  = New-Object System.Collections.Generic.List[object]
        Others             = New-Object System.Collections.Generic.List[object]
        OthersDoubt        = New-Object System.Collections.Generic.List[object]
        OthersUnknown      = New-Object System.Collections.Generic.List[object]
        OriginChecked      = $true
        Rc4Only            = New-Object System.Collections.Generic.List[string]
        PrivilegedFailures = $privilegedFailures
        PrivilegedForeign  = $foreignPrivileged
        OldDcs             = @()
        KdcChecked         = 0
    }
    # Lo que ve el KDC de este DC (eventos 4768 de los últimos 7 días y evento 42) manda sobre la deducción
    $evidence = $null
    if ($context.IsWritableDC) {
        Write-Host "  Leyendo en el registro del KDC de este DC las claves de las cuentas que han iniciado sesión (7 días)..." -ForegroundColor DarkGray
        $evidence = Get-KdcKeyEvidence -AllAccounts -MaxEvents 5000
    }
    $report | Add-Member -NotePropertyName Evidence -NotePropertyValue $evidence
    $krbtgt = Get-ADUser -Identity "$sid-502" -Properties $properties @params
    $report.Krbtgt = Update-AesStateFromKdc -State (Get-AccountAesKeyState -Account $krbtgt -Baseline $baseline -Server $params.Server -CheckOrigin -IsKrbtgt) -Evidence $evidence -IsKrbtgt
    # Cuentas de la época de convivencia: las únicas en las que importa en qué DC se cambió la contraseña
    # (y las que no tienen fecha de contraseña, salvo las creadas después: hay que leerla en los metadatos)
    $inWindow = @($Users | Where-Object {
        $reference = if ($_.PasswordLastSet) { $_.PasswordLastSet } else { $_.whenCreated }
        $baseline.Known -and (-not $_.PasswordLastSet -or ($baseline.Date -and $reference -ge $baseline.Date)) -and
        -not ($baseline.Cutoff -and $reference -ge $baseline.Cutoff) }).Count
    $report.OriginChecked = $inWindow -le $MaxOriginChecks
    if ($inWindow -gt 0) {
        $checkText = if ($report.OriginChecked) { $(if ($inWindow -eq 1) { 'la contraseña' } else { "las $inWindow contraseñas" }) } else { "las contraseñas privilegiadas (hay $inWindow, demasiadas para revisarlas todas: el resto queda como dudoso)" }
        Write-Host "  Revisando en qué DC se $(if ($inWindow -eq 1) { 'cambió' } else { 'cambiaron' }) $checkText $(if ($baseline.Cutoff) { "que $(if ($inWindow -eq 1) { 'puede ser anterior' } else { 'pueden ser anteriores' }) al último cambio del nivel funcional del dominio" } else { 'de cuando podía haber DCs anteriores a 2008' })..." -ForegroundColor DarkGray
    }
    foreach ($user in $Users) {
        $important = $PrivilegedDNs.Contains($user.DistinguishedName) -or "$($user.SID)" -eq "$sid-500"
        $state = Update-AesStateFromKdc -State (Get-AccountAesKeyState -Account $user -Baseline $baseline -Server $params.Server -CheckOrigin:($important -or $report.OriginChecked)) -Evidence $evidence
        if ($state.Source -eq 'KDC') { $report.KdcChecked++ }
        if ($state.Rc4Only) { $report.Rc4Only.Add($user.SamAccountName) }
        switch ($state.State) {
            'No' { if ($important) { $report.Privileged.Add($state) } else { $report.Others.Add($state) } }
            'Doubt' { if ($important) { $report.PrivilegedDoubt.Add($state) } else { $report.OthersDoubt.Add($state) } }
            'Unknown' { if ($important) { $report.PrivilegedUnknown.Add($state) } else { $report.OthersUnknown.Add($state) } }
        }
    }
    # DCs de este dominio anteriores a Windows Server 2008: las contraseñas que se cambien en ellos no tendrán claves AES
    try {
        $configNC = (Get-ADRootDSE @params).configurationNamingContext
        $report.OldDcs = @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=nTDSDSA)' -Properties 'msDS-Behavior-Version', 'msDS-HasDomainNCs', 'hasMasterNCs', 'objectCategory' @params |
            Where-Object { "$($_.objectCategory)" -notlike 'CN=NTDS-DSA-RO,*' -and [int]$_.'msDS-Behavior-Version' -lt 3 -and (@($_.'msDS-HasDomainNCs') + @($_.hasMasterNCs)) -contains $domain.DistinguishedName } |
            ForEach-Object { (($_.DistinguishedName -split '(?<!\\),')[1]) -replace '^CN=', '' })
    }
    catch {
        Write-Log INFO "No se pudieron leer los DCs anteriores a Windows Server 2008: $($_.Exception.Message)"
    }
    Write-Log INFO ("Claves AES: krbtgt = {0} ({7}) | privilegiadas sin claves: {1}, dudosas: {2}, sin comprobar: {9} | otras sin claves: {3}, dudosas: {4}, sin comprobar: {10} | solo RC4/DES: {5} | DCs anteriores a 2008: {6} | comprobadas en el KDC: {8}" -f
        $report.Krbtgt.State, $report.Privileged.Count, $report.PrivilegedDoubt.Count, $report.Others.Count, $report.OthersDoubt.Count, $report.Rc4Only.Count,
        $(if ($report.OldDcs) { $report.OldDcs -join ', ' } else { 'ninguno' }), $report.Krbtgt.Source, $report.KdcChecked, $report.PrivilegedUnknown.Count, $report.OthersUnknown.Count)
    return $report
}

# Texto de una lista de cuentas sin claves AES: 'usuario (contraseña del dd/MM/yyyy)', hasta $Max
function Format-AesAccountList {
    param($States, [int]$Max = 8)
    $items = @($States | Sort-Object Name | ForEach-Object { if ($_.DateText) { "$($_.Name) ($($_.DateText))" } else { $_.Name } })
    if ($items.Count -le $Max) { return ($items -join ', ') }
    return (($items[0..($Max - 1)] -join ', ') + " y $($items.Count - $Max) más")
}

# ============================================================
# Tarea 1: validaciones de salud / replicación del DC
# ============================================================
# Secciones 'Salud' y 'DCs' del resumen de la sesión, a partir del resultado de Test-DCHealth y del estado de cada DC
# ============================================================
# Perfil de red de la tarjeta (aviso al arrancar, cabecera, opción 1 y opción 101)
# ============================================================
# Windows asigna el perfil Dominio cuando, tras un cambio en la red, localiza un DC por DNS y se conecta a él por LDAP.
# Un DC que arranca antes de poder hacerlo (su DNS preferido es otro DC que aún arranca, o sus propios servicios no están
# listos) queda con el perfil Público hasta el siguiente cambio de red, y entonces no se aplican las reglas de firewall
# del perfil Dominio. El perfil Dominio no se puede asignar a mano: solo se puede provocar que Windows vuelva a detectarlo.
$script:NetworkProfileDocUrl = 'https://learn.microsoft.com/troubleshoot/windows-client/networking/domain-joined-machines-cannot-detect-domain-profile'
# Dirección de documentación (RFC 5737, nunca se usa en una red real) para la ruta temporal que provoca la detección
$script:NetworkProbePrefix = '192.0.2.123/32'
$script:NetworkRepairTaskName = 'ConfigNuevoDC - reactivar la tarjeta de red'

function Get-NetworkCategoryName {
    param([string]$Category)
    switch ($Category) {
        'DomainAuthenticated' { return 'Dominio' }
        'Public' { return 'Público' }
        'Private' { return 'Privado' }
        default { return 'sin perfil (identificando la red)' }
    }
}

# Tarjeta principal (InterfaceIndex, Alias, Gateway). Con varias puertas de enlace, la que usa Windows: la de menor suma de
# las métricas de la ruta y de la interfaz. Sin ninguna, la que registra su IP en el DNS y tiene servidores DNS: una de
# copias o de iSCSI no suele tener ni lo uno ni lo otro. Las desconectadas, solo si no hay otra.
# Compatible con PowerShell 3.0 (modo limitado).
function Get-MainNetworkInterface {
    $interfaces = @{}
    foreach ($item in @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { $interfaces[[int]$item.InterfaceIndex] = $item }
    $isConnected = { param($Index) [bool]($interfaces.ContainsKey([int]$Index) -and "$($interfaces[[int]$Index].ConnectionState)" -eq 'Connected') }
    $metricOf = { param($Index) if ($interfaces.ContainsKey([int]$Index)) { [int]$interfaces[[int]$Index].InterfaceMetric } else { 0 } }
    $route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object @{ e = { -not (& $isConnected $_.InterfaceIndex) } }, @{ e = { [int]$_.RouteMetric + (& $metricOf $_.InterfaceIndex) } }, InterfaceIndex |
        Select-Object -First 1
    if ($route) { return [PSCustomObject]@{ InterfaceIndex = $route.InterfaceIndex; Alias = $route.InterfaceAlias; Gateway = "$($route.NextHop)" } }
    $registers = @{}
    foreach ($item in @(Get-DnsClient -ErrorAction SilentlyContinue)) { $registers[[int]$item.InterfaceIndex] = [bool]$item.RegisterThisConnectionsAddress }
    $withDns = @{}
    foreach ($item in @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { $withDns[[int]$item.InterfaceIndex] = @($item.ServerAddresses | Where-Object { $_ }).Count -gt 0 }
    $address = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        Sort-Object @{ e = { -not (& $isConnected $_.InterfaceIndex) } }, @{ e = { -not $registers[[int]$_.InterfaceIndex] } }, @{ e = { -not $withDns[[int]$_.InterfaceIndex] } },
            @{ e = { & $metricOf $_.InterfaceIndex } }, InterfaceIndex | Select-Object -First 1
    if (-not $address) { throw 'no hay ninguna tarjeta de red con una dirección IPv4' }
    return [PSCustomObject]@{ InterfaceIndex = $address.InterfaceIndex; Alias = $address.InterfaceAlias; Gateway = $null }
}

# Perfil de red de la tarjeta principal. Las demás tarjetas con otro perfil se devuelven aparte: una tarjeta de copias o de
# iSCSI puede no ver ningún DC y es normal. Compatible con PowerShell 3.0 (modo limitado).
function Get-NetworkProfileState {
    $state = [PSCustomObject]@{
        Checked = $false; Category = $null; IsDomain = $false; Alias = $null; InterfaceIndex = $null
        NetworkName = $null; Gateway = $null; Others = @(); Error = $null
    }
    try {
        $card = Get-MainNetworkInterface
        $state.InterfaceIndex = $card.InterfaceIndex
        $state.Alias = $card.Alias
        $state.Gateway = $card.Gateway
        $profiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)
        $main = $profiles | Where-Object { $_.InterfaceIndex -eq $state.InterfaceIndex } | Select-Object -First 1
        if ($main) {
            $state.Category = "$($main.NetworkCategory)"
            $state.NetworkName = "$($main.Name)"
        }
        $state.IsDomain = $state.Category -eq 'DomainAuthenticated'
        $state.Others = @($profiles | Where-Object { $_.InterfaceIndex -ne $state.InterfaceIndex -and "$($_.NetworkCategory)" -ne 'DomainAuthenticated' } |
            ForEach-Object { [PSCustomObject]@{ Alias = "$($_.InterfaceAlias)"; Category = "$($_.NetworkCategory)" } })
        $state.Checked = $true
    }
    catch {
        $state.Error = $_.Exception.Message
    }
    return $state
}

# Lee el perfil de red y lo guarda para la cabecera del menú. Solo anota en el log los cambios.
function Update-NetworkProfileStatus {
    $previous = $script:NetworkProfile
    $state = Get-NetworkProfileState
    if (-not $previous -or $previous.Category -ne $state.Category -or $previous.Alias -ne $state.Alias -or $previous.Error -ne $state.Error) {
        if ($state.Error) {
            Write-Log AVISO "Perfil de red: no se pudo leer ($($state.Error))."
        }
        else {
            $othersText = if ($state.Others.Count -gt 0) { " | otras tarjetas sin perfil Dominio: $(@($state.Others | ForEach-Object { "'$($_.Alias)' ($(Get-NetworkCategoryName $_.Category))" }) -join ', ')" } else { '' }
            Write-Log INFO "Perfil de red de la tarjeta '$($state.Alias)': $(Get-NetworkCategoryName $state.Category)$(if ($state.NetworkName) { " (red '$($state.NetworkName)')" })$othersText."
        }
    }
    $script:NetworkProfile = $state
    return $state
}

# Si la opción 101 está disponible: la tarjeta principal no tiene el perfil Dominio
function Test-NetworkProfileRepairNeeded {
    return [bool]($script:NetworkProfile -and $script:NetworkProfile.Checked -and -not $script:NetworkProfile.IsDomain)
}

# Línea de la cabecera del menú: 'Dominio' en verde; cualquier otro perfil, en blanco sobre rojo
function Show-NetworkProfileHeaderLine {
    $state = $script:NetworkProfile
    if (-not $state) { return }
    Write-Host ' Perfil de red:' -NoNewline -ForegroundColor DarkGray
    if ($state.Error) {
        Write-Host " sin comprobar ($($state.Error))" -ForegroundColor DarkGray
        return
    }
    $name = Get-NetworkCategoryName $state.Category
    if ($state.IsDomain) { Write-Host " $name" -NoNewline -ForegroundColor Green }
    else {
        Write-Host ' ' -NoNewline
        Write-Host " $($name.ToUpper()) " -NoNewline -ForegroundColor White -BackgroundColor DarkRed
    }
    Write-Host " (tarjeta '$($state.Alias)')" -ForegroundColor Gray
}

# Puertos que usa un DC. Port es un número, 'RPC' (puertos dinámicos de RPC) o un rango. Program y Service: quién atiende
# el puerto, para no contar las reglas de otros programas (la de un acceso remoto suele permitirle todos los puertos).
$script:DcFirewallPorts = @(
    [PSCustomObject]@{ Port = '53'; Protocol = 'TCP'; Name = 'DNS'; Program = 'dns.exe'; Service = 'DNS' }
    [PSCustomObject]@{ Port = '53'; Protocol = 'UDP'; Name = 'DNS'; Program = 'dns.exe'; Service = 'DNS' }
    [PSCustomObject]@{ Port = '88'; Protocol = 'TCP'; Name = 'Kerberos'; Program = 'lsass.exe'; Service = 'Kdc' }
    [PSCustomObject]@{ Port = '88'; Protocol = 'UDP'; Name = 'Kerberos'; Program = 'lsass.exe'; Service = 'Kdc' }
    [PSCustomObject]@{ Port = '123'; Protocol = 'UDP'; Name = 'hora (NTP)'; Program = 'svchost.exe'; Service = 'W32Time' }
    [PSCustomObject]@{ Port = '135'; Protocol = 'TCP'; Name = 'RPC (replicación)'; Program = 'svchost.exe'; Service = 'RpcSs' }
    [PSCustomObject]@{ Port = 'RPC'; Protocol = 'TCP'; Name = 'RPC dinámico (replicación)'; Program = 'lsass.exe'; Service = 'NTDS' }
    [PSCustomObject]@{ Port = '389'; Protocol = 'TCP'; Name = 'LDAP'; Program = 'lsass.exe'; Service = 'NTDS' }
    [PSCustomObject]@{ Port = '389'; Protocol = 'UDP'; Name = 'LDAP (localizador de DCs)'; Program = 'lsass.exe'; Service = 'NTDS' }
    [PSCustomObject]@{ Port = '445'; Protocol = 'TCP'; Name = 'SMB (SYSVOL y GPO)'; Program = 'System'; Service = 'LanmanServer' }
    [PSCustomObject]@{ Port = '464'; Protocol = 'TCP'; Name = 'cambio de contraseña Kerberos'; Program = 'lsass.exe'; Service = 'Kdc' }
    [PSCustomObject]@{ Port = '636'; Protocol = 'TCP'; Name = 'LDAPS'; Program = 'lsass.exe'; Service = 'NTDS' }
    [PSCustomObject]@{ Port = '3268'; Protocol = 'TCP'; Name = 'catálogo global'; Program = 'lsass.exe'; Service = 'NTDS' }
    [PSCustomObject]@{ Port = '3269'; Protocol = 'TCP'; Name = 'catálogo global (SSL)'; Program = 'lsass.exe'; Service = 'NTDS' }
    [PSCustomObject]@{ Port = '5985'; Protocol = 'TCP'; Name = 'WinRM'; Program = 'System'; Service = 'WinRM' }
    [PSCustomObject]@{ Port = '9389'; Protocol = 'TCP'; Name = 'ADWS'; Program = 'Microsoft.ActiveDirectory.WebServices.exe'; Service = 'ADWS' }
)

# Si un filtro de puertos de una regla de firewall cubre un puerto y protocolo de $script:DcFirewallPorts
function Test-FirewallFilterCovers {
    param($Filter, [string]$Port, [string]$Protocol)
    if (-not $Filter) { return $false }
    $ruleProtocol = "$($Filter.Protocol)"
    $protocolNumber = @{ TCP = '6'; UDP = '17' }[$Protocol]
    if ($ruleProtocol -ne 'Any' -and $ruleProtocol -ne $Protocol -and $ruleProtocol -ne $protocolNumber) { return $false }
    foreach ($localPort in @($Filter.LocalPort)) {
        $text = "$localPort"
        if ($text -eq 'Any') { return $true }
        if ($Port -eq 'RPC') {
            # Puertos dinámicos de RPC: la palabra clave 'RPC' o un rango que incluya los de Windows (49152-65535)
            if ($text -eq 'RPC') { return $true }
            if ($text -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 49152 -and [int]$Matches[2] -ge 65535) { return $true }
            continue
        }
        if ($Port -eq '135' -and $text -eq 'RPCEPMap') { return $true }
        if ($text -match '^(\d+)-(\d+)$') {
            if ([int]$Port -ge [int]$Matches[1] -and [int]$Port -le [int]$Matches[2]) { return $true }
            continue
        }
        if ($text -eq $Port) { return $true }
    }
    return $false
}

# Si una regla de firewall es de un programa o un servicio que no es el que atiende el puerto: no cuenta para él
function Test-FirewallRuleIsForOther {
    param($Application, $ServiceFilter, $Port)
    if ($Application) {
        if ("$($Application.Package)") { return $true }
        $program = "$($Application.Program)"
        if ($program -and $program -ne 'Any' -and ($program -split '\\')[-1] -ne $Port.Program) { return $true }
    }
    if ($ServiceFilter) {
        # '*' = cualquier servicio
        $service = "$($ServiceFilter.Service)"
        if ($service -and $service -notin 'Any', '*' -and $service -ne $Port.Service) { return $true }
    }
    return $false
}

# Puertos de un DC que el perfil de firewall de la tarjeta bloquea ahora y que el perfil Dominio permitiría (Blocked), y los
# que solo deja abiertos para algunas direcciones y con el perfil Dominio estarían abiertos para todas (Partial). Es una
# predicción a partir de las reglas efectivas (locales y de GPO), no una prueba de red: no ve firewalls de terceros ni
# reglas IPsec. Una regla de bloqueo para unas direcciones no cierra el puerto a las demás. Compatible con PowerShell 3.0.
function Get-FirewallProfileImpact {
    param([string]$Category)
    $impact = [PSCustomObject]@{ Evaluated = $false; FirewallOff = $false; Note = $null; Blocked = @(); Partial = @(); Effects = @() }
    # Sin perfil (identificando la red), Windows aplica el Público
    $profileName = if ($Category -eq 'Private') { 'Private' } else { 'Public' }
    $bits = @{ Domain = 1; Private = 2; Public = 4 }
    try {
        $service = Get-Service -Name MpsSvc -ErrorAction SilentlyContinue
        if (-not $service -or $service.Status -ne 'Running') {
            $impact.Note = 'el servicio Firewall de Windows (MpsSvc) no está en marcha: no se puede predecir qué bloquea'
            return $impact
        }
        $profiles = @{}
        foreach ($fwProfile in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) { $profiles["$($fwProfile.Name)"] = $fwProfile }
        if ("$($profiles[$profileName].Enabled)" -eq 'False') {
            $impact.FirewallOff = $true
            $impact.Evaluated = $true
            return $impact
        }
        # Justo después de reconectar la tarjeta, Windows recarga las reglas y alguna puede llegar sin su filtro de direcciones:
        # parecería abierta para todas (22/12, en un 2019). Si falta alguno, se leen otra vez
        foreach ($attempt in 1, 2) {
            $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -ErrorAction Stop)
            $filters = @{}
            foreach ($filter in @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction Stop)) { $filters["$($filter.InstanceID)"] = $filter }
            $addresses = @{}
            foreach ($filter in @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore -ErrorAction Stop)) { $addresses["$($filter.InstanceID)"] = $filter }
            $incomplete = @($rules | Where-Object { $a = $addresses["$($_.InstanceID)"]; -not $a -or @($a.RemoteAddress | Where-Object { "$_" }).Count -eq 0 })
            if ($incomplete.Count -eq 0 -or $attempt -eq 2) { break }
            Start-Sleep -Seconds 3
        }
        if ($incomplete.Count -gt 0) { Write-Log INFO "Firewall: $($incomplete.Count) regla(s) sin su filtro de direcciones; no se cuentan como abiertas para todas." }
        $applications = @{}
        foreach ($filter in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction Stop)) { $applications["$($filter.InstanceID)"] = $filter }
        $services = @{}
        foreach ($filter in @(Get-NetFirewallServiceFilter -PolicyStore ActiveStore -ErrorAction Stop)) { $services["$($filter.InstanceID)"] = $filter }
        $forEveryone = {
            param($Rule)
            $address = $addresses["$($Rule.InstanceID)"]
            if (-not $address -or @($address.RemoteAddress | Where-Object { "$_" }).Count -eq 0) { return $false }
            foreach ($scope in @($address.RemoteAddress) + @($address.LocalAddress)) { if ("$scope" -and "$scope" -ne 'Any') { return $false } }
            return $true
        }
        # 'Yes' (abierto para todos), 'Partial' (para algunas direcciones) o 'No'
        $opening = {
            param([string]$Name, $Port)
            $bit = $bits[$Name]
            $fw = $profiles[$Name]
            if ($fw -and "$($fw.Enabled)" -eq 'False') { return 'Yes' }
            $matching = @($rules | Where-Object {
                $ruleProfile = [int]$_.Profile
                ($ruleProfile -eq 0 -or ($ruleProfile -band $bit) -ne 0) -and (Test-FirewallFilterCovers -Filter $filters["$($_.InstanceID)"] -Port $Port.Port -Protocol $Port.Protocol) -and
                -not (Test-FirewallRuleIsForOther -Application $applications["$($_.InstanceID)"] -ServiceFilter $services["$($_.InstanceID)"] -Port $Port)
            })
            $blocks = @($matching | Where-Object { "$($_.Action)" -eq 'Block' })
            if (@($blocks | Where-Object { & $forEveryone $_ }).Count -gt 0) { return 'No' }
            $allows = @($matching | Where-Object { "$($_.Action)" -eq 'Allow' })
            $open = if (("$($fw.DefaultInboundAction)" -eq 'Allow') -or @($allows | Where-Object { & $forEveryone $_ }).Count -gt 0) { 'Yes' } elseif ($allows.Count -gt 0) { 'Partial' } else { 'No' }
            if ($open -eq 'Yes' -and $blocks.Count -gt 0) { return 'Partial' }
            return $open
        }
        foreach ($port in $script:DcFirewallPorts) {
            $now = & $opening $profileName $port
            if ($now -eq 'Yes') { continue }
            $inDomain = & $opening 'Domain' $port
            if ($now -eq 'No' -and $inDomain -ne 'No') { $impact.Blocked += $port }
            elseif ($now -eq 'Partial' -and $inDomain -eq 'Yes') { $impact.Partial += $port }
        }
        $impact.Evaluated = $true
    }
    catch {
        $impact.Note = "no se pudieron leer las reglas del firewall: $($_.Exception.Message)"
        return $impact
    }
    $blockedPorts = @($impact.Blocked | ForEach-Object { $_.Port })
    $impact.Effects = @(
        if ($blockedPorts -contains '135' -or $blockedPorts -contains 'RPC') { 'los demás DCs no pueden replicar desde este' }
        if ($blockedPorts -contains '389' -or $blockedPorts -contains '88') { 'los equipos y los demás DCs no pueden localizarlo ni autenticarse contra él' }
        if ($blockedPorts -contains '445') { 'no se pueden leer SYSVOL ni NETLOGON en él (GPO y scripts de inicio)' }
        if ($blockedPorts -contains '53') { 'no atiende las consultas DNS de otros equipos' }
        if ($blockedPorts -contains '3268') { 'no responde como catálogo global' }
        if ($blockedPorts -contains '9389') { 'los cmdlets de AD de otros equipos no pueden consultarlo' }
        if ($blockedPorts -contains '5985') { 'no se puede administrar por WinRM' }
    )
    return $impact
}

# Texto de una línea con el efecto del perfil en el firewall, para avisos y el resumen
function Get-FirewallImpactText {
    param($Impact, [string]$CategoryName)
    if ($Impact.FirewallOff) { return "El firewall del perfil $CategoryName está desactivado: no bloquea nada, pero las reglas de firewall del perfil Dominio (locales y de GPO) no se aplican." }
    if (-not $Impact.Evaluated) { return "No se ha podido calcular qué bloquea el firewall ($($Impact.Note))." }
    $portList = { param($Ports) Join-SpanishList @($Ports | ForEach-Object { if ($_.Port -eq 'RPC') { 'RPC dinámico' } else { "$($_.Port)/$($_.Protocol)" } }) }
    $partial = if ($Impact.Partial.Count -gt 0) { " Solo queda abierto para algunas direcciones (p. ej., la misma subred): $(& $portList $Impact.Partial)." } else { '' }
    if ($Impact.Blocked.Count -eq 0) { return "Con las reglas actuales, el firewall del perfil $CategoryName no bloquea del todo ningún puerto de AD que el perfil Dominio permita; aun así, las reglas de firewall del perfil Dominio (locales y de GPO) no se aplican.$partial" }
    $effects = if ($Impact.Effects.Count -gt 0) { ": $(Join-SpanishList $Impact.Effects)" } else { '' }
    return "Con el perfil $CategoryName, el firewall bloquea $($Impact.Blocked.Count) puerto(s) de AD que el perfil Dominio permite ($(& $portList $Impact.Blocked))$effects.$partial"
}

# Tabla de los puertos bloqueados por el perfil actual (opción 1 y opción 101)
function Show-FirewallProfileImpact {
    param($Impact, [string]$CategoryName, [int]$Indent = 2)
    $pad = ' ' * $Indent
    $text = Get-FirewallImpactText -Impact $Impact -CategoryName $CategoryName
    $color = if ($Impact.Blocked.Count -gt 0) { 'Red' } else { 'Yellow' }
    Write-Host "$pad$text" -ForegroundColor $color
    if ($Impact.Blocked.Count + $Impact.Partial.Count -gt 0) {
        @($Impact.Blocked) + @($Impact.Partial) | Select-Object @{ n = 'Puerto'; e = { if ($_.Port -eq 'RPC') { 'dinámicos' } else { $_.Port } } }, @{ n = 'Protocolo'; e = { $_.Protocol } },
            @{ n = 'Uso'; e = { $_.Name } }, @{ n = "Con el perfil $CategoryName"; e = { if ($Impact.Blocked -contains $_) { 'bloqueado' } else { 'solo algunas direcciones' } } }, @{ n = 'Con el perfil Dominio'; e = { 'permitido' } } |
            Format-Table -AutoSize | Out-String -Width 200 | ForEach-Object { $_.TrimEnd() -split "`r?`n" } | Where-Object { $_ } |
            ForEach-Object { Write-Host "$pad  $_" }
        Write-Host "$pad  (Predicción a partir de las reglas del firewall de Windows, locales y de GPO; no ve firewalls de terceros.)" -ForegroundColor DarkGray
    }
}

# Aviso del arranque si la tarjeta principal no tiene el perfil Dominio. Devuelve $true si lo ha mostrado.
function Show-NetworkProfileStartupWarning {
    if (-not (Test-NetworkProfileRepairNeeded)) { return $false }
    $state = $script:NetworkProfile
    $name = Get-NetworkCategoryName $state.Category
    Write-Host ""
    Write-Host "AVISO: la tarjeta de red '$($state.Alias)' tiene el perfil $name, no Dominio." -ForegroundColor Yellow
    Write-Host "       Con ese perfil no se aplican las reglas de firewall del perfil Dominio: pueden fallar la replicación, las GPO y la" -ForegroundColor Yellow
    Write-Host "       administración remota. Suele pasar cuando el DC arranca antes de poder localizar otro DC." -ForegroundColor Yellow
    $impact = Get-FirewallProfileImpact -Category $state.Category
    Write-Host "       $(Get-FirewallImpactText -Impact $impact -CategoryName $name)" -ForegroundColor Yellow
    $uptime = try { (Get-Date) - (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { $null }
    if ($uptime -and $uptime.TotalMinutes -lt 5) {
        Write-Host "       Este equipo arrancó hace $([int]$uptime.TotalMinutes) min: Windows puede estar identificando aún la red. Si sigue así en unos minutos, repáralo." -ForegroundColor Yellow
    }
    Write-Host "       Repáralo con la opción 101 del menú (resaltada)." -ForegroundColor Yellow
    Write-Log AVISO "La tarjeta '$($state.Alias)' tiene el perfil de red $name, no Dominio. $(Get-FirewallImpactText -Impact $impact -CategoryName $name)"
    return $true
}

# Cómo se ha entrado en esta sesión: 'RDP', 'Remota' (WinRM, SSH: no hay escritorio) o 'Consola'. Se pregunta a Windows:
# la variable SESSIONNAME no cambia en un proceso ya abierto si la sesión de la consola se retoma por RDP. Los programas de
# acceso remoto (AnyDesk, TeamViewer...) y las consolas de Hyper-V o iLO se ven igual: 'Consola'.
function Get-SessionAccess {
    if ($Host.Name -eq 'ServerRemoteHost' -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) { return 'Remota' }
    try {
        if (-not ('ConfigNuevoDC.SessionInfo' -as [type])) {
            Add-Type -Namespace ConfigNuevoDC -Name SessionInfo -MemberDefinition '[DllImport("user32.dll")] public static extern int GetSystemMetrics(int index);' -ErrorAction Stop
        }
        # SM_REMOTESESSION
        if ([ConfigNuevoDC.SessionInfo]::GetSystemMetrics(0x1000) -ne 0) { return 'RDP' }
        return 'Consola'
    }
    catch {
        if ("$env:SESSIONNAME" -eq 'Console') { return 'Consola' }
        return 'RDP'
    }
}

# Espera a que la tarjeta tenga el perfil Dominio, mostrando un punto cada 3 s. Devuelve $true si lo consigue.
function Wait-NetworkDomainProfile {
    param([Parameter(Mandatory)][int]$InterfaceIndex, [int]$Seconds = 60)
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        Start-Sleep -Seconds 3
        $current = Get-NetConnectionProfile -InterfaceIndex $InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($current -and "$($current.NetworkCategory)" -eq 'DomainAuthenticated') { Write-Host ''; return $true }
        Write-Host '.' -NoNewline
    } while ((Get-Date) -lt $deadline)
    Write-Host ''
    return $false
}

# Opción 101: provoca que Windows vuelva a detectar la red de la tarjeta principal, de menos a más intrusivo, y se para
# en cuanto tiene el perfil Dominio: 1) añade y quita una ruta temporal; 2) reinicia el servicio que detecta la red (hasta
# Windows Server 2019; desde 2022 no se deja parar);
# 3) desactiva y activa la tarjeta (corta la red unos segundos). Antes del paso 3 deja programada una tarea que vuelve
# a activar la tarjeta a los 2 minutos, por si no volviera; si vuelve, la borra. Funciona en modo limitado.
function Invoke-NetworkProfileRepair {
    Write-Host ""
    Write-Host "=== Reparar el perfil de red de la tarjeta ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la tarea: reparar el perfil de red."
    $state = Update-NetworkProfileStatus
    if ($state.Error) {
        Write-Host "ERROR: no se pudo leer el perfil de red: $($state.Error)" -ForegroundColor Red
        Write-Log ERROR "Perfil de red: no se pudo leer: $($state.Error)"
        return
    }
    if ($state.IsDomain) {
        Write-Host "La tarjeta '$($state.Alias)' ya tiene el perfil Dominio: no hay nada que reparar." -ForegroundColor Green
        return
    }
    $context = Get-RunContext
    $alias = $state.Alias
    $index = $state.InterfaceIndex
    $from = Get-NetworkCategoryName $state.Category
    Write-Host "Tarjeta '$alias': perfil $from$(if ($state.NetworkName) { " (red '$($state.NetworkName)')" })." -ForegroundColor Yellow
    Show-FirewallProfileImpact -Impact (Get-FirewallProfileImpact -Category $state.Category) -CategoryName $from -Indent 0
    # Paso 2: reiniciar NlaSvc (y con él netprofm, que depende de él). Desde Windows Server 2022 (compilación 20348)
    # netprofm no acepta que lo paren (error 1061, comprobado en 2022 y 2025): ese paso no se puede dar y se salta.
    $serviceName = 'NlaSvc'
    $serviceRestartable = $context.OsBuild -lt 20348
    Write-Host ""
    Write-Host "Windows asigna el perfil Dominio cuando, tras un cambio en la red, localiza un DC por DNS y se conecta a él por LDAP."
    Write-Host "No se puede asignar a mano: se provoca que vuelva a detectarlo, de menos a más intrusivo, y se para en cuanto lo consigue:"
    Write-Host "  1. Añadir y quitar una ruta temporal hacia $($script:NetworkProbePrefix -replace '/32$', '') (dirección de documentación). No corta la conexión."
    if ($serviceRestartable) { Write-Host "  2. Reiniciar el servicio 'Reconocimiento de ubicación de red' (NlaSvc). No corta la conexión." }
    else { Write-Host "  2. Reiniciar el servicio de detección de red: no se puede desde Windows Server 2022 (no se deja parar); se salta." -ForegroundColor DarkGray }
    Write-Host "  3. Desactivar y activar la tarjeta. Corta la red unos segundos; se pide confirmación aparte."
    Write-Host ""
    if (-not (Read-YesNo $(if ($serviceRestartable) { "¿Intentar los pasos 1 y 2?" } else { "¿Intentar el paso 1?" }))) {
        Write-Log INFO "El operador decidió no reparar el perfil de red."
        return
    }

    $repaired = $false
    $method = $null
    $adapterDown = $false
    $declined = $false
    # --- Paso 1: ruta temporal (solo en memoria, no persiste al reiniciar) ---
    try {
        Write-Log ACCION "Perfil de red: ruta temporal $($script:NetworkProbePrefix) en la tarjeta '$alias' para que Windows vuelva a detectar la red."
        Remove-NetRoute -DestinationPrefix $script:NetworkProbePrefix -Confirm:$false -ErrorAction SilentlyContinue
        $nextHop = if ($state.Gateway) { $state.Gateway } else { '0.0.0.0' }
        New-NetRoute -DestinationPrefix $script:NetworkProbePrefix -InterfaceIndex $index -NextHop $nextHop -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
        Start-Sleep -Seconds 2
        Remove-NetRoute -DestinationPrefix $script:NetworkProbePrefix -InterfaceIndex $index -Confirm:$false -ErrorAction Stop
        Write-Host "  1. Ruta temporal añadida y quitada. Esperando a que Windows identifique la red (hasta 60 s)" -NoNewline
        if (Wait-NetworkDomainProfile -InterfaceIndex $index -Seconds 60) { $repaired = $true; $method = 'añadiendo y quitando una ruta temporal' }
        else { Write-Host "     Sigue sin el perfil Dominio." -ForegroundColor Yellow }
    }
    catch {
        Write-Host ''
        Write-Host "  1. No se pudo añadir la ruta temporal: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Log AVISO "Perfil de red: no se pudo añadir la ruta temporal: $($_.Exception.Message)"
        Remove-NetRoute -DestinationPrefix $script:NetworkProbePrefix -Confirm:$false -ErrorAction SilentlyContinue
    }

    # --- Paso 2: reiniciar el servicio que detecta la red (y volver a arrancar los que dependen de él) ---
    if (-not $repaired -and $serviceRestartable) {
        try {
            Write-Log ACCION "Perfil de red: reiniciando el servicio $serviceName."
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            $dependents = @($service.DependentServices | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
            Restart-Service -Name $serviceName -Force -ErrorAction Stop
            foreach ($dependent in $dependents) {
                if ((Get-Service -Name $dependent -ErrorAction SilentlyContinue).Status -ne 'Running') { Start-Service -Name $dependent -ErrorAction SilentlyContinue }
            }
            Write-Host "  2. Servicio $serviceName reiniciado. Esperando a que Windows identifique la red (hasta 60 s)" -NoNewline
            if (Wait-NetworkDomainProfile -InterfaceIndex $index -Seconds 60) { $repaired = $true; $method = "reiniciando el servicio $serviceName" }
            else { Write-Host "     Sigue sin el perfil Dominio." -ForegroundColor Yellow }
        }
        catch {
            Write-Host "  2. No se pudo reiniciar el servicio $($serviceName): $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Log AVISO "Perfil de red: no se pudo reiniciar el servicio $($serviceName): $($_.Exception.Message)"
        }
    }

    # --- Paso 3: desactivar y activar la tarjeta ---
    if (-not $repaired) {
        Write-Host ""
        Write-Host "  El paso 3 desactiva la tarjeta '$alias' y la vuelve a activar: la red de este DC se corta unos segundos."
        Write-Host "  Las sesiones SMB y la replicación en curso se cortan y se reintentan solas."
        $access = Get-SessionAccess
        if ($access -ne 'Consola') {
            if ($access -eq 'RDP') { Write-Host "  Estás conectado por Escritorio remoto: la sesión se cortará y se recuperará al volver a conectar; el script sigue." -ForegroundColor Yellow }
            else { Write-Host "  Estás conectado por la red (WinRM o SSH): la sesión puede cortarse y, con ella, el script a medias. Mejor desde la consola." -ForegroundColor Yellow }
            Write-Host "  Si la tarjeta no volviera, una tarea programada la reactiva a los 2 minutos; si aun así no vuelve, hará falta la consola." -ForegroundColor Yellow
            $go = (Read-Host "  Escribe RECONECTAR para hacerlo (Enter = no)").Trim() -eq 'RECONECTAR'
        }
        else {
            Write-Host "  Desde la consola (Hyper-V, iLO) no lo notarás. Si has entrado con AnyDesk, TeamViewer u otro programa que use la red, la" -ForegroundColor Yellow
            Write-Host "  conexión se cortará hasta que vuelva la tarjeta (si no vuelve, una tarea programada la reactiva a los 2 minutos)." -ForegroundColor Yellow
            $go = Read-YesNo "  ¿Desactivar y activar la tarjeta '$alias'?"
        }
        if (-not $go) {
            $declined = $true
            Write-Log INFO "El operador decidió no reconectar la tarjeta '$alias'."
        }
        else {
            $taskRegistered = $false
            # Por su identificador y no por su nombre: en -Name, un corchete o un asterisco serían un comodín
            $getAdapter = { @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceGuid -eq $adapterGuid }) | Select-Object -First 1 }
            $adapterGuid = $null
            try {
                $adapterGuid = "$((Get-NetAdapter -InterfaceIndex $index -ErrorAction Stop | Select-Object -First 1).InterfaceGuid)"
                if (-not $adapterGuid) { throw 'no se encuentra la tarjeta' }
                # Red de seguridad: si la tarjeta no volviera, esta tarea la reactiva a los 2 minutos (como SYSTEM). Lo repite
                # cada 2 minutos durante media hora, también con batería (un SAI) o si el servidor se reinicia entretanto, y se
                # borra sola cuando la tarjeta ha vuelto
                $taskCommand = "Get-NetAdapter | Where-Object { `$_.InterfaceGuid -eq '$adapterGuid' } | Enable-NetAdapter -Confirm:`$false; Start-Sleep -Seconds 20; " +
                    "if (Get-NetAdapter | Where-Object { `$_.InterfaceGuid -eq '$adapterGuid' -and `$_.Status -eq 'Up' }) { Unregister-ScheduledTask -TaskName '$($script:NetworkRepairTaskName)' -Confirm:`$false }"
                # En XML: en 2012 R2, New-ScheduledTaskTrigger devuelve un objeto de otro tipo, sin fecha de caducidad
                $taskProgram = [System.Security.SecurityElement]::Escape("$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe")
                $taskArguments = [System.Security.SecurityElement]::Escape("-NoProfile -NonInteractive -Command `"$taskCommand`"")
                $taskXml = '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">' +
                    '<Triggers><TimeTrigger><Repetition><Interval>PT2M</Interval><Duration>PT30M</Duration></Repetition>' +
                    "<StartBoundary>$((Get-Date).AddMinutes(2).ToString('s'))</StartBoundary><EndBoundary>$((Get-Date).AddDays(1).ToString('s'))</EndBoundary></TimeTrigger></Triggers>" +
                    '<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>' +
                    '<Settings><StartWhenAvailable>true</StartWhenAvailable><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><DeleteExpiredTaskAfter>PT5M</DeleteExpiredTaskAfter></Settings>' +
                    "<Actions Context=`"Author`"><Exec><Command>$taskProgram</Command><Arguments>$taskArguments</Arguments></Exec></Actions></Task>"
                Register-ScheduledTask -TaskName $script:NetworkRepairTaskName -Xml $taskXml -Force -ErrorAction Stop | Out-Null
                $taskRegistered = $true
                Write-Log ACCION "Perfil de red: tarea '$($script:NetworkRepairTaskName)' programada para reactivar '$alias' a los 2 minutos si no vuelve."
            }
            catch {
                Write-Host "  No se pudo programar la tarea de seguridad: $($_.Exception.Message)" -ForegroundColor Yellow
                Write-Log AVISO "Perfil de red: no se pudo programar la tarea de seguridad: $($_.Exception.Message)"
                # Sin los datos de la tarjeta no se reconecta de ningún modo (se dice abajo)
                if ($adapterGuid -and -not (Read-YesNo "  ¿Reconectar la tarjeta igualmente, sin la tarea de seguridad?")) { $go = $false; $declined = $true }
            }
            if ($go -and -not $adapterGuid) {
                Write-Host "  No se puede reconectar la tarjeta '$alias': no se han podido leer sus datos." -ForegroundColor Red
                Write-Log ERROR "Perfil de red: no se pudieron leer los datos de la tarjeta '$alias'; no se desactiva."
            }
            elseif ($go) {
                Write-Log ACCION "Perfil de red: desactivando y activando la tarjeta '$alias'."
                $adapter = & $getAdapter
                $disableFailed = $false
                # La activación va en el finally: se hace aunque se interrumpa con Ctrl+C
                try {
                    Disable-NetAdapter -InputObject $adapter -Confirm:$false -ErrorAction Stop
                    Start-Sleep -Seconds 3
                }
                catch {
                    $disableFailed = $true
                    Write-Host "  No se pudo desactivar la tarjeta: $($_.Exception.Message)" -ForegroundColor Red
                    Write-Log ERROR "Perfil de red: no se pudo desactivar la tarjeta '$alias': $($_.Exception.Message)"
                }
                finally {
                    try { Enable-NetAdapter -InputObject $adapter -Confirm:$false -ErrorAction Stop }
                    catch { Write-Log ERROR "Perfil de red: no se pudo activar la tarjeta '$alias': $($_.Exception.Message)" }
                }
                $deadline = (Get-Date).AddSeconds(30)
                do {
                    Start-Sleep -Seconds 2
                    $current = & $getAdapter
                    $adapterUp = "$($current.Status)" -eq 'Up'
                    # Si sigue desactivada, se vuelve a pedir
                    if ($current -and "$($current.Status)" -eq 'Disabled') { try { Enable-NetAdapter -InputObject $current -Confirm:$false -ErrorAction Stop } catch { Write-Log AVISO "Perfil de red: nuevo intento de activar la tarjeta '$alias': $($_.Exception.Message)" } }
                } until ($adapterUp -or (Get-Date) -gt $deadline)
                if ($adapterUp -and $disableFailed) {
                    if ($taskRegistered) { Unregister-ScheduledTask -TaskName $script:NetworkRepairTaskName -Confirm:$false -ErrorAction SilentlyContinue }
                    Write-Host "  3. La tarjeta no se ha reconectado: sigue como estaba." -ForegroundColor Yellow
                }
                elseif ($adapterUp) {
                    if ($taskRegistered) { Unregister-ScheduledTask -TaskName $script:NetworkRepairTaskName -Confirm:$false -ErrorAction SilentlyContinue }
                    Write-Host "  3. Tarjeta reconectada. Esperando a que Windows identifique la red (hasta 90 s)" -NoNewline
                    if (Wait-NetworkDomainProfile -InterfaceIndex $index -Seconds 90) { $repaired = $true; $method = 'desactivando y activando la tarjeta' }
                    else { Write-Host "     Sigue sin el perfil Dominio." -ForegroundColor Yellow }
                }
                else {
                    $adapterDown = $true
                    $taskText = if ($taskRegistered) { " La tarea '$($script:NetworkRepairTaskName)' la reactivará a los 2 minutos." } else { '' }
                    Write-Host "  3. La tarjeta '$alias' no ha vuelto a ponerse en marcha en 30 s.$taskText" -ForegroundColor Red
                    Write-Log FALLO "Perfil de red: la tarjeta '$alias' no ha vuelto en 30 s tras reconectarla.$taskText"
                    Add-SessionChange "Tarjeta '$alias' desactivada y activada para reparar el perfil de red: no ha vuelto en 30 s.$taskText"
                }
            }
            elseif ($taskRegistered) {
                Unregister-ScheduledTask -TaskName $script:NetworkRepairTaskName -Confirm:$false -ErrorAction SilentlyContinue
            }
        }
    }

    $state = Update-NetworkProfileStatus
    # Con dos tarjetas, la principal puede ser ahora la otra: solo cuenta el perfil de la que se ha reparado
    $sameAdapter = $state.InterfaceIndex -eq $index
    Write-Host ""
    if ($adapterDown) {
        # La tarjeta no ha vuelto tras el paso 3: lo primero es que vuelva (lo hará la tarea, si se pudo programar)
        $howText = if ($taskRegistered) { "la reactivará la tarea '$($script:NetworkRepairTaskName)' a los 2 minutos" } else { "actívala desde la consola del servidor (Hyper-V, iLO): Enable-NetAdapter -Name '$alias'" }
        Write-Status AVISO "la tarjeta '$alias' sigue desactivada: $howText. Cuando vuelva, si no tiene el perfil Dominio, repite la opción 101." -Indent 0
    }
    elseif ($repaired -or ($state.IsDomain -and $sameAdapter)) {
        if (-not $method) { $method = 'durante la reparación' }
        Write-Status OK "la tarjeta '$alias' tiene ahora el perfil Dominio ($method).$(if ($state.IsDomain) { ' La opción 101 desaparece del menú.' })" -Indent 0
        Write-Status INFO "Repite $(Get-HealthOptionText) para comprobar la replicación. Si vuelve a pasar al reiniciar, revisa el orden de los servidores DNS de la tarjeta ($(if (Test-LegacyDc) { 'Get-DnsClientServerAddress' } else { 'opción 5' }))."
        Add-SessionChange "Perfil de red de la tarjeta '$alias': de $from a Dominio, $method."
    }
    else {
        $category = if ($sameAdapter) { "$($state.Category)" } else { "$((Get-NetConnectionProfile -InterfaceIndex $index -ErrorAction SilentlyContinue | Select-Object -First 1).NetworkCategory)" }
        $now = Get-NetworkCategoryName $category
        $nowText = if ($category) { "sigue con el perfil $now" } else { 'no tiene perfil de red (Windows aún la está identificando o no ve la red)' }
        Write-Status AVISO "la tarjeta '$alias' $nowText.$(if ($declined) { ' No se ha hecho el paso 3 (desactivar y activar la tarjeta), el que más veces lo resuelve: repite la opción 101 cuando se pueda cortar la red unos segundos.' })" -Indent 0
        Write-Host "  Puede que Windows no localice un DC desde esta tarjeta. Revisa:"
        Write-Host "   - que este equipo localiza un DC de su dominio: nltest /dsgetdc:$((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).Domain) /force"
        Write-Host "   - los servidores DNS de la tarjeta ($(if (Test-LegacyDc) { 'Get-DnsClientServerAddress' } else { 'opción 5' })): el preferido debe responder y resolver el dominio;"
        Write-Host "   - el registro 'Microsoft-Windows-NetworkProfile/Operational' (Visor de eventos)."
        Write-Host "  Más información: $($script:NetworkProfileDocUrl)" -ForegroundColor DarkCyan
        Add-SessionChange "Intento de reparar el perfil de red de la tarjeta '$alias'$(if ($declined) { ', sin desactivarla y activarla' }): $nowText."
    }
}

# Gravedad de un desfase horario: hasta 5 s es lo normal; a partir de ahí hay algo que no sincroniza bien, aunque Kerberos
# admita hasta 300 s
function Get-TimeOffsetLevel {
    param([double]$Offset)
    $seconds = [Math]::Abs($Offset)
    if ($seconds -gt 300) { return 'FALLO' }
    if ($seconds -gt 5) { return 'AVISO' }
    return 'OK'
}

# Titulares de infraestructura de las particiones DNS del dominio y del bosque (DomainDnsZones y ForestDnsZones). Son
# aparte de los cinco roles FSMO y nadie los traspasa: si el titular era un DC retirado a la fuerza, el valor apunta a un
# objeto eliminado, y fallan 'adprep /rodcprep' y, a veces, la degradación del siguiente DC.
# State: 'OK', 'Retirado', 'NoExiste' (el dominio no tiene esa partición) o 'SinLeer'.
$script:DnsPartitionOwnerUrl = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/error-run-adprep-rodcprep-command'
function Get-DnsPartitionOwners {
    $dcParam = Get-LocalDcParam
    $domainDn = (Get-ADDomain -ErrorAction Stop).DistinguishedName
    $rootDse = Get-ADRootDSE -ErrorAction Stop
    foreach ($partition in "DC=DomainDnsZones,$domainDn", "DC=ForestDnsZones,$($rootDse.rootDomainNamingContext)") {
        $item = [PSCustomObject]@{ Partition = $partition; Name = ($partition -split ',')[0] -replace '^DC=', ''; Owner = $null; State = 'SinLeer'; Reason = $null }
        try {
            $crossRef = @(Get-ADObject -SearchBase "CN=Partitions,$($rootDse.configurationNamingContext)" -LDAPFilter "(&(objectClass=crossRef)(nCName=$(ConvertTo-LdapFilterText $partition)))" -Properties 'msDS-NC-Replica-Locations' @dcParam -ErrorAction Stop) | Select-Object -First 1
            if (-not $crossRef) { $item.State = 'NoExiste'; $item; continue }
            # Este DC puede no tener la partición (no es servidor DNS): entonces se pregunta a uno que sí la tenga
            $servers = @(@{ p = $dcParam }) + @($crossRef.'msDS-NC-Replica-Locations' | Where-Object { $_ } | ForEach-Object { @{ dsa = "$_" } })
            $ownerDn = $null
            $asked = 0
            foreach ($server in $servers) {
                $target = $server.p
                if (-not $target) {
                    if ($asked -ge 3) { break }
                    $hostName = try { (Get-ADObject -Identity ($server.dsa -replace '^CN=NTDS Settings,', '') -Properties dNSHostName @dcParam -ErrorAction Stop).dNSHostName } catch { $null }
                    if (-not $hostName -or $hostName -eq $dcParam.Server -or -not (Test-TcpPort -ComputerName $hostName -Port 9389)) { continue }
                    $asked++
                    $target = @{ Server = $hostName }
                }
                try {
                    $ownerDn = "$((Get-ADObject -Identity "CN=Infrastructure,$partition" -Properties fSMORoleOwner @target -ErrorAction Stop).fSMORoleOwner)"
                    $item.Reason = $null
                    break
                }
                catch { $item.Reason = $_.Exception.Message }
            }
            if ($item.Reason) { $item; continue }
            if (-not $ownerDn) { $item.State = 'Retirado'; $item.Reason = 'no tiene titular'; $item; continue }
            $item.Owner = (($ownerDn -split '(?<!\\),')[1]) -replace '^CN=', '' -replace '(\\0A|\n)DEL:.*$', ''
            if ($ownerDn -match '(\\0A|\n)DEL:') { $item.State = 'Retirado'; $item.Reason = "era $($item.Owner), un DC ya retirado"; $item; continue }
            try { $null = Get-ADObject -Identity $ownerDn @dcParam -ErrorAction Stop; $item.State = 'OK' }
            catch {
                if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') { $item.State = 'Retirado'; $item.Reason = "era $($item.Owner), un DC que ya no existe" }
                else { $item.Reason = $_.Exception.Message }
            }
        }
        catch { $item.Reason = $_.Exception.Message }
        $item
    }
}

# Fecha de la última replicación correcta, en texto. AD guarda un cero (01/01/1601) si nunca se ha completado ninguna.
function Format-ReplicationDate {
    param($Date)
    if ($Date -is [datetime] -and $Date.Year -gt 1601) { return $Date.ToString('dd/MM/yyyy HH:mm') }
    return 'nunca'
}

# Última replicación correcta desde cada DC (FQDN -> fecha) según el vector de actualización de $Server: incluye a los que
# no son sus vecinos directos, cuyos cambios le llegan a través de otros
function Get-UpToDatenessDates {
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][hashtable]$NtdsToHost)
    $dates = @{}
    try {
        foreach ($row in @(Get-ADReplicationUpToDatenessVectorTable -Target $Server -EnumerationServer $Server -Partition * -ErrorAction Stop)) {
            $source = if ($row.Partner) { $NtdsToHost["$($row.Partner)"] }
            # 01/01/1601: AD guarda un cero cuando nunca se ha completado una replicación
            if ($source -and $row.LastReplicationSuccess -and $row.LastReplicationSuccess.Year -gt 1601 -and (-not $dates.ContainsKey($source) -or $row.LastReplicationSuccess -gt $dates[$source])) { $dates[$source] = $row.LastReplicationSuccess }
        }
    }
    catch { Write-Log INFO "No se pudo leer el vector de actualización de '$Server': $($_.Exception.Message)" }
    return $dates
}

# Versión de una GPO en SYSVOL (GPT.INI): $null si no está su carpeta o su GPT.INI, -1 si no se pudo leer
function Get-GptVersion {
    param([Parameter(Mandatory)][string]$PoliciesPath, [Parameter(Mandatory)][string]$Id)
    $ini = Join-Path (Join-Path $PoliciesPath $Id) 'GPT.INI'
    try {
        if (-not (Test-Path -LiteralPath $ini -ErrorAction Stop)) { return $null }
        $line = Select-String -LiteralPath $ini -Pattern '^\s*Version\s*=\s*(\d+)' -ErrorAction Stop | Select-Object -First 1
        if ($line) { return [int64]$line.Matches[0].Groups[1].Value }
        return [int64]0
    }
    catch { return [int64]-1 }
}

# GPO cuya versión en AD no es la de su GPT.INI en el SYSVOL de este DC: una replicación de SYSVOL parada sin errores solo
# se ve así (21/12, laboratorio legado). Si hay diferencias, se mira también el SYSVOL del PDC: si allí está al día, a este
# DC no le llega; si allí está igual, la GPO se quedó a medias al editarla o el que no replica es el PDC.
function Compare-GpoVersions {
    param([string]$Pdc)
    $result = [PSCustomObject]@{ Checked = $false; Total = 0; Items = @(); PdcRead = $false; Error = $null }
    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $dcParam = Get-LocalDcParam
        $sysvol = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SysVol' -ErrorAction Stop).SysVol
        $policies = Join-Path $sysvol "$($domain.DNSRoot)\Policies"
        if (-not (Test-Path -LiteralPath $policies)) { throw "no existe $policies" }
        $gpos = @(Get-ADObject -SearchBase "CN=Policies,CN=System,$($domain.DistinguishedName)" -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties versionNumber, displayName @dcParam -ErrorAction Stop)
        $result.Total = $gpos.Count
        $items = New-Object System.Collections.Generic.List[psobject]
        foreach ($gpo in $gpos) {
            $fileVersion = Get-GptVersion -PoliciesPath $policies -Id $gpo.Name
            if ($null -ne $fileVersion -and $fileVersion -eq [int64]$gpo.versionNumber) { continue }
            $items.Add([PSCustomObject]@{ Id = $gpo.Name; Name = $(if ($gpo.displayName) { $gpo.displayName } else { $gpo.Name }); AdVersion = [int64]$gpo.versionNumber; FileVersion = $fileVersion; PdcVersion = $null })
        }
        $result.Items = @($items | Sort-Object Name)
        $result.Checked = $true
        if ($result.Items.Count -gt 0 -and $Pdc -and $Pdc -ne (Get-LocalFqdn) -and (Test-TcpPort -ComputerName $Pdc -Port 445)) {
            $remote = "\\$Pdc\SYSVOL\$($domain.DNSRoot)\Policies"
            if (Test-Path -LiteralPath $remote -ErrorAction SilentlyContinue) {
                $result.PdcRead = $true
                foreach ($item in @($result.Items | Select-Object -First 20)) { $item.PdcVersion = Get-GptVersion -PoliciesPath $remote -Id $item.Id }
            }
        }
    }
    catch { $result.Error = $_.Exception.Message }
    return $result
}

# GPO que al SYSVOL de este DC no le han llegado (o que aquí no se pueden leer) y otro DC tiene más al día: sus carpetas en ese
# DC, para buscar también en ellas, y su NETLOGON, que no tiene versión con la que compararlo. Si están igual en todos, no hay
# más que leer: son GPO a medio editar. Problem: lo que impide asegurar que se ha mirado todo.
function Get-FresherSysvolRoots {
    param([Parameter(Mandatory)][string]$DnsRoot, [string[]]$OtherDcs = @())
    $result = [PSCustomObject]@{ Roots = @(); Names = @(); Dcs = @(); Problem = $null }
    $state = Compare-GpoVersions
    if (-not $state.Checked) {
        $result.Problem = "no se ha podido comparar la versión de las GPO entre AD y el SYSVOL de este DC ($($state.Error))"
        return $result
    }
    # Una copia más nueva que AD no está atrasada
    $behind = @($state.Items | Where-Object { $null -eq $_.FileVersion -or $_.FileVersion -lt $_.AdVersion })
    if ($behind.Count -eq 0) { return $result }
    $best = @{}
    $badRemote = @{}
    $unread = New-Object System.Collections.Generic.List[string]
    foreach ($dcName in @($OtherDcs | Where-Object { $_ })) {
        $pending = @($behind | Where-Object { -not $best.ContainsKey($_.Id) -or $best[$_.Id].Version -lt $_.AdVersion })
        if ($pending.Count -eq 0) { break }
        $policies = "\\$dcName\SYSVOL\$DnsRoot\Policies"
        if (-not (Test-TcpPort -ComputerName $dcName -Port 445) -or -not (Test-Path -LiteralPath $policies -ErrorAction SilentlyContinue)) { $unread.Add($dcName.Split('.')[0]); continue }
        foreach ($gpo in $pending) {
            $version = Get-GptVersion -PoliciesPath $policies -Id $gpo.Id
            if ($null -ne $version -and $version -lt 0) { $badRemote[$gpo.Id] = $true }
            $known = if ($best.ContainsKey($gpo.Id)) { $best[$gpo.Id].Version } elseif ($null -ne $gpo.FileVersion) { $gpo.FileVersion } else { -1 }
            if ($null -ne $version -and $version -gt $known) { $best[$gpo.Id] = [PSCustomObject]@{ Dc = $dcName; Version = $version; Name = $gpo.Name } }
        }
    }
    $result.Names = @($best.Values | ForEach-Object { $_.Name } | Sort-Object)
    $result.Dcs = @($best.Values | ForEach-Object { $_.Dc } | Sort-Object -Unique)
    $result.Roots = @(@($best.Keys | ForEach-Object { "\\$($best[$_].Dc)\SYSVOL\$DnsRoot\Policies\$_" }) + @($result.Dcs | ForEach-Object { "\\$_\NETLOGON" } | Where-Object { Test-Path -LiteralPath $_ -ErrorAction SilentlyContinue }))
    $missing = @($behind | Where-Object { -not $best.ContainsKey($_.Id) -or $best[$_.Id].Version -lt $_.AdVersion })
    $unreadable = @($missing | Where-Object { $badRemote.ContainsKey($_.Id) -or ($null -ne $_.FileVersion -and $_.FileVersion -lt 0 -and -not $best.ContainsKey($_.Id)) })
    if ($missing.Count -gt 0 -and $unread.Count -gt 0) {
        $result.Problem = "el SYSVOL de este DC no está al día con AD en $(Join-SpanishList @($missing | ForEach-Object { "$($_.Name)" }) -Max 3), y no se ha podido mirar el de $(Join-SpanishList $unread)"
    }
    elseif ($unreadable.Count -gt 0) { $result.Problem = "no se puede leer el GPT.INI de $(Join-SpanishList @($unreadable | ForEach-Object { "$($_.Name)" }) -Max 3)" }
    return $result
}

# Discos que usa AD en este DC: el del sistema y los de la base de datos (NTDS.dit), sus registros y SYSVOL, cada uno una vez
function Get-AdVolumeUsage {
    $paths = @([PSCustomObject]@{ Use = 'sistema'; Path = "$env:SystemDrive\" })
    $ntds = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
    if ($ntds.'DSA Database file') { $paths += [PSCustomObject]@{ Use = 'base de datos de AD'; Path = Split-Path $ntds.'DSA Database file' -Parent } }
    if ($ntds.'Database log files path') { $paths += [PSCustomObject]@{ Use = 'registros de AD'; Path = "$($ntds.'Database log files path')" } }
    $netlogon = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue
    if ($netlogon.SysVol) { $paths += [PSCustomObject]@{ Use = 'SYSVOL'; Path = "$($netlogon.SysVol)" } }
    $volumes = [ordered]@{}
    foreach ($item in $paths) {
        # Por la ruta: un disco puede estar montado en una carpeta, sin letra
        $volume = try { Get-Volume -FilePath $item.Path -ErrorAction Stop } catch { $null }
        if (-not $volume) { $volume = Get-Volume -DriveLetter $item.Path.Substring(0, 1) -ErrorAction Stop }
        $key = if ($volume.UniqueId) { "$($volume.UniqueId)" } else { "$($volume.DriveLetter)" }
        if (-not $volumes.Contains($key)) {
            $label = if ("$($volume.DriveLetter)".Trim([char]0, ' ')) { "$($volume.DriveLetter):" } else { $item.Path }
            $volumes[$key] = [PSCustomObject]@{ Label = $label; Uses = @(); Free = [double]$volume.SizeRemaining; Size = [double]$volume.Size }
        }
        $volumes[$key].Uses += $item.Use
    }
    return @($volumes.Values)
}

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
        # La tarjeta principal no tiene el perfil de red Dominio: la opción 2 remite a la opción 101
        NetworkNotDomain  = $false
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
        $result.Warnings.Add("Este DC arrancó hace $([int]$uptime.TotalMinutes) min: hasta que terminan de arrancar sus servicios (ADWS, hora, DFSR) algunas pruebas pueden fallar. Si hay fallos, repite $(Get-HealthOptionText) en unos minutos.")
        Write-Host "  AVISO: este DC arrancó hace $([int]$uptime.TotalMinutes) min: hasta que terminan de arrancar sus servicios (ADWS, hora, DFSR) algunas pruebas pueden fallar." -ForegroundColor Yellow
        Write-Host "         Si hay fallos, repite $(Get-HealthOptionText) en unos minutos." -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
    }

    # Perfil de red de la tarjeta: con un perfil que no sea Dominio no se aplican las reglas de firewall del perfil
    # Dominio, y los demás DCs pueden no poder replicar desde este (una cuenta creada aquí no saldría de este DC)
    $netState = Update-NetworkProfileStatus
    if ($netState.Error) {
        $result.Warnings.Add("No se pudo leer el perfil de red de la tarjeta: $($netState.Error)")
        Write-Host "  AVISO: no se pudo leer el perfil de red de la tarjeta: $($netState.Error)" -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
    }
    elseif (-not $netState.IsDomain) {
        $categoryName = Get-NetworkCategoryName $netState.Category
        $impact = Get-FirewallProfileImpact -Category $netState.Category
        $result.Success = $false
        $result.NetworkNotDomain = $true
        $result.Errors.Add("La tarjeta '$($netState.Alias)' tiene el perfil de red $categoryName, no Dominio. $(Get-FirewallImpactText -Impact $impact -CategoryName $categoryName) Repáralo con la opción 101 del menú.")
        Write-Host "  FALLO: la tarjeta '$($netState.Alias)' tiene el perfil de red $categoryName, no Dominio (repáralo con la opción 101 del menú)." -ForegroundColor Red
        Show-FirewallProfileImpact -Impact $impact -CategoryName $categoryName -Indent 9
        Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
    }
    else {
        Write-Host "  OK: la tarjeta '$($netState.Alias)' tiene el perfil de red Dominio." -ForegroundColor Green
        Write-Log OK "La tarjeta '$($netState.Alias)' tiene el perfil de red Dominio."
    }
    foreach ($other in @($netState.Others)) {
        Write-Host "  INFO: la tarjeta '$($other.Alias)' tiene el perfil $(Get-NetworkCategoryName $other.Category): es normal si no es la de la red del dominio (copias, iSCSI)." -ForegroundColor DarkGray
        Write-Log INFO "La tarjeta '$($other.Alias)' tiene el perfil $(Get-NetworkCategoryName $other.Category)."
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
    # Titulares de las particiones DNS: no son roles FSMO, pero apuntan a un DC igual que ellos. No impiden crear cuentas:
    # solo avisan
    try {
        foreach ($owner in @(Get-DnsPartitionOwners)) {
            if ($owner.State -eq 'OK') { Write-Log INFO "Titular de infraestructura de $($owner.Name): $($owner.Owner)." }
            elseif ($owner.State -eq 'NoExiste') { Write-Log INFO "La partición $($owner.Partition) no existe (zonas DNS sin integrar en AD)." }
            elseif ($owner.State -eq 'Retirado') {
                $result.Warnings.Add("El titular de infraestructura de la partición DNS $($owner.Name) no es válido ($($owner.Reason)): fallará 'adprep /rodcprep' y puede fallar la degradación de un DC. Hay que asignarlo a un DC que funcione (atributo fSMORoleOwner de CN=Infrastructure,$($owner.Partition)): $script:DnsPartitionOwnerUrl")
                Write-Host "  AVISO: el titular de infraestructura de la partición DNS $($owner.Name) no es válido ($($owner.Reason))." -ForegroundColor Yellow
                Write-Host "         Fallará 'adprep /rodcprep' y puede fallar la degradación de un DC. Asígnalo a un DC que funcione: atributo fSMORoleOwner de" -ForegroundColor Yellow
                Write-Host "         CN=Infrastructure,$($owner.Partition)" -ForegroundColor Yellow
                Write-Host "         $script:DnsPartitionOwnerUrl" -ForegroundColor DarkCyan
                Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            }
            else {
                Write-Host "  INFO: el titular de infraestructura de la partición DNS $($owner.Name) no se ha podido comprobar: $($owner.Reason)" -ForegroundColor DarkGray
                Write-Log INFO "No se pudo leer el titular de infraestructura de $($owner.Name): $($owner.Reason)"
            }
        }
    }
    catch {
        Write-Host "  INFO: los titulares de infraestructura de las particiones DNS no se han podido comprobar: $($_.Exception.Message)" -ForegroundColor DarkGray
        Write-Log INFO "No se pudieron leer los titulares de las particiones DNS: $($_.Exception.Message)"
    }
    $ridMasterDown = $roleHolders.Contains('maestro RID') -and (-not $roleHolders['maestro RID'] -or $dcState[$roleHolders['maestro RID']] -eq 'Down')
    $pdcDown = $roleHolders.Contains('emulador PDC') -and (-not $roleHolders['emulador PDC'] -or $dcState[$roleHolders['emulador PDC']] -eq 'Down')

    $blockingTests = @('Advertising', 'NetLogons', 'Services', 'SysVolCheck', 'MachineAccount', 'RidManager', 'FsmoCheck')
    # Con qué se replica SYSVOL en este DC. Durante la migración existen los dos: la carpeta de DFSR aparece en 'Preparado', con
    # SYSVOL todavía en FRS
    $readSysvolMethod = {
        $dfsrSysvol = Get-CimInstance -Namespace 'root/microsoftdfs' -ClassName DfsrReplicatedFolderInfo -Filter "ReplicatedFolderName='SYSVOL Share'" -ErrorAction SilentlyContinue
        $ntfrs = Get-Service -Name NtFrs -ErrorAction SilentlyContinue
        $sysvolState = try { Get-SysvolReplicationState -DomainDn (Get-ADDomain -ErrorAction Stop).DistinguishedName } catch { Write-Log INFO "No se pudo leer en AD cómo se replica SYSVOL: $($_.Exception.Message)"; $null }
        $localUsesDfsr = if ($sysvolState) { $sysvolState.LocalUsesDfsr }
        if ($null -eq $localUsesDfsr) { $localUsesDfsr = if ($dfsrSysvol) { $true } elseif ("$($ntfrs.Status)" -eq 'Running') { $false } }
        $frsSysvol = $localUsesDfsr -eq $false
    }
    . $readSysvolMethod
    # VerifyReferences: que este DC tenga bien sus objetos de replicación (FRS o DFSR) y su cuenta de equipo
    $eventTests    = @('SystemLog') + @(if ($frsSysvol) { 'FrsEvent' }) + @(if (-not $frsSysvol -or $dfsrSysvol) { 'DFSREvent' }) + @('KccEvent')
    $warningTests  = @('VerifyReferences') + $eventTests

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
        # Las fechas de los eventos llegan en formato americano en cualquier idioma ("Hora de creación: 12/22/2026   09:04:55")
        $testLines = @(& dcdiag /q "/test:$test" 2>&1 | Where-Object { "$_" -match '\S' } | ForEach-Object { "$_" -replace '\b(\d\d)/(\d\d)/(\d{4})(\s+\d\d:\d\d:\d\d)', '$2/$1/$3$4' })
        $logText = @($testLines | ForEach-Object { $_.Trim() }) -join ' | '

        if (-not $testLines) {
            Write-Host "  OK: $test" -ForegroundColor Green
            Write-Log OK "dcdiag: prueba '$test' superada."
            continue
        }

        if ($isBlocking) {
            $result.Success = $false
            # Texto de dcdiag en español e inglés: "no se está anunciando como un servidor horario" / "is not advertising as a time
            # server". Con un nombre de DC largo, la línea se parte por cualquier sitio: se busca en el texto seguido. Si además no
            # se anuncia como otra cosa (KDC, catálogo global), la hora no es la causa
            $joinedText = @($testLines | ForEach-Object { $_.Trim() }) -join ' '
            if ($test -eq 'Advertising' -and $joinedText -match 'servidor\s+horario|time\s+server' -and
                [regex]::Matches($joinedText, 'no\s+se\s+est.{1,2}\s+anunciando|not\s+advertising').Count -le 1) { $result.TimeNotAdvertised = $true }
            $result.Errors.Add("dcdiag: la prueba '$test' ha fallado$(if ($test -eq 'Advertising' -and $result.TimeNotAdvertised) { ': este DC no se anuncia como servidor de hora' }) (detalle en el log).")
            Write-Host "  FALLO: $test" -ForegroundColor Red
            $testLines | ForEach-Object { Write-Host "    $_" -ForegroundColor Red }
            if ($test -eq 'Advertising' -and $result.TimeNotAdvertised) {
                Write-Host "    Este DC no se anuncia como servidor de hora. Es normal unos minutos después de arrancar el DC o su servicio de hora: espera y" -ForegroundColor Red
                Write-Host "    repite. Si sigue igual, revisa su hora ($(Get-TimeFixText -External:($roleHolders['emulador PDC'] -and $roleHolders['emulador PDC'] -eq (Get-LocalFqdn) -and (-not $domainInfo -or -not $forestInfo -or $domainInfo.DNSRoot -eq $forestInfo.RootDomain))))." -ForegroundColor Red
            }
            Write-Log FALLO "dcdiag: la prueba '$test' ha fallado: $logText"
        }
        elseif ($test -notin $eventTests) {
            $result.Warnings.Add("dcdiag: la prueba '$test' ha fallado (no bloqueante; detalle en el log).")
            Write-Host "  AVISO: $test (no bloqueante)" -ForegroundColor Yellow
            $testLines | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow }
            Write-Log AVISO "dcdiag: la prueba '$test' ha fallado (no bloqueante): $logText"
        }
        else {
            $result.Warnings.Add("dcdiag: la prueba '$test' ha encontrado eventos de error/aviso recientes (no bloqueante).")
            Write-Host "  AVISO: $test (eventos recientes, no bloqueante)" -ForegroundColor Yellow
            # Pueden ser decenas de veces el mismo evento: los primeros bastan, y el log los tiene todos
            $testLines | Select-Object -First 24 | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow }
            if ($testLines.Count -gt 24) { Write-Host "    ... y $($testLines.Count - 24) línea(s) más (todas en el log)." -ForegroundColor Yellow }
            Write-Log AVISO "dcdiag: la prueba '$test' tiene eventos recientes (no bloqueante): $logText"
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
    $halfCleaned = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $nameless = @()
    $unlinked = @()
    try {
        # Al propio DC y, si no responde, al localizador (sin -Server falla si este DC aún no se anuncia; Get-LocalDcServer)
        $dcParam = Get-LocalDcParam
        $dcObjects = @(try { Get-ADDomainController -Filter * @dcParam -ErrorAction Stop } catch { if ($dcParam.Count -gt 0) { Get-ADDomainController -Filter * -ErrorAction Stop } else { throw } })
        if (@($dcObjects | Where-Object { $_.IsReadOnly }).Count -gt 0) {
            $unoccupied = Get-UnoccupiedRodcDns
            $prepared = @($dcObjects | Where-Object { $unoccupied.Contains("$($_.ComputerObjectDN)") } | ForEach-Object { "$($_.Name)" })
            if ($prepared.Count -gt 0) {
                Write-Host "  INFO: $(Get-PreparedRodcText $prepared)" -ForegroundColor DarkGray
                Write-Log INFO (Get-PreparedRodcText $prepared)
                $dcObjects = @($dcObjects | Where-Object { -not $unoccupied.Contains("$($_.ComputerObjectDN)") })
            }
        }
        # Un DC sin nombre DNS (alta o retirada a medias) no se puede comprobar: se dice y se sigue con los demás
        $nameless = @($dcObjects | Where-Object { -not $_.HostName })
        if ($nameless.Count -gt 0) {
            $namelessText = Join-SpanishList @($nameless | ForEach-Object { if ($_.Name) { $_.Name } else { "$($_.NTDSSettingsObjectDN)" } })
            $result.Warnings.Add("No se puede comprobar $($namelessText): no tiene nombre DNS en AD. Suele ser un DC dado de alta o retirado a medias (la opción 103 muestra lo que queda de los retirados).")
            Write-Host "  AVISO: no se puede comprobar $($namelessText): no tiene nombre DNS en AD (¿DC dado de alta o retirado a medias?)." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            $dcObjects = @($dcObjects | Where-Object { $_.HostName })
        }
        # Con NTDS Settings y sin cuenta de equipo: Get-ADDomainController no los devuelve y repadmin solo da un error sin explicar
        try {
            $registered = @((Get-DcTopology).Servers | Where-Object { $_.HasNtds })
            foreach ($server in @($registered | Where-Object { -not $_.HasAccount })) {
                $serverLabel = if ($server.DNSHostName) { $server.DNSHostName } else { $server.Name }
                [void]$halfCleaned.Add($serverLabel); [void]$halfCleaned.Add("$($server.Name)")
                $result.Warnings.Add("'$serverLabel' sigue registrado como DC (NTDS Settings en el sitio '$($server.Site)'), pero no tiene cuenta de equipo: es el resto de un DC retirado a medias y no replica. Termina su limpieza de metadatos$(if (-not (Test-LegacyDc)) { ' (opción 103)' }).")
                Write-Host "  AVISO: $($result.Warnings[$result.Warnings.Count - 1])" -ForegroundColor Yellow
                Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            }
            # Con cuenta, pero sin el enlace de su objeto de servidor con ella: Get-ADDomainController tampoco los devuelve, y
            # con uno así este no es "el único DC"
            $ownDomain = Get-HostDomain (Get-LocalFqdn)
            $unlinked = @($registered | Where-Object {
                $server = $_
                $server.HasAccount -and (-not $server.AccountDn -or $server.AccountDn -match '(\\0A|\n)DEL:') -and
                (-not $server.DNSHostName -or (Get-HostDomain $server.DNSHostName) -eq $ownDomain) -and
                @($dcObjects | Where-Object { ($server.DNSHostName -and $_.HostName -eq $server.DNSHostName) -or $_.Name -eq $server.Name }).Count -eq 0 -and
                @($nameless | Where-Object { $_.Name -eq $server.Name }).Count -eq 0
            })
            foreach ($server in $unlinked) {
                $serverLabel = if ($server.DNSHostName) { $server.DNSHostName } else { $server.Name }
                $result.Warnings.Add("'$serverLabel' tiene su cuenta de equipo, pero a su objeto de servidor (sitio '$($server.Site)') le falta el enlace con ella: Windows no lo incluye en la lista de DCs y aquí no se revisa. Se corrige en ADSI Edit, en la partición de configuración: atributo serverReference del servidor, con el nombre distintivo de la cuenta.")
                Write-Host "  AVISO: $($result.Warnings[$result.Warnings.Count - 1])" -ForegroundColor Yellow
                Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            }
        }
        catch { Write-Log INFO "No se pudieron buscar los DCs retirados a medias: $($_.Exception.Message)" }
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
    $singleDcForest = $dcs.Count -eq 1 -and $unlinked.Count -eq 0 -and $forestInfo -and @($forestInfo.Domains).Count -eq 1
    if ($dcs.Count -eq 1 -and $unlinked.Count -eq 0) {
        $namedText = if ($nameless.Count -gt 0) { ' con nombre DNS' } else { '' }
        $result.Warnings.Add("El dominio tiene un único DC$namedText ($($dcs[0])): no hay redundancia.")
        Write-Host "  AVISO: solo hay un DC$namedText en el dominio: no hay redundancia." -ForegroundColor Yellow
        Write-Log AVISO "Solo hay un DC en el dominio ($($dcs[0])): no hay redundancia."
    }
    # Con un solo DC de escritura, los demás son RODC: replican desde él, pero no hacia él
    $writableDcs = @($dcs | Where-Object { $rodcs -notcontains $_ })
    # Otro de escritura sin nombre DNS ya tiene su aviso: no se afirma que este sea el único
    $onlyWritable = $writableDcs.Count -eq 1 -and $unlinked.Count -eq 0 -and @($nameless | Where-Object { $_ -and -not $_.IsReadOnly }).Count -eq 0
    if ($dcs.Count -gt 1 -and $onlyWritable) {
        $result.Warnings.Add("El dominio tiene un único DC de escritura ($($writableDcs[0])); $(if ($dcs.Count -eq 2) { 'el otro es' } else { 'los demás son' }) de solo lectura (RODC). Si se pierde, no queda ninguno que admita cambios.")
        Write-Host "  AVISO: $($result.Warnings[$result.Warnings.Count - 1])" -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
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
                $result.Errors.Add("No se puede revisar la replicación de este DC: su servicio 'Servicios web de Active Directory' (ADWS) no responde en el puerto 9389. Arráncalo (Start-Service ADWS) y repite $(Get-HealthOptionText).")
                Write-Host "  FALLO: el servicio ADWS de este DC no responde en el puerto 9389: no se puede revisar su replicación." -ForegroundColor Red
                Write-Host "         Arráncalo (Start-Service ADWS) y repite $(Get-HealthOptionText)." -ForegroundColor Red
                Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                continue
            }
            $result.Warnings.Add("'$dc' responde por LDAP (389) pero no por ADWS (9389): no se puede revisar desde aquí su replicación entrante. Revisa el cortafuegos o el servicio 'Servicios web de Active Directory' de ese DC, o ejecuta allí $(Get-HealthOptionText -HostName $dc).")
            Write-Host "  AVISO: '$dc' responde por LDAP (389) pero no por ADWS (9389): no se puede revisar desde aquí su replicación entrante." -ForegroundColor Yellow
            Write-Host "         Revisa el cortafuegos o el servicio 'Servicios web de Active Directory' de ese DC, o ejecuta allí $(Get-HealthOptionText -HostName $dc)." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }

        $replRows = New-Object System.Collections.Generic.List[object]
        # Última replicación correcta desde cada DC origen, vista por los DCs de este dominio (FQDN -> fecha)
        $lastSuccessBySource = @{}
        $replFailures = 0
        $replWarnings = 0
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
        # 8461: interrumpida por otra replicación más prioritaria (normal, según Microsoft). 8418 y 8464: el origen y el
        # destino aún no tienen el mismo esquema o los mismos atributos del catálogo global; es normal mientras replica una
        # ampliación del esquema (adprep) y solo es un problema si no se resuelve
        $transientErrors = @(8418, 8464)
        $schemaRetried = @{}
        $schemaNC = try { (Get-ADRootDSE -ErrorAction Stop).schemaNamingContext } catch { $null }
        # DCs cuya replicación entrante no se ha podido leer
        $unreadDestinations = New-Object System.Collections.Generic.List[string]
        foreach ($name in $noAdws) { $unreadDestinations.Add($name) }
        $retiredSources = 0
        foreach ($dc in ($dcs | Where-Object { $dcState[$_] -eq 'Up' })) {
            try {
                $metadata = @(Get-InboundReplication -ComputerName $dc)
                # Orígenes ya retirados (su NTDS Settings está eliminado): AD los quita más adelante y no dicen nada de la salud
                $retired = @($metadata | Where-Object { "$($_.Partner)" -match '(\\0A|\n)DEL:' })
                if ($retired.Count -gt 0) {
                    $retiredSources += $retired.Count
                    $metadata = @($metadata | Where-Object { "$($_.Partner)" -notmatch '(\\0A|\n)DEL:' })
                    Write-Log INFO "Replicación de '$dc': $($retired.Count) entrada(s) de orígenes ya retirados, sin valorar: $(@($retired | ForEach-Object { ("$($_.Partner)" -split ',')[1] -replace '^CN=|\\0ADEL:.*$', '' } | Sort-Object -Unique) -join ', ')."
                }
            }
            catch {
                $replFailures++
                $unreadDestinations.Add($dc)
                $result.Success = $false
                $result.Errors.Add("No se pudo consultar la replicación de '$dc' (¿apagado o inaccesible?): $($_.Exception.Message)")
                Write-Host "  ERROR: no se pudo consultar '$dc': $($_.Exception.Message)" -ForegroundColor Red
                Write-Log ERROR "No se pudo consultar la replicación de '$dc': $($_.Exception.Message)"
                # Justo después de arrancar, ADWS acepta conexiones antes de poder atenderlas
                $connectionFailures.Add([PSCustomObject]@{ Index = $result.Errors.Count - 1; Source = $dc; Code = $null })
                continue
            }

            if ($metadata.Count -eq 0) {
                # El único DC (o el único de escritura) de un bosque de un solo dominio no recibe cambios de nadie
                if ($singleDcForest -or ($onlyWritable -and $writableDcs[0] -eq $dc -and $forestInfo -and @($forestInfo.Domains).Count -eq 1)) { continue }
                if (@($script:UnreadPartitions | Where-Object { $_ }).Count -gt 0) {
                    $replWarnings++
                    $unreadDestinations.Add($dc)
                    $result.Warnings.Add("No se ha podido leer de quién replica '$dc': repite la opción y, si sigue igual, míralo con repadmin /showrepl $dc.")
                    Write-Host "  AVISO: $($result.Warnings[$result.Warnings.Count - 1])" -ForegroundColor Yellow
                    Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
                    continue
                }
                $noSource = Get-NoSourceReport -ComputerName $dc -LocalFqdn $localForRepl -NtdsDn (@($ntdsToHost.Keys | Where-Object { $ntdsToHost[$_] -eq $dc }) | Select-Object -First 1) -RetiredSources $retired
                if ($noSource.Level -eq 'FALLO') { $replFailures++; $result.Success = $false; $result.Errors.Add($noSource.Text) } else { $replWarnings++; $result.Warnings.Add($noSource.Text) }
                Write-Host "  $($noSource.Level): $($noSource.Text)" -ForegroundColor $(if ($noSource.Level -eq 'FALLO') { 'Red' } else { 'Yellow' })
                Write-Log $noSource.Level $noSource.Text
                continue
            }
            $unreadParts = @($script:UnreadPartitions | Where-Object { $_ })
            if ($unreadParts.Count -gt 0) {
                $replWarnings++
                $unreadDestinations.Add($dc)
                $result.Warnings.Add("No se ha podido leer de quién replica '$dc' en $(if ($unreadParts.Count -gt 1) { 'las particiones' } else { 'la partición' }) $(Join-SpanishList $unreadParts): repite la opción y, si sigue igual, míralo con repadmin /showrepl $dc.")
                Write-Host "  AVISO: $($result.Warnings[$result.Warnings.Count - 1])" -ForegroundColor Yellow
                Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            }
            # Con varios dominios puede recibir la configuración y el esquema de otro, y nada del suyo
            if ($domainInfo -and $dcs.Count -gt 1 -and -not ($onlyWritable -and $writableDcs[0] -eq $dc) -and @($script:UnreadPartitions) -notcontains "$($domainInfo.DistinguishedName)" -and @($metadata | Where-Object { "$($_.Partition)" -eq "$($domainInfo.DistinguishedName)" }).Count -eq 0) {
                $noSource = Get-NoSourceReport -ComputerName $dc -LocalFqdn $localForRepl -NtdsDn (@($ntdsToHost.Keys | Where-Object { $ntdsToHost[$_] -eq $dc }) | Select-Object -First 1) -RetiredSources $retired -OwnPartition
                if ($noSource.Level -eq 'FALLO') { $replFailures++; $result.Success = $false; $result.Errors.Add($noSource.Text) } else { $replWarnings++; $result.Warnings.Add($noSource.Text) }
                Write-Host "  $($noSource.Level): $($noSource.Text)" -ForegroundColor $(if ($noSource.Level -eq 'FALLO') { 'Red' } else { 'Yellow' })
                Write-Log $noSource.Level $noSource.Text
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
                if (($p.LastReplicationResult -in $connectionErrors -or $p.LastReplicationResult -in $transientErrors) -and -not $partnerIsDown) {
                    if ($p.LastReplicationResult -in $transientErrors -and $schemaNC -and $p.Partition -ne $schemaNC -and -not $schemaRetried.ContainsKey("$dc|$($p.Partner)")) {
                        # Primero el esquema: hasta que no sea el mismo, las demás particiones no replican
                        $schemaRetried["$dc|$($p.Partner)"] = $true
                        $null = Invoke-PartitionReplicationRetry -Destination $dc -Metadata ([PSCustomObject]@{ Partner = $p.Partner; Partition = $schemaNC; LastReplicationResult = $p.LastReplicationResult })
                    }
                    $retried = Invoke-PartitionReplicationRetry -Destination $dc -Metadata $p
                    if ($retried) {
                        $oldResult = $p.LastReplicationResult
                        $p = $retried
                        if ($p.LastReplicationResult -eq 0) {
                            $oldText = if ($oldResult -in $transientErrors) { 'mientras replicaba el esquema' } else { 'cuando el origen no respondía' }
                            Write-Host "  OK: $partnerName -> $($dc.Split('.')[0]) ($($p.Partition)): el último intento había fallado (código $oldResult) $oldText; replicado de nuevo correctamente." -ForegroundColor Green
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
                    UltimoOK  = Format-ReplicationDate $p.LastReplicationSuccess
                })
                if ($partnerHost -and $p.LastReplicationSuccess -and $p.LastReplicationSuccess.Year -gt 1601 -and
                    (-not $lastSuccessBySource.ContainsKey($partnerHost) -or $p.LastReplicationSuccess -gt $lastSuccessBySource[$partnerHost])) {
                    $lastSuccessBySource[$partnerHost] = $p.LastReplicationSuccess
                }

                # La replicación desde un DC que no responde la valora el bloque de DCs que no responden
                if ($partnerIsDown) { continue }

                $recentSuccess = $p.LastReplicationSuccess -and $p.LastReplicationSuccess -ge $staleThreshold
                if ($p.LastReplicationResult -eq 8461 -and $recentSuccess) {
                    Write-Log INFO "Replicación $partnerName -> $dc ($($p.Partition)): interrumpida por otra más prioritaria (8461); es normal y continúa sola. Último éxito: $(Format-ReplicationDate $p.LastReplicationSuccess)."
                }
                elseif ($p.LastReplicationResult -in $transientErrors -and $recentSuccess) {
                    $replWarnings++
                    $result.Warnings.Add("Replicación $partnerName -> $($dc.Split('.')[0]) ($($p.Partition)) a la espera de que los dos DCs tengan el mismo esquema (código $($p.LastReplicationResult)); último éxito: $(Format-ReplicationDate $p.LastReplicationSuccess). Es normal después de ampliar el esquema (adprep, Exchange): repite $(Get-HealthOptionText) en una hora. Si sigue igual, es un problema.")
                    Write-Host "  AVISO: $partnerName -> $($dc.Split('.')[0]) ($($p.Partition)): a la espera de que los dos DCs tengan el mismo esquema (código $($p.LastReplicationResult)). Es normal después de ampliarlo; repite $(Get-HealthOptionText) en una hora." -ForegroundColor Yellow
                    Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
                }
                elseif ($p.LastReplicationResult -ne 0 -or $p.ConsecutiveReplicationFailures -gt 0) {
                    $replFailures++
                    $result.Success = $false
                    $result.Errors.Add("Replicación fallida $partnerName -> $($dc.Split('.')[0]) ($($p.Partition)): código $($p.LastReplicationResult), $($p.ConsecutiveReplicationFailures) fallos consecutivos, último éxito: $(Format-ReplicationDate $p.LastReplicationSuccess).")
                    Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                    if ($p.LastReplicationResult -in $connectionErrors) {
                        $connectionFailures.Add([PSCustomObject]@{ Index = $result.Errors.Count - 1; Source = $partnerHost; Code = $p.LastReplicationResult })
                    }
                }
                elseif ($null -eq $p.LastReplicationSuccess -or $p.LastReplicationSuccess -lt $staleThreshold) {
                    $replWarnings++
                    $result.Warnings.Add("Sin replicación correcta en las últimas 24 h: $partnerName -> $($dc.Split('.')[0]) ($($p.Partition)), último éxito: $(Format-ReplicationDate $p.LastReplicationSuccess).")
                    Write-Host "  AVISO: $($result.Warnings[$result.Warnings.Count - 1])" -ForegroundColor Yellow
                    Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
                }
            }
        }

        if ($replRows.Count -gt 0) {
            $replRows | Format-Table -AutoSize | Out-String -Width 250 | Write-Host
        }

        $downSources = @($unreachable) + @($externalDown)
        if ($downSources.Count -gt 0) {
            # Sin leer: no se puede decir si ha superado el límite, así que no se afirma
            $tombstoneDays = Get-TombstoneLifetime
            $tombstoneText = if ($tombstoneDays) { "$tombstoneDays días" } else { 'la vida útil de los objetos eliminados (no se ha podido leer; suele ser de 180 días)' }
            $vectorDates = $null
            foreach ($dc in $downSources) {
                # Ya se ha dicho arriba que es el resto de un DC retirado a medias. No basta con que Get-ADDomainController no lo
                # devuelva: un DC válido que ha perdido el enlace con su cuenta (serverReference) tampoco sale
                if ($halfCleaned.Contains("$dc")) { continue }
                # Un RODC nunca es origen de replicación de otro DC: no hay "última replicación correcta desde él"
                if ($dc -in $rodcs) {
                    $downReason = Get-DCDownReason -ComputerName $dc
                    $result.Warnings.Add("El DC de solo lectura '$dc' no responde (ni por LDAP, 389, ni por ADWS, 9389): $downReason. Un RODC no replica hacia otros DCs, así que desde aquí no se sabe desde cuándo. Si lleva más de $tombstoneText sin replicar, no debe volver a conectarse.")
                    Write-Host "  AVISO: el DC de solo lectura '$dc' no responde (ni por LDAP, 389, ni por ADWS, 9389): $downReason." -ForegroundColor Yellow
                    Write-Host "         Un RODC no replica hacia otros DCs, así que desde aquí no se sabe desde cuándo. No bloquea; si lleva más de $tombstoneText sin replicar, no debe volver a conectarse." -ForegroundColor Yellow
                    Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
                    continue
                }
                $lastSeen = $lastSuccessBySource[$dc]
                $seenHow = ''
                if (-not $lastSeen -and $localForRepl) {
                    # Ninguno de los que se han podido leer replica directamente con él: sus cambios llegan a través de otros
                    if ($null -eq $vectorDates) { $vectorDates = Get-UpToDatenessDates -Server $localForRepl -NtdsToHost $ntdsToHost }
                    $lastSeen = $vectorDates[$dc]
                    $seenHow = ' (a través de otros DCs)'
                }
                if (-not $lastSeen -and $unreadDestinations.Count -gt 0) {
                    $downReason = Get-DCDownReason -ComputerName $dc
                    $result.Warnings.Add("'$dc' no responde (ni por LDAP, 389, ni por ADWS, 9389): $downReason. No se sabe desde cuándo no replica: no se pudo leer la replicación de $(Join-SpanishList $unreadDestinations.ToArray()).")
                    Write-Host "  AVISO: '$dc' no responde: $downReason. No se sabe desde cuándo no replica: no se pudo leer la replicación de $(Join-SpanishList $unreadDestinations.ToArray())." -ForegroundColor Yellow
                    Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
                    continue
                }
                if (-not $lastSeen) {
                    $replFailures++
                    $result.Success = $false
                    $result.Errors.Add("'$dc' no responde y ningún DC accesible tiene registrada una replicación correcta desde él.")
                    Write-Host "  FALLO: '$dc' no responde y ningún DC accesible tiene registrada una replicación correcta desde él." -ForegroundColor Red
                    Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                    continue
                }
                $age = (Get-Date) - $lastSeen
                $detail = "última replicación correcta desde él$seenHow hace $(Format-Age $age) ($($lastSeen.ToString('dd/MM/yyyy HH:mm')))"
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
                elseif (-not $tombstoneDays -or $age.TotalDays -lt $tombstoneDays) {
                    $replFailures++
                    $result.Success = $false
                    $result.Errors.Add("'$dc' no responde; $detail (más de $offlineWarnDays días). Si llega a $tombstoneText sin replicar, no podrá volver a conectarse.")
                    Write-Host "  FALLO: '$dc' no responde; $detail." -ForegroundColor Red
                    Write-Host "         Recupéralo antes de llegar a $tombstoneText sin replicar$(if ($tombstoneDays) { ' (vida útil de los objetos eliminados)' }) o retíralo del dominio." -ForegroundColor Red
                    Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
                }
                else {
                    $replFailures++
                    $result.Success = $false
                    $result.Errors.Add("'$dc' lleva $(Format-Age $age) sin replicar: supera la vida útil de los objetos eliminados ($tombstoneDays días). No debe volver a conectarse; hay que retirarlo con una limpieza de metadatos.")
                    Write-Host "  FALLO: '$dc' lleva $(Format-Age $age) sin replicar, más que la vida útil de los objetos eliminados ($tombstoneDays días)." -ForegroundColor Red
                    Write-Host "         No lo vuelvas a conectar: reintroduciría objetos eliminados. Retíralo con una limpieza de metadatos (la opción 103 muestra qué queda de él)." -ForegroundColor Red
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
                $result.Warnings.Add("Los $($bootAges.Count) DCs consultados arrancaron a la vez $ago$($notRead): $what son, probablemente, del arranque. Espera unos minutos y repite $(Get-HealthOptionText), o fuerza la replicación con 'repadmin /syncall /AdeP' en cada DC con fallos.")
                Write-Host "  AVISO: los $($bootAges.Count) DCs consultados arrancaron a la vez $ago (arranque conjunto, p. ej. tras un corte de luz)$($notRead)." -ForegroundColor Yellow
                Write-Host "         Probablemente, $what se deben al arranque: los DCs aún están poniendo en marcha sus servicios o intentaron replicar antes de que los demás estuvieran listos." -ForegroundColor Yellow
                Write-Host "         Siguen bloqueando porque al reintentarlos ahora no se han resuelto. Espera unos minutos y repite $(Get-HealthOptionText), o fuerza la replicación con 'repadmin /syncall /AdeP' en cada DC con fallos." -ForegroundColor Yellow
                Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            }
            else {
                # Sin arranque conjunto: se señala el DC concreto que acaba de arrancar (p. ej., uno solo reiniciado)
                $recentSources = @{}
                foreach ($failure in $connectionFailures) {
                    if ($failure.Source -and $bootAges.ContainsKey($failure.Source) -and $bootAges[$failure.Source] -lt 15) {
                        $result.Errors[$failure.Index] += " '$($failure.Source)' arrancó hace $([int]$bootAges[$failure.Source]) min: puede que sus servicios aún no estén listos; repite $(Get-HealthOptionText) en unos minutos."
                        $recentSources[$failure.Source] = [int]$bootAges[$failure.Source]
                    }
                }
                foreach ($recentSource in $recentSources.Keys) {
                    Write-Host "  AVISO: '$recentSource' arrancó hace $($recentSources[$recentSource]) min: puede que sus servicios aún no estén listos. Repite $(Get-HealthOptionText) en unos minutos." -ForegroundColor Yellow
                    Write-Log AVISO "'$recentSource' arrancó hace $($recentSources[$recentSource]) min: los fallos de conexión con él pueden deberse a que sus servicios aún no están listos."
                }
            }
        }

        $checkedCount = $dcs.Count - $unreachable.Count - $noAdws.Count
        if ($replFailures -gt 0) {
            Write-Host "  FALLOS DE REPLICACIÓN DETECTADOS: $replFailures (ver resumen final)." -ForegroundColor Red
            Write-Log FALLO "Se han detectado $replFailures fallo(s) de replicación."
        }
        elseif ($replWarnings -gt 0) {
            Write-Host "  AVISO: la replicación no da errores, pero hay $replWarnings aviso(s) que revisar (arriba)." -ForegroundColor Yellow
            Write-Log AVISO "La replicación no da errores, pero hay $replWarnings aviso(s)."
        }
        elseif ($partnerCount -eq 0 -and $singleDcForest) {
            Write-Host "  INFO: es el único DC del bosque$(if ($nameless.Count -gt 0) { ' con nombre DNS' }): no hay replicación que validar.$(if ($retiredSources -gt 0) { ' Aún constan orígenes de DCs ya retirados: AD los quita por su cuenta más adelante.' })" -ForegroundColor DarkGray
            Write-Log INFO "Es el único DC del bosque: no hay replicación que validar."
        }
        elseif ($singleDcForest -and $nameless.Count -eq 0 -and $halfCleaned.Count -gt 0) {
            Write-Host "  INFO: es el único DC del bosque en servicio: los demás orígenes que constan son de DCs retirados, no hay replicación que validar." -ForegroundColor DarkGray
            Write-Log INFO "Es el único DC del bosque en servicio: no hay replicación que validar."
        }
        elseif ($dcs.Count -eq 1) {
            $sourcesText = if ($singleDcForest -or $unlinked.Count -gt 0 -or $nameless.Count -gt 0) { 'los demás DCs' } else { 'los demás dominios del bosque' }
            Write-Host "  OK: sin fallos en la replicación que este DC recibe de $sourcesText." -ForegroundColor Green
            Write-Log OK "Sin fallos en la replicación que $($dcs[0]) recibe de $sourcesText."
        }
        elseif ($partnerCount -eq 0 -and $checkedCount -eq 1) {
            Write-Host "  INFO: el único DC que se ha podido revisar no recibe cambios de ningún otro: no hay replicación que validar en él." -ForegroundColor DarkGray
            Write-Log INFO "El único DC revisado no recibe cambios de ningún otro: no hay replicación que validar en él."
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
            # DCs a los que no les llegan cambios porque falla la topología de la replicación (con alguno apagado saldría siempre)
            if (-not $singleDcForest) {
                $cutoffLines = @(& dcdiag /q /test:CutoffServers 2>&1 | Where-Object { "$_" -match '\S' })
                if ($cutoffLines.Count -eq 0) { Write-Host "  OK: CutoffServers" -ForegroundColor Green; Write-Log OK "dcdiag: prueba 'CutoffServers' superada." }
                else {
                    $result.Warnings.Add("dcdiag: la prueba 'CutoffServers' ha fallado: hay DCs a los que no llegan los cambios (detalle en el log).")
                    Write-Host "  AVISO: CutoffServers: hay DCs a los que no llegan los cambios (no bloqueante)" -ForegroundColor Yellow
                    $cutoffLines | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow }
                    Write-Log AVISO "dcdiag: la prueba 'CutoffServers' ha fallado: $($cutoffLines -join ' | ')"
                }
            }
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
        # La raíz de otro árbol del bosque no tiene dominio superior (ParentDomain vacío): su PDC sigue al dominio raíz del bosque
        $upperDomain = if ($isRootDomain) { '' } elseif ($domainInfo.ParentDomain) { "$($domainInfo.ParentDomain)" } else { "$($forestInfo.RootDomain)" }
        $expectedSource = if ($isRootDomain) { 'debería ser un NTP externo fiable' } else { "debería tomarla de un DC del dominio superior ($upperDomain) por la jerarquía" }
        # Un DC de este mismo dominio como fuente: la jerarquía está invertida (suele pasar tras traspasar el rol PDC)
        # La fuente puede estar puesta por su IP o por su nombre corto: se busca a qué DC corresponde
        $sourceDc = if ($sourceHost) { $dcObjects | Where-Object { $_.HostName -and $_.HostName -ne $localFqdn -and @("$($_.HostName)", "$($_.Name)", "$($_.IPv4Address)", "$($_.IPv6Address)") -contains $sourceHost } | Select-Object -First 1 }
        if ($sourceDc) { $sourceHost = "$($sourceDc.HostName)" }
        $sourceIsDomainDc = $null -ne $sourceDc
        $fixHere = Get-TimeFixText -External:$isRootDomain
        # Una fuente con nombre de este dominio que no es uno de sus DCs. Suele ser un DC ya retirado (w32tm lo sigue mostrando),
        # pero también puede ser un NTP propio con nombre en esta zona: ese contesta, y vale como cualquier otro
        $sourceNtp = $null
        $sourceProblem = ''
        $forestDomains = @($domainInfo.DNSRoot) + @($forestInfo.Domains) | Where-Object { $_ }
        if (-not $timeSource.Error -and $isRootDomain -and @($forestDomains | Where-Object { $sourceHost -like "*.$_" }).Count -gt 0 -and $dcs.Count -gt 0 -and $dcs -notcontains $sourceHost -and $sourceHost -ne $localFqdn) {
            $sourceNtp = Get-NtpOffset -Computer $sourceHost
            $sourceProblem = if ($null -eq $sourceNtp.Offset -and (Find-RetiredDc -HostName $sourceHost)) { 'que es un DC ya retirado (opción 103) y no contesta por NTP' } elseif ($null -eq $sourceNtp.Offset) { "que no es uno de los DCs del dominio y no contesta por NTP $(if (@($forestInfo.Domains).Count -gt 1) { '(¿un DC de otro dominio, apagado, o uno ya retirado?)' } else { '(¿un DC ya retirado?)' })" } else { Get-CircularTimeReason -HostName $sourceHost }
        }
        if ($timeSource.Error) {
            $result.Warnings.Add("Este DC es el emulador PDC y no se pudo leer su fuente horaria (w32tm: $($timeSource.Error)). Comprueba que el servicio Hora de Windows (w32time) está en marcha.")
            Write-Host "  AVISO: este DC es el emulador PDC y no se pudo leer su fuente horaria (w32tm: $($timeSource.Error))." -ForegroundColor Yellow
            Write-Host "         Comprueba que el servicio Hora de Windows (w32time) está en marcha." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        # Reloj local o proveedor de Hyper-V: el PDC no tiene una referencia externa
        elseif ($source -match 'Local CMOS Clock|Free-running System Clock|VM IC Time') {
            $result.Warnings.Add("Este DC es el emulador PDC y toma la hora de '$source': $expectedSource ($fixHere).")
            Write-Host "  AVISO: este DC es el emulador PDC y toma la hora de '$source': $expectedSource ($fixHere)." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        elseif ($sourceIsDomainDc) {
            $result.Warnings.Add("Este DC es el emulador PDC, pero toma la hora de otro DC de su dominio ('$source'): la jerarquía horaria está invertida, algo habitual justo después de traspasar el rol PDC. Configura la hora primero en este DC ($fixHere) y después en '$sourceHost' ($(Get-TimeFixText -HostName $sourceHost)).")
            Write-Host "  AVISO: este DC es el emulador PDC, pero toma la hora de otro DC de su dominio ('$source'): la jerarquía horaria está invertida." -ForegroundColor Yellow
            Write-Host "         Suele pasar justo después de traspasar el rol PDC. Configura la hora primero en este DC ($fixHere)" -ForegroundColor Yellow
            Write-Host "         y después en '$sourceHost' ($(Get-TimeFixText -HostName $sourceHost))." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        elseif ($sourceProblem) {
            $result.Warnings.Add("Este DC es el emulador PDC y toma la hora de '$sourceHost', $($sourceProblem): $expectedSource ($fixHere).")
            Write-Host "  AVISO: este DC es el emulador PDC y toma la hora de '$sourceHost', $($sourceProblem): $expectedSource ($fixHere)." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        elseif (-not $isRootDomain -and -not (Test-DCOfDomain -HostName $sourceHost -DomainName $upperDomain)) {
            $result.Warnings.Add("Este DC es el emulador PDC de un dominio secundario y toma la hora de '$source': $expectedSource ($fixHere).")
            Write-Host "  AVISO: este DC es el emulador PDC de un dominio secundario y toma la hora de '$source': $expectedSource ($fixHere)." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        # w32tm sigue mostrando como fuente el DC del dominio superior aunque esté apagado
        elseif (-not $isRootDomain -and $(if ($dcState.ContainsKey($sourceHost)) { $dcState[$sourceHost] } else { Get-DCReachability -ComputerName $sourceHost }) -eq 'Down') {
            $result.Warnings.Add("Este DC es el emulador PDC de un dominio secundario y toma la hora de '$sourceHost' (dominio superior), que no responde: mantiene la hora por su cuenta hasta que vuelva. Para que busque otro DC del dominio superior: w32tm /resync /rediscover.")
            Write-Host "  AVISO: este DC es el emulador PDC y toma la hora de '$sourceHost' (dominio superior), que no responde: mantiene la hora por su cuenta hasta que vuelva." -ForegroundColor Yellow
            Write-Host "         Para que busque otro DC del dominio superior: w32tm /resync /rediscover" -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        elseif ($sourceHost -ne ($source -split ',')[0].Trim()) {
            # No es el nombre de un equipo: otro proveedor de hora (un reloj GPS, por ejemplo). No se puede medir contra él
            $result.Warnings.Add("Este DC es el emulador PDC y toma la hora de '$source', que no es un servidor NTP: comprueba que es una fuente fiable.")
            Write-Host "  AVISO: este DC es el emulador PDC y toma la hora de '$source', que no es un servidor NTP: comprueba que es una fuente fiable." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        else {
            # w32tm sigue mostrando la última fuente aunque lleve días sin contestar: se le pregunta la hora
            $ntp = if ($sourceNtp) { $sourceNtp } else { Get-NtpOffset -Computer $sourceHost }
            $level = if ($null -eq $ntp.Offset) { 'AVISO' } else { Get-TimeOffsetLevel $ntp.Offset }
            if ($null -eq $ntp.Offset) {
                $result.Warnings.Add("Este DC es el emulador PDC y w32tm indica que toma la hora de '$source', pero ese servidor no contesta ahora por NTP (UDP 123). Si sigue así, la hora del dominio irá a la deriva: revisa el cortafuegos o cambia de servidor ($fixHere).")
                Write-Host "  AVISO: este DC es el emulador PDC y toma la hora de '$source', pero ese servidor no contesta ahora por NTP (UDP 123)." -ForegroundColor Yellow
                Write-Host "         Si sigue así, la hora del dominio irá a la deriva: revisa el cortafuegos o cambia de servidor ($fixHere)." -ForegroundColor Yellow
                Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            }
            elseif ($level -eq 'OK') {
                Write-Host "  OK: este DC es el emulador PDC y sincroniza con '$source' (desfase: $($ntp.Text))." -ForegroundColor Green
                Write-Log OK "Este DC es el emulador PDC y sincroniza con '$source' (desfase: $($ntp.Text))."
            }
            else {
                $text = "Este DC es el emulador PDC y su hora difiere $($ntp.Text) de la de su fuente ('$source')$(if ($level -eq 'FALLO') { ', más de lo que admite Kerberos (300 s): fallará la autenticación con otros bosques, y con la nube' }). Todo el dominio lleva su hora: revísala ($fixHere)."
                if ($level -eq 'FALLO') { $result.Success = $false; $result.Errors.Add($text) } else { $result.Warnings.Add($text) }
                Write-Host "  $($level): $($text.Substring(0, 1).ToLower())$($text.Substring(1))" -ForegroundColor $(if ($level -eq 'FALLO') { 'Red' } else { 'Yellow' })
                Write-Log $level $text
            }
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
        $fixHere = Get-TimeFixText

        if ($null -eq $offsetSeconds) {
            $result.Warnings.Add("No se pudo medir el desfase horario contra el PDC ($pdc): $($ntp.Reason).")
            Write-Host "  AVISO: no se pudo medir el desfase horario contra $($pdc): $($ntp.Reason)." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        elseif ((Get-TimeOffsetLevel $offsetSeconds) -eq 'AVISO') {
            $result.Warnings.Add("Desfase horario de $($ntp.Text) respecto al PDC ($pdc): Kerberos lo admite (hasta 300 s), pero un DC que sincroniza bien se queda por debajo de 1 s. Revisa la hora ($fixHere).")
            Write-Host "  AVISO: desfase de $($ntp.Text) respecto a $pdc. Kerberos lo admite (hasta 300 s), pero un DC que sincroniza bien se queda por debajo de 1 s: revisa la hora ($fixHere)." -ForegroundColor Yellow
            Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
        }
        elseif ([Math]::Abs($offsetSeconds) -gt 300) {
            $result.Success = $false
            $result.Errors.Add("El desfase horario respecto al PDC ($pdc) es de $($ntp.Text), más de lo que admite Kerberos (300 s por defecto): revisa la hora ($fixHere).")
            Write-Host "  FALLO: desfase de $($ntp.Text) respecto a $pdc, más de lo que admite Kerberos (300 s): revisa la hora ($fixHere)." -ForegroundColor Red
            Write-Log FALLO $result.Errors[$result.Errors.Count - 1]
        }
        else {
            Write-Host "  OK: desfase horario de $($ntp.Text) respecto a $pdc (dentro de tolerancia)." -ForegroundColor Green
            Write-Log OK "Desfase horario de $($ntp.Text) respecto a $pdc (dentro de tolerancia)."
        }
    }

    # --- 4. Estado de SYSVOL --------------------------------------------
    Write-Host "`n[4/4] Comprobando estado de replicación de SYSVOL ..." -ForegroundColor DarkCyan
    # SYSVOL con FRS (dominios que vienen de Windows Server 2003 sin migrar a DFSR) o con DFSR
    # Sin otro DC escribible del que copiar SYSVOL (un RODC no lo envía): ni la espera ni la sincronización no autoritativa sirven
    $noSource = $dcs.Count -gt 0 -and $nameless.Count -eq 0 -and $unlinked.Count -eq 0 -and @($dcs | Where-Object { $_ -ne $localFqdn -and $rodcs -notcontains $_ }).Count -eq 0
    $soleText = if ($dcs.Count -eq 1) { 'el único DC del dominio' } else { 'el único DC escribible del dominio' }
    # dcdiag y la replicación pueden tardar minutos: el estado de ahora, no el del principio (un DC recién arrancado puede haber
    # terminado entretanto su sincronización)
    . $readSysvolMethod
    # Sin el registro de FRS, Get-WinEvent da una excepción aunque se le pida que siga
    $readFrs = { param([int[]]$Ids, [int]$Max) try { Get-WinEvent -FilterHashtable @{ LogName = 'File Replication Service'; Id = $Ids } -MaxEvents $Max -ErrorAction Stop } catch { } }
    try {
        $sysvolReady = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SysvolReady' -ErrorAction Stop).SysvolReady
        if ($sysvolReady -ne 1) {
            $result.Success = $false
            $result.Errors.Add("SYSVOL no está marcado como listo (SysvolReady=$sysvolReady). El DC puede no estar sirviendo GPOs/scripts de logon.")
            Write-Host "  ERROR: SysvolReady = $sysvolReady (esperado: 1)." -ForegroundColor Red
            # Netlogon no se anuncia hasta que SYSVOL está listo
            $sysvolTests = @(foreach ($name in 'Advertising', 'NetLogons', 'FsmoCheck') { if (@($result.Errors | Where-Object { $_ -match "prueba '$name'" }).Count -gt 0) { $name } })
            if ($sysvolTests.Count -gt 0) {
                Write-Host "         Mientras siga así, este DC no se anuncia como DC: de ahí $(if ($sysvolTests.Count -eq 1) { 'viene también el fallo' } else { 'vienen también los fallos' }) de $(Join-SpanishList $sysvolTests)." -ForegroundColor Red
            }
            if ($frsSysvol) {
                # Con FRS, lo que dice su propio registro (comprobado el 12/12 en el laboratorio legado: tras restaurar los
                # DCs de una instantánea, todos quedan en 13565 esperando a otro y ninguno publica SYSVOL)
                $frsEvent = & $readFrs (13508, 13516, 13520, 13565, 13566, 13568) 1
                $frsWhen = if ($frsEvent) { $frsEvent.TimeCreated.ToString('dd/MM/yyyy HH:mm') }
                $frsText = switch ($frsEvent.Id) {
                    { $_ -in 13565, 13520 -and $noSource } { "FRS está esperando a copiar SYSVOL de otro DC (evento $($frsEvent.Id) del $frsWhen), pero este es $($soleText): no llegará. Devuelve el contenido de NtFrs_PreExisting___See_EventLog a su sitio y márcalo como autoritativo (BurFlags D4)."; break }
                    { $_ -eq 13508 -and $noSource } { "FRS intenta replicar SYSVOL desde otro DC (evento 13508 del $frsWhen), pero este es $($soleText): mira si quedan restos de un DC retirado."; break }
                    { $_ -eq 13568 -and $noSource } { "FRS ha perdido la pista de los cambios (journal wrap, evento 13568 del $frsWhen). Este es $($soleText): haz una copia de la carpeta SYSVOL y reinicialízalo como autoritativo (BurFlags D4). Con D2 se quedaría esperando a otro DC."; break }
                    { $_ -in 13565, 13520 } { "FRS está esperando a copiar SYSVOL de otro DC (evento $($frsEvent.Id) del $frsWhen). Si todos los DCs del dominio están igual (p. ej., restaurados a la vez desde una copia o una instantánea), ninguno tiene una copia válida: devuelve el contenido de NtFrs_PreExisting___See_EventLog en uno, márcalo como autoritativo (BurFlags D4) y los demás como no autoritativos (D2)." }
                    13566 { "FRS está reconstruyendo SYSVOL como autoritativo (evento 13566 del $frsWhen): espera al evento 13516." }
                    13508 { "FRS no consigue replicar SYSVOL desde otro DC (evento 13508 del $frsWhen): revisa la resolución DNS y la conexión RPC con él." }
                    13568 { "FRS ha perdido la pista de los cambios (journal wrap, evento 13568 del $frsWhen): hay que reinicializarlo como no autoritativo (BurFlags D2)." }
                    13516 { "El último evento de FRS es el 13516 (SYSVOL listo, $frsWhen), pero SysvolReady sigue a 0: reinicia el servicio Netlogon y repite esta opción." }
                    default { "Revisa el registro 'Servicio de replicación de archivos' (File Replication Service): 13565 (inicializando SYSVOL desde otro DC), 13508 (no puede replicar) y 13516 (listo)." }
                }
                Write-Host "         SYSVOL se replica con FRS. $frsText" -ForegroundColor Red
                Write-Host "         Procedimiento de Microsoft (BurFlags): $script:FrsBurFlagsUrl" -ForegroundColor DarkCyan
                Write-Log FALLO "SYSVOL no está listo (SysvolReady=$sysvolReady); FRS: $frsText"
            }
            else {
                # En un DC recién promovido, SYSVOL se publica cuando termina su primera sincronización con otro DC
                if ($noSource) {
                    Write-Host "         Es $($soleText): no hay otro del que copiar SYSVOL. Revisa el registro 'DFS Replication': 2213 (replicación" -ForegroundColor Red
                    Write-Host "         detenida) o 4614 (esperando una sincronización inicial que no llegará: haz aquí una sincronización autoritativa)." -ForegroundColor Red
                    # Con DFSR en otro estado que el normal, el enlace sale después, con su aviso
                    if (-not $dfsrSysvol -or $null -eq $dfsrSysvol.State -or [int]$dfsrSysvol.State -eq 4) { Write-Host "         Procedimiento de Microsoft: $script:DfsrAuthoritativeUrl" -ForegroundColor DarkCyan }
                }
                else {
                    Write-Host "         En un DC recién promovido, SYSVOL no se publica hasta que termina su primera sincronización con otro DC." -ForegroundColor Red
                    Write-Host "         Revisa el registro 'DFS Replication': 4614 (esperando la sincronización inicial), 4604 (completada) y, en el DC de origen, 2213 (replicación detenida)." -ForegroundColor Red
                }
                Write-Log FALLO "SYSVOL no está listo (SysvolReady=$sysvolReady)."
            }
        }
        else {
            Write-Host "  OK: SYSVOL listo (SysvolReady=1)." -ForegroundColor Green
            Write-Log OK "SYSVOL listo (SysvolReady=1)."
            # SysvolReady sigue a 1 aunque FRS haya dejado de replicar: lo dicen sus eventos. 13568: ha perdido la pista de los
            # cambios, hasta un 13516, 13553 o 13554. 13508: no replica desde un DC, hasta el 13509 con ese mismo DC (el 13516
            # solo dice que SYSVOL está publicado); al arrancar el servicio (13501) lo intenta otra vez con todos
            $frsEvents = @(if ($frsSysvol) { & $readFrs (13501, 13508, 13509, 13516, 13553, 13554, 13568) 200 })
            $frsWrap = $frsEvents | Where-Object { $_.Id -in 13516, 13553, 13554, 13568 } | Select-Object -First 1
            $frsPending = New-Object System.Collections.Generic.List[string]
            $frsPendingWhen = $null
            $frsSeen = @{}
            # El evento puede traer el nombre NetBIOS, cortado a 15 caracteres
            $presentNames = @(@($dcs) + @(@($nameless) + @($unlinked) | ForEach-Object { "$($_.Name)" }) | ForEach-Object { $shortName = "$_".Split('.')[0]; $shortName; if ($shortName.Length -gt 15) { $shortName.Substring(0, 15) } })
            foreach ($frsItem in $frsEvents) {
                if ($frsItem.Id -eq 13501) { break }
                if ($frsItem.Id -notin 13508, 13509) { continue }
                $partner = "$(@($frsItem.Properties | ForEach-Object { $_.Value })[0])".Trim().TrimStart('\').Split('.')[0]
                if ($frsSeen.ContainsKey($partner)) { continue }
                $frsSeen[$partner] = $true
                if ($frsItem.Id -ne 13508) { continue }
                # Con un DC que ya no está no hay nada que replicar
                if ($partner -and $dcs.Count -gt 0 -and -not $noSource -and $presentNames -notcontains $partner) { Write-Log INFO "FRS: el evento 13508 con '$partner' no cuenta: ya no es un DC del dominio."; continue }
                $frsPending.Add($(if ($partner) { $partner } else { 'otro DC' }))
                if (-not $frsPendingWhen) { $frsPendingWhen = $frsItem.TimeCreated.ToString('dd/MM/yyyy HH:mm') }
            }
            if ($frsWrap.Id -eq 13568) {
                $frsProblem = "SYSVOL (FRS) no replica: FRS ha perdido la pista de los cambios (journal wrap, evento 13568 del $($frsWrap.TimeCreated.ToString('dd/MM/yyyy HH:mm'))). $(if ($noSource) { "Este es $($soleText): haz una copia de la carpeta SYSVOL y reinicialízalo como autoritativo (BurFlags D4). Con D2 se quedaría esperando a otro DC." } else { 'Hay que reinicializarlo como no autoritativo (BurFlags D2).' })"
                $result.Success = $false
                $result.Errors.Add($frsProblem)
                Write-Host "  FALLO: $frsProblem" -ForegroundColor Red
                Write-Host "         Procedimiento de Microsoft (BurFlags): $script:FrsBurFlagsUrl" -ForegroundColor DarkCyan
                Write-Log FALLO $frsProblem
            }
            elseif ($frsPending.Count -gt 0) {
                $frsNames = Join-SpanishList $frsPending.ToArray()
                $frsProblem = if ($noSource) { "FRS intenta replicar SYSVOL desde $frsNames (evento 13508 del $frsPendingWhen), pero este es $($soleText): mira si quedan restos de un DC retirado." }
                    elseif ($frsPending.Count -eq 1) { "FRS no consigue replicar SYSVOL desde $frsNames (evento 13508 del $frsPendingWhen, sin el 13509 que indica que se ha resuelto): comprueba que está encendido, la resolución DNS y la conexión RPC con él. Si alguno de los dos acaba de arrancar, espera unos minutos y repite." }
                    else { "FRS no consigue replicar SYSVOL desde $frsNames (eventos 13508, el último del $frsPendingWhen, sin los 13509 que indican que se ha resuelto): comprueba que están encendidos, la resolución DNS y la conexión RPC con ellos. Si alguno acaba de arrancar, espera unos minutos y repite." }
                $result.Warnings.Add($frsProblem)
                Write-Host "  AVISO: $frsProblem" -ForegroundColor Yellow
                Write-Log AVISO $frsProblem
            }
        }
    }
    catch {
        $result.Warnings.Add("No se pudo leer SysvolReady: $($_.Exception.Message)")
        Write-Host "  AVISO: no se pudo leer el estado de SYSVOL." -ForegroundColor Yellow
        Write-Log AVISO "No se pudo leer SysvolReady: $($_.Exception.Message)"
    }
    # SYSVOL con DFSR que no está en estado normal (12/12, laboratorio de compatibilidad): tras restaurar todos los DCs a la
    # vez (o uno de una copia), DFSR deja SYSVOL en sincronización inicial (eventos 4612/4614) y no replica cambios hasta
    # sincronizar con otro DC; si todos están igual, ninguno sale. SysvolReady sigue a 1: lo dice el propio DFSR
    $dfsrStopped = 0
    $dfsrAbnormal = $dfsrSysvol -and $null -ne $dfsrSysvol.State -and [int]$dfsrSysvol.State -ne 4
    # Con la replicación parada, DFSR puede no mostrar la carpeta: entonces lo dice su registro de eventos
    if ($dfsrAbnormal -or ($localUsesDfsr -and -not $dfsrSysvol)) {
        $dfsrState = if ($dfsrSysvol) { [int]$dfsrSysvol.State } else { 5 }
        $dfsrNames = @{ 0 = 'sin inicializar'; 1 = 'inicializado'; 2 = 'sincronización inicial'; 3 = 'recuperación automática'; 5 = 'error' }
        # 2214: la replicación parada por el 2213 se ha reanudado
        # 4012: lleva sin replicar más de lo que admite DFSR (MaxOfflineTimeInDays, 60 días)
        # Los de otras carpetas replicadas con DFSR no cuentan: el 4012 nombra la carpeta ('SYSVOL Share') y el 2213/2214, la unidad
        $sysvolDrive = "$((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SysVol' -ErrorAction SilentlyContinue).SysVol)".Split(':')[0]
        $dfsrEvent = Get-WinEvent -FilterHashtable @{ LogName = 'DFS Replication'; Id = 2213, 2214, 4012, 4602, 4604, 4612, 4614 } -MaxEvents 100 -ErrorAction SilentlyContinue | Where-Object {
            $values = @($_.Properties | ForEach-Object { "$($_.Value)" })
            if ($_.Id -eq 4012) { @($values | Where-Object { $_ -match 'SYSVOL' }).Count -gt 0 }
            elseif ($_.Id -in 2213, 2214) {
                $drives = @($values | Where-Object { $_ -match '^[A-Za-z]:\\?$' } | ForEach-Object { $_.Substring(0, 1) })
                -not $sysvolDrive -or $drives.Count -eq 0 -or $drives -contains $sysvolDrive
            }
            else { $true }
        } | Select-Object -First 1
        $dfsrStopped = if ($dfsrEvent -and $dfsrEvent.Id -in 2213, 4012) { $dfsrEvent.Id } else { 0 }
        # En estado de error, un evento que no es la causa (p. ej., un 4604 de hace años) solo confunde
        $dfsrSince = if ($dfsrEvent -and ($dfsrStopped -or $dfsrState -ne 5)) { " (evento $($dfsrEvent.Id) del $($dfsrEvent.TimeCreated.ToString('dd/MM/yyyy HH:mm')))" } else { '' }
        $dfsrText = if ($dfsrStopped -eq 2213) { "SYSVOL (DFSR) no replica: la replicación está parada tras un apagado incorrecto$($dfsrSince). Haz una copia de la carpeta SYSVOL y reanuda la replicación con el comando que trae el propio evento (ResumeReplication, registro 'DFS Replication')." }
        elseif ($dfsrStopped -eq 4012) { "SYSVOL (DFSR) no replica: lleva más tiempo sin hacerlo del que admite DFSR (60 días por defecto) y se ha parado para no propagar archivos antiguos$($dfsrSince). $(if ($noSource) { "Es $($soleText): comprueba que sus GPO están bien y haz aquí una sincronización autoritativa (msDFSR-Options = 1)." } else { 'Si otro DC tiene SYSVOL bien, haz en este una sincronización NO autoritativa; la autoritativa, solo si todos los DCs están igual y en el que tenga las GPO más recientes.' })" }
        else { switch ($dfsrState) {
            2 { if ($noSource) { "SYSVOL (DFSR) sigue en sincronización inicial$($dfsrSince) y este es $($soleText): no hay otro con el que sincronizar, así que no saldrá solo de ese estado. Mientras siga así, un DC nuevo no recibiría las GPO ni NETLOGON: antes de promoverlo, haz aquí una sincronización autoritativa (msDFSR-Options = 1)." }
                else { "SYSVOL (DFSR) sigue en sincronización inicial$($dfsrSince): no replica cambios (GPO, NETLOGON) hasta sincronizar con otro DC. En un DC recién promovido es normal hasta el evento 4604. Si todos los DCs del dominio están igual (p. ej., restaurados a la vez de una instantánea o copia), ninguno saldrá solo: hace falta una sincronización autoritativa en uno (msDFSR-Options = 1)." } }
            5 { "SYSVOL (DFSR) está en estado de error$($dfsrSince): no replica. Revisa el registro 'DFS Replication' para saber por qué." }
            default { "SYSVOL (DFSR) está en estado '$($dfsrNames[$dfsrState])'$($dfsrSince): aún no replica con normalidad." }
        } }
        # Replicación parada (2213, 4012) o en error: no replica nada
        if (-not $dfsrAbnormal -and -not $dfsrStopped) { }   # sin la carpeta y sin esos eventos: se dice más abajo
        elseif ($dfsrState -eq 5 -or $dfsrStopped) {
            $result.Success = $false
            $result.Errors.Add($dfsrText)
            Write-Host "  FALLO: $dfsrText" -ForegroundColor Red
            Write-Log FALLO $dfsrText
        }
        else {
            $result.Warnings.Add($dfsrText)
            Write-Host "  AVISO: $dfsrText" -ForegroundColor Yellow
            Write-Log AVISO $dfsrText
        }
        if ($dfsrStopped -ne 2213 -and ($dfsrAbnormal -or $dfsrStopped)) { Write-Host "         Procedimiento de Microsoft (sincronización no autoritativa y autoritativa de SYSVOL con DFSR): $script:DfsrAuthoritativeUrl" -ForegroundColor DarkCyan }
    }
    # Una replicación parada puede no dar ningún error: la versión de cada GPO en AD, contra la de su GPT.INI en este DC
    $gpoCheck = Compare-GpoVersions -Pdc $(if (-not $pdcDown) { $pdc })
    if (-not $gpoCheck.Checked) {
        $result.Warnings.Add("No se pudo comparar la versión de las GPO entre AD y SYSVOL: $($gpoCheck.Error)")
        Write-Host "  AVISO: no se pudo comparar la versión de las GPO entre AD y SYSVOL: $($gpoCheck.Error)" -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
    }
    elseif ($gpoCheck.Items.Count -eq 0) {
        Write-Host "  OK: las $($gpoCheck.Total) GPO tienen en SYSVOL la misma versión que en AD." -ForegroundColor Green
        Write-Log OK "Las $($gpoCheck.Total) GPO tienen en SYSVOL la misma versión que en AD."
    }
    else {
        $versionText = { param($v) if ($null -eq $v) { 'no está' } elseif ($v -lt 0) { 'no se pudo leer' } else { "$v" } }
        $gpoText = Join-SpanishList @($gpoCheck.Items | ForEach-Object { "$($_.Name) (AD: $($_.AdVersion); SYSVOL: $(& $versionText $_.FileVersion))" }) -Max 8
        # Las que aquí no se han podido leer no dicen nada de la replicación
        $freshInPdc = @($gpoCheck.Items | Where-Object { $null -ne $_.PdcVersion -and $_.PdcVersion -eq $_.AdVersion -and -not ($null -ne $_.FileVersion -and $_.FileVersion -lt 0) })
        $pdcUnread = @($gpoCheck.Items | Where-Object { $null -ne $_.PdcVersion -and $_.PdcVersion -lt 0 }).Count
        $oneGpo = $gpoCheck.Items.Count -eq 1
        # Sin su carpeta en SYSVOL no se puede editar: volver a guardar un cambio no la arregla
        $lostItems = @($gpoCheck.Items | Where-Object { $null -eq $_.FileVersion })
        $lostFolders = $lostItems.Count
        $unreadFiles = @($gpoCheck.Items | Where-Object { $null -ne $_.FileVersion -and $_.FileVersion -lt 0 }).Count
        $allUnread = $unreadFiles -eq $gpoCheck.Items.Count
        $onlyDc = $dcs.Count -eq 1 -and $nameless.Count -eq 0 -and $unlinked.Count -eq 0
        $recoverFrom = "$(if (-not $onlyDc) { 'otro DC que lo tenga o de ' })una copia de seguridad"
        # Las dos predeterminadas (su identificador es el mismo en todos los dominios) no se borran: se regeneran
        $defaultLost = @($lostItems | Where-Object { @('{31B2F340-016D-11D2-945F-00C04FB984F9}', '{6AC1786C-016F-11D2-945F-00C04FB984F9}') -contains "$($_.Id)" } | ForEach-Object { "$($_.Name)" })
        $customLost = $lostFolders - $defaultLost.Count
        # Sin /target, dcgpofix rehace las dos: se perdería la configuración de la que está bien
        $fixTarget = if ($defaultLost.Count -gt 1) { 'Both' } elseif (@($lostItems | Where-Object { "$($_.Id)" -eq '{31B2F340-016D-11D2-945F-00C04FB984F9}' }).Count -gt 0) { 'Domain' } else { 'DC' }
        $recreateText = @(
            if ($defaultLost.Count -gt 0) { "regenera $(Join-SpanishList $defaultLost) con 'dcgpofix /ignoreschema /target:$fixTarget', que $(if ($defaultLost.Count -eq 1) { 'la deja' } else { 'las deja' }) como en un dominio nuevo" }
            if ($customLost -gt 0) { if ($defaultLost.Count -gt 0) { "borra $(if ($customLost -eq 1) { 'la otra que falta y créala' } else { 'las demás que faltan y créalas' }) de nuevo" } elseif ($customLost -eq 1 -and $oneGpo) { 'borra la GPO y créala de nuevo' } elseif ($lostFolders -eq $gpoCheck.Items.Count) { 'borra esas GPO y créalas de nuevo' } else { 'bórralas y créalas de nuevo' } }
        ) -join ', y '
        $halfEdited = if ($lostFolders -eq $gpoCheck.Items.Count) { "falta $(if ($oneGpo) { 'su carpeta' } else { 'la carpeta de cada una' }) en SYSVOL, o el archivo GPT.INI que va en ella, y así no se $(if ($oneGpo) { 'puede' } else { 'pueden' }) editar. Recupéralo de $($recoverFrom); si no hay ninguna, $recreateText" }
                      elseif ($allUnread) { "no se pudo leer $(if ($oneGpo) { 'su GPT.INI: revisa los permisos de su carpeta' } else { 'el GPT.INI de ninguna: revisa los permisos de sus carpetas' }) en SYSVOL, o repite la opción por si estaba en uso" }
                      elseif ($lostFolders + $unreadFiles -eq $gpoCheck.Items.Count) { "a unas les falta su carpeta en SYSVOL, o el archivo GPT.INI que va en ella, y así no se pueden editar (recupéralo de $($recoverFrom); si no hay ninguna, $recreateText), y otras no se pudieron leer (revisa los permisos de su carpeta)" }
                      elseif ($oneGpo) { 'esa GPO se quedó a medias al editarla (se arregla volviendo a guardar un cambio en ella)' }
                      else { "esas GPO se quedaron a medias al editarlas (se arregla volviendo a guardar un cambio en ellas$(if ($lostFolders -gt 0) { "; las que no están en SYSVOL no se pueden editar: recupera su carpeta o su GPT.INI de $($recoverFrom); si no hay ninguna, $recreateText" })$(if ($unreadFiles -gt 0) { '; en las que no se pudieron leer, revisa los permisos de su carpeta' }))" }
        $cause = if ($allUnread) { "$($halfEdited.Substring(0, 1).ToUpper())$($halfEdited.Substring(1))." }
                 elseif ($freshInPdc.Count -gt 0) { "En el emulador PDC sí $(if ($oneGpo) { 'está' } else { 'están' }) al día$(if (-not $oneGpo) { " ($($freshInPdc.Count) de $($gpoCheck.Items.Count))" }): a este DC no le llegan bien los cambios de SYSVOL. Revisa el registro '$(if ($frsSysvol) { 'File Replication Service' } else { 'DFS Replication' })' en los dos." }
                 elseif ($gpoCheck.PdcRead -and $pdcUnread -eq 0) { "En el emulador PDC tampoco $(if ($oneGpo) { 'está' } else { 'están' }) al día$(if ($unreadFiles -gt 0) { ' (sin contar las que aquí no se pudieron leer)' }): o SYSVOL no replica hacia ninguno de los dos, o $halfEdited." }
                 elseif ($noSource) { "$($halfEdited.Substring(0, 1).ToUpper())$($halfEdited.Substring(1))." }
                 else { "O SYSVOL no replica bien en este DC, o $halfEdited." }
        # Sin otro DC escribible no hay replicación a la que esperar
        $changedText = if ($noSource -or $allUnread) { '' } elseif ($oneGpo) { 'Si se ha cambiado hace unos minutos, espera y repite.' } else { 'Si se han cambiado hace unos minutos, espera y repite.' }
        $versionIssue = if ($allUnread) { "No se pudo leer en el SYSVOL de este DC la versión de $($gpoCheck.Items.Count) de las $($gpoCheck.Total) GPO: $gpoText." } else { "$($gpoCheck.Items.Count) de las $($gpoCheck.Total) GPO no $(if ($oneGpo) { 'tiene' } else { 'tienen' }) en el SYSVOL de este DC la versión que dice AD: $gpoText." }
        $cause = "$changedText $cause".Trim()
        $result.Warnings.Add("$versionIssue $cause")
        Write-Host "  AVISO: $versionIssue" -ForegroundColor Yellow
        Write-Host "         $cause" -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
    }
    # SYSVOL replicado con FRS (dominios que vienen de Windows Server 2003 sin migrar a DFSR): FRS está obsoleto y en
    # un dominio así no se pueden promover DCs con Windows Server 2019 o posterior
    if ($sysvolState -and $sysvolState.Method -eq 'Migrando') {
        $advice = Get-SysvolMigrationAdvice $sysvolState
        $result.Warnings.Add("$advice Este DC sirve ahora SYSVOL con $(if ($null -eq $localUsesDfsr) { 'un método que no se ha podido determinar' } elseif ($localUsesDfsr) { 'DFSR' } else { 'FRS' }). Hasta terminarla no se pueden promover DCs con Windows Server 2019 o posterior.")
        Write-Host "  AVISO: $($result.Warnings[$result.Warnings.Count - 1])" -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
    }
    elseif ($frsSysvol) {
        $modernDcs = @($dcObjects | Where-Object { "$($_.OperatingSystemVersion)" -match '\((\d+)\)' -and [int]$Matches[1] -ge 17763 } | ForEach-Object { $_.HostName })
        $oldDcs = @($dcObjects | Where-Object { "$($_.OperatingSystemVersion)" -match '\((\d+)\)' -and [int]$Matches[1] -lt 6001 } | ForEach-Object { $_.HostName })
        $frsAdvice = Get-FrsMigrationAdvice -ModernDcs $modernDcs -OldDcs $oldDcs -DomainLevel $(if ($domainInfo) { [int]$domainInfo.DomainMode } else { -1 })
        $result.Warnings.Add("$($frsAdvice.Text) En un dominio con FRS no se pueden promover DCs con Windows Server 2019 o posterior.")
        Write-Host "  AVISO: $($result.Warnings[$result.Warnings.Count - 1])" -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
    }
    elseif (-not $dfsrSysvol -and -not $dfsrStopped) {
        # DFSR según el directorio (o sin datos), pero este DC no tiene la carpeta replicada: no se sabe si replica
        $sysvolReason = if ($localUsesDfsr) { "el dominio usa DFSR, pero el servicio DFSR de este DC no muestra la carpeta SYSVOL ($(if ($service = Get-Service -Name DFSR -ErrorAction SilentlyContinue) { "servicio $(Get-ServiceStateName "$($service.Status)")" } else { 'servicio no instalado' }))" }
                        else { 'no se ha podido determinar si usa FRS o DFSR' }
        $result.Warnings.Add("No se puede asegurar que SYSVOL se replique en este DC: $sysvolReason. Revisa el servicio y el registro 'DFS Replication'.")
        Write-Host "  AVISO: $($result.Warnings[$result.Warnings.Count - 1])" -ForegroundColor Yellow
        Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
    }
    else {
        Write-Log INFO "Replicación de SYSVOL: DFSR (estado $(if ($dfsrSysvol) { $dfsrSysvol.State } else { 'sin datos' }))."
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
            $isGc = try { [bool](Get-ADDomainController -Identity (Get-LocalFqdn) -Server (Get-LocalFqdn) -ErrorAction Stop).IsGlobalCatalog } catch { $null }
            $gcText = if ($null -eq $isGc) { 'Este DC no atiende como catálogo global (isGlobalCatalogReady = FALSE), y no se ha podido leer si está configurado para serlo.' }
                      elseif ($isGc) { 'Este DC es catálogo global, pero aún no ha terminado de recibir las particiones del bosque (isGlobalCatalogReady = FALSE).' }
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
        foreach ($volume in @(Get-AdVolumeUsage)) {
            $freePct = if ($volume.Size -gt 0) { [Math]::Round(($volume.Free / $volume.Size) * 100, 1) } else { 0 }
            $freeGb = [Math]::Round($volume.Free / 1GB, 1)
            $use = Join-SpanishList @($volume.Uses)
            $freeText = "$($freePct.ToString('0.#')) %"
            $freeGbText = "$($freeGb.ToString('0.#')) GB"
            Write-Host "  Espacio libre en $($volume.Label) ($use): $freeText ($freeGbText)"
            Write-Log INFO "Espacio libre en $($volume.Label) ($use): $freeText ($freeGbText)"
            if ($freePct -lt 10 -or $freeGb -lt 2) {
                $result.Warnings.Add("Queda poco espacio libre en $($volume.Label), que usa AD para: $use ($freeText, $freeGbText). Sin espacio, AD deja de aceptar cambios.")
                Write-Host "  AVISO: queda poco espacio libre en $($volume.Label): sin espacio, AD deja de aceptar cambios." -ForegroundColor Yellow
                Write-Log AVISO $result.Warnings[$result.Warnings.Count - 1]
            }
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
        Write-Host "ERROR: el nivel funcional del bosque ($(Get-FunctionalLevelName ([int]$forest.ForestMode))) no soporta la Papelera de Reciclaje." -ForegroundColor Red
        Write-Host "Se requiere Windows Server 2008 R2 o superior." -ForegroundColor Red
        Write-Log ERROR "El nivel funcional del bosque ($(Get-FunctionalLevelName ([int]$forest.ForestMode))) no soporta la Papelera de Reciclaje."
        return
    }

    # El cambio se hace en el maestro de nombres de dominio: se consulta allí para no depender
    # de que la habilitación hecha desde otro DC haya replicado ya a este
    $namingMaster = $forest.DomainNamingMaster
    if (-not $namingMaster) {
        Write-Status FALLO "el rol de maestro de nombres de dominio no tiene un titular válido: tómalo en un DC que funcione y repite esta opción." -Indent 0
        return
    }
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
        # Los ámbitos son la partición del bosque y los DCs que ya lo saben (su NTDS Settings; no todos se anotan: un RODC no). Estos,
        # solo en el log: en pantalla parecería que en los que faltan no está habilitada
        $state.Feature.EnabledScopes | Where-Object { "$_" -notmatch '^CN=NTDS Settings' } | ForEach-Object { if ("$_" -match '^CN=Partitions,CN=Configuration,') { "todo el bosque $($forest.Name)" } else { "$_" } } | Sort-Object -Unique | ForEach-Object { Write-Host " - $_" }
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
    Write-Host " - Lo que ya está eliminado deja de poder recuperarse: si hay que rescatar algún objeto borrado (reanimarlo o" -ForegroundColor Yellow
    Write-Host "   restaurarlo de una copia), hazlo ANTES. La Papelera solo protege lo que se elimine a partir de ahora." -ForegroundColor Yellow
    # Cuántas cuentas y grupos se perderían, para no confirmar a ciegas
    try {
        # Sin fechas: whenChanged es de cada DC, y en uno recién promovido es la de su llegada a él, no la del borrado
        $deleted = @(Get-ADObject -LDAPFilter '(&(isDeleted=TRUE)(|(objectClass=user)(objectClass=group)))' -IncludeDeletedObjects -ResultSetSize 1000 -ErrorAction Stop)
        if ($deleted.Count -gt 0) {
            # Un nombre creado y borrado varias veces sale una sola vez, con su número
            $deletedNames = @($deleted | ForEach-Object { "$(($_.Name -split "`n")[0])" } | Group-Object | Sort-Object Name)
            $someDeleted = Join-SpanishList @($deletedNames | Select-Object -First 8 | ForEach-Object { if ($_.Count -gt 1) { "$($_.Name) ($($_.Count) veces)" } else { $_.Name } })
            Write-Host "   Ahora hay $(if ($deleted.Count -eq 1) { '1 objeto eliminado (usuario, equipo o grupo)' } else { "$(if ($deleted.Count -ge 1000) { 'al menos 1000' } else { $deleted.Count }) usuarios, equipos y grupos eliminados" }) en este dominio$(if ($deletedNames.Count -gt 8) { '. Por ejemplo' }): $someDeleted." -ForegroundColor Yellow
        }
        Write-Log INFO "Papelera: $($deleted.Count) usuarios, equipos y grupos eliminados en este dominio antes de habilitarla."
    }
    catch { Write-Log INFO "Papelera: no se pudieron contar los objetos eliminados: $($_.Exception.Message)" }
    Write-Host " - Se replica a todos los DCs del bosque: antes, comprueba con la opción 1 que la replicación funciona." -ForegroundColor Yellow
    if ($script:SessionSections.ContainsKey('Salud')) {
        $healthFailures = @($script:SessionSections['Salud'].Lines | Where-Object { $_.Level -eq 'FALLO' }).Count
        if ($healthFailures -gt 0) { Write-Host "   La última vez que se ha ejecutado en esta sesión dio $healthFailures fallo(s): corrígelos antes." -ForegroundColor Red }
    }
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
        Write-Host "Nota: lo que tarde en llegar a todos los DCs depende del intervalo de replicación entre sitios." -ForegroundColor DarkGray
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
# Otros grupos con los que se puede acabar siendo administrador del dominio. No los usan las opciones 2, 7 y 9 (allí
# cuentan los de Get-PrivilegedGroupSet). Los que no existen (Key Admins antes de 2016, DnsAdmins sin DNS) se omiten.
function Get-OperatorGroupSet {
    param([Parameter(Mandatory)]$Domain, [Parameter(Mandatory)][bool]$IsForestRoot, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Failures)
    $sid = $Domain.DomainSID.Value
    $definitions = [ordered]@{
        'Account Operators' = 'S-1-5-32-548'
        'Server Operators'  = 'S-1-5-32-549'
        'Print Operators'   = 'S-1-5-32-550'
        'Backup Operators'  = 'S-1-5-32-551'
        'Key Admins'        = "$sid-526"
    }
    if ($IsForestRoot) { $definitions['Enterprise Key Admins'] = "$sid-527" }
    $groups = [ordered]@{}
    foreach ($key in $definitions.Keys) {
        try { $groups[$key] = Get-ADGroup -Identity $definitions[$key] -ErrorAction Stop }
        catch {
            if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') { Write-Log INFO "No se revisa el grupo '$key' (SID $($definitions[$key])): $($_.Exception.Message)" }
            else {
                # Al resumen va una sola línea con todos ('Sin revisar…')
                $Failures.Add($key); Write-Host "AVISO: no se pudo leer el grupo '$key': $($_.Exception.Message)" -ForegroundColor Yellow; Write-Log AVISO "No se pudo leer el grupo '$key': $($_.Exception.Message)"
            }
        }
    }
    # DnsAdmins no tiene un SID fijo: lo crea el servicio DNS, con el mismo nombre en todos los idiomas
    try {
        $dnsAdmins = @(Get-ADGroup -LDAPFilter '(sAMAccountName=DnsAdmins)' -ErrorAction Stop) | Select-Object -First 1
        if ($dnsAdmins) { $groups['DnsAdmins'] = $dnsAdmins }
    }
    catch { $Failures.Add('DnsAdmins'); Write-Host "AVISO: no se pudo leer el grupo 'DnsAdmins': $($_.Exception.Message)" -ForegroundColor Yellow; Write-Log AVISO "No se pudo leer el grupo 'DnsAdmins': $($_.Exception.Message)" }
    return $groups
}

# DC al que preguntar por un objeto de otro dominio, a partir de su DN; $null si es de este o no responde ninguno. Se guarda
# en $Cache (dominio -> servidor) para no buscarlo con cada cuenta.
function Get-ServerForDn {
    param([Parameter(Mandatory)][string]$DistinguishedName, [Parameter(Mandatory)][string]$LocalDomain, [Parameter(Mandatory)][hashtable]$Cache)
    $dnsName = Get-DomainOfDn $DistinguishedName
    if (-not $dnsName -or $dnsName -eq $LocalDomain) { return $null }
    if (-not $Cache.ContainsKey($dnsName)) {
        $Cache[$dnsName] = $null
        try {
            $found = "$(@((Get-ADDomainController -Discover -DomainName $dnsName -Service ADWS -ErrorAction Stop).HostName)[0])"
            if ($found -and (Test-TcpPort -ComputerName $found -Port 9389)) { $Cache[$dnsName] = $found }
        }
        catch { Write-Log INFO "No se encontró ningún DC de '$dnsName' al que preguntar: $($_.Exception.Message)" }
    }
    return $Cache[$dnsName]
}

function Get-PrivilegedGroupAudit {
    Write-Host ""
    Write-Host "=== Auditoría de miembros de grupos privilegiados ===" -ForegroundColor Cyan
    Write-Host "(UltimoLogon puede llevar entre 9 y 14 días de retraso: AD no lo replica en cada inicio de sesión)" -ForegroundColor DarkGray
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
    $unreadGroups = New-Object System.Collections.Generic.List[string]
    $groupsToAudit = Get-PrivilegedGroupSet -Domain $domain -IsForestRoot $isForestRoot -Failures $unreadGroups
    $operatorGroups = Get-OperatorGroupSet -Domain $domain -IsForestRoot $isForestRoot -Failures $unreadGroups
    foreach ($key in $operatorGroups.Keys) { $groupsToAudit[$key] = $operatorGroups[$key] }
    # Una cuenta recién creada sin ningún inicio de sesión es normal; pasado este plazo, no
    $newAccountDays = 14
    $domainServers = @{}

    # Para el resumen de la sesión: miembros por grupo y cuentas con cada tipo de aviso (sin repetir entre grupos)
    $memberCounts = [ordered]@{}
    foreach ($key in $unreadGroups) { $memberCounts[$key] = 'sin leer' }
    $findings = [ordered]@{
        'Sin inicio de sesión en más de 90 días'           = New-Object System.Collections.Generic.List[string]
        'Habilitadas y sin ningún inicio de sesión'        = New-Object System.Collections.Generic.List[string]
        'Deshabilitadas, pero aún en grupos privilegiados' = New-Object System.Collections.Generic.List[string]
        'Con contraseña que no caduca nunca'               = New-Object System.Collections.Generic.List[string]
        'De otro dominio, sin poder leer sus datos'        = New-Object System.Collections.Generic.List[string]
        'De otro bosque o dominio de confianza'            = New-Object System.Collections.Generic.List[string]
        'Identidades de Windows que incluyen a cualquiera' = New-Object System.Collections.Generic.List[string]
    }
    foreach ($grpKey in $groupsToAudit.Keys) {
        $group = $groupsToAudit[$grpKey]
        Write-Host ""
        Write-Host "--- $grpKey$(if ($grpKey -ne $group.Name) { " ($($group.Name))" }) ---" -ForegroundColor Cyan
        if ($operatorGroups.Contains($grpKey) -and $grpKey -notin 'DnsAdmins', 'Key Admins', 'Enterprise Key Admins') {
            Write-Host "  (Microsoft recomienda dejarlo vacío: sus miembros pueden llegar a controlar los DCs)" -ForegroundColor DarkGray
        }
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

        try {
            $knownNames = @($members | Where-Object { $_ } | ForEach-Object { "$($_.Name)"; "$($_.SID)" })
            $identities = @(Get-WindowsIdentityMembers -GroupDn $group.DistinguishedName | Where-Object { $knownNames -notcontains "$($_.Name)" })
            if ($identities.Count -gt 0) { $members = @(@($members | Where-Object { $_ }) + $identities) }
        }
        catch {
            Write-Host "  AVISO: no se ha podido comprobar si incluye identidades de Windows (Todos, Usuarios autentificados): $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Log AVISO "Grupo '$grpKey': identidades de Windows sin comprobar: $($_.Exception.Message)"
            # Sin ningún otro miembro, no se puede decir que esté vacío
            if (-not $members) { $memberCounts[$grpKey] = 'sin leer'; continue }
        }

        if (-not $members) {
            Write-Host "  (sin miembros)" -ForegroundColor DarkGray
            Write-Log INFO "Grupo '$grpKey': sin miembros."
            $memberCounts[$grpKey] = 0
            continue
        }

        $rows = foreach ($m in $members) {
            # De otro bosque, por una confianza, o una identidad de Windows: aquí solo está su SID
            $foreignKind = Get-ForeignMemberKind $m
            if ($foreignKind) {
                $foreignName = Get-MemberLabel $m
                $value = if ($foreignKind -eq 'Externa') { 'N/D' } else { '-' }
                [PSCustomObject]@{
                    Nombre = "$foreignName [$(if ($foreignKind -eq 'Externa') { 'otro bosque' } else { 'identidad de Windows' })]"; SamAccountName = $null; Habilitada = $value; UltimoLogon = $value
                    UltimoCambioPassword = $value; PassNuncaExpira = $value; Creada = $null; SinLeer = $false; Externa = $(if ($foreignKind -eq 'Externa') { $foreignName }); Abierta = $(if ($foreignKind -eq 'Abierta') { $foreignName })
                }
                continue
            }
            $class = "$($m.objectClass)"
            $server = @{}
            # De otro dominio: con su nombre, porque puede llamarse igual que una de este (las dos cuentas Administrador, p. ej.)
            $memberDomain = Get-DomainOfDn $m.DistinguishedName
            $fromOther = [bool]($memberDomain -and $memberDomain -ne $domain.DNSRoot)
            $domainText = if ($fromOther) { " (de $memberDomain)" } else { '' }
            try {
                # Los de otro dominio se leen en uno de sus DCs: en este no están
                $otherServer = Get-ServerForDn -DistinguishedName $m.DistinguishedName -LocalDomain $domain.DNSRoot -Cache $domainServers
                if ($otherServer) { $server.Server = $otherServer }
                if ($class -eq 'otro dominio' -and $otherServer) { $class = "$((Get-ADObject -Identity $m.DistinguishedName @server -ErrorAction Stop).ObjectClass)" }
                if ($class -in $script:AccountClasses) {
                    $u = Get-ADObject -Identity $m.DistinguishedName -Properties sAMAccountName, userAccountControl, lastLogonTimestamp, pwdLastSet, whenCreated, objectSid @server -ErrorAction Stop
                    $isPerson = $class -in 'user', 'inetOrgPerson'
                    $flags = [int]$u.userAccountControl
                    [PSCustomObject]@{
                        Nombre               = if ($isPerson) { $u.Name } else { "$($u.Name) [$class]" }
                        SamAccountName       = "$($u.sAMAccountName)$domainText"
                        Habilitada           = -not ($flags -band 0x2)
                        UltimoLogon          = $(if ($u.lastLogonTimestamp) { [datetime]::FromFileTime([int64]$u.lastLogonTimestamp) })
                        UltimoCambioPassword = $(if ($u.pwdLastSet) { [datetime]::FromFileTime([int64]$u.pwdLastSet) })
                        PassNuncaExpira      = if ($isPerson) { [bool]($flags -band 0x10000) } else { '-' }
                        Creada               = $u.whenCreated
                        Integrada            = "$($u.objectSid)" -match '^S-1-5-21-.*-500$'
                        SinLeer              = $false
                        Externa              = $null
                        Abierta              = $null
                    }
                    continue
                }
            }
            catch { Write-Log INFO "Grupo '$grpKey': no se pudieron leer los datos de '$($m.DistinguishedName)': $($_.Exception.Message)" }
            $value = if ($fromOther -or $class -in $script:AccountClasses) { 'N/D' } else { '-' }
            [PSCustomObject]@{
                Nombre = "$($m.Name)$(if (-not $m.SamAccountName) { $domainText })$(if ($class -ne 'user') { " [$class]" })"; SamAccountName = $(if ($m.SamAccountName) { "$($m.SamAccountName)$domainText" })
                Habilitada = $value; UltimoLogon = $value; UltimoCambioPassword = $value; PassNuncaExpira = $value; Creada = $null; SinLeer = ($value -eq 'N/D'); Externa = $null; Abierta = $null
            }
        }

        # Las fechas, en el mismo formato que el resto: la tabla usaría el del idioma de Windows
        $tableDate = { param($Value) if ($Value -is [datetime]) { $Value.ToString('dd/MM/yyyy HH:mm') } else { $Value } }
        $rows | Select-Object Nombre, SamAccountName, Habilitada, @{ n = 'UltimoLogon'; e = { & $tableDate $_.UltimoLogon } },
            @{ n = 'UltimoCambioPassword'; e = { & $tableDate $_.UltimoCambioPassword } }, PassNuncaExpira | Format-Table -AutoSize | Out-String -Width 250 | Write-Host
        Write-Log INFO "Grupo '$grpKey': $(@($rows).Count) miembro(s): $(@($rows | ForEach-Object { if ($_.SamAccountName) { $_.SamAccountName } else { $_.Nombre } }) -join ', ')"
        $memberCounts[$grpKey] = @($rows).Count

        foreach ($r in $rows) {
            $kinds = @()
            $label = if ($r.SamAccountName) { $r.SamAccountName } else { $r.Nombre }
            if ($r.SinLeer) {
                Write-Host "  AVISO: no se pudieron leer los datos de '$label' ($(if ("$($r.Nombre)".EndsWith('[group]')) { 'es un grupo de otro dominio y aquí no se ven sus miembros: revísalos en un DC de ese dominio' } else { 'de otro dominio que no responde, o sin permiso' }))." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': no se pudieron leer los datos de '$label'."
                $kinds += 'De otro dominio, sin poder leer sus datos'
            }
            if ($r.Externa) {
                $unresolved = $r.Externa -like 'S-1-*'
                Write-Host "  AVISO: '$($r.Externa)' es de otro bosque o dominio de confianza y sus datos no se ven desde aquí. $(if ($unresolved) { 'No se ha podido traducir su nombre: si ese dominio o esa cuenta ya no existen, es un resto y hay que quitarlo del grupo; si existen, comprueba' } else { 'Comprueba' }) allí que está en uso y que debe tener estos privilegios." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.Externa)' es de otro bosque o dominio de confianza; sus datos no se ven desde aquí."
                $kinds += 'De otro bosque o dominio de confianza'
            }
            if ($r.Abierta) {
                Write-Host "  AVISO: '$($r.Abierta)' no es una cuenta: incluye a cualquier usuario o equipo, y todos tienen los privilegios de este grupo. Quítalo." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.Abierta)' incluye a cualquier usuario o equipo."
                $kinds += 'Identidades de Windows que incluyen a cualquiera'
            }
            if ($r.UltimoLogon -is [datetime] -and $r.UltimoLogon -lt (Get-Date).AddDays(-90)) {
                Write-Host "  AVISO: '$($r.SamAccountName)' sin login registrado desde hace más de 90 días ($($r.UltimoLogon.ToString('dd/MM/yyyy')))." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' sin login desde hace más de 90 días ($($r.UltimoLogon.ToString('dd/MM/yyyy')))."
                $kinds += 'Sin inicio de sesión en más de 90 días'
            }
            elseif ($r.Habilitada -eq $true -and $null -eq $r.UltimoLogon -and $r.Creada -and $r.Creada -gt (Get-Date).AddDays(-$newAccountDays)) {
                Write-Host "  INFO: '$($r.SamAccountName)' se creó el $($r.Creada.ToString('dd/MM/yyyy')) y todavía no ha iniciado sesión." -ForegroundColor DarkGray
                Write-Log INFO "Grupo '$grpKey': '$($r.SamAccountName)', creada el $($r.Creada.ToString('dd/MM/yyyy')), aún sin inicio de sesión."
            }
            elseif ($r.Habilitada -eq $true -and $null -eq $r.UltimoLogon) {
                Write-Host "  AVISO: '$($r.SamAccountName)' está habilitada y no tiene ningún inicio de sesión registrado." -ForegroundColor Yellow
                Write-Log AVISO "Grupo '$grpKey': '$($r.SamAccountName)' habilitada y sin ningún inicio de sesión registrado."
                $kinds += 'Habilitadas y sin ningún inicio de sesión'
            }
            if ($r.Habilitada -eq $false -and $r.Integrada) {
                Write-Host "  INFO: '$($r.SamAccountName)' está deshabilitada, pero es la cuenta Administrador integrada: no la quites de sus grupos (es la que se usa para recuperar el dominio)." -ForegroundColor DarkGray
                Write-Log INFO "Grupo '$grpKey': '$($r.SamAccountName)' deshabilitada; es la cuenta Administrador integrada."
            }
            elseif ($r.Habilitada -eq $false) {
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
                $shown = if ($r.Externa) { $r.Externa } elseif ($r.Abierta) { "$($r.Abierta) (en $grpKey)" } else { $label }
                if ($findings[$kind] -notcontains $shown) { $findings[$kind].Add($shown) }
            }
        }
    }
    $countText = @($memberCounts.Keys | ForEach-Object { "$_ $($memberCounts[$_])" }) -join ', '
    Add-SessionLine -Key 'Grupos' -Level INFO -Text "Miembros, incluidos los de grupos anidados: $countText."
    $unreadCount = @($memberCounts.Keys | Where-Object { "$($memberCounts[$_])" -eq 'sin leer' })
    if ($unreadCount.Count -gt 0) { Add-SessionLine -Key 'Grupos' -Level AVISO -Text "Sin revisar, porque no se han podido leer: $(Join-SpanishList $unreadCount). Repite la opción." }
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
    Write-Host "Ejecutando las validaciones de salud obligatorias antes de crear la cuenta..." -ForegroundColor Cyan
    if ($legacy) {
        Write-Host "Modo limitado: si alguna validación cita una opción que aquí no está (de la 3 a la 10, o la 103), es para el DC nuevo, con Windows" -ForegroundColor DarkGray
        Write-Host "Server 2016 o posterior." -ForegroundColor DarkGray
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
                # Solo el PDC del dominio raíz usa un NTP externo; el de un dominio secundario, la hora del dominio superior
                $isRootDomain = try { $dcParam = Get-LocalDcParam; (Get-LocalDomain).DNSRoot -eq (Get-ADForest @dcParam -ErrorAction Stop).RootDomain } catch { $true }
                $pdcSourceText = if ($isRootDomain) { 'un NTP externo' } else { 'la hora del dominio superior' }
                if ($isPdc) {
                    Write-Host "Este DC es el emulador PDC: configura en él $pdcSourceText ($(Get-TimeFixText -External:$isRootDomain)) y vuelve a intentarlo." -ForegroundColor Red
                }
                else {
                    Write-Host "Configura primero $pdcText con $pdcSourceText$(if ($pdc) { " ($(Get-TimeFixText -HostName $pdc -External:$isRootDomain))" }) y después este DC con la jerarquía del dominio ($(Get-TimeFixText)). Luego vuelve a intentarlo." -ForegroundColor Red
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
            if ($health.NetworkNotDomain) {
                Write-Host "La tarjeta de red no tiene el perfil Dominio: los demás DCs pueden no poder replicar la cuenta desde este. Repáralo con la opción 101 del menú y vuelve a intentarlo." -ForegroundColor Red
            }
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
    $rootText = if ($isForestRoot) { 'sí' } else { 'no' }
    Write-Host "¿Dominio raíz?    : $rootText"
    Write-Log INFO "Dominio: $($domain.DNSRoot) | Bosque: $($forest.Name) | Dominio raíz: $rootText"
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

    $createStart = Get-Date
    $description = "Cuenta administrativa secundaria - creada $(Get-Date -Format 'yyyy-MM-dd HH:mm') por $env:USERNAME"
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
            -Description $description `
            -ErrorAction Stop
        Write-Log OK "Cuenta '$samAccountName' creada (deshabilitada) en $ouPath."
    }
    catch {
        $createError = $_.Exception.Message
        Write-Host "ERROR al crear el usuario: $createError" -ForegroundColor Red
        Write-Log ERROR "Error al crear el usuario '$samAccountName': $createError"
        # La conexión puede cortarse después de crearla: se mira si ha quedado a medias, para no dejarla sin avisar
        $leftover = ''
        try {
            $halfCreated = @(Get-ADUser -LDAPFilter "(sAMAccountName=$(ConvertTo-LdapFilterText $samAccountName))" -Server $dcServer -Properties whenCreated, Description -ErrorAction Stop) | Select-Object -First 1
            # Una cuenta que no es de este intento (creada en otro DC mientras se preguntaba, p. ej.) no se toca. La fecha sola no
            # basta, porque es la del reloj del DC que la creó: también se mira la descripción, que se escribe al crearla
            if ($halfCreated -and -not ($halfCreated.whenCreated -ge $createStart.AddSeconds(-5) -and "$($halfCreated.Description)" -eq $description)) {
                $leftover = "Ya hay una cuenta '$samAccountName' que no es de este intento$(if ($halfCreated.whenCreated) { ", creada el $($halfCreated.whenCreated.ToString('dd/MM/yyyy HH:mm'))" }) ($($halfCreated.DistinguishedName)): no se ha tocado."
                Write-Log INFO $leftover
            }
            elseif ($halfCreated -and -not $halfCreated.Enabled) {
                Write-Log ACCION "Eliminando la cuenta a medio crear '$samAccountName' ($($halfCreated.DistinguishedName))."
                Remove-ADUser -Identity $halfCreated.DistinguishedName -Server $dcServer -Confirm:$false -ErrorAction Stop
                $leftover = 'Se había quedado a medio crear y se ha eliminado: puedes repetir la opción.'
                Write-Log OK "Cuenta a medio crear '$samAccountName' eliminada."
            }
        }
        catch {
            $leftover = "No se ha podido comprobar o eliminar en ${dcServer}: mira a mano si '$samAccountName' ha quedado creada y deshabilitada y, si es así, bórrala."
            Write-Log ERROR "No se pudo comprobar o eliminar la cuenta a medio crear '$samAccountName': $($_.Exception.Message)"
            Add-SessionChange "Cuenta '$samAccountName': puede haber quedado a medio crear (deshabilitada) en $ouPath."
        }
        if ($leftover) { Write-Host $leftover -ForegroundColor Yellow }
        Add-SessionLine -Key 'Cuenta' -Level ERROR -Text "Error al crear la cuenta en $ouPath : $($createError.TrimEnd('.')).$(if ($leftover) { " $leftover" })"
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
        $setupError = if ($_.Exception.GetType().Name -eq 'ADPasswordComplexityException') { 'la contraseña no cumple la directiva de contraseñas del dominio (longitud, complejidad o historial)' } else { $_.Exception.Message }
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
    $unreadGroups = New-Object System.Collections.Generic.List[string]
    $groupsToAdd = Get-PrivilegedGroupSet -Domain $domain -IsForestRoot ($isForestRoot -and $addForestGroups) -Failures $unreadGroups
    foreach ($key in $unreadGroups) { $accountWarnings.Add("No se ha añadido a '$key': no se pudo leer ese grupo. Añádela a mano cuando el dominio responda.") }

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
    Test-AccountReplication -SamAccountName $samAccountName -SourceDc $dcServer -GroupCount $addedGroups.Count
    Write-Log INFO "Fin de la tarea de creación del usuario '$samAccountName'."
}

# Comprueba que una cuenta recién creada llega a los demás DCs escribibles, con sus grupos: mientras no llegue, no se puede
# iniciar sesión con ella en ellos. Dentro del mismo sitio tarda unos 15 s; entre sitios, hasta el siguiente intervalo.
function Test-AccountReplication {
    param([Parameter(Mandatory)][string]$SamAccountName, [Parameter(Mandatory)][string]$SourceDc, [int]$GroupCount, [int]$Seconds = 60)
    $siteOf = @{}
    try {
        $writable = @(Get-ADDomainController -Filter { IsReadOnly -eq $false } -ErrorAction Stop)
        foreach ($item in $writable) { $siteOf["$($item.HostName)"] = "$($item.Site)" }
        $others = @($writable | ForEach-Object { $_.HostName } | Where-Object { $_ -ne $SourceDc })
    }
    catch { Write-Log INFO "No se pudo comprobar si la cuenta llega a los demás DCs: $($_.Exception.Message)"; return }
    if ($others.Count -eq 0) { return }
    Write-Host ""
    $pending = @{}
    $notAsked = New-Object System.Collections.Generic.List[string]
    foreach ($dc in $others) { if ((Get-DCReachability -ComputerName $dc) -eq 'Up') { $pending[$dc] = 'la cuenta' } else { $notAsked.Add($dc) } }
    $arrived = New-Object System.Collections.Generic.List[string]
    $readErrors = @{}
    if ($pending.Count -gt 0) {
        Write-Host "Comprobando que la cuenta llega a los demás DCs (hasta $Seconds s)" -NoNewline
        $deadline = (Get-Date).AddSeconds($Seconds)
        while ($true) {
            foreach ($dc in @($pending.Keys)) {
                # Un error al preguntar no quiere decir que la cuenta no esté
                try { $copy = @(Get-ADUser -LDAPFilter "(sAMAccountName=$(ConvertTo-LdapFilterText $SamAccountName))" -Properties MemberOf -Server $dc -ErrorAction Stop) | Select-Object -First 1; $readErrors.Remove($dc) }
                catch { $readErrors[$dc] = $_.Exception.Message; continue }
                if (-not $copy) { continue }
                if ($copy.Enabled -and @($copy.MemberOf).Count -ge $GroupCount) { $arrived.Add($dc); $pending.Remove($dc) } else { $pending[$dc] = 'los grupos o la activación' }
            }
            if ($pending.Count -eq 0 -or (Get-Date) -gt $deadline) { break }
            Write-Host '.' -NoNewline
            Start-Sleep -Seconds 3
        }
        Write-Host ''
        foreach ($dc in @($readErrors.Keys)) {
            Write-Log INFO "No se pudo comprobar la cuenta en ${dc}: $($readErrors[$dc])"
            $pending.Remove($dc); $notAsked.Add($dc)
        }
    }
    if ($arrived.Count -gt 0) { Write-Status OK "la cuenta ha llegado, con sus grupos, a: $(@($arrived | Sort-Object) -join ', ')." -Indent 0 }
    if ($pending.Count -gt 0) {
        $list = Join-SpanishList @($pending.Keys | Sort-Object | ForEach-Object { "$_ (falta $($pending[$_]))" })
        $otherSite = @($pending.Keys | Where-Object { $siteOf["$_"] -ne $siteOf[$SourceDc] }).Count -gt 0
        $waitText = if ($otherSite) { 'Entre sitios puede tardar lo que dure el intervalo de replicación (por defecto, 3 horas)' } else { 'Dentro del mismo sitio suele tardar menos de un minuto' }
        Write-Status AVISO "todavía no ha llegado del todo a $list. $($waitText); hasta entonces no podrás usarla allí. Si no llega, revisa la replicación con $(Get-HealthOptionText)." -Indent 0
        Add-SessionLine -Key 'Cuenta' -Level AVISO -Text "Al terminar no había llegado todavía a $list."
    }
    elseif ($notAsked.Count -eq 0) { Add-SessionLine -Key 'Cuenta' -Level OK -Text "Ha llegado a los demás DCs: $(@($arrived | Sort-Object) -join ', ')." }
    if ($notAsked.Count -gt 0) {
        Write-Status INFO "no se ha podido comprobar en $(Join-SpanishList $notAsked.ToArray()) (no responde por ADWS o ha dado un error al preguntarle)." -Indent 0
        Add-SessionLine -Key 'Cuenta' -Level INFO -Text "No se ha podido comprobar si ha llegado a $(Join-SpanishList $notAsked.ToArray())."
    }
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
                ForEach-Object { [PSCustomObject]@{ Zone = $_.ZoneName; Source = $dc; Domain = $Domain.DNSRoot; Local = -not $_.IsDsIntegrated } }
        }
        catch {
            Write-Log INFO "No se pudieron leer las zonas del servidor DNS de '$dc': $($_.Exception.Message)"
        }
    }
    return $zones
}

# Consulta un registro a un servidor DNS y separa "no existe" (el servidor ha contestado) de "no se ha podido preguntar".
# State: 'OK', 'NoExiste' o 'Error'. Answered: el servidor ha contestado algo, aunque sea un rechazo.
function Get-DnsAnswer {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)][string]$Server, [switch]$Quick)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $code = 0; $message = $null
    # Dos intentos: en UDP se puede perder un paquete
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $clock.Restart()
        try {
            $records = @(Resolve-DnsName -Name $Name -Type $Type -Server $Server -DnsOnly -QuickTimeout:$Quick -ErrorAction Stop | Where-Object { "$($_.Type)" -eq $Type })
            $state = if ($records.Count -gt 0) { 'OK' } else { 'NoExiste' }
            return [PSCustomObject]@{ State = $state; Records = $records; Answered = $true; Error = $null; Milliseconds = $clock.ElapsedMilliseconds }
        }
        catch {
            $code = 0 + $_.Exception.NativeErrorCode
            $message = $_.Exception.Message
            # 9003 (el nombre no existe) y 9501 (existe, sin registros de ese tipo)
            if ($code -eq 9003 -or $code -eq 9501) {
                return [PSCustomObject]@{ State = 'NoExiste'; Records = @(); Answered = $true; Error = $message; Milliseconds = $clock.ElapsedMilliseconds }
            }
        }
    }
    # 9001-9005: formato, fallo del servidor, no implementado, consulta rechazada
    return [PSCustomObject]@{ State = 'Error'; Records = @(); Answered = ($code -ge 9001 -and $code -le 9005); Error = $message; Milliseconds = $clock.ElapsedMilliseconds }
}

# IPv4 de los DCs de los demás dominios del bosque. Los nombres se leen en la configuración del bosque (lectura local) y se
# resuelven por DNS con un tiempo máximo por DC. Map: IP -> nombre. Unread: los que no se han podido leer o resolver.
function Get-OtherDomainDcAddresses {
    param([Parameter(Mandatory)][string]$DomainDn)
    $map = @{}
    $unread = New-Object System.Collections.Generic.List[string]
    try {
        $configNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
        $settings = @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=nTDSDSA)' -Properties 'msDS-HasDomainNCs', 'hasMasterNCs' -ErrorAction Stop |
            Where-Object { (@($_.'msDS-HasDomainNCs') + @($_.hasMasterNCs)) -notcontains $DomainDn })
    }
    catch {
        Write-Log INFO "No se pudieron leer los DCs de los demás dominios del bosque: $($_.Exception.Message)"
        $unread.Add('los DCs de los demás dominios')
        return [PSCustomObject]@{ Map = $map; Unread = $unread.ToArray() }
    }
    foreach ($item in $settings) {
        $serverDn = $item.DistinguishedName -replace '^CN=NTDS Settings,', ''
        $shortName = ($serverDn -split '(?<!\\),')[0] -replace '^CN=', ''
        # Uno que no se puede leer no hace perder los demás
        try {
            $dcHost = (Get-ADObject -Identity $serverDn -Properties dNSHostName -ErrorAction Stop).dNSHostName
            if (-not $dcHost) { throw 'no tiene nombre DNS en Sitios y servicios' }
            $lookup = [System.Net.Dns]::GetHostAddressesAsync($dcHost)
            if (-not $lookup.Wait(3000)) { throw 'el DNS no contesta a tiempo' }
            $lookup.Result | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $map["$_"] = $dcHost }
        }
        catch {
            $unread.Add($shortName)
            Write-Log INFO "No se pudo leer o resolver el DC '$shortName' de otro dominio: $($_.Exception.GetBaseException().Message)"
        }
    }
    return [PSCustomObject]@{ Map = $map; Unread = $unread.ToArray() }
}

# Comprueba que el PTR de una IP apunte a este DC y, si falta o apunta a otro equipo (el DC antiguo, si se ha heredado su IP),
# ofrece registrarlo con ipconfig /registerdns.
# -Server: dirección en la que atiende el DNS de este DC (127.0.0.1 salvo que no escuche ahí).
# -ManualReason: motivo por el que ipconfig no lo puede crear (la zona o la tarjeta no admiten el registro automático).
function Test-PtrRecord {
    param([Parameter(Mandatory)][string]$IPAddress, [Parameter(Mandatory)][string]$HostName, [string]$Server = '127.0.0.1', [string]$ManualReason)
    $read = {
        $answer = Get-DnsAnswer -Name $IPAddress -Type PTR -Server $Server
        $names = @($answer.Records | ForEach-Object { "$($_.NameHost)".TrimEnd('.') } | Where-Object { $_ })
        [PSCustomObject]@{ State = $answer.State; Error = $answer.Error; Own = ($names -contains $HostName); Others = @($names | Where-Object { $_ -ne $HostName }) }
    }
    $ptr = & $read
    if ($ptr.State -eq 'Error') {
        Write-Status AVISO "no se pudo consultar el PTR de ${IPAddress}: $($ptr.Error)"
        return
    }
    $othersText = Join-SpanishList $ptr.Others
    if ($ptr.Own) {
        if ($ptr.Others.Count -eq 0) { Write-Status OK "PTR de $IPAddress -> $HostName" }
        else {
            Write-Status AVISO "PTR de ${IPAddress}: apunta a este DC, pero también a $othersText."
            Write-Status INFO "Si esa dirección ya no es de $othersText, borra ese registro en la zona inversa: los equipos que buscan el nombre de la IP pueden recibir el equivocado." -Indent 4
        }
        return
    }
    if ($ptr.Others.Count -gt 0) {
        Write-Status AVISO "el PTR de $IPAddress apunta a $othersText, no a este DC ($HostName). Suele pasar cuando el DC nuevo hereda la IP del antiguo."
        Write-Status INFO "Borra ese registro en la zona inversa: con actualizaciones seguras es de la otra cuenta de equipo y este DC no puede cambiarlo." -Indent 4
    }
    else { Write-Status AVISO "no hay registro PTR para $IPAddress." }
    if ($ManualReason) {
        Write-Status INFO "$ManualReason crea el PTR a mano en la consola de DNS ($IPAddress -> $HostName)." -Indent 4
        return
    }
    if (-not (Read-YesNo "    ¿Ejecutar 'ipconfig /registerdns' para registrarlo?")) {
        Write-Log INFO "El operador decidió no registrar el PTR de $IPAddress."
        return
    }
    Write-Log ACCION "Ejecutando 'ipconfig /registerdns' para registrar el PTR de $IPAddress."
    & ipconfig /registerdns | Out-Null
    Add-SessionChange "Registro DNS del DC renovado (ipconfig /registerdns) para crear el PTR de $IPAddress."
    # El registro es asíncrono y puede hacerse en otro DC; se espera hasta 30 s a que aparezca aquí
    for ($i = 0; $i -lt 6 -and -not $ptr.Own; $i++) {
        Start-Sleep -Seconds 5
        $ptr = & $read
    }
    if ($ptr.Own -and $ptr.Others.Count -eq 0) { Write-Status OK "PTR de $IPAddress registrado -> $HostName" }
    elseif ($ptr.Own) { Write-Status AVISO "PTR de $IPAddress registrado, pero también sigue el de $(Join-SpanishList $ptr.Others): bórralo en la zona inversa." }
    elseif ($ptr.Others.Count -gt 0) { Write-Status AVISO "el PTR de $IPAddress sigue apuntando a $(Join-SpanishList $ptr.Others): borra ese registro en la zona inversa y repite esta comprobación." }
    else {
        Write-Status INFO "el PTR de $IPAddress aún no aparece: el registro puede tardar unos minutos. Repite esta comprobación más tarde."
    }
}

# Lo que Netlogon tiene orden de no registrar en DNS. La directiva manda sobre el registro local.
# Avoid: nombres de la directiva 'Specify DC Locator DNS records not registered by the DCs'. NoAddress: sin registros A del
# dominio ni de gc._msdcs. NoDynamic: Netlogon no registra nada; los registros se crean a mano.
function Get-NetlogonDnsSetting {
    $read = {
        param($Name)
        foreach ($path in 'HKLM:\SOFTWARE\Policies\Microsoft\Netlogon\Parameters', 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters') {
            $values = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
            if ($values -and $values.PSObject.Properties[$Name]) { return , $values.$Name }
        }
        return $null
    }
    $avoid = & $read 'DnsAvoidRegisterRecords'
    $addresses = & $read 'RegisterDnsARecords'
    $dynamic = & $read 'UseDynamicDns'
    return [PSCustomObject]@{
        Avoid     = @("$avoid" -split '[\s,;]+' | Where-Object { $_ })
        NoAddress = ($null -ne $addresses -and "$addresses" -eq '0')
        NoDynamic = ($null -ne $dynamic -and "$dynamic" -eq '0')
    }
}

# Compara los registros A del nombre del DC, del dominio y de gc._msdcs con las direcciones reales. Devuelve $true si algo falla.
# Cards: tarjetas con Alias, IsMain, Addresses y AllAddresses. OtherDcs: resultado de Get-OtherDomainDcAddresses (o $null).
function Test-DcAddressRecord {
    param($Domain, $Forest, $ThisDc, $AllDcs, $Cards, [string]$Server, $Netlogon, $OtherDcs)
    $myHost = "$($ThisDc.HostName)"
    $problems = $false; $unread = $false
    $cardByIp = @{}
    foreach ($card in $Cards) { foreach ($ip in $card.AllAddresses) { $cardByIp[$ip] = $card } }
    # Una segunda tarjeta con puerta de enlace que no se registra en el DNS a propósito (copias, gestión) no tiene que estar.
    # Si no se registra ninguna, se miran todas: ahí la falta del registro sí es un problema
    $mainCards = @($Cards | Where-Object { $_.IsMain -and $_.Registers })
    if ($mainCards.Count -eq 0) { $mainCards = @($Cards | Where-Object { $_.IsMain }) }
    $mainIps = @($mainCards | ForEach-Object { $_.Addresses } | ForEach-Object { $_.IPAddress })
    $sideIps = New-Object System.Collections.Generic.List[string]
    $noteSide = {
        param($Ip)
        if (-not $cardByIp[$Ip].IsMain -and -not $sideIps.Contains($Ip)) { $sideIps.Add($Ip) }
    }

    # --- Nombre del DC ---
    $own = Get-DnsAnswer -Name $myHost -Type A -Server $Server
    $ownRecords = @($own.Records | ForEach-Object { "$($_.IPAddress)" } | Sort-Object -Unique)
    if ($own.State -eq 'Error') {
        $unread = $true
        Write-Status AVISO "no se pudieron consultar los registros A de ${myHost}: $($own.Error)"
    }
    else {
        $missing = @($mainIps | Where-Object { $ownRecords -notcontains $_ })
        $wrong = @($ownRecords | Where-Object { -not $cardByIp.ContainsKey($_) })
        $ownRecords | Where-Object { $cardByIp.ContainsKey($_) } | ForEach-Object { & $noteSide $_ }
        if ($ownRecords.Count -eq 0) {
            $problems = $true
            Write-Status FALLO "no hay ningún registro A de ${myHost}: los demás equipos no pueden encontrar este DC."
        }
        elseif ($missing.Count -gt 0) {
            $problems = $true
            Write-Status FALLO "falta el registro A de $myHost con su dirección $(Join-SpanishList $missing) (en el DNS está $(Join-SpanishList $ownRecords))."
        }
        if ($wrong.Count -gt 0) {
            $problems = $true
            Write-Status AVISO "el DNS da para $myHost direcciones que este DC no tiene: $(Join-SpanishList $wrong). Los clientes que las reciban no llegan al DC, de forma intermitente. Borra esos registros si son de una configuración anterior."
        }
        if ($ownRecords.Count -gt 0 -and $missing.Count -eq 0 -and $wrong.Count -eq 0) { Write-Status OK "Registros A de ${myHost}: $($ownRecords -join ', ')" }
    }

    # --- Dominio y catálogo global: direcciones conocidas de todos los DCs ---
    $known = @{}
    $unknownDcs = New-Object System.Collections.Generic.List[string]
    foreach ($ip in $cardByIp.Keys) { $known[$ip] = $myHost }
    foreach ($dc in @($AllDcs | Where-Object { $_.HostName -ne $myHost })) {
        if ($dc.IPv4Address) { $known["$($dc.IPv4Address)"] = $dc.HostName }
        $answer = Get-DnsAnswer -Name $dc.HostName -Type A -Server $Server
        if ($answer.State -eq 'OK') { $answer.Records | ForEach-Object { $known["$($_.IPAddress)"] = $dc.HostName } }
        elseif (-not $dc.IPv4Address) { $unknownDcs.Add("$($dc.HostName)") }
    }
    $checks = @(
        @{ Name = $Domain.DNSRoot; Desc = 'del dominio'; Mnemonic = 'LdapIpAddress'; ExpectSelf = -not $ThisDc.IsReadOnly; Known = $known; Unknown = $unknownDcs.ToArray() }
    )
    $forestKnown = $known.Clone()
    $forestUnknown = $unknownDcs.ToArray()
    if ($OtherDcs) {
        foreach ($ip in $OtherDcs.Map.Keys) { $forestKnown[$ip] = $OtherDcs.Map[$ip] }
        $forestUnknown += @($OtherDcs.Unread)
    }
    $checks += @{ Name = "gc._msdcs.$($Forest.RootDomain)"; Desc = 'del catálogo global'; Mnemonic = 'GcIpAddress'; ExpectSelf = ($ThisDc.IsGlobalCatalog -and -not $ThisDc.IsReadOnly); Known = $forestKnown; Unknown = $forestUnknown }
    foreach ($check in $checks) {
        $answer = Get-DnsAnswer -Name $check.Name -Type A -Server $Server
        if ($answer.State -eq 'Error') {
            $unread = $true
            Write-Status AVISO "no se pudieron consultar los registros A $($check.Desc) ($($check.Name)): $($answer.Error)"
            continue
        }
        $records = @($answer.Records | ForEach-Object { "$($_.IPAddress)" } | Sort-Object -Unique)
        $good = $true
        $records | Where-Object { $cardByIp.ContainsKey($_) } | ForEach-Object { & $noteSide $_ }
        $missing = @($mainIps | Where-Object { $records -notcontains $_ })
        if ($check.ExpectSelf -and $missing.Count -gt 0) {
            $good = $false
            if ($Netlogon.Avoid -contains $check.Mnemonic -or $Netlogon.NoAddress) {
                Write-Status INFO "registros A $($check.Desc) ($($check.Name)): este DC no se registra a propósito (configuración de Netlogon)."
            }
            else {
                $problems = $true
                Write-Status AVISO "entre los registros A $($check.Desc) ($($check.Name)) no está la dirección de este DC ($(Join-SpanishList $missing))."
            }
        }
        $strange = @($records | Where-Object { -not $check.Known.ContainsKey($_) })
        if ($strange.Count -gt 0) {
            $good = $false
            if ($check.Unknown.Count -gt 0) {
                Write-Status INFO "registros A $($check.Desc) ($($check.Name)): no se sabe de quién es $(Join-SpanishList $strange), porque no se han podido leer las direcciones de $(Join-SpanishList $check.Unknown)."
            }
            else {
                $problems = $true
                Write-Status AVISO "los registros A $($check.Desc) ($($check.Name)) incluyen direcciones que no constan como de ningún DC: $(Join-SpanishList $strange). Pueden ser de un DC retirado, de una IP cambiada, de una segunda tarjeta de otro DC o de otro equipo; los clientes que las reciban no llegan al dominio (por ejemplo, a \\$($Domain.DNSRoot)\SYSVOL)."
            }
        }
        if ($good) { Write-Status OK "Registros A $($check.Desc) ($($check.Name)): $(if ($records.Count -gt 0) { $records -join ', ' } else { 'ninguno' })" }
    }

    if ($sideIps.Count -gt 0) {
        $problems = $true
        $sideText = Join-SpanishList @($sideIps | ForEach-Object { "$_ ('$($cardByIp[$_].Alias)')" })
        Write-Status AVISO "están en el DNS direcciones de tarjetas sin puerta de enlace: $sideText. Los equipos de otras redes que las reciban no llegan a este DC."
        Write-Status INFO "Si son redes de almacenamiento, copias o migración: desactiva en esa tarjeta 'Registrar en DNS las direcciones de esta conexión', haz que el servidor DNS no escuche en ella (Propiedades del servidor > Interfaces) y borra esos registros. Netlogon registra el dominio en todas las direcciones: para evitarlo, usa el valor RegisterDnsARecords o la directiva de registros no registrados." -Indent 4
    }
    return [PSCustomObject]@{ Problems = $problems; Unread = $unread }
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
    $myHost = "$($thisDc.HostName)"
    $dcByIp = @{}
    foreach ($dc in $allDcs) {
        if ($dc.IPv4Address) { $dcByIp[$dc.IPv4Address] = $dc.HostName }
    }
    # DCs de los demás dominios del bosque: el DNS de un DC de un dominio hijo puede ser un DC del raíz (y al revés).
    # Sus IP solo se resuelven si hacen falta.
    $otherDomainDcs = $null
    $allDcAddressesRead = $false
    $otherDcCount = @($allDcs | Where-Object { $_.HostName -ne $thisDc.HostName }).Count

    # Tarjetas activas. IsMain: la que da servicio al dominio (con puerta de enlace; si ninguna la tiene, la principal). Las
    # demás pueden ser de almacenamiento, copias o migración, donde lo correcto es no tener servidores DNS.
    # Addresses: las que se registran en DNS, sin las 169.254.x.x (sin configurar o de uso interno) ni las SkipAsSource.
    $mainIndex = $null
    try { $mainIndex = [int](Get-MainNetworkInterface).InterfaceIndex } catch { Write-Log INFO "No se pudo saber cuál es la tarjeta de red principal: $($_.Exception.Message)" }
    $registers = @{}
    foreach ($item in @(Get-DnsClient -ErrorAction SilentlyContinue)) { $registers[[int]$item.InterfaceIndex] = [bool]$item.RegisterThisConnectionsAddress }
    $cards = @(foreach ($adapter in @(Get-NetIPConfiguration | Where-Object { $_.IPv4Address -and $_.NetAdapter.Status -eq 'Up' })) {
        $usable = @($adapter.IPv4Address | Where-Object { $_.IPAddress -notlike '169.254.*' })
        $index = [int]$adapter.InterfaceIndex
        [PSCustomObject]@{
            Alias        = $adapter.InterfaceAlias
            Index        = $index
            Addresses    = @($usable | Where-Object { -not $_.SkipAsSource })
            AllAddresses = @($usable | ForEach-Object { "$($_.IPAddress)" })
            RawText      = @($adapter.IPv4Address | ForEach-Object { "$($_.IPAddress)" }) -join ', '
            Servers      = @((Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
            IsMain       = ($usable.Count -gt 0 -and ([bool]$adapter.IPv4DefaultGateway -or $index -eq $mainIndex))
            Registers    = (-not $registers.ContainsKey($index) -or $registers[$index])
        }
    })

    # El módulo DnsServer viene con las herramientas de administración, no con el rol: un DC puede no ser servidor DNS
    # (el DNS está en otros DCs o en otro producto). Entonces no hay reenviadores ni zonas locales que revisar, y los
    # registros se consultan en un servidor DNS de las tarjetas de red. Además, el DNS local puede no escuchar en
    # 127.0.0.1 (lista de direcciones restringida): se busca la dirección propia en la que atiende.
    $dnsService = Get-Service -Name DNS -ErrorAction SilentlyContinue
    $localDns = [bool]($dnsService -and $dnsService.Status -eq 'Running')
    $dnsQueryServer = $null
    if ($localDns) {
        $dnsQueryServer = @('127.0.0.1') + $ownIPs | Where-Object { Test-TcpPort -ComputerName $_ -Port 53 -TimeoutMs 1000 } | Select-Object -First 1
        if ($dnsQueryServer -and $dnsQueryServer -ne '127.0.0.1') {
            Write-Status INFO "el servidor DNS de este DC no atiende en 127.0.0.1: los registros se consultan en $dnsQueryServer." -Indent 0
        }
    }
    else {
        $dnsServiceText = if ($dnsService) { "está $(Get-ServiceStateName "$($dnsService.Status)")" } else { 'no está instalado' }
        Write-Status AVISO "el servicio Servidor DNS de este DC $($dnsServiceText): no se revisan reenviadores ni zonas, y los registros se consultan en el primer servidor DNS de las tarjetas de red que responda." -Indent 0
    }
    # Con una regla de directiva de nombres (NRPT, de una VPN o DirectAccess) para el dominio o para todos los nombres, el
    # cliente DNS pregunta a los servidores de la regla, no al que se le indica: uno caído saldría como bueno
    try {
        $nrptRules = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop | Where-Object {
            $rule = $_
            ($rule.NameServers -or $rule.DirectAccessDnsServers) -and @($rule.Namespace | Where-Object { $_ -eq '.' -or "$($domain.DNSRoot)" -eq "$_".TrimStart('.') -or ("$_".StartsWith('.') -and "$($domain.DNSRoot)" -like "*$_") }).Count -gt 0
        })
        if ($nrptRules.Count -gt 0) { Write-Status AVISO "este DC tiene una regla de resolución de nombres (NRPT, de una VPN o DirectAccess) que envía las consultas a $(Join-SpanishList @($nrptRules | ForEach-Object { @($_.NameServers) + @($_.DirectAccessDnsServers) } | Where-Object { $_ } | ForEach-Object { "$_" } | Select-Object -Unique)): lo que sigue puede no reflejar los servidores DNS de las tarjetas." -Indent 0 }
    }
    catch { Write-Log INFO "No se pudieron leer las reglas NRPT: $($_.Exception.Message)" }
    # Servidores DNS de las tarjetas que han respondido, por si el DNS no está en este DC
    $respondingDnsServers = New-Object System.Collections.Generic.List[string]

    # --- 1. Servidores DNS de las tarjetas de red -------------------------
    Write-Host "`n[1/5] Servidores DNS configurados en las tarjetas de red" -ForegroundColor DarkCyan
    if ($cards.Count -eq 0) { Write-Status FALLO "no hay ninguna tarjeta de red activa con una dirección IPv4." }
    elseif (@($cards | Where-Object { $_.IsMain }).Count -eq 0) { Write-Status FALLO "ninguna tarjeta de red activa tiene una dirección IPv4 válida (solo automáticas, 169.254.x.x)." }
    foreach ($card in $cards) {
        $servers = @($card.Servers)
        Write-Host "  Interfaz '$($card.Alias)' (IP: $($card.RawText))"
        Write-Log INFO "Interfaz '$($card.Alias)' (IP: $($card.RawText)): servidores DNS = $($servers -join ', ')"

        if ($servers.Count -eq 0) {
            if (-not $card.IsMain) {
                Write-Status INFO "sin servidores DNS ni puerta de enlace: es lo correcto en una red de almacenamiento, copias o migración." -Indent 4
                continue
            }
            # Sin IPv4: puede tener solo DNS IPv6 (::1 es este DC). fec0:0:0:ffff::1-3 son los valores por defecto, no configurados.
            $servers6 = @((Get-DnsClientServerAddress -InterfaceIndex $card.Index -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses |
                Where-Object { $_ -and $_ -notlike 'fec0:0:0:ffff::*' })
            if ($servers6.Count -gt 0) {
                $selfText = if ($servers6 -contains '::1') { ' (::1 es este DC)' } else { '' }
                $ownServerText = if ($dnsService) { '127.0.0.1 y ' } else { '' }
                Write-Status AVISO "solo tiene servidores DNS IPv6: $($servers6 -join ', ')$selfText. Esta comprobación revisa solo los IPv4; añade ${ownServerText}la IPv4 de otro DC para que el DC no dependa solo de IPv6." -Indent 4
                Write-Log AVISO "Interfaz '$($card.Alias)': solo servidores DNS IPv6 ($($servers6 -join ', '))."
            }
            elseif (@($cards | Where-Object { $_.Servers.Count -gt 0 }).Count -gt 0) {
                Write-Status AVISO "no tiene servidores DNS configurados: el DC usa los de las demás tarjetas." -Indent 4
            }
            else {
                Write-Status FALLO "no tiene servidores DNS configurados." -Indent 4
            }
            continue
        }

        $hasSelf = $false
        $external = New-Object System.Collections.Generic.List[string]
        $corporate = New-Object System.Collections.Generic.List[string]
        $retiredDns = New-Object System.Collections.Generic.List[string]
        $retiredExternal = 0
        $resolving = 0
        $notResponding = New-Object System.Collections.Generic.List[int]
        $negativeAnswer = @{}
        for ($i = 0; $i -lt $servers.Count; $i++) {
            $server = $servers[$i]
            $isDomainDns = $true
            $gone = $null
            if ($server -like '127.*' -or $server -in $ownIPs) {
                $kind = 'este DC'; $color = 'Green'; $hasSelf = $true
            }
            else {
                # AD solo da una dirección de cada DC: antes de decir que no lo es, se resuelven todas las de todos
                if (-not $dcByIp.ContainsKey($server) -and -not $allDcAddressesRead) {
                    $allDcAddressesRead = $true
                    foreach ($dc in $allDcs) {
                        foreach ($address in @(Resolve-HostAddress -ComputerName $dc.HostName)) { if (-not $dcByIp.ContainsKey("$address")) { $dcByIp["$address"] = $dc.HostName } }
                    }
                }
                if ($dcByIp.ContainsKey($server)) { $kind = "DC del dominio ($($dcByIp[$server]))"; $color = 'Green' }
                else {
                    if ($null -eq $otherDomainDcs) { $otherDomainDcs = Get-OtherDomainDcAddresses -DomainDn $domain.DistinguishedName }
                    if ($otherDomainDcs.Map.ContainsKey($server)) {
                        $kind = "DC de otro dominio del bosque ($($otherDomainDcs.Map[$server]))"; $color = 'Green'
                    }
                    else {
                        $isDomainDns = $false
                        # Si no se han podido leer todos los DCs, puede ser uno de ellos
                        $gone = Find-RetiredDc -Ip $server
                        $kind = if ($gone) { "era la dirección de $(Get-RetiredDcLabel $gone), un DC ya retirado$(if ($otherDomainDcs.Unread.Count -gt 0) { ' (o la tiene ahora un DC que no se ha podido leer)' })" } elseif ($otherDomainDcs.Unread.Count -gt 0) { 'no consta como DC del bosque (no se han podido leer todos)' } else { 'NO es un DC del bosque' }
                        $color = 'Red'
                    }
                }
            }

            # Un servidor de la lista que no responde retrasa cada consulta del DC hasta que pasa al siguiente. También se
            # pregunta a los que no son DCs: un DNS corporativo puede tener la zona del dominio o reenviarla.
            $probe = Get-DnsAnswer -Name "_ldap._tcp.dc._msdcs.$($domain.DNSRoot)" -Type SRV -Server $server -Quick
            $probeTargets = @($probe.Records | ForEach-Object { "$($_.NameTarget)".TrimEnd('.') })
            if ($probe.State -eq 'OK' -and @($allDcs | Where-Object { $probeTargets -contains $_.HostName }).Count -gt 0) {
                $answer = " | responde ($($probe.Milliseconds) ms)"
                $resolving++
                $respondingDnsServers.Add($server)
                if (-not $isDomainDns) { $color = 'Yellow'; $kind += ', pero resuelve este dominio'; if ($gone) { $retiredDns.Add($server) } else { $corporate.Add($server) } }
            }
            else {
                $color = 'Red'
                if ($probe.Answered) {
                    # El servidor contesta, pero no resuelve este dominio (p. ej., un DC de otro dominio sin reenvío hacia este)
                    $reasonText = if ($probe.State -eq 'OK') { "da otros DCs: $(Join-SpanishList $probeTargets)" } elseif ($probe.Error) { $probe.Error } else { 'no tiene los registros de los DCs' }
                    $answer = ' | responde, pero NO RESUELVE este dominio'
                    $negativeAnswer[$i] = $reasonText
                    Write-Log AVISO "El servidor DNS $server ($kind) responde, pero no resuelve el dominio: $reasonText"
                }
                else {
                    $answer = ' | NO RESPONDE'
                    Write-Log AVISO "El servidor DNS $server ($kind) no responde: $($probe.Error)"
                }
                if ($isDomainDns) { $notResponding.Add($i) } else { $external.Add($server); if ($gone) { $retiredExternal++ } }
            }
            Write-Host ("    {0}. {1,-15} -> {2}{3}" -f ($i + 1), $server, $kind, $answer) -ForegroundColor $color
        }
        $firstIsSelf = $servers[0] -like '127.*' -or $servers[0] -in $ownIPs

        $correct = $true
        if ($external.Count -gt 0) {
            $correct = $false
            Write-Status FALLO "$(Join-SpanishList $external.ToArray()): no $(if ($external.Count -eq 1) { 'es un DC y no resuelve' } else { 'son DCs y no resuelven' }) este dominio ($(if ($retiredExternal -eq $external.Count) { 'de un DC ya retirado' } elseif ($retiredExternal -gt 0) { 'DC ya retirado, router, DNS público...' } else { 'router, DNS público...' })). Un DC solo debe usar servidores DNS que conozcan su dominio; los nombres externos se resuelven con reenviadores." -Indent 4
        }
        if ($retiredDns.Count -gt 0) {
            $correct = $false
            Write-Status AVISO "$(Join-SpanishList $retiredDns.ToArray()): $(if ($retiredDns.Count -eq 1) { 'es la dirección de un DC ya retirado que aún resuelve este dominio. Cámbiala' } else { 'son direcciones de DCs ya retirados que aún resuelven este dominio. Cámbialas' }) por la de $(if ($otherDcCount -gt 0) { 'otro DC' } else { 'este DC' }) antes de que ese servidor se apague (opción 103)." -Indent 4
        }
        if ($corporate.Count -gt 0) {
            Write-Status INFO "$(Join-SpanishList $corporate.ToArray()): no $(if ($corporate.Count -eq 1) { 'es un DC, pero resuelve' } else { 'son DCs, pero resuelven' }) este dominio. Es correcto si el dominio usa ese DNS a propósito; comprueba en el apartado 4 que los registros de este DC están al día." -Indent 4
        }
        # En una tarjeta secundaria solo importa que sus servidores resuelvan el dominio; y sin el servicio DNS en este DC, no se
        # le puede pedir que se apunte a sí mismo
        if (-not $card.IsMain) { }
        elseif (-not $dnsService) {
            if ($servers.Count -eq 1 -and $otherDcCount -gt 0) {
                $correct = $false
                Write-Status AVISO "solo hay un servidor DNS en la lista y este DC no tiene el servicio Servidor DNS: si ese servidor falla, el DC se queda sin DNS. Añade otro." -Indent 4
            }
        }
        elseif ($otherDcCount -gt 0) {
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
            # Con otro DNS que resuelve el dominio funciona; sin él, el DC no se encuentra ni a sí mismo
            if ($resolving -gt 0) { Write-Status AVISO "es el único DC del dominio y no apunta a sí mismo (127.0.0.1 o su propia IP): depende de otro servidor DNS." -Indent 4 }
            else { Write-Status FALLO "es el único DC del dominio y no apunta a sí mismo (127.0.0.1 o su propia IP)." -Indent 4 }
        }

        $isForestDc = { param($ip) $dcByIp.ContainsKey($ip) -or ($otherDomainDcs -and $otherDomainDcs.Map.ContainsKey($ip)) }
        if ($resolving -eq 0 -and $notResponding.Count -eq 0) {
            $correct = $false
            Write-Status FALLO "ningún servidor DNS de la lista resuelve este dominio. El DC no puede localizar otros DCs." -Indent 4
        }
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
            if ($resolving -eq 0) {
                Write-Status FALLO "ningún servidor DNS de la lista resuelve este dominio: $($reason -join '; '). El DC no puede localizar otros DCs." -Indent 4
            }
            # Un servidor externo en primer lugar ya se ha dicho arriba, y no está en $notResponding ni en $reason
            elseif ($notResponding -contains 0 -and $negativeAnswer.ContainsKey(0)) {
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
        # Con los IPv4 configurados, también cuentan los IPv6 (los puede dar el router): si no conocen el dominio, sobran. Los
        # fec0:0:0:ffff::1-3 son los valores por defecto, no configurados
        $servers6 = @((Get-DnsClientServerAddress -InterfaceIndex $card.Index -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses |
            Where-Object { $_ -and $_ -notlike 'fec0:0:0:ffff::*' -and $_ -ne '::1' })
        $wrong6 = New-Object System.Collections.Generic.List[string]
        $silent6 = New-Object System.Collections.Generic.List[string]
        foreach ($server6 in $servers6) {
            $answer6 = Get-DnsAnswer -Name "_ldap._tcp.dc._msdcs.$($domain.DNSRoot)" -Type SRV -Server $server6 -Quick
            if ($answer6.State -eq 'OK') { continue }
            $correct = $false
            if ($answer6.Answered) { $wrong6.Add($server6) } else { $silent6.Add($server6) }
        }
        if ($wrong6.Count -gt 0) {
            Write-Status AVISO "además tiene servidores DNS IPv6 que no resuelven este dominio: $(Join-SpanishList $wrong6). Un DC solo debe usar servidores DNS que conozcan su dominio: quítalos de la tarjeta o, si los da el router, desactiva ahí ese anuncio." -Indent 4
        }
        if ($silent6.Count -gt 0) {
            Write-Status AVISO "además tiene servidores DNS IPv6 que no responden: $(Join-SpanishList $silent6). Si son DCs de este dominio, comprueba que están encendidos; si no, quítalos de la tarjeta o, si los da el router, desactiva ahí ese anuncio." -Indent 4
        }
        if ($correct) {
            Write-Status OK "configuración correcta." -Indent 4
        }
    }

    # --- 2. Reenviadores ---------------------------------------------------
    Write-Host "`n[2/5] Reenviadores del servidor DNS" -ForegroundColor DarkCyan
    try {
        if (-not $localDns) { throw (New-Object System.InvalidOperationException 'sin servidor DNS local') }
        $forwarders = Get-DnsServerForwarder -ErrorAction Stop
        $forwarderIps = @($forwarders.IPAddress | Where-Object { $_ } | ForEach-Object { "$_" })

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
                # www.microsoft.com prueba dos cosas a la vez: que el reenviador atienda y que haya salida a Internet
                $probe = Get-DnsAnswer -Name 'www.microsoft.com' -Type A -Server $ip -Quick
                $forwarderAlive = $true
                if ($probe.State -eq 'OK') { Write-Status OK "$ip responde y resuelve nombres de Internet ($($probe.Milliseconds) ms)." }
                elseif ($probe.Answered -or (Test-TcpPort -ComputerName $ip -Port 53 -TimeoutMs 1000)) {
                    Write-Status AVISO "$ip atiende, pero no resuelve nombres de Internet (prueba con www.microsoft.com$(if ($probe.Error) { ": $($probe.Error)" })). En una red sin salida a Internet es normal; si la hay, revisa ese servidor."
                }
                else { Write-Status FALLO "$ip no responde: $($probe.Error)"; $forwarderAlive = $false }
                $gone = Find-RetiredDc -Ip $ip
                if ($gone) {
                    # La IP de un DC retirado puede tenerla ahora otro DC, como dirección añadida o en otro dominio: se
                    # resuelven las de todos antes de decir que es de uno retirado
                    if (-not $allDcAddressesRead) {
                        $allDcAddressesRead = $true
                        foreach ($dc in $allDcs) {
                            foreach ($address in @(Resolve-HostAddress -ComputerName $dc.HostName)) { if (-not $dcByIp.ContainsKey("$address")) { $dcByIp["$address"] = $dc.HostName } }
                        }
                    }
                    if ($null -eq $otherDomainDcs) { $otherDomainDcs = Get-OtherDomainDcAddresses -DomainDn $domain.DistinguishedName }
                }
                if ($ip -in $ownIPs -or $dcByIp.ContainsKey($ip)) {
                    Write-Status AVISO "$ip es un DC del propio dominio: usarlo como reenviador puede provocar bucles de resolución."
                }
                elseif ($gone -and -not $otherDomainDcs.Map.ContainsKey($ip)) {
                    $onlyForwarder = @($forwarderIps | Where-Object { $_ -ne $ip -and -not (Find-RetiredDc -Ip $_) }).Count -eq 0
                    Write-Status AVISO "$ip era la dirección de $(Get-RetiredDcLabel $gone), un DC ya retirado$(if ($otherDomainDcs.Unread.Count -gt 0) { ' (o la tiene ahora un DC que no se ha podido leer)' }): $(if ($onlyForwarder) { "no hay otro reenviador válido. Pon en su lugar $(if ($domain.DNSRoot -ne $forest.RootDomain) { 'un servidor DNS del dominio superior, o el externo' } else { 'el servidor DNS externo' }) que use la empresa" } else { 'quítalo de los reenviadores' })$(if ($forwarderAlive) { ' antes de que ese servidor se apague' }) (opción 103)."
                }
            }
            Write-Status INFO "Usar sugerencias de raíz si fallan los reenviadores: $(if ($forwarders.UseRootHint) { 'Sí' } else { 'No' }) | Tiempo de espera: $($forwarders.Timeout) s"
        }

        # Reenviadores condicionales: cada uno se prueba con su propio dominio
        foreach ($zone in @(Get-DnsServerZone -ErrorAction Stop | Where-Object { "$($_.ZoneType)" -eq 'Forwarder' })) {
            $masters = @($zone.MasterServers | ForEach-Object { "$_" } | Where-Object { $_ })
            $failed = @(foreach ($ip in $masters) {
                $probe = Get-DnsAnswer -Name $zone.ZoneName -Type SOA -Server $ip -Quick
                if ($probe.State -ne 'OK') { "$ip ($(if ($probe.Answered) { 'responde, pero no resuelve ese dominio' } else { 'no responde' }))" }
            })
            if ($failed.Count -eq 0) { Write-Status OK "reenviador condicional '$($zone.ZoneName)': $($masters -join ', ') $(if ($masters.Count -eq 1) { 'responde' } else { 'responden' })." }
            elseif ($failed.Count -lt $masters.Count) { Write-Status AVISO "reenviador condicional '$($zone.ZoneName)': $(Join-SpanishList $failed). Los demás servidores de ese dominio responden." }
            else { Write-Status FALLO "reenviador condicional '$($zone.ZoneName)': ningún servidor resuelve ese dominio: $(Join-SpanishList $failed)." }
        }
    }
    catch {
        if (-not $localDns) { Write-Status INFO "no se revisan: el servicio Servidor DNS de este DC no está en marcha." }
        else { Write-Status FALLO "no se pudieron leer los reenviadores: $($_.Exception.Message)" }
    }

    # En un RODC las zonas son copias de solo lectura (sin actualizaciones dinámicas): el ajuste real está en los DCs
    # escribibles. Se consulta el servidor DNS del primero que responda (los cmdlets de DnsServer usan WinRM, 5985).
    $isRodc = [bool]$thisDc.IsReadOnly
    $writableDnsServer = $null
    if ($isRodc) {
        $writableDnsServer = $allDcs | Where-Object { -not $_.IsReadOnly } | ForEach-Object { $_.HostName } |
            Where-Object { (Test-TcpPort -ComputerName $_ -Port 5985) -and (Test-TcpPort -ComputerName $_ -Port 53) } |
            Select-Object -First 1
    }

    # --- 3. Zonas de búsqueda inversa --------------------------------------
    Write-Host "`n[3/5] Zonas de búsqueda inversa" -ForegroundColor DarkCyan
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
        # Actualizaciones dinámicas de cada zona: en un RODC, las del DC escribible ('' si no se han podido leer)
        $reverseUpdates = @{}
        foreach ($zone in $reverseZones) {
            $reverseUpdates["$($zone.ZoneName)"] = "$($zone.DynamicUpdate)"
            if (-not $isRodc -or -not $zone.IsDsIntegrated) { continue }
            $reverseUpdates["$($zone.ZoneName)"] = ''
            if (-not $writableDnsServer) { continue }
            try { $reverseUpdates["$($zone.ZoneName)"] = "$((Get-DnsServerZone -Name $zone.ZoneName -ComputerName $writableDnsServer -ErrorAction Stop).DynamicUpdate)" }
            catch { Write-Log INFO "No se pudo leer la zona '$($zone.ZoneName)' en '$writableDnsServer': $($_.Exception.Message)" }
        }
        if ($reverseZones.Count -gt 0) {
            $reverseZones |
                Select-Object @{ n = 'Zona'; e = { $_.ZoneName } }, @{ n = 'IntegradaAD'; e = { if ($_.IsDsIntegrated) { 'sí' } else { 'no' } } },
                              @{ n = 'Replicacion'; e = { switch ("$($_.ReplicationScope)") { 'Domain' { 'dominio' } 'Forest' { 'bosque' } 'Legacy' { 'dominio (Windows 2000)' } 'Custom' { 'partición propia' } 'None' { '-' } default { $_ } } } },
                              @{ n = 'Actualizacion'; e = { $update = $reverseUpdates["$($_.ZoneName)"]; if ($update) { Get-DynamicUpdateName $update } else { 'sin leer (copia de solo lectura)' } } } |
                Format-Table -AutoSize | Out-String | Write-Host
            if ($isRodc -and $writableDnsServer -and @($reverseZones | Where-Object { $_.IsDsIntegrated }).Count -gt 0) { Write-Status INFO "Este RODC tiene copias de solo lectura: la columna Actualizacion es la de $writableDnsServer." }
        }
        else {
            Write-Status INFO "no hay zonas de búsqueda inversa creadas."
        }
        $otherDcNames = @($allDcs | Where-Object { $_.HostName -ne $thisDc.HostName } | ForEach-Object { $_.HostName })
        $pendingZones = @(Get-PendingReverseZones -Domain $domain -Forest $forest -OtherDCs $otherDcNames)

        # Comprobación del PTR en una zona que ya está en este servidor
        $checkPtr = {
            param($IPAddress, $Card, $Zone)
            if (-not $dnsQueryServer) {
                Write-Status AVISO "no se comprueba el PTR de ${IPAddress}: el servidor DNS de este DC no atiende en el puerto 53 de ninguna de sus direcciones."
                return
            }
            $zoneUpdate = if ($reverseUpdates.ContainsKey("$($Zone.ZoneName)")) { $reverseUpdates["$($Zone.ZoneName)"] } else { "$($Zone.DynamicUpdate)" }
            $manualReason = if (-not $Card.Registers) { "la tarjeta '$($Card.Alias)' tiene desactivado el registro de su dirección en DNS: actívalo y ejecuta 'ipconfig /registerdns', o" }
                elseif ($zoneUpdate -eq 'None' -and "$($Zone.ZoneType)" -eq 'Primary') { "la zona '$($Zone.ZoneName)' no admite actualizaciones dinámicas: actívalas (solo seguras) y ejecuta 'ipconfig /registerdns', o" }
                else { '' }
            Test-PtrRecord -IPAddress $IPAddress -HostName $myHost -Server $dnsQueryServer -ManualReason $manualReason
        }
        # Las redes de almacenamiento, copias o migración (sin puerta de enlace ni DNS) no necesitan zona inversa ni PTR
        foreach ($card in @($cards | Where-Object { -not $_.IsMain -and $_.Servers.Count -eq 0 -and $_.Addresses.Count -gt 0 })) {
            Write-Status INFO "$(Join-SpanishList @($card.Addresses | ForEach-Object { $_.IPAddress })) ('$($card.Alias)'): sin puerta de enlace ni servidores DNS; no necesita zona inversa ni PTR."
        }
        $checkedZones = @{}
        foreach ($card in @($cards | Where-Object { $_.IsMain -or $_.Servers.Count -gt 0 })) {
            foreach ($address in $card.Addresses) {
                $octets = $address.IPAddress.Split('.')
                $zone24 = "$($octets[2]).$($octets[1]).$($octets[0]).in-addr.arpa"
                if ($checkedZones.ContainsKey($zone24)) {
                    # Otra dirección de la misma red: la zona ya está revisada; falta su PTR
                    if ($checkedZones[$zone24]) { & $checkPtr $address.IPAddress $card $checkedZones[$zone24] }
                    continue
                }

                $justCreated = $false
                # La más concreta: es la que contesta
                $covering = $reverseZones |
                    Where-Object { $zone24 -eq $_.ZoneName -or $zone24 -like "*.$($_.ZoneName)" } |
                    Sort-Object { "$($_.ZoneName)".Length } -Descending |
                    Select-Object -First 1
                $checkedZones[$zone24] = $covering
                # -like y no EndsWith, que distingue mayúsculas ('...IN-ADDR.ARPA')
                $matchingZones = @($pendingZones | Where-Object { $zone24 -eq $_.Zone -or $zone24 -like "*.$($_.Zone)" })
                # Si está en AD y en otro DC, se informa de AD: es lo que queda más cerca de cargarse aquí. Las que no están
                # integradas en AD (Local), al final: no se replican
                $pendingZone = $matchingZones | Where-Object { $_.Source -ne 'OtherDomain' } |
                    Sort-Object { $_.Source -ne 'AD' }, { [bool]$_.Local } |
                    Select-Object -First 1
                # Zona de otro dominio con ámbito de dominio: no llegará nunca a este DC
                $otherDomainZone = $matchingZones | Where-Object { $_.Source -eq 'OtherDomain' } | Select-Object -First 1
                if ($covering) {
                    Write-Status OK "$($address.IPAddress)/$($address.PrefixLength) está cubierta por la zona '$($covering.ZoneName)'."
                    if ($otherDomainZone) {
                        Write-Status AVISO "el dominio '$($otherDomainZone.Domain)' tiene otra zona para esta red ('$($otherDomainZone.Zone)'), con replicación solo a ese dominio: son dos copias distintas y los PTR de cada dominio van a la suya."
                        # Si la otra es más amplia, eliminarla dejaría sin PTR a las demás redes que cubre
                        if ($otherDomainZone.Zone -eq $covering.ZoneName) { Write-Status INFO "Conviene dejar una sola, con replicación a todo el bosque (Set-DnsServerPrimaryZone -Name <zona> -ReplicationScope Forest), y eliminar la otra. Los equipos de la que se elimine tienen que volver a registrar su PTR (ipconfig /registerdns)." -Indent 4 }
                    }
                }
                elseif ($pendingZone.Source -eq 'AD') {
                    Write-Status AVISO "la zona '$($pendingZone.Zone)' ya existe en AD (creada en otro DC), pero este servidor DNS aún no la ha cargado. Lo hará por su cuenta en unos 3 minutos; no hace falta crearla."
                    Write-Log INFO "Zona inversa '$($pendingZone.Zone)' presente en AD y pendiente de cargar en el DNS local."
                }
                elseif ($pendingZone.Local) {
                    Write-Status AVISO "la zona '$($pendingZone.Zone)' existe en $($pendingZone.Source), pero no está integrada en AD (es de archivo, secundaria o un reenviador): no se replica y no llegará a este DC."
                    Write-Status INFO "No crees otra aquí: serían dos copias distintas. Si es una zona principal, intégrala en AD en ese DC antes de retirarlo (Propiedades de la zona > General > Tipo > 'Almacenar la zona en Active Directory')." -Indent 4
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
                    if (-not $context.IsWritableDC -or -not $context.CanManageDomain) {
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
                            # La zona nueva puede cubrir también las demás direcciones de este DC
                            try { $reverseZones = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { $_.IsReverseLookupZone -and -not $_.IsAutoCreated }) }
                            catch { Write-Log INFO "No se pudo volver a leer la lista de zonas: $($_.Exception.Message)" }
                        }
                        catch {
                            Write-Status FALLO "no se pudo crear la zona: $($_.Exception.Message)"
                        }
                    }
                    else {
                        Write-Log INFO "El operador decidió no crear la zona inversa $zoneName."
                    }
                }

                if ($covering) { & $checkPtr $address.IPAddress $card $covering }
                elseif ($pendingZone.Local) {
                    Write-Status INFO "El PTR de $($address.IPAddress) no se puede comprobar en este DC mientras no tenga esa zona."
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
    Write-Host "`n[4/5] Registros SRV y alias de localización de AD" -ForegroundColor DarkCyan
    $dnsRoot = $domain.DNSRoot
    $rootDomain = $forest.RootDomain
    $netlogon = Get-NetlogonDnsSetting
    $site = $thisDc.Site

    # Sin servidor DNS local no hay zonas que revisar aquí
    foreach ($zone in @(if ($localDns) { $dnsRoot, "_msdcs.$rootDomain" })) {
        try {
            $zoneInfo = Get-DnsServerZone -Name $zone -ErrorAction Stop
            # Secundaria, de rutas internas o reenviador: aquí no hay actualizaciones dinámicas que revisar
            if (-not $isRodc -and "$($zoneInfo.ZoneType)" -ne 'Primary') {
                Write-Status INFO "zona '$zone': en este servidor es de tipo $($zoneInfo.ZoneType); las actualizaciones dinámicas las atiende su servidor maestro. Revisa allí este ajuste."
                continue
            }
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
                    Write-Status AVISO "zona '$zone': en $writableDnsServer, actualizaciones dinámicas: $(Get-DynamicUpdateName "$($writableZone.DynamicUpdate)"). Lo recomendado es admitir solo las seguras (Secure); cámbialo en un DC escribible."
                }
                continue
            }
            if ("$($zoneInfo.DynamicUpdate)" -eq 'Secure') {
                Write-Status OK "zona '$zone': solo actualizaciones dinámicas seguras."
            }
            else {
                Write-Status AVISO "zona '$zone': actualizaciones dinámicas: $(Get-DynamicUpdateName "$($zoneInfo.DynamicUpdate)"). Lo recomendado es admitir solo las seguras (Secure)."
            }
        }
        catch {
            # _msdcs puede no existir como zona propia en dominios migrados desde Windows 2000
            if ("$($_.CategoryInfo.Category)" -eq 'ObjectNotFound' -or "$($_.FullyQualifiedErrorId)" -match '(?<!\d)9601(?!\d)') {
                Write-Status INFO "la zona '$zone' no está alojada como zona propia en este servidor."
            }
            else { Write-Status AVISO "no se pudo leer la zona '$zone' en este servidor: $($_.Exception.Message)" }
        }
    }

    # Un RODC solo registra los registros de su sitio (y ningún _kpasswd): los genéricos deben existir, con los DCs
    # escribibles, pero sin él. Se comprueban además sus registros de Kerberos y de catálogo global del sitio.
    # Avoid: nombre del registro en la directiva de Netlogon que permite no registrarlo.
    $srvChecks = @(
        @{ Name = "_ldap._tcp.dc._msdcs.$dnsRoot";                        Desc = 'Localizador de DCs (LDAP)';     ExpectSelf = -not $isRodc; Avoid = 'Dc' }
        @{ Name = "_kerberos._tcp.dc._msdcs.$dnsRoot";                    Desc = 'Localizador de KDC (Kerberos)'; ExpectSelf = -not $isRodc; Avoid = 'Kdc' }
        @{ Name = "_ldap._tcp.$site._sites.dc._msdcs.$dnsRoot";           Desc = "DCs del sitio '$site'";         ExpectSelf = $true; Avoid = 'DcAtSite' }
        @{ Name = "_ldap._tcp.$dnsRoot";                                  Desc = 'LDAP del dominio';              ExpectSelf = -not $isRodc; Avoid = 'Ldap' }
        @{ Name = "_kerberos._tcp.$dnsRoot";                              Desc = 'Kerberos del dominio';          ExpectSelf = -not $isRodc; Avoid = 'Rfc1510Kdc' }
        @{ Name = "_kpasswd._tcp.$dnsRoot";                               Desc = 'Cambio de contraseña Kerberos'; ExpectSelf = -not $isRodc; Avoid = 'Rfc1510Kpwd' }
        @{ Name = "_ldap._tcp.pdc._msdcs.$dnsRoot";                       Desc = 'Emulador PDC';                  ExpectSelf = ($domain.PDCEmulator -eq $myHost); Avoid = 'Pdc'; Only = "$($domain.PDCEmulator)" }
        @{ Name = "_gc._tcp.$rootDomain";                                 Desc = 'Catálogo global';               ExpectSelf = [bool]$thisDc.IsGlobalCatalog -and -not $isRodc; Avoid = 'GenericGc' }
    )
    if ($isRodc) {
        Write-Status INFO "este DC es de solo lectura (RODC): solo registra los registros de su sitio ('$site'). Los genéricos deben apuntar a los DCs escribibles, sin él."
        $srvChecks += @{ Name = "_kerberos._tcp.$site._sites.dc._msdcs.$dnsRoot"; Desc = "KDC del sitio '$site'"; ExpectSelf = $true; Avoid = 'KdcAtSite' }
        if ($thisDc.IsGlobalCatalog) {
            $srvChecks += @{ Name = "_gc._tcp.$site._sites.$rootDomain"; Desc = "Catálogo global del sitio '$site'"; ExpectSelf = $true; Avoid = 'GenericGcAtSite' }
        }
    }
    if ($netlogon.NoDynamic) {
        Write-Status INFO "Netlogon tiene desactivado el registro automático en DNS (UseDynamicDns = 0): los registros de este DC se crean a mano a partir de $env:windir\System32\config\netlogon.dns."
    }
    elseif ($netlogon.Avoid.Count -gt 0) {
        Write-Status INFO "Netlogon tiene orden de no registrar: $($netlogon.Avoid -join ', ') (directiva o registro 'DnsAvoidRegisterRecords')."
    }

    # Dónde se consultan los registros: el DNS de este DC o, si no lo tiene, el primer DNS de las tarjetas que respondió
    if (-not $dnsQueryServer) {
        $dnsQueryServer = $respondingDnsServers | Select-Object -First 1
        if ($dnsQueryServer) { Write-Status INFO "registros consultados en el servidor DNS $dnsQueryServer." }
    }
    if (-not $dnsQueryServer) {
        Write-Status FALLO "no hay ningún servidor DNS que responda y resuelva este dominio al que consultar los registros de localización de AD (ver el apartado 1)."
        Test-DnsSiteHygiene -Domain $domain -Forest $forest -AllDcs $allDcs -LocalDns $localDns -QueryServer $null
        Write-Log INFO "Comprobaciones de DNS finalizadas."
        return
    }

    $srvProblems = $false
    foreach ($check in $srvChecks) {
        $answer = Get-DnsAnswer -Name $check.Name -Type SRV -Server $dnsQueryServer
        if ($answer.State -eq 'Error') {
            Write-Status AVISO "$($check.Desc): no se pudo consultar $($check.Name) en ${dnsQueryServer}: $($answer.Error)"
            continue
        }
        # Un DC puede salir dos veces (registros con distinto peso o prioridad)
        $targets = @($answer.Records | ForEach-Object { "$($_.NameTarget)".TrimEnd('.') } | Sort-Object -Unique)
        $wrongTargets = @($targets | Where-Object { $check.Only -and $_ -ne $check.Only })
        # Los que ya no son DCs. El catálogo global puede ser un DC de otro dominio: con varios, lo mira el apartado 5
        $goneTargets = @(if ($check.Avoid -ne 'GenericGc' -and $check.Avoid -ne 'GenericGcAtSite' -or @($forest.Domains).Count -eq 1) { $targets | Where-Object { @($allDcs | ForEach-Object { $_.HostName }) -notcontains $_ } })

        if ($targets.Count -eq 0) {
            $srvProblems = $true
            Write-Status FALLO "$($check.Desc): no existe el registro $($check.Name)."
        }
        elseif ($check.ExpectSelf -and $targets -notcontains $myHost) {
            if ($netlogon.Avoid -contains $check.Avoid) {
                Write-Status INFO "$($check.Desc): este DC no se registra a propósito (configuración de Netlogon). Destinos: $($targets -join ', ')."
                continue
            }
            $srvProblems = $true
            Write-Status FALLO "$($check.Desc): este DC no está registrado (destinos: $($targets -join ', '))."
        }
        elseif ($wrongTargets.Count -gt 0) {
            Write-Status AVISO "$($check.Desc): el registro apunta a $(Join-SpanishList $wrongTargets), y el titular del rol es $($check.Only). Tras mover el rol puede tardar en actualizarse; si no cambia, borra ese registro."
        }
        elseif ($goneTargets.Count -gt 0) {
            Write-Status AVISO "$($check.Desc): $($targets -join ', '). $(Join-SpanishList $goneTargets) no $(if ($goneTargets.Count -gt 1) { 'son DCs' } else { 'es un DC' }) de este dominio (ver el apartado 5)."
        }
        else {
            Write-Status OK "$($check.Desc): $($targets -join ', ')"
        }
    }

    # Alias CNAME <GUID de NTDS Settings>._msdcs.<raíz>: los DCs lo usan para localizarse al replicar
    try {
        $ntdsGuid = (Get-ADObject -Identity $thisDc.NTDSSettingsObjectDN -Properties objectGUID -ErrorAction Stop).objectGUID
        $alias = "$ntdsGuid._msdcs.$rootDomain"
        $answer = Get-DnsAnswer -Name $alias -Type CNAME -Server $dnsQueryServer
        $aliasTargets = @($answer.Records | ForEach-Object { "$($_.NameHost)".TrimEnd('.') })
        if ($answer.State -eq 'Error') { Write-Status AVISO "no se pudo consultar el alias de replicación $alias en ${dnsQueryServer}: $($answer.Error)" }
        elseif ($aliasTargets.Count -eq 0) {
            $srvProblems = $true
            Write-Status FALLO "no existe el alias de replicación ${alias}: los demás DCs no pueden replicar de este$(if ($netlogon.Avoid -contains 'DsaCname') { '. Netlogon tiene orden de no registrarlo (DsaCname): quítalo de esa lista' })."
        }
        elseif ($aliasTargets -contains $myHost) { Write-Status OK "Alias de replicación: $alias -> $($aliasTargets -join ', ')" }
        else {
            $srvProblems = $true
            Write-Status FALLO "el alias de replicación $alias no apunta a este DC ($($aliasTargets -join ', '))."
        }
    }
    catch { Write-Status AVISO "no se pudo leer el identificador de este DC para comprobar su alias de replicación: $($_.Exception.Message)" }

    # Registros A: el nombre del DC, el dominio y el catálogo global, comparados con las direcciones reales
    if ($null -eq $otherDomainDcs -and @($forest.Domains).Count -gt 1) { $otherDomainDcs = Get-OtherDomainDcAddresses -DomainDn $domain.DistinguishedName }
    $addressResult = Test-DcAddressRecord -Domain $domain -Forest $forest -ThisDc $thisDc -AllDcs $allDcs -Cards $cards -Server $dnsQueryServer -Netlogon $netlogon -OtherDcs $otherDomainDcs
    $silentCards = @($cards | Where-Object { $_.IsMain -and -not $_.Registers })
    if ($silentCards.Count -gt 0) {
        Write-Status AVISO "la tarjeta $(Join-SpanishList @($silentCards | ForEach-Object { "'$($_.Alias)'" })) tiene desactivado el registro de su dirección en DNS: si cambia la IP del DC, el DNS no se actualizará solo."
    }

    if ($srvProblems -or $addressResult.Problems) {
        Write-Host ""
        if ($netlogon.NoDynamic) { Write-Status INFO "Con el registro automático de Netlogon desactivado, crea los que falten a mano (netlogon.dns); 'ipconfig /registerdns' registra solo la dirección del DC." }
        else { Write-Status INFO "Para volver a registrar los registros del DC: 'nltest /dsregdns' (localizador y alias) e 'ipconfig /registerdns' (dirección del DC). Los que sobran hay que borrarlos a mano. Comprueba también que las zonas admitan actualizaciones dinámicas seguras." }
    }
    Test-DnsSiteHygiene -Domain $domain -Forest $forest -AllDcs $allDcs -LocalDns $localDns -QueryServer $dnsQueryServer
    Write-Log INFO "Comprobaciones de DNS finalizadas."
}

# Red de una dirección IPv4 o IPv6 con una longitud de prefijo ('10.1.2.3' y 24 -> '10.1.2.0/24'). $null si no es válida.
function Get-NetworkPrefix {
    param([Parameter(Mandatory)][string]$IPAddress, [Parameter(Mandatory)][int]$Length)
    $address = $null
    if (-not [Net.IPAddress]::TryParse(($IPAddress -replace '%.*$', ''), [ref]$address)) { return $null }
    $bytes = $address.GetAddressBytes()
    if ($Length -gt 8 * $bytes.Length) { return $null }
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        # Bits que cuentan en este byte
        $left = [Math]::Max(0, [Math]::Min(8, $Length - 8 * $i))
        $bytes[$i] = $bytes[$i] -band (256 - [int][Math]::Pow(2, 8 - $left))
    }
    return "$(New-Object System.Net.IPAddress -ArgumentList (, $bytes))/$Length"
}

# Índice de las subredes de AD para buscar en ellas sin recorrerlas todas con cada dirección (netlogon.log puede traer miles)
function New-SubnetIndex {
    param($Subnets)
    $map = @{}; $lengths = @{}
    foreach ($subnet in @($Subnets)) {
        if ("$($subnet.Name)" -notmatch '^([0-9a-fA-F.:]+)/(\d{1,3})$') { continue }
        $length = [int]$Matches[2]
        $prefix = Get-NetworkPrefix -IPAddress $Matches[1] -Length $length
        if ($prefix) { $map[$prefix] = $subnet; $lengths[$length] = $true }
    }
    return [PSCustomObject]@{ Map = $map; Lengths = @($lengths.Keys | Sort-Object -Descending) }
}

# Subred de AD que corresponde a una dirección: la más concreta de las que la contienen (como hace el DC). $null si no hay.
function Find-AdSubnet {
    param([Parameter(Mandatory)][string]$IPAddress, [Parameter(Mandatory)]$Index)
    foreach ($length in $Index.Lengths) {
        $prefix = Get-NetworkPrefix -IPAddress $IPAddress -Length $length
        if ($prefix -and $Index.Map.ContainsKey($prefix)) { return $Index.Map[$prefix] }
    }
    return $null
}

# Opción 5, apartado 5: lo que se va acumulando en DNS y en los sitios con los años y que la migración arrastra.
# Solo lectura: la limpieza de DNS borra registros y, mal planteada, borra los buenos; aquí solo se explica.
function Test-DnsSiteHygiene {
    param($Domain, $Forest, $AllDcs, [bool]$LocalDns, [string]$QueryServer)
    Write-Host "`n[5/5] Sitios, subredes y limpieza de DNS" -ForegroundColor DarkCyan
    try { $configNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext }
    catch {
        Write-Status AVISO "no se pudo leer la configuración del bosque: $($_.Exception.Message)"
        return
    }

    $subnets = $null
    try { $subnets = @(Get-ADReplicationSubnet -Filter * -Properties Site -ErrorAction Stop) }
    catch { Write-Status AVISO "no se pudieron leer las subredes de AD: $($_.Exception.Message)" }
    $subnetIndex = New-SubnetIndex -Subnets $subnets

    # --- Clientes sin sitio: Netlogon los anota en netlogon.log (también en el .bak, la copia anterior) ---
    $logFiles = @("$env:windir\debug\netlogon.bak", "$env:windir\debug\netlogon.log" | Where-Object { Test-Path $_ })
    if ($logFiles.Count -eq 0) {
        Write-Status INFO "no hay netlogon.log en este DC: no se pueden revisar los clientes sin sitio."
    }
    elseif ($null -eq $subnets) { Write-Status INFO 'clientes sin sitio, sin comprobar: hacen falta las subredes de AD.' }
    else {
        # Las líneas llevan mes/día, sin año: '12/21 10:11:12 [1234] DOMINIO: NO_CLIENT_SITE: EQUIPO 10.1.2.3'
        $dayOf = { param($Text) if ("$Text" -match '^(\d\d)/(\d\d) \d\d:\d\d') { "$($Matches[2])/$($Matches[1])" } }
        $noSite = @{}; $lastSeen = @{}; $subnetByIp = @{}
        $solved = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        $logErrors = $null
        $logMatches = @(Select-String -Path $logFiles -Pattern 'NO_CLIENT_SITE:\s+(\S+)\s+(\S+)' -ErrorAction SilentlyContinue -ErrorVariable logErrors)
        $firstDay = Get-Content -Path $logFiles[0] -TotalCount 50 -ErrorAction SilentlyContinue | ForEach-Object { & $dayOf $_ } | Select-Object -First 1
        $lastDay = Get-Content -Path $logFiles[-1] -Tail 50 -ErrorAction SilentlyContinue | ForEach-Object { & $dayOf $_ } | Select-Object -Last 1
        $periodText = if ($firstDay -and $lastDay) { " (el registro cubre del $firstDay al $lastDay)" } else { '' }
        foreach ($match in $logMatches) {
            $clientName = $match.Matches[0].Groups[1].Value
            $clientIp = $match.Matches[0].Groups[2].Value
            # Direcciones automáticas o de enlace local: no hay subred que darles
            if ($clientIp -like '169.254.*' -or $clientIp -like 'fe80:*') { continue }
            # La subred puede haberse dado de alta después: esa red ya está resuelta
            if (-not $subnetByIp.ContainsKey($clientIp)) { $subnetByIp[$clientIp] = Find-AdSubnet -IPAddress $clientIp -Index $subnetIndex }
            $subnet = $subnetByIp[$clientIp]
            if ($subnet -and $subnet.Site) { [void]$solved.Add($clientName); continue }
            $network = if ($clientIp -match '^(\d+\.\d+\.\d+)\.\d+$') { "$($Matches[1]).0/24" } else { $clientIp }
            if (-not $noSite.ContainsKey($network)) { $noSite[$network] = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase) }
            [void]$noSite[$network].Add($clientName)
            $lastSeen[$network] = & $dayOf $match.Line
        }
        if ($logErrors) {
            Write-Status AVISO "no se pudo leer entero netlogon.log: $($logErrors[0].Exception.Message)"
        }
        if ($noSite.Count -eq 0) {
            if ($logErrors) { }
            elseif (-not $firstDay -and -not $lastDay) { Write-Status INFO "netlogon.log no tiene entradas con fecha: no dice si hay clientes de redes sin subred de AD." }
            else { Write-Status OK "netlogon.log no registra clientes de redes sin subred de AD$periodText." }
        }
        else {
            $total = ($noSite.Values | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
            Write-Status AVISO "$total equipo(s) se han conectado a este DC desde redes que no están en ninguna subred de AD con sitio${periodText}: eligen un DC cualquiera (puede ser el antiguo o uno remoto)."
            foreach ($network in @($noSite.Keys | Sort-Object { $noSite[$_].Count } -Descending | Select-Object -First 10)) {
                $names = @($noSite[$network] | Sort-Object | Select-Object -First 5)
                Write-Host ("      {0,-18} {1,4} equipo(s), última vez {2}: {3}{4}" -f $network, $noSite[$network].Count, $lastSeen[$network], ($names -join ', '), $(if ($noSite[$network].Count -gt 5) { '...' })) -ForegroundColor Yellow
            }
            if ($noSite.Count -gt 10) { Write-Host "      ... y $($noSite.Count - 10) red(es) más." -ForegroundColor Yellow }
            Write-Status INFO "Crea esas subredes en 'Sitios y servicios de Active Directory' y asígnalas al sitio que les corresponda (New-ADReplicationSubnet). La /24 es orientativa: usa la máscara real de cada red." -Indent 4
        }
        if ($solved.Count -gt 0) {
            Write-Status INFO "otros $($solved.Count) equipo(s) figuran en netlogon.log sin sitio, pero su red ya está dada de alta: no hay nada que hacer." -Indent 4
        }
    }

    # --- Subredes y sitios ---
    if ($null -ne $subnets) { try {
        $sites = @(Get-ADReplicationSite -Filter * -ErrorAction Stop)
        $siteless = @($subnets | Where-Object { -not $_.Site })
        if ($siteless.Count -gt 0) {
            Write-Status AVISO "subredes sin sitio asignado: $(Join-SpanishList @($siteless | ForEach-Object { $_.Name }))."
        }
        if ($subnets.Count -eq 0) {
            if ($sites.Count -le 1) { Write-Status INFO "no hay ninguna subred definida en AD. Con un solo sitio no hacen falta (todos los equipos son de él); créalas antes de añadir otro sitio." }
            else { Write-Status AVISO "no hay ninguna subred definida en AD, y hay $($sites.Count) sitios: los equipos no saben a cuál pertenecen y usan un DC cualquiera. Crea las subredes y asígnalas a su sitio." }
        }
        else {
            $located = @($AllDcs | Where-Object { $_.IPv4Address })
            $unlocated = @($AllDcs | Where-Object { -not $_.IPv4Address } | ForEach-Object { $_.HostName })
            $outside = @($located | Where-Object { -not (Find-AdSubnet -IPAddress $_.IPv4Address -Index $subnetIndex) } | ForEach-Object { "$($_.HostName) ($($_.IPv4Address))" })
            # Un DC en la subred de otro sitio: los clientes de esa red usan otros DCs antes que el que tienen al lado
            $misplaced = @($located | ForEach-Object {
                $subnet = Find-AdSubnet -IPAddress $_.IPv4Address -Index $subnetIndex
                $subnetSite = if ($subnet -and $subnet.Site) { ("$($subnet.Site)" -split '(?<!\\),')[0] -replace '^CN=', '' } else { $null }
                if ($subnetSite -and $_.Site -and $subnetSite -ne $_.Site) { "$($_.HostName) ($($_.IPv4Address)) está en el sitio '$($_.Site)', y su subred $($subnet.Name), en '$subnetSite'" }
            })
            if ($outside.Count -gt 0) { Write-Status AVISO "DCs cuya IP no está en ninguna subred de AD: $(Join-SpanishList $outside)." }
            elseif ($located.Count -gt 0) { Write-Status OK "las IP de $($located.Count) DC(s) del dominio están en subredes de AD." }
            if ($unlocated.Count -gt 0) { Write-Status INFO "no se ha podido saber la IP de $(Join-SpanishList $unlocated)." }
            if ($misplaced.Count -gt 0) { Write-Status AVISO "$($misplaced -join '; '). Mueve el DC a su sitio en 'Sitios y servicios de Active Directory' o corrige la subred." }
        }
        # El de un RODC preparado, al que no se ha unido ningún servidor, no cuenta: en su sitio todavía no hay DC
        $unoccupied = Get-UnoccupiedRodcDns
        $idleSettings = @(if ($unoccupied.Count -gt 0) {
            Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=server)' -Properties serverReference -ErrorAction Stop |
                Where-Object { $unoccupied.Contains("$($_.serverReference)") } | ForEach-Object { "CN=NTDS Settings,$($_.DistinguishedName)" }
        })
        $dcSites = @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=nTDSDSA)' -ErrorAction Stop | Where-Object { $idleSettings -notcontains "$($_.DistinguishedName)" } |
            ForEach-Object { ($_.DistinguishedName -split '(?<!\\),')[3] -replace '^CN=', '' } | Sort-Object -Unique)
        $emptySites = @($sites | Where-Object { $dcSites -notcontains $_.Name } | ForEach-Object { $_.Name })
        if ($emptySites.Count -gt 0) {
            Write-Status INFO "sitios sin ningún DC: $(Join-SpanishList $emptySites). Sus equipos usan un DC de otro sitio (es normal en sedes pequeñas)."
        }
    }
    catch {
        Write-Status AVISO "no se pudieron leer los sitios: $($_.Exception.Message)"
    } }

    if (-not $LocalDns) {
        Write-Status INFO "el ámbito de las zonas y la caducidad de registros no se revisan: el servicio Servidor DNS de este DC no está en marcha."
    }
    else {
        # --- Zonas guardadas en la partición del dominio (ámbito de Windows 2000) ---
        try {
            $legacyZones = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { $_.IsDsIntegrated -and "$($_.ReplicationScope)" -eq 'Legacy' -and -not $_.IsAutoCreated })
            if ($legacyZones.Count -gt 0) {
                Write-Status INFO "zonas con el ámbito de Windows 2000 (se replican a todos los DCs del dominio, sean servidores DNS o no): $(Join-SpanishList @($legacyZones | ForEach-Object { $_.ZoneName }))."
                Write-Status INFO "Conviene moverlas a la partición DNS del dominio o del bosque: Set-DnsServerPrimaryZone -Name <zona> -ReplicationScope Domain (o Forest para _msdcs)." -Indent 4
            }
        }
        catch { Write-Log INFO "No se pudo leer el ámbito de las zonas DNS: $($_.Exception.Message)" }

        # --- Caducidad y limpieza de registros ---
        try {
            $aging = Get-DnsServerZoneAging -Name $Domain.DNSRoot -ErrorAction Stop
            $scavenging = Get-DnsServerScavenging -ErrorAction Stop
            # Quién hace la limpieza: cada servidor DNS tiene su propio ajuste, y la zona puede limitar cuáles la hacen
            $scavengers = New-Object System.Collections.Generic.List[string]
            $notAsked = New-Object System.Collections.Generic.List[string]
            if ($aging.AgingEnabled) {
                $allowed = @($aging.ScavengeServers | ForEach-Object { "$_" } | Where-Object { $_ })
                $localName = Get-LocalFqdn
                foreach ($dc in @($AllDcs | Where-Object { -not $_.IsReadOnly })) {
                    $dcAddresses = @("$($dc.IPv4Address)") + @(Resolve-HostAddress -ComputerName $dc.HostName | ForEach-Object { "$_" })
                    if ($allowed.Count -gt 0 -and @($dcAddresses | Where-Object { $allowed -contains $_ }).Count -eq 0) { continue }
                    if ($dc.HostName -eq $localName) { if ($scavenging.ScavengingState) { $scavengers.Add("$($dc.HostName) (cada $(Format-Interval $scavenging.ScavengingInterval))") }; continue }
                    # Un DC sin el puerto 53 no es servidor DNS. Los demás se leen por WinRM (5985)
                    if (-not (Test-TcpPort -ComputerName $dc.HostName -Port 53)) {
                        if ((Get-DCReachability -ComputerName $dc.HostName) -eq 'Down') { $notAsked.Add("$($dc.HostName)") }
                        continue
                    }
                    try {
                        if (-not (Test-TcpPort -ComputerName $dc.HostName -Port 5985)) { throw 'no responde en el puerto 5985 (WinRM)' }
                        $remote = Get-DnsServerScavenging -ComputerName $dc.HostName -ErrorAction Stop
                        if ($remote.ScavengingState) { $scavengers.Add("$($dc.HostName) (cada $(Format-Interval $remote.ScavengingInterval))") }
                    }
                    catch {
                        $notAsked.Add("$($dc.HostName)")
                        Write-Log INFO "No se pudo leer la limpieza de DNS de '$($dc.HostName)': $($_.Exception.Message)"
                    }
                }
            }
            if (-not $aging.AgingEnabled) {
                Write-Status AVISO "la zona '$($Domain.DNSRoot)' no tiene activada la caducidad de registros: los de equipos retirados no se borran nunca solos (tampoco los de un DC que se retire)."
                Write-Status INFO "Antes de activarla, revisa los intervalos (sin actualización + actualización mayor que el período de renovación de los equipos, 7 días por defecto) y activa la limpieza en un solo servidor. No se ofrece hacerlo desde aquí: una configuración precipitada borra registros válidos." -Indent 4
            }
            else {
                $agingText = "la zona '$($Domain.DNSRoot)' tiene la caducidad activada (sin actualización: $(Format-Interval $aging.NoRefreshInterval); actualización: $(Format-Interval $aging.RefreshInterval))"
                if ($scavengers.Count -gt 0) { Write-Status OK "$agingText; hace la limpieza $(Join-SpanishList $scavengers.ToArray())." }
                elseif ($notAsked.Count -gt 0) { Write-Status INFO "$agingText, pero ninguno de los servidores DNS consultados hace la limpieza. Falta comprobarlo en $(Join-SpanishList $notAsked.ToArray()) (no se ha podido leer)." }
                else { Write-Status AVISO "$agingText, pero ningún servidor DNS del dominio hace la limpieza: los registros caducados no se borran. Actívala en uno solo (Set-DnsServerScavenging), después de revisar los registros caducados." }
            }
            # Registros caducados: solo con la caducidad activa. Sin ella, el servidor no actualiza la fecha de los registros
            # cuando los equipos los renuevan, así que una fecha antigua no indica que el equipo esté retirado.
            if ($aging.AgingEnabled) {
                $staleSpan = $aging.NoRefreshInterval + $aging.RefreshInterval
                $staleLimit = (Get-Date) - $staleSpan
                $staleRecords = @(Get-DnsServerResourceRecord -ZoneName $Domain.DNSRoot -RRType A -ErrorAction Stop | Where-Object { $_.Timestamp -and $_.Timestamp -lt $staleLimit })
                if ($staleRecords.Count -gt 0) {
                    $staleText = @($staleRecords | ForEach-Object {
                        $name = if ($_.HostName -eq '@') { $Domain.DNSRoot } else { $_.HostName }
                        "$name ($($_.RecordData.IPv4Address))"
                    })
                    # Al activar la caducidad, la zona queda protegida un intervalo de actualización: los registros parecen
                    # caducados (sus fechas no se actualizaban), pero los equipos activos los renuevan antes de la limpieza
                    $fateText = if ($scavengers.Count -gt 0) { 'la limpieza los borrará' } elseif ($notAsked.Count -gt 0) { 'se borrarán si algún servidor DNS hace la limpieza' } else { 'se borrarían en cuanto se active la limpieza en un servidor' }
                    $isProtected = $aging.AvailForScavengeTime -and $aging.AvailForScavengeTime -gt (Get-Date)
                    $protectedText = if ($isProtected) {
                        " La zona no se limpia hasta el $($aging.AvailForScavengeTime.ToString('dd/MM/yyyy HH:mm')): si la caducidad se activó hace poco, antes no se anotaban las renovaciones y pueden ser de equipos en uso, que los renovarán hasta entonces."
                    } else { '' }
                    Write-Status INFO "$($staleRecords.Count) registro(s) A dinámicos de '$($Domain.DNSRoot)' no se han renovado en $([int]$staleSpan.TotalDays) días (sin actualización + actualización)$(if ($isProtected) { '; si siguen así,' } else { ': son de equipos retirados o que no renuevan su registro, y' }) ${fateText}: $(Join-SpanishList $staleText -Max 8).$protectedText"
                }
            }
        }
        catch { Write-Status INFO "no se pudo revisar la caducidad de la zona '$($Domain.DNSRoot)': $($_.Exception.Message)" }
    }

    # --- Restos de DCs retirados: registros del localizador y NS que apuntan a equipos que ya no son DCs ---
    $currentDcs = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    # Los que siguen en Sitios y servicios sin un nombre DNS que se pueda leer: se reconocen por el nombre corto
    $namelessDcs = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $isCurrent = { param($Name) $currentDcs.Contains($Name) -or $namelessDcs.Contains(($Name -split '\.')[0]) }
    try {
        foreach ($dsa in @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=nTDSDSA)' -ErrorAction Stop)) {
            $serverDn = $dsa.DistinguishedName -replace '^CN=NTDS Settings,', ''
            $dcName = $null
            try { $dcName = (Get-ADObject -Identity $serverDn -Properties dNSHostName -ErrorAction Stop).dNSHostName } catch { }
            if ($dcName) { [void]$currentDcs.Add($dcName.TrimEnd('.')) }
            else { [void]$namelessDcs.Add((($serverDn -split '(?<!\\),')[0] -replace '^CN=', '')) }
        }
    }
    catch {
        Write-Status AVISO "no se pudo leer la lista de DCs del bosque para buscar restos de DCs retirados: $($_.Exception.Message)"
        return
    }
    if (-not $QueryServer) {
        Write-Status INFO "no se buscan restos de DCs retirados en DNS: no hay ningún servidor DNS que responda (ver el apartado 1)."
        return
    }
    $dnsRoot = $Domain.DNSRoot
    $rootDomain = $Forest.RootDomain
    $locatorNames = @(
        "_ldap._tcp.dc._msdcs.$dnsRoot", "_kerberos._tcp.dc._msdcs.$dnsRoot", "_ldap._tcp.$dnsRoot", "_kerberos._tcp.$dnsRoot",
        "_kpasswd._tcp.$dnsRoot", "_ldap._tcp.pdc._msdcs.$dnsRoot", "_gc._tcp.$rootDomain", "_ldap._tcp.gc._msdcs.$rootDomain"
    )
    try { $locatorNames += @(Get-ADReplicationSite -Filter * -ErrorAction Stop | ForEach-Object { "_ldap._tcp.$($_.Name)._sites.dc._msdcs.$dnsRoot" }) } catch { }
    $stale = @{}
    $notRead = New-Object System.Collections.Generic.List[string]
    foreach ($name in $locatorNames) {
        $answer = Get-DnsAnswer -Name $name -Type SRV -Server $QueryServer
        if ($answer.State -eq 'Error') { $notRead.Add($name); continue }
        $targets = @($answer.Records | ForEach-Object { "$($_.NameTarget)".TrimEnd('.') } | Where-Object { $_ })
        foreach ($target in ($targets | Where-Object { -not (& $isCurrent $_) })) {
            if (-not $stale.ContainsKey($target)) { $stale[$target] = New-Object System.Collections.Generic.List[string] }
            $stale[$target].Add($name)
        }
    }
    foreach ($target in $stale.Keys) {
        Write-Status FALLO "'$target' ya no es un DC del bosque, pero sigue en $($stale[$target].Count) registro(s) del localizador ($($stale[$target][0])$(if ($stale[$target].Count -gt 1) { '...' })): los clientes siguen intentando conectar con él."
    }
    $nsStale = @()
    foreach ($zone in @($dnsRoot, "_msdcs.$rootDomain")) {
        $answer = Get-DnsAnswer -Name $zone -Type NS -Server $QueryServer
        if ($answer.State -eq 'Error') { $notRead.Add("NS de $zone"); continue }
        $nsTargets = @($answer.Records | ForEach-Object { "$($_.NameHost)".TrimEnd('.') } | Where-Object { $_ })
        $nsStale += @($nsTargets | Where-Object { -not (& $isCurrent $_) } | ForEach-Object { "$_ (zona $zone)" })
    }
    if ($notRead.Count -gt 0) {
        Write-Status AVISO "no se pudieron consultar $($notRead.Count) registro(s) al buscar restos de DCs retirados ($($notRead[0])$(if ($notRead.Count -gt 1) { '...' })): repite la opción 5."
    }
    if ($nsStale.Count -gt 0) {
        Write-Status AVISO "registros NS que apuntan a equipos que no son DCs: $(Join-SpanishList $nsStale). Si son DCs retirados, bórralos de la zona (pestaña 'Servidores de nombres'); si son otros servidores DNS, es correcto."
    }
    if ($stale.Count -gt 0) {
        Write-Status INFO "Si el DC se retiró sin degradarlo, haz la limpieza de metadatos (Usuarios y equipos de AD > eliminar su cuenta de equipo en Domain Controllers) y borra sus registros de DNS." -Indent 4
    }
    elseif ($nsStale.Count -eq 0 -and $notRead.Count -eq 0) {
        Write-Status OK "los registros principales del localizador y los NS de $dnsRoot y _msdcs.$rootDomain no apuntan a DCs que ya no estén registrados en AD. No incluye las delegaciones$(if (Test-RetiredDcOptionAvailable) { ': están en la opción 103' })."
    }
    if (Test-RetiredDcOptionAvailable) {
        Write-Status INFO "Detalle de cada DC retirado (todos sus registros DNS, su cuenta, Sitios y servicios y la configuración de los demás DCs): opción 103."
    }
}

# ============================================================
# Tarea 6: configuración NTP
# ============================================================

# Configuración de hora que manda en este equipo. Si una GPO la fija ('Configurar el cliente NTP de Windows'), sus valores
# están en otra clave y tienen prioridad: 'w32tm /config' cambia los locales y no tiene efecto.
function Get-W32TimeConfig {
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time'
    $local = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time'
    $policyType = Get-RegistryValueOrNull -Path "$policy\Parameters" -Name 'Type'
    $policyServers = Get-RegistryValueOrNull -Path "$policy\Parameters" -Name 'NtpServer'
    $policyClient = Get-RegistryValueOrNull -Path "$policy\TimeProviders\NtpClient" -Name 'Enabled'
    $type = if ($policyType) { $policyType } else { Get-RegistryValueOrNull -Path "$local\Parameters" -Name 'Type' }
    $servers = if ($policyServers) { $policyServers } else { Get-RegistryValueOrNull -Path "$local\Parameters" -Name 'NtpServer' }
    $client = if ($null -ne $policyClient) { $policyClient } else { Get-RegistryValueOrNull -Path "$local\TimeProviders\NtpClient" -Name 'Enabled' }
    return [PSCustomObject]@{
        Type           = $type
        Servers        = $servers
        FromPolicy     = [bool]($policyType -or $policyServers)
        ClientDisabled = ($null -ne $client -and "$client" -eq '0')
        ClientByPolicy = ($null -ne $policyClient)
    }
}

# Muestra el desfase medido contra un equipo, con su gravedad
function Write-TimeOffset {
    param([Parameter(Mandatory)]$Ntp, [Parameter(Mandatory)][string]$Target, [int]$Indent = 2)
    if ($null -eq $Ntp.Offset) {
        Write-Status AVISO "no se pudo medir el desfase contra $Target ($($Ntp.Reason))." -Indent $Indent
        return
    }
    $level = Get-TimeOffsetLevel -Offset $Ntp.Offset
    $detail = switch ($level) {
        'FALLO' { ' (Kerberos tolera 300 s)' }
        'AVISO' { ': demasiado para un equipo que sincroniza bien. Kerberos aún lo tolera (300 s), pero hay que corregirlo' }
        default { '' }
    }
    Write-Status $level "desfase de $($Ntp.Text) respecto $(if ($Target -like 'el *') { "al $($Target.Substring(3))" } else { "a $Target" })$detail." -Indent $Indent
}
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
    # La raíz de otro árbol del bosque no tiene dominio superior (ParentDomain vacío): sigue al dominio raíz del bosque
    $parentDomain = if ($domain.ParentDomain) { "$($domain.ParentDomain)" } else { "$($forest.RootDomain)" }
    $config = Get-W32TimeConfig
    $syncType = $config.Type
    $ntpServers = $config.Servers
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
    $policyText = if ($config.FromPolicy) { ' [fijado por una GPO]' } else { '' }
    Write-Host "Tipo de sincronización: $syncType ($typeDesc)$policyText"
    Write-Host "Servidores NTP config.: $ntpServers$policyText$(if ($ntpServers -and $syncType -in 'NT5DS', 'NoSync') { ' (con este tipo no se usan)' })"
    Write-Host "Fuente actual         : $(if ($timeSource.Error) { 'no se pudo leer' } else { $source })"
    Write-Log INFO "NTP: es PDC = $isPdc | tipo = $syncType | NtpServer = '$ntpServers' | por GPO = $($config.FromPolicy) | fuente actual = '$source'"
    if ($timeSource.Error) {
        # Sin la fuente no se puede valorar la configuración, y cambiarla con el servicio parado no la aplicaría
        Write-Host ""
        Write-Status FALLO "no se pudo leer la fuente horaria de este DC (w32tm: $($timeSource.Error))." -Indent 0
        Write-Status INFO "Comprueba que el servicio Hora de Windows está en marcha (Get-Service w32time; Start-Service w32time) y repite esta opción."
        return
    }
    Add-SessionLine -Key 'NTP' -Level INFO -Text "$(if ($isPdc) { 'Es el emulador PDC' } else { "No es el emulador PDC ($pdc)" }); sincronización $syncType ($typeDesc)$policyText; fuente al empezar: '$source'."
    # Con la configuración fijada por una GPO no se ofrece cambiarla aquí: no tendría efecto
    $policyAdvice = "La configuración de hora de este DC la fija una GPO: 'w32tm /config' no la cambia. Edita la GPO (Configuración del equipo > Plantillas administrativas > Sistema > Servicio Hora de Windows > Proveedores de hora > $(if ($config.ClientDisabled) { 'Habilitar el cliente NTP de Windows y ' })Configurar el cliente NTP de Windows). Para saber cuál es: gpresult /scope computer /h informe.html"
    if ($config.ClientDisabled) {
        Write-Host ""
        Write-Status AVISO "el cliente NTP de este DC está desactivado (NtpClient, Enabled = 0$(if ($config.ClientByPolicy) { ', fijado por una GPO' })): no toma la hora de ningún servidor."
        if (-not $config.ClientByPolicy) { Write-Status INFO "Mientras siga así, cambiar aquí la configuración de hora no tiene efecto. Si no se desactivó a propósito (reloj GPS u hora del anfitrión), actívalo: Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient' -Name Enabled -Value 1; Restart-Service w32time" -Indent 4 }
    }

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
            if ($vmwareSync -notmatch '^(Enabled|Disabled)') {
                Write-Status AVISO "no se ha podido leer si VMware Tools sincroniza la hora (respuesta: '$vmwareSync')."
            }
            elseif ($vmwareSync -match '^Enabled') {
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
        $ntp = if ($pdcUp) { Get-NtpOffset -Computer $pdc }
        $sourceIsPdc = $sourceHost.Split('.')[0] -eq $pdc.Split('.')[0]
        $sourceIsParent = -not $isRootDomain -and (Test-DCOfDomain -HostName $sourceHost -DomainName $parentDomain)
        # Otro DC del dominio también es una fuente válida, si está en hora con el PDC
        $sourceIsDc = $false
        if ($syncType -eq 'NT5DS' -and -not $sourceIsPdc -and -not $sourceIsParent) {
            try { $sourceIsDc = @(Get-ADDomainController -Filter * -ErrorAction Stop | Where-Object { "$($_.HostName)" -eq $sourceHost -or "$($_.Name)" -eq $sourceHost }).Count -gt 0 }
            catch { Write-Log INFO "No se pudo comprobar si '$sourceHost' es un DC del dominio: $($_.Exception.Message)" }
        }
        # w32tm sigue mostrando la fuente aunque esté apagada o no dé la hora: solo se da por buena si contesta por NTP
        if ($syncType -eq 'NT5DS' -and ($sourceIsParent -or $sourceIsDc)) {
            $sourceText = if ($sourceIsParent) { 'un DC del dominio superior' } else { 'otro DC del dominio, no del emulador PDC' }
            if ((Get-DCReachability -ComputerName $sourceHost) -eq 'Down') {
                Write-Status AVISO "la fuente configurada es $(if ($sourceIsParent) { $sourceText } else { 'otro DC del dominio' }) ('$sourceHost'), pero no responde: este DC mantiene la hora por su cuenta hasta que vuelva."
                Write-Status INFO "Para que busque otro DC: w32tm /resync /rediscover." -Indent 4
            }
            else {
                $sourceNtp = Get-NtpOffset -Computer $sourceHost
                if ($null -eq $sourceNtp.Offset) {
                    Write-Status AVISO "la fuente configurada es '$sourceHost', que está encendido pero no da la hora: este DC mantiene la hora por su cuenta. Comprueba en él el servicio Hora de Windows y que se permita el puerto UDP 123."
                    Write-Status INFO "Para que busque otro DC: w32tm /resync /rediscover." -Indent 4
                }
                elseif ($sourceIsParent) { Write-Status OK "sincroniza con un DC del dominio superior ('$source') a través de la jerarquía del dominio." }
                elseif ($ntp -and $null -ne $ntp.Offset -and (Get-TimeOffsetLevel -Offset $ntp.Offset) -eq 'OK') {
                    Write-Status OK "toma la hora de $sourceText ('$source'), y está en hora con el PDC: es correcto dentro de la jerarquía del dominio."
                }
                else {
                    Write-Status AVISO "toma la hora de $sourceText ('$source'), y no se ha podido confirmar que esté en hora con el PDC."
                    Write-Status INFO "Para que busque el PDC: w32tm /resync /rediscover." -Indent 4
                }
            }
        }
        elseif ($syncType -eq 'NT5DS' -and $sourceIsPdc) {
            if ($pdcUp -and $null -ne $ntp.Offset) {
                Write-Status OK "sincroniza con el emulador PDC ($pdc) a través de la jerarquía del dominio."
            }
            elseif ($pdcUp) {
                Write-Status AVISO "la fuente configurada es el emulador PDC ($pdc), que está encendido pero no da la hora: este DC la mantiene por su cuenta."
                Write-Status INFO "Comprueba en el PDC que el servicio Hora de Windows (w32time) está en marcha y que se permite el puerto UDP 123." -Indent 4
            }
            else {
                # w32tm sigue mostrando el PDC como fuente aunque esté apagado
                Write-Status AVISO "la fuente configurada es el emulador PDC ($pdc), pero no responde: este DC mantiene la hora por su cuenta hasta que vuelva."
                Write-Status INFO "Si el PDC no va a volver pronto, toma el rol PDC en otro DC y $(if ($isRootDomain) { 'configura allí el NTP externo' } else { 'revisa allí la hora' }) (opción 6 en ese DC)." -Indent 4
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
                        # Con el servicio parado, w32tm escribe el error donde iría la fuente: se distingue por el código
                        $answer = Invoke-Command -ComputerName $pdc -ErrorAction Stop -ScriptBlock {
                            $output = @(& w32tm.exe /query /source 2>&1)
                            [PSCustomObject]@{ Code = $LASTEXITCODE; Text = "$(@($output | Where-Object { "$_" -match '\S' }) | Select-Object -First 1)".Trim() }
                        }
                        if ($answer.Code -eq 0) { $pdcSource = $answer.Text }
                        else { Write-Log INFO "w32tm ha fallado en el PDC ($pdc), código $($answer.Code): $($answer.Text)" }
                    }
                    catch {
                        Write-Log INFO "No se pudo consultar por WinRM la fuente horaria del PDC ($pdc): $($_.Exception.Message)"
                    }
                }
                Write-Log INFO "Fuente horaria del PDC ($pdc): '$pdcSource'."
                $localShort = $localFqdn.Split('.')[0]
                if (-not $pdcSource) {
                    Write-Status INFO "no se ha podido consultar la fuente horaria del PDC ($pdc) por WinRM (5985). Si el PDC aún toma la hora de este DC o de su propio reloj, $(if ($isRootDomain) { 'configura primero el NTP externo en él' } else { 'devuélvelo primero a la jerarquía del dominio' }) ($(Get-TimeFixText -HostName $pdc -External:$isRootDomain))." -Indent 4
                }
                elseif ($pdcSource -match 'Local CMOS Clock|Free-running System Clock|VM IC Time' -or ($pdcSource -split '[,\s.]')[0] -eq $localShort) {
                    Write-Status AVISO "el PDC ($pdc) aún no tiene una fuente horaria fiable (su fuente es '$pdcSource'). $(if ($isRootDomain) { 'Configura primero el NTP externo en él' } else { 'Devuélvelo primero a la jerarquía del dominio' }) ($(Get-TimeFixText -HostName $pdc -External:$isRootDomain)) y después restablece este DC."
                    Write-Status INFO "Si lo restableces antes, este DC puede quedarse sin una fuente fiable y dejar de anunciarse como servidor de hora (dcdiag Advertising fallaría, y la opción 2 pediría confirmación) hasta que el PDC tenga una fuente fiable." -Indent 4
                }
            }
            else {
                Write-Status AVISO "el emulador PDC ($pdc) no responde: si restableces la jerarquía ahora, este DC se quedará sin una fuente de la que tomar la hora."
            }
            if ($config.FromPolicy -and $syncType -ne 'NT5DS') { Write-Status INFO $policyAdvice -Indent 4 }
            elseif (Read-YesNo "¿Restablecer la sincronización por jerarquía del dominio (recomendado)?") {
                Write-Log ACCION "Ejecutando: w32tm /config /syncfromflags:domhier /reliable:no /update"
                & w32tm /config /syncfromflags:domhier /reliable:no /update | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Write-Log ACCION "Ejecutando: w32tm /resync /rediscover"
                    & w32tm /resync /rediscover | Out-Null
                    $newSource = Wait-TimeSource -Condition { param($s) $s -and $s -notmatch 'Local CMOS Clock|Free-running System Clock|VM IC Time' }
                    Write-Log INFO "Fuente horaria tras restablecer la jerarquía: '$newSource'."
                    Add-SessionChange "Hora: este DC vuelve a sincronizar por la jerarquía del dominio (fuente después del cambio: '$newSource')."
                    # El desfase medido antes del cambio ya no vale
                    if ($pdcUp) { $ntp = Get-NtpOffset -Computer $pdc }
                    if ($newSource -and $newSource -notmatch 'Local CMOS Clock|Free-running System Clock|VM IC Time') {
                        Write-Status OK "configuración aplicada: ahora toma la hora de '$newSource'."
                    }
                    else {
                        Write-Status AVISO "configuración aplicada, pero sigue sin un DC del que tomar la hora (fuente: '$newSource')."
                        Write-Status INFO "Suele pasar cuando el PDC ($pdc) tampoco tiene una fuente fiable, por ejemplo justo después de traspasar el rol PDC: $(if ($isRootDomain) { 'configura el NTP externo en el PDC' } else { 'devuelve el PDC a la jerarquía del dominio' }) ($(Get-TimeFixText -HostName $pdc -External:$isRootDomain)) y repite esta opción." -Indent 4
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

        if (-not $pdcUp) {
            Write-Status INFO "No se mide el desfase: el PDC ($pdc) no responde."
        }
        else { Write-TimeOffset -Ntp $ntp -Target "el PDC ($pdc)" }
        # El NTP externo es cosa del PDC del dominio raíz; el de un dominio secundario sigue la jerarquía
        if ($isRootDomain) { Write-Status INFO "El NTP externo solo se configura en el emulador PDC ($pdc)." }
        else { Write-Status INFO "El NTP externo solo se configura en el emulador PDC del dominio raíz del bosque ($($forest.RootDomain))." }
        return
    }

    # --- Este DC es el emulador PDC ----------------------------------------
    Write-Host ""
    if (-not $isRootDomain) {
        $sourceHost = ($source -split '[,\s]')[0]
        # El PDC del dominio raíz solo se nombra si se puede preguntar a un DC del raíz que responda: con el localizador
        # (-Server <dominio raíz>) y el DNS del raíz inaccesible, la consulta espera unos 40 s
        $sourceIsParentDc = $syncType -eq 'NT5DS' -and (Test-DCOfDomain -HostName $sourceHost -DomainName $parentDomain)
        $sourceState = if ($sourceIsParentDc) { Get-DCReachability -ComputerName $sourceHost }
        $rootPdc = $null
        if ($sourceState -eq 'Up' -and $parentDomain -eq $forest.RootDomain) {
            $rootPdc = try { (Get-ADDomain -Identity $forest.RootDomain -Server $sourceHost -ErrorAction Stop).PDCEmulator } catch { $null }
        }
        # w32tm sigue mostrando como fuente el DC del dominio superior aunque esté apagado; medir el desfase contra él
        # esperaría unos 30 s antes de fallar
        if ($sourceIsParentDc -and $sourceState -eq 'Down') {
            Write-Status AVISO "es el emulador PDC de un dominio secundario y toma la hora de un DC del dominio superior ('$sourceHost') por la jerarquía, pero ese DC no responde ($(Get-DCDownReason -ComputerName $sourceHost)): este DC mantiene la hora por su cuenta hasta que vuelva."
            Write-Status INFO "Para que busque otro DC del dominio superior: w32tm /resync /rediscover. Si ese DC no va a volver, retíralo del dominio superior." -Indent 4
        }
        elseif ($sourceIsParentDc) {
            $ntp = Get-NtpOffset -Computer $sourceHost
            if ($null -ne $ntp.Offset) {
                Write-Status OK "es el emulador PDC de un dominio secundario y toma la hora de un DC del dominio superior ('$source') por la jerarquía: es lo correcto."
                Write-TimeOffset -Ntp $ntp -Target $sourceHost
            }
            else {
                Write-Status AVISO "es el emulador PDC de un dominio secundario y su fuente es un DC del dominio superior ('$sourceHost'), que está encendido pero no da la hora ($($ntp.Reason)): este DC la mantiene por su cuenta."
                Write-Status INFO "Comprueba en $sourceHost que el servicio Hora de Windows (w32time) está en marcha y que se permite el puerto UDP 123. Para que busque otro DC: w32tm /resync /rediscover." -Indent 4
            }
        }
        else {
            Write-Status AVISO "es el emulador PDC de un dominio secundario: debe tomar la hora de un DC del dominio superior ($parentDomain) por la jerarquía, no de un NTP externo ni de su propio reloj (tipo '$syncType', fuente '$source')."
            if ($config.FromPolicy -and $syncType -ne 'NT5DS') { Write-Status INFO $policyAdvice -Indent 4 }
            elseif (Read-YesNo "¿Restablecer la sincronización por jerarquía del dominio (recomendado)?") {
                Write-Log ACCION "Ejecutando: w32tm /config /syncfromflags:domhier /reliable:no /update"
                & w32tm /config /syncfromflags:domhier /reliable:no /update | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Write-Log ACCION "Ejecutando: w32tm /resync /rediscover"
                    & w32tm /resync /rediscover | Out-Null
                    # Sin GetNewClosure: el bloque se evalúa dentro de Wait-TimeSource y ve $parentDomain y Test-DCOfDomain
                    $newSource = Wait-TimeSource -Condition { param($s) Test-DCOfDomain -HostName ($s -split '[,\s]')[0] -DomainName $parentDomain }
                    Write-Log INFO "Fuente horaria tras restablecer la jerarquía: '$newSource'."
                    Add-SessionChange "Hora: este DC vuelve a sincronizar por la jerarquía del dominio (fuente después del cambio: '$newSource')."
                    if (Test-DCOfDomain -HostName ($newSource -split '[,\s]')[0] -DomainName $parentDomain) {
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
    # AllSync usa los servidores manuales además de la jerarquía; en el PDC del dominio raíz solo quedan los manuales
    if ($syncType -ne 'NTP' -and $syncType -ne 'AllSync') {
        $origin = if ($source -match 'VM IC Time') {
            'toma la hora del host Hyper-V (VMICTimeProvider)'
        } elseif ($source -match 'Local CMOS Clock|Free-running System Clock') {
            'toma la hora de su propio reloj'
        } else {
            "toma la hora de '$source'"
        }
        Write-Status AVISO "el PDC no usa un servidor NTP externo (tipo '$syncType'): $origin y todo el dominio hereda cualquier desviación."
        if ($source -notmatch 'VM IC Time|Local CMOS Clock|Free-running System Clock') {
            Write-Status INFO "Que el PDC tome la hora de otro DC suele pasar justo después de traspasar el rol PDC: configura aquí el NTP externo y devuelve el PDC anterior a la jerarquía ($(Get-TimeFixText -HostName (($source -split '[,\s]')[0])))." -Indent 4
        }
    }
    elseif ([string]::IsNullOrWhiteSpace($ntpServers)) {
        Write-Status AVISO "el tipo es $syncType, pero no hay ningún servidor configurado en NtpServer."
    }
    else {
        $configured = @($ntpServers -split '\s+' | Where-Object { $_ } | ForEach-Object { $_ -replace ',0x[0-9a-fA-F]+$', '' } | Select-Object -Unique)
        $answered = 0
        foreach ($peer in $configured) {
            $ntp = Get-NtpOffset -Computer $peer
            if ($null -ne $ntp.Offset) {
                $answered++
                Write-TimeOffset -Ntp $ntp -Target $peer
                $circular = if ($peer -notlike '*.*' -or $peer -as [ipaddress] -or @(@($domain.DNSRoot) + @($forest.Domains) | Where-Object { $_ -and $peer -like "*.$_" }).Count -gt 0) { Get-CircularTimeReason -HostName $peer }
                if ($circular) { Write-Status AVISO "$peer es $($circular): se seguirían el uno al otro. Usa un NTP externo." -Indent 4 }
            }
            else { Write-Status AVISO "no se pudo contactar con $peer ($($ntp.Reason))." }
        }
        if ($answered -eq 0) { Write-Status INFO "Ningún servidor configurado contesta: revisa los nombres y que el firewall permita la salida UDP 123." -Indent 4 }
        # Que un servidor conteste no quiere decir que el DC lo esté usando
        $sourceHost = ($source -split '[,\s]')[0]
        if ($source -match 'VM IC Time|Local CMOS Clock|Free-running System Clock') {
            Write-Status AVISO "el PDC tiene servidores NTP configurados, pero no los está usando: su fuente actual es $(if ($source -match 'VM IC Time') { 'el host Hyper-V' } else { 'su propio reloj' }) ('$source')."
            Write-Status INFO "Para que los vuelva a buscar: w32tm /resync /rediscover. Si no cambia en unos minutos, revisa los eventos de Time-Service en el registro Sistema." -Indent 4
        }
        elseif ($configured -notcontains $sourceHost) {
            Write-Status AVISO "la fuente actual ('$source') no es ninguno de los servidores NTP configurados. Para que los vuelva a buscar: w32tm /resync /rediscover."
        }
    }

    Write-Host ""
    if ($config.FromPolicy) {
        Write-Status INFO $policyAdvice
        return
    }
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
        if ($peers.Count -eq 0) { Write-Status AVISO 'no has escrito ningún servidor.' -Indent 4 }
        if ($badPeers.Count -gt 0) {
            Write-Status AVISO "no es un nombre ni una dirección IP: $($badPeers -join ', '). Escribe solo nombres o direcciones, separados por espacios." -Indent 4
        }
    } while ($badPeers.Count -gt 0 -or $peers.Count -eq 0)
    Write-Log INFO "Servidores NTP elegidos: $($peers -join ', ')"

    Write-Host "  Comprobando conectividad NTP (UDP 123)..."
    $reachable = 0
    foreach ($peer in $peers) {
        $ntp = Get-NtpOffset -Computer $peer
        if ($null -eq $ntp.Offset) {
            Write-Status AVISO "$($peer): $($ntp.Reason)." -Indent 4
        }
        else {
            $reachable++
            Write-Status OK "$peer responde, desfase $($ntp.Text)." -Indent 4
            $circular = if ($peer -notlike '*.*' -or $peer -as [ipaddress] -or @(@($domain.DNSRoot) + @($forest.Domains) | Where-Object { $_ -and $peer -like "*.$_" }).Count -gt 0) { Get-CircularTimeReason -HostName $peer }
            if ($circular) { Write-Status AVISO "$peer es $($circular): se seguirían el uno al otro. Elige un NTP externo." -Indent 4 }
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
        DfsAccess     = 'https://learn.microsoft.com/troubleshoot/windows-server/networking/dfsn-access-failures'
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
        $computers = @(Get-ADComputer -Filter * -ErrorAction Stop -Properties TrustedForDelegation, PrimaryGroupID, LastLogonDate, whenCreated, userAccountControl)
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

    $privilegedFailures = New-Object System.Collections.Generic.List[string]
    $privilegedGroups = Get-PrivilegedGroupSet -Domain $domain -IsForestRoot $isForestRoot -Failures $privilegedFailures
    $otherForest = New-Object System.Collections.Generic.List[string]
    $privilegedDNs = Get-RecursiveUserDNs -GroupSids @($privilegedGroups.Values | ForEach-Object { $_.SID.Value }) -Failures $privilegedFailures -Unchecked $otherForest
    # En un dominio secundario, también los administradores del bosque, que están en grupos del dominio raíz
    $forestFailures = New-Object System.Collections.Generic.List[string]
    $forestAdminDNs = Get-ForestAdminDNs -Domain $domain -Forest $forest -Failures $forestFailures
    foreach ($dn in $forestAdminDNs) { [void]$privilegedDNs.Add($dn) }
    foreach ($failure in $forestFailures) { $privilegedFailures.Add($failure) }
    # Grupos protegidos por AdminSDHolder (para detectar adminCount huérfanos)
    $protectedSids = @("$sid-512", 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-552')
    if ($isForestRoot) { $protectedSids += @("$sid-518", "$sid-519") }
    # Key Admins y Enterprise Key Admins están protegidos desde Windows Server 2016; en dominios anteriores no existen
    # y se omiten, para que su ausencia no deje la comprobación como "no accesible"
    $protectedFailures = New-Object System.Collections.Generic.List[string]
    foreach ($keyAdminsSid in @("$sid-526") + @(if ($isForestRoot) { "$sid-527" })) {
        switch (Test-AdGroupExists -Sid $keyAdminsSid) {
            $true { $protectedSids += $keyAdminsSid }
            $false { Write-Log INFO "No se incluye entre los protegidos el grupo con SID ${keyAdminsSid}: no existe en este dominio (llega con Windows Server 2016)." }
            default { $protectedFailures.Add((Get-GroupLabel $keyAdminsSid)) }
        }
    }
    $protectedDNs = Get-RecursiveUserDNs -GroupSids $protectedSids -Failures $protectedFailures
    foreach ($dn in $forestAdminDNs) { [void]$protectedDNs.Add($dn) }
    foreach ($failure in $forestFailures) { $protectedFailures.Add($failure) }
    # Protected Users llega al pasar el rol PDC a un DC con Windows Server 2012 R2 o posterior; antes no existe. Que sus
    # miembros no se puedan delegar exige, además, el nivel funcional 2012 R2 (6)
    $protectedUsersFailures = New-Object System.Collections.Generic.List[string]
    $protectedUsersDNs = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $protectedUsersExists = Test-AdGroupExists -Sid "$sid-525"
    if ($null -eq $protectedUsersExists) { $protectedUsersFailures.Add('Protected Users') }
    elseif ($protectedUsersExists) { $protectedUsersDNs = Get-RecursiveUserDNs -GroupSids @("$sid-525") -Failures $protectedUsersFailures }
    $domainLevel = $null
    try { $domainLevel = [int](Get-ADObject -Identity $domain.DistinguishedName -Properties 'msDS-Behavior-Version' -ErrorAction Stop).'msDS-Behavior-Version' }
    catch { Write-Log AVISO "No se pudo leer el nivel funcional del dominio: $($_.Exception.Message)" }
    $protectedUsersEffective = $null -ne $domainLevel -and $domainLevel -ge 6

    $enabledUsers = @($users | Where-Object { $_.Enabled })
    $staleLimit = $now.AddDays(-90)

    # Una comprobación que falla por otro motivo que los grupos: tampoco puede desaparecer del recuento ni del CSV
    function Add-UnreadFinding {
        param($Categoria, $Comprobacion, [string]$Motivo, $Referencia)
        Write-Log AVISO "No se pudo comprobar '$Comprobacion': $Motivo"
        Add-Finding $Categoria 'AVISO' $Comprobacion "Información no accesible ($Motivo)" 'Revisar la causa y repetir la revisión.' `
            'Esta comprobación no se ha podido hacer: el resultado real es desconocido.' $Referencia
    }

    # ---------------- Cuentas y Kerberos ----------------
    # Con algún grupo privilegiado sin leer, lo encontrado vale; lo que no se puede dar es un OK
    $spnPriv = @($enabledUsers | Where-Object { $_.ServicePrincipalName.Count -gt 0 -and $privilegedDNs.Contains($_.DistinguishedName) -and $_.SamAccountName -ne 'krbtgt' })
    $partialText = if ($privilegedFailures.Count -gt 0) { " (lista incompleta: no se pudieron leer los grupos $($privilegedFailures -join ', '))" } else { '' }
    # Las de otros dominios no están entre las cuentas leídas: se dice, para que las comprobaciones no parezcan completas
    $foreignPrivileged = @(@(
        Get-ForeignPrivilegedText @($privilegedDNs | Where-Object { (Get-DomainOfDn $_) -ne $domain.DNSRoot })
        if ($otherForest.Count -gt 0) { "$(if ($otherForest.Count -eq 1) { '1 cuenta o grupo de otro bosque tiene privilegios en este dominio y aquí no se revisa' } else { "$($otherForest.Count) cuentas o grupos de otro bosque tienen privilegios en este dominio y aquí no se revisan" }): $(Join-SpanishList @($otherForest | Sort-Object) -Max 8). Comprueba en su dominio que deben tenerlos." }
    ) | Where-Object { $_ })
    if ($privilegedFailures.Count -gt 0 -and $spnPriv.Count -eq 0) {
        Add-UnavailableFinding 'Kerberos' 'Cuentas privilegiadas con SPN (Kerberoasting)' $privilegedFailures $refs.Kerberoast
    }
    else {
        Add-Finding 'Kerberos' $(if ($spnPriv) { 'FALLO' } else { 'OK' }) 'Cuentas privilegiadas con SPN (Kerberoasting)' `
            $(if ($spnPriv) { "$($spnPriv.Count) cuenta(s): $(Format-NameList $spnPriv.SamAccountName)$partialText" } else { 'Ninguna' }) `
            'Ninguna cuenta privilegiada con SPN. Ejecutar los servicios con gMSA o con cuentas sin privilegios.' `
            'Cualquier usuario del dominio puede pedir un ticket de servicio para un SPN y crackear offline la contraseña de la cuenta. Si es privilegiada, se compromete el dominio.' `
            $refs.Kerberoast
    }
    $spnUsers = @($enabledUsers | Where-Object { $_.ServicePrincipalName.Count -gt 0 -and -not $privilegedDNs.Contains($_.DistinguishedName) -and $_.SamAccountName -ne 'krbtgt' })
    Add-Finding 'Kerberos' $(if ($spnUsers) { 'AVISO' } else { 'OK' }) 'Cuentas de usuario con SPN' `
        $(if ($spnUsers) { "$($spnUsers.Count) cuenta(s): $(Format-NameList $spnUsers.SamAccountName)$(if ($partialText) { '; alguna puede ser privilegiada: no se han podido leer todos los grupos' })" } else { 'Ninguna' }) `
        'Usar gMSA para servicios. Si no es posible, contraseñas de 25+ caracteres y cifrado AES.' `
        'Kerberoasting: las contraseñas débiles de cuentas de servicio se pueden crackear offline sin generar bloqueos.' `
        $refs.Kerberoast

    $asrep = @($enabledUsers | Where-Object { $_.DoesNotRequirePreAuth })
    Add-Finding 'Kerberos' $(if ($asrep) { 'FALLO' } else { 'OK' }) 'Cuentas sin preautenticación Kerberos (AS-REP Roasting)' `
        $(if ($asrep) { "$($asrep.Count) cuenta(s): $(Format-NameList $asrep.SamAccountName)" } else { 'Ninguna' }) `
        "Desactivar 'No requerir preautenticación Kerberos' en todas las cuentas." `
        'Sin preautenticación, cualquiera puede pedir un AS-REP de la cuenta y crackear su contraseña offline, incluso sin credenciales del dominio.' `
        $refs.AsRep

    # Delegación en cualquier clase de cuenta (usuarios, equipos y gMSA). Los DCs (516) y los RODC (521) quedan fuera: Windows
    # les pone la delegación sin restricciones y la transición de protocolo, respectivamente.
    $delegation = @(); $delegationError = $null
    $actAttribute = 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    try {
        # Ese atributo llega con el esquema de Windows Server 2012 (56): pedirlo en uno anterior da error
        $schemaVersion = [int](Get-ADObject -Identity $rootDse.schemaNamingContext -Properties objectVersion -ErrorAction Stop).objectVersion
        $hasActAttribute = $schemaVersion -ge 56
        $delegationFilter = "(&(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216)(msDS-AllowedToDelegateTo=*)$(if ($hasActAttribute) { "($actAttribute=*)" })))"
        $delegationProperties = @('sAMAccountName', 'userAccountControl', 'primaryGroupID', 'msDS-AllowedToDelegateTo') + @(if ($hasActAttribute) { $actAttribute })
        $delegation = @(Get-ADObject -LDAPFilter $delegationFilter -Properties $delegationProperties -ErrorAction Stop)
    }
    catch { $delegationError = $_.Exception.Message }

    $unconstrainedComputers = @($computers | Where-Object { $_.Enabled -and $_.TrustedForDelegation -and $_.PrimaryGroupID -notin 516, 521 })
    $unconstrainedUsers = @($enabledUsers | Where-Object { $_.TrustedForDelegation })
    $unconstrainedOthers = @($delegation | Where-Object { "$($_.ObjectClass)" -like '*ManagedServiceAccount' -and ($_.userAccountControl -band 0x80000) })
    $unconstrained = @(@($unconstrainedComputers | ForEach-Object { $_.Name }) + @($unconstrainedUsers | ForEach-Object { $_.SamAccountName }) + @($unconstrainedOthers | ForEach-Object { "$($_.sAMAccountName)".TrimEnd('$') }) | Where-Object { $_ } | Sort-Object -Unique)
    # Sin la búsqueda, las cuentas de servicio administradas quedan sin mirar: no se puede decir que no haya ninguna
    if ($delegationError -and -not $unconstrained) { Add-UnreadFinding 'Kerberos' 'Delegación Kerberos sin restricciones (fuera de los DCs)' $delegationError $refs.Delegation }
    else {
        Add-Finding 'Kerberos' $(if ($unconstrained) { 'FALLO' } else { 'OK' }) 'Delegación Kerberos sin restricciones (fuera de los DCs)' `
            $(if ($unconstrained) { "$(@($unconstrained).Count) objeto(s): $(Format-NameList $unconstrained)" } else { 'Ninguno' }) `
            'Ningún equipo ni usuario (salvo los DCs) con delegación sin restricciones. Usar delegación restringida o basada en recursos.' `
            'Un servidor con delegación sin restricciones guarda el TGT de quien se conecta. Si se compromete (o se fuerza a un DC a autenticarse contra él, p. ej. vía Print Spooler), el atacante obtiene credenciales de administrador o del propio DC.' `
            $refs.Delegation
    }

    $constrainedCheck = 'Delegación restringida hacia los DCs o con cualquier protocolo'
    $resourceCheck = 'Delegación basada en recursos (quién puede suplantar usuarios ante cada equipo)'
    if ($delegationError) {
        Add-UnreadFinding 'Kerberos' $constrainedCheck $delegationError $refs.Delegation
        Add-UnreadFinding 'Kerberos' $resourceCheck $delegationError $refs.Delegation
    }
    else {
        $dcComputers = @($computers | Where-Object { $_.PrimaryGroupID -in 516, 521 })
        $dcNames = @($dcComputers | ForEach-Object { $_.Name; $_.DNSHostName } | Where-Object { $_ })
        $dcDns = @($dcComputers | ForEach-Object { $_.DistinguishedName })
        $toDcs = New-Object System.Collections.Generic.List[string]
        $anyProtocol = New-Object System.Collections.Generic.List[string]
        foreach ($item in @($delegation | Where-Object { $_.primaryGroupID -notin 516, 521 })) {
            $name = "$($item.sAMAccountName)"
            # SPN: servicio/equipo[:puerto][/nombre]
            $dcTargets = @($item.'msDS-AllowedToDelegateTo' | Where-Object { $_ -and (("$_" -split '/')[1] -replace ':\d+$', '') -in $dcNames })
            if ($dcTargets.Count -gt 0) { $toDcs.Add("$name ($($dcTargets[0])$(if ($dcTargets.Count -gt 1) { '...' }))") }
            elseif ($item.userAccountControl -band 0x1000000) { $anyProtocol.Add($name) }
        }
        $constrainedText = @(
            if ($toDcs.Count -gt 0) { "hacia un DC: $(Format-NameList $toDcs.ToArray())" }
            if ($anyProtocol.Count -gt 0) { "con cualquier protocolo: $(Format-NameList $anyProtocol.ToArray())" }
        ) -join ' | '
        Add-Finding 'Kerberos' $(if ($toDcs.Count -gt 0) { 'FALLO' } elseif ($constrainedText) { 'AVISO' } else { 'OK' }) $constrainedCheck `
            $(if ($constrainedText) { $constrainedText } else { 'Ninguna' }) `
            "Ninguna cuenta con delegación hacia los DCs. En las demás, 'Usar solo Kerberos' en lugar de 'Usar cualquier protocolo de autenticación', salvo que el servicio lo necesite." `
            'Quien controle una cuenta con delegación hacia un DC puede actuar en él como cualquier usuario. Con cualquier protocolo (transición de protocolo), además, no hace falta que el usuario se haya conectado antes.' `
            $refs.Delegation

        $resourceItems = @($delegation | Where-Object { $_.$actAttribute })
        $resourceText = @($resourceItems | ForEach-Object {
            $allowed = try { @($_.$actAttribute.Access | ForEach-Object { "$($_.IdentityReference)" } | Sort-Object -Unique) } catch { @() }
            "$($_.sAMAccountName)$(if ($allowed.Count -gt 0) { " (permite a $($allowed -join ', '))" })"
        })
        $resourceBad = @($resourceItems | Where-Object { $dcDns -contains $_.DistinguishedName -or "$($_.sAMAccountName)" -eq 'krbtgt' -or $privilegedDNs.Contains($_.DistinguishedName) })
        Add-Finding 'Kerberos' $(if ($resourceBad) { 'FALLO' } elseif ($resourceItems) { 'AVISO' } else { 'OK' }) $resourceCheck `
            $(if ($resourceItems) { "$(if ($resourceBad) { "sobre un DC o una cuenta privilegiada: $(Format-NameList @($resourceBad | ForEach-Object { "$($_.sAMAccountName)" })) | " })$($resourceItems.Count) objeto(s): $(Format-NameList $resourceText)" } else { 'Ninguna' }) `
            'Ninguna sobre los DCs ni sobre cuentas privilegiadas. En las demás, comprobar que la configuró un administrador para un servicio concreto y quitar las que no se reconozcan.' `
            'Quien controle la cuenta autorizada puede actuar en ese equipo como cualquier usuario. Configurarla es un paso habitual en los ataques, y basta con poder modificar el objeto.' `
            $refs.Delegation
    }

    # Estar en Protected Users solo impide la delegación con el nivel funcional 2012 R2 o superior
    $notDelegatedCheck = "Cuentas privilegiadas sin 'La cuenta es confidencial y no se puede delegar'"
    $privUnmarked = @($enabledUsers | Where-Object { $privilegedDNs.Contains($_.DistinguishedName) -and -not $_.AccountNotDelegated })
    $privNotSensitive = @($privUnmarked | Where-Object { -not ($protectedUsersEffective -and $protectedUsersDNs.Contains($_.DistinguishedName)) })
    if ($privUnmarked.Count -gt 0 -and $protectedUsersFailures.Count -gt 0) {
        Add-UnavailableFinding 'Kerberos' $notDelegatedCheck (@($privilegedFailures) + @($protectedUsersFailures)) $refs.NotDelegated
    }
    elseif ($privNotSensitive.Count -eq 0 -and $privilegedFailures.Count -gt 0) {
        Add-UnavailableFinding 'Kerberos' $notDelegatedCheck $privilegedFailures $refs.NotDelegated
    }
    else {
        Add-Finding 'Kerberos' $(if ($privNotSensitive) { 'AVISO' } else { 'OK' }) $notDelegatedCheck `
            $(if ($privNotSensitive) { "$($privNotSensitive.Count) cuenta(s): $(Format-NameList $privNotSensitive.SamAccountName)$partialText" } else { 'Todas marcadas o en Protected Users' }) `
            "Marcar 'La cuenta es confidencial y no se puede delegar' en todas las cuentas privilegiadas." `
            'Un servicio con delegación puede suplantar a la cuenta privilegiada ante cualquier otro servicio del dominio.' `
            $refs.NotDelegated
    }

    if ($protectedUsersFailures.Count -gt 0) {
        Add-UnavailableFinding 'Cuentas' "Uso del grupo 'Protected Users'" $protectedUsersFailures $refs.ProtectedUsrs
    }
    elseif (-not $protectedUsersExists) {
        Add-Finding 'Cuentas' 'AVISO' "Uso del grupo 'Protected Users'" 'El grupo no existe en este dominio' `
            'Se crea al pasar el rol de emulador PDC a un DC con Windows Server 2012 R2 o posterior. Después, añadir las cuentas de administración de personas (nunca cuentas de servicio ni de equipo).' `
            'Sin esta protección, las credenciales de los administradores pueden quedar en caché (NTLM, Digest, CredSSP) y robarse de la memoria de los equipos donde inician sesión.' `
            $refs.ProtectedUsrs
    }
    else {
        # Lo que importa son las cuentas de administración: con otros miembros, pero ninguna de ellas, no protege nada de eso
        $protectedUsersCount = $protectedUsersDNs.Count
        $protectedAdmins = @($protectedUsersDNs | Where-Object { $privilegedDNs.Contains($_) }).Count
        $protectedText = if ($protectedUsersCount -eq 0 -or $privilegedFailures.Count -gt 0) { '' } elseif ($protectedAdmins -eq 0) { ', ninguno con privilegios de administración del dominio' } else { ", $protectedAdmins con privilegios de administración del dominio" }
        Add-Finding 'Cuentas' $(if ($protectedUsersCount -eq 0 -or ($protectedAdmins -eq 0 -and $privilegedFailures.Count -eq 0)) { 'AVISO' } else { 'OK' }) "Uso del grupo 'Protected Users'" `
            "$protectedUsersCount miembro(s)$protectedText$(if ($null -ne $domainLevel -and $domainLevel -lt 6) { '; con el nivel funcional actual solo protege en los equipos: las restricciones del DC (NTLM, RC4, delegación) exigen el nivel Windows Server 2012 R2' })" `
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

    # Una cuenta de equipo creada a mano en la consola lleva ese indicador hasta que se une un equipo con ella. Si nunca se usa,
    # su contraseña puede estar vacía o ser el nombre del equipo. En las recientes es normal: aún no se habrá unido el equipo
    $unusedComputers = @($computers | Where-Object { "$($_.Name)" -notin 'AzureADKerberos', 'AZUREADSSOACC' -and $_.Enabled -and ($_.userAccountControl -band 0x20) -and -not $_.LastLogonDate })
    $oldUnused = @($unusedComputers | Where-Object { -not $_.whenCreated -or $_.whenCreated -lt $now.AddDays(-30) })
    Add-Finding 'Cuentas' $(if ($oldUnused) { 'AVISO' } else { 'OK' }) "Cuentas de equipo sin usar con 'Contraseña no requerida'" `
        $(if ($oldUnused) { "$($oldUnused.Count) creada(s) hace más de 30 días que nunca han entrado: $(Format-NameList $oldUnused.Name)" } elseif ($unusedComputers) { "Ninguna antigua; $($unusedComputers.Count) creada(s) en los últimos 30 días" } else { 'Ninguna' }) `
        'Borrar las que no se vayan a usar (Remove-ADComputer). Al unir un equipo con su cuenta, Windows le pone una contraseña propia y quita el indicador.' `
        'La contraseña puede estar vacía o ser el nombre del equipo en minúsculas: quien lo adivine tiene una cuenta válida en el dominio.' `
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

    # Una identidad que incluye a cualquiera en un grupo privilegiado: solo sale si la hay
    $openCheck = 'Grupos privilegiados que incluyen a cualquier usuario'
    try {
        $openMembers = @(foreach ($group in $privilegedGroups.Values) { Get-WindowsIdentityMembers -GroupDn $group.DistinguishedName | Where-Object { (Get-ForeignMemberKind $_) -eq 'Abierta' } | ForEach-Object { "$(Get-MemberLabel $_) ($($group.Name))" } })
        if ($openMembers.Count -gt 0) {
            Add-Finding 'Cuentas' 'FALLO' $openCheck (Format-NameList $openMembers) `
                'Quitar esas identidades de los grupos y dejar solo las cuentas que administran el dominio.' `
                'No son cuentas: incluyen a cualquier usuario o equipo, así que todos tienen los privilegios de ese grupo.' `
                $refs.AdminSD
        }
    }
    catch { Add-UnreadFinding 'Cuentas' $openCheck $_.Exception.Message $refs.AdminSD }

    $operatorMembers = @()
    $operatorOpen = $false
    $operatorFailures = New-Object System.Collections.Generic.List[string]
    foreach ($operatorSid in 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551') {
        try {
            $operatorGroup = Get-ADGroup -Identity $operatorSid -ErrorAction Stop
            $groupMembers = try { Get-ADGroupMember -Identity $operatorGroup -ErrorAction Stop }
                            catch {
                                Write-Log AVISO "Get-ADGroupMember ha fallado con el grupo '$($operatorGroup.Name)': $($_.Exception.Message). Se leen sus miembros por LDAP en este DC."
                                Get-GroupMembersLdap -Identity $operatorSid
                            }
            $identities = @(Get-WindowsIdentityMembers -GroupDn $operatorGroup.DistinguishedName)
            if (@($identities | Where-Object { (Get-ForeignMemberKind $_) -eq 'Abierta' }).Count -gt 0) { $operatorOpen = $true }
            # Sin -Recursive, Get-ADGroupMember sí las devuelve, con otro nombre: se quitan por su SID para no repetirlas
            $identitySids = @($identities | ForEach-Object { "$($_.Name)" })
            $operatorMembers += @(@($groupMembers | Where-Object { $_ -and $identitySids -notcontains "$($_.SID)" -and $identitySids -notcontains "$($_.Name)" }) + $identities | ForEach-Object { "$(Get-MemberLabel $_) ($($operatorGroup.Name))" })
        }
        catch {
            $groupLabel = Get-GroupLabel $operatorSid
            $operatorFailures.Add($groupLabel)
            Write-Log AVISO "No se pudieron leer los miembros del grupo '$groupLabel' ($operatorSid): $($_.Exception.Message)"
        }
    }
    # Lo encontrado en los demás grupos vale aunque falte alguno
    if ($operatorFailures.Count -gt 0 -and @($operatorMembers).Count -eq 0) {
        Add-UnavailableFinding 'Cuentas' 'Miembros de grupos de operadores (Cuentas, Servidores, Impresión, Copia)' $operatorFailures $refs.Operators
    }
    else {
        Add-Finding 'Cuentas' $(if ($operatorOpen) { 'FALLO' } elseif ($operatorMembers) { 'AVISO' } else { 'OK' }) 'Miembros de grupos de operadores (Cuentas, Servidores, Impresión, Copia)' `
            $(if ($operatorMembers) { "$(Format-NameList $operatorMembers)$(if ($operatorFailures.Count -gt 0) { " (lista incompleta: no se pudieron leer los grupos $($operatorFailures -join ', '))" })" } else { 'Vacíos' }) `
            'Dejar estos grupos vacíos y delegar solo los permisos concretos necesarios.' `
            'Sus miembros pueden iniciar sesión en los DCs, cargar controladores o leer la base de datos de AD desde una copia: es una vía conocida para escalar a administrador del dominio.' `
            $refs.Operators
    }

    $krbtgt = $users | Where-Object { $_.SID.Value -eq "$sid-502" }
    if ($krbtgt -and $krbtgt.PasswordLastSet) {
        $krbtgtAge = [int]($now - $krbtgt.PasswordLastSet).TotalDays
        Add-Finding 'Cuentas' $(if ($krbtgtAge -gt 180) { 'AVISO' } else { 'OK' }) 'Antigüedad de la contraseña de krbtgt' `
            "$krbtgtAge días (último cambio: $($krbtgt.PasswordLastSet.ToString('dd/MM/yyyy HH:mm')))" `
            'Cambiarla al menos cada 180 días, dos veces seguidas con al menos 10 horas entre cambios.' `
            'Con el hash de krbtgt se pueden forjar tickets Kerberos válidos para cualquier cuenta (Golden Ticket) mientras no se cambie.' `
            $refs.Krbtgt
    }
    else { Add-UnreadFinding 'Cuentas' 'Antigüedad de la contraseña de krbtgt' 'no se pudo leer la cuenta krbtgt o la fecha de su contraseña' $refs.Krbtgt }

    # Claves AES: sin ellas, un DC 2025 o en el modo de cumplimiento de KB5073381 puede rechazar el inicio de sesión
    $aesRisk = 'Un DC Windows Server 2025, o uno en el modo de cumplimiento de KB5073381, puede rechazar RC4: sin claves AES, la cuenta no podría iniciar sesión en él aunque la contraseña sea correcta (un 2016 actualizado aún la acepta). Un Windows Server 2025 nuevo siempre llega actualizado.'
    try {
        $aes = Get-AesKeyReport -Users $enabledUsers -PrivilegedDNs $(if ($privilegedFailures.Count -eq 0) { $privilegedDNs })
        # Sin la fecha del primer DC 2008 no se puede valorar ninguna cuenta: que no parezca un OK
        if (-not $aes.Baseline.Known) { throw 'no se pudo leer cuándo llegó al dominio el primer DC Windows Server 2008 o posterior' }
        $krbtgtAesState = switch ($aes.Krbtgt.State) { 'Yes' { 'OK' } 'No' { 'FALLO' } default { 'AVISO' } }
        $krbtgtAesText = switch ($aes.Krbtgt.State) {
            'Yes' { if ($aes.Krbtgt.Source -eq 'KDC') { 'Tiene claves AES (comprobado en el registro del KDC de este DC)' } else { "Tiene claves AES (deducido de las fechas: el registro del KDC de este DC no lo confirma; $(Get-KdcEvidenceSinceText $aes.Evidence))" } }
            'No' { "$(if ($aes.Krbtgt.NeedsLevel) { 'El KDC de este dominio no usa claves AES' } else { 'Sin claves AES' }): $($aes.Krbtgt.Reason)" }
            'Doubt' { "No se puede asegurar que tenga claves AES: $($aes.Krbtgt.Reason)" }
            default { "Sin comprobar: $($aes.Krbtgt.Reason)" }
        }
        $krbtgtAesFix = 'Restablecer su contraseña una vez en un DC con Windows Server 2008 o posterior y esperar a que replique; no repetirlo antes de 10 horas (procedimiento en el enlace).'
        if ($aes.Krbtgt.NeedsLevel) { $krbtgtAesFix = "Subir antes el nivel funcional del dominio a Windows Server 2008 o superior (no se puede volver al de 2003: comprobar antes que la replicación funciona). Con el nivel actual el KDC no usa claves AES, y al subirlo desde 2003 Windows restablece krbtgt sola. Si después sigue saliendo: restablecer$($krbtgtAesFix.Substring(11))" }
        Add-Finding 'Kerberos' $krbtgtAesState 'Claves AES de krbtgt (login en DCs actualizados y Windows Server 2025)' $krbtgtAesText `
            $krbtgtAesFix `
            'krbtgt cifra los tickets de inicio de sesión de todo el dominio: sin claves AES, un DC con Windows Server 2025 no puede emitirlos y falla el inicio de sesión de todas las cuentas.' `
            $script:AesKrbtgtManualUrl
        # Dudosas: no se puede saber si tienen claves AES (contraseña cambiada en un DC ya retirado o actualizado después).
        # Con cuentas sin comprobar o grupos sin leer no se puede dar por bueno el resto
        $privilegedAesText = @(
            if ($aes.Privileged.Count -gt 0) { "sin claves: $(Format-AesAccountList $aes.Privileged)" }
            if ($aes.PrivilegedDoubt.Count -gt 0) { "dudosas: $(Format-AesAccountList $aes.PrivilegedDoubt)" }
            if ($aes.PrivilegedUnknown.Count -gt 0) { "sin comprobar: $(Format-AesAccountList $aes.PrivilegedUnknown)" }
            if ($aes.PrivilegedFailures.Count -gt 0) { "grupos sin leer: $($aes.PrivilegedFailures -join ', ')" }
        ) -join ' | '
        $privilegedAesState = if ($aes.Privileged.Count -gt 0) { 'FALLO' } elseif ($privilegedAesText) { 'AVISO' } else { 'OK' }
        Add-Finding 'Kerberos' $privilegedAesState 'Cuentas privilegiadas sin claves AES o dudosas (login en DCs actualizados)' `
            $(if ($privilegedAesText) { $privilegedAesText } else { 'Ninguna' }) `
            'Cambiar su contraseña en un DC con Windows Server 2008 o posterior; ante la duda, también. Basta con volver a poner la misma: para la cuenta que ejecuta el script, opción 100 del menú. Quién usa todavía RC4: opción 10.' `
            $aesRisk $script:AesRc4Url
        $othersAesText = @(
            if ($aes.Others.Count -gt 0) { "sin claves ($($aes.Others.Count)): $(Format-AesAccountList $aes.Others)" }
            if ($aes.OthersDoubt.Count -gt 0) { "dudosas ($($aes.OthersDoubt.Count))$(if (-not $aes.OriginChecked) { ', sin revisar en qué DC se cambiaron por ser demasiadas' }): $(Format-AesAccountList $aes.OthersDoubt)" }
            if ($aes.OthersUnknown.Count -gt 0) { "sin comprobar ($($aes.OthersUnknown.Count)), tienen que cambiar la contraseña y no se sabe de cuándo es: $(Format-AesAccountList $aes.OthersUnknown)" }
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
            "$adminAge días (cuenta $(if ($builtinAdmin.Enabled) { 'habilitada' } else { 'deshabilitada' }))" `
            'Cambiarla al menos cada 180 días y usar cuentas nominativas para la administración diaria.' `
            'Es el objetivo más atacado: siempre existe, no se bloquea por intentos fallidos y suele tener una contraseña antigua.' `
            $refs.BuiltinAdmin
    }
    else { Add-UnreadFinding 'Cuentas' 'Contraseña del Administrador integrado' 'no se ha podido leer la cuenta o no tiene fecha de contraseña: puede tener marcado que la cambie en el próximo inicio de sesión' $refs.BuiltinAdmin }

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

    # No inician sesión nunca, y es normal: un RODC preparado, hasta que se le une un servidor, y AzureADKerberos, el objeto de
    # Microsoft Entra (borrarlo deja a los usuarios sin el inicio de sesión sin contraseña)
    $unoccupied = Get-UnoccupiedRodcDns
    # AZUREADSSOACC: la cuenta del inicio de sesión único de Microsoft Entra; ningún equipo entra con ella y no se debe borrar
    $staleComputers = @($computers | Where-Object { "$($_.Name)" -notin 'AzureADKerberos', 'AZUREADSSOACC' -and -not $unoccupied.Contains("$($_.DistinguishedName)") -and $_.Enabled -and $_.whenCreated -lt $staleLimit -and ($null -eq $_.LastLogonDate -or $_.LastLogonDate -lt $staleLimit) })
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
    # Sin -Identity devuelve la directiva del dominio de quien ha iniciado sesión, que puede no ser el de este DC
    $localServer = Get-LocalDcServer
    $policyParams = @{ Identity = $domain.DNSRoot; ErrorAction = 'Stop' }
    if ($localServer) { $policyParams.Server = $localServer }
    try {
        $policy = Get-ADDefaultDomainPasswordPolicy @policyParams
        Add-Finding 'Directivas del dominio' $(if ($policy.MinPasswordLength -eq 0) { 'FALLO' } elseif ($policy.MinPasswordLength -lt 14) { 'AVISO' } else { 'OK' }) 'Longitud mínima de contraseña' `
            $(if ($policy.MinPasswordLength -eq 0) { "0 ($(if ($policy.ComplexityEnabled) { 'sin mínimo' } else { 'se admiten contraseñas vacías' }))" } else { "$($policy.MinPasswordLength) caracteres" }) '14 caracteres o más.' `
            'Las contraseñas cortas caen rápido en ataques de diccionario y fuerza bruta.' $refs.PwdPolicy
        Add-Finding 'Directivas del dominio' $(if (-not $policy.ComplexityEnabled) { 'FALLO' } else { 'OK' }) 'Complejidad de contraseña' `
            $(if ($policy.ComplexityEnabled) { 'Habilitada' } else { 'Deshabilitada' }) 'Habilitada.' `
            'Permite contraseñas triviales.' $refs.PwdPolicy
        # Duración 0: bloqueada hasta que la desbloquee un administrador
        $lockMinutes = if ($policy.LockoutDuration -le [timespan]::Zero) { 0 } else { [int]$policy.LockoutDuration.TotalMinutes }
        $lockWeak = $policy.LockoutThreshold -gt 10 -or ($lockMinutes -gt 0 -and $lockMinutes -lt 15)
        Add-Finding 'Directivas del dominio' $(if ($policy.LockoutThreshold -eq 0) { 'FALLO' } elseif ($lockWeak) { 'AVISO' } else { 'OK' }) 'Umbral de bloqueo de cuenta' `
            $(if ($policy.LockoutThreshold -eq 0) { '0 (las cuentas nunca se bloquean)' } else { "$($policy.LockoutThreshold) intentos, bloqueo $(if ($lockMinutes -eq 0) { 'hasta que lo quite un administrador' } else { "de $lockMinutes minutos" })" }) `
            'Entre 5 y 10 intentos (la línea base de Microsoft usa 10), con duración de bloqueo de 15 minutos o más.' `
            'Sin bloqueo, o con uno muy laxo, se pueden probar contraseñas contra cualquier cuenta casi sin límite (fuerza bruta, password spraying).' $refs.Lockout
        Add-Finding 'Directivas del dominio' $(if ($policy.ReversibleEncryptionEnabled) { 'FALLO' } else { 'OK' }) 'Cifrado reversible en la directiva del dominio' `
            $(if ($policy.ReversibleEncryptionEnabled) { 'Habilitado' } else { 'Deshabilitado' }) 'Deshabilitado.' `
            'Todas las contraseñas nuevas se guardan de forma recuperable en texto claro.' $refs.UnsecureAttr
    }
    catch { Add-UnreadFinding 'Directivas del dominio' 'Directiva de contraseñas y bloqueo del dominio' $_.Exception.Message $refs.PwdPolicy }

    # Directivas específicas (PSO): mandan sobre la del dominio en las cuentas a las que se aplican
    $psoCheck = 'Directivas de contraseña específicas (PSO)'
    try {
        $psos = @(Get-ADObject -SearchBase "CN=Password Settings Container,CN=System,$($domain.DistinguishedName)" -LDAPFilter '(objectClass=msDS-PasswordSettings)' -Properties 'msDS-MinimumPasswordLength',
            'msDS-PasswordComplexityEnabled', 'msDS-LockoutThreshold', 'msDS-PasswordReversibleEncryptionEnabled', 'msDS-PSOAppliesTo' -ErrorAction Stop | Where-Object { @($_.'msDS-PSOAppliesTo').Count -gt 0 })
        $psoSerious = $false
        $weakPsos = @(foreach ($pso in $psos) {
            $weak = @(
                if ([int]$pso.'msDS-MinimumPasswordLength' -lt 14) { "longitud $($pso.'msDS-MinimumPasswordLength')" }
                if ($pso.'msDS-PasswordComplexityEnabled' -eq $false) { $psoSerious = $true; 'sin complejidad' }
                if ([int]$pso.'msDS-LockoutThreshold' -eq 0) { $psoSerious = $true; 'sin bloqueo' } elseif ([int]$pso.'msDS-LockoutThreshold' -gt 10) { "bloqueo a los $($pso.'msDS-LockoutThreshold') intentos" }
                if ($pso.'msDS-PasswordReversibleEncryptionEnabled') { $psoSerious = $true; 'cifrado reversible' }
            )
            if ($weak.Count -gt 0) { "$($pso.Name) ($($weak -join ', '))" }
        })
        # Solo Domain Admins puede verlas: a otra cuenta la búsqueda le sale vacía, sin error
        if ($psos.Count -eq 0 -and -not (Get-RunContext).CanManageDomain) {
            Add-UnreadFinding 'Directivas del dominio' $psoCheck 'hace falta pertenecer a Domain Admins para verlas' $refs.PwdPolicy
        }
        else {
            Add-Finding 'Directivas del dominio' $(if ($psoSerious) { 'FALLO' } elseif ($weakPsos.Count -gt 0) { 'AVISO' } else { 'OK' }) $psoCheck `
                $(if ($weakPsos.Count -gt 0) { "$($weakPsos.Count) de $($psos.Count) por debajo de lo recomendado: $(Format-NameList $weakPsos)" } elseif ($psos.Count -gt 0) { "$($psos.Count), todas dentro de lo recomendado" } else { 'Ninguna: se aplica la directiva del dominio a todas las cuentas' }) `
                'Las mismas condiciones que la directiva del dominio, o más estrictas.' `
                'Las cuentas a las que se aplica una PSO no siguen la directiva del dominio: pueden tener contraseñas más débiles aunque esta sea correcta.' $refs.PwdPolicy
        }
    }
    catch {
        # El contenedor llega con el esquema de Windows Server 2008
        if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') { Write-Log INFO 'Sin contenedor de directivas de contraseña específicas (esquema anterior a Windows Server 2008).' }
        else { Add-UnreadFinding 'Directivas del dominio' $psoCheck $_.Exception.Message $refs.PwdPolicy }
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
    catch { Add-UnreadFinding 'Directivas del dominio' 'Grupo de compatibilidad con versiones anteriores a Windows 2000' $_.Exception.Message $refs.PreWin2000 }

    try {
        $dsService = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$($rootDse.configurationNamingContext)" -Properties dSHeuristics -ErrorAction Stop
        $heuristics = [string]$dsService.dSHeuristics
        $anonLdap = $heuristics.Length -ge 7 -and $heuristics[6] -eq '2'
        Add-Finding 'Directivas del dominio' $(if ($anonLdap) { 'FALLO' } else { 'OK' }) 'Operaciones LDAP anónimas (dSHeuristics)' `
            $(if ($anonLdap) { "Permitidas (dSHeuristics = $heuristics)" } else { 'Deshabilitadas' }) `
            'Deshabilitadas (7.º carácter de dSHeuristics distinto de 2).' `
            'Cualquiera en la red puede consultar el directorio sin autenticarse.' $refs.AnonLdap
    }
    catch { Add-UnreadFinding 'Directivas del dominio' 'Operaciones LDAP anónimas (dSHeuristics)' $_.Exception.Message $refs.AnonLdap }

    $gppCheck = 'Contraseñas en Preferencias de directiva de grupo (cpassword en SYSVOL)'
    $gppRisk = 'La clave de cifrado de cpassword es pública: cualquier usuario del dominio puede leer SYSVOL y descifrarlas.'
    $policiesPath = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies"
    if (-not (Test-Path -LiteralPath $policiesPath -ErrorAction SilentlyContinue)) {
        # La ruta del dominio puede fallar en un DC con su SYSVOL en orden (23/12, 2025 del laboratorio): se lee el suyo, en el disco
        Write-Log AVISO "No se pudo abrir ${policiesPath}: cpassword se busca en el SYSVOL de este DC."
        $localSysvol = "$((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SysVol' -ErrorAction SilentlyContinue).SysVol)"
        $localPolicies = if ($localSysvol) { "$($localSysvol.TrimEnd('\'))\$($domain.DNSRoot)\Policies" }
        if ($localPolicies -and (Test-Path -LiteralPath $localPolicies -ErrorAction SilentlyContinue)) {
            Add-Finding 'Directivas del dominio' 'AVISO' 'Acceso a SYSVOL por el nombre del dominio' "\\$($domain.DNSRoot)\SYSVOL no se puede abrir desde este DC (el suyo, en el disco, sí)" `
                'Repetir en unos minutos. Si sigue igual, revisar el DNS de este DC y que el servicio Espacio de nombres DFS (Dfs) esté en marcha en todos.' `
                'Las GPO se leen por esa ruta: mientras no se abra, este DC no aplica sus cambios.' $refs.DfsAccess
            $policiesPath = $localPolicies
        }
    }
    if (Test-Path -LiteralPath $policiesPath -ErrorAction SilentlyContinue) {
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
            "$(if ($recycleEnabled) { 'Habilitada' } else { 'Deshabilitada' })$recycleNote" "Habilitada (opción 3 del menú$(if (-not $recycleEnabled -and [int]$forest.ForestMode -lt 4) { '; necesita antes el nivel funcional del bosque Windows Server 2008 R2 o superior' }))." `
            'Sin ella, recuperar un objeto borrado por error o por un atacante exige una restauración autoritativa desde copia.' $refs.RecycleBin
    }
    catch { Add-UnreadFinding 'Directivas del dominio' 'Papelera de reciclaje de AD' $_.Exception.Message $refs.RecycleBin }

    # ---------------- Configuración de este DC ----------------
    # Por CIM: el tipo de inicio de Get-Service no existe con un .NET Framework anterior al 4.6.1 (2012 R2 sin actualizar)
    try {
        $spooler = Get-CimInstance -ClassName Win32_Service -Filter "Name='Spooler'" -ErrorAction Stop
        $spoolerState = if (-not $spooler) { 'OK' } elseif ($spooler.State -eq 'Running') { 'FALLO' } elseif ($spooler.StartMode -ne 'Disabled') { 'AVISO' } else { 'OK' }
        $spoolerText = if (-not $spooler) { 'No instalado' } else {
            "$(if ($spooler.State -eq 'Running') { 'En marcha' } else { 'Detenido' }), inicio $(switch ("$($spooler.StartMode)") { 'Auto' { 'automático' } 'Manual' { 'manual' } 'Disabled' { 'deshabilitado' } default { $_ } })"
        }
        Add-Finding 'Configuración de este DC' $spoolerState 'Servicio de cola de impresión (Print Spooler)' $spoolerText `
            'Detenido y deshabilitado en los DCs (por GPO).' `
            'Cualquier usuario autenticado puede forzar al DC a autenticarse contra otro equipo (PrinterBug) y exponer la credencial de la cuenta del DC; además ha tenido vulnerabilidades críticas como PrintNightmare.' $refs.Spooler
    }
    catch { Add-UnreadFinding 'Configuración de este DC' 'Servicio de cola de impresión (Print Spooler)' $_.Exception.Message $refs.Spooler }

    try {
        $smbConfig = Get-SmbServerConfiguration -ErrorAction Stop
        Add-Finding 'Configuración de este DC' $(if ($smbConfig.EnableSMB1Protocol) { 'FALLO' } else { 'OK' }) 'Protocolo SMBv1' `
            $(if ($smbConfig.EnableSMB1Protocol) { 'Habilitado' } else { 'Deshabilitado' }) 'Deshabilitado. Antes, comprobar quién lo usa (opción 10 del menú).' `
            'Protocolo obsoleto con vulnerabilidades graves explotadas de forma masiva (p. ej. EternalBlue/WannaCry).' $refs.Smb1
        Add-Finding 'Configuración de este DC' $(if ($smbConfig.RequireSecuritySignature) { 'OK' } else { 'FALLO' }) 'Firma SMB obligatoria en el servidor' `
            $(if ($smbConfig.RequireSecuritySignature) { 'Requerida' } else { 'No requerida' }) 'Requerida.' `
            'Sin firma, el tráfico SMB hacia el DC (SYSVOL, NETLOGON) puede manipularse o retransmitirse (NTLM relay).' $refs.SmbSigning
    }
    catch { Add-UnreadFinding 'Configuración de este DC' 'SMBv1 y firma SMB' $_.Exception.Message $refs.Smb1 }

    $ntdsParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    $ldapState = Get-LdapSecurityState -Integrity (Get-RegistryValueOrNull -Path $ntdsParams -Name 'LDAPServerIntegrity') `
        -Enforce (Get-RegistryValueOrNull -Path $ntdsParams -Name 'LDAPServerEnforceIntegrity') `
        -ChannelBinding (Get-RegistryValueOrNull -Path $ntdsParams -Name 'LdapEnforceChannelBinding') -Build ([Environment]::OSVersion.Version.Build)
    Add-Finding 'Configuración de este DC' $(if ($ldapState.SigningRequired) { 'OK' } else { 'AVISO' }) 'Firma LDAP obligatoria' $ldapState.SigningText `
        "Requerida (2), por GPO 'Controlador de dominio: requisitos de firma de servidor LDAP'. Antes, comprobar qué clientes hacen conexiones sin firma (opción 10 del menú)." `
        'Las conexiones LDAP sin firmar pueden interceptarse y modificarse (man-in-the-middle) o usarse en ataques de relay.' $refs.LdapSigning

    Add-Finding 'Configuración de este DC' $(if ($ldapState.ChannelBinding -eq 2) { 'OK' } else { 'AVISO' }) 'Enlace de canal LDAP (channel binding)' $ldapState.ChannelText `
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
        '5: enviar solo NTLMv2 y rechazar LM y NTLM. Antes, comprobar quién usa NTLMv1 (opción 10 del menú).' `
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
    foreach ($note in $foreignPrivileged) { Write-Status INFO $note; Write-Host '' }
    Write-Host "=== Resumen: $fails fallo(s), $warns aviso(s), $oks correcto(s) ===" -ForegroundColor Cyan
    Write-Log INFO "Revisión de seguridad finalizada: $fails fallo(s), $warns aviso(s), $oks correcto(s)."
    Write-Host "No se ha modificado nada: corrige cada punto siguiendo su enlace de referencia." -ForegroundColor DarkGray
    foreach ($f in @($findings | Where-Object { $_.Estado -ne 'OK' } | Sort-Object { $_.Estado -ne 'FALLO' })) {
        Add-SessionLine -Key 'Seguridad' -Level $f.Estado -Text "$($f.Comprobacion): $($f.Actual)"
    }
    foreach ($note in $foreignPrivileged) { Add-SessionLine -Key 'Seguridad' -Level INFO -Text $note }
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

# Última copia o instantánea con VSS hecha en este DC: evento 1917 de su registro Directory Service, que no se replica.
# Date: la última ($null si no hay). Since: desde cuándo hay eventos en el registro ($null si no se pudo leer).
function Get-LocalVssBackup {
    $result = [PSCustomObject]@{ Date = $null; Since = $null; Error = $null }
    try {
        $oldest = Get-WinEvent -LogName 'Directory Service' -Oldest -MaxEvents 1 -ErrorAction Stop
        if ($oldest) { $result.Since = $oldest.TimeCreated }
        $last = Get-WinEvent -FilterHashtable @{ LogName = 'Directory Service'; Id = 1917 } -MaxEvents 1 -ErrorAction Stop
        if ($last) { $result.Date = $last.TimeCreated }
    }
    catch {
        # Sin eventos de ese tipo, Get-WinEvent da error: no es un fallo de lectura
        if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*') { $result.Error = $_.Exception.Message; Write-Log AVISO "No se pudo leer el registro Directory Service: $($_.Exception.Message)" }
    }
    return $result
}

# Nombre de cada DC del bosque según el identificador de su base de datos (invocationId), para saber quién escribió un dato
# cuando los metadatos no traen el nombre
function Get-InvocationIdNames {
    param([Parameter(Mandatory)][string]$ConfigNC)
    $names = @{}
    try {
        foreach ($dsa in @(Get-ADObject -SearchBase "CN=Sites,$ConfigNC" -LDAPFilter '(objectClass=nTDSDSA)' -Properties invocationId -ErrorAction Stop)) {
            $id = $dsa.invocationId
            if ($id -is [byte[]]) { $id = New-Object System.Guid -ArgumentList (, $id) }
            if ($id) { $names["$id"] = ($dsa.DistinguishedName -split '(?<!\\),')[1] -replace '^CN=', '' }
        }
    }
    catch { Write-Log INFO "No se pudieron leer los identificadores de los DCs: $($_.Exception.Message)" }
    return $names
}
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

    $tombstoneDays = Get-TombstoneLifetime
    if ($null -eq $tombstoneDays) { Write-Status AVISO "no se pudo leer la vida útil de los tombstones: no se puede decir si una copia antigua sigue siendo restaurable (lo normal son 180 días; en bosques muy antiguos, 60)." -Indent 0 }
    else {
        Write-Host "Vida útil de los tombstones: $tombstoneDays días (una copia más antigua no se puede restaurar)." -ForegroundColor DarkGray
        Write-Log INFO "Vida útil de los tombstones: $tombstoneDays días."
    }

    Write-Host "`nÚltima copia registrada por Active Directory (por partición)" -ForegroundColor DarkCyan
    Write-Host "  AD guarda una sola fecha por partición y la replica: es la de la última copia hecha en cualquier DC que la tenga." -ForegroundColor DarkGray
    $backupProblems = $false
    $localShort = $localFqdn.Split('.')[0]
    $idNames = Get-InvocationIdNames -ConfigNC $rootDse.configurationNamingContext
    # Copias recientes que no constan como hechas en este DC (nombre del DC, o '' si no se sabe)
    $otherOrigins = New-Object System.Collections.Generic.List[string]
    $localMade = $false
    # Por su NTDS Settings: en otro dominio del bosque puede haber un DC con el mismo nombre corto
    $localDsa = try { "$((Get-ADRootDSE -Server $localFqdn -ErrorAction Stop).dsServiceName)" } catch { '' }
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
        $dateText = $lastBackup.ToString('dd/MM/yyyy HH:mm')
        # Quién la hizo: 'CN=NTDS Settings,CN=<DC>,CN=Servers,...'. Puede venir vacío: entonces, por el identificador
        $origin = $null
        $identityParts = @("$($meta.LastOriginatingChangeDirectoryServerIdentity)" -split '(?<!\\),')
        if ($identityParts.Count -gt 1) { $origin = ($identityParts[1] -replace '^CN=', '') -replace '(\\0A|\n)(CNF|DEL):.*$', '' }
        elseif ($meta.LastOriginatingChangeDirectoryServerInvocationId) { $origin = $idNames["$($meta.LastOriginatingChangeDirectoryServerInvocationId)"] }
        # El objeto servidor lleva el nombre NetBIOS, cortado a 15 caracteres
        $isLocal = $origin -and ($origin -eq $localShort -or $origin -eq $env:COMPUTERNAME)
        if ($isLocal -and $localDsa -and $identityParts.Count -gt 3 -and "$($meta.LastOriginatingChangeDirectoryServerIdentity)" -ne $localDsa) {
            $isLocal = $false
            $origin = "$origin, del sitio $($identityParts[3] -replace '^CN=', '')"
        }
        $originText = if ($isLocal) { 'en este DC' } elseif ($origin) { "en $origin" } else { 'no consta en qué DC' }
        if ($null -ne $tombstoneDays -and $ageSpan.TotalDays -gt $tombstoneDays) {
            $backupProblems = $true
            Write-Status FALLO "${nc}: $dateText (hace $age, $originText; supera la vida útil de los tombstones, no es restaurable)."
        }
        elseif ($ageSpan.TotalDays -gt 7) {
            $backupProblems = $true
            Write-Status AVISO "${nc}: $dateText (hace $age, $originText)."
        }
        else {
            if ($isLocal) { $localMade = $true } else { $otherOrigins.Add("$origin") }
            Write-Status $(if ($isLocal) { 'OK' } else { 'INFO' }) "${nc}: $dateText (hace $age, $originText)."
        }
    }

    # La fecha replicada no dice si este DC tiene copia propia: eso lo cuenta su registro de eventos
    Write-Host "`nCopias hechas en este DC (registro de eventos Directory Service)" -ForegroundColor DarkCyan
    $own = Get-LocalVssBackup
    $ownRecent = $own.Date -and ((Get-Date) - $own.Date).TotalDays -le 7
    if (-not $ownRecent -and $localMade) {
        # El registro se puede haber borrado o llenado; el dato de AD, escrito por este DC, basta
        $ownRecent = $true
        Write-Status OK "el registro no la guarda, pero en AD consta que la última la hizo este DC (arriba)."
    }
    elseif ($own.Date) {
        Write-Status $(if ($ownRecent) { 'OK' } else { 'AVISO' }) "la última es del $($own.Date.ToString('dd/MM/yyyy HH:mm')) (hace $(Format-Age ((Get-Date) - $own.Date)))."
    }
    elseif ($own.Error) { Write-Status AVISO "no se pudo leer el registro: $($own.Error)" }
    else {
        $sinceText = if ($own.Since) { ", que guarda eventos desde el $($own.Since.ToString('dd/MM/yyyy'))" } else { '' }
        Write-Status AVISO "no consta ninguna copia en el registro de este DC$sinceText."
    }
    Write-Status INFO "Cuenta como copia cualquiera que use VSS, también un punto de control de producción de Hyper-V: confirma en el programa de copias que la copia existe y se puede restaurar."

    Write-Host ""
    $originNames = @($otherOrigins | Where-Object { $_ } | Sort-Object -Unique)
    $ownMissing = -not $ownRecent -and $otherOrigins.Count -gt 0
    if (-not $backupProblems -and $ownMissing) {
        $whereText = if ($originNames.Count -gt 0) { "se hizo en $(Join-SpanishList $originNames)" } else { 'no consta en qué DC se hizo' }
        Write-Status AVISO "el dominio tiene una copia de los últimos 7 días, pero $whereText y este DC no tiene constancia de una propia. Si ese DC se va a retirar, el dominio se quedaría sin copias: añade este al trabajo."
    }
    if ($backupProblems -or $ownMissing) {
        Write-Status AVISO "haz una copia de este DC con Veeam, con 'Application-aware processing' activado en el trabajo."
        Write-Host "    - El trabajo necesita credenciales de invitado con permisos de administrador del dominio (o PowerShell Direct en Hyper-V)"
        Write-Host "      para que Veeam use VSS dentro del DC."
        Write-Host "    - Sin Application-aware processing la copia no es coherente para AD y no queda registrada aquí. Si ya hay un trabajo"
        Write-Host "      de Veeam y esta comprobación no ve la copia, revisa esa opción y los avisos de VSS del trabajo."
        Write-Host "    - Programa la copia al menos una vez al día$(if ($null -ne $tombstoneDays) { ": una copia de más de $tombstoneDays días no se puede restaurar" })."
    }
    else {
        Write-Status OK "todas las particiones tienen una copia de los últimos 7 días, hecha en este DC."
        Add-SessionLine -Key 'Copia' -Level OK -Text 'Todas las particiones tienen una copia de los últimos 7 días, hecha en este DC.'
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

# Fases de la migración de SYSVOL de FRS a DFSR (dfsrmig). Las cuatro primeras son las estables; las demás, de paso.
$script:SysvolPhases = @{ 0 = 'Inicio'; 1 = 'Preparado'; 2 = 'Redirigido'; 3 = 'Eliminado'; 4 = 'Preparando'; 5 = 'Esperando la sincronización inicial'
                          6 = 'Redirigiendo'; 7 = 'Eliminando'; 8 = 'Volviendo a Preparado'; 9 = 'Volviendo a Inicio' }

# Fase en la que está este DC, leída en el registro de DFSR; $null si no la hay (no se ha migrado)
function Get-LocalSysvolPhase {
    $key = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\DFSR\Parameters\SysVols\Migrating SysVols' -ErrorAction SilentlyContinue
    foreach ($name in 'Local State', 'LocalState') { if ($key -and $null -ne $key.$name) { return [int]$key.$name } }
    return $null
}

# Cómo se replica SYSVOL en el dominio de este equipo (lo usan las opciones 1, 9 y 102). dfsrmig guarda la fase ordenada en
# msDFSR-Flags (16 por fase), que cambia nada más dar la orden; cada DC llega después, a su ritmo, y publica la suya en su
# DFSR-LocalSettings (21/12, laboratorio legado: el segundo DC tardó 13 min). Por eso se mira la de cada DC. Un dominio
# creado ya con DFSR puede no tener estos valores.
#  Method: 'FRS', 'DFSR', 'Migrando' o 'Desconocido'; Global: fase ordenada (0 a 3; $null si no hay); Pending: DCs que no
#  han llegado a ella (Name, Phase, Text); LocalUsesDfsr: qué sirve este DC ahora mismo ($null si no se sabe): DFSR desde
#  'Redirigido'; en 'Preparado' DFSR ya copia los archivos, pero el SYSVOL en uso sigue en FRS.
function Get-SysvolReplicationState {
    param([Parameter(Mandatory)][string]$DomainDn)
    $state = [PSCustomObject]@{ Method = 'Desconocido'; Global = $null; Pending = @(); LocalUsesDfsr = $null; Error = $null }
    $dcParam = Get-LocalDcParam
    $read = {
        param([string]$Dn, [string]$Property)
        $more = if ($Property) { @{ Properties = $Property } } else { @{} }
        try { Get-ADObject -Identity $Dn @more @dcParam -ErrorAction Stop }
        catch { if ($_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') { $state.Error = $_.Exception.Message } }
    }
    $settings = & $read "CN=DFSR-GlobalSettings,CN=System,$DomainDn" 'msDFSR-Flags'
    $frsSet = "CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,$DomainDn"
    $hasDfsr = [bool](& $read "CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,$DomainDn")
    $hasFrs = [bool](& $read $frsSet)
    if ($settings -and $null -ne $settings.'msDFSR-Flags') { $state.Global = [int][Math]::Floor([int]$settings.'msDFSR-Flags' / 16) }
    if (-not $state.Global) {
        if ($hasFrs) { $state.Method = 'FRS'; $state.LocalUsesDfsr = $false }
        elseif ($hasDfsr) { $state.Method = 'DFSR'; $state.LocalUsesDfsr = $true }
        return $state
    }
    # Fase de cada DC. Sin valor: 'Inicio' si todavía es miembro del conjunto de FRS; si no lo es, el DC se promovió cuando
    # el dominio ya usaba DFSR
    try {
        $frsMembers = @{}
        if ($hasFrs) {
            foreach ($member in @(Get-ADObject -SearchBase $frsSet -LDAPFilter '(objectClass=nTFRSMember)' -Properties frsComputerReference @dcParam -ErrorAction Stop)) { if ($member.frsComputerReference) { $frsMembers["$($member.frsComputerReference)"] = $true } }
        }
        $pending = New-Object System.Collections.Generic.List[psobject]
        $localPhase = $null
        # Sin un servidor detrás, no llegan nunca a ninguna fase: contarlos dejaría la migración parada para siempre
        $unoccupied = Get-UnoccupiedRodcDns
        foreach ($computer in @(Get-ADObject -SearchBase $DomainDn -LDAPFilter '(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)))' @dcParam -ErrorAction Stop)) {
            if ("$($computer.Name)" -eq 'AzureADKerberos' -or $unoccupied.Contains("$($computer.DistinguishedName)")) { continue }
            $own = & $read "CN=DFSR-LocalSettings,$($computer.DistinguishedName)" 'msDFSR-Flags'
            $phase = if ($own -and [int]$own.'msDFSR-Flags' -gt 0) { [int][Math]::Floor([int]$own.'msDFSR-Flags' / 16) }
                     elseif ($frsMembers.ContainsKey($computer.DistinguishedName)) { 0 } elseif ($state.Global -eq 3) { 3 } else { 0 }
            if ($computer.Name -eq $env:COMPUTERNAME) {
                # La de este DC, en su registro: el directorio puede ir unos minutos por detrás
                $registryPhase = Get-LocalSysvolPhase
                if ($null -ne $registryPhase) { $phase = $registryPhase }
                $localPhase = $phase
            }
            if ($phase -ne $state.Global) {
                $phaseText = if ($script:SysvolPhases.ContainsKey($phase)) { $script:SysvolPhases[$phase] } else { "fase $phase" }
                $pending.Add([PSCustomObject]@{ Name = $computer.Name; Phase = $phase; Text = $phaseText })
            }
        }
        $state.Pending = @($pending | Sort-Object Name)
    }
    catch {
        $state.Error = $_.Exception.Message
        Write-Log AVISO "Migración de SYSVOL: no se pudo leer la fase de cada DC: $($_.Exception.Message)"
    }
    $state.Method = if ($state.Global -eq 3 -and $state.Pending.Count -eq 0 -and -not $state.Error) { 'DFSR' } else { 'Migrando' }
    $state.LocalUsesDfsr = if ($state.Method -eq 'DFSR') { $true } elseif ($null -ne $localPhase) { $localPhase -in 2, 3, 7 } else { $null }
    return $state
}

# Texto corto del estado de SYSVOL, para la línea del dominio (opción 9) y el log
function Get-SysvolStateText {
    param([Parameter(Mandatory)]$State)
    switch ($State.Method) {
        'DFSR' { return 'DFSR' }
        'FRS' { return 'FRS (obsoleto)' }
        'Migrando' {
            $phase = $script:SysvolPhases[[int]$State.Global]
            if ($State.Error) { return "migrando de FRS a DFSR (fase ordenada: $phase; no se pudo leer la de cada DC)" }
            if ($State.Pending.Count -gt 0) { return "migrando de FRS a DFSR (fase ordenada: $phase; $(if ($State.Pending.Count -eq 1) { 'falta 1 DC' } else { "faltan $($State.Pending.Count) DC" }))" }
            return "migrando de FRS a DFSR (todos los DCs en $phase)"
        }
        default { return 'no determinado' }
    }
}

# Consejo para un SYSVOL que sigue con FRS. $ModernDcs: DCs con Windows Server 2019 o posterior, que no admiten FRS (solo
# pueden estar en un dominio así por una actualización in situ): al lanzar dfsrmig se quedan en la primera fase y dejan de
# compartir SYSVOL (documentado por Microsoft, KB4493934). $DomainLevel: dfsrmig necesita el nivel 2008; -1 si no se sabe.
$script:FrsInPlaceUrl = 'https://learn.microsoft.com/troubleshoot/windows-server/networking/sysvol-dfsr-migration-fails-after-in-place-upgrade'
function Get-FrsMigrationAdvice {
    param([string[]]$ModernDcs, [string[]]$OldDcs, [int]$DomainLevel = -1)
    $modern = @($ModernDcs | Where-Object { $_ })
    if ($modern.Count -gt 0) {
        return [PSCustomObject]@{ Level = 'FALLO'; Text = "SYSVOL se replica con FRS y $(Join-SpanishList $modern) (Windows Server 2019 o posterior) no lo admite$(if ($modern.Count -gt 1) { 'n' }). NO lances dfsrmig todavía: esos DCs dejarían de compartir SYSVOL y de atender a los equipos. Degrádalos antes, migra a DFSR con los demás (hace falta al menos un DC con Windows Server 2016 o anterior) y vuelve a promoverlos: $script:FrsInPlaceUrl." }
    }
    if ($DomainLevel -ge 0 -and $DomainLevel -lt 3) {
        return [PSCustomObject]@{ Level = 'AVISO'; Text = "SYSVOL se replica con FRS, que está obsoleto. Para migrar a DFSR (dfsrmig), el nivel funcional del dominio debe ser Windows Server 2008 o superior (ahora: $(Get-FunctionalLevelName $DomainLevel)): $(if (@($OldDcs | Where-Object { $_ }).Count -gt 0) { "retira antes $(Join-SpanishList @($OldDcs | Where-Object { $_ })) (anterior$(if (@($OldDcs | Where-Object { $_ }).Count -gt 1) { 'es' }) a 2008), sube el nivel y migra después" } else { 'súbelo antes y migra después' })." }
    }
    return [PSCustomObject]@{ Level = 'AVISO'; Text = 'SYSVOL se replica con FRS, que está obsoleto: migra a DFSR (dfsrmig) antes de retirar los DCs antiguos.' }
}

# Qué hacer con una migración de SYSVOL a medias: solo el paso siguiente, y solo cuando han llegado todos los DCs. El
# último (Eliminado) no se puede deshacer.
function Get-SysvolMigrationAdvice {
    param([Parameter(Mandatory)]$State)
    $phase = $script:SysvolPhases[[int]$State.Global]
    if ($State.Error) { return "La migración de SYSVOL de FRS a DFSR está a medias (fase ordenada: $phase) y no se pudo leer la fase de cada DC: compruébala con 'dfsrmig /getmigrationstate' y no des el paso siguiente hasta que hayan llegado todos." }
    if ($State.Pending.Count -gt 0) {
        $list = Join-SpanishList @($State.Pending | ForEach-Object { "$($_.Name) ($($_.Text))" })
        return "La migración de SYSVOL de FRS a DFSR está a medias: la fase ordenada es $phase y $(if ($State.Pending.Count -eq 1) { 'falta' } else { 'faltan' }) por llegar $list. Cada DC tarda lo que la replicación de AD y su consulta periódica (minutos, a veces más de una hora): espera y repite esta comprobación, y no des el paso siguiente hasta que lleguen todos. Si alguno no avanza, revisa en él el registro 'DFS Replication'."
    }
    switch ([int]$State.Global) {
        1 { return "La migración de SYSVOL de FRS a DFSR está a medias: todos los DCs están en Preparado, pero el SYSVOL en uso sigue siendo el de FRS. Paso siguiente: comprueba que SYSVOL_DFSR tiene los mismos archivos que SYSVOL y pasa a Redirigido (dfsrmig /setglobalstate 2). Se puede deshacer." }
        2 { return "La migración de SYSVOL de FRS a DFSR está a medias: todos los DCs están en Redirigido y ya usan DFSR. Falta el último paso, Eliminado (dfsrmig /setglobalstate 3), que NO se puede deshacer: antes, comprueba durante unos días que las GPO y NETLOGON funcionan y se replican en todos los DCs." }
        default { return "La migración de SYSVOL de FRS a DFSR está a medias (fase ordenada: $phase): compruébala con 'dfsrmig /getmigrationstate'." }
    }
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
        $serverObject = try { Get-ADObject -Identity $serverDn -Properties dNSHostName, serverReference -ErrorAction Stop } catch { $null }
        $hostName = if ($serverObject) { $serverObject.dNSHostName }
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
            # Sin serverReference, su cuenta de equipo ya no existe: resto de una limpieza a medias
            NoAccount = [bool]$serverObject -and -not "$($serverObject.serverReference)"
            # RODC preparado al que no se ha unido ningún servidor (se rellena después)
            AccountDn = "$(if ($serverObject) { $serverObject.serverReference })"
            Unoccupied = $false
        })
    }

    # Sin el enlace, se busca la cuenta por el nombre antes de darla por borrada (como Get-DcTopology). Sin poder mirarlo, no se afirma
    $unlinked = @($dcs | Where-Object { $_.NoAccount })
    foreach ($item in $unlinked) { $item.NoAccount = $false }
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
        foreach ($item in @($unlinked | Where-Object { $_.Domain -eq $domain.Name })) {
            $itemHost = "$($item.HostName)"
            $accountQuery = @{ LDAPFilter = "(&(|(primaryGroupID=516)(primaryGroupID=521))(|(dNSHostName=$(ConvertTo-LdapFilterText $itemHost))(name=$(ConvertTo-LdapFilterText $itemHost.Split('.')[0]))))"; Properties = 'OperatingSystem', 'OperatingSystemVersion'; ErrorAction = 'Stop' }
            if ($server) { $accountQuery.Server = "$server" }
            try {
                $foundAccount = @(Get-ADComputer @accountQuery) | Select-Object -First 1
                $item.NoAccount = -not $foundAccount
                # Get-ADDomainController no lo devuelve: su Windows, el de la cuenta
                if ($foundAccount.OperatingSystem) {
                    $item.OsName = $foundAccount.OperatingSystem
                    if ("$($foundAccount.OperatingSystemVersion)" -match '\((\d+)\)') { $item.OsBuild = [int]$Matches[1] }
                }
            }
            catch { Write-Log INFO "No se pudo buscar la cuenta de equipo de '$itemHost': $($_.Exception.Message)" }
        }
        try {
            $rodcItems = @($dcs | Where-Object { $_.Domain -eq $domain.Name -and $_.IsRodc -and $_.AccountDn })
            if ($rodcItems.Count -gt 0) {
                $unoccupied = Get-UnoccupiedRodcDns -Server "$server"
                foreach ($rodcItem in $rodcItems) { $rodcItem.Unoccupied = $unoccupied.Contains($rodcItem.AccountDn) }
            }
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

# Fin del soporte de cada versión (actualizaciones de seguridad incluidas) y de las actualizaciones de pago (ESU), si las hay.
# https://learn.microsoft.com/windows/release-health/windows-server-release-info y
# https://learn.microsoft.com/lifecycle/faq/extended-security-updates
$script:SupportDates = @{
    '2000'    = @{ End = '2010-07-13' }
    '2003'    = @{ End = '2015-07-14' }
    '2008'    = @{ End = '2020-01-14' }
    '2008 R2' = @{ End = '2020-01-14' }
    '2012'    = @{ End = '2023-10-10'; Paid = '2026-10-13' }
    '2012 R2' = @{ End = '2023-10-10'; Paid = '2026-10-13' }
    '2016'    = @{ End = '2027-01-12'; Paid = '2030-01-08' }
    '2019'    = @{ End = '2029-01-09' }
    '2022'    = @{ End = '2031-10-14' }
    '2025'    = @{ End = '2034-11-14' }
}

# Situación del soporte de una versión de Windows Server a día de hoy; $null si le queda más de un año o no se conoce.
# -Today: solo para las pruebas
function Get-SupportNote {
    param([Parameter(Mandatory)][string]$Version, [datetime]$Today = (Get-Date))
    $dates = $script:SupportDates[$Version]
    if (-not $dates) { return $null }
    $end = [datetime]::ParseExact($dates.End, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $paid = if ($dates.Paid) { [datetime]::ParseExact($dates.Paid, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { $null }
    # El último día cuenta: ese día aún salen actualizaciones
    $days = ($end.Date - $Today.Date).Days
    if ($days -lt 0) {
        $paidText = if ($paid -and $paid.Date -ge $Today.Date) { ". Solo recibe actualizaciones de seguridad si se contratan las de pago (ESU), hasta el $($paid.ToString('dd/MM/yyyy'))" } else { ' (sin actualizaciones de seguridad)' }
        return [PSCustomObject]@{ Level = 'AVISO'; Text = "sin soporte de Microsoft desde el $($end.ToString('dd/MM/yyyy'))$paidText" }
    }
    if ($days -le 365) {
        $leftText = if ($days -eq 0) { 'hoy' } elseif ($days -eq 1) { 'mañana' } else { "dentro de $days días" }
        $paidText = if ($paid) { ". Después, solo con las actualizaciones de seguridad de pago (ESU), hasta el $($paid.ToString('dd/MM/yyyy'))" } else { '' }
        return [PSCustomObject]@{ Level = 'AVISO'; Text = "se queda sin soporte de Microsoft el $($end.ToString('dd/MM/yyyy')) ($leftText)$paidText" }
    }
    return $null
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
    $sysvolBlocks = $Inventory.Sysvol.Method -in 'FRS', 'Migrando'
    $sysvolUnknown = $Inventory.Sysvol.Method -eq 'Desconocido'
    $targets = @(
        [PSCustomObject]@{ Name = '2016'; MinLevel = 2; NeedsDfsr = $false }
        [PSCustomObject]@{ Name = '2019'; MinLevel = 3; NeedsDfsr = $true }
        [PSCustomObject]@{ Name = '2022'; MinLevel = 3; NeedsDfsr = $true }
        [PSCustomObject]@{ Name = '2025'; MinLevel = 7; NeedsDfsr = $true }
    )
    $possible = @($targets | Where-Object { $effectiveLevel -ge $_.MinLevel -and -not ($_.NeedsDfsr -and ($sysvolBlocks -or $sysvolUnknown)) } | ForEach-Object { $_.Name })
    # Las versiones que no admite el Exchange instalado (Get-ExchangeNotes) no se dan por buenas
    $exchangeBlocked = @($targets | Where-Object { $effectiveLevel -ge $_.MinLevel -and -not ($_.NeedsDfsr -and $sysvolBlocks) -and @($Inventory.ExchangeBlocks) -contains $_.Name } | ForEach-Object { $_.Name })
    $allowed = @($possible | Where-Object { $exchangeBlocked -notcontains $_ })
    if ($allowed.Count -gt 0) {
        $cautionText = if ($Inventory.ExchangeUnread) { ' Sin contar Exchange: no se ha podido comprobar si lo hay.' }
                       elseif ($Inventory.ExchangeUntested) { " Pero hay un Exchange sin soporte ($($Inventory.ExchangeUntested)): comprueba antes en su documentación qué DCs admite." }
        $notes.Add([PSCustomObject]@{ Level = 'OK'; Text = "En el dominio $($Inventory.LocalDomain) se pueden promover DCs con Windows Server $(Join-SpanishList $allowed).$cautionText" })
    }
    if ($exchangeBlocked.Count -gt 0) {
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "No promuevas todavía DCs con Windows Server $(Join-SpanishList $exchangeBlocked) en ningún dominio del bosque: el Exchange instalado no los admite (apartado de Exchange)." })
    }
    # Sin saber cómo se replica SYSVOL, los que exigen DFSR quedan condicionados
    $conditional = @($targets | Where-Object { $sysvolUnknown -and $_.NeedsDfsr -and $effectiveLevel -ge $_.MinLevel -and $exchangeBlocked -notcontains $_.Name } | ForEach-Object { $_.Name })
    if ($conditional.Count -gt 0) {
        $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "Por el nivel funcional se podrían promover DCs con Windows Server $(Join-SpanishList $conditional), pero solo si SYSVOL se replica con DFSR, y no se ha podido determinar$(if ($Inventory.Sysvol.Error) { " ($($Inventory.Sysvol.Error))" }): compruébalo con 'dfsrmig /getglobalstate'." })
    }
    $levelBlocked = @($targets | Where-Object { $effectiveLevel -lt $_.MinLevel })
    foreach ($group in ($levelBlocked | Group-Object MinLevel)) {
        $names = Join-SpanishList @($group.Group | ForEach-Object { $_.Name })
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "No se pueden promover DCs con Windows Server $($names): el nivel funcional del dominio y del bosque debe ser al menos $(Get-FunctionalLevelName ([int]$group.Name)) (ahora: $levelText)." })
    }
    # También los que hoy frena además el nivel funcional: subirlo no basta
    $frsBlocked = @($targets | Where-Object { $_.NeedsDfsr -and $sysvolBlocks } | ForEach-Object { $_.Name })
    if ($Inventory.Sysvol.Method -eq 'FRS') {
        $blockedText = if ($frsBlocked) { " No se pueden promover DCs con Windows Server $(Join-SpanishList $frsBlocked) hasta migrar a DFSR." } else { '' }
        $modernDcs = @($Inventory.Dcs | Where-Object { $_.Domain -eq $Inventory.LocalDomain -and [int]$_.OsBuild -ge 17763 } | ForEach-Object { $_.HostName })
        $oldDcs = @($Inventory.Dcs | Where-Object { $_.Domain -eq $Inventory.LocalDomain -and [int]$_.OsBuild -gt 0 -and [int]$_.OsBuild -lt 6001 } | ForEach-Object { $_.HostName })
        $frsAdvice = Get-FrsMigrationAdvice -ModernDcs $modernDcs -OldDcs $oldDcs -DomainLevel ([int]$localDomain.Level)
        $notes.Add([PSCustomObject]@{ Level = $frsAdvice.Level; Text = "$($frsAdvice.Text)$blockedText" })
    }
    elseif ($Inventory.Sysvol.Method -eq 'Migrando') {
        $blockedText = if ($frsBlocked) { " Hasta terminarla no se pueden promover DCs con Windows Server $(Join-SpanishList $frsBlocked)." } else { '' }
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "$(Get-SysvolMigrationAdvice $Inventory.Sysvol)$blockedText" })
    }
    elseif ($sysvolUnknown -and $conditional.Count -eq 0) {
        $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "No se ha podido determinar si SYSVOL se replica con FRS o con DFSR: compruébalo con 'dfsrmig /getglobalstate' (con FRS no se pueden promover DCs con Windows Server 2019 o posterior)." })
    }

    # --- DCs actuales: soporte de Microsoft y ADWS ---
    foreach ($dc in $Inventory.Dcs) {
        # Sin un equipo detrás no hay versión de Windows que valorar: la que sale de su nivel funcional sería inventada
        if ($dc.Unoccupied) { $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = (Get-PreparedRodcText "$($dc.HostName)") }); continue }
        if ($dc.NoAccount -and -not $dc.OsBuild) {
            $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "$($dc.HostName): sigue registrado como DC (NTDS Settings), pero no tiene cuenta de equipo. Parece una limpieza de metadatos a medias: revísalo con la opción 103." })
            continue
        }
        $version = Get-ServerVersionName -Build $dc.OsBuild
        if (-not $version -and $dc.Level -le 6) { $version = (Get-FunctionalLevelName $dc.Level) -replace '^Windows Server ', '' }
        $support = if ($version) { Get-SupportNote -Version $version }
        if ($support) { $notes.Add([PSCustomObject]@{ Level = $support.Level; Text = "$($dc.HostName): Windows Server $version, $($support.Text)." }) }

        elseif (-not $version -and $dc.OsBuild) { $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "$($dc.HostName): tiene una versión de Windows que el script no conoce (compilación $($dc.OsBuild)); comprueba a mano si sigue con soporte de Microsoft." }) }
        elseif (-not $version) { $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "$($dc.HostName): no se ha podido leer su versión de Windows; comprueba a mano si sigue con soporte de Microsoft." }) }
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
        if ($forestMax -gt $Inventory.ForestLevel -and $forestMax -gt 7 -and $Inventory.ExchangeInUse) {
            $levelNotes++
            $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "El bosque $($Inventory.ForestName) está en el nivel $(Get-FunctionalLevelName $Inventory.ForestLevel) y todos sus DCs admiten $(Get-FunctionalLevelName $forestMax), pero Exchange solo admite el bosque hasta Windows Server 2016: $(if ($Inventory.ForestLevel -lt 7) { 'súbelo como mucho hasta ese nivel' } else { 'no lo subas' })." })
        }
        elseif ($forestMax -gt $Inventory.ForestLevel) {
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
    Write-Host "`n[1/6] Este equipo" -ForegroundColor DarkCyan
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
    Write-Host "`n[2/6] Bosque y dominios" -ForegroundColor DarkCyan
    try {
        $inventory = Get-ForestInventory
    }
    catch {
        Write-Host "  ERROR: no se pudo leer la configuración del bosque: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "No se pudo leer la configuración del bosque: $($_.Exception.Message)"
        Add-SessionLine -Key 'Compat' -Level ERROR -Text "No se pudo leer la configuración del bosque: $($_.Exception.Message)"
        return
    }
    Write-Host "  Bosque $($inventory.ForestName): nivel funcional $(Get-FunctionalLevelName $inventory.ForestLevel)"
    foreach ($domain in $inventory.Domains) {
        $line = "  Dominio $($domain.Name): nivel funcional $(Get-FunctionalLevelName $domain.Level)"
        if ($domain.Name -eq $inventory.LocalDomain) { $line += " | SYSVOL: $(Get-SysvolStateText $inventory.Sysvol) (dominio de este equipo)" }
        Write-Host $line
    }
    Write-Log INFO "Bosque $($inventory.ForestName) nivel $($inventory.ForestLevel) | dominios: $(@($inventory.Domains | ForEach-Object { "$($_.Name)=$($_.Level)" }) -join ', ') | SYSVOL: $(Get-SysvolStateText $inventory.Sysvol)"

    # --- 3. Controladores de dominio ---
    Write-Host "`n[3/6] Controladores de dominio" -ForegroundColor DarkCyan
    # Hasta 'Windows Server' inclusive: en algunos idiomas el nombre empieza por la edición ('Evaluación de Windows Server 2012 R2 Standard')
    $inventory.Dcs | Select-Object @{ n = 'DC'; e = { $_.HostName } }, @{ n = 'Dominio'; e = { $_.Domain } },
        @{ n = 'Tipo'; e = { "$(if ($_.IsRodc) { 'RODC' } else { 'escribible' })$(if ($_.IsGC) { ', GC' })" } },
        @{ n = 'Windows'; e = { if ($_.OsName) { "$($_.OsName -replace '^.*?Windows Server\s*', '') ($($_.OsBuild))" } elseif ($_.Unoccupied) { 'sin servidor' } elseif ($_.NoAccount) { 'sin cuenta' } else { 'sin leer' } } },
        @{ n = 'NivelMax'; e = { (Get-FunctionalLevelName $_.Level) -replace '^Windows Server ', '' } } |
        Format-Table -AutoSize | Out-String -Width 250 | Write-Host
    Write-Log INFO "DCs: $(@($inventory.Dcs | ForEach-Object { "$($_.HostName) [$($_.Domain); RODC=$($_.IsRodc); GC=$($_.IsGC); nivel=$($_.Level); $($_.OsName) $($_.OsBuild)]" }) -join ' | ')"
    Write-Host "  NivelMax: nivel funcional más alto que admite cada DC (con Windows Server 2019 y 2022, el de 2016)." -ForegroundColor DarkGray
    if (@($inventory.Dcs | Where-Object { -not $_.OsName -and -not $_.Unoccupied -and -not $_.NoAccount }).Count -gt 0) {
        Write-Host "  'sin leer': ningún DC de ese dominio responde por ADWS (9389)." -ForegroundColor DarkGray
    }

    # --- 4. Claves AES ---
    Write-Host "`n[4/6] Claves AES de las cuentas de $($inventory.LocalDomain) (login en DCs actualizados)" -ForegroundColor DarkCyan
    Write-Host "  Un DC Windows Server 2025, o uno en el modo de cumplimiento de KB5073381, puede rechazar RC4: una cuenta sin claves AES no podría iniciar sesión en él." -ForegroundColor DarkGray
    try {
        $aes = Get-AesKeyReport
        $aesNotes = New-Object System.Collections.Generic.List[object]
        if (-not $aes.Baseline.Known) {
            $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = 'No se pudo leer cuándo llegó al dominio el primer DC Windows Server 2008 o posterior: el resultado de las cuentas es incompleto.' })
        }
        elseif (-not $aes.Baseline.Date) {
            $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = 'El dominio nunca ha tenido un DC Windows Server 2008 o posterior: ninguna cuenta tiene claves AES. Hay que cambiar las contraseñas en el DC nuevo antes de la migración: un DC 2025, o en el modo de cumplimiento de KB5073381, puede rechazar RC4.' })
        }
        else {
            # Del mismo día (también que la contraseña de una cuenta de las que se listan debajo), con su hora
            $listed = @(foreach ($group in $aes.Privileged, $aes.PrivilegedDoubt, $aes.Others, $aes.OthersDoubt) { foreach ($item in $group) { if ("$($item.DateText)".Length -gt 10) { $item } } })
            $noteFormat = if ($listed.Count -gt 0 -or ($aes.Baseline.Cutoff -and $aes.Baseline.Cutoff.Date -eq $aes.Baseline.Date.Date)) { 'dd/MM/yyyy HH:mm' } else { 'dd/MM/yyyy' }
            $aesNotes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "Primer DC Windows Server 2008 o posterior del dominio: $($aes.Baseline.Date.ToString($noteFormat)).$(if (-not $aes.Baseline.Cutoff -or $aes.Baseline.Cutoff -ge $aes.Baseline.Date) { ' Las contraseñas anteriores no tienen claves AES.' })" })
            if ($aes.Baseline.Cutoff) {
                $aesNotes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "$(if ($aes.Baseline.LevelSinceCreation) { 'El dominio se creó ya con el nivel funcional' } else { 'Último cambio del nivel funcional del dominio, a' }) $(Get-FunctionalLevelName $aes.Baseline.Level) ($($aes.Baseline.Cutoff.ToString($noteFormat))): las contraseñas posteriores tienen claves AES seguro$(if ($aes.Baseline.Cutoff -lt $aes.Baseline.Date) { '; las anteriores, no' }).$(if (-not $aes.Baseline.LevelSinceCreation -and $aes.Baseline.Cutoff -gt $aes.Baseline.Date) { ' Las de entre las dos fechas dependen del DC en que se cambiaron.' })" })
            }
            else {
                $aesNotes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "$(if ($aes.Baseline.Level -lt 0) { 'No se pudo leer el nivel funcional del dominio' } elseif ($aes.Baseline.Level -lt 3) { 'El nivel funcional del dominio es anterior a 2008' } else { 'No se pudo leer cuándo cambió por última vez el nivel funcional del dominio' }): no hay una fecha a partir de la cual asegurarlo. Las contraseñas cambiadas en DCs ya retirados quedan como dudosas." })
            }
        }
        switch ($aes.Krbtgt.State) {
            'Yes' { $aesNotes.Add([PSCustomObject]@{ Level = 'OK'; Text = "krbtgt tiene claves AES$(if ($aes.Krbtgt.Source -eq 'KDC') { ' (comprobado en el registro del KDC de este DC)' } else { " (deducido de las fechas; $(Get-KdcEvidenceSinceText $aes.Evidence))" })." }) }
            'Doubt' { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "krbtgt: no se puede asegurar que tenga claves AES ($($aes.Krbtgt.Reason)). Si no las tiene, fallaría el inicio de sesión de todas las cuentas en un DC 2025. Procedimiento: $script:AesKrbtgtManualUrl" }) }
            default { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "krbtgt: $(if ($aes.Krbtgt.State -eq 'Unknown') { 'sin comprobar si tiene claves AES' } elseif ($aes.Krbtgt.NeedsLevel) { 'el KDC de este dominio no usa claves AES' } else { 'sin claves AES' }) ($($aes.Krbtgt.Reason)). $(if ($aes.Krbtgt.State -eq 'Unknown') { 'Si no las tiene, fallaría' } else { 'Fallaría' }) el inicio de sesión de todas las cuentas en un DC 2025.$(if ($aes.Krbtgt.NeedsLevel) { ' Sube antes el nivel funcional del dominio a 2008 o superior (no se puede volver al de 2003: comprueba antes que la replicación funciona). Con el actual el KDC no usa claves AES, y al subirlo desde 2003 Windows restablece krbtgt sola.' }) Procedimiento: $script:AesKrbtgtManualUrl" }) }
        }
        if ($aes.PrivilegedFailures.Count -gt 0) {
            $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "No se pudieron leer los grupos $($aes.PrivilegedFailures -join ', '): las cuentas privilegiadas pueden estar incompletas." })
        }
        if ($aes.Privileged.Count -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'FALLO'; Text = "Cuentas privilegiadas sin claves AES: $(Format-AesAccountList $aes.Privileged). Cambia su contraseña antes de migrar (basta con volver a poner la misma)." }) }
        if ($aes.PrivilegedDoubt.Count -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Cuentas privilegiadas con claves AES dudosas: $(Format-AesAccountList $aes.PrivilegedDoubt). Ante la duda, cambia su contraseña (basta con volver a poner la misma)." }) }
        if ($aes.Baseline.Known -and $aes.PrivilegedUnknown.Count -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Cuentas privilegiadas sin comprobar (no se sabe de cuándo es su contraseña): $(Format-AesAccountList $aes.PrivilegedUnknown)." }) }
        # El OK, solo si se han podido leer todos los grupos y comprobar todas las cuentas
        if (($aes.Privileged.Count + $aes.PrivilegedDoubt.Count + $aes.PrivilegedUnknown.Count + $aes.PrivilegedFailures.Count) -eq 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'OK'; Text = 'Todas las cuentas privilegiadas habilitadas tienen claves AES.' }) }
        $foreignText = Get-ForeignPrivilegedText $aes.PrivilegedForeign
        if ($foreignText) { $aesNotes.Add([PSCustomObject]@{ Level = 'INFO'; Text = $foreignText }) }
        if ($aes.Others.Count -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Otras cuentas habilitadas sin claves AES ($($aes.Others.Count)): $(Format-AesAccountList $aes.Others)." }) }
        if ($aes.OthersDoubt.Count -gt 0) {
            $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Otras cuentas habilitadas con claves AES dudosas ($($aes.OthersDoubt.Count))$(if (-not $aes.OriginChecked) { ', sin revisar en qué DC se cambiaron (demasiadas)' }): $(Format-AesAccountList $aes.OthersDoubt)." })
        }
        if ($aes.Baseline.Known -and $aes.OthersUnknown.Count -gt 0) {
            $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Otras cuentas habilitadas sin comprobar ($($aes.OthersUnknown.Count)), tienen que cambiar la contraseña y no se sabe de cuándo es: $(Format-AesAccountList $aes.OthersUnknown)." })
        }
        if ($aes.KdcChecked -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "$(if ($aes.KdcChecked -eq 1) { '1 cuenta comprobada' } else { "$($aes.KdcChecked) cuentas comprobadas" }) en el registro del KDC ($(Get-KdcEvidenceSinceText $aes.Evidence)); el resto, deducido de las fechas." }) }
        if ($aes.Rc4Only.Count -gt 0) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Cuentas configuradas para usar solo RC4 o DES ($($aes.Rc4Only.Count)): $(Join-SpanishList @($aes.Rc4Only | Sort-Object) -Max 8)$(if ($aes.Rc4Only.Count -gt 8) { ' (detalle en la opción 7)' })." }) }
        if ($aes.OldDcs) { $aesNotes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Las contraseñas que se cambien en $(Join-SpanishList $aes.OldDcs) (anterior$(if (@($aes.OldDcs).Count -gt 1) { 'es' }) a Windows Server 2008) no tendrán claves AES: cámbialas en un DC más nuevo." }) }
        foreach ($note in $aesNotes) {
            Write-Status $note.Level $note.Text
            Add-SessionLine -Key 'Compat' -Level $note.Level -Text "Claves AES: $($note.Text)"
        }
        # El estado de la cuenta se leyó al abrir la consola: si se han regenerado sus claves desde otro DC, ya no vale
        if (Test-AesRegenerationNeeded) {
            $previousStatus = $script:AesStatus
            try { $null = Update-SessionAesStatus } catch { $script:AesStatus = $previousStatus; Write-Log INFO "No se pudieron actualizar las claves AES: $($_.Exception.Message)" }
            # Un fallo al leerla no quita lo que ya se sabía de la cuenta
            if ($previousStatus.User.State -ne 'Unknown' -and $script:AesStatus.User.State -eq 'Unknown') { $script:AesStatus.User = $previousStatus.User; $script:AesStatus.UserInLocalDomain = $previousStatus.UserInLocalDomain }
        }
        if (Test-AesRegenerationNeeded) {
            $ownText = if ($script:AesStatus.User.State -eq 'Doubt') { 'puede no tener claves AES' } else { 'no tiene claves AES' }
            Write-Status INFO "Tu cuenta ($($script:AesStatus.UserName)) $ownText. $(Get-AesRegenerationHint)" -Indent 4
        }
        if ($aes.Krbtgt.State -in 'No', 'Doubt') { Show-KrbtgtAesGuidance -Reason $aes.Krbtgt.Reason -Indent 2 -Doubt:($aes.Krbtgt.State -eq 'Doubt') -RaiseLevel:([bool]$aes.Krbtgt.NeedsLevel) }
    }
    catch {
        Write-Status AVISO "no se pudieron revisar las claves AES: $($_.Exception.Message)"
        Add-SessionLine -Key 'Compat' -Level AVISO -Text "Claves AES: no se pudieron revisar ($($_.Exception.Message))."
    }

    # --- 5. Esquema y confianzas ---
    Write-Host "`n[5/6] Esquema y confianzas" -ForegroundColor DarkCyan
    foreach ($note in (Get-SchemaAndTrustNotes -Inventory $inventory)) {
        Write-Status $note.Level $note.Text
        Add-SessionLine -Key 'Compat' -Level $note.Level -Text $note.Text
    }

    # --- 6. Exchange ---
    Write-Host "`n[6/6] Exchange" -ForegroundColor DarkCyan
    foreach ($note in (Get-ExchangeNotes -Inventory $inventory)) {
        Write-Status $note.Level $note.Text
        Add-SessionLine -Key 'Compat' -Level $note.Level -Text "Exchange: $($note.Text)"
    }

    # --- Conclusiones ---
    Write-Host "`nConclusiones para la migración" -ForegroundColor DarkCyan
    foreach ($note in (Get-CompatibilityNotes -Inventory $inventory)) {
        Write-Status $note.Level $note.Text
        Add-SessionLine -Key 'Compat' -Level $note.Level -Text $note.Text
    }
    Write-Log INFO "Comprobación de compatibilidad del entorno finalizada."
}

# Versión del esquema (objectVersion de CN=Schema) -> versión de Windows Server que la trae
$script:SchemaVersionNames = @{ 13 = '2000'; 30 = '2003'; 31 = '2003 R2'; 44 = '2008'; 47 = '2008 R2'; 56 = '2012'; 69 = '2012 R2'; 87 = '2016'; 88 = '2019 y 2022'; 91 = '2025' }

# Opción 9, apartado 5: versión del esquema (¿hace falta adprep para un DC 2025?) y confianzas del dominio (tipo,
# dirección, cifrado y si el otro lado responde). No consulta los DCs del otro lado de la confianza: solo prueba puertos.
function Get-SchemaAndTrustNotes {
    param([Parameter(Mandatory)]$Inventory)
    $notes = New-Object System.Collections.Generic.List[object]
    try {
        $rootDse = Get-ADRootDSE -ErrorAction Stop
        $schemaVersion = [int](Get-ADObject -Identity $rootDse.schemaNamingContext -Properties objectVersion -ErrorAction Stop).objectVersion
        $schemaName = if ($script:SchemaVersionNames.ContainsKey($schemaVersion)) { "Windows Server $($script:SchemaVersionNames[$schemaVersion])" } else { 'versión no reconocida' }
        if ($schemaVersion -ge 91) {
            $notes.Add([PSCustomObject]@{ Level = 'OK'; Text = "Esquema del bosque: versión $schemaVersion ($schemaName). Admite DCs con Windows Server 2025." })
        }
        else {
            $schemaMaster = try { (Get-ADForest -ErrorAction Stop).SchemaMaster } catch { 'el maestro de esquema' }
            $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "Esquema del bosque: versión $schemaVersion ($schemaName). Para promover un DC con Windows Server 2025 se actualiza a la 91: lo hace la propia promoción (adprep) si la cuenta pertenece a Schema Admins y Enterprise Admins y responde $schemaMaster." })
        }
    }
    catch {
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "No se pudo leer la versión del esquema: $($_.Exception.Message)" })
    }

    try {
        $domainDn = (Get-ADDomain -ErrorAction Stop).DistinguishedName
        $trusts = @(Get-ADObject -SearchBase "CN=System,$domainDn" -SearchScope OneLevel -LDAPFilter '(objectClass=trustedDomain)' `
            -Properties trustPartner, trustDirection, trustType, trustAttributes, 'msDS-SupportedEncryptionTypes' -ErrorAction Stop)
    }
    catch {
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "No se pudieron leer las confianzas del dominio: $($_.Exception.Message)" })
        return $notes
    }
    if ($trusts.Count -eq 0) {
        $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "El dominio $($Inventory.LocalDomain) no tiene confianzas." })
        return $notes
    }
    $directions = @{ 0 = 'desactivada'; 1 = 'entrante'; 2 = 'saliente'; 3 = 'bidireccional' }
    $rows = foreach ($trust in $trusts) {
        $attributes = [int]$trust.trustAttributes
        # trustType: 1 = dominio de Windows NT, 2 = dominio de AD, 3 = Kerberos de otro sistema (MIT), 5 = Microsoft Entra
        $trustType = [int]$trust.trustType
        $isEntra = $trustType -eq 5 -or "$($trust.trustPartner)" -eq 'KERBEROS.MICROSOFTONLINE.COM'
        $kind = if ($isEntra) { 'Microsoft Entra' }
                elseif ($trustType -eq 3) { 'Kerberos (MIT)' }
                elseif ($trustType -eq 1) { 'externa (Windows NT)' }
                elseif ($attributes -band 0x20) { 'dentro del bosque' }
                elseif ($attributes -band 0x8) { 'de bosque' }
                else { 'externa' }
        $encryption = [int]$trust.'msDS-SupportedEncryptionTypes'
        $encryptionText = if ($encryption -band 0x18) { 'AES' } elseif ($encryption -band 0x4) { 'solo RC4' } elseif ($encryption -band 0x3) { 'solo DES' }
                          elseif ($trustType -eq 3 -and -not ($attributes -band 0x80)) { 'no definido' } else { 'no definido (RC4)' }
        [PSCustomObject]@{
            Confianza  = "$($trust.trustPartner)"
            Tipo       = $kind
            Direccion  = $directions[[int]$trust.trustDirection]
            Cifrado    = $encryptionText
            # TRUST_ATTRIBUTE_CROSS_ORGANIZATION (0x10); 0x200 es otra cosa: no delegar los tickets que llegan por la confianza
            Selectiva  = $(if ($attributes -band 0x10) { 'sí' } else { 'no' })
            Interna    = [bool]($attributes -band 0x20)
            Aes        = [bool]($encryption -band 0x18)
            Clase      = $(if ($isEntra) { 'Entra' } elseif ($trustType -eq 3) { 'MIT' } elseif ($trustType -eq 1) { 'NT' } else { 'AD' })
        }
    }
    $rows | Select-Object Confianza, Tipo, @{ n = 'Dirección'; e = { $_.Direccion } }, Cifrado, @{ n = 'Autenticación selectiva'; e = { $_.Selectiva } } |
        Format-Table -AutoSize | Out-String -Width 250 | ForEach-Object { Write-Host $_.TrimEnd() }
    Write-Host ''
    Write-Log INFO "Confianzas:$(@($rows | ForEach-Object { "$($_.Confianza) [$($_.Tipo), $($_.Direccion), $($_.Cifrado)]" }) -join ' | ')"
    foreach ($row in @($rows | Where-Object { -not $_.Interna })) {
        # Al otro lado de estas no hay un DC de AD al que preguntar
        if ($row.Clase -eq 'Entra') {
            $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "La confianza con $($row.Confianza) es la de Microsoft Entra (inicio de sesión con Kerberos en la nube): la gestiona Microsoft Entra y no hay ningún dominio que tenga que responder desde aquí." })
            continue
        }
        if ($row.Clase -eq 'MIT') {
            $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "La confianza con $($row.Confianza) es con un Kerberos que no es de Windows (cifrado: $($row.Cifrado)). Esta opción no puede comprobarla: revisa con quien lo administre que admite AES antes de la migración." })
            continue
        }
        if ($row.Clase -eq 'NT') {
            $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "La confianza con $($row.Confianza) es con un dominio de Windows NT, por NTLM: no usa LDAP ni Kerberos y no se puede comprobar aquí. Si ese dominio ya no existe, quítala." })
            continue
        }
        if ($row.Direccion -eq 'desactivada') {
            $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "La confianza con $($row.Confianza) está desactivada: si ya no se usa, quítala." })
            continue
        }
        if ($row.Aes) {
            $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "La confianza con $($row.Confianza) tiene activado el cifrado AES en este lado. El otro no se puede leer desde aquí: compruébalo en un DC de ese dominio (esta misma opción, o las propiedades de la confianza)." })
        }
        else {
            $ticketText = if ($row.Cifrado -eq 'solo DES') { 'los Windows actuales ya no usan DES, así que los tickets entre los dos dominios pueden fallar' } else { 'los tickets entre los dos dominios salen con RC4, que las actualizaciones de 2026 van retirando' }
            $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "La confianza con $($row.Confianza) no tiene activado el cifrado AES ($($row.Cifrado)): $($ticketText). Actívalo en los dos lados (propiedades de la confianza > 'El otro dominio admite cifrado AES de Kerberos') y comprueba los eventos 4769 del DC (opción 10)." })
        }
        $closed = @(foreach ($port in 389, 88) { if (-not (Test-TcpPort -ComputerName $row.Confianza -Port $port)) { $port } })
        if ($closed.Count -gt 0) {
            $portText = Join-SpanishList @($closed | ForEach-Object { if ($_ -eq 389) { 'LDAP (389)' } else { 'Kerberos (88)' } })
            $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "El dominio $($row.Confianza) no responde por $portText desde este DC: la confianza puede no funcionar desde aquí. $(if (@(Resolve-HostAddress $row.Confianza).Count -eq 0) { 'Su nombre no se resuelve: revisa el DNS (reenviador condicional o zona de rutas internas hacia ese dominio).' } elseif ($closed.Count -eq 1) { 'El otro puerto sí contesta: revisa el cortafuegos.' } else { 'Su nombre sí se resuelve: comprueba que sus DCs están encendidos, que esas direcciones siguen siendo las suyas y el cortafuegos.' })" })
        }
    }
    # Las de dentro del bosque las mantiene AD, menos el cifrado: sin definir, los tickets entre sus dominios salen con RC4
    $internalRc4 = @($rows | Where-Object { $_.Interna -and -not $_.Aes -and $_.Direccion -ne 'desactivada' } | ForEach-Object { $_.Confianza })
    if (@($rows | Where-Object { -not $_.Interna }).Count -eq 0) {
        $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "Solo hay confianzas dentro del bosque: las crea y mantiene AD$(if ($internalRc4.Count -gt 0) { ', salvo el cifrado AES, que se activa a mano' })." })
    }
    if ($internalRc4.Count -gt 0) {
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "$(if ($internalRc4.Count -eq 1) { 'La confianza' } else { 'Las confianzas' }) con $(Join-SpanishList $internalRc4), dentro del bosque, $(if ($internalRc4.Count -eq 1) { 'no tiene' } else { 'no tienen' }) activado el cifrado AES: los tickets entre esos dominios salen con RC4, que las actualizaciones de 2026 van retirando. Actívalo en los dos lados (propiedades de la confianza > 'El otro dominio admite cifrado AES de Kerberos') y comprueba los eventos 4769 del DC (opción 10)." })
    }
    return $notes
}

$script:ExchangeMatrixUrl = 'https://learn.microsoft.com/exchange/plan-and-deploy/supportability-matrix'

# Servidores Exchange de la organización, leídos en la partición de configuración. serialNumber tiene la forma
# 'Version 15.2 (Build 31748.10)': la compilación lleva un 3 delante de más (31748 es la 1748).
function Get-ExchangeServers {
    $configNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
    $container = "CN=Microsoft Exchange,CN=Services,$configNC"
    try { $null = Get-ADObject -Identity $container -ErrorAction Stop }
    catch {
        # Solo si no existe; un fallo de lectura no quiere decir que no haya Exchange
        if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') { return @() }
        throw
    }
    # Un Exchange apagado sin desinstalar deja su objeto en la configuración: se mira si su cuenta de equipo sigue en uso. En
    # el catálogo global, porque puede ser de otro dominio; el dominio y la fecha salen de ahí.
    $gcServer = $null
    try { $gcServer = "$(@((Get-ADDomainController -Discover -Service GlobalCatalog -ErrorAction Stop).HostName)[0]):3268" } catch { Write-Log INFO "Sin catálogo global para comprobar las cuentas de los Exchange: $($_.Exception.Message)" }
    $servers = foreach ($server in @(Get-ADObject -SearchBase $container -LDAPFilter '(objectClass=msExchExchangeServer)' -Properties serialNumber, networkAddress, msExchCurrentServerRoles -ErrorAction Stop)) {
        # Presence: '' (en uso o sin comprobar), 'NoExiste' o los días sin conectarse. Un Edge (64) no está en el dominio.
        $presence = ''
        if ($gcServer -and -not ([int]$server.msExchCurrentServerRoles -band 64)) {
            try {
                $fqdn = @($server.networkAddress | ForEach-Object { if ("$_" -match '^ncacn_ip_tcp:(.+)$') { $Matches[1] } }) | Select-Object -First 1
                $match = if ($fqdn) { "(dNSHostName=$(ConvertTo-LdapFilterText $fqdn))" } else { "(name=$(ConvertTo-LdapFilterText $server.Name))" }
                # -SearchBase '': en todo el bosque; sin él, solo se busca en el dominio del catálogo global
                $account = Get-ADObject -LDAPFilter "(&(objectCategory=computer)$match)" -SearchBase '' -Properties lastLogonTimestamp -Server $gcServer -ErrorAction Stop | Select-Object -First 1
                if (-not $account) { $presence = 'NoExiste' }
                elseif ($account.lastLogonTimestamp) {
                    # La fecha se replica con hasta 14 días de retraso
                    $idle = [int]((Get-Date) - [DateTime]::FromFileTime([long]$account.lastLogonTimestamp)).TotalDays
                    if ($idle -gt 45) { $presence = "$idle" }
                }
            }
            catch { Write-Log INFO "No se pudo comprobar la cuenta de equipo del Exchange '$($server.Name)': $($_.Exception.Message)" }
        }
        $serial = "$(@($server.serialNumber)[0])"
        $major = 0; $minor = 0; $build = 0
        if ($serial -match 'Version (\d+)\.(\d+) \(Build (\d+)\.') {
            $major = [int]$Matches[1]; $minor = [int]$Matches[2]; $build = [int]$Matches[3]
            if ($build -ge 30000) { $build -= 30000 }
        }
        $product = if ($major -eq 15 -and $minor -eq 2) { if ($build -ge 2562) { 'SE' } else { '2019' } }
                   elseif ($major -eq 15 -and $minor -eq 1) { '2016' }
                   elseif ($major -eq 15 -and $minor -eq 0) { '2013' }
                   elseif ($major -eq 14) { '2010' }
                   elseif ($major -eq 8) { '2007' }
                   else { 'desconocida' }
        $cu = $null
        if ($product -eq '2019') { $cu = @{ 1118 = 'CU12'; 1258 = 'CU13'; 1544 = 'CU14'; 1748 = 'CU15' }[$build] }
        elseif ($product -eq '2016') { $cu = @{ 2507 = 'CU23'; 2375 = 'CU22'; 2308 = 'CU21' }[$build] }
        [PSCustomObject]@{ Name = $server.Name; Product = $product; Build = $build; Cu = $cu; Version = "$major.$minor.$build"; Presence = $presence }
    }
    return @($servers)
}

# Opción 9, apartado 6: Exchange frente a los DCs y el nivel funcional del bosque, según la matriz de compatibilidad de
# Microsoft: Exchange SE y 2019 admiten DCs 2012 R2 a 2025 (con DCs 2022 hace falta 2019 CU12; con 2025, 2019 CU14) y
# nivel del bosque 2012 R2 a 2016. Exchange 2016 admite DCs 2012 a 2022 (con 2022, CU23) y nivel 2012 a 2016.
# Deja en el inventario, para las conclusiones: ExchangeBlocks (versiones de Windows Server que no admite como DC),
# ExchangeUntested (versiones de Exchange sin soporte), ExchangeInUse y ExchangeUnread.
function Get-ExchangeNotes {
    param([Parameter(Mandatory)]$Inventory)
    $notes = New-Object System.Collections.Generic.List[object]
    $blocks = New-Object System.Collections.Generic.List[string]
    $Inventory | Add-Member -Force -NotePropertyMembers @{ ExchangeBlocks = $blocks; ExchangeUntested = ''; ExchangeInUse = $false; ExchangeUnread = $false }
    try { $servers = @(Get-ExchangeServers) }
    catch {
        $Inventory.ExchangeUnread = $true
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "no se pudo comprobar si hay Exchange: $($_.Exception.Message)" })
        return $notes
    }
    if ($servers.Count -eq 0) {
        $notes.Add([PSCustomObject]@{ Level = 'OK'; Text = 'no hay ningún servidor Exchange en el bosque.' })
        return $notes
    }
    $serverText = Join-SpanishList @($servers | ForEach-Object { "$($_.Name) (Exchange $($_.Product)$(if ($_.Cu) { " $($_.Cu)" }), $($_.Version))" })
    $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "servidores: $serverText. Matriz de compatibilidad: $($script:ExchangeMatrixUrl)" })
    # Restos de Exchange retirados sin desinstalar: se avisa y no se comparan con los DCs
    $goneText = Join-SpanishList @($servers | Where-Object { $_.Presence } | ForEach-Object { "$($_.Name) ($(if ($_.Presence -eq 'NoExiste') { 'su cuenta de equipo ya no existe' } else { "su cuenta lleva $($_.Presence) días sin conectarse" }))" })
    if ($goneText) { $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "parecen servidores retirados sin desinstalar Exchange: $goneText. No se tienen en cuenta en el resto. Si es el último Exchange de una empresa con los buzones en Microsoft 365, apagado a propósito, es correcto: no lo desinstales ni borres sus objetos, que hacen falta para administrar los destinatarios. Si se retiró sin desinstalarlo, limpia sus restos en la organización de Exchange. Si va a volver a encenderse, repite la comprobación entonces." }) }
    $servers = @($servers | Where-Object { -not $_.Presence })
    if ($servers.Count -eq 0) { return $notes }
    $unreadDcs = @($Inventory.Dcs | Where-Object { -not $_.OsBuild -and -not $_.Unoccupied -and -not $_.NoAccount } | ForEach-Object { $_.HostName })
    if ($unreadDcs.Count -gt 0) { $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "no se ha podido leer la versión de Windows de $(Join-SpanishList $unreadDcs): la compatibilidad con Exchange está sin comprobar en $(if ($unreadDcs.Count -eq 1) { 'ese DC' } else { 'esos DCs' })." }) }
    $dcBuilds = @($Inventory.Dcs | Where-Object { $_.OsBuild } | ForEach-Object { $_.OsBuild })
    $has2025 = @($dcBuilds | Where-Object { [int]$_ -ge 26100 }).Count -gt 0
    $has2022 = @($dcBuilds | Where-Object { [int]$_ -ge 20348 -and [int]$_ -lt 26100 }).Count -gt 0
    $has2012 = $dcBuilds -contains 9200
    $Inventory.ExchangeInUse = $true
    $Inventory.ExchangeUntested = Join-SpanishList @($servers | Where-Object { $_.Product -notin 'SE', '2019', '2016' } | ForEach-Object { "$($_.Name), Exchange $($_.Product)" })
    # Si ya hay un DC con esa versión, es un fallo; si no, se avisa antes de promoverlo
    $require = {
        param([string]$Target, [bool]$Present, [string]$PresentText, [string]$BeforeText)
        if (-not $blocks.Contains($Target)) { $blocks.Add($Target) }
        if ($Present) { $notes.Add([PSCustomObject]@{ Level = 'FALLO'; Text = $PresentText }) } else { $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = $BeforeText }) }
    }
    foreach ($server in $servers) {
        $name = "$($server.Name) (Exchange $($server.Product)$(if ($server.Cu) { " $($server.Cu)" }))"
        switch ($server.Product) {
            'SE' { }
            '2019' {
                $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "$($name): Exchange 2019 está sin soporte desde el 14 de octubre de 2025; migra a Exchange SE." })
                if ($server.Build -lt 1544) { & $require '2025' $has2025 "$($name): con DCs Windows Server 2025 hace falta Exchange 2019 CU14 o posterior." "$($name): antes de promover un DC con Windows Server 2025 hace falta Exchange 2019 CU14 o posterior." }
                if ($server.Build -lt 1118) { & $require '2022' $has2022 "$($name): con DCs Windows Server 2022 hace falta Exchange 2019 CU12 o posterior." "$($name): antes de promover un DC con Windows Server 2022 hace falta Exchange 2019 CU12 o posterior." }
            }
            '2016' {
                $notes.Add([PSCustomObject]@{ Level = 'INFO'; Text = "$($name): Exchange 2016 está sin soporte desde el 14 de octubre de 2025; migra a Exchange SE." })
                & $require '2025' $has2025 "$($name): Exchange 2016 no admite DCs con Windows Server 2025, y ya hay alguno en el bosque. Migra a Exchange SE cuanto antes." "$($name): Exchange 2016 no admite DCs con Windows Server 2025. Migra a Exchange SE antes de promover un DC 2025."
                if ($server.Build -lt 2507) { & $require '2022' $has2022 "$($name): con DCs Windows Server 2022 hace falta Exchange 2016 CU23." "$($name): antes de promover un DC con Windows Server 2022 hace falta Exchange 2016 CU23." }
            }
            default { $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "$($name): versión sin soporte de Microsoft y sin validar con los DCs actuales. Migra a Exchange SE." }) }
        }
        if ($server.Product -in 'SE', '2019' -and $has2012) {
            $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "$($name): no admite DCs con Windows Server 2012 (sí 2012 R2)." })
        }
    }
    # Nivel funcional del bosque: Exchange solo admite hasta Windows Server 2016 (nivel 7)
    if ($Inventory.ForestLevel -gt 7) {
        $notes.Add([PSCustomObject]@{ Level = 'FALLO'; Text = "el bosque está en el nivel funcional $(Get-FunctionalLevelName $Inventory.ForestLevel) y Exchange solo admite hasta Windows Server 2016." })
    }
    elseif (@($Inventory.Dcs).Count -gt 0 -and [int]($Inventory.Dcs | Measure-Object -Property Level -Minimum).Minimum -gt 7) {
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = 'todos los DCs admiten el nivel funcional Windows Server 2025, pero no subas el del bosque por encima de 2016: Exchange no lo admite.' })
    }
    if ($Inventory.ForestLevel -lt 6 -and @($servers | Where-Object { $_.Product -in 'SE', '2019' }).Count -gt 0) {
        $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "Exchange 2019 y SE necesitan el nivel funcional del bosque Windows Server 2012 R2 o superior (ahora: $(Get-FunctionalLevelName $Inventory.ForestLevel))." })
    }
    # Maestro de esquema en un DC 2025: PrepareAD necesita la actualización acumulativa de noviembre de 2025 o posterior
    try {
        $schemaMaster = (Get-ADForest -ErrorAction Stop).SchemaMaster
        $schemaDc = $Inventory.Dcs | Where-Object { $_.HostName -eq $schemaMaster } | Select-Object -First 1
        if ($schemaDc -and $schemaDc.OsBuild -eq 26100) {
            $notes.Add([PSCustomObject]@{ Level = 'AVISO'; Text = "el maestro de esquema ($schemaMaster) es un Windows Server 2025: antes de un PrepareAD de Exchange (instalar o actualizar), necesita la actualización acumulativa de noviembre de 2025 o posterior." })
        }
    }
    catch { Write-Log INFO "No se pudo leer el maestro de esquema para las notas de Exchange: $($_.Exception.Message)" }
    return $notes
}

# ============================================================
# Tarea 102: dependencias del DC antiguo y comparación con este (solo lectura)
# ============================================================
# Patrón para buscar un DC por sus nombres e IPs como palabra suelta: en rutas \\servidor, pero también en servidores NTP o
# LDAP, scripts con 'ldap://DC1' o 'net time'. No acepta que sea parte de otro nombre (DC1 en DC10 o en DC1.otro.dominio)
function Get-ServerWordPattern {
    param([Parameter(Mandatory)][string[]]$Names)
    return '(?<![\w.-])(' + (@($Names | Where-Object { $_ } | Sort-Object Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![\w-]|\.\w)'
}

# Archivos de SYSVOL y NETLOGON que contienen $Pattern (expresión regular, sin distinguir mayúsculas): scripts, textos, XML
# de las preferencias de GPO, INI e INF, accesos directos y Registry.pol de las plantillas administrativas. Se leen los
# bytes: los .pol (sin BOM) y los .lnk guardan parte del texto en UTF-16. Paths: las rutas; Skipped: lo que no se ha podido
# revisar, en texto ('' si nada).
function Find-SysvolReferences {
    param([Parameter(Mandatory)][string[]]$Roots, [Parameter(Mandatory)][string]$Pattern)
    $paths = New-Object System.Collections.Generic.List[string]
    $types = @('.xml', '.ini', '.inf', '.bat', '.cmd', '.ps1', '.psm1', '.psd1', '.vbs', '.kix', '.js', '.wsf', '.hta', '.txt', '.reg', '.csv', '.json', '.cfg', '.conf', '.config', '.url', '.rdp', '.lnk', '.pol')
    $latin = [Text.Encoding]::GetEncoding(28591)
    $large = 0
    $unread = 0
    $walkErrors = $null
    $files = @(Get-ChildItem -Path $Roots -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable walkErrors | Where-Object { $types -contains $_.Extension })
    foreach ($file in $files) {
        if ($file.Length -gt 20MB) { $large++; Write-Log INFO "No se revisa '$($file.FullName)': más de 20 MB."; continue }
        try {
            $bytes = [IO.File]::ReadAllBytes($file.FullName)
            $isHit = $latin.GetString($bytes) -match $Pattern
            # Con algún byte a cero puede haber texto en UTF-16, en posición par o impar
            if (-not $isHit -and $bytes.Length -gt 1 -and [Array]::IndexOf($bytes, [byte]0) -ge 0) {
                $isHit = [Text.Encoding]::Unicode.GetString($bytes) -match $Pattern -or [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1) -match $Pattern
            }
            if ($isHit) { $paths.Add($file.FullName) }
        }
        catch { $unread++; Write-Log INFO "No se pudo leer '$($file.FullName)': $($_.Exception.Message)" }
    }
    foreach ($walkError in @($walkErrors)) { if ($walkError) { $unread++; Write-Log INFO "No se pudo recorrer '$($walkError.TargetObject)': $($walkError.Exception.Message)" } }
    $skipped = Join-SpanishList @(
        if ($large -gt 0) { "$large archivo(s) de más de 20 MB" }
        if ($unread -gt 0) { "$unread archivo(s) o carpeta(s) que no se pueden leer" }
    )
    return [PSCustomObject]@{ Paths = @($paths); Skipped = $skipped }
}

# Lo que AD guarda con la ruta de un servidor: software que instalan las GPO, impresoras desplegadas por GPO e impresoras
# publicadas en el directorio. Devuelve textos.
function Get-AdPathReferences {
    param([Parameter(Mandatory)][string[]]$Names, [Parameter(Mandatory)][string]$DomainDn)
    $pattern = '\\\\(' + (@($Names | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\\'
    $texts = New-Object System.Collections.Generic.List[string]
    $gpoOf = { param([string]$Dn) if ($Dn -match 'CN=(\{[0-9A-Fa-f-]+\}),CN=Policies,') { @(Get-SysvolPlaceNames -Paths @("\Policies\$($Matches[1])\x") -DomainDn $DomainDn)[0] } else { 'una GPO' } }
    $policies = "CN=Policies,CN=System,$DomainDn"
    foreach ($package in @(Get-ADObject -SearchBase $policies -LDAPFilter '(objectClass=packageRegistration)' -Properties displayName, msiFileList, packageFlags -ErrorAction Stop)) {
        # 0x80 y 0x100: ya quitado de la GPO (AD conserva el objeto); no se instala ni sale en el editor
        if ([int]$package.packageFlags -band 0x180) { continue }
        if ((@($package.msiFileList) -join "`n") -match $pattern) { $texts.Add("instalación de software '$($package.displayName)' ($(& $gpoOf $package.DistinguishedName))") }
    }
    foreach ($printer in @(Get-ADObject -SearchBase $policies -LDAPFilter '(objectClass=msPrint-ConnectionPolicy)' -Properties uNCName -ErrorAction Stop)) {
        if ("$($printer.uNCName)" -match "$($pattern.TrimEnd('\'))(\\|$)") { $texts.Add("impresora desplegada $($printer.uNCName) ($(& $gpoOf $printer.DistinguishedName))") }
    }
    $queueFilter = '(&(objectCategory=printQueue)(|' + (@(foreach ($name in @($Names | Where-Object { $_ })) { "(uNCName=\5c\5c$(ConvertTo-LdapFilterText $name)\5c*)" }) -join '') + '))'
    $queues = @(Get-ADObject -SearchBase $DomainDn -LDAPFilter $queueFilter -Properties uNCName -ErrorAction Stop | ForEach-Object { "$($_.uNCName)" })
    if ($queues.Count -gt 0) { $texts.Add("impresoras publicadas en AD: $(Join-SpanishList @($queues) -Max 5)") }
    return @($texts)
}

# Espacios de nombres DFS de dominio con destinos en un servidor (se busca por sus nombres), leídos de AD. Path: ruta del
# espacio o de la carpeta. Only: $true si no tiene otro destino en línea; $null si no se sabe.
function Get-DfsNamespaceTargets {
    param([Parameter(Mandatory)][string]$DomainDn, [Parameter(Mandatory)][string]$DnsRoot, [Parameter(Mandatory)][string[]]$Names)
    $uncPattern = '\\\\(' + (@($Names | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\\'
    # En los espacios de nombres en modo Windows 2000, los destinos de las carpetas están en un binario (pKT): el nombre de
    # cada servidor va en UTF-16, con su longitud en bytes delante
    $pktPattern = '(' + (@($Names | ForEach-Object { [regex]::Escape("$([char](2 * $_.Length))$_") }) -join '|') + ')'
    $dfsBase = "CN=Dfs-Configuration,CN=System,$DomainDn"
    try {
        foreach ($namespace in @(Get-ADObject -SearchBase $dfsBase -LDAPFilter '(objectClass=fTDfs)' -Properties remoteServerName, pKT -ErrorAction Stop)) {
            $blob = $namespace.pKT
            $roots = @(@($namespace.remoteServerName) | Where-Object { "$_" -like '\\*' })
            $mine = @($roots | Where-Object { $_ -match $uncPattern })
            if ($mine.Count -gt 0) { [PSCustomObject]@{ Path = "\\$DnsRoot\$($namespace.Name)"; Only = $roots.Count -eq $mine.Count } }
            elseif ($blob -is [byte[]] -and $blob.Length -gt 1 -and ([Text.Encoding]::Unicode.GetString($blob) -match $pktPattern -or [Text.Encoding]::Unicode.GetString($blob, 1, $blob.Length - 1) -match $pktPattern)) {
                [PSCustomObject]@{ Path = "\\$DnsRoot\$($namespace.Name) (alguna de sus carpetas)"; Only = $null }
            }
        }
        foreach ($dfsObject in @(Get-ADObject -SearchBase $dfsBase -LDAPFilter '(|(objectClass=msDFS-Namespacev2)(objectClass=msDFS-Linkv2))' -Properties 'msDFS-TargetListv2', 'msDFS-LinkPathv2' -ErrorAction Stop)) {
            # Lista de destinos: XML en UTF-16 guardado como binario
            $raw = $dfsObject.'msDFS-TargetListv2'
            $targetText = if ($raw -is [byte[]]) { [Text.Encoding]::Unicode.GetString($raw) } else { "$raw" }
            if ($targetText -notmatch $uncPattern) { continue }
            $all = @([regex]::Matches($targetText, '(?s)<target\b([^>]*)>(.*?)</target>'))
            $others = @($all | Where-Object { $_.Groups[2].Value -notmatch $uncPattern -and $_.Groups[1].Value -notmatch 'state="offline"' })
            $path = if ($dfsObject.'msDFS-LinkPathv2') {
                # El enlace cuelga del objeto de su espacio de nombres: '\\dominio\espacio\carpeta' en lugar de solo '/carpeta'
                $namespaceName = Get-RdnName (@("$($dfsObject.DistinguishedName)" -split '(?<!\\),')[1])
                $linkPath = "$($dfsObject.'msDFS-LinkPathv2')" -replace '/', '\'
                if ($namespaceName -and $namespaceName -ne 'Dfs-Configuration') { "\\$DnsRoot\$namespaceName$linkPath" } else { "enlace $($dfsObject.'msDFS-LinkPathv2')" }
            }
            else { "\\$DnsRoot\$($dfsObject.Name)" }
            [PSCustomObject]@{ Path = $path; Only = $(if ($all.Count -gt 0) { $others.Count -eq 0 } else { $null }) }
        }
    }
    # Sin el contenedor no hay ningún espacio de nombres de dominio
    catch { if ($_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') { throw } }
}

# Servidores de nombres en los que el dominio superior delega un dominio hijo, según el DNS del superior. Names: los servidores;
# Server: a quién se ha preguntado. $null si no se ha podido saber.
function Get-ParentDelegation {
    param([Parameter(Mandatory)][string]$Domain, [Parameter(Mandatory)][string]$Parent)
    $servers = @(Resolve-DnsName -Name $Parent -Type NS -DnsOnly -ErrorAction SilentlyContinue | Where-Object { "$($_.Type)" -eq 'NS' -and "$($_.Name)".TrimEnd('.') -eq $Parent } | ForEach-Object { "$($_.NameHost)".TrimEnd('.') } | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($server in @($servers | Select-Object -First 3)) {
        if (-not (Test-TcpPort -ComputerName $server -Port 53 -TimeoutMs 1000)) { continue }
        try {
            $names = @(Resolve-DnsName -Name $Domain -Type NS -Server $server -DnsOnly -NoRecursion -ErrorAction Stop | Where-Object { "$($_.Type)" -eq 'NS' -and "$($_.Name)".TrimEnd('.') -eq $Domain } | ForEach-Object { "$($_.NameHost)".TrimEnd('.') } | Where-Object { $_ } | Sort-Object -Unique)
            if ($names.Count -gt 0) { return [PSCustomObject]@{ Server = $server; Names = $names } }
        }
        catch { Write-Log INFO "No se pudo leer en $server la delegación de $($Domain): $($_.Exception.Message)" }
    }
    return $null
}

# Si un nombre DNS completo es de los que comparten todos los DCs: el del dominio y los del localizador (gc._msdcs,
# DomainDnsZones, ForestDnsZones). Con el nombre completo da igual que _msdcs sea una zona o una carpeta de la principal. Un
# '@' de otra zona (empresa.com) no lo es: es un nombre que alguien puso a mano.
function Test-LocatorRecordName {
    param([Parameter(Mandatory)][string]$FullName, [Parameter(Mandatory)][string[]]$Domains)
    $name = $FullName.TrimEnd('.')
    foreach ($domainName in $Domains) {
        if ($name -eq $domainName -or @("gc._msdcs.$domainName", "DomainDnsZones.$domainName", "ForestDnsZones.$domainName") -contains $name) { return $true }
    }
    return $false
}

# Configuración de los DCs indicados (RetirementRefsCollector), en local o por WinRM. Data: Short, HostName y Data de cada
# uno; Errors: los que no se han podido leer.
function Read-DcConfigurations {
    param([Parameter(Mandatory)][AllowEmptyCollection()]$Dcs, [Parameter(Mandatory)][string]$LocalFqdn)
    $read = New-Object System.Collections.Generic.List[psobject]
    $failed = New-Object System.Collections.Generic.List[string]
    foreach ($dc in @($Dcs)) {
        $dcShort = $dc.HostName.Split('.')[0]
        try {
            if ($dc.HostName -eq $LocalFqdn) { $data = & $script:RetirementRefsCollector }
            elseif (-not (Test-TcpPort -ComputerName $dc.HostName -Port 5985)) { throw 'no responde por WinRM (5985)' }
            else { $data = Invoke-Command -ComputerName $dc.HostName -ScriptBlock $script:RetirementRefsCollector -ErrorAction Stop }
            $read.Add([PSCustomObject]@{ Short = $dcShort; HostName = $dc.HostName; Data = $data })
        }
        catch { $failed.Add("$dcShort ($($_.Exception.Message))") }
    }
    return [PSCustomObject]@{ Data = $read.ToArray(); Errors = $failed.ToArray() }
}

# Lo que esos DCs tienen configurado hacia el DC $Short, por sus nombres o IPs: servidores DNS de las tarjetas, fuente de
# hora, reenviadores, maestros de zona y opciones DHCP. Devuelve textos.
function Get-DcConfigReferences {
    # -InService: el DC sigue en marcha (opción 102). -OnlyDc: sin él, en el dominio queda un solo DC. -RootPdc: el emulador PDC
    # del dominio raíz, el único que usa un NTP externo
    # -ChildDomain: el dominio no es el raíz del bosque
    param([Parameter(Mandatory)][AllowEmptyCollection()]$DcData, [Parameter(Mandatory)][string]$Short, [string[]]$Names, [string[]]$Ips, [switch]$InService, [switch]$OnlyDc, [switch]$ChildDomain, [string]$RootPdc)
    $texts = New-Object System.Collections.Generic.List[string]
    $localFqdn = Get-LocalFqdn
    $dnsFix = if ($InService) { "Mientras funcione es correcto; $(if ($OnlyDc) { 'antes de retirarlo, pon solo su propia dirección: no quedará otro DC en el dominio' } else { 'cámbialo por otro DC antes de retirarlo' })" }
              elseif ($OnlyDc) { 'Quítalo y deja solo su propia dirección: es el único DC del dominio' }
              else { 'Cámbialo por otro DC' }
    $wordPattern = Get-ServerWordPattern -Names @($Names)
    foreach ($entry in @($DcData)) {
        $data = $entry.Data
        foreach ($line in @($data.DnsClient)) {
            $parts = "$line" -split "`t", 2
            $entryFix = $dnsFix
            if ($OnlyDc -and $data.DnsServer -eq $false) {
                # El único DC que queda, sin un servidor DNS en marcha: apuntarse a sí mismo lo dejaría sin DNS
                $otherServers = @($parts[1] -split ',' | Where-Object { $_ -and $Ips -notcontains $_ -and @($data.Ips) -notcontains $_ -and @('127.0.0.1', '::1') -notcontains $_ })
                $entryFix = if ($otherServers.Count -gt 0) { "$(if ($InService) { 'Mientras funcione es correcto; quítalo antes de retirarlo' } else { 'Quítalo' }) y comprueba que $(Join-SpanishList $otherServers) $(if ($otherServers.Count -eq 1) { 'resuelve' } else { 'resuelven' }) el dominio: $($entry.Short) $(if ($InService) { 'será' } else { 'es' }) su único DC y no tiene un servidor DNS en marcha" }
                            else { "$(if ($InService) { "Mientras funcione es correcto, pero $($entry.Short) será el único DC del dominio y no tiene un servidor DNS en marcha: antes de retirar $Short, instala" } else { "$($entry.Short) es el único DC del dominio y no tiene un servidor DNS en marcha: instala" }) el rol en $($entry.Short) (o habilita su servicio, si ya lo tiene), comprueba que tiene las zonas del dominio y deja solo su propia dirección" }
            }
            foreach ($server in @($parts[1] -split ',' | Where-Object { $_ -and $Ips -contains $_ })) { $texts.Add("$($entry.Short): la tarjeta '$($parts[0])' usa $server ($Short) como servidor DNS. $($entryFix).") }
        }
        # La GPO manda sobre lo configurado en el equipo. Con el tipo NT5DS (jerarquía del dominio) la lista no se usa
        $ntpType = if ($data.NtpPolicyType) { $data.NtpPolicyType } else { "$($data.NtpType)" }
        $ntpText = if ($data.NtpPolicy) { "$($data.NtpPolicy)" } else { "$($data.NtpServer)" }
        $isRootPdc = [bool]($RootPdc -and $entry.HostName -eq $RootPdc)
        $timeFix = Get-TimeFixText -HostName $(if ($entry.HostName -ne $localFqdn) { $entry.HostName }) -External:$isRootPdc
        if (@('NT5DS', 'NoSync') -notcontains $ntpType -and $ntpText -match $wordPattern) {
            $texts.Add("$($entry.Short) toma la hora de $Short (NtpServer: $($ntpText.Trim())). Cámbialo ($(if ($data.NtpPolicy) { 'en la GPO que lo fija' } else { $timeFix })).")
        }
        # Sin nombrarlo en su configuración, puede seguir con él como fuente desde cuando era DC (lo tomó por la jerarquía del dominio)
        elseif (-not $InService -and "$($data.NtpSource)" -match $wordPattern) {
            $texts.Add("$($entry.Short) sigue teniendo como fuente de hora a $Short, que ya no es un DC. $(if ($isRootPdc) { "Es el emulador PDC del dominio raíz: configúrale un NTP externo ($timeFix)" } else { "Buscará otra por sí solo, pero puede tardar horas; para que lo haga ya, ejecuta en él: w32tm /resync /rediscover" }).")
        }
        $forwarderHit = @(@($data.Forwarders) | Where-Object { $Ips -contains $_ })
        if ($forwarderHit.Count -gt 0) {
            $forwarderFix = if (@(@($data.Forwarders) | Where-Object { $_ -and $Ips -notcontains $_ }).Count -gt 0) { "quítalo de los reenviadores$(if ($InService) { ' antes de retirarlo' })" }
                            else { "no tiene otro reenviador. $(if ($InService) { 'Antes de retirarlo, ponle' } else { 'Ponle' }) en su lugar $(if ($ChildDomain) { 'un servidor DNS del dominio superior, o el externo' } else { 'el servidor DNS externo' }) que use la empresa$(if ($InService) { " (mira cuál tiene $Short)" })" }
            $texts.Add("$($entry.Short) reenvía las consultas DNS a $($forwarderHit -join ', ') ($Short): $forwarderFix.")
        }
        foreach ($zoneLine in @($data.ZoneMasters)) {
            $parts = "$zoneLine" -split "`t"
            $masterHit = @(@($parts[2] -split ',') | Where-Object { $Ips -contains $_ })
            if ($masterHit.Count -eq 0) { continue }
            $zoneFix = if (@(@($parts[2] -split ',') | Where-Object { $_ -and $Ips -notcontains $_ }).Count -gt 0) { ": tiene otros; quita este$(if ($InService) { ' antes de retirarlo' })" }
                       elseif ($InService) { ', el único que tiene: cámbialo antes de retirarlo' }
                       elseif ($parts[1] -eq 'Forwarder') { ', el único que tiene: si ya no da servicio de DNS, esos nombres no se resuelven. Pon el servidor que los tenga ahora, o borra el reenviador si ya no hace falta' }
                       else { ", el único que tiene: si ya no da servicio de DNS, no se actualiza y acabará caducando. Pon el servidor que tenga ahora la zona principal; $(if ($parts[1] -eq 'Secondary') { 'si esta es la única copia que queda, conviértela en principal cuanto antes; ' })si ya no se usa, bórrala" }
            $texts.Add("$($entry.Short): $(if ($parts[1] -eq 'Forwarder') { "el reenviador condicional '$($parts[0])'" } else { "la zona '$($parts[0])' ($(Get-ZoneTypeText $parts[1]))" }) usa $($masterHit -join ', ') ($Short) como servidor maestro$($zoneFix).")
        }
        foreach ($optionLine in @($data.DhcpOptions)) {
            $parts = "$optionLine" -split "`t"
            $optionHit = @(@($parts[2] -split ',') | Where-Object { $Ips -contains $_ })
            if ($optionHit.Count -gt 0) {
                $optionName = @{ '6' = 'servidor DNS (006)'; '42' = 'servidor NTP (042)'; '44' = 'servidor WINS (044)' }[$parts[1]]
                $texts.Add("$($entry.Short) (DHCP), $($parts[0]): da $($optionHit -join ', ') ($Short) a los clientes como $optionName. Cámbialo.")
            }
        }
    }
    return @($texts)
}

# Lugar legible de cada ruta de Find-SysvolReferences: "GPO '<nombre>'" o "NETLOGON\<archivo>", sin repetir
function Get-SysvolPlaceNames {
    param([string[]]$Paths, [Parameter(Mandatory)][string]$DomainDn)
    $gpoNames = @{}
    Get-ADObject -SearchBase "CN=Policies,CN=System,$DomainDn" -SearchScope OneLevel -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName -ErrorAction SilentlyContinue |
        ForEach-Object { $gpoNames["$($_.Name)".ToUpper()] = $_.displayName }
    return @($Paths | ForEach-Object {
        if ($_ -match '\\Policies\\(\{[0-9A-Fa-f-]+\})\\') { $guid = $Matches[1].ToUpper(); "GPO '$(if ($gpoNames.ContainsKey($guid)) { $gpoNames[$guid] } else { $guid })'" }
        else { "NETLOGON\$(Split-Path $_ -Leaf)" }
    } | Sort-Object -Unique)
}

# Ficha de un DC anterior a este en el log, en formato fijo, para que la opción 103 la lea cuando ese DC ya esté retirado:
# AD no guarda la IP de un DC retirado. Solo nombre, IPs, versión, tipo, sitio y GUID de su NTDS Settings (nada sensible).
$script:OldDcRecordText = 'Ficha de DC anterior'
function Write-OldDcRecord {
    param([Parameter(Mandatory)]$Dc, [string[]]$Ips, [Parameter(Mandatory)][string]$Source)
    $ipList = @(@($Ips) + @("$($Dc.IPv4Address)", "$($Dc.IPv6Address)") | Where-Object { $_ } | Select-Object -Unique)
    $yesNo = { param($Value) if ($Value) { 'sí' } else { 'no' } }
    Write-Log INFO ("{0} | nombre={1}; ip={2}; so={3}; compilación={4}; rodc={5}; gc={6}; sitio={7}; ntds={8}; origen={9}" -f $script:OldDcRecordText,
        $Dc.HostName, ($ipList -join ','), $Dc.OsName, $Dc.Build, (& $yesNo $Dc.IsReadOnly), (& $yesNo $Dc.IsGlobalCatalog), $Dc.Site, $Dc.NtdsGuid, $Source)
}

# Fichas de DCs anteriores en los logs de este equipo: los de la ejecución en memoria (ProgramData) y los de la ejecución
# desde disco. Una por DC: los datos de la más reciente y las IPs de todas. -MaxAgeDays: solo las de esos días (0 = todas).
function Get-OldDcRecords {
    param([int]$MaxAgeDays = 0)
    $cutoff = if ($MaxAgeDays -gt 0) { (Get-Date).AddDays(-$MaxAgeDays) } else { [datetime]::MinValue }
    $folders = @(@($script:LogFolder, (Join-Path $env:ProgramData 'ConfigNuevoDC\Logs')) | Select-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
    $files = @($folders | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter 'ConfigNuevoDC_*.log' -File -ErrorAction SilentlyContinue } |
        Where-Object { $_.LastWriteTime -ge $cutoff } | ForEach-Object { $_.FullName })
    if ($files.Count -eq 0) { return @() }
    $linePattern = '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) .*?' + [regex]::Escape($script:OldDcRecordText) + ' \| (.+)$'
    $records = @{}
    foreach ($hit in @(Select-String -Path $files -Pattern "$script:OldDcRecordText |" -SimpleMatch -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if ($hit.Line -notmatch $linePattern) { continue }
        $dateText = $Matches[1]
        $fieldText = $Matches[2]
        $date = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($dateText, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$date)) { continue }
        if ($date -lt $cutoff) { continue }
        $fields = @{}
        foreach ($pair in ($fieldText -split '; ')) {
            $kv = $pair -split '=', 2
            if ($kv.Count -eq 2) { $fields[$kv[0].Trim()] = $kv[1].Trim() }
        }
        $hostName = "$($fields['nombre'])".TrimEnd('.')
        if (-not $hostName) { continue }
        $key = $hostName.ToLowerInvariant()
        if (-not $records.ContainsKey($key)) {
            $records[$key] = [PSCustomObject]@{ HostName = $hostName; Short = $hostName.Split('.')[0]; Ips = (New-Object System.Collections.Generic.List[string])
                                                OsName = ''; IsReadOnly = $false; Site = ''; NtdsGuid = ''; Date = [datetime]::MinValue }
        }
        $record = $records[$key]
        foreach ($ip in @("$($fields['ip'])" -split ',')) { if ($ip -and -not $record.Ips.Contains($ip)) { $record.Ips.Add($ip) } }
        if ($date -ge $record.Date) {
            $record.Date = $date
            $record.OsName = "$($fields['so'])"
            $record.IsReadOnly = $fields['rodc'] -eq 'sí'
            $record.Site = "$($fields['sitio'])"
            if ($fields['ntds']) { $record.NtdsGuid = $fields['ntds'] }
        }
    }
    return @($records.Values)
}

# DCs del dominio que este puede sustituir. Reason: 'Anterior' (versión de Windows anterior, por número de compilación),
# 'MismaVersion' (la misma, si este DC se promovió hace menos de 180 días y el otro ya estaba) o 'SinVersion' (AD no la
# tiene). Se calcula una vez por sesión; si no se puede leer, se reintenta al volver al menú, como mucho una vez por minuto.
function Get-OlderDomainControllers {
    if ($null -ne $script:OlderDcs) { return $script:OlderDcs }
    if ($script:OlderDcsRetryAt -and (Get-Date) -lt $script:OlderDcsRetryAt) { return @() }
    $list = @()
    try {
        $localBuild = (Get-OsInfo).Build
        $localFqdn = Get-LocalFqdn
        # NTDS Settings de un DC: su fecha de creación es la de su promoción, y su GUID lo usa la opción 103 para reconocer su
        # alias <GUID>._msdcs cuando ya esté retirado
        $ntdsOf = { param($Dc) try { Get-ADObject -Identity $Dc.NTDSSettingsObjectDN -Properties objectGUID, whenCreated -ErrorAction Stop } catch { $null } }
        $all = @(Get-ADDomainController -Filter * -ErrorAction Stop)
        $self = @($all | Where-Object { $_.HostName -eq $localFqdn }) | Select-Object -First 1
        $selfNtds = if ($self) { & $ntdsOf $self }
        $recentDate = if ($selfNtds -and $selfNtds.whenCreated -and $selfNtds.whenCreated -gt (Get-Date).AddDays(-180)) { $selfNtds.whenCreated } else { $null }
        $list = @($all | Where-Object { $_.HostName -ne $localFqdn } | ForEach-Object {
            $dcItem = $_
            $build = 0
            if ("$($dcItem.OperatingSystemVersion)" -match '\((\d+)\)') { $build = [int]$Matches[1] }
            $reason = if ($build -eq 0) { 'SinVersion' } elseif ($build -lt $localBuild) { 'Anterior' } elseif ($build -eq $localBuild -and $recentDate) { 'MismaVersion' } else { '' }
            if ($reason) {
                $ntds = & $ntdsOf $dcItem
                if ($reason -ne 'MismaVersion' -or ($ntds -and $ntds.whenCreated -and $ntds.whenCreated -lt $recentDate)) {
                    [PSCustomObject]@{ HostName = $dcItem.HostName; OsName = "$($dcItem.OperatingSystem)"; Build = $build; IPv4Address = "$($dcItem.IPv4Address)"
                                       IPv6Address = "$($dcItem.IPv6Address)"; IsReadOnly = [bool]$dcItem.IsReadOnly; IsGlobalCatalog = [bool]$dcItem.IsGlobalCatalog
                                       Site = "$($dcItem.Site)"; NtdsGuid = $(if ($ntds) { "$($ntds.ObjectGUID)" } else { '' }); Reason = $reason }
                }
            }
        } | Sort-Object @{ Expression = { if ($_.Build -eq 0) { [int]::MaxValue } else { $_.Build } } }, HostName)
        Write-Log INFO "DCs del dominio que este puede sustituir: $(if ($list.Count -gt 0) { @($list | ForEach-Object { "$($_.HostName) ($($_.Build), $($_.Reason))" }) -join ', ' } else { 'ninguno' })."
        # Ficha de cada uno en el log: cuando se retire, AD ya no guardará su IP y la opción 103 la leerá de aquí
        foreach ($oldDc in $list) { Write-OldDcRecord -Dc $oldDc -Source 'arranque' }
    }
    catch {
        $script:OlderDcsRetryAt = (Get-Date).AddSeconds(60)
        Write-Log AVISO "No se pudieron leer los DCs del dominio (la opción 102 no se muestra; se reintenta al volver al menú): $($_.Exception.Message)"
        return @()
    }
    $script:OlderDcsRetryAt = $null
    $script:OlderDcs = $list
    return $list
}

# Si la opción 102 se puede usar aquí: en modo limitado, en cualquier DC (analiza el propio, que es el antiguo); en el
# modo completo, solo si el dominio tiene DCs anteriores a este
function Test-DependencyOptionAvailable {
    $context = Get-RunContext
    if (-not $context.IsDC) { return $false }
    if ($context.LegacyOs) { return $true }
    return @(Get-OlderDomainControllers).Count -gt 0
}

# Datos de un DC para la opción 102, leídos en el propio DC: en local (en el DC antiguo en modo limitado, o en este para
# la comparación) o en remoto por WinRM desde el DC nuevo. Autónomo (no usa funciones del script) y compatible con
# PowerShell 3.0. -IncludeUsage lee además los eventos 4768/4769 de los últimos -UsageDays días (como mucho -MaxEvents).
# Unread: partes que no se han podido leer; una lista vacía de una de ellas no significa que no haya nada.
$script:DcFactsCollector = {
    param([int]$UsageDays = 7, [int]$MaxEvents = 100000, [bool]$IncludeUsage = $true)
    $errors = New-Object System.Collections.Generic.List[string]
    $unread = New-Object System.Collections.Generic.List[string]
    $facts = [ordered]@{}
    $ipProps = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $facts.Computer = if ($ipProps.DomainName) { "$($ipProps.HostName).$($ipProps.DomainName)" } else { $env:COMPUTERNAME }
    $domainName = try { "$((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Domain)" } catch { "$($ipProps.DomainName)" }
    $facts.OsCaption = try { "$((Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).Caption)".Trim() } catch { '' }
    # Direcciones propias (IPv4 e IPv6, sin el índice de zona): las conexiones desde ellas son del propio DC
    $ownIps = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" -replace '%\d+$', '' }) + @('::1', '127.0.0.1')
    # Las mismas, sin las de bucle local ni las de enlace local, para la ficha del DC en el log (opción 103)
    $facts.Ips = @($ownIps | Where-Object { $_ -notlike '127.*' -and $_ -ne '::1' -and $_ -notlike 'fe80:*' -and $_ -notlike '169.254.*' } | Select-Object -Unique)
    $reg = { param([string]$Path, [string]$Name) try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null } }

    # Roles y características que no son de AD (hay que migrarlos antes de retirar el DC)
    $interesting = @('DHCP', 'ADCS-Cert-Authority', 'ADCS-Web-Enrollment', 'ADCS-Enroll-Web-Svc', 'ADCS-Online-Cert', 'NPAS', 'WINS', 'Print-Server',
        'FS-DFS-Namespace', 'Web-Server', 'UpdateServices', 'ADFS-Federation', 'ADRMS', 'Fax', 'RemoteAccess', 'Routing', 'DirectAccess-VPN',
        'FS-Resource-Manager', 'Hyper-V', 'WDS', 'ADLDS', 'RDS-Licensing', 'RDS-Connection-Broker', 'RDS-Gateway', 'RDS-RD-Server',
        'ADCS-Device-Enrollment', 'ADCS-Enroll-Web-Pol', 'FS-NFS-Service', 'FS-iSCSITarget-Server', 'FS-SyncShareService', 'FS-Data-Deduplication',
        'Failover-Clustering', 'Windows-Server-Backup', 'VolumeActivation', 'SMTP-Server', 'MSMQ-Server', 'IPAM', 'NLB', 'ServerEssentialsRole')
    $facts.Features = @()
    try {
        Import-Module ServerManager -ErrorAction Stop
        $facts.Features = @(Get-WindowsFeature -ErrorAction Stop | Where-Object { $_.Installed -and $interesting -contains $_.Name } | ForEach-Object { "$($_.Name)|$($_.DisplayName)" })
    }
    catch { $errors.Add("roles y características: $($_.Exception.Message)"); $unread.Add('Features') }

    # Servicios que no son de Windows, en marcha o de inicio automático: agentes (copias, antivirus, supervisión),
    # sincronización con Entra, SQL... Los de C:\Windows se distinguen por el fabricante del ejecutable.
    $facts.ThirdPartyServices = @()
    try {
        $companies = @{}
        $facts.ThirdPartyServices = @(foreach ($service in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            $path = "$($service.PathName)".Trim()
            $isRunning = "$($service.State)" -eq 'Running'
            if (-not $path -or (-not $isRunning -and "$($service.StartMode)" -ne 'Auto')) { continue }
            $exe = if ($path -match '^"([^"]+)"') { $Matches[1] } elseif ($path -match '^(.+?\.exe)(\s|$)') { $Matches[1] } else { ($path -split '\s')[0] }
            $exe = [Environment]::ExpandEnvironmentVariables($exe)
            # Antivirus de Windows y actualizadores de navegadores; el agente de Defender para punto de conexión sí cuenta, si funciona
            if ($exe -match '\\Windows Defender\\|\\EdgeUpdate\\|\\Microsoft\\Edge|GoogleUpdate|Mozilla Maintenance') { continue }
            if ($exe -match 'Advanced Threat Protection' -and -not $isRunning) { continue }
            if ($exe -match '^[a-z]:\\Windows\\' -and $exe -notmatch '^[a-z]:\\Windows\\CCM\\') {
                if (-not $companies.ContainsKey($exe)) { $companies[$exe] = try { "$([System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe).CompanyName)" } catch { 'Microsoft (sin leer)' } }
                if ($companies[$exe] -match 'Microsoft') { continue }
            }
            "$($service.Name)|$($service.DisplayName)$(if (-not $isRunning) { ' (parado, de inicio automático)' })"
        })
        # Sin @() alrededor de todo, una lista vacía ordenada se guarda como $null y luego cuenta como un elemento
        $facts.ThirdPartyServices = @($facts.ThirdPartyServices | Sort-Object)
    }
    catch { $errors.Add("servicios: $($_.Exception.Message)"); $unread.Add('Services') }

    # Tareas programadas propias (las de Windows están en \Microsoft): copias, scripts, sincronizaciones
    $facts.Tasks = @()
    try {
        $facts.Tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object {
            "$($_.TaskPath)" -notlike '\Microsoft\*' -and "$($_.State)" -ne 'Disabled' -and
            "$($_.TaskName)" -notmatch '^(MicrosoftEdgeUpdate|GoogleUpdate|OneDrive|User_Feed_Synchronization|Optimize Start Menu|CreateExplorerShellUnelevatedTask)'
        } | ForEach-Object { "$($_.TaskPath)$($_.TaskName)".TrimStart('\') })
    }
    catch { $errors.Add("tareas programadas: $($_.Exception.Message)"); $unread.Add('Tasks') }

    # Impresoras compartidas y recursos compartidos propios
    $facts.SharedPrinters = @()
    try {
        if ("$((Get-Service -Name Spooler -ErrorAction Stop).Status)" -eq 'Running') {
            $facts.SharedPrinters = @(Get-Printer -ErrorAction Stop | Where-Object { $_.Shared } | ForEach-Object { "$($_.ShareName)" })
        }
    }
    catch { $errors.Add("impresoras: $($_.Exception.Message)"); $unread.Add('Printers') }
    $facts.Shares = @()
    $netlogonPath = $null
    $sysvolPath = $null
    try {
        $shares = @(Get-SmbShare -ErrorAction Stop)
        $netlogonPath = ($shares | Where-Object { $_.Name -eq 'NETLOGON' } | Select-Object -First 1).Path
        $sysvolPath = ($shares | Where-Object { $_.Name -eq 'SYSVOL' } | Select-Object -First 1).Path
        $facts.Shares = @($shares | Where-Object { -not $_.Special -and @('NETLOGON', 'SYSVOL', 'print$') -notcontains $_.Name } | ForEach-Object { "$($_.Name)|$($_.Path)" })
    }
    catch { $errors.Add("recursos compartidos: $($_.Exception.Message)"); $unread.Add('Shares') }

    # DNS: zonas (con su tipo y si están integradas en AD), reenviadores y servidores DNS de las tarjetas
    $facts.DnsServer = $false
    $facts.Zones = @()
    $facts.Forwarders = @()
    $dnsService = Get-Service -Name DNS -ErrorAction SilentlyContinue
    if ($dnsService -and "$($dnsService.Status)" -ne 'Running') {
        # Con el servicio parado sigue siendo servidor DNS, pero no se pueden leer sus zonas
        $facts.DnsServer = $true
        $errors.Add("DNS: su servicio Servidor DNS no está en marcha."); $unread.Add('Zones'); $unread.Add('Forwarders')
    }
    elseif ($dnsService) {
        $facts.DnsServer = $true
        try {
            $facts.Zones = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' } | ForEach-Object {
                [PSCustomObject]@{ Name = "$($_.ZoneName)"; Type = "$($_.ZoneType)"; DsIntegrated = [bool]$_.IsDsIntegrated; Scope = "$($_.ReplicationScope)"; Reverse = [bool]$_.IsReverseLookupZone }
            })
        }
        catch { $errors.Add("zonas DNS: $($_.Exception.Message)"); $unread.Add('Zones') }
        try { $facts.Forwarders = @((Get-DnsServerForwarder -ErrorAction Stop).IPAddress | Where-Object { $_ } | ForEach-Object { "$_" }) }
        catch { $errors.Add("reenviadores DNS: $($_.Exception.Message)"); $unread.Add('Forwarders') }
    }

    # NETLOGON y SYSVOL: archivos de NETLOGON (ruta relativa y tamaño) y versión de cada GPO (GPT.INI). Con más de 20.000
    # archivos no se comparan: la lista quedaría cortada y saldrían diferencias que no existen
    $facts.NetlogonFiles = @()
    if ($netlogonPath -and (Test-Path -LiteralPath $netlogonPath)) {
        $root = "$((Get-Item -LiteralPath $netlogonPath).FullName)".TrimEnd('\')
        $walkErrors = $null
        $facts.NetlogonFiles = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable walkErrors | Select-Object -First 20001 |
            ForEach-Object { "$($_.FullName.Substring($root.Length + 1))|$($_.Length)" })
        if ($facts.NetlogonFiles.Count -gt 20000) { $facts.NetlogonFiles = @(); $errors.Add('NETLOGON: tiene más de 20.000 archivos, no se compara'); $unread.Add('Netlogon') }
        elseif (@($walkErrors).Count -gt 0) { $errors.Add("NETLOGON: $(@($walkErrors).Count) carpeta(s) que no se pueden leer"); $unread.Add('Netlogon') }
    }
    else { $unread.Add('Netlogon'); if ($unread -notcontains 'Shares') { $errors.Add('NETLOGON: no está compartido') } }
    $facts.Gpos = @()
    if (-not $sysvolPath) { $unread.Add('Gpos'); if ($unread -notcontains 'Shares') { $errors.Add('SYSVOL: no está compartido') } }
    if ($sysvolPath -and $domainName) {
        $policies = Join-Path $sysvolPath "$domainName\Policies"
        if (-not (Test-Path -LiteralPath $policies)) { $unread.Add('Gpos'); $errors.Add("GPO: no se encuentra $policies") }
        else {
            $facts.Gpos = @(Get-ChildItem -LiteralPath $policies -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\{[0-9A-Fa-f-]+\}$' } | ForEach-Object {
                $version = ''
                $ini = Join-Path $_.FullName 'GPT.INI'
                if (Test-Path -LiteralPath $ini) {
                    $line = Select-String -LiteralPath $ini -Pattern '^\s*Version\s*=\s*(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1
                    if ($line) { $version = $line.Matches[0].Groups[1].Value }
                }
                "$($_.Name.ToUpper())|$version"
            })
        }
    }

    # Endurecimiento y servicios clave del DC
    $ntds = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    $facts.Build = try { [int](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuildNumber -ErrorAction Stop).CurrentBuildNumber } catch { 0 }
    $facts.LdapEnforce = & $reg $ntds 'LDAPServerEnforceIntegrity'
    $facts.LdapSigning = & $reg $ntds 'LDAPServerIntegrity'
    $facts.ChannelBinding = & $reg $ntds 'LdapEnforceChannelBinding'
    $facts.LmLevel = & $reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
    $facts.Smb1 = $null
    $facts.SmbSigning = $null
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        $facts.Smb1 = [bool]$smb.EnableSMB1Protocol
        $facts.SmbSigning = [bool]$smb.RequireSecuritySignature
    }
    catch { $errors.Add("configuración SMB: $($_.Exception.Message)") }
    $facts.Services = @()
    try {
        $facts.Services = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='DNS' OR Name='Kdc' OR Name='DFSR' OR Name='NtFrs' OR Name='W32Time' OR Name='ADWS' OR Name='Netlogon' OR Name='NTDS'" -ErrorAction Stop |
            ForEach-Object { [PSCustomObject]@{ Name = "$($_.Name)"; State = "$($_.State)"; StartMode = "$($_.StartMode)" } })
    }
    catch { $errors.Add("servicios de DC: $($_.Exception.Message)"); $unread.Add('KeyServices') }

    # Quién lo usa: clientes de Kerberos (4768 y 4769) de los últimos días y sesiones SMB abiertas
    $facts.UsageRead = $IncludeUsage
    $facts.UsageDays = $UsageDays
    $facts.KerberosClients = @()
    $facts.KerberosEvents = 0
    $facts.KerberosLimited = $false
    $facts.KerberosOldest = $null
    $facts.KerberosAudit = $null
    $facts.SecurityOldest = $null
    $facts.SmbClients = @()
    $facts.LdapClients = @()
    if ($IncludeUsage) {
        $ms = [int64]$UsageDays * 86400000
        # Desde cuándo guarda eventos el registro: si es menos que los días pedidos, solo se ha visto esa parte
        try { $facts.SecurityOldest = (Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { }
        # Si se auditan los vales de Kerberos, con auditpol /backup: el valor numérico (última columna) no depende del idioma
        $auditFile = Join-Path $env:TEMP ('ConfigNuevoDC_auditpol_' + [guid]::NewGuid().ToString('N') + '.csv')
        try {
            $null = & "$env:SystemRoot\System32\auditpol.exe" /backup "/file:$auditFile" 2>&1
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $auditFile)) {
                $auditLines = @(Get-Content -LiteralPath $auditFile -ErrorAction Stop | Where-Object { $_ -match '0CCE92(40|42)-69AE-11D9-BED3-505054503030' })
                if ($auditLines.Count -gt 0) { $facts.KerberosAudit = @($auditLines | Where-Object { $_ -match ',([13])\s*$' }).Count -gt 0 }
            }
        }
        catch { }
        finally { Remove-Item -LiteralPath $auditFile -Force -ErrorAction SilentlyContinue }
        # Con EventLogReader, unas diez veces más rápido que Get-WinEvent, que compone el mensaje de cada evento
        $counts = @{}
        $eventCount = 0
        $oldestRead = $null
        $reader = $null
        try {
            $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery -ArgumentList 'Security', ([System.Diagnostics.Eventing.Reader.PathType]::LogName), "*[System[(EventID=4768 or EventID=4769) and TimeCreated[timediff(@SystemTime) <= $ms]]]"
            $query.ReverseDirection = $true
            $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader -ArgumentList $query
            while ($eventCount -lt $MaxEvents) {
                $record = $reader.ReadEvent()
                if ($null -eq $record) { break }
                $eventCount++
                $oldestRead = $record.TimeCreated
                # Dirección del cliente: campo 9 en el 4768 y 6 en el 4769
                $index = if ($record.Id -eq 4768) { 9 } else { 6 }
                $address = if ($record.Properties.Count -gt $index) { "$($record.Properties[$index].Value)" -replace '^::ffff:', '' } else { '' }
                $record.Dispose()
                if (-not $address -or $address -eq '-' -or $address -eq '::1' -or $address -like '127.*' -or $ownIps -contains $address) { continue }
                if ($counts.ContainsKey($address)) { $counts[$address]++ } else { $counts[$address] = 1 }
            }
        }
        catch { $errors.Add("eventos de Kerberos: $($_.Exception.Message)"); $unread.Add('Usage') }
        finally { if ($reader) { $reader.Dispose() } }
        $facts.KerberosClients = @($counts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 30 | ForEach-Object { "$($_.Key)|$($_.Value)" })
        $facts.KerberosClientCount = $counts.Count
        $facts.KerberosEvents = $eventCount
        $facts.KerberosLimited = $eventCount -ge $MaxEvents
        $facts.KerberosOldest = $oldestRead
        # Quién tiene ahora una conexión LDAP abierta con él: aplicaciones, NAS, cortafuegos, impresoras...
        try {
            $facts.LdapClients = @(Get-NetTCPConnection -State Established -ErrorAction Stop |
                Where-Object { @(389, 636, 3268, 3269) -contains [int]$_.LocalPort } | ForEach-Object { ("$($_.RemoteAddress)" -replace '%\d+$', '') -replace '^::ffff:', '' } |
                Where-Object { $_ -notlike '127.*' -and $ownIps -notcontains $_ } | Select-Object -Unique)
        }
        catch { $errors.Add("conexiones LDAP abiertas: $($_.Exception.Message)"); $unread.Add('LdapClients') }
        # Sin las sesiones del propio DC (p. ej., la de este análisis al leer SYSVOL)
        try {
            $facts.SmbClients = @(Get-SmbSession -ErrorAction Stop |
                Where-Object { $ownIps -notcontains ("$($_.ClientComputerName)".Trim('[', ']') -replace '%\d+$', '') } |
                ForEach-Object { "$($_.ClientComputerName)|$($_.ClientUserName)" } | Select-Object -Unique)
        }
        catch { $errors.Add("sesiones SMB: $($_.Exception.Message)"); $unread.Add('SmbClients') }
    }
    $facts.Unread = @($unread)
    $facts.Errors = @($errors)
    New-Object PSObject -Property $facts
}

# Explicación breve de cómo migrar cada rol que no es de AD
$script:FeatureMigrationHints = @{
    'DHCP'                = 'Export-DhcpServer en el antiguo e Import-DhcpServer en el nuevo; después, actualiza el agente de retransmisión (IP helper) de los switches'
    'ADCS-Cert-Authority' = 'la entidad certificadora no se traslada sola: copia de seguridad de la CA y de su clave y restauración en otro servidor con el mismo nombre de CA'
    'Print-Server'        = 'Printbrm (Migración de impresoras) y nuevas GPO o scripts que apunten al nuevo servidor'
    'WINS'                = 'casi nunca hace falta ya: comprueba si algún equipo lo usa antes de montarlo en otro sitio'
    'NPAS'                = 'netsh nps export / import, y actualiza los clientes RADIUS (wifi, VPN) con la nueva IP'
    'FS-DFS-Namespace'    = 'añade el nuevo servidor como servidor de espacios de nombres antes de retirar el antiguo'
}

# Opción 102, apartado 1: dependencias de un DC (el antiguo). $Facts son sus datos (del recolector); el resto se lee en AD,
# en el SYSVOL de este DC (replicado) y en el DNS de este DC. $IsLocal: se analiza el propio DC (modo limitado).
# $New: datos de este DC, si es el que lo sustituye.
function Show-DcDependencies {
    param([Parameter(Mandatory)]$Dc, [Parameter(Mandatory)]$Facts, [bool]$IsLocal, $New)
    $short = $Dc.HostName.Split('.')[0]
    $netbios = if ($short.Length -gt 15) { $short.Substring(0, 15) } else { $short }
    # Todas sus IPs, leídas en él, y todos sus nombres: en uno largo, las rutas suelen usar el NetBIOS (15 letras)
    $ips = @(@($Facts.Ips) + @("$($Dc.IPv4Address)", "$($Dc.IPv6Address)") | Where-Object { $_ -and $_ -ne '::1' -and $_ -notlike '127.*' -and $_ -notlike 'fe80:*' } | Select-Object -Unique)
    $names = @(@($Dc.HostName, $short, $netbios) + $ips | Select-Object -Unique)
    # Una parte que no se ha leído no está vacía: se dice que queda sin comprobar
    $unread = @($Facts.Unread)
    foreach ($failedPart in @($Facts.Errors)) { Write-Status AVISO "no se pudo leer en $($short): $failedPart" }

    # --- Roles, servicios, impresoras y recursos compartidos ---
    Write-Host "  Roles, servicios y recursos" -ForegroundColor DarkCyan
    $features = @($Facts.Features)
    if ($features.Count -gt 0) {
        Write-Status AVISO "$short tiene roles que no son de AD y hay que migrar antes de retirarlo: $(Join-SpanishList @($features | ForEach-Object { ($_ -split '\|', 2)[1] }))."
        foreach ($feature in $features) {
            $featureName = ($feature -split '\|', 2)[0]
            if ($script:FeatureMigrationHints.ContainsKey($featureName)) { Write-Status INFO "$(($feature -split '\|', 2)[1]): $($script:FeatureMigrationHints[$featureName])." -Indent 4 }
        }
    }
    elseif ($unread -contains 'Features') { Write-Status AVISO "roles sin comprobar: mira en él si tiene DHCP, entidad certificadora, impresión u otros." }
    else { Write-Status OK "no tiene roles instalados aparte de los de un DC." }
    $services = @($Facts.ThirdPartyServices)
    if ($services.Count -gt 0) {
        Write-Status INFO "servicios que no son de Windows ($($services.Count)): $(Join-SpanishList @($services | ForEach-Object { ($_ -split '\|', 2)[1] }) -Max 15). Revisa si hay que instalarlos en el nuevo (agentes de copia, antivirus, supervisión, Entra Connect...)."
    }
    $tasks = @($Facts.Tasks)
    if ($tasks.Count -gt 0) {
        Write-Status INFO "tareas programadas propias ($($tasks.Count)): $(Join-SpanishList @($tasks) -Max 10). Revisa si alguna hay que llevarla a otro servidor."
    }
    if (@($Facts.SharedPrinters).Count -gt 0) {
        Write-Status AVISO "comparte impresoras: $(Join-SpanishList @($Facts.SharedPrinters)). Los equipos que las usan dejarán de imprimir al retirarlo."
    }
    if (@($Facts.Shares).Count -gt 0) {
        Write-Status AVISO "tiene carpetas compartidas propias: $(Join-SpanishList @($Facts.Shares | ForEach-Object { $parts = $_ -split '\|', 2; "$($parts[0]) ($($parts[1]))" })). Muévelas y actualiza las rutas (GPO, mapeos, accesos directos) antes de retirarlo."
    }
    elseif ($unread -contains 'Shares') { Write-Status AVISO "carpetas compartidas sin comprobar: míralas en él con Get-SmbShare." }
    else { Write-Status OK "no tiene carpetas compartidas aparte de SYSVOL y NETLOGON." }

    # --- DNS ---
    Write-Host "  DNS" -ForegroundColor DarkCyan
    if (-not $Facts.DnsServer) { Write-Status INFO "no es servidor DNS." }
    else {
        # Lo que ya tiene el nuevo no se pierde. Sin sus zonas (modo limitado, o no leídas), no se sabe si están en otro sitio
        $newZonesRead = [bool]($New -and $New.DnsServer -and @($New.Unread) -notcontains 'Zones')
        $newZones = @{}
        if ($newZonesRead) { foreach ($zone in @($New.Zones | Where-Object { $_ })) { $newZones["$($zone.Name)"] = $zone } }
        $localZones = @($Facts.Zones | Where-Object { $_ -and -not $_.DsIntegrated -and $_.Type -ne 'Forwarder' })
        foreach ($zone in $localZones) {
            $isCopy = $zone.Type -ne 'Primary'
            $twin = $newZones["$($zone.Name)"]
            if ($twin -and $twin.Type -ne 'Primary' -and -not $isCopy) {
                Write-Status FALLO "la zona '$($zone.Name)' está en $short como principal, sin integrar en AD, y en este DC solo como $(Get-ZoneTypeText $twin.Type): al degradar $short, la copia deja de actualizarse y acaba caducando. Conviértela aquí en principal (mejor integrada en AD) antes de retirarlo."
            }
            elseif ($twin) { Write-Status INFO "la zona '$($zone.Name)' ($(Get-ZoneTypeText $zone.Type)) no está integrada en AD, pero también está en este DC." }
            elseif (-not $newZonesRead) {
                Write-Status $(if ($isCopy) { 'AVISO' } else { 'FALLO' }) "la zona '$($zone.Name)' ($(Get-ZoneTypeText $zone.Type)) no está integrada en AD: $short la pierde al degradarlo. Comprueba que está también en otro servidor DNS$(if (-not $isCopy) { ' o intégrala en AD' })."
            }
            elseif ($isCopy) { Write-Status AVISO "la zona '$($zone.Name)' ($(Get-ZoneTypeText $zone.Type)) es una copia de otro servidor que está en $short y no en este DC. Créala aquí, con los mismos servidores maestros, antes de retirarlo." }
            else { Write-Status FALLO "la zona '$($zone.Name)' ($(Get-ZoneTypeText $zone.Type)) no está integrada en AD: solo existe en $short y desaparece al degradarlo. Intégrala en AD o créala en el nuevo." }
        }
        $localForwarders = @($Facts.Zones | Where-Object { $_ -and -not $_.DsIntegrated -and $_.Type -eq 'Forwarder' -and -not $newZones.ContainsKey("$($_.Name)") })
        if ($localForwarders.Count -gt 0) {
            $forwarderText = if ($newZonesRead) { "reenviadores condicionales que están en $short y no en este DC" } else { "reenviadores condicionales de $short que no están guardados en AD" }
            Write-Status AVISO "$($forwarderText): $(Join-SpanishList @($localForwarders | ForEach-Object { $_.Name })). Créalos en el nuevo (o guárdalos en AD)."
        }
        if ($unread -contains 'Zones') { Write-Status AVISO "zonas DNS sin comprobar: mira en él si tiene alguna que no esté integrada en AD (desaparece al degradarlo)." }
        elseif (@($Facts.Zones | Where-Object { $_ -and -not $_.DsIntegrated }).Count -eq 0) { Write-Status OK "todas sus zonas y reenviadores condicionales están integrados en AD." }
        elseif ($localZones.Count -eq 0 -and $localForwarders.Count -eq 0) { Write-Status OK "los reenviadores condicionales que no están guardados en AD también están en este DC." }
        if (@($Facts.Forwarders).Count -gt 0) { Write-Status INFO "reenviadores: $(@($Facts.Forwarders) -join ', '). Comprueba que el nuevo tiene los mismos ($(if ($IsLocal) { 'opción 5 en él' } else { 'apartado de diferencias u opción 5' }))." }
    }

    # --- Roles FSMO y lo que los demás DCs toman de él ---
    Write-Host "  Roles FSMO y configuración de los demás DCs" -ForegroundColor DarkCyan
    $domain = $null
    $forest = $null
    try {
        $domain = Get-LocalDomain
        $forest = Get-ADForest -ErrorAction Stop
        $fsmo = @(
            if ($forest.SchemaMaster -eq $Dc.HostName) { 'maestro de esquema' }
            if ($forest.DomainNamingMaster -eq $Dc.HostName) { 'maestro de nombres de dominio' }
            if ($domain.PDCEmulator -eq $Dc.HostName) { 'emulador PDC' }
            if ($domain.RIDMaster -eq $Dc.HostName) { 'maestro de RID' }
            if ($domain.InfrastructureMaster -eq $Dc.HostName) { 'maestro de infraestructura' }
        )
        if ($fsmo.Count -gt 0) { Write-Status AVISO "tiene roles FSMO: $(Join-SpanishList $fsmo). Traspásalos a otro DC antes de retirarlo (Move-ADDirectoryServerOperationMasterRole)$(if ($fsmo -contains 'emulador PDC') { '. Con el rol de emulador PDC cambia quién da la hora: revísala después en el nuevo (opción 6)' })." }
        else { Write-Status OK "no tiene roles FSMO." }
    }
    catch { Write-Status AVISO "no se pudieron leer los roles FSMO: $($_.Exception.Message)" }
    try {
        $otherDcs = @(Get-ADDomainController -Filter * -ErrorAction Stop | Where-Object { $_.HostName -ne $Dc.HostName } | Sort-Object HostName)
        $configFound = $false
        $configs = Read-DcConfigurations -Dcs $otherDcs -LocalFqdn (Get-LocalFqdn)
        foreach ($text in @(Get-DcConfigReferences -DcData $configs.Data -Short $short -Names $names -Ips $ips -InService -OnlyDc:($otherDcs.Count -eq 1) -ChildDomain:([bool]($domain -and $forest -and $domain.DNSRoot -ne $forest.RootDomain)) -RootPdc $(if ($domain -and $forest -and $domain.DNSRoot -eq $forest.RootDomain) { $domain.PDCEmulator }))) { Write-Status AVISO $text; $configFound = $true }
        foreach ($entry in @($configs.Data)) { foreach ($failedPart in @($entry.Data.Errors)) { Write-Status AVISO "$($entry.Short): no se pudo leer $failedPart" } }
        if ($configs.Errors.Count -gt 0) { Write-Status AVISO "sin comprobar lo que toman de $short estos DCs: $(Join-SpanishList $configs.Errors)." }
        if ($otherDcs.Count -eq 0) { Write-Status AVISO "es el único DC del dominio: no se puede retirar hasta que haya otro." }
        $fullyRead = @($configs.Data | Where-Object { @($_.Data.Errors | Where-Object { $_ }).Count -eq 0 })
        if (-not $configFound -and $fullyRead.Count -gt 0) { Write-Status OK "$(Join-SpanishList @($fullyRead | ForEach-Object { $_.Short })) no lo tiene$(if ($fullyRead.Count -gt 1) { 'n' }) configurado como DNS, fuente de hora, reenviador, maestro de zona ni en ámbitos DHCP." }
        if ($forest -and @($forest.Domains).Count -gt 1) {
            try {
                $unseenDcs = @(Get-OtherDomainDcNames -Topology (Get-DcTopology) -Known (@($otherDcs | ForEach-Object { "$($_.HostName)" }) + @("$($Dc.HostName)")))
                if ($unseenDcs.Count -gt 0) { Write-Status AVISO "no se ha leído la configuración de los DCs de los demás dominios ($(Join-SpanishList $unseenDcs -Max 5)): pueden usar $short como reenviador DNS, fuente de hora o maestro de zona. Compruébalo en ellos antes de retirarlo: reenviadores, con la opción 5; hora, con la 6; zonas secundarias, en su consola DNS." }
            }
            catch { Write-Status AVISO "no se ha podido saber qué DCs hay en los demás dominios ($($_.Exception.Message)): comprueba que ninguno usa $short como reenviador DNS, fuente de hora o maestro de zona." }
        }
    }
    catch { Write-Status AVISO "no se pudo revisar la configuración de los demás DCs: $($_.Exception.Message)" }

    # --- SPN no estándar en su cuenta de equipo ---
    Write-Host "  Cuenta de equipo y referencias" -ForegroundColor DarkCyan
    try {
        $computer = Get-ADComputer -Filter "DNSHostName -eq '$($Dc.HostName)'" -Properties servicePrincipalName -ErrorAction Stop | Select-Object -First 1
        if (-not $computer) { $computer = Get-ADComputer -Filter "SamAccountName -eq '$netbios`$'" -Properties servicePrincipalName -ErrorAction Stop | Select-Object -First 1 }
        $standard = @('HOST', 'ldap', 'GC', 'DNS', 'RestrictedKrbHost', 'E3514235-4B06-11D1-AB04-00C04FC2DCD2', 'Dfsr-12F9A27C-BF97-4787-9364-D31B6C55EB04',
                      'NtFrs-88f5d2bd-b646-11d2-a6d3-00c04fc9b232', 'TERMSRV', 'WSMAN',
                      # Lo pone Exchange en todos los catálogos globales
                      'exchangeAB')
        # RPC/<GUID del objeto NTDS Settings>._msdcs.<bosque> también es de un DC (replicación)
        $extra = @(@($computer.servicePrincipalName) | Where-Object { $_ -and $standard -notcontains ($_ -split '/')[0] -and $_ -notmatch '^RPC/[0-9a-fA-F-]{36}\._msdcs\.' })
        if (-not $computer) { Write-Status AVISO "no se ha encontrado su cuenta de equipo en AD: sus SPN quedan sin comprobar." }
        elseif ($extra.Count -gt 0) {
            Write-Status AVISO "SPN que no son de un DC en su cuenta: $(Join-SpanishList @($extra) -Max 8). Indican servicios instalados (SQL, IIS, Exchange...) o delegaciones que hay que trasladar."
        }
        else { Write-Status OK "su cuenta de equipo solo tiene los SPN de un DC." }
    }
    catch { Write-Status AVISO "no se pudieron leer los SPN de $($short): $($_.Exception.Message)" }

    # --- Grupos de replicación DFS propios (carpetas de datos), aparte del de SYSVOL ---
    if ($computer -and $domain) {
        try {
            $dfsrGroups = @(Get-ADObject -SearchBase "CN=DFSR-GlobalSettings,CN=System,$($domain.DistinguishedName)" -LDAPFilter "(&(objectClass=msDFSR-Member)(msDFSR-ComputerReference=$(ConvertTo-LdapFilterText $computer.DistinguishedName)))" -ErrorAction Stop |
                Where-Object { $_.DistinguishedName -notmatch ',CN=Domain System Volume,CN=DFSR-GlobalSettings,' } |
                ForEach-Object { if ($_.DistinguishedName -match ',CN=Topology,CN=(.+?)(?<!\\),CN=DFSR-GlobalSettings,') { $Matches[1] } } | Sort-Object -Unique)
            if ($dfsrGroups.Count -gt 0) { Write-Status AVISO "replica carpetas de datos con DFS (grupos: $(Join-SpanishList $dfsrGroups)): añade otro servidor a esos grupos y quítalo de ellos antes de retirarlo." }
        }
        catch { if ($_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') { Write-Status AVISO "no se pudieron leer los grupos de replicación DFS: $($_.Exception.Message)" } }
    }
    else { Write-Status AVISO "grupos de replicación DFS de carpetas de datos, sin comprobar: no se pudo leer $(if ($domain) { 'su cuenta de equipo' } else { 'el dominio' })." }

    # --- Referencias a su nombre o IP: usuarios, GPO y NETLOGON, DNS ---
    $filter = '(|' + (@(foreach ($name in $names) { $e = ConvertTo-LdapFilterText $name; "(homeDirectory=*\5c\5c$e\5c*)(profilePath=*\5c\5c$e\5c*)(scriptPath=*\5c\5c$e\5c*)" }) -join '') + ')'
    try {
        $users = @(Get-ADUser -LDAPFilter $filter -Properties homeDirectory, profilePath, scriptPath -ErrorAction Stop)
        if ($users.Count -gt 0) {
            Write-Status AVISO "$(if ($users.Count -eq 1) { '1 usuario tiene' } else { "$($users.Count) usuarios tienen" }) la carpeta personal, el perfil móvil o el script de inicio en \\$($short): $(Join-SpanishList @($users | ForEach-Object { $_.SamAccountName }) -Max 8)."
        }
        $terminalUsers = @(Get-TerminalProfileUsers -Names $names)
        if ($terminalUsers.Count -gt 0) {
            Write-Status AVISO "$(if ($terminalUsers.Count -eq 1) { '1 usuario tiene' } else { "$($terminalUsers.Count) usuarios tienen" }) el perfil o la carpeta de Escritorio remoto en \\$($short): $(Join-SpanishList @($terminalUsers | ForEach-Object { $_.SamAccountName }) -Max 8)."
        }
        if ($users.Count -eq 0 -and $terminalUsers.Count -eq 0) { Write-Status OK "ningún usuario tiene la carpeta personal, el perfil móvil o el script de inicio en $short." }
    }
    catch { Write-Status AVISO "no se pudieron buscar los usuarios que usan $($short): $($_.Exception.Message)" }

    # GPO y NETLOGON: en la copia de SYSVOL del DC analizado (si no replica bien, la de este DC no tiene lo mismo)
    try {
        if (-not $domain) { $domain = Get-LocalDomain }
        if ($IsLocal) {
            $candidateRoots = @((Join-Path (Get-LocalSharePath 'SYSVOL') "$($domain.DNSRoot)\Policies"), (Get-LocalSharePath 'NETLOGON'))
        }
        else { $candidateRoots = @("\\$($Dc.HostName)\SYSVOL\$($domain.DNSRoot)\Policies", "\\$($Dc.HostName)\NETLOGON") }
        $roots = @($candidateRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
        if ($roots.Count -eq 0) { throw 'no se encuentran las carpetas de SYSVOL y NETLOGON' }
        # Y en la copia de este DC: si SYSVOL no replica bien, puede tener GPO o scripts que el otro no tiene
        $localRoots = @(if (-not $IsLocal) {
            foreach ($shareName in 'SYSVOL', 'NETLOGON') {
                try {
                    $localRoot = Get-LocalSharePath $shareName
                    if ($shareName -eq 'SYSVOL') { $localRoot = Join-Path $localRoot "$($domain.DNSRoot)\Policies" }
                    if (Test-Path -LiteralPath $localRoot) { $localRoot }
                }
                catch { Write-Log INFO "Dependencias: no se revisa $shareName de este DC: $($_.Exception.Message)" }
            }
        })
        # Y las GPO que a este DC no le han llegado, en el DC que las tenga
        $dcListError = $null
        $dcNames = try { @(Get-ADDomainController -Filter * -ErrorAction Stop | ForEach-Object { "$($_.HostName)" }) } catch { $dcListError = $_.Exception.Message; @("$($Dc.HostName)") }
        $fresher = Get-FresherSysvolRoots -DnsRoot $domain.DNSRoot -OtherDcs @($dcNames | Where-Object { $_ -and $_ -ne (Get-LocalFqdn) } | Sort-Object)
        if ($dcListError -and -not $fresher.Problem) { $fresher.Problem = "no se ha podido leer la lista de DCs ($dcListError)" }
        # Nombre o IP como palabra, no solo en rutas \\servidor: también servidores NTP, DNS o LDAP
        $references = Find-SysvolReferences -Roots @($roots + $localRoots + $fresher.Roots) -Pattern (Get-ServerWordPattern -Names $names)
        if ($fresher.Names.Count -gt 0) { Write-Status INFO "al SYSVOL de este DC no le ha llegado la última versión de $($fresher.Names.Count) GPO ($(Join-SpanishList $fresher.Names -Max 3)): se $(if ($fresher.Names.Count -eq 1) { 'ha' } else { 'han' }) leído en $(Join-SpanishList @($fresher.Dcs | ForEach-Object { $_.Split('.')[0] })). Revisa la replicación de SYSVOL (opción 1)." }
        if ($references.Paths.Count -gt 0) {
            $places = @(Get-SysvolPlaceNames -Paths $references.Paths -DomainDn $domain.DistinguishedName)
            Write-Status AVISO "GPO o scripts de NETLOGON que nombran a $short o usan su IP: $(Join-SpanishList @($places) -Max 10). Revisa rutas, unidades asignadas, impresoras y servidores DNS, NTP o LDAP, y ponles el nuevo servidor o un nombre DFS."
        }
        elseif ($roots.Count -eq $candidateRoots.Count -and -not $references.Skipped -and -not $fresher.Problem) { Write-Status OK "ninguna GPO ni script de NETLOGON nombra a $short ni usa su IP." }
        if ($fresher.Problem) { Write-Status AVISO "las GPO quedan revisadas solo en parte: $($fresher.Problem)." }
        if ($roots.Count -lt $candidateRoots.Count) {
            $missingRoot = if ($roots -contains $candidateRoots[0]) { 'la de NETLOGON' } else { 'la de las GPO' }
            Write-Status AVISO "solo se ha podido revisar una de las dos carpetas: $missingRoot no se encuentra$(if ($references.Paths.Count -eq 0) { "; en la otra nada nombra a $short" })."
        }
        if ($references.Skipped) { Write-Status AVISO "en las GPO y NETLOGON quedan sin revisar $($references.Skipped)$(if ($localRoots.Count -gt 0) { ', sumando las copias de los dos DCs' }) (detalle en el log)$(if ($references.Paths.Count -eq 0) { "; en lo demás nada nombra a $short" })." }
    }
    catch { Write-Status AVISO "no se pudieron revisar las GPO y NETLOGON: $($_.Exception.Message)" }
    if ($domain) {
        try {
            $adPaths = @(Get-AdPathReferences -Names $names -DomainDn $domain.DistinguishedName)
            if ($adPaths.Count -gt 0) { Write-Status AVISO "en AD hay rutas a $($short): $(Join-SpanishList @($adPaths) -Max 8). Cámbialas o quítalas antes de retirarlo." }
            else { Write-Status OK "ninguna instalación de software ni impresora de AD apunta a $short." }
        }
        catch { Write-Status AVISO "no se pudieron revisar el software y las impresoras publicados en AD: $($_.Exception.Message)" }
        try {
            $dfsTargets = @(Get-DfsNamespaceTargets -DomainDn $domain.DistinguishedName -DnsRoot $domain.DNSRoot -Names @($Dc.HostName, $short, $netbios | Select-Object -Unique))
            $onlyTargets = @($dfsTargets | Where-Object { $_.Only } | ForEach-Object { $_.Path })
            $otherTargets = @($dfsTargets | Where-Object { -not $_.Only } | ForEach-Object { $_.Path })
            if ($onlyTargets.Count -gt 0) { Write-Status AVISO "es el único destino de estas rutas DFS, que dejan de abrirse al retirarlo: $(Join-SpanishList $onlyTargets -Max 8). Añade antes otro servidor como destino, con los datos copiados, y quita a $short (Administración de DFS)." }
            if ($otherTargets.Count -gt 0) { Write-Status AVISO "tiene destinos en estas rutas DFS: $(Join-SpanishList $otherTargets -Max 8). Comprueba que cada una tiene otro destino en marcha y quita los de $short (Administración de DFS)." }
            if ($dfsTargets.Count -eq 0) { Write-Status OK "ningún espacio de nombres DFS del dominio tiene destinos en $short." }
        }
        catch { Write-Status AVISO "no se pudieron revisar los espacios de nombres DFS: $($_.Exception.Message)" }
    }
    else { Write-Status AVISO 'software e impresoras publicados en AD y espacios de nombres DFS, sin comprobar: no se pudo leer el dominio.' }

    # Otros nombres DNS que apuntan a él: en el servidor DNS del DC analizado (tiene también sus zonas fuera de AD); si no
    # es servidor DNS o no responde, en el de este DC
    $dnsTarget = @{}
    if (-not $IsLocal) {
        try { $null = Get-DnsServerZone -ComputerName $Dc.HostName -ErrorAction Stop | Select-Object -First 1; $dnsTarget = @{ ComputerName = $Dc.HostName } } catch { }
    }
    $dnsService = Get-Service -Name DNS -ErrorAction SilentlyContinue
    $delegationText = "Al retirarlo, quien siga esa delegación no podrá resolver esos nombres: añade antes en ella otro servidor DNS que tenga esa zona y quita a $short (consola DNS, propiedades de la delegación)."
    if ($dnsTarget.Count -eq 0 -and -not ($dnsService -and "$($dnsService.Status)" -eq 'Running')) { Write-Status AVISO "otros nombres DNS que apunten a $short y delegaciones en él, sin comprobar: ni él ni este DC atienden como servidor DNS." }
    else {
        try {
            $soleDelegations = New-Object System.Collections.Generic.List[string]
            $sharedDelegations = New-Object System.Collections.Generic.List[string]
            $aliases = New-Object System.Collections.Generic.List[string]
            $unreadZones = New-Object System.Collections.Generic.List[string]
            $domainNames = @(if ($forest) { $forest.Domains } else { Get-HostDomain $Dc.HostName })
            $zones = @(Get-DnsServerZone @dnsTarget -ErrorAction Stop | Where-Object { "$($_.ZoneType)" -eq 'Primary' -and -not $_.IsReverseLookupZone -and -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' })
            foreach ($zone in $zones) {
                try { $records = @(foreach ($type in 'CNAME', 'A', 'AAAA', 'SRV', 'NS') { Get-DnsServerResourceRecord @dnsTarget -ZoneName $zone.ZoneName -RRType $type -ErrorAction Stop }) }
                catch { $unreadZones.Add("$($zone.ZoneName)"); Write-Log INFO "No se pudieron leer los registros de $($zone.ZoneName): $($_.Exception.Message)"; continue }
                # Nombres delegados (los NS de la propia zona los pone y los quita AD)
                foreach ($delegation in @($records | Where-Object { "$($_.RecordType)" -eq 'NS' -and "$($_.HostName)" -ne '@' } | Group-Object { "$($_.HostName)" })) {
                    $nsServers = @($delegation.Group | ForEach-Object { "$($_.RecordData.NameServer)".TrimEnd('.') } | Select-Object -Unique)
                    if ($nsServers -notcontains $Dc.HostName) { continue }
                    if ($nsServers.Count -eq 1) { $soleDelegations.Add("$($delegation.Name).$($zone.ZoneName)") } else { $sharedDelegations.Add("$($delegation.Name).$($zone.ZoneName)") }
                }
                foreach ($rr in $records) {
                    if ("$($rr.RecordType)" -eq 'NS') { continue }
                    $fullName = if ("$($rr.HostName)" -eq '@') { "$($zone.ZoneName)" } else { "$($rr.HostName).$($zone.ZoneName)" }
                    if ("$($rr.RecordType)" -eq 'SRV') {
                        # Los del localizador de DCs los registra y los borra el propio DC; los demás (KMS, telefonía...), no
                        if ("$($rr.RecordData.DomainName)".TrimEnd('.') -eq $Dc.HostName -and "$($rr.HostName)" -notmatch '^_(ldap|kerberos|kpasswd|gc)(\.|$)') { $aliases.Add("$fullName (SRV)") }
                        continue
                    }
                    if ("$($rr.RecordType)" -eq 'CNAME') {
                        # <GUID>._msdcs es su alias de replicación: lo registra el propio DC
                        if ("$($rr.RecordData.HostNameAlias)".TrimEnd('.') -eq $Dc.HostName -and $fullName -notmatch '^[0-9a-fA-F-]{36}\._msdcs\.') { $aliases.Add("$fullName (alias)") }
                        continue
                    }
                    $address = if ("$($rr.RecordType)" -eq 'A') { "$($rr.RecordData.IPv4Address)" } else { "$($rr.RecordData.IPv6Address)" }
                    if ($ips -notcontains $address -or $fullName -eq $Dc.HostName -or (Test-LocatorRecordName -FullName $fullName -Domains $domainNames)) { continue }
                    $aliases.Add("$fullName ($("$($rr.RecordType)"))")
                }
            }
            if ($unreadZones.Count -gt 0) { Write-Status AVISO "zonas DNS que no se han podido leer: $(Join-SpanishList $unreadZones)." }
            if ($aliases.Count -gt 0) {
                Write-Status AVISO "otros nombres DNS apuntan a $($short): $(Join-SpanishList @($aliases) -Max 10). Los clientes los usan: muévelos al nuevo antes de retirarlo."
            }
            elseif ($unreadZones.Count -eq 0) { Write-Status OK "ningún alias, registro A o AAAA con otro nombre ni SRV de otro servicio apunta a $short." }
            if ($soleDelegations.Count -gt 0) { Write-Status AVISO "es el único servidor DNS en el que está$(if ($soleDelegations.Count -gt 1) { 'n' }) delegado$(if ($soleDelegations.Count -gt 1) { 's' }) $(Join-SpanishList $soleDelegations -Max 6). $delegationText" }
            if ($sharedDelegations.Count -gt 0) { Write-Status INFO "es uno de los servidores DNS en los que está$(if ($sharedDelegations.Count -gt 1) { 'n' }) delegado$(if ($sharedDelegations.Count -gt 1) { 's' }) $(Join-SpanishList $sharedDelegations -Max 6): al retirarlo, quítalo de la delegación (consola DNS)." }
        }
        catch { Write-Status AVISO "no se pudieron revisar los registros DNS que apuntan a $($short): $($_.Exception.Message)" }
    }

    # Delegación de este dominio en el superior: la que crea la promoción del primer DC solo lleva ese DC
    if ($domain -and "$($domain.ParentDomain)" -and $Facts.DnsServer) {
        $parentDelegation = Get-ParentDelegation -Domain $domain.DNSRoot -Parent "$($domain.ParentDomain)"
        if (-not $parentDelegation) { Write-Status INFO "no se ha podido leer en el DNS de $($domain.ParentDomain) a qué servidores delega $($domain.DNSRoot): si $short es el único, añade otro antes de retirarlo." }
        elseif ($parentDelegation.Names -contains $Dc.HostName) {
            if ($parentDelegation.Names.Count -eq 1) { Write-Status AVISO "es el único servidor DNS en el que $($domain.ParentDomain) delega $($domain.DNSRoot) (según $($parentDelegation.Server.Split('.')[0])). $delegationText" }
            else { Write-Status INFO "es uno de los servidores DNS en los que $($domain.ParentDomain) delega $($domain.DNSRoot): al retirarlo, quítalo de la delegación, en el DNS de $($domain.ParentDomain)." }
        }
        else { Write-Status OK "$($domain.ParentDomain) no delega $($domain.DNSRoot) en $short (según $($parentDelegation.Server.Split('.')[0]))." }
    }

    # --- Quién lo sigue usando ---
    if ($Facts.UsageRead) {
        Write-Host "  Quién lo usa (últimos $($Facts.UsageDays) días)" -ForegroundColor DarkCyan
        $dcIps = @{}
        try { foreach ($dcItem in @(Get-ADDomainController -Filter * -ErrorAction Stop)) { foreach ($address in @($dcItem.IPv4Address, $dcItem.IPv6Address)) { if ($address) { $dcIps["$address"] = $dcItem.HostName.Split('.')[0] } } } } catch { }
        # Las demás direcciones de los otros DCs, ya leídas en ellos con su configuración
        if ($configs) { foreach ($entry in @($configs.Data)) { foreach ($address in @($entry.Data.Ips)) { if ($address) { $dcIps["$address"] = $entry.Short } } } }
        # Y los DCs de los demás dominios del bosque: sin su nombre parecerían un equipo o una aplicación cualquiera
        if ($domain -and $forest -and @($forest.Domains).Count -gt 1) {
            $forestDcs = (Get-OtherDomainDcAddresses -DomainDn $domain.DistinguishedName).Map
            foreach ($address in @($forestDcs.Keys)) { if (-not $dcIps.ContainsKey($address)) { $hostPart, $domainPart = "$($forestDcs[$address])" -split '\.', 2; $dcIps[$address] = "$hostPart, de $domainPart" } }
        }
        # En el modo completo, las conexiones desde este DC son las de la consola (esta opción lee los datos del otro)
        $dcLabel = { param([string]$Address) if (-not $IsLocal -and $dcIps[$Address] -eq (Get-LocalFqdn).Split('.')[0]) { 'este DC' } else { "$($dcIps[$Address]), DC" } }
        # El registro se recicla: si no llega a los días pedidos, se dice desde cuándo hay datos
        $partialKerberos = $false
        $partialLog = $Facts.SecurityOldest -and $Facts.SecurityOldest -gt (Get-Date).AddDays(-$Facts.UsageDays).AddHours(1)
        if ($partialLog) {
            Write-Status AVISO "su registro de seguridad solo tiene datos desde el $($Facts.SecurityOldest.ToString('dd/MM/yyyy HH:mm')): quien lo usó antes no aparece. Amplía el tamaño del registro o repite esta opción otro día."
        }
        # La auditoría puede llevar activa menos tiempo que el que guarda el registro
        elseif ([int]$Facts.KerberosEvents -gt 0 -and -not $Facts.KerberosLimited -and $Facts.KerberosOldest -and $Facts.KerberosOldest -gt (Get-Date).AddDays(1 - $Facts.UsageDays)) {
            $partialKerberos = $true
            Write-Status AVISO "sus eventos de Kerberos empiezan el $($Facts.KerberosOldest.ToString('dd/MM/yyyy HH:mm')), aunque el registro de seguridad llega más atrás: puede que su auditoría se activara entonces o que el DC estuviera apagado. Quien lo usó antes no aparece."
        }
        $clients = @($Facts.KerberosClients)
        if ($unread -contains 'Usage') { Write-Status AVISO "sin comprobar quién se autentica contra él: no se pudieron leer sus eventos de Kerberos." }
        elseif ($Facts.KerberosEvents -eq 0) {
            if ($Facts.KerberosAudit -eq $false) { Write-Status AVISO "no se sabe quién se autentica contra él: su auditoría de Kerberos está desactivada (la opción 10$(if (Test-LegacyDc) { ', en el DC nuevo,' }) explica cómo activarla)." }
            elseif ($Facts.KerberosAudit -and $partialLog) { Write-Status INFO "la auditoría de Kerberos está activa y desde entonces no hay eventos 4768/4769, pero no basta para decir que nadie lo usa." }
            elseif ($Facts.KerberosAudit) { Write-Status INFO "la auditoría de Kerberos está activa y no hay eventos 4768/4769 de esos días: nadie se ha autenticado contra él." }
            else { Write-Status INFO "no hay eventos 4768/4769 de esos días y no se ha podido leer si la auditoría de Kerberos está activa: puede que nadie lo use o que no se registre." }
        }
        elseif ($clients.Count -eq 0) {
            if ($partialLog -or $partialKerberos -or $Facts.KerberosLimited) {
                Write-Status INFO "$(if ($Facts.KerberosLimited -and $Facts.KerberosOldest) { "en los eventos más recientes (desde el $($Facts.KerberosOldest.ToString('dd/MM/yyyy HH:mm')))" } else { 'en lo que guarda su registro' }), solo se ha autenticado contra él el propio DC ($($Facts.KerberosEvents) eventos 4768/4769), pero no basta para decir que ningún otro equipo lo usa: repite esta opción otro día."
            }
            else { Write-Status INFO "en esos días solo se ha autenticado contra él el propio DC ($($Facts.KerberosEvents) eventos 4768/4769): ningún otro equipo lo usa para Kerberos." }
        }
        else {
            $sample = if ($Facts.KerberosLimited) { " (muestra: los $($Facts.KerberosEvents) eventos más recientes, desde el $($Facts.KerberosOldest.ToString('dd/MM/yyyy HH:mm')))" } else { '' }
            $clientText = @($clients | Select-Object -First 15 | ForEach-Object {
                $parts = $_ -split '\|'
                $label = if ($dcIps.ContainsKey($parts[0])) { "$($parts[0]) ($(& $dcLabel $parts[0]))" } else { $parts[0] }
                "$($label): $(Format-Times $parts[1])"
            })
            Write-Status INFO "equipos que se autentican contra él (Kerberos)$($sample): $(Join-SpanishList $clientText)$(if ([int]$Facts.KerberosClientCount -gt 15) { ", de un total de $($Facts.KerberosClientCount)" })."
            $nonDc = @($clients | Where-Object { -not $dcIps.ContainsKey(($_ -split '\|')[0]) })
            if ($nonDc.Count -gt 0) {
                Write-Status INFO "Cuando el nuevo esté listo, esos equipos lo usarán solos (localizador de DCs), salvo los que tengan su IP configurada a mano: DNS de las tarjetas, ámbito DHCP, aplicaciones con LDAP fijo." -Indent 4
            }
        }
        $ldapClients = @(@($Facts.LdapClients) | ForEach-Object { if ($dcIps.ContainsKey("$_")) { "$_ ($(& $dcLabel "$_"))" } else { "$_" } })
        if ($ldapClients.Count -gt 0) {
            Write-Status INFO "conexiones LDAP abiertas ahora: $(Join-SpanishList @($ldapClients) -Max 10). Si alguna es de una aplicación, un NAS o un cortafuegos, mira si tiene configurado $short por nombre o IP."
        }
        $smbClients = @($Facts.SmbClients)
        if ($smbClients.Count -gt 0) {
            Write-Status INFO "sesiones SMB abiertas ahora: $(Join-SpanishList @($smbClients | ForEach-Object { $parts = $_ -split '\|'; $address = $parts[0].Trim('[', ']'); "$($parts[0]) ($(if ($dcIps.ContainsKey($address)) { "$(& $dcLabel $address), " })$($parts[1]))" }) -Max 10)."
        }
        if ($Facts.DnsServer) {
            Write-Status AVISO "aquí no salen los equipos que lo usan como servidor DNS, que suele ser la dependencia principal, ni las aplicaciones que se conectan por NTLM. Para ver los de DNS: en la consola DNS, Propiedades de $short > Registro de depuración, activa los paquetes entrantes de consulta (UDP) durante un día y revisa las IPs del archivo; después, desactívalo."
        }
        else { Write-Status INFO "aquí no salen las aplicaciones que se conectan con él por NTLM." }
    }
}

# Opción 102, apartado 2: diferencias entre el DC antiguo y este. Solo se muestran las diferencias, con su lectura.
function Show-DcComparison {
    param([Parameter(Mandatory)]$Old, [Parameter(Mandatory)]$New, [Parameter(Mandatory)]$OldDc)
    $oldShort = $OldDc.HostName.Split('.')[0]
    $differences = 0
    # Los errores del antiguo ya han salido en el apartado 1. Lo que no se ha leído en uno de los dos no se compara.
    foreach ($failedPart in @($New.Errors)) { Write-Status AVISO "no se pudo leer en este DC: $failedPart" }
    $unread = @(@($Old.Unread) + @($New.Unread) | Where-Object { $_ } | Select-Object -Unique)
    $notCompared = New-Object System.Collections.Generic.List[string]

    # Zonas DNS y reenviadores condicionales
    if ($Old.DnsServer -and -not $New.DnsServer) {
        $differences++
        Write-Status AVISO "$oldShort es servidor DNS y este DC no: los equipos que lo usan como DNS necesitan otro."
    }
    elseif ($Old.DnsServer) {
        $newZoneNames = @($New.Zones | Where-Object { $_ } | ForEach-Object { $_.Name.ToLowerInvariant() })
        if ($unread -contains 'Zones') { $notCompared.Add('las zonas DNS') }
        # Las que no están en AD ya han salido una a una en el apartado 1, con lo que hay que hacer: aquí no se repiten
        $alreadyShown = New-Object System.Collections.Generic.List[string]
        foreach ($zone in @($Old.Zones | Where-Object { $_ -and $unread -notcontains 'Zones' -and $newZoneNames -notcontains $_.Name.ToLowerInvariant() })) {
            $differences++
            if (-not $zone.DsIntegrated) { $alreadyShown.Add("'$($zone.Name)'") }
            elseif ($zone.Type -eq 'Forwarder') {
                Write-Status AVISO "el reenviador condicional '$($zone.Name)' está en $oldShort y no en este DC (está en AD con ámbito '$($zone.Scope)': no llega a este DC)."
            }
            else {
                Write-Status AVISO "la zona '$($zone.Name)' está en $oldShort y no en este DC: su ámbito de replicación ('$($zone.Scope)') no la trae aquí."
            }
        }
        if ($alreadyShown.Count -gt 0) { Write-Status INFO "zonas o reenviadores condicionales que están en $oldShort y no en este DC, sin guardar en AD: $(Join-SpanishList $alreadyShown.ToArray() -Max 10). Lo que hay que hacer con ellos está arriba, en el apartado 1." }
        $oldForwarders = (@($Old.Forwarders) | Sort-Object) -join ', '
        $newForwarders = (@($New.Forwarders) | Sort-Object) -join ', '
        if ($unread -contains 'Forwarders') { $notCompared.Add('los reenviadores DNS') }
        elseif ($oldForwarders -ne $newForwarders) {
            $differences++
            Write-Status INFO "reenviadores distintos: $oldShort usa $(if ($oldForwarders) { $oldForwarders } else { 'solo las sugerencias de raíz' }) y este DC $(if ($newForwarders) { $newForwarders } else { 'solo las sugerencias de raíz' })."
        }
    }

    # NETLOGON y GPO (SYSVOL debe ser igual en los dos)
    $oldFiles = @{}; foreach ($entry in @($Old.NetlogonFiles)) { $parts = $entry -split '\|'; $oldFiles[$parts[0].ToLowerInvariant()] = $parts[1] }
    $newFiles = @{}; foreach ($entry in @($New.NetlogonFiles)) { $parts = $entry -split '\|'; $newFiles[$parts[0].ToLowerInvariant()] = $parts[1] }
    $onlyOld = @($oldFiles.Keys | Where-Object { -not $newFiles.ContainsKey($_) })
    $changed = @($oldFiles.Keys | Where-Object { $newFiles.ContainsKey($_) -and $newFiles[$_] -ne $oldFiles[$_] })
    $onlyNew = @($newFiles.Keys | Where-Object { -not $oldFiles.ContainsKey($_) })
    if ($unread -contains 'Netlogon') { $notCompared.Add('NETLOGON'); $onlyOld = @(); $changed = @(); $onlyNew = @() }
    if ($onlyOld.Count -gt 0 -or $changed.Count -gt 0) {
        $differences++
        $parts = @(
            if ($onlyOld.Count -gt 0) { "$($onlyOld.Count) solo en $oldShort ($(Join-SpanishList $onlyOld -Max 5))" }
            if ($changed.Count -gt 0) { "$($changed.Count) con distinto tamaño ($(Join-SpanishList $changed -Max 5))" }
        )
        Write-Status AVISO "NETLOGON no es igual en los dos: archivos $(Join-SpanishList $parts). Si no se han cambiado hace unos minutos (la replicación tarda), SYSVOL no está replicando bien entre ellos: revisa DFSR o FRS. No retires $oldShort hasta que sean iguales: lo que solo está en él se pierde al degradarlo."
    }
    if ($onlyNew.Count -gt 0) {
        $differences++
        Write-Status INFO "$($onlyNew.Count) archivo(s) de NETLOGON solo están en este DC: $(Join-SpanishList $onlyNew -Max 5)."
    }
    $oldGpos = @{}; foreach ($entry in @($Old.Gpos)) { $parts = $entry -split '\|'; $oldGpos[$parts[0]] = $parts[1] }
    $newGpos = @{}; foreach ($entry in @($New.Gpos)) { $parts = $entry -split '\|'; $newGpos[$parts[0]] = $parts[1] }
    $gpoDiff = @(@($oldGpos.Keys) + @($newGpos.Keys) | Sort-Object -Unique | Where-Object { -not $oldGpos.ContainsKey($_) -or -not $newGpos.ContainsKey($_) -or $oldGpos[$_] -ne $newGpos[$_] })
    if ($unread -contains 'Gpos') { $notCompared.Add('las GPO de SYSVOL') }
    elseif ($gpoDiff.Count -gt 0) {
        $differences++
        # Por su nombre; si AD no lo da (o hay nombres repetidos), por su GUID
        $gpoNames = try { @(Get-SysvolPlaceNames -Paths @($gpoDiff | ForEach-Object { "\Policies\$_\x" }) -DomainDn (Get-LocalDomain).DistinguishedName) } catch { @() }
        if ($gpoNames.Count -ne $gpoDiff.Count) { $gpoNames = $gpoDiff }
        $oneGpoDiff = $gpoDiff.Count -eq 1
        Write-Status AVISO "$($gpoDiff.Count) GPO no $(if ($oneGpoDiff) { 'está' } else { 'están' }) igual en el SYSVOL de los dos (carpeta o versión de GPT.INI): $(Join-SpanishList $gpoNames -Max 5). Si no se $(if ($oneGpoDiff) { 'ha cambiado' } else { 'han cambiado' }) hace unos minutos (la replicación tarda), SYSVOL no está replicando bien entre ellos: revisa DFSR o FRS. No retires $oldShort hasta que $(if ($oneGpoDiff) { 'sea igual' } else { 'sean iguales' }): lo que solo está en él se pierde al degradarlo."
    }

    # Catálogo global
    $newIsGc = try { [bool](Get-ADDomainController -Identity (Get-LocalFqdn) -ErrorAction Stop).IsGlobalCatalog } catch { Write-Log INFO "No se pudo leer si este DC es catálogo global: $($_.Exception.Message)"; $null }
    if ($OldDc.IsGlobalCatalog -and $null -eq $newIsGc) { $notCompared.Add('si este DC es catálogo global') }
    elseif ($OldDc.IsGlobalCatalog -and -not $newIsGc) {
        $differences++
        Write-Status AVISO "$oldShort es catálogo global y este DC no: actívalo aquí antes de retirarlo (inicios de sesión y búsquedas en el bosque)."
    }

    # Endurecimiento: el más estricto en el nuevo puede romper a clientes que hoy usan el antiguo
    # LDAP: lo que cada uno exige de verdad. Windows Server 2025 exige la firma sin tener nada configurado
    $oldLdap = Get-LdapSecurityState -Integrity $Old.LdapSigning -Enforce $Old.LdapEnforce -ChannelBinding $Old.ChannelBinding -Build ([int]$Old.Build)
    $newLdap = Get-LdapSecurityState -Integrity $New.LdapSigning -Enforce $New.LdapEnforce -ChannelBinding $New.ChannelBinding -Build ([int]$New.Build)
    $checks = @(
        @{ Name = 'firma LDAP obligatoria'; Hint = 'comprueba con la opción 10 que nadie se conecta a él por LDAP sin firma'; Old = [int]$oldLdap.SigningRequired; New = [int]$newLdap.SigningRequired; Text = { param($v) if ($v) { 'requerida' } else { 'no requerida' } } }
        @{ Name = 'enlace de canal LDAP'; Hint = 'prueba contra este DC las aplicaciones que se conectan por LDAPS (636)'; Old = [int]$oldLdap.ChannelBinding; New = [int]$newLdap.ChannelBinding; Text = { param($v) @{ 0 = 'no'; 1 = 'cuando se admite'; 2 = 'siempre' }[[int]$v] } }
        @{ Name = 'nivel de LAN Manager'; Hint = 'comprueba con la opción 10 que nadie inicia sesión en él con NTLMv1'; Old = $(if ($null -eq $Old.LmLevel) { 3 } else { [int]$Old.LmLevel }); New = $(if ($null -eq $New.LmLevel) { 3 } else { [int]$New.LmLevel }); Text = { param($v) "$v" } }
    )
    # La configuración SMB solo se compara si se ha podido leer en los dos
    if ($null -ne $Old.Smb1 -and $null -ne $New.Smb1) {
        $checks += @{ Name = 'SMB1'; Hint = 'comprueba que ningún equipo antiguo (escáneres, NAS, Windows XP) abre sus carpetas con SMB1; la opción 10 lo muestra si su Windows puede registrarlo'; Old = [int](-not $Old.Smb1); New = [int](-not $New.Smb1); Text = { param($v) if ($v) { 'deshabilitado' } else { 'habilitado' } } }
        $checks += @{ Name = 'firma SMB obligatoria'; Hint = 'prueba contra este DC los equipos que no son Windows y abren sus carpetas (escáneres, NAS)'; Old = [int][bool]$Old.SmbSigning; New = [int][bool]$New.SmbSigning; Text = { param($v) if ($v) { 'requerida' } else { 'no requerida' } } }
    }
    else { $notCompared.Add('la configuración SMB') }
    foreach ($check in $checks) {
        if ($check.New -gt $check.Old) {
            $differences++
            Write-Status INFO "$($check.Name): más estricto en este DC ($(& $check.Text $check.New)) que en $oldShort ($(& $check.Text $check.Old)). Antes de retirar $($oldShort), $($check.Hint)."
        }
        elseif ($check.New -lt $check.Old) {
            $differences++
            Write-Status AVISO "$($check.Name): menos estricto en este DC ($(& $check.Text $check.New)) que en $oldShort ($(& $check.Text $check.Old)). Iguálalo (opción 7)."
        }
    }

    # Servicios clave del nuevo
    # El que replica SYSVOL se lee en AD: un DC antiguo puede tener en marcha DFSR (instalado) y seguir usando FRS
    $sysvolState = try { Get-SysvolReplicationState -DomainDn (Get-LocalDomain).DistinguishedName } catch { $null }
    $sysvolServices = if (-not $sysvolState -or $sysvolState.Method -eq 'Desconocido') { $notCompared.Add('el servicio que replica SYSVOL'); @() }
                      elseif ($sysvolState.Method -eq 'FRS') { @('NtFrs') } elseif ($sysvolState.Method -eq 'Migrando' -and [int]$sysvolState.Global -ne 3) { @('NtFrs', 'DFSR') }
                      # En la última fase (Eliminado), la propia migración para FRS en cada DC que llega
                      else { @('DFSR') }
    $required = @(@('Kdc', 'Netlogon', 'W32Time', 'ADWS') + $sysvolServices + @(if ($Old.DnsServer -and $New.DnsServer) { 'DNS' }))
    if ($unread -contains 'KeyServices') { $notCompared.Add('los servicios clave'); $required = @() }
    foreach ($serviceName in $required) {
        $service = @($New.Services | Where-Object { $_.Name -eq $serviceName }) | Select-Object -First 1
        if (-not $service -or $service.State -ne 'Running' -or $service.StartMode -eq 'Disabled') {
            $differences++
            $startText = switch ("$($service.StartMode)") { 'Auto' { 'automático' } 'Manual' { 'manual' } 'Disabled' { 'deshabilitado' } default { $_ } }
            $stateText = if ($service) { "$(Get-ServiceStateName "$($service.State)"), inicio $startText" } else { 'no instalado' }
            $oldRuns = @($Old.Services | Where-Object { $_.Name -eq $serviceName -and $_.State -eq 'Running' }).Count -gt 0
            Write-Status FALLO "el servicio $serviceName de este DC no está listo ($stateText)$(if ($oldRuns) { ": en $oldShort sí funciona" })."
        }
    }
    if ($notCompared.Count -gt 0) { Write-Status AVISO "sin comparar, porque no se ha podido leer en los dos: $(Join-SpanishList $notCompared)." }
    if ($differences -eq 0 -and $notCompared.Count -gt 0) { Write-Status INFO "no hay diferencias en lo que se ha podido comparar." }
    elseif ($differences -eq 0) { Write-Status OK "no hay diferencias en DNS, SYSVOL, catálogo global, endurecimiento ni servicios clave." }
}

function Test-OldDcDependencies {
    Write-Host ""
    $localOnly = (Get-RunContext).LegacyOs
    Write-Host "=== Dependencias $(if ($localOnly) { 'de este DC' } else { 'del DC antiguo y comparación con este' }) (solo lectura: no se realiza ningún cambio) ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio del análisis de dependencias del DC antiguo."
    Reset-SessionSection -Key 'Dependencias' -Capture
    if (-not (Test-TaskRequirement -Task 'Dependencias del DC antiguo' -OnDC -DomainAdmin)) { return }
    $context = Get-RunContext
    $usageDays = 7
    if ($context.LegacyOs) {
        # Modo limitado: este es el DC antiguo; se analiza en local y no hay comparación
        try {
            $self = Get-ADDomainController -Identity (Get-LocalFqdn) -ErrorAction Stop
            $dc = [PSCustomObject]@{ HostName = $self.HostName; IPv4Address = "$($self.IPv4Address)"; IPv6Address = "$($self.IPv6Address)"; IsGlobalCatalog = [bool]$self.IsGlobalCatalog }
        }
        catch {
            Write-Host "ERROR: no se pudo leer este DC en AD: $($_.Exception.Message)" -ForegroundColor Red
            Write-Log ERROR "Dependencias: no se pudo leer este DC en AD: $($_.Exception.Message)"
            return
        }
        Add-SessionLine -Key 'Dependencias' -Level INFO -Text "DC analizado: $($dc.HostName)."
        Write-Host "Se analiza este mismo DC, que es el antiguo. La comparación con el nuevo se hace ejecutando la opción 102 en el nuevo." -ForegroundColor DarkGray
        Write-Host "Leyendo los datos de este DC (incluye los inicios de sesión de los últimos $usageDays días: puede tardar unos minutos)..."
        $facts = & $script:DcFactsCollector $usageDays 100000 $true
        Write-Host "`n[1/1] Dependencias de $($dc.HostName)" -ForegroundColor DarkCyan
        Show-DcDependencies -Dc $dc -Facts $facts -IsLocal $true
        Write-Log INFO "Análisis de dependencias finalizado."
        return
    }

    $older = @(Get-OlderDomainControllers)
    if ($older.Count -eq 0) {
        if ($null -eq $script:OlderDcs) { Write-Status AVISO "no se pudieron leer los DCs del dominio (detalle en el log): vuelve a intentarlo dentro de un minuto." -Indent 0 }
        else { Write-Host "El dominio no tiene DCs que este pueda sustituir: ni con una versión de Windows anterior, ni con la misma si este DC es reciente." -ForegroundColor Green }
        return
    }
    Write-Host "DCs del dominio que $(if ($context.IsRODC) { 'se pueden analizar' } else { 'este puede sustituir' }):"
    for ($i = 0; $i -lt $older.Count; $i++) {
        $osText = if ($older[$i].OsName) { $older[$i].OsName -replace '^.*?Windows Server', 'Windows Server' } else { 'versión de Windows sin leer' }
        $reasonText = if ($older[$i].Reason -eq 'MismaVersion') { ', la misma versión que este, que se promovió después' } else { '' }
        Write-Host ("  {0}. {1} ({2}{3}{4})" -f ($i + 1), $older[$i].HostName, $osText, $(if ($older[$i].IsReadOnly) { ', RODC' }), $reasonText)
    }
    if ($context.IsRODC -and @($older | Where-Object { -not $_.IsReadOnly }).Count -gt 0) {
        Write-Status AVISO "este DC es de solo lectura (RODC): no puede sustituir a un DC escribible ni recibir sus roles FSMO. Para retirar uno, usa esta opción en el DC escribible que se vaya a quedar en su lugar." -Indent 0
    }
    $choice = 1
    if ($older.Count -gt 1) {
        while ($true) {
            $answer = Read-Host "Número del DC a analizar [Enter = 1]"
            if ([string]::IsNullOrWhiteSpace($answer)) { break }
            if ([int]::TryParse($answer.Trim(), [ref]$choice) -and $choice -ge 1 -and $choice -le $older.Count) { break }
            Write-Host "Valor no válido: escribe un número entre 1 y $($older.Count)." -ForegroundColor Red
            $choice = 1
        }
    }
    $dc = $older[$choice - 1]
    $short = $dc.HostName.Split('.')[0]
    Write-Log INFO "Dependencias: se analiza $($dc.HostName)."
    Add-SessionLine -Key 'Dependencias' -Level INFO -Text "DC analizado: $($dc.HostName)."
    if (-not (Test-TcpPort -ComputerName $dc.HostName -Port 5985)) {
        Write-Status FALLO "$($dc.HostName) no responde por WinRM (5985): no se pueden leer sus datos desde aquí." -Indent 0
        Write-Status INFO "Ejecuta el script en el propio $short (si es anterior a Windows Server 2016, en modo limitado: opción 102). Si está encendido, revisa que WinRM esté activo (winrm quickconfig) y su perfil de red (opción 101 allí)."
        return
    }
    Write-Host "Leyendo los datos de $short por WinRM (incluye los inicios de sesión de los últimos $usageDays días: puede tardar unos minutos)..."
    try {
        $oldFacts = Invoke-Command -ComputerName $dc.HostName -ScriptBlock $script:DcFactsCollector -ArgumentList $usageDays, 100000, $true -ErrorAction Stop
    }
    catch {
        Write-Status FALLO "no se pudieron leer los datos de $($dc.HostName) por WinRM: $($_.Exception.Message)" -Indent 0
        Write-Status INFO "Ejecuta el script en el propio $short (opción 102 en modo limitado si es anterior a Windows Server 2016)."
        return
    }
    $newFacts = & $script:DcFactsCollector $usageDays 0 $false
    # Ficha con todas sus IPs, leídas en él (también las secundarias): la opción 103 las usa cuando ya esté retirado
    Write-OldDcRecord -Dc $dc -Ips @($oldFacts.Ips) -Source 'opción 102'

    Write-Host "`n[1/2] Dependencias de $($dc.HostName)" -ForegroundColor DarkCyan
    Show-DcDependencies -Dc $dc -Facts $oldFacts -IsLocal $false -New $newFacts
    Write-Host "`n[2/2] Diferencias con este DC ($(Get-LocalFqdn))" -ForegroundColor DarkCyan
    Show-DcComparison -Old $oldFacts -New $newFacts -OldDc $dc
    Write-Log INFO "Análisis de dependencias finalizado."
}

# ============================================================
# Tarea 103: retirada de DCs, restos y metadatos huérfanos (solo lectura)
# ============================================================
# Una degradación normal quita de AD los datos de replicación del DC, pero suelen quedar su objeto de servidor en Sitios y
# servicios, su cuenta de equipo, registros DNS y referencias en la configuración de los DCs que siguen. Una retirada a la
# fuerza deja además su NTDS Settings (falta la limpieza de metadatos). La opción aparece solo si hay indicios: objetos
# eliminados de DCs (durante la vida útil de los objetos eliminados), objetos de servidor sin NTDS Settings, DCs sin
# actividad desde hace más que esa vida útil, restos huérfanos o una ficha reciente del log de un DC que ya no es DC.

# Nombre de un RDN ('CN=DC1' -> 'DC1'), sin la marca de objeto eliminado ('\0ADEL:<GUID>' en el DN, salto de línea en Name)
function Get-RdnName {
    param([string]$Rdn)
    return ((("$Rdn" -replace '^(CN|OU)=', '') -replace '\\0ADEL:.*$', '') -split "`n")[0]
}

# Dominio de este DC. Get-ADDomain sin más da el de la cuenta que ejecuta el script: con una cuenta del dominio raíz en
# un DC del hijo, sus DN no están en este DC (10/12: "las cuentas eliminadas del dominio" no se podían leer)
function Get-LocalDomain {
    $fqdn = Get-LocalFqdn
    # Por su DN y no por el sufijo DNS del equipo, que puede no ser el del dominio
    return Get-ADDomain -Identity "$((Get-ADRootDSE -Server $fqdn -ErrorAction Stop).defaultNamingContext)" -Server $fqdn -ErrorAction Stop
}

# Nombre corto del DC que tiene una conexión de replicación ('CN=<conexión>,CN=NTDS Settings,CN=<servidor>,...'): el de
# su dNSHostName. El del objeto de servidor, en un DC de nombre largo, es el NetBIOS cortado (15 caracteres)
function Get-ConnectionOwnerName {
    param([string]$ConnectionDn, $Topology)
    $parts = @("$ConnectionDn" -split '(?<!\\),')
    $serverDn = ($parts | Select-Object -Skip 2) -join ','
    $server = @($Topology.Servers | Where-Object { $_.DistinguishedName -eq $serverDn }) | Select-Object -First 1
    if ($server -and $server.DNSHostName) { return $server.DNSHostName.Split('.')[0] }
    return Get-RdnName $parts[2]
}

# Sitio de un objeto de Sitios y servicios por su DN ('CN=DC1,CN=Servers,CN=<sitio>,CN=Sites,...'); '' si no está en uno
function Get-SiteFromDn {
    param([string]$Dn)
    $parts = @("$Dn" -split '(?<!\\),')
    for ($i = 0; $i -lt $parts.Count - 1; $i++) {
        if ($parts[$i] -eq 'CN=Servers') { return Get-RdnName $parts[$i + 1] }
    }
    return ''
}

# Objetos de servidor de Sitios y servicios (con o sin NTDS Settings) y NTDS Settings vivos del bosque
function Get-DcTopology {
    $configNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
    $dsaDns = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $dsaParents = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($dsa in @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=nTDSDSA)' -ErrorAction Stop)) {
        [void]$dsaDns.Add($dsa.DistinguishedName)
        [void]$dsaParents.Add(($dsa.DistinguishedName -replace '^CN=NTDS Settings,', ''))
    }
    # LiveFqdns: nombres completos de los DCs vivos. Se compara por nombre completo: en un bosque con varios dominios puede
    # haber un DC01 en cada uno, y retirar uno no debe confundirse con el otro (10/12)
    $liveNames = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $liveFqdns = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    # serverReference enlaza el servidor con su cuenta de equipo: si la cuenta se borra, AD vacía el enlace. Un NTDS Settings
    # sin cuenta no es un DC vivo, sino una limpieza a medias (21/12, en un 2016: contaba como vivo y no salía en ningún sitio)
    $localDomainName = Get-HostDomain (Get-LocalFqdn)
    $servers = @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=server)' -Properties dNSHostName, serverReference -ErrorAction Stop | ForEach-Object {
        $hasNtds = $dsaParents.Contains($_.DistinguishedName)
        $serverHost = "$($_.dNSHostName)".TrimEnd('.')
        $accountDn = "$($_.serverReference)"
        $hasAccount = [bool]$accountDn -and $accountDn -notmatch '(\\0A|\n)DEL:'
        # Sin el enlace, en este dominio se busca su cuenta por el nombre antes de darla por borrada; en otro, no se afirma nada
        if ($hasNtds -and -not $hasAccount) {
            if ($serverHost -and (Get-HostDomain $serverHost) -ne $localDomainName) { $hasAccount = $true }
            else {
                try { $hasAccount = @(Get-ADComputer -LDAPFilter "(&(|(primaryGroupID=516)(primaryGroupID=521))(|$(if ($serverHost) { "(dNSHostName=$(ConvertTo-LdapFilterText $serverHost))" })(name=$(ConvertTo-LdapFilterText "$($_.Name)"))))" -ErrorAction Stop).Count -gt 0 }
                catch { $hasAccount = $true; Write-Log INFO "No se pudo buscar la cuenta de $($serverHost): $($_.Exception.Message)" }
            }
        }
        if ($hasNtds -and $hasAccount) {
            [void]$liveNames.Add("$($_.Name)")
            if ($serverHost) { [void]$liveNames.Add($serverHost.Split('.')[0]); [void]$liveFqdns.Add($serverHost) }
            elseif ($localDomainName) { [void]$liveFqdns.Add("$($_.Name).$localDomainName") }
        }
        [PSCustomObject]@{ Name = "$($_.Name)"; DNSHostName = $serverHost; DistinguishedName = $_.DistinguishedName; Site = Get-SiteFromDn $_.DistinguishedName
                           HasNtds = $hasNtds; HasAccount = $hasAccount; AccountDn = $accountDn }
    })
    return [PSCustomObject]@{ ConfigNC = $configNC; Servers = $servers; DsaDns = $dsaDns; LiveNames = $liveNames; LiveFqdns = $liveFqdns }
}

# Nombres completos de los DCs del bosque que no están en la lista (los de los demás dominios)
function Get-OtherDomainDcNames {
    param([Parameter(Mandatory)]$Topology, [string[]]$Known)
    $prepared = Get-UnoccupiedRodcDns
    @($Topology.Servers | Where-Object { $_.HasNtds -and $_.HasAccount -and $_.DNSHostName -and $Known -notcontains $_.DNSHostName -and -not $prepared.Contains("$($_.AccountDn)") } | ForEach-Object { $_.DNSHostName } | Sort-Object)
}

# Fecha en que se eliminó un objeto: la del cambio de isDeleted, que se replica. whenChanged no vale: es la fecha en que el
# objeto llegó a este DC (en uno recién promovido, la de su promoción). $null si no se puede leer.
function Get-DeletionDate {
    param([Parameter(Mandatory)][string]$Dn, [Parameter(Mandatory)][string]$Server)
    try {
        $meta = Get-ADReplicationAttributeMetadata -Object $Dn -Server $Server -IncludeDeletedObjects -Properties isDeleted -ErrorAction Stop | Where-Object { $_.AttributeName -eq 'isDeleted' } | Select-Object -First 1
        if ($meta) { return $meta.LastOriginatingChangeTime }
    }
    catch { Write-Log INFO "No se pudo leer cuándo se eliminó '$Dn': $($_.Exception.Message)" }
    return $null
}

# Indicios de DCs retirados, leídos al arrancar (unas pocas consultas LDAP, sin DNS ni WinRM) y al entrar en la opción 103.
# Candidates: un elemento por DC (nombre corto), con lo que indica su retirada (Evidence) y los restos que deja (Leftovers).
# Orphans: restos huérfanos sin un DC concreto (cuentas krbtgt de RODC). -AllRecords: también las fichas antiguas del log.
function Update-RetiredDcState {
    param([switch]$AllRecords)
    $state = [PSCustomObject]@{
        Checked = $false; At = (Get-Date); TombstoneDays = $null; Records = @(); Errors = (New-Object System.Collections.Generic.List[string])
        # List[psobject] y no List[object]: en PowerShell 5.1.26100, @() sobre una List[object] creada con New-Object falla
        # ("Los tipos de argumentos no coinciden")
        Candidates = (New-Object System.Collections.Generic.List[psobject]); Orphans = (New-Object System.Collections.Generic.List[string])
        EntraKerberos = $false   # el dominio tiene el objeto de Microsoft Entra Kerberos
    }
    $script:RetiredDcState = $state
    $context = Get-RunContext
    if ($context.LegacyOs -or -not $context.IsDC) { return $state }
    try {
        $domain = Get-LocalDomain
        $topology = Get-DcTopology
    }
    catch {
        $state.Errors.Add("la topología de sitios y DCs: $($_.Exception.Message)")
        Write-Log AVISO "Retirada de DCs: no se pudo leer la topología de sitios y DCs: $($_.Exception.Message)"
        return $state
    }
    $configNC = $topology.ConfigNC
    $tombstoneDays = Get-TombstoneLifetime
    $state.TombstoneDays = $tombstoneDays
    # Sin ese dato no se juzga la inactividad; para la antigüedad de las fichas del log, lo normal (180)
    if ($null -eq $tombstoneDays) { $state.Errors.Add('la vida útil de los objetos eliminados: los DCs sin actividad no se buscan') }
    $localFqdn = Get-LocalFqdn
    # Sufijo DNS de los DCs de este dominio: puede no ser el nombre del dominio
    $hostSuffix = Get-HostDomain $localFqdn
    if (-not $hostSuffix) { $hostSuffix = $domain.DNSRoot }
    $forestDomains = @(@(try { (Get-ADForest -ErrorAction Stop).Domains } catch { $domain.DNSRoot }) + $hostSuffix | Where-Object { $_ } | Select-Object -Unique)
    $liveFqdns = $topology.LiveFqdns
    $byName = @{}
    # Añade o completa un candidato, identificado por su nombre completo. -Live: el DC sigue registrado (NTDS Settings) pero
    # sin actividad. Sin nombre completo (cuenta o miembro de SYSVOL de este dominio, o solo el nombre de su objeto de
    # servidor): el de un objeto de servidor de este dominio con ese nombre o, si no lo hay, nombre.<sufijo de este DC>
    $add = {
        param([string]$Short, [string]$HostName, [string]$Site, [string]$Guid, $RetiredOn, $CleanedOn, [string]$Evidence, [string]$Leftover, [switch]$Live, [switch]$HalfCleaned)
        if (-not $Short) { return }
        $hostFqdn = "$HostName".TrimEnd('.')
        if (-not $hostFqdn) {
            $byServer = @($topology.Servers | Where-Object { $_.Name -eq $Short -and $_.DNSHostName -and @($domain.DNSRoot, $hostSuffix) -contains (Get-HostDomain $_.DNSHostName) }) | Select-Object -First 1
            $hostFqdn = if ($byServer) { $byServer.DNSHostName } else { "$Short.$hostSuffix" }
        }
        $Short = $hostFqdn.Split('.')[0]
        if (-not $Live -and $liveFqdns.Contains($hostFqdn)) { return }
        $HostName = $hostFqdn
        $key = $hostFqdn.ToLowerInvariant()
        if (-not $byName.ContainsKey($key)) {
            $byName[$key] = [PSCustomObject]@{
                Short = $Short; HostName = ''; Site = ''; NtdsGuids = (New-Object System.Collections.Generic.List[string]); RetiredOn = $null; CleanedOn = $null; LastSeen = $null
                Evidence = (New-Object System.Collections.Generic.List[string]); Leftovers = (New-Object System.Collections.Generic.List[string])
                Ips = (New-Object System.Collections.Generic.List[string]); IsReadOnly = $false; Inactive = $false; HalfCleaned = $false
            }
        }
        $item = $byName[$key]
        if ($HostName -and -not $item.HostName) { $item.HostName = $HostName.TrimEnd('.') }
        if ($Site -and -not $item.Site) { $item.Site = $Site }
        if ($Guid -and -not $item.NtdsGuids.Contains($Guid)) { $item.NtdsGuids.Add($Guid) }
        if ($RetiredOn -and (-not $item.RetiredOn -or $RetiredOn -gt $item.RetiredOn)) { $item.RetiredOn = $RetiredOn }
        if ($CleanedOn -and (-not $item.CleanedOn -or $CleanedOn -gt $item.CleanedOn)) { $item.CleanedOn = $CleanedOn }
        if ($Evidence -and -not $item.Evidence.Contains($Evidence)) { $item.Evidence.Add($Evidence) }
        if ($Leftover -and -not $item.Leftovers.Contains($Leftover)) { $item.Leftovers.Add($Leftover) }
        if ($Live) { $item.Inactive = $true }
        if ($HalfCleaned) { $item.HalfCleaned = $true }
    }
    # NTDS Settings cuya cuenta de equipo ya no existe
    foreach ($server in @($topology.Servers | Where-Object { $_.HasNtds -and -not $_.HasAccount })) {
        & $add -Short $(if ($server.DNSHostName) { $server.DNSHostName.Split('.')[0] } else { $server.Name }) -HostName $server.DNSHostName -Site $server.Site -HalfCleaned `
            -Evidence 'su cuenta de equipo ya no existe' -Leftover "sigue registrado como DC (NTDS Settings en el sitio '$($server.Site)') sin cuenta de equipo: la limpieza de metadatos quedó a medias"
    }

    # 1. NTDS Settings y objetos de servidor eliminados (partición de configuración). Un NTDS Settings eliminado no se mueve
    #    a Deleted Objects: queda bajo su objeto de servidor con el nombre cambiado ('NTDS Settings\0ADEL:<GUID>').
    #    Leerlos necesita ser administrador del dominio raíz: con otra cuenta pueden no aparecer, sin error.
    try {
        $deletedObjects = @(Get-ADObject -SearchBase $configNC -IncludeDeletedObjects -LDAPFilter '(&(isDeleted=TRUE)(|(objectClass=nTDSDSA)(objectClass=server)))' -Properties lastKnownParent, whenChanged, dNSHostName -ErrorAction Stop)
        # Nombre completo de los objetos de servidor eliminados: sin él, el NTDS Settings de un DC de otro dominio del bosque se
        # atribuía a este dominio
        $deletedHosts = @{}
        foreach ($obj in $deletedObjects) { if ("$($obj.ObjectClass)" -eq 'server' -and $obj.dNSHostName) { $deletedHosts["$($obj.DistinguishedName)"] = "$($obj.dNSHostName)" } }
        foreach ($obj in $deletedObjects) {
            $deletedOn = Get-DeletionDate -Dn $obj.DistinguishedName -Server $localFqdn
            $parent = if ($obj.lastKnownParent) { "$($obj.lastKnownParent)" } else { (@("$($obj.DistinguishedName)" -split '(?<!\\),') | Select-Object -Skip 1) -join ',' }
            if ("$($obj.ObjectClass)" -eq 'server') {
                $serverShort = if ("$($obj.dNSHostName)") { "$($obj.dNSHostName)".Split('.')[0] } else { Get-RdnName "$($obj.Name)" }
                # Se borra a mano, a veces semanas después de degradarlo: solo da la fecha de la retirada si no hay otra
                & $add -Short $serverShort -HostName "$($obj.dNSHostName)" -Site (Get-SiteFromDn "CN=x,$parent") -CleanedOn $deletedOn -Evidence 'objeto de servidor eliminado de Sitios y servicios'
            }
            else {
                # Su objeto de servidor, si sigue, da el nombre completo (en un DC de nombre largo, su RDN es el NetBIOS)
                $parentServer = @($topology.Servers | Where-Object { $_.DistinguishedName -eq $parent }) | Select-Object -First 1
                $parentHost = if ($parentServer) { "$($parentServer.DNSHostName)" } else { "$($deletedHosts[$parent])" }
                $serverShort = if ($parentHost) { $parentHost.Split('.')[0] } else { Get-RdnName (@($parent -split '(?<!\\),')[0]) }
                & $add -Short $serverShort -HostName $parentHost -Site (Get-SiteFromDn $parent) -Guid "$($obj.ObjectGUID)" -RetiredOn $deletedOn -Evidence 'NTDS Settings eliminado (degradado o limpieza de metadatos)'
            }
        }
    }
    catch { $state.Errors.Add("los objetos eliminados de la configuración: $($_.Exception.Message)") }

    # 2. Cuentas de DC eliminadas (limpieza de metadatos sin degradarlo): userAccountControl se conserva al eliminar
    try {
        $filter = '(&(isDeleted=TRUE)(objectClass=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(userAccountControl:1.2.840.113556.1.4.803:=67108864)))'
        # Solo en el contenedor de objetos eliminados: recorrer todo el dominio sería lento en dominios grandes
        $deletedContainer = if ($domain.DeletedObjectsContainer) { "$($domain.DeletedObjectsContainer)" } else { "CN=Deleted Objects,$($domain.DistinguishedName)" }
        foreach ($obj in @(Get-ADObject -SearchBase $deletedContainer -IncludeDeletedObjects -LDAPFilter $filter -Properties sAMAccountName, whenChanged -ErrorAction Stop)) {
            # El objeto de Microsoft Entra Kerberos tiene forma de RODC, pero no es de ningún servidor
            if ("$($obj.sAMAccountName)" -eq 'AzureADKerberos$') { continue }
            & $add -Short "$($obj.sAMAccountName)".TrimEnd('$') -RetiredOn (Get-DeletionDate -Dn $obj.DistinguishedName -Server $localFqdn) -Evidence 'cuenta de DC eliminada (limpieza de metadatos)'
        }
    }
    catch { $state.Errors.Add("las cuentas eliminadas del dominio: $($_.Exception.Message)") }

    # 3. Objetos de servidor sin NTDS Settings: DC degradado o limpiado sin borrar su servidor
    foreach ($server in @($topology.Servers | Where-Object { -not $_.HasNtds })) {
        & $add -Short $(if ($server.DNSHostName) { $server.DNSHostName.Split('.')[0] } else { $server.Name }) -HostName $server.DNSHostName -Site $server.Site -Evidence 'objeto de servidor sin NTDS Settings' -Leftover "objeto de servidor en Sitios y servicios (sitio '$($server.Site)')"
    }

    # 4. DCs registrados sin actividad (ni replicación, ni inicio de sesión, ni cambio de contraseña de su cuenta) desde hace
    #    más que la vida útil: retirados a la fuerza sin limpieza de metadatos (o apagados demasiado tiempo para volver). Y
    #    cuentas de DC sin NTDS Settings: la limpieza quitó uno y dejó la otra.
    $dcAccountDns = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    try {
        $limit = if ($null -ne $tombstoneDays) { (Get-Date).AddDays(-$tombstoneDays) } else { [datetime]::MinValue }
        $vectorDates = $null
        # Un RODC preparado no tiene contraseña ni inicio de sesión: con el tiempo parecería un DC sin actividad
        $unoccupied = Get-UnoccupiedRodcDns
        foreach ($account in @(Get-ADComputer -LDAPFilter '(|(primaryGroupID=516)(primaryGroupID=521))' -Properties dNSHostName, LastLogonDate, PasswordLastSet, PrimaryGroupID, whenCreated -ErrorAction Stop)) {
            [void]$dcAccountDns.Add($account.DistinguishedName)
            if ("$($account.Name)" -eq 'AzureADKerberos') { $state.EntraKerberos = $true }
            if ($unoccupied.Contains("$($account.DistinguishedName)")) { continue }
            # AzureADKerberos: el objeto de Microsoft Entra Kerberos (inicio de sesión sin contraseña). Parece un RODC, pero no es
            # de ningún servidor y borrarlo dejaría a los usuarios sin ese inicio de sesión
            if ("$($account.Name)" -eq 'AzureADKerberos' -or "$($account.DNSHostName)" -eq $localFqdn) { continue }
            $accountHost = "$($account.DNSHostName)".TrimEnd('.')
            $accountShort = if ($accountHost) { $accountHost.Split('.')[0] } else { "$($account.Name)" }
            $lastSeen = @($account.LastLogonDate, $account.PasswordLastSet | Where-Object { $_ } | Sort-Object -Descending) | Select-Object -First 1
            $hasNtds = @($topology.Servers | Where-Object { $_.HasNtds -and ($_.AccountDn -eq $account.DistinguishedName -or ($accountHost -and $_.DNSHostName -eq $accountHost)) }).Count -gt 0
            if (-not $hasNtds) {
                # Recién creada: puede ser una promoción en curso
                if ($account.whenCreated -and $account.whenCreated -gt (Get-Date).AddDays(-1)) { continue }
                if ([int]$account.PrimaryGroupID -eq 521 -and -not $account.LastLogonDate) {
                    if ($account.whenCreated -and $account.whenCreated -lt (Get-Date).AddDays(-30)) { $state.Orphans.Add("la cuenta de RODC $accountShort está preparada desde el $($account.whenCreated.ToString('dd/MM/yyyy')) y ningún servidor la ha usado: si ya no se va a promover, bórrala.") }
                    continue
                }
                & $add -Short $accountShort -HostName $accountHost -HalfCleaned -Evidence 'cuenta de DC sin NTDS Settings' -Leftover 'su cuenta sigue siendo de DC, pero ya no tiene NTDS Settings: la retirada no terminó'
                continue
            }
            if (-not $lastSeen -or $lastSeen -ge $limit) { continue }
            # Las fechas de la cuenta son una pista: se comprueba con la última replicación que consta de él (un RODC no la tiene)
            if ($null -eq $vectorDates) {
                $ntdsToHost = @{}
                foreach ($server in @($topology.Servers | Where-Object { $_.HasNtds -and $_.DNSHostName })) { $ntdsToHost["CN=NTDS Settings,$($server.DistinguishedName)"] = $server.DNSHostName }
                $vectorDates = Get-UpToDatenessDates -Server $localFqdn -NtdsToHost $ntdsToHost
            }
            $inVector = $accountHost -and $vectorDates.ContainsKey($accountHost)
            if ($inVector -and $vectorDates[$accountHost] -gt $lastSeen) { $lastSeen = $vectorDates[$accountHost] }
            # AD solo renueva la fecha del último inicio de sesión cada 9 a 14 días: sin replicación que lo confirme (un RODC),
            # con una vida útil más corta un DC en marcha parecería inactivo
            if (-not $inVector -and $lastSeen -ge (Get-Date).AddDays(-15)) { continue }
            if ($lastSeen -lt $limit) {
                & $add -Short $accountShort -HostName $accountHost -Live -Evidence "DC sin actividad desde el $($lastSeen.ToString('dd/MM/yyyy'))" -Leftover 'sigue registrado como DC (NTDS Settings): falta la limpieza de metadatos'
            }
        }
    }
    catch { $state.Errors.Add("las cuentas de los DCs: $($_.Exception.Message)") }

    # 5. Miembros de la replicación de SYSVOL (DFSR o FRS) que no son DCs: su referencia al equipo quedó vacía o ya no es un DC
    $sysvolMembers = @(
        @{ Base = "CN=Topology,CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,$($domain.DistinguishedName)"; Class = 'msDFSR-Member'; Ref = 'msDFSR-ComputerReference'; Type = 'DFSR' }
        @{ Base = "CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,$($domain.DistinguishedName)"; Class = 'nTFRSMember'; Ref = 'frsComputerReference'; Type = 'FRS' }
    )
    # Sin la lista de cuentas de DC, todos los miembros parecerían restos: no se revisan
    if ($dcAccountDns.Count -eq 0) { $sysvolMembers = @() }
    foreach ($source in $sysvolMembers) {
        try {
            foreach ($member in @(Get-ADObject -SearchBase $source.Base -LDAPFilter "(objectClass=$($source.Class))" -Properties $source.Ref -ErrorAction Stop)) {
                $reference = "$($member.($source.Ref))"
                if (-not $reference -or -not $dcAccountDns.Contains($reference)) {
                    & $add -Short (Get-RdnName "$($member.Name)") -Evidence "miembro de la replicación de SYSVOL ($($source.Type)) que no es un DC" -Leftover "miembro de la replicación de SYSVOL ($($source.Type))"
                }
            }
        }
        catch {
            # Sin ese contenedor el dominio no usa ese sistema de replicación: no es un error
            if ($_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') { $state.Errors.Add("los miembros de SYSVOL ($($source.Type)): $($_.Exception.Message)") }
        }
    }

    # 6. Conexiones de replicación desde un NTDS Settings que ya no existe (las automáticas las borra el KCC; las manuales no)
    try {
        foreach ($connection in @(Get-ADObject -SearchBase "CN=Sites,$configNC" -LDAPFilter '(objectClass=nTDSConnection)' -Properties fromServer -ErrorAction Stop)) {
            $from = "$($connection.fromServer)"
            if (-not $from -or ($from -notmatch 'ADEL:' -and $topology.DsaDns.Contains($from))) { continue }
            $owner = Get-ConnectionOwnerName -ConnectionDn $connection.DistinguishedName -Topology $topology
            # Nombre del DC de origen por el dNSHostName de su objeto de servidor (en uno de nombre largo, el del objeto es el NetBIOS)
            $fromServerDn = (@($from -split '(?<!\\),') | Select-Object -Skip 1) -join ','
            $fromServer = @($topology.Servers | Where-Object { $_.DistinguishedName -eq $fromServerDn }) | Select-Object -First 1
            $fromShort = if ($fromServer -and $fromServer.DNSHostName) { $fromServer.DNSHostName.Split('.')[0] } else { Get-RdnName (@($from -split '(?<!\\),')[1]) }
            & $add -Short $fromShort -HostName $(if ($fromServer) { "$($fromServer.DNSHostName)" } else { '' }) -Evidence 'conexión de replicación desde un NTDS Settings eliminado' -Leftover "conexión de replicación de $owner desde él"
        }
    }
    catch { $state.Errors.Add("las conexiones de replicación: $($_.Exception.Message)") }

    # 7. Cuentas krbtgt de RODC sin RODC (la del RODC se borra con él; si queda, es un resto)
    try {
        foreach ($account in @(Get-ADUser -LDAPFilter '(sAMAccountName=krbtgt_*)' -Properties 'msDS-KrbTgtLinkBl' -ErrorAction Stop)) {
            # krbtgt_AzureAD es la de Microsoft Entra Kerberos: ningún RODC la usa y no es un resto. Microsoft documenta ese
            # nombre como el del objeto; el de la cuenta puede ser krbtgt_<número>
            if (@(@("$($account.SamAccountName)", "$($account.Name)") -match '^krbtgt[_-]AzureAD$').Count -gt 0) { continue }
            if (@($account.'msDS-KrbTgtLinkBl' | Where-Object { $_ }).Count -eq 0) {
                $state.Orphans.Add($(if ($state.EntraKerberos) { "la cuenta $($account.SamAccountName) no la usa ningún RODC, pero este dominio tiene Microsoft Entra Kerberos y podría ser la suya: compruébalo antes de borrarla (Get-AzureADKerberosServer indica cuál usa)." }
                                     else { "la cuenta $($account.SamAccountName) es de un RODC que ya no existe (ningún RODC la usa): bórrala." }))
            }
        }
    }
    catch { $state.Errors.Add("las cuentas krbtgt de RODC: $($_.Exception.Message)") }

    # 8. Fichas del log (opción 102 o arranques anteriores) de DCs que ya no son DCs del dominio
    #    Solo las de este bosque: ejecutado desde disco, la carpeta de logs puede traer las de otro cliente
    $records = @(Get-OldDcRecords -MaxAgeDays $(if ($AllRecords) { 0 } elseif ($tombstoneDays) { $tombstoneDays } else { 180 }) | Where-Object { $forestDomains -contains (Get-HostDomain $_.HostName) })
    $state.Records = $records
    foreach ($record in $records) {
        & $add -Short $record.Short -HostName $record.HostName -Site $record.Site -Guid $record.NtdsGuid -Evidence "ya no es DC (este script lo vio como DC el $($record.Date.ToString('dd/MM/yyyy')))"
        $key = "$($record.HostName)".TrimEnd('.').ToLowerInvariant()
        if ($byName.ContainsKey($key)) {
            $item = $byName[$key]
            foreach ($ip in $record.Ips) { if (-not $item.Ips.Contains($ip)) { $item.Ips.Add($ip) } }
            if ($record.IsReadOnly) { $item.IsReadOnly = $true }
            if (-not $item.LastSeen -or $record.Date -gt $item.LastSeen) { $item.LastSeen = $record.Date }
        }
    }

    foreach ($item in @($byName.Values | Sort-Object @{ Expression = { if ($_.RetiredOn) { $_.RetiredOn } elseif ($_.CleanedOn) { $_.CleanedOn } elseif ($_.LastSeen) { $_.LastSeen } else { [datetime]::MinValue } }; Descending = $true }, Short)) {
        $state.Candidates.Add($item)
    }
    $state.Checked = $true
    if ($AllRecords) {
        # La opción 103 mira también las fichas antiguas del log; la cabecera y el menú, no: sin los DCs que solo salen de ellas
        $recentDate = (Get-Date).AddDays(-$(if ($tombstoneDays) { $tombstoneDays } else { 180 }))
        $menuCandidates = New-Object System.Collections.Generic.List[psobject]
        foreach ($item in $state.Candidates) {
            $onlyRecord = @($item.Evidence | Where-Object { $_ -notlike 'ya no es DC (este script lo vio*' }).Count -eq 0 -and $item.Leftovers.Count -eq 0
            if (-not ($onlyRecord -and $item.LastSeen -and $item.LastSeen -lt $recentDate)) { $menuCandidates.Add($item) }
        }
        $script:RetiredDcState = [PSCustomObject]@{
            Checked = $true; At = $state.At; TombstoneDays = $state.TombstoneDays; Records = $state.Records; Errors = $state.Errors
            Candidates = $menuCandidates; Orphans = $state.Orphans
        }
    }
    foreach ($failedPart in $state.Errors) { Write-Log INFO "Retirada de DCs: no se pudieron leer $failedPart" }
    Write-Log INFO ("Retirada de DCs: {0} DC(s) con indicios de retirada{1} y {2} resto(s) huérfano(s) sin DC concreto." -f $state.Candidates.Count,
        $(if ($state.Candidates.Count -gt 0) { " ($(@($state.Candidates | ForEach-Object { "$($_.Short): $(@($_.Evidence) -join ', ')" }) -join ' | '))" }), $state.Orphans.Count)
    return $state
}

# Si la opción 103 aparece: en el modo completo, en un DC, con algún indicio de una retirada
function Test-RetiredDcOptionAvailable {
    $context = Get-RunContext
    if ($context.LegacyOs -or -not $context.IsDC) { return $false }
    $state = $script:RetiredDcState
    return [bool]($state -and $state.Checked -and ($state.Candidates.Count + $state.Orphans.Count) -gt 0)
}

# Nombre de un DC retirado: el corto o, si era de otro dominio, el completo (puede haber aquí un DC con el mismo nombre corto)
function Get-RetiredDcLabel {
    param([Parameter(Mandatory)]$Item)
    if ($Item.HostName -and (Get-HostDomain $Item.HostName) -and (Get-HostDomain $Item.HostName) -ne (Get-HostDomain (Get-LocalFqdn))) { return "$($Item.HostName)" }
    return "$($Item.Short)"
}

# Texto de un candidato para la cabecera y la lista: 'DC1 (hace 3,0 días)'
function Format-RetiredDcName {
    param([Parameter(Mandatory)]$Item)
    $label = Get-RetiredDcLabel $Item
    if ($Item.HalfCleaned) { return "$label (limpieza a medias)" }
    if ($Item.Inactive) { return "$label (sin actividad)" }
    if ($Item.RetiredOn) { return "$label (hace $(Format-Age ((Get-Date) - $Item.RetiredOn)))" }
    if ($Item.CleanedOn) { return "$label (limpiado hace $(Format-Age ((Get-Date) - $Item.CleanedOn)))" }
    return $label
}

# DC ya retirado (según los indicios de la opción 103) que tenía esa IP o ese nombre completo; $null si no consta
function Find-RetiredDc {
    param([string]$Ip, [string]$HostName)
    if (-not $script:RetiredDcState) { return $null }
    return $script:RetiredDcState.Candidates | Where-Object { $_ -and -not $_.Inactive -and (($Ip -and $_.Ips -contains $Ip) -or ($HostName -and $_.HostName -eq $HostName)) } | Select-Object -First 1
}

# Línea de la cabecera del menú, solo si la opción 103 aparece
function Show-RetiredDcHeaderLine {
    $context = Get-RunContext
    if (-not $context.LegacyOs -and $context.IsDC) {
        # Si al arrancar no se pudo leer, se reintenta al volver al menú (como mucho una vez por minuto) y se dice: si no, las
        # opciones 102 y 103 faltarían sin explicación
        if ($script:RetiredDcState -and -not $script:RetiredDcState.Checked -and $script:RetiredDcState.At -lt (Get-Date).AddSeconds(-60)) {
            try { $null = Update-RetiredDcState } catch { Write-Log AVISO "Retirada de DCs: no se pudieron volver a leer los DCs: $($_.Exception.Message)" }
        }
        $null = Get-OlderDomainControllers
        $missing = @(if ($null -eq $script:OlderDcs) { 'la 102' }; if ($script:RetiredDcState -and -not $script:RetiredDcState.Checked) { 'la 103' })
        if ($missing.Count -gt 0) { Write-Host " AVISO: no se han podido leer los DCs del dominio (detalle en el log), así que puede faltar $(Join-SpanishList $missing) en el menú. Se reintenta al volver a él pasado un minuto." -ForegroundColor Yellow }
    }
    if (-not (Test-RetiredDcOptionAvailable)) { return }
    $state = $script:RetiredDcState
    $names = @($state.Candidates | Select-Object -First 3 | ForEach-Object { Format-RetiredDcName $_ })
    $text = if ($names.Count -gt 0) { ($names -join ', ') + $(if ($state.Candidates.Count -gt 3) { ', ...' }) } else { 'restos sin DC concreto' }
    if ($state.Orphans.Count -gt 0 -and $names.Count -gt 0) { $text += " y $($state.Orphans.Count) resto(s) huérfano(s)" }
    Write-Host ' DCs retirados:' -NoNewline -ForegroundColor DarkGray
    Write-Host " $text (opción 103)" -ForegroundColor Yellow
}

# Lo que los DCs que siguen tienen configurado y puede apuntar a un DC retirado: sus IPs (por si una se reasignó), servidores
# DNS de las tarjetas, fuente NTP, reenviadores y zonas con servidores maestros, y opciones DHCP 006 (DNS), 042 (NTP) y 044
# (WINS). Autónomo y compatible con PowerShell 3.0 (puede quedar un DC 2012 R2); en local o en remoto por WinRM.
$script:RetirementRefsCollector = {
    $errors = New-Object System.Collections.Generic.List[string]
    $out = [ordered]@{}
    $ipProps = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $out.Computer = if ($ipProps.DomainName) { "$($ipProps.HostName).$($ipProps.DomainName)" } else { $env:COMPUTERNAME }
    $out.Ips = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" -replace '%\d+$', '' } |
        Where-Object { $_ -notlike '127.*' -and $_ -ne '::1' -and $_ -notlike 'fe80:*' -and $_ -notlike '169.254.*' } | Select-Object -Unique)
    # Solo las tarjetas reales: los adaptadores de túnel (isatap, Teredo, 6to4) repiten los servidores de la tarjeta y no se
    # configuran (12/12, laboratorio legado: "la tarjeta 'isatap.{...}' usa ... como servidor DNS")
    $realIndexes = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.ifIndex })
    $out.DnsClient = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue |
        Where-Object { @($_.ServerAddresses).Count -gt 0 -and "$($_.InterfaceAlias)" -notmatch '^(isatap|Teredo|6TO4|Loopback)' -and ($realIndexes.Count -eq 0 -or $realIndexes -contains [int]$_.InterfaceIndex) } |
        ForEach-Object { "$($_.InterfaceAlias)`t$(@($_.ServerAddresses) -join ',')" })
    # Un DC siempre tiene alguno: la lista vacía es una lectura que ha fallado (WMI de red dañado), no un DC sin DNS
    if (@($out.DnsClient).Count -eq 0) { $errors.Add('los servidores DNS de sus tarjetas (la lista sale vacía)') }
    $reg = { param([string]$Path, [string]$Name) try { "$((Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name)" } catch { '' } }
    $out.NtpServer = & $reg 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' 'NtpServer'
    $out.NtpPolicy = & $reg 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time\Parameters' 'NtpServer'
    $out.NtpType = & $reg 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' 'Type'
    $out.NtpPolicyType = & $reg 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time\Parameters' 'Type'
    # La fuente que usa ahora: con la jerarquía del dominio no está en la configuración
    $out.NtpSource = try { "$(& w32tm /query /source 2>$null)".Trim() } catch { '' }
    $out.Forwarders = @()
    $out.ZoneMasters = @()
    # Un servicio parado (no deshabilitado) volverá con su configuración: lo que no se lee, se dice
    $willStart = { param([string]$Name) try { "$((Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction Stop).StartMode)" -ne 'Disabled' } catch { $true } }
    $dnsService = Get-Service -Name DNS -ErrorAction SilentlyContinue
    $out.DnsServer = [bool]($dnsService -and (& $willStart 'DNS'))
    if ($dnsService -and "$($dnsService.Status)" -eq 'Running') {
        try {
            $out.Forwarders = @((Get-DnsServerForwarder -ErrorAction Stop).IPAddress | Where-Object { $_ } | ForEach-Object { "$_" })
            $out.ZoneMasters = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { @('Forwarder', 'Secondary', 'Stub') -contains "$($_.ZoneType)" } |
                ForEach-Object { "$($_.ZoneName)`t$($_.ZoneType)`t$(@($_.MasterServers | ForEach-Object { "$_" }) -join ',')" })
        }
        catch { $errors.Add("DNS: $($_.Exception.Message)") }
    }
    elseif ($dnsService -and (& $willStart 'DNS')) { $errors.Add('DNS: su servicio Servidor DNS está parado, no se leen sus reenviadores') }
    $out.DhcpServer = $false
    $out.DhcpOptions = @()
    $dhcpService = Get-Service -Name DHCPServer -ErrorAction SilentlyContinue
    if ($dhcpService -and "$($dhcpService.Status)" -eq 'Running') {
        $out.DhcpServer = $true
        if (Get-Command -Name Get-DhcpServerv4OptionValue -ErrorAction SilentlyContinue) {
            try {
                # -All: también las de las directivas y las clases de usuario (la de acceso remoto, por ejemplo). Las de una clase
                # de proveedor tienen otro significado con el mismo número. Los valores propios de cada reserva van aparte
                $options = New-Object System.Collections.Generic.List[string]
                $readOptions = {
                    param([string]$Place, [hashtable]$Query, [string]$Policy)
                    $extra = if ($Policy) { @{ PolicyName = $Policy } } else { @{ All = $true } }
                    foreach ($option in @(Get-DhcpServerv4OptionValue @Query @extra -Brief -ErrorAction Stop | Where-Object { @(6, 42, 44) -contains $_.OptionId -and -not "$($_.VendorClass)" })) {
                        "$Place$(if ("$($option.UserClass)") { ", clase de usuario '$($option.UserClass)'" })`t$($option.OptionId)`t$(@($option.Value) -join ',')"
                    }
                }
                # -All no incluye las de las directivas (23/12, laboratorio antiguo): se piden una a una
                $readPolicies = {
                    param([string]$Place, [hashtable]$Query)
                    foreach ($policy in @(Get-DhcpServerv4Policy @Query -ErrorAction Stop | Where-Object { $_ })) {
                        $prefix = "$Place, directiva '$($policy.Name)'$(if ("$($policy.Enabled)" -eq 'False') { ' (deshabilitada)' })"
                        foreach ($line in @(& $readOptions $prefix $Query $policy.Name)) {
                            # El servidor crea una directiva con el nombre de cada clase de usuario: ya ha salido como clase
                            if ($options -notcontains $line.Replace($prefix, "$Place, clase de usuario '$($policy.Name)'")) { $line }
                        }
                    }
                }
                foreach ($line in @(& $readOptions 'opciones del servidor' @{})) { $options.Add($line) }
                try { foreach ($line in @(& $readPolicies 'opciones del servidor' @{})) { $options.Add($line) } }
                catch { $errors.Add("DHCP, directivas del servidor: $($_.Exception.Message)") }
                # Cada reserva es una consulta: con miles, la opción no acabaría
                $reservationsLeft = 1000
                $clock = [System.Diagnostics.Stopwatch]::StartNew()
                $scopesCut = New-Object System.Collections.Generic.List[string]
                foreach ($scope in @(Get-DhcpServerv4Scope -ErrorAction Stop | Where-Object { $_ })) {
                    $place = "ámbito $($scope.ScopeId) ($($scope.Name))"
                    try {
                        foreach ($line in @(& $readOptions $place @{ ScopeId = $scope.ScopeId })) { $options.Add($line) }
                        foreach ($line in @(& $readPolicies $place @{ ScopeId = $scope.ScopeId })) { $options.Add($line) }
                        $reservations = @(Get-DhcpServerv4Reservation -ScopeId $scope.ScopeId -ErrorAction Stop | Where-Object { $_ })
                        if ($reservations.Count -gt $reservationsLeft -or ($reservations.Count -gt 0 -and $clock.Elapsed.TotalSeconds -gt 60)) { $scopesCut.Add("$($scope.ScopeId)"); continue }
                        $reservationsLeft -= $reservations.Count
                        # Las que dan lo mismo, en una sola línea: pueden ser cientos
                        $same = [ordered]@{}
                        try {
                            foreach ($reservation in $reservations) {
                                foreach ($line in @(& $readOptions '' @{ ReservedIP = $reservation.IPAddress })) {
                                    if (-not $same.Contains($line)) { $same[$line] = New-Object System.Collections.Generic.List[string] }
                                    $same[$line].Add("$($reservation.IPAddress)")
                                }
                            }
                        }
                        finally {
                            foreach ($line in @($same.Keys)) {
                                $ips = @($same[$line] | ForEach-Object { $_ })
                                $options.Add("$place, $(if ($ips.Count -eq 1) { "reserva $($ips[0])" } else { "$($ips.Count) reservas ($(@($ips | Select-Object -First 5) -join ', ')$(if ($ips.Count -gt 5) { '...' }))" })$line")
                            }
                        }
                    }
                    catch { $errors.Add("DHCP, $($place): $($_.Exception.Message)") }
                }
                if ($scopesCut.Count -gt 0) { $errors.Add("DHCP, las opciones propias de las reservas de $($scopesCut -join ', '): son demasiadas para leerlas aquí, míralas en la consola de DHCP") }
                $out.DhcpOptions = @($options)
            }
            catch { $errors.Add("DHCP: $($_.Exception.Message)") }
        }
        else { $errors.Add('DHCP: falta el módulo DhcpServer para leer los ámbitos') }
    }
    elseif ($dhcpService -and (& $willStart 'DHCPServer')) { $errors.Add('DHCP: su servicio está parado, no se leen los ámbitos') }
    $out.Errors = @($errors)
    New-Object PSObject -Property $out
}

# Pide las IPs de un DC retirado, separadas por comas. Enter acepta las propuestas; '-' deja la lista vacía.
# Nombre del DC que atiende LDAP en una dirección (lo dice sin autenticarse). $null si no se puede leer
function Get-LdapHostName {
    param([Parameter(Mandatory)][string]$Address)
    $target = if ($Address.Contains(':')) { "[$Address]" } else { $Address }
    $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$target/RootDSE", $null, $null, [System.DirectoryServices.AuthenticationTypes]::Anonymous)
    try {
        $name = "$($entry.Properties['dnsHostName'].Value)"
        if ($name) { return $name }
    }
    catch { Write-Log INFO "No se pudo leer qué DC responde en $($Address): $($_.Exception.Message)" }
    finally { $entry.Dispose() }
    return $null
}

function Read-RetiredDcIps {
    param([Parameter(Mandatory)][string]$Short, [string[]]$Default)
    $defaultList = @($Default | Where-Object { $_ })
    $defaultText = if ($defaultList.Count -gt 0) { $defaultList -join ', ' } else { 'ninguna' }
    while ($true) {
        $answer = "$(Read-Host "IPs de $Short, separadas por comas ('-' = ninguna) [Enter = $defaultText]")".Trim()
        if (-not $answer) { return $defaultList }
        if ($answer -eq '-') { return @() }
        $ips = @($answer -split '[,;\s]+' | Where-Object { $_ })
        # TryParse acepta también '10' o '10.1': se exige una IPv4 completa o una IPv6
        # Con ceros delante ('10.0.0.010') .NET la lee en octal: no se admite
        $invalid = @($ips | Where-Object { $parsed = $null; -not (($_ -match '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$' -or $_.Contains(':')) -and [System.Net.IPAddress]::TryParse($_, [ref]$parsed)) })
        # Las IPv6, en la forma en que las devuelve Windows, para poder compararlas
        if ($invalid.Count -eq 0) { return @($ips | ForEach-Object { ([System.Net.IPAddress]$_).ToString() } | Select-Object -Unique) }
        Write-Host "No son IPs válidas: $($invalid -join ', '). Vuelve a escribirlas." -ForegroundColor Red
    }
}

function Test-RetiredDcCleanup {
    Write-Host ""
    Write-Host "=== Retirada de DCs: restos y metadatos huérfanos (solo lectura: no se realiza ningún cambio) ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la revisión de la retirada de DCs."
    Reset-SessionSection -Key 'Retirada' -Capture
    if (-not (Test-TaskRequirement -Task 'Retirada de DCs' -OnDC -DomainAdmin)) { return }
    Write-Host "Qué queda de un DC ya retirado en AD, en DNS y en la configuración de los DCs que siguen. Ejecútala después de" -ForegroundColor DarkGray
    Write-Host "degradar el DC antiguo y limpiar DNS: al final dice si la retirada ha quedado limpia." -ForegroundColor DarkGray
    $context = Get-RunContext
    try {
        $domain = Get-LocalDomain
        $forest = Get-ADForest -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo leer el dominio: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "Retirada de DCs: no se pudo leer el dominio: $($_.Exception.Message)"
        return
    }
    $state = Update-RetiredDcState -AllRecords
    foreach ($failedPart in $state.Errors) { Write-Status AVISO "no se pudieron leer $failedPart" -Indent 0 }
    if (-not $context.EnterpriseAdmin -and $domain.DNSRoot -ne $forest.RootDomain) {
        Write-Status INFO "Los objetos eliminados de la configuración del bosque solo los ve un administrador del dominio raíz: con tu cuenta pueden faltar DCs retirados que ya no tienen objeto de servidor." -Indent 0
    }
    $tombstoneDays = $state.TombstoneDays
    $localFqdn = Get-LocalFqdn
    # Sufijo DNS de los DCs de este dominio: puede no ser el nombre del dominio
    $hostSuffix = Get-HostDomain $localFqdn
    if (-not $hostSuffix) { $hostSuffix = $domain.DNSRoot }
    if ($hostSuffix -ne $domain.DNSRoot -and @($forest.Domains) -contains $hostSuffix) {
        # Un DC vivo del otro dominio saldría sin cuenta de equipo, como una limpieza a medias
        Write-Status AVISO "los DCs de este dominio ($($domain.DNSRoot)) usan el sufijo DNS de otro dominio del bosque ($hostSuffix): por su nombre no se sabe de cuál es cada uno, y esta opción podría confundirlos. Revisa la retirada a mano: Sitios y servicios de AD, su cuenta de equipo y los registros DNS." -Indent 0
        return
    }

    # --- Qué DC revisar ---
    $candidates = @($state.Candidates)
    Write-Host ""
    if ($candidates.Count -gt 0) {
        Write-Host "DCs retirados o con restos de una retirada:"
        for ($i = 0; $i -lt $candidates.Count; $i++) {
            $item = $candidates[$i]
            $details = @(@($item.Evidence) + @($item.Leftovers | ForEach-Object { "queda: $_" }) + @(if ($item.Ips.Count -gt 0) { "IP $($item.Ips -join ', ')" }))
            Write-Host ("  {0}. {1}: {2}" -f ($i + 1), (Format-RetiredDcName $item), ($details -join '; '))
        }
    }
    else { Write-Host "No se ha encontrado el nombre de ningún DC retirado; solo restos sin un DC concreto (apartado 4)." }
    $otherNumber = $candidates.Count + 1
    Write-Host ("  {0}. Otro DC retirado: escribir su nombre" -f $otherNumber)
    Write-Host "  0. Ninguno: solo los restos sin un DC concreto"
    $defaultChoice = if ($candidates.Count -gt 0) { 1 } else { 0 }
    $choice = $defaultChoice
    while ($true) {
        $answer = "$(Read-Host "Número del DC a revisar [Enter = $defaultChoice]")".Trim()
        if (-not $answer) { $choice = $defaultChoice; break }
        if ([int]::TryParse($answer, [ref]$choice) -and $choice -ge 0 -and $choice -le $otherNumber) { break }
        Write-Host "Valor no válido: escribe un número entre 0 y $otherNumber." -ForegroundColor Red
    }

    $target = $null
    # Una IP escrita donde se pide el nombre
    $ipPattern = '^\d{1,3}(\.\d{1,3}){3}$|:'
    if ($choice -ge 1 -and $choice -le $candidates.Count) { $target = $candidates[$choice - 1] }
    elseif ($choice -eq $otherNumber) {
        $typed = "$(Read-Host "Nombre del DC retirado (nombre corto o completo)")".Trim().TrimEnd('.')
        if ($typed -match $ipPattern) {
            Write-Host "'$typed' es una dirección IP: escribe el nombre del DC (su IP se pide después)." -ForegroundColor Yellow
            $typed = "$(Read-Host "Nombre del DC retirado (nombre corto o completo)")".Trim().TrimEnd('.')
            if ($typed -match $ipPattern) {
                Write-Host "'$typed' también es una dirección IP: se revisan solo los restos sin un DC concreto." -ForegroundColor Yellow
                $typed = ''
            }
        }
        if ($typed) {
            $typedShort = $typed.Split('.')[0]
            $record = @($state.Records | Where-Object { $_.Short -eq $typedShort -or $_.HostName -eq $typed }) | Select-Object -First 1
            $target = [PSCustomObject]@{
                Short = $typedShort; HostName = $(if ($typed.Contains('.')) { $typed } elseif ($record) { $record.HostName } else { '' }); Site = ''
                NtdsGuids = (New-Object System.Collections.Generic.List[string]); RetiredOn = $null; LastSeen = $null; Inactive = $false; IsReadOnly = [bool]($record -and $record.IsReadOnly)
                Evidence = (New-Object System.Collections.Generic.List[string]); Leftovers = (New-Object System.Collections.Generic.List[string])
                Ips = (New-Object System.Collections.Generic.List[string]); HalfCleaned = $false
            }
            if ($record) {
                foreach ($ip in $record.Ips) { $target.Ips.Add($ip) }
                if ($record.NtdsGuid) { $target.NtdsGuids.Add($record.NtdsGuid) }
            }
        }
    }

    $found = New-Object System.Collections.Generic.List[string]
    $incomplete = New-Object System.Collections.Generic.List[string]
    # DNS de las tarjetas de los DCs que siguen que no son DCs y no responden, sin ser la IP del DC revisado (apartado 4)
    $foreignDns = New-Object System.Collections.Generic.List[string]
    if ($target) {
        $short = $target.Short
        $defaultFqdn = if ($target.HostName) { $target.HostName } else { "$short.$hostSuffix" }
        $typedFqdn = "$(Read-Host "Nombre completo de $short [Enter = $defaultFqdn]")".Trim().TrimEnd('.')
        if ($typedFqdn -match $ipPattern) {
            Write-Host "'$typedFqdn' es una dirección IP, no un nombre (se pide después): se usa $defaultFqdn." -ForegroundColor Yellow
            $typedFqdn = ''
        }
        $fqdn = if (-not $typedFqdn) { $defaultFqdn } elseif ($typedFqdn.Contains('.')) { $typedFqdn } else { "$typedFqdn.$hostSuffix" }
        $short = $fqdn.Split('.')[0]
        # El nombre NetBIOS de un DC de nombre largo (los 15 primeros caracteres): se revisa ese DC. Con el nombre cortado no
        # aparecería su cuenta y uno en marcha saldría como una limpieza a medias (22/12, en un 2019)
        if ($short.Length -eq 15) {
            $byNetbios = try { @((Get-DcTopology).Servers | Where-Object { $_.Name -eq $short -and $_.DNSHostName -and $_.DNSHostName -ne $fqdn -and (Get-HostDomain $_.DNSHostName) -eq (Get-HostDomain $fqdn) }) | Select-Object -First 1 } catch { $null }
            if ($byNetbios) {
                Write-Status INFO "$short es el nombre NetBIOS de $($byNetbios.DNSHostName): se revisa ese DC." -Indent 0
                $fqdn = $byNetbios.DNSHostName
                $short = $fqdn.Split('.')[0]
                foreach ($ip in @($state.Records | Where-Object { $_.HostName -eq $fqdn } | ForEach-Object { $_.Ips })) { if ($ip -and -not $target.Ips.Contains($ip)) { $target.Ips.Add($ip) } }
            }
        }
        if ($fqdn -eq $localFqdn) {
            Write-Host "$fqdn es este DC: no está retirado." -ForegroundColor Red
            Add-SessionLine -Key 'Retirada' -Level INFO -Text "$fqdn no se ha revisado: es este DC."
            return
        }
        # DC de otro dominio del bosque (sus restos de Sitios y servicios se ven desde cualquier dominio): su cuenta está en
        # su dominio, y sus registros y los DCs que lo usaban, sobre todo en los de ese dominio
        $targetDomain = Get-HostDomain $fqdn
        $otherDomain = [bool]($targetDomain -and $targetDomain -ne $domain.DNSRoot -and @($forest.Domains) -contains $targetDomain)
        $accountDomain = if ($otherDomain) { $targetDomain } else { $domain.DNSRoot }
        if ($otherDomain) {
            Write-Status INFO "$short es del dominio $targetDomain, no de este ($($domain.DNSRoot)): su cuenta se busca en $targetDomain; los usuarios, las GPO, los espacios DFS, la replicación de SYSVOL, las zonas DNS y los DCs de ese dominio solo se revisan ejecutando esta opción en un DC de $targetDomain." -Indent 0
        }
        # IPs propuestas: las de las fichas del log y las que su nombre aún resuelve (si queda su registro A)
        $proposed = New-Object System.Collections.Generic.List[string]
        foreach ($ip in $target.Ips) { if (-not $proposed.Contains($ip)) { $proposed.Add($ip) } }
        # Solo los registros de su propio nombre: si es un alias (CNAME) de otro servidor, la dirección es de ese otro
        foreach ($ip in @(Resolve-DnsName -Name $fqdn -Type A_AAAA -DnsOnly -ErrorAction SilentlyContinue | Where-Object { ($_.Type -eq 'A' -or $_.Type -eq 'AAAA') -and "$($_.Name)".TrimEnd('.') -eq $fqdn } | ForEach-Object { "$($_.IPAddress)" })) {
            if (-not $proposed.Contains($ip)) { $proposed.Add($ip) }
        }
        $ips = @(Read-RetiredDcIps -Short $short -Default @($proposed))
        Write-Log INFO "Retirada de DCs: se revisa $fqdn (IPs: $(if ($ips.Count -gt 0) { $ips -join ', ' } else { 'ninguna' }))."

        # Cuenta de equipo (en este dominio): decide si se pregunta si sigue como servidor miembro
        $computer = $null
        $ldapEscape = { param([string]$Text) ConvertTo-LdapFilterText $Text }
        $samName = if ($short.Length -gt 15) { $short.Substring(0, 15) } else { $short }
        $accountServer = if ($otherDomain) { @{ Server = $targetDomain } } else { @{ Server = $localFqdn } }
        try {
            $accounts = @(Get-ADComputer @accountServer -LDAPFilter "(|(dNSHostName=$(& $ldapEscape $fqdn))(sAMAccountName=$(& $ldapEscape $samName)`$))" `
                -Properties dNSHostName, userAccountControl, PrimaryGroupID, Enabled, LastLogonDate, servicePrincipalName, 'msDS-KrbTgtLink' -ErrorAction Stop)
            # Primero la de su nombre completo. La de los 15 primeros caracteres puede ser de otro equipo con un nombre largo
            # parecido: solo vale si su nombre DNS empieza por el mismo nombre (o no tiene)
            $computer = @($accounts | Where-Object { "$($_.DNSHostName)" -eq $fqdn }) | Select-Object -First 1
            if (-not $computer) { $computer = @($accounts | Where-Object { -not $_.DNSHostName -or "$($_.DNSHostName)".Split('.')[0] -eq $short -or "$($_.DNSHostName)".Split('.')[0] -eq $samName }) | Select-Object -First 1 }
        }
        catch { $incomplete.Add("su cuenta de equipo ($($_.Exception.Message))") }
        # Escritos a mano: ni el objeto de Microsoft Entra ni un RODC preparado y sin usar son DCs retirados
        if ($computer -and "$($computer.Name)" -eq 'AzureADKerberos') {
            Write-Status INFO "AzureADKerberos es el objeto de Microsoft Entra Kerberos (inicio de sesión sin contraseña), no un DC retirado: no lo borres." -Indent 0
            Add-SessionLine -Key 'Retirada' -Level INFO -Text 'AzureADKerberos no se ha revisado: es el objeto de Microsoft Entra Kerberos.'
            return
        }
        if ($computer -and (Get-UnoccupiedRodcDns @accountServer).Contains("$($computer.DistinguishedName)")) {
            Write-Status INFO "$short no es un DC retirado: es un RODC preparado al que todavía no se ha unido ningún servidor. Si ya no se va a promover, borra su cuenta." -Indent 0
            Add-SessionLine -Key 'Retirada' -Level INFO -Text "$short no se ha revisado: es un RODC preparado al que no se ha unido ningún servidor."
            return
        }
        $uac = if ($computer) { [int]$computer.userAccountControl } else { 0 }
        $isDcAccount = [bool]$computer -and ((($uac -band 0x2000) -ne 0) -or (($uac -band 0x4000000) -ne 0) -or @(516, 521) -contains [int]$computer.PrimaryGroupID)
        $isMember = $false
        if ($computer -and -not $isDcAccount) {
            $recent = $computer.Enabled -and $computer.LastLogonDate -and $computer.LastLogonDate -gt (Get-Date).AddDays(-30)
            $isMember = Read-YesNo "¿$short sigue encendido como servidor miembro del dominio?" -DefaultYes:$recent
        }
        # Con un servidor miembro, sus carpetas y servicios pueden seguir ahí: las referencias son INFO, no AVISO
        $memberLevel = if ($isMember) { 'INFO' } else { 'AVISO' }
        $report = {
            param([string]$Level, [string]$Text)
            Write-Status $Level $Text
            if ($Level -eq 'FALLO' -or $Level -eq 'AVISO') { $found.Add("$Level|$Text") }
        }

        # Datos de los DCs que siguen (se usan en los apartados 2 y 3): IPs reasignadas, DNS, NTP, DHCP
        $topology = $null
        try { $topology = Get-DcTopology } catch { $incomplete.Add("Sitios y servicios ($($_.Exception.Message))") }
        $liveDcs = @()
        $allDcs = @()
        try {
            $allDcs = @(Get-ADDomainController -Filter * -ErrorAction Stop)
            $liveDcs = @($allDcs | Where-Object { $_.HostName -ne $fqdn } | Sort-Object HostName)
        }
        catch { $incomplete.Add("la lista de DCs ($($_.Exception.Message))") }
        # Su objeto de servidor: por su nombre completo o, si se escribió el nombre de su objeto (en un DC de nombre largo, el
        # NetBIOS), por ese nombre en el mismo dominio. No por el nombre corto a secas: con un DC01 en cada dominio del
        # bosque, se tomaría el del otro (10/12). O el que enlaza con su cuenta (serverReference), si su sufijo DNS es otro
        $fqdnDomain = Get-HostDomain $fqdn
        $serverObjects = @(if ($topology) {
            $topology.Servers | Where-Object { ($_.DNSHostName -and $_.DNSHostName -eq $fqdn) -or ($_.Name -eq $short -and (-not $_.DNSHostName -or (Get-HostDomain $_.DNSHostName) -eq $fqdnDomain)) -or ($computer -and $_.AccountDn -and $_.AccountDn -eq $computer.DistinguishedName) }
        })
        # Con varios dominios y el mismo sufijo DNS, el nombre no dice de cuál es: lo dice el enlace a su cuenta. Uno vivo de otro
        # dominio saldría sin cuenta de equipo, como una limpieza a medias
        $accountDomainDn = "$(@($serverObjects | Where-Object { $_.AccountDn -and $_.AccountDn -notmatch '(\\0A|\n)DEL:' } | ForEach-Object { $_.AccountDn -replace '^.*?,(?=DC=)', '' }) | Select-Object -First 1)"
        if (-not $otherDomain -and $accountDomainDn -and $accountDomainDn -ne $domain.DistinguishedName) {
            Write-Status AVISO "$fqdn es de otro dominio del bosque ($accountDomainDn), aunque su sufijo DNS no lo diga: no se revisa desde aquí. Ejecuta esta opción en un DC de ese dominio." -Indent 0
            return
        }
        $withNtds = @($serverObjects | Where-Object { $_.HasNtds })
        $isStillDc = $withNtds.Count -gt 0
        # Sin Sitios y servicios no se sabe si sigue siendo un DC: si algo dice que sí, no se revisa (aconsejaría borrar los
        # registros de un DC en marcha)
        if (-not $topology -and ($isDcAccount -or @($allDcs | Where-Object { $_.HostName -eq $fqdn }).Count -gt 0)) {
            Write-Status AVISO "no se puede saber si $short sigue siendo un DC: no se ha podido leer Sitios y servicios. No se revisa; repite esta opción cuando se pueda leer." -Indent 0
            return
        }
        $dcData = @()
        if (-not $isStillDc) {
            Write-Host "Leyendo la configuración de los DCs del dominio (WinRM)..."
            $configs = Read-DcConfigurations -Dcs $liveDcs -LocalFqdn $localFqdn
            $dcData = @($configs.Data)
            foreach ($failedDc in $configs.Errors) { $incomplete.Add($failedDc) }
        }
        # Quién tiene ahora cada IP: primero lo que dice AD, que no necesita que el DC responda por WinRM. Si un DC vivo tiene la
        # IP del retirado, lo que apunta a ella ya no es un resto
        $ipOwner = @{}
        foreach ($dc in $liveDcs) { foreach ($ip in @("$($dc.IPv4Address)", "$($dc.IPv6Address)")) { if ($ip) { $ipOwner[$ip] = $dc.HostName.Split('.')[0] } } }
        foreach ($entry in $dcData) { foreach ($ip in @($entry.Data.Ips)) { $ipOwner["$ip"] = $entry.Short } }
        # También los DCs de los demás dominios del bosque (y los de este, si no se pudo leer la lista), por su nombre. Los que no
        # se resuelven se dicen al final, si algo apunta a la IP del retirado: puede ser suya
        $noAddress = New-Object System.Collections.Generic.List[string]
        if ($topology) {
            $knownHosts = @($liveDcs | Where-Object { $_.IPv4Address } | ForEach-Object { "$($_.HostName)" })
            $unoccupied = Get-UnoccupiedRodcDns
            foreach ($server in @($topology.Servers | Where-Object { $_.HasNtds -and $_.HasAccount -and -not $unoccupied.Contains("$($_.AccountDn)") -and $_.DNSHostName -and $_.DNSHostName -ne $fqdn -and $knownHosts -notcontains $_.DNSHostName })) {
                $addresses = @(Resolve-HostAddress -ComputerName $server.DNSHostName | Where-Object { $_ })
                if ($addresses.Count -eq 0) { $noAddress.Add($server.DNSHostName) }
                foreach ($address in $addresses) {
                    $ip = "$address" -replace '%\d+$', ''
                    if ($ip -and -not $ipOwner.ContainsKey($ip)) { $ipOwner[$ip] = $server.DNSHostName.Split('.')[0] }
                }
            }
        }
        $reassigned = @($ips | Where-Object { $ipOwner.ContainsKey($_) })
        $activeIps = @($ips | Where-Object { $reassigned -notcontains $_ })
        # Lo que se busca por nombre en DFS, usuarios, rutas de AD, DCs, GPO y NETLOGON, y con las IPs que siguen siendo suyas: el
        # nombre completo antes que el corto. De un DC de otro dominio, solo el completo: aquí puede haber otro servidor con el
        # mismo nombre corto
        $searchNames = @(@(if ($otherDomain) { $fqdn } else { $fqdn, $short, $samName }) | Where-Object { $_ } | Select-Object -Unique)
        $names = @(@($searchNames) + @($activeIps) | Where-Object { $_ } | Select-Object -Unique)

        # Registros DNS encontrados por su nombre o su IP (para avisar si un nombre escrito a mano no deja ningún rastro)
        $dnsHits = 0
        # De ellos, los que pueden ser replicación pendiente justo después de retirarlo (los borra la propia degradación)
        $dnsPending = 0
        # ============ [1/4] Directorio ============
        Write-Host "`n[1/4] $fqdn en el directorio" -ForegroundColor DarkCyan
        if ($withNtds.Count -gt 0) {
            # Por el nombre de su objeto de servidor: si se escribió el NetBIOS de un DC de nombre largo, ese no se resuelve
            $ldapHost = if ($withNtds[0].DNSHostName) { $withNtds[0].DNSHostName } else { $fqdn }
            # Con el enlace a su cuenta en su sitio, la cuenta existe aunque no se haya encontrado por el nombre
            $noAccount = -not $computer -and (-not $withNtds[0].AccountDn -or $withNtds[0].AccountDn -match '(\\0A|\n)DEL:') -and @($incomplete | Where-Object { $_ -like 'su cuenta de equipo*' }).Count -eq 0
            $answers = Test-TcpPort -ComputerName $ldapHost -Port 389
            # Su nombre puede llevar todavía a una dirección que ahora tiene otro DC: se pregunta quién es al que contesta
            $hostIps = @(Resolve-HostAddress -ComputerName $ldapHost | Where-Object { $_ } | ForEach-Object { "$_" -replace '%\d+$', '' })
            if ($answers -and @($hostIps | Where-Object { $ipOwner.ContainsKey($_) }).Count -gt 0) {
                $answers = $false
                foreach ($ip in $hostIps) {
                    if (-not (Test-TcpPort -ComputerName $ip -Port 389)) { continue }
                    $who = if ($ipOwner.ContainsKey($ip)) { Get-LdapHostName -Address $ip }
                    if (-not $who -or $who -eq $ldapHost) { $answers = $true; break }
                    Write-Log INFO "Retirada de DCs: en $ip, la dirección de $ldapHost, responde $who."
                }
            }
            # Encendido, pero sin replicar desde hace más que la vida útil: la degradación normal necesita replicar
            if ($answers -and -not $noAccount -and ($target.Inactive -or @($candidates | Where-Object { $_ -and $_.HostName -eq $fqdn -and $_.Inactive }).Count -gt 0)) {
                Write-Status AVISO "$short sigue encendido, pero no replica desde hace más que la vida útil de los objetos eliminados$(if ($null -ne $tombstoneDays) { " ($tombstoneDays días)" }). No fuerces su replicación: reintroduciría objetos ya eliminados. Retíralo desde él con Uninstall-ADDSDomainController -ForceRemoval, haz después la limpieza de metadatos (borra su cuenta de la OU Domain Controllers) y vuelve a esta opción." -Indent 0
                Write-Log AVISO "Retirada de DCs: $fqdn responde, pero supera la vida útil de los objetos eliminados sin replicar; no se revisa."
                Add-SessionLine -Key 'Retirada' -Level AVISO -Text "$fqdn no se ha revisado: sigue encendido, pero no replica desde hace más que la vida útil de los objetos eliminados. Hay que retirarlo a la fuerza (-ForceRemoval)."
                return
            }
            if ($answers -and -not $noAccount) {
                Write-Status INFO "$short sigue siendo un DC del dominio y responde por LDAP: no está retirado. Degrádalo desde él (Administrador del servidor > Quitar roles y características, o Uninstall-ADDSDomainController) y vuelve a esta opción." -Indent 0
                Write-Log INFO "Retirada de DCs: $fqdn sigue siendo un DC y responde; no se revisa."
                Add-SessionLine -Key 'Retirada' -Level INFO -Text "$fqdn no se ha revisado: sigue siendo un DC y responde."
                return
            }
            if ($noAccount) {
                & $report FALLO "$short sigue registrado como DC (NTDS Settings en el sitio '$($withNtds[0].Site)'), pero su cuenta de equipo ya no existe: la limpieza de metadatos quedó a medias$(if ($answers) { ' y el servidor sigue encendido como DC, sin poder replicar' })."
                Write-Status INFO "$(if ($answers) { "Primero, en él: Uninstall-ADDSDomainController -ForceRemoval. Después, termina" } else { 'Termina' }) la limpieza: en Sitios y servicios de AD > $($withNtds[0].Site) > Servers > $($withNtds[0].Name), elimina 'NTDS Settings' (marca que está permanentemente desconectado) y luego el servidor; o ntdsutil > metadata cleanup > remove selected server." -Indent 4
            }
            else { & $report FALLO "$short sigue registrado como DC (NTDS Settings en el sitio '$($withNtds[0].Site)') y no responde: si ya no existe, falta la limpieza de metadatos." }
            if (-not $noAccount) { Write-Status INFO "Limpieza de metadatos: en 'Usuarios y equipos de Active Directory', borra su cuenta de la OU Domain Controllers y marca 'Este controlador de dominio está permanentemente desconectado' (o ntdsutil > metadata cleanup > remove selected server). $(if ($target.Inactive -or @($candidates | Where-Object { $_ -and $_.HostName -eq $fqdn -and $_.Inactive }).Count -gt 0) { "Aunque solo esté apagado, no lo vuelvas a conectar: lleva sin actividad más que la vida útil de los objetos eliminados$(if ($null -ne $tombstoneDays) { " ($tombstoneDays días)" }) y los reintroduciría." } else { "Si solo está apagado, recupéralo antes de que pase la vida útil de los objetos eliminados sin replicar$(if ($null -ne $tombstoneDays) { " ($tombstoneDays días)" })." })" -Indent 4 }
        }
        else {
            $leftServers = @($serverObjects | Where-Object { -not $_.HasNtds })
            foreach ($server in $leftServers) {
                # 'DNS Settings' (msDNS-ServerSettings) lo crea el rol DNS del propio DC: es suyo y se borra con el servidor
                try { $allChildren = @(Get-ADObject -SearchBase $server.DistinguishedName -SearchScope OneLevel -Filter * -ErrorAction Stop) }
                catch {
                    & $report AVISO "queda su objeto de servidor en Sitios y servicios (sitio '$($server.Site)'), sin NTDS Settings, pero no se ha podido leer si tiene otros objetos dentro ($($_.Exception.Message)): míralo antes de borrarlo."
                    continue
                }
                $children = @($allChildren | Where-Object { "$($_.ObjectClass)" -ne 'msDNS-ServerSettings' })
                if ($children.Count -eq 0) {
                    $dnsSettingsText = if ($allChildren.Count -gt 0) { " salvo su 'DNS Settings' (lo creó su rol DNS y se borra con él)" } else { '' }
                    & $report AVISO "queda su objeto de servidor en Sitios y servicios (sitio '$($server.Site)'), sin NTDS Settings ni otros objetos dentro$($dnsSettingsText): bórralo (Sitios y servicios de AD > $($server.Site) > Servers > $($server.Name) > Eliminar)."
                }
                else {
                    & $report AVISO "queda su objeto de servidor en Sitios y servicios (sitio '$($server.Site)') con $($children.Count) objeto(s) dentro ($(Join-SpanishList @($children | ForEach-Object { "$($_.Name)" }) -Max 3)): no lo borres sin revisar qué aplicación los usa."
                }
            }
            if ($topology -and $leftServers.Count -eq 0) { Write-Status OK "no quedan su objeto de servidor ni su NTDS Settings en Sitios y servicios." }
        }

        # Cuenta de equipo
        if (-not $computer) {
            if ($withNtds.Count -gt 0 -and -not $noAccount) { }
            elseif (@($incomplete | Where-Object { $_ -like 'su cuenta de equipo*' }).Count -eq 0) { Write-Status OK "su cuenta de equipo ya no existe en $accountDomain." }
        }
        else {
            if ($isDcAccount) {
                $kind = if (($uac -band 0x4000000) -ne 0) { 'de RODC' } else { 'de DC' }
                & $report FALLO "su cuenta de equipo sigue siendo $kind ($($computer.DistinguishedName)): la retirada no terminó. Si ya no existe, falta la limpieza de metadatos (arriba)."
            }
            else {
                if ($computer.DistinguishedName -match ',OU=Domain Controllers,') {
                    & $report AVISO "su cuenta está en la OU Domain Controllers sin ser DC: le aplica la directiva de los DCs. Muévela a la OU de servidores."
                }
                $lastText = if ($computer.LastLogonDate) { "último inicio de sesión hace $(Format-Age ((Get-Date) - $computer.LastLogonDate))" } else { 'sin inicios de sesión registrados' }
                if ($isMember) {
                    if (-not $computer.Enabled) { & $report AVISO "dices que sigue como servidor miembro, pero su cuenta de equipo está deshabilitada." }
                    elseif (-not $computer.LastLogonDate) { & $report AVISO "dices que sigue como servidor miembro, pero su cuenta no ha iniciado sesión nunca: comprueba que ese servidor existe y está en el dominio." }
                    elseif ($computer.LastLogonDate -and $computer.LastLogonDate -lt (Get-Date).AddDays(-45)) { & $report AVISO "dices que sigue como servidor miembro, pero su cuenta no inicia sesión desde hace $(Format-Age ((Get-Date) - $computer.LastLogonDate)): comprueba que sigue en el dominio." }
                    # La fecha se renueva cada 9-14 días como mucho: una anterior a la retirada es de cuando aún era DC, y una más vieja
                    # que eso no se explica por el retraso
                    elseif ($target.RetiredOn -and $computer.LastLogonDate -lt $target.RetiredOn -and $computer.LastLogonDate -lt (Get-Date).AddDays(-15)) { & $report AVISO "dices que sigue como servidor miembro, pero su cuenta no inicia sesión desde hace $(Format-Age ((Get-Date) - $computer.LastLogonDate)), antes de la retirada: comprueba que sigue en el dominio." }
                    elseif ($target.RetiredOn -and $computer.LastLogonDate -lt $target.RetiredOn) { Write-Status INFO "dices que sigue como servidor miembro: AD aún no tiene un inicio de sesión suyo posterior a la retirada (el último, hace $(Format-Age ((Get-Date) - $computer.LastLogonDate))). Esa fecha puede llevar entre 9 y 14 días de retraso." }
                    else { Write-Status OK "sigue como servidor miembro ($lastText)." }
                }
                # Con un día de margen: la retirada termina con un reinicio como servidor miembro, que ya inicia sesión
                elseif ($computer.Enabled -and $target.RetiredOn -and $computer.LastLogonDate -and $computer.LastLogonDate -gt $target.RetiredOn.AddDays(1)) { & $report AVISO "su cuenta de equipo sigue habilitada y ha iniciado sesión después de la retirada ($lastText): el servidor ha seguido encendido en el dominio. Comprueba que está apagado y que nadie lo usa; después, deshabilítala, y bórrala cuando confirmes que no vuelve." }
                elseif ($computer.Enabled) { & $report AVISO "su cuenta de equipo sigue habilitada ($lastText): deshabilítala, y bórrala cuando confirmes que el servidor no vuelve." }
                else { Write-Status INFO "su cuenta de equipo está deshabilitada ($lastText): bórrala cuando confirmes que el servidor no vuelve." }
                # El de DFSR lo registra también un servidor miembro que replique carpetas: solo cuenta si ya no se usa
                $dcSpnPattern = "^(ldap|GC|E3514235-4B06-11D1-AB04-00C04FC2DCD2|$(if (-not $isMember) { 'Dfsr-12F9A27C-BF97-4787-9364-D31B6C55EB04|' })NtFrs-88f5d2bd-b646-11d2-a6d3-00c04fc9b232)/"
                $dcSpns = @(@($computer.servicePrincipalName) | Where-Object { $_ -match $dcSpnPattern -or $_ -match '^RPC/[0-9a-fA-F-]{36}\._msdcs\.' })
                if ($dcSpns.Count -gt 0) {
                    & $report AVISO "su cuenta conserva SPN de DC ($(Join-SpanishList @($dcSpns) -Max 4)): ya no da esos servicios. $(if ($isMember) { 'Bórralos con setspn -D.' } else { 'Se van al borrar la cuenta.' })"
                }
                if ($computer.'msDS-KrbTgtLink') {
                    & $report AVISO "su cuenta conserva el enlace a la cuenta krbtgt de RODC $(Get-RdnName (@("$($computer.'msDS-KrbTgtLink')" -split '(?<!\\),')[0])): si ya no es RODC, borra esa cuenta krbtgt."
                }
            }
        }

        # Replicación de SYSVOL y conexiones de replicación
        $computerDn = if ($computer) { $computer.DistinguishedName } else { '' }
        $sysvolSources = @(
            @{ Base = "CN=Topology,CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,$($domain.DistinguishedName)"; Class = 'msDFSR-Member'; Ref = 'msDFSR-ComputerReference'; Type = 'DFSR' }
            @{ Base = "CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,$($domain.DistinguishedName)"; Class = 'nTFRSMember'; Ref = 'frsComputerReference'; Type = 'FRS' }
        )
        $sysvolLeft = 0
        foreach ($source in $sysvolSources) {
            try {
                foreach ($member in @(Get-ADObject -SearchBase $source.Base -LDAPFilter "(objectClass=$($source.Class))" -Properties $source.Ref -ErrorAction Stop)) {
                    # Los miembros son de este dominio: por nombre solo si el DC también lo era
                    if ((-not $otherDomain -and (Get-RdnName "$($member.Name)") -in @($short, $samName)) -or ($computerDn -and "$($member.($source.Ref))" -eq $computerDn)) {
                        if ($isDcAccount) { continue }
                        $sysvolLeft++
                        & $report AVISO "sigue como miembro de la replicación de SYSVOL ($($source.Type)): los demás DCs lo esperan. La limpieza de metadatos lo quita; si ya se hizo, bórralo con Editor ADSI ($($member.DistinguishedName))."
                    }
                }
            }
            catch { if ($_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') { $incomplete.Add("la replicación de SYSVOL ($($source.Type)): $($_.Exception.Message)") } }
        }
        if ($topology) {
            try {
                $owners = @(Get-ADObject -SearchBase "CN=Sites,$($topology.ConfigNC)" -LDAPFilter '(objectClass=nTDSConnection)' -Properties fromServer, options -ErrorAction Stop |
                    Where-Object {
                        $fromParts = @("$($_.fromServer)" -split '(?<!\\),')
                        $fromServerDn = ($fromParts | Select-Object -Skip 1) -join ','
                        # Por su objeto de servidor; por el nombre solo si su NTDS Settings ya está eliminado (si no, podría ser
                        # un DC vivo de otro dominio con el mismo nombre)
                        "$($_.fromServer)" -and (@($serverObjects | Where-Object { $_.DistinguishedName -eq $fromServerDn }).Count -gt 0 -or
                            ("$($_.fromServer)" -match 'ADEL:' -and @($short, $samName) -contains (Get-RdnName $fromParts[1])))
                    })
                # Bit 1 de options: la creó el KCC, que la quita en su siguiente pasada (cada 15 min). Las manuales, no
                $ownerNames = { param($Items) @($Items | Where-Object { $_ } | ForEach-Object { Get-ConnectionOwnerName -ConnectionDn $_.DistinguishedName -Topology $topology } | Sort-Object -Unique) }
                $manualOwners = & $ownerNames @($owners | Where-Object { -not ([int]$_.options -band 1) })
                $automaticOwners = & $ownerNames @($owners | Where-Object { [int]$_.options -band 1 })
                if (-not $isStillDc -and @($manualOwners).Count -gt 0) {
                    & $report AVISO "hay conexiones de replicación manuales desde él en $(Join-SpanishList @($manualOwners)): bórralas en Sitios y servicios ($(if (@($manualOwners).Count -eq 1) { 'en su NTDS Settings' } else { 'NTDS Settings de cada uno' }))."
                }
                if (-not $isStillDc -and @($automaticOwners).Count -gt 0) {
                    & $report AVISO "hay conexiones de replicación automáticas desde él en $(Join-SpanishList @($automaticOwners)): AD las quita por su cuenta en unos 15 minutos (o con repadmin /kcc en $(if (@($automaticOwners).Count -eq 1) { 'ese DC' } else { 'cada uno' })). Si siguen, bórralas en Sitios y servicios."
                }
                if ($owners.Count -gt 0) { }
                elseif (-not $isStillDc -and $sysvolLeft -eq 0) { Write-Status OK "no queda en $(if (-not $otherDomain) { 'la replicación de SYSVOL ni en ' })las conexiones de replicación de los demás DCs$(if ($otherDomain) { " (la replicación de SYSVOL de $targetDomain no se ve desde aquí)" })." }
            }
            catch { $incomplete.Add("las conexiones de replicación ($($_.Exception.Message))") }
        }

        # Entidad certificadora, autorización DHCP y espacios de nombres DFS
        $pki = "CN=Public Key Services,CN=Services,$(if ($topology) { $topology.ConfigNC } else { (Get-ADRootDSE).configurationNamingContext })"
        try {
            foreach ($ca in @(Get-ADObject -SearchBase "CN=Enrollment Services,$pki" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties dNSHostName -ErrorAction Stop |
                    Where-Object { "$($_.dNSHostName)".TrimEnd('.') -eq $fqdn })) {
                if ($isMember) { Write-Status INFO "sigue publicado en AD como entidad certificadora '$($ca.Name)': es lo correcto si la CA sigue funcionando en él. Antes de apagarlo, migra la CA." }
                else { & $report FALLO "sigue publicado en AD como entidad certificadora '$($ca.Name)': los equipos y la inscripción automática le siguen pidiendo certificados. Si la CA ya está en otro servidor, quita este objeto (PKI de empresa > Administrar contenedores de AD); si no, migra la CA." }
            }
            if (@(Get-ADObject -SearchBase "CN=CDP,$pki" -SearchScope OneLevel -LDAPFilter "(cn=$(& $ldapEscape $short))" -ErrorAction SilentlyContinue).Count -gt 0) {
                Write-Status INFO "queda en AD el contenedor de listas de revocación (CDP) '$short': si su CA ya no está, comprueba que los certificados emitidos sigan teniendo una CRL accesible."
            }
        }
        catch { if ($_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') { $incomplete.Add("la PKI de AD ($($_.Exception.Message))") } }
        $authorizedDhcp = @()
        try {
            $netServices = "CN=NetServices,CN=Services,$(if ($topology) { $topology.ConfigNC } else { (Get-ADRootDSE).configurationNamingContext })"
            # Un objeto por servidor autorizado (con su nombre) y DhcpRoot con la lista de todos ('i<IP>$r<DN>$s<nombre>$')
            $dhcpObjects = @(Get-ADObject -SearchBase $netServices -SearchScope OneLevel -LDAPFilter '(objectClass=dHCPClass)' -Properties dhcpServers -ErrorAction Stop)
            $authorizedDhcp = @($dhcpObjects | Where-Object { $_.Name -ne 'DhcpRoot' } | ForEach-Object { "$($_.Name)".TrimEnd('.') })
            $dhcpText = (@($dhcpObjects | ForEach-Object { @($_.dhcpServers) }) | ForEach-Object { "$_" }) -join ' '
            $dhcpHit = @($authorizedDhcp | Where-Object { $_ -eq $fqdn }).Count -gt 0 -or
                       $dhcpText -match ('\$s' + [regex]::Escape($fqdn) + '\$') -or
                       @($activeIps | Where-Object { $dhcpText -match ('(^|\s)i' + [regex]::Escape($_) + '\$') }).Count -gt 0
            if ($dhcpHit -and -not $isMember) {
                & $report AVISO "sigue autorizado como servidor DHCP en AD: quítalo (consola DHCP > Administrar servidores autorizados, o Remove-DhcpServerInDC -DnsName $fqdn)."
            }
            elseif ($dhcpHit) { Write-Status INFO "sigue autorizado como servidor DHCP en AD: es lo correcto si el DHCP sigue funcionando en él. Revisa a mano que sus ámbitos no den su propia IP como DNS (006) ni NTP (042), porque ya no es un DC. Antes de apagarlo, migra el DHCP." }
        }
        catch { if ($_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') { $incomplete.Add("los servidores DHCP autorizados ($($_.Exception.Message))") } }
        try {
            $dfsTargets = @(Get-DfsNamespaceTargets -DomainDn $domain.DistinguishedName -DnsRoot $domain.DNSRoot -Names $searchNames)
            if ($dfsTargets.Count -gt 0) {
                & $report $memberLevel "espacios de nombres DFS con destinos en él: $(Join-SpanishList @($dfsTargets | ForEach-Object { $_.Path }) -Max 6). Quita esos destinos (Administración de DFS)$(if ($isMember) { ' antes de apagarlo' })."
            }
        }
        catch { $incomplete.Add("los espacios de nombres DFS ($($_.Exception.Message))") }

        # Usuarios con la carpeta personal, el perfil móvil o el script de inicio en él
        $userFilter = '(|' + (@(foreach ($name in $names) { $e = & $ldapEscape $name; "(homeDirectory=*\5c\5c$e\5c*)(profilePath=*\5c\5c$e\5c*)(scriptPath=*\5c\5c$e\5c*)" }) -join '') + ')'
        try {
            $users = @(Get-ADUser -LDAPFilter $userFilter -Properties homeDirectory, profilePath, scriptPath -ErrorAction Stop)
            if ($users.Count -gt 0) {
                & $report $memberLevel "$(if ($users.Count -eq 1) { '1 usuario tiene' } else { "$($users.Count) usuarios tienen" }) la carpeta personal, el perfil móvil o el script de inicio en \\$($short): $(Join-SpanishList @($users | ForEach-Object { $_.SamAccountName }) -Max 8)."
            }
            $terminalUsers = @(Get-TerminalProfileUsers -Names $names)
            if ($terminalUsers.Count -gt 0) {
                & $report $memberLevel "$(if ($terminalUsers.Count -eq 1) { '1 usuario tiene' } else { "$($terminalUsers.Count) usuarios tienen" }) el perfil o la carpeta de Escritorio remoto en \\$($short): $(Join-SpanishList @($terminalUsers | ForEach-Object { $_.SamAccountName }) -Max 8)."
            }
            if ($users.Count -eq 0 -and $terminalUsers.Count -eq 0) { Write-Status OK "ningún usuario$(if ($otherDomain) { " de $($domain.DNSRoot)" }) tiene la carpeta personal, el perfil móvil o el script de inicio en él." }
        }
        catch { $incomplete.Add("los usuarios ($($_.Exception.Message))") }
        # Software instalado por GPO e impresoras de AD con rutas a él
        try {
            $adPaths = @(Get-AdPathReferences -Names $names -DomainDn $domain.DistinguishedName)
            if ($adPaths.Count -gt 0) { & $report $memberLevel "en AD hay rutas a él: $(Join-SpanishList @($adPaths) -Max 8). Cámbialas o quítalas." }
        }
        catch { $incomplete.Add("el software y las impresoras publicados en AD ($($_.Exception.Message))") }

        if ($isStillDc) {
            Write-Host ""
            Write-Status INFO "Sigue registrado como DC: los apartados de DNS y de los demás DCs se revisan cuando esté hecha la limpieza de metadatos: hasta entonces es normal que sus registros sigan ahí." -Indent 0
        }
        else {
            # ============ [2/4] DNS ============
            Write-Host "`n[2/4] Registros DNS" -ForegroundColor DarkCyan
            if (-not (Get-Command -Name Get-DnsServerZone -ErrorAction SilentlyContinue)) {
                Write-Status INFO "este DC no tiene el módulo DnsServer (herramientas del servidor DNS): no se pueden revisar los registros."
                $incomplete.Add('los registros DNS (falta el módulo DnsServer)')
            }
            else {
                $dnsParams = @{}
                $dnsServerName = $localFqdn
                $dnsService = Get-Service -Name DNS -ErrorAction SilentlyContinue
                if (-not ($dnsService -and "$($dnsService.Status)" -eq 'Running')) {
                    $dnsServerName = $null
                    foreach ($dc in $liveDcs) {
                        if (-not (Test-TcpPort -ComputerName $dc.HostName -Port 53 -TimeoutMs 1000)) { continue }
                        try { $null = Get-DnsServerZone -ComputerName $dc.HostName -ErrorAction Stop | Select-Object -First 1; $dnsParams = @{ ComputerName = $dc.HostName }; $dnsServerName = $dc.HostName; break } catch { }
                    }
                }
                if (-not $dnsServerName) {
                    Write-Status AVISO "ningún DC del dominio atiende como servidor DNS: no se pueden revisar los registros."
                    $incomplete.Add('los registros DNS (ningún servidor DNS responde)')
                }
                else {
                    $dnsFound = New-Object System.Collections.Generic.List[psobject]
                    $addDns = { param([string]$Kind, [string]$Text) $dnsFound.Add([PSCustomObject]@{ Kind = $Kind; Text = $Text }) }
                    $zonesRead = 0
                    $zonesListed = $false
                    $zonesFailed = New-Object System.Collections.Generic.List[string]
                    # Copias sin ningún registro (su maestro no se la ha transferido): no dicen nada
                    $zonesEmpty = New-Object System.Collections.Generic.List[string]
                    # Nombres delegados en otros servidores desde las zonas leídas
                    $delegated = New-Object System.Collections.Generic.List[string]
                    try {
                        $zones = @(Get-DnsServerZone @dnsParams -ErrorAction Stop | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' })
                        $zonesListed = $true
                    }
                    catch { $zones = @(); $incomplete.Add("las zonas DNS de $dnsServerName ($($_.Exception.Message))") }
                    foreach ($zone in $zones) {
                        $zoneName = "$($zone.ZoneName)"
                        # A quién transfiere o notifica la zona, solo si está activado: al desactivarlo, Windows conserva la lista.
                        # Los maestros de las zonas secundarias y de los reenviadores se revisan en el apartado 3, en cada DC (10/12:
                        # antes salían en los dos apartados y contaban dos veces)
                        $transferTo = if (-not "$($zone.SecureSecondaries)" -or "$($zone.SecureSecondaries)" -eq 'TransferToSecureServers') { @($zone.SecondaryServers) } else { @() }
                        $notifyTo = if (-not "$($zone.Notify)" -or "$($zone.Notify)" -eq 'NotifyServers') { @($zone.NotifyServers) } else { @() }
                        $zoneServers = @(@($transferTo) + @($notifyTo) | Where-Object { $_ } | ForEach-Object { "$_" })
                        if ("$($zone.ZoneType)" -eq 'Primary') {
                            foreach ($ip in $activeIps) { if ($zoneServers -contains $ip) { & $addDns 'ZoneRef' "$zoneName" } }
                        }
                        if (@('Primary', 'Secondary') -notcontains "$($zone.ZoneType)") { continue }
                        try { $records = @(Get-DnsServerResourceRecord @dnsParams -ZoneName $zoneName -ErrorAction Stop) }
                        catch { $incomplete.Add("la zona $zoneName ($($_.Exception.Message))"); $zonesFailed.Add($zoneName); continue }
                        if ($records.Count -eq 0 -and "$($zone.ZoneType)" -eq 'Secondary') {
                            $zonesEmpty.Add($zoneName)
                            # Solo las que pueden tener registros suyos impiden darla por limpia
                            $isOwnZone = $zoneName -like '*.arpa' -or @($domain.DNSRoot, "$($forest.RootDomain)", $fqdnDomain | Where-Object { $_ -and ($zoneName -eq $_ -or $zoneName -like "*.$_") }).Count -gt 0
                            $incomplete.Add("$(if ($isOwnZone) { "la zona $zoneName" } else { "la copia de la zona $zoneName" }) (es secundaria y está vacía: su servidor maestro no se la ha transferido)")
                            continue
                        }
                        $zonesRead++
                        $nsByName = @{}
                        foreach ($rr in $records) {
                            $rrName = "$($rr.HostName)"
                            $display = if ($rrName -eq '@') { $zoneName } else { "$rrName.$zoneName" }
                            switch ("$($rr.RecordType)") {
                                'NS' {
                                    $nsTarget = "$($rr.RecordData.NameServer)".TrimEnd('.')
                                    if (-not $nsByName.ContainsKey($rrName)) { $nsByName[$rrName] = New-Object System.Collections.Generic.List[string] }
                                    $nsByName[$rrName].Add($nsTarget)
                                }
                                # Los del localizador de DCs; los demás (KMS _vlmcs, telefonía _sip) son de otro servicio y pueden seguir valiendo
                                'SRV' { if ("$($rr.RecordData.DomainName)".TrimEnd('.') -eq $fqdn) { & $addDns $(if ($rrName -notmatch '^_(ldap|kerberos|kpasswd|gc)(\.|$)') { 'OtherSrv' } elseif ($display -match '\.(DomainDnsZones|ForestDnsZones)\.') { 'PartitionDns' } else { 'SRV' }) $display } }
                                'CNAME' {
                                    if ("$($rr.RecordData.HostNameAlias)".TrimEnd('.') -eq $fqdn) {
                                        if ($display -match '^[0-9a-fA-F-]{36}\._msdcs\.') { & $addDns 'MsdcsCname' $display } else { & $addDns 'Cname' $display }
                                    }
                                }
                                'PTR' { if ("$($rr.RecordData.PtrDomainName)".TrimEnd('.') -eq $fqdn) { & $addDns 'Ptr' $display } }
                                { $_ -eq 'A' -or $_ -eq 'AAAA' } {
                                    $address = if ("$($rr.RecordType)" -eq 'A') { "$($rr.RecordData.IPv4Address)" } else { "$($rr.RecordData.IPv6Address)" }
                                    # Su registro A es el de su nombre completo (no el mismo nombre corto en la zona de otro dominio)
                                    $isOwnName = "$rrName.$zoneName" -eq $fqdn
                                    if ($isOwnName) { & $addDns 'OwnA' "$display ($address)" }
                                    elseif ($activeIps -contains $address) {
                                        if (Test-LocatorRecordName -FullName $display -Domains @($forest.Domains)) { & $addDns $(if ($display -match '^(DomainDnsZones|ForestDnsZones)\.') { 'PartitionDns' } elseif ($display -match '^gc\._msdcs\.') { 'GcA' } else { 'LocatorA' }) "$display ($address)" } else { & $addDns 'OtherA' "$display ($address)" }
                                    }
                                }
                            }
                        }
                        foreach ($nsName in $nsByName.Keys) {
                            $targets = @($nsByName[$nsName])
                            $nsDisplay = if ($nsName -eq '@') { $zoneName } else { "$nsName.$zoneName" }
                            if ($nsName -ne '@') { $delegated.Add($nsDisplay) }
                            if ($targets -notcontains $fqdn) { continue }
                            if ($nsName -eq '@') {
                                # En una secundaria no se puede quitar: se hace en su servidor maestro. Si el maestro era él, ya sale en el
                                # apartado 3, con lo que hay que hacer con la zona
                                if ("$($zone.ZoneType)" -eq 'Primary') { & $addDns 'NsZone' $nsDisplay }
                                elseif (@($zone.MasterServers | Where-Object { $_ -and $activeIps -notcontains "$_" }).Count -gt 0) { & $addDns 'NsZoneCopy' $nsDisplay }
                                else { & $addDns 'NsZoneMaster' $nsDisplay }
                            }
                            elseif (@($targets | Where-Object { $_ -ne $fqdn }).Count -eq 0) { & $addDns 'NsDelegationOnly' $nsDisplay }
                            else { & $addDns 'NsDelegation' $nsDisplay }
                        }
                    }
                    # Sin la zona del dominio, la de su nombre o la _msdcs del bosque (las tiene otro servidor DNS, o aún no se han
                    # cargado), no encontrar nada no significa nada. Valen dentro de una zona superior, si esta no las delega en otro
                    $missingZones = @(if ($zonesListed) {
                        foreach ($needed in @(@($domain.DNSRoot, "_msdcs.$($forest.RootDomain)", $(if (-not $otherDomain -and $fqdnDomain -ne $domain.DNSRoot) { $fqdnDomain })) | Where-Object { $_ } | Select-Object -Unique)) {
                            $holder = @($zones | Where-Object { @('Primary', 'Secondary') -contains "$($_.ZoneType)" -and $zonesEmpty -notcontains "$($_.ZoneName)" -and ($needed -eq "$($_.ZoneName)" -or $needed -like "*.$($_.ZoneName)") } | Sort-Object { "$($_.ZoneName)".Length } -Descending) | Select-Object -First 1
                            if (-not $holder -or ("$($holder.ZoneName)" -ne $needed -and @($delegated | Where-Object { $_ -like "*.$($holder.ZoneName)" -and ($needed -eq $_ -or $needed -like "*.$_") }).Count -gt 0)) { if ($zonesEmpty -notcontains $needed) { $needed } }
                        }
                    })
                    if ($missingZones.Count -gt 0) { $incomplete.Add("las zonas DNS del dominio ($($dnsServerName.Split('.')[0]) no tiene $(if ($missingZones.Count -gt 1) { 'las zonas' } else { 'la zona' }) $(Join-SpanishList $missingZones))") }
                    $dnsHits = $dnsFound.Count
                    $dnsPending = @($dnsFound | Where-Object { @('SRV', 'PartitionDns', 'LocatorA', 'GcA', 'NsZone', 'NsDelegation', 'NsDelegationOnly', 'MsdcsCname') -contains $_.Kind }).Count
                    $list = { param([string]$Kind) @($dnsFound | Where-Object { $_.Kind -eq $Kind } | ForEach-Object { $_.Text } | Select-Object -Unique) }
                    $more = { param($Items, [int]$Max = 6) Join-SpanishList @($Items) -Max $Max }
                    $srv = @(& $list 'SRV')
                    if ($srv.Count -gt 0) { & $report FALLO "$($srv.Count) registro(s) del localizador de DCs (SRV) apuntan a él ($(& $more $srv 3)): los equipos lo siguen buscando como DC. Bórralos en la consola DNS." }
                    $otherSrv = @(& $list 'OtherSrv')
                    if ($otherSrv.Count -gt 0) { & $report $memberLevel "registros SRV de otros servicios (no del localizador de DCs) apuntan a él: $(& $more $otherSrv). Si ese servicio está ahora en otro servidor, cámbialos; si no existe, bórralos." }
                    $locatorA = @(& $list 'LocatorA')
                    if ($locatorA.Count -gt 0) { & $report FALLO "el nombre del dominio resuelve todavía a su IP: $(& $more $locatorA). Los equipos que abren \\$($domain.DNSRoot) (GPO, SYSVOL) intentan conectar con él: $(if ($locatorA.Count -gt 1) { 'borra esos registros' } else { 'borra ese registro' })." }
                    $gcA = @(& $list 'GcA')
                    if ($gcA.Count -gt 0) { & $report FALLO "el nombre del catálogo global resuelve todavía a su IP: $(& $more $gcA). Los equipos que lo buscan intentan conectar con él: $(if ($gcA.Count -gt 1) { 'borra esos registros' } else { 'borra ese registro' })." }
                    $partitionDns = @(& $list 'PartitionDns')
                    if ($partitionDns.Count -gt 0) { & $report AVISO "$($partitionDns.Count) registro(s) de las particiones DNS (DomainDnsZones y ForestDnsZones) apuntan a él ($(& $more $partitionDns 3)): los equipos no los usan para iniciar sesión, pero sobran. Bórralos en la consola DNS." }
                    $nsZone = @(& $list 'NsZone')
                    if ($nsZone.Count -gt 0) { & $report AVISO "sigue como servidor de nombres (NS) de $(if ($nsZone.Count -gt 1) { 'las zonas' } else { 'la zona' }) $(& $more $nsZone): quítalo en Propiedades de la zona > Servidores de nombres." }
                    $nsZoneCopy = @(& $list 'NsZoneCopy')
                    if ($nsZoneCopy.Count -gt 0) { & $report AVISO "sigue como servidor de nombres (NS) de $(if ($nsZoneCopy.Count -gt 1) { 'las zonas' } else { 'la zona' }) $(& $more $nsZoneCopy), que en $($dnsServerName.Split('.')[0]) $(if ($nsZoneCopy.Count -gt 1) { 'son copias' } else { 'es una copia' }): quítalo en su servidor maestro." }
                    $nsZoneMaster = @(& $list 'NsZoneMaster')
                    if ($nsZoneMaster.Count -gt 0) { Write-Status INFO "consta como servidor de nombres (NS) de $(if ($nsZoneMaster.Count -gt 1) { 'las zonas' } else { 'la zona' }) $(& $more $nsZoneMaster), que $($dnsServerName.Split('.')[0]) copiaba de él: qué hacer con $(if ($nsZoneMaster.Count -gt 1) { 'ellas' } else { 'ella' }), en el apartado 3." }
                    # Con la zona en este mismo servidor, la delegación no se usa: solo falla en los que no la tienen
                    $nsOnlyHere = @(& $list 'NsDelegationOnly' | Where-Object { $name = $_; @($zones | Where-Object { "$($_.ZoneName)" -eq $name -and @('Primary', 'Secondary', 'Stub') -contains "$($_.ZoneType)" }).Count -gt 0 })
                    if ($nsOnlyHere.Count -gt 0) { & $report AVISO "solo él consta como servidor de nombres en la delegación de $(& $more $nsOnlyHere). $($dnsServerName.Split('.')[0]) la resuelve porque tiene la zona, pero un servidor DNS que no la tenga no podrá: pon como servidores de nombres los DCs que la tienen." }
                    $nsOnly = @(& $list 'NsDelegationOnly' | Where-Object { $nsOnlyHere -notcontains $_ })
                    if ($nsOnly.Count -eq 1) { & $report FALLO "la delegación $($nsOnly[0]) solo apunta a él: si ya no da servicio de DNS, esa zona no se resuelve. Pon como servidores de nombres los que la tengan ahora o, si ya no la tiene ninguno, borra la delegación." }
                    elseif ($nsOnly.Count -gt 1) { & $report FALLO "las delegaciones $(& $more $nsOnly) solo apuntan a él: si ya no da servicio de DNS, esas zonas no se resuelven. Pon como servidores de nombres los que las tengan ahora o, si ya no las tiene ninguno, borra las delegaciones." }
                    $nsDelegation = @(& $list 'NsDelegation')
                    if ($nsDelegation.Count -eq 1) { & $report AVISO "sigue en la delegación $($nsDelegation[0]) (con otros servidores): quítalo de ella." }
                    elseif ($nsDelegation.Count -gt 1) { & $report AVISO "sigue en las delegaciones $(& $more $nsDelegation) (con otros servidores): quítalo de ellas." }
                    $msdcs = @(& $list 'MsdcsCname')
                    if ($msdcs.Count -gt 0) { & $report AVISO "queda su alias de replicación en _msdcs ($(& $more $msdcs 2)): bórralo." }
                    $ownA = @(& $list 'OwnA')
                    if ($ownA.Count -gt 0 -and -not $isMember) { & $report AVISO "queda el registro de su nombre: $(& $more $ownA). Bórralo (y su PTR) si el servidor ya no existe." }
                    $ptr = @(& $list 'Ptr')
                    if ($ptr.Count -gt 0 -and -not $isMember) { & $report AVISO "registros PTR que apuntan a él: $(& $more $ptr)." }
                    $cname = @(& $list 'Cname')
                    if ($cname.Count -gt 0) { & $report $memberLevel "alias (CNAME) que apuntan a él: $(& $more $cname). Los equipos que los usan llegan a él: muévelos al servidor que da ahora ese servicio." }
                    # Si el nombre es el de otro equipo del dominio, la IP se ha reutilizado: ese registro no es un resto
                    $otherA = @(foreach ($text in @(& $list 'OtherA')) {
                        $recordName = ($text -split ' \(')[0]
                        $ipUser = @()
                        try { $ipUser = @(Get-ADComputer -Server $localFqdn -LDAPFilter "(&(dNSHostName=$(& $ldapEscape $recordName))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" -ErrorAction Stop) } catch { }
                        if ($ipUser.Count -gt 0) { Write-Status INFO "su IP la usa ahora otro equipo del dominio: $text. Ese registro es suyo, no un resto." } else { $text }
                    })
                    if ($otherA.Count -gt 0) { & $report $memberLevel "otros nombres apuntan a su IP: $(& $more $otherA). Si eran servicios suyos, muévelos o bórralos." }
                    $zoneRefs = @(& $list 'ZoneRef')
                    if ($zoneRefs.Count -gt 0) { & $report AVISO "zonas que transfieren o notifican a su IP (servidor secundario o de notificación): $(& $more $zoneRefs). Quítalo en Propiedades de la zona > Transferencias de zona." }
                    if ($zonesRead -eq 0) { Write-Status AVISO "no se ha podido leer ninguna zona DNS en $($dnsServerName.Split('.')[0]): los registros quedan sin revisar." }
                    elseif ($dnsFound.Count -eq 0 -and ($missingZones.Count -gt 0 -or $zonesFailed.Count -gt 0 -or $zonesEmpty.Count -gt 0)) {
                        $partText = Join-SpanishList @(if ($missingZones.Count -gt 0) { "ese servidor no tiene $(Join-SpanishList $missingZones)" }; if ($zonesEmpty.Count -gt 0) { "su copia de $(Join-SpanishList $zonesEmpty) está vacía" }; if ($zonesFailed.Count -gt 0) { "no se ha podido leer $(Join-SpanishList $zonesFailed)" })
                        Write-Status AVISO "nada apunta a él en lo leído en $($dnsServerName.Split('.')[0]) ($zonesRead zona(s)), pero $($partText): los registros de esa parte quedan sin revisar."
                    }
                    elseif ($dnsFound.Count -eq 0) { Write-Status OK "no quedan registros DNS que apunten a él ($zonesRead zona(s) leídas en $($dnsServerName.Split('.')[0]))." }
                    else {
                        # Sus propios registros no salen arriba si sigue como servidor miembro
                        if ($isMember -and @($dnsFound | Where-Object { @('OwnA', 'Ptr') -notcontains $_.Kind }).Count -eq 0) {
                            if ($missingZones.Count -eq 0 -and $zonesFailed.Count -eq 0 -and $zonesEmpty.Count -eq 0) { Write-Status OK "de él solo queda en DNS su propio registro (A o PTR), correcto mientras siga como servidor miembro." }
                            else { Write-Status INFO "en las zonas leídas solo queda su propio registro (A o PTR), correcto mientras siga como servidor miembro; el resto de zonas queda sin revisar (abajo)." }
                        }
                        Write-Status INFO "Zonas leídas en $($dnsServerName.Split('.')[0]): las que no están integradas en AD de otros servidores DNS no se revisan."
                    }
                    if ($ips.Count -eq 0) { Write-Status INFO "sin su IP solo se han buscado los registros por su nombre, no los que apuntan a su dirección." }
                }
            }

            # ============ [3/4] DCs que siguen, GPO y NETLOGON ============
            Write-Host "`n[3/4] Configuración de los DCs que siguen, GPO y NETLOGON" -ForegroundColor DarkCyan
            foreach ($ip in $reassigned) {
                Write-Status INFO "la IP $ip la tiene ahora $($ipOwner[$ip]): los equipos que la tienen configurada a mano (DNS, LDAP) siguen funcionando, ahora contra $($ipOwner[$ip])."
            }
            $dcIps = @($ipOwner.Keys)
            $dnsAnswers = @{}
            $configFound = 0
            # También sus otras direcciones, las de su ficha que no se han indicado y no tiene ahora otro DC
            $refIps = @(@(@($activeIps) + @($state.Candidates | Where-Object { $_ -and "$($_.HostName)" -eq $fqdn } | ForEach-Object { $_.Ips })) | Where-Object { $_ -and $dcIps -notcontains $_ } | Select-Object -Unique)
            $extraIps = @($refIps | Where-Object { $activeIps -notcontains $_ })
            $extraUsed = @()
            foreach ($text in @(Get-DcConfigReferences -DcData $dcData -Short $short -Names @(@($names) + @($refIps) | Where-Object { $_ } | Select-Object -Unique) -Ips $refIps -OnlyDc:($allDcs.Count -eq 1) -ChildDomain:($domain.DNSRoot -ne $forest.RootDomain) -RootPdc $(if ($domain.DNSRoot -eq $forest.RootDomain) { $domain.PDCEmulator }))) {
                $configFound++; & $report AVISO $text
                $extraUsed += @($extraIps | Where-Object { $text -match ('(?<![\w.:])' + [regex]::Escape($_) + '(?![\w:]|\.\d)') })
            }
            $extraUsed = @($extraUsed | Select-Object -Unique)
            if ($extraUsed.Count -gt 0) { Write-Status INFO "$(Join-SpanishList $extraUsed): $(if ($extraUsed.Count -eq 1) { 'consta como dirección suya, pero no la has indicado. Si ahora la tiene otro equipo, lo que apunta a ella no es un resto' } else { 'constan como direcciones suyas, pero no las has indicado. Si ahora las tienen otros equipos, lo que apunta a ellas no es un resto' })." }
            foreach ($entry in $dcData) {
                $data = $entry.Data
                foreach ($failedPart in @($data.Errors)) { $incomplete.Add("$($entry.Short): $failedPart") }
                foreach ($line in @($data.DnsClient)) {
                    $parts = "$line" -split "`t", 2
                    foreach ($server in @($parts[1] -split ',' | Where-Object { $_ })) {
                        # fec0:0:0:ffff::1-3: los que Windows muestra en una tarjeta con IPv6 sin DNS IPv6 configurado
                        if ($refIps -notcontains $server -and $dcIps -notcontains $server -and $server -notlike '127.*' -and $server -ne '::1' -and $server -notlike 'fec0:*' -and $server -notlike 'fe80:*') {
                            if (-not $dnsAnswers.ContainsKey($server)) { $dnsAnswers[$server] = (Test-TcpPort -ComputerName $server -Port 53 -TimeoutMs 1000) -or (Get-DnsAnswer -Name $domain.DNSRoot -Type SOA -Server $server -Quick).Answered }
                            # No es su IP: no es un resto de este DC, sino quizá de otra retirada. Va al apartado 4 y no cuenta en su
                            # veredicto (10/12: un nombre inexistente salía con "quedan 1 resto" por esto)
                            $gone = Find-RetiredDc -Ip $server
                            if ($gone -or -not $dnsAnswers[$server]) {
                                $foreignDns.Add("$($entry.Short): la tarjeta '$($parts[0])' usa como DNS $server, $(if ($gone) { "que era la dirección de $(Get-RetiredDcLabel $gone), ya retirado$(if (-not $dnsAnswers[$server]) { ', y no responde' })" } else { 'que no es un DC y no responde (¿de un DC retirado?)' }).")
                            }
                        }
                    }
                }
                foreach ($server in @($data.Forwarders | Where-Object { $_ -and $refIps -notcontains $_ -and $dcIps -notcontains $_ })) {
                    $gone = Find-RetiredDc -Ip $server
                    if ($gone) { $foreignDns.Add("$($entry.Short): reenvía las consultas DNS a $server, que era la dirección de $(Get-RetiredDcLabel $gone), ya retirado.") }
                }
            }
            # Solo se nombran los DCs leídos enteros: lo que no se leyó de los demás sale al final, en 'revisión incompleta'
            $fullyRead = @($dcData | Where-Object { @($_.Data.Errors | Where-Object { $_ }).Count -eq 0 })
            if ($configFound -eq 0 -and $fullyRead.Count -gt 0 -and $ips.Count -eq 0 -and $refIps.Count -eq 0) {
                Write-Status INFO "sin su IP no se puede saber si algún DC lo usa como servidor DNS, reenviador, maestro de zona o en ámbitos DHCP: eso se configura por dirección. Por su nombre solo se ha buscado en la fuente de hora."
            }
            elseif ($configFound -eq 0 -and $fullyRead.Count -gt 0) {
                Write-Status OK "ningún DC revisado ($(Join-SpanishList @($fullyRead | ForEach-Object { $_.Short }))) lo usa como DNS, fuente de hora, reenviador, maestro de zona ni en sus ámbitos DHCP."
            }
            $dcNames = @($liveDcs | ForEach-Object { $_.HostName.ToLowerInvariant() })
            $otherDhcp = @($authorizedDhcp | Where-Object { $dcNames -notcontains $_.ToLowerInvariant() -and $_ -ne $fqdn })
            if ($otherDhcp.Count -gt 0) {
                Write-Status INFO "servidores DHCP autorizados que no son DCs$(if (@($forest.Domains).Count -gt 1) { ' de este dominio' }): $(Join-SpanishList $otherDhcp). Revisa a mano que sus ámbitos no den su IP como DNS (006), NTP (042) o WINS (044)."
            }

            # GPO y NETLOGON: nombre o IP como palabra (no solo en rutas \\servidor), en la copia de SYSVOL de este DC
            try {
                $roots = @(@((Join-Path (Get-LocalSharePath 'SYSVOL') "$($domain.DNSRoot)\Policies"), (Get-LocalSharePath 'NETLOGON')) | Where-Object { Test-Path -LiteralPath $_ })
                if ($roots.Count -lt 2) { $incomplete.Add('una de las carpetas de GPO y NETLOGON (no se encuentra)') }
                # Si a este DC no le ha llegado una GPO, no encontrar nada aquí no significa nada (22/12: un 2016 daba OK con dos
                # GPO que lo nombraban en un 2025): esas se leen en el DC que las tenga
                # Si no se ha podido leer la lista de DCs, valen los de Sitios y servicios con cuenta en este dominio
                $otherNames = @($liveDcs | ForEach-Object { "$($_.HostName)" })
                if ($allDcs.Count -eq 0 -and $topology) { $otherNames = @($topology.Servers | Where-Object { $_.HasNtds -and $_.HasAccount -and (Get-DomainOfDn "$($_.AccountDn)") -eq $domain.DNSRoot } | ForEach-Object { "$($_.DNSHostName)" }) }
                $fresher = Get-FresherSysvolRoots -DnsRoot $domain.DNSRoot -OtherDcs @($otherNames | Where-Object { $_ -and $_ -ne $localFqdn -and $_ -ne $fqdn })
                $references = Find-SysvolReferences -Roots @($roots + $fresher.Roots) -Pattern (Get-ServerWordPattern -Names $names)
                if ($references.Skipped) { $incomplete.Add("en las GPO y NETLOGON, $($references.Skipped)") }
                if ($fresher.Problem) { $incomplete.Add("las GPO y NETLOGON: $($fresher.Problem)") }
                if ($fresher.Names.Count -gt 0) { Write-Status INFO "al SYSVOL de este DC no le ha llegado la última versión de $($fresher.Names.Count) GPO ($(Join-SpanishList $fresher.Names -Max 3)): se $(if ($fresher.Names.Count -eq 1) { 'ha' } else { 'han' }) leído en $(Join-SpanishList @($fresher.Dcs | ForEach-Object { $_.Split('.')[0] })). Revisa la replicación de SYSVOL (opción 1)." }
                # Sin su IP, solo se ha buscado el nombre
                $byIpText = if ($ips.Count -gt 0) { 'ni usa su IP' } else { '(sin su IP, solo se ha buscado el nombre)' }
                if ($references.Paths.Count -gt 0) {
                    $places = @(Get-SysvolPlaceNames -Paths $references.Paths -DomainDn $domain.DistinguishedName)
                    & $report $memberLevel "GPO o scripts de NETLOGON que lo nombran o usan su IP: $(Join-SpanishList @($places) -Max 10). Revisa unidades asignadas, scripts, servidores DNS o NTP por GPO e impresoras."
                }
                elseif ($roots.Count -eq 2 -and -not $references.Skipped -and -not $fresher.Problem) { Write-Status OK "ninguna GPO ni script de NETLOGON$(if ($otherDomain) { " de $($domain.DNSRoot)" }) lo nombra $byIpText." }
                elseif ($roots.Count -gt 0) { Write-Status INFO "en lo que se ha podido leer de las GPO y NETLOGON no se le nombra$(if ($ips.Count -gt 0) { ' ni se usa su IP' })." }
            }
            catch { $incomplete.Add("las GPO y NETLOGON ($($_.Exception.Message))") }
        }

        # Veredicto de este DC
        Write-Host ""
        $failures = @($found | Where-Object { $_ -like 'FALLO|*' }).Count
        $warnings = @($found | Where-Object { $_ -like 'AVISO|*' }).Count
        # Nombre escrito a mano del que no hay nada: ni en la lista de retirados, ni ficha, ni objeto de servidor, ni cuenta,
        # ni registros DNS. Puede estar mal escrito: no se da por limpia una retirada de la que no se sabe nada
        $fromList = $choice -ge 1 -and $choice -le $candidates.Count
        # Sin el DNS, Sitios y servicios o su cuenta, no haber encontrado nada no significa que esté limpia ni que no exista
        $keyMissing = @($incomplete | Where-Object { $_ -match '^(Sitios y servicios|la lista de DCs|los registros DNS|las zonas DNS|la zona |su cuenta de equipo)' })
        # Las GPO que faltan en este DC tampoco dejan darla por limpia
        $gpoMissing = @($incomplete | Where-Object { $_ -like 'las GPO y NETLOGON*' -or $_ -like 'una de las carpetas de GPO y NETLOGON*' -or $_ -like 'en las GPO y NETLOGON*no se pueden leer*' })
        # Ni las partes de AD que no se han podido leer
        $adMissing = @($incomplete | Where-Object { $_ -match '^(la replicación de SYSVOL|las conexiones de replicación|la PKI de AD|los servidores DHCP autorizados|los espacios de nombres DFS|los usuarios|el software y las impresoras)' })
        # Ni un DC que no se ha podido leer entero: puede usarlo como DNS, fuente de hora o reenviador
        $dcsMissing = @(if (-not $isStillDc) { $liveDcs | Where-Object { @($fullyRead | ForEach-Object { $_.HostName }) -notcontains $_.HostName } | ForEach-Object { "$($_.HostName)".Split('.')[0] } })
        # Lo que hay que mirar a mano en ellos: si solo falta algo de DHCP, solo eso
        $dhcpOnly = $dcsMissing.Count -gt 0
        foreach ($name in $dcsMissing) {
            $missingData = @($dcData | Where-Object { "$($_.HostName)".Split('.')[0] -eq $name }) | Select-Object -First 1
            if (-not $missingData -or @($missingData.Data.Errors | Where-Object { $_ -and $_ -notlike 'DHCP*' }).Count -gt 0) { $dhcpOnly = $false }
        }
        $toCheck = if ($dhcpOnly) { 'las opciones DHCP 006, 042 y 044 del servidor, de los ámbitos y de las reservas' } else { 'los servidores DNS, los reenviadores, la fuente de hora y, si reparte direcciones, sus opciones DHCP 006, 042 y 044 (también las de las reservas)' }
        $noTrace = $keyMissing.Count -eq 0 -and -not $fromList -and $target.Ips.Count -eq 0 -and $target.NtdsGuids.Count -eq 0 -and $proposed.Count -eq 0 -and
                   -not $computer -and $serverObjects.Count -eq 0 -and $dnsHits -eq 0
        if ($noTrace) {
            Write-Status AVISO "no se ha encontrado ningún rastro de $($fqdn): ni objeto de servidor, ni cuenta de equipo, ni ficha en el log, ni registros DNS. Comprueba que el nombre está bien escrito; si lo está, $(if ($found.Count -gt 0 -or $gpoMissing.Count -gt 0 -or $adMissing.Count -gt 0 -or $dcsMissing.Count -gt 0) { "de él solo puede quedar $(Join-SpanishList @(if ($found.Count -gt 0) { 'lo indicado arriba' }; if ($gpoMissing.Count -gt 0 -or $adMissing.Count -gt 0 -or $dcsMissing.Count -gt 0) { "lo que no se ha podido leer$(if ($adMissing.Count -eq 0 -and $dcsMissing.Count -eq 0) { ' de las GPO' }) (abajo)" }))" } else { "de él no queda nada$(if ($ips.Count -eq 0) { ' por su nombre' })" })." -Indent 0
        }
        if ($found.Count -eq 0 -and -not $isStillDc) {
            # Sin rastro, el aviso de arriba es el veredicto; de otro dominio, solo se ha visto una parte
            if (($keyMissing.Count -gt 0 -or $gpoMissing.Count -gt 0 -or $adMissing.Count -gt 0) -and -not $noTrace) {
                Write-Status AVISO "sin restos de $short en lo que se ha podido leer, pero no se puede dar por limpia: falta una parte importante (abajo). Repite esta opción cuando se pueda leer, o en un DC que la tenga." -Indent 0
            }
            elseif ($ips.Count -eq 0 -and -not $noTrace) {
                Write-Status AVISO "sin restos de $short por su nombre, pero sin su IP no se puede dar por limpia. Repite esta opción indicando la IP que tenía." -Indent 0
            }
            elseif ($dcsMissing.Count -gt 0 -and -not $noTrace) {
                Write-Status AVISO "sin restos de $short en AD, en DNS ni en los DCs leídos, pero no se puede dar por limpia: falta leer la configuración de $(Join-SpanishList $dcsMissing) (abajo). Repite esta opción cuando se pueda leer, o mira en $(if ($dcsMissing.Count -eq 1) { 'él' } else { 'ellos' }) $toCheck." -Indent 0
            }
            elseif ($otherDomain -and -not $noTrace) {
                Write-Status OK "no quedan restos de $short en lo que se ve desde $($domain.DNSRoot). Para darla por limpia del todo, ejecuta esta opción en un DC de $targetDomain (sus usuarios, GPO, espacios DFS, replicación de SYSVOL, zonas DNS y DCs)." -Indent 0
            }
            elseif (-not $noTrace -and -not $computer -and $hostSuffix -ne $domain.DNSRoot -and @($forest.Domains).Count -gt 1 -and @($target.Evidence | Where-Object { $_ -like 'cuenta de DC eliminada*' }).Count -eq 0) {
                Write-Status OK "no quedan restos de $short en lo que se ve desde $($domain.DNSRoot). Su sufijo DNS no dice de qué dominio era: si era de otro, ejecuta también esta opción en un DC de ese dominio (sus zonas DNS y sus DCs)." -Indent 0
            }
            elseif (-not $noTrace) {
                Write-Status OK "retirada de $short LIMPIA: no quedan restos en AD, en DNS ni en la configuración de los DCs revisados." -Indent 0
            }
        }
        else {
            $verdictColor = if ($failures -gt 0) { 'Red' } else { 'Yellow' }
            $verdict = "Retirada de $(if ($otherDomain) { $fqdn } else { $short }): $(if ($found.Count -eq 1) { 'queda 1 resto' } else { "quedan $($found.Count) restos" }) ($failures fallo(s) y $warnings aviso(s)). $(if ($found.Count -eq 1) { 'Corrígelo' } else { 'Corrígelos' }) y vuelve a ejecutar esta opción."
            Write-Host $verdict -ForegroundColor $verdictColor
            Write-Log INFO $verdict
            if ($otherDomain) { Write-Status INFO "Es de $($targetDomain): ejecuta también esta opción en un DC de ese dominio (sus usuarios, GPO, espacios DFS, replicación de SYSVOL, zonas DNS y DCs)." -Indent 0 }
            # Recién retirado, algunos registros pueden ser solo replicación pendiente (10/12: 2 SRV del RODC seguían en el
            # hijo unos minutos después de desaparecer del DC que lo degradó)
            if (-not $isStillDc -and $dnsPending -gt 0 -and $topology -and $topology.LiveFqdns.Count -ge 2 -and $target.RetiredOn -and ((Get-Date) - $target.RetiredOn).TotalMinutes -lt 60) {
                Write-Status INFO "Se retiró hace $(Format-Age ((Get-Date) - $target.RetiredOn)): algunos registros (SRV, NS) pueden ser replicación pendiente entre DCs. Repite esta opción en 15-30 minutos antes de borrarlos a mano." -Indent 0
            }
        }
        # Lo hallado por su dirección; el registro de su propio nombre es suyo aunque la lleve
        $byAddress = @($found | Where-Object {
            $text = $_
            $text -notlike '*|queda el registro de su nombre:*' -and ($text -like '* su IP*' -or @($activeIps | Where-Object { $text -match "(?<![\d.])$([regex]::Escape($_))(?![\d.])" }).Count -gt 0)
        })
        if ($activeIps.Count -gt 0 -and $byAddress.Count -gt 0 -and $noAddress.Count -gt 0) {
            Write-Status AVISO "no se sabe la IP de $(Join-SpanishList $noAddress): su nombre no se resuelve desde aquí. Si alguno tiene ahora $($activeIps -join ' o '), lo que usa esa dirección es suyo, no un resto: compruébalo antes de borrarlo." -Indent 0
        }
        if ($incomplete.Count -gt 0) {
            Write-Status AVISO "revisión incompleta. Sin leer: $(@($incomplete | Select-Object -First 5) -join '; ')$(if ($incomplete.Count -gt 5) { "; y $($incomplete.Count - 5) más (detalle en el log)" })." -Indent 0
            foreach ($part in $incomplete) { Write-Log INFO "Retirada de DCs: no se pudo leer $part" }
        }
        if (-not $otherDomain -and -not $isStillDc -and $topology -and $allDcs.Count -gt 0 -and @($forest.Domains).Count -gt 1) {
            $unseenDcs = @(Get-OtherDomainDcNames -Topology $topology -Known (@($allDcs | ForEach-Object { "$($_.HostName)" }) + @($fqdn)))
            if ($unseenDcs.Count -gt 0) { Write-Status INFO "No se ha leído la configuración de los DCs de los demás dominios ($(Join-SpanishList $unseenDcs -Max 5)): pueden tenerlo como reenviador DNS, maestro de zona o fuente de hora. Ejecuta también esta opción en un DC de cada dominio." -Indent 0 }
        }
        Write-Status INFO "Lo que no se ve desde AD: equipos con su IP como DNS fijo y aplicaciones que usan su nombre (impresoras, NAS, VPN o firewalls con LDAP o RADIUS). La opción 102 lo muestra mientras el DC sigue en marcha." -Indent 0
    }

    # ============ [4/4] Otros restos ============
    Write-Host "`n[4/4] Otros restos de retiradas" -ForegroundColor DarkCyan
    # Por el nombre completo: en otro dominio del bosque puede haber otro con el mismo nombre corto
    $others = @($candidates | Where-Object { $_ -and (-not $target -or $_.HostName -ne $fqdn) })
    $otherShown = 0
    foreach ($item in $others) {
        if ($item.Leftovers.Count -gt 0) {
            Write-Status AVISO "$(Format-RetiredDcName $item): $(Join-SpanishList @($item.Leftovers)). Revísalo con esta opción."
            $otherShown++
        }
        else {
            Write-Status INFO "$(Format-RetiredDcName $item): $(@($item.Evidence) -join '; '). Revísalo con esta opción si aún no lo has hecho."
            $otherShown++
        }
    }
    foreach ($orphan in $state.Orphans) { Write-Status AVISO $orphan; $otherShown++ }
    if ($state.EntraKerberos) { Write-Status INFO "este dominio tiene Microsoft Entra Kerberos (inicio de sesión sin contraseña): el equipo AzureADKerberos y la cuenta krbtgt_AzureAD son suyos, no restos de un DC. No los borres. Esta opción los reconoce según la documentación de Microsoft, sin haberse probado con unos reales: si aquí sale alguno como resto, no le hagas caso." }
    # Maestro de infraestructura de las particiones DNS en un DC que ya no existe: no se traspasa al retirarlo a la fuerza
    try {
        foreach ($owner in @(Get-DnsPartitionOwners)) {
            if ($owner.State -eq 'Retirado') { Write-Status AVISO "el maestro de infraestructura de la partición $($owner.Name) $($owner.Reason). No afecta al día a día, pero puede impedir promover o degradar DCs: la opción 1 explica cómo cambiarlo."; $otherShown++ }
            elseif ($owner.State -eq 'SinLeer') { Write-Status INFO "no se ha podido leer el maestro de infraestructura de la partición $($owner.Name): $($owner.Reason)"; $otherShown++ }
        }
    }
    catch { Write-Status INFO "no se han podido leer los maestros de infraestructura de las particiones DNS: $($_.Exception.Message)"; $otherShown++ }
    foreach ($line in @($foreignDns | Select-Object -Unique)) { Write-Status AVISO $line; $otherShown++ }
    if ($otherShown -eq 0 -and $state.Errors.Count -gt 0) { Write-Status INFO "sin restos de otras retiradas en lo que se ha podido leer (lo que falta, en los avisos del principio)." }
    elseif ($otherShown -eq 0) { Write-Status OK "no hay restos de otras retiradas." }
    if (-not $target -or $isStillDc) { Write-Status INFO "los servidores DNS y los reenviadores que usan los DCs no se han mirado: solo se revisan al elegir un DC ya retirado." }
    Write-Log INFO "Revisión de la retirada de DCs finalizada."
}

# ============================================================
# Tarea 10: protocolos antiguos en uso (solo lectura)
# ============================================================
# Lo que se usa en cada DC, leído en sus registros de eventos: en local o en remoto por WinRM. Autónomo y compatible con
# PowerShell 3.0. Para cada fuente devuelve si hay datos (Available) y, si no, por qué; nunca da por bueno lo que no ve.
$script:ProtocolUsageCollector = {
    param([int]$Days = 7, [int]$MaxEvents = 20000)
    $ms = [int64]$Days * 86400000
    $time = "TimeCreated[timediff(@SystemTime) <= $ms]"
    $ipProps = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $out = [ordered]@{ Computer = $(if ($ipProps.DomainName) { "$($ipProps.HostName).$($ipProps.DomainName)" } else { $env:COMPUTERNAME }); Errors = @() }
    $errors = New-Object System.Collections.Generic.List[string]
    $read = {
        param([string]$Log, [string]$XPath, [int]$Max)
        # Un registro deshabilitado contesta igual que uno sin eventos
        if (-not (Get-WinEvent -ListLog $Log -ErrorAction Stop).IsEnabled) { throw "el registro '$Log' está deshabilitado" }
        try { Get-WinEvent -LogName $Log -FilterXPath $XPath -MaxEvents $Max -ErrorAction Stop }
        catch { if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*') { throw } }
    }
    $group = {
        param($Items)
        $counts = @{}
        foreach ($item in $Items) { if ($counts.ContainsKey($item)) { $counts[$item]++ } else { $counts[$item] = 1 } }
        @($counts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 30 | ForEach-Object { "$($_.Key)|$($_.Value)" })
    }
    # Dirección del cliente sin el prefijo IPv4 en IPv6 ni el puerto (2889 trae 'IP:puerto' o '[IPv6]:puerto')
    $ip = {
        param($Value)
        $address = (("$Value" -replace '^::ffff:', '') -replace '^\[(.+)\]:\d+$', '$1') -replace '^(\d{1,3}(\.\d{1,3}){3}):\d+$', '$1'
        if ($address -eq '::1' -or $address -like '127.*') { 'el propio DC' } else { $address }
    }

    # Auditoría configurada, con auditpol /backup: el valor numérico no depende del idioma (la cabecera sí: se lee por
    # posición). 0 nada, 1 aciertos, 2 errores, 3 ambos. Si no se puede leer, se deduce de si hay eventos.
    $audit = @{}
    $auditFile = Join-Path $env:TEMP ('ConfigNuevoDC_auditpol_' + [guid]::NewGuid().ToString('N') + '.csv')
    try {
        $null = & "$env:SystemRoot\System32\auditpol.exe" /backup "/file:$auditFile" 2>&1
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $auditFile)) {
            foreach ($row in @(Import-Csv -LiteralPath $auditFile -Header 'Equipo', 'Destino', 'Subcategoria', 'Guid', 'Inclusion', 'Exclusion', 'Valor' | Select-Object -Skip 1)) {
                $guid = "$($row.Guid)".Trim('{', '}').ToUpperInvariant()
                $value = 0
                if ($guid -and [int]::TryParse("$($row.Valor)", [ref]$value)) { $audit[$guid] = $value }
            }
        }
    }
    catch { }
    finally { Remove-Item -LiteralPath $auditFile -Force -ErrorAction SilentlyContinue }
    $out.AuditPolicyRead = $audit.Count -gt 0
    $auditBits = { param([string]$Guid) if ($audit.ContainsKey($Guid)) { $audit[$Guid] } else { 0 } }
    # Cuándo se activó una auditoría dentro del plazo (evento 4719, que Windows anota siempre): antes de esa fecha, que no haya
    # eventos no significa nada. Aciertos: %%8449 al activarla y %%8448 al quitarla; errores: %%8451 y %%8450. Una GPO que
    # aplica otra vez su directiva puede anotar que la quita y la pone en el mismo momento: eso no es activarla
    $maxChanges = 2000
    $auditKinds = @('0cce9242-69ae-11d9-bed3-505054503030', '0cce9240-69ae-11d9-bed3-505054503030', '0cce9215-69ae-11d9-bed3-505054503030' | ForEach-Object { "Data[@Name='SubcategoryGuid']='{$_}'" }) -join ' or '
    $auditChanges = @(try { Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4719 and $time] and EventData[$auditKinds]]" -MaxEvents $maxChanges -ErrorAction Stop } catch { })
    $auditTruncated = $auditChanges.Count -ge $maxChanges
    [array]::Reverse($auditChanges)
    $auditedSince = {
        # $Before: el evento más antiguo de esa auditoría; si es anterior al cambio, ya estaba activa
        param($Since, [string]$Guid, [string]$Added, [string]$Removed, $Before)
        $active = $null
        $removedOn = $null
        $wasOn = $false
        foreach ($change in $auditChanges) {
            $values = @($change.Properties | ForEach-Object { "$($_.Value)" }) -join '|'
            if ($values -notmatch $Guid) { continue }
            if ($values -match $Removed) {
                # Solo estaba activa si consta: al activarla por primera vez, una GPO también puede anotar antes que la quita
                if ($active -ne $false) { $removedOn = $change.TimeCreated; $wasOn = $active -or $auditTruncated -or ($Before -and $Before -lt $change.TimeCreated) }
                $active = $false
            }
            if ($values -match $Added) {
                $wasActive = if ($active -eq $false) { $wasOn -and ($change.TimeCreated - $removedOn).TotalMinutes -le 10 }
                             elseif ($active) { $true }
                             else { $auditTruncated -or ($Before -and $Before -lt $change.TimeCreated) }
                if (-not $wasActive -and (-not $Since -or $change.TimeCreated -gt $Since)) { $Since = $change.TimeCreated }
                $active = $true
            }
        }
        $Since
    }
    # Desde cuándo hay datos de cada fuente: su evento más antiguo dentro del plazo. El registro se recicla y la auditoría se
    # pudo activar ayer: sin esto, "ninguno en 7 días" podía ser "ninguno en 5 horas"
    $oldest = { param([string]$Log, [string]$XPath) try { (Get-WinEvent -LogName $Log -FilterXPath $XPath -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { $null } }
    $out.MaxEvents = $MaxEvents
    # Fuentes leídas sin error: un contador a 0 de las demás no significa nada
    $out.KerberosRead = $false; $out.KdcRead = $false; $out.LdapRead = $false; $out.LogonRead = $false; $out.NtlmRead = $false
    $out.KerberosSince = $null; $out.KerberosFailureSince = $null; $out.KdcSince = $null; $out.LdapSince = $null; $out.LogonSince = $null; $out.NtlmSince = $null
    $out.BootTime = try { (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { $null }

    # Kerberos: servicio de autenticación (4768) y operaciones de vales de servicio (4769)
    $out.KerberosAudit = $false; $out.KerberosFailureAudit = $null
    $out.KerberosMissing = @()
    $out.Rc4 = @(); $out.Rc4Count = 0; $out.EtypeFailures = @(); $out.EtypeFailureCount = 0
    try {
        if ($out.AuditPolicyRead) {
            $tgtBits = & $auditBits '0CCE9242-69AE-11D9-BED3-505054503030'
            $serviceBits = & $auditBits '0CCE9240-69AE-11D9-BED3-505054503030'
            $out.KerberosAudit = [bool](($tgtBits -bor $serviceBits) -band 1)
            $out.KerberosFailureAudit = [bool](($tgtBits -bor $serviceBits) -band 2)
            # Con una sola de las dos auditorías, la mitad de los tickets no se ve
            $out.KerberosMissing = @(if (-not ($tgtBits -band 1)) { '4768 (inicios de sesión)' }; if (-not ($serviceBits -band 1)) { '4769 (servicios)' })
        }
        else { $out.KerberosAudit = @(& $read 'Security' "*[System[(EventID=4768 or EventID=4769) and $time]]" 1).Count -gt 0 }
        # También sin la auditoría activa ahora: puede haber eventos de cuando lo estaba
        if ($out.KerberosAudit -or $out.AuditPolicyRead) {
            $etypes = "Data[@Name='TicketEncryptionType']='0x17' or Data[@Name='TicketEncryptionType']='0x18' or Data[@Name='TicketEncryptionType']='0x1' or Data[@Name='TicketEncryptionType']='0x3'"
            $rc4Events = @(& $read 'Security' "*[System[(EventID=4768 or EventID=4769) and $time]] and *[EventData[$etypes]]" $MaxEvents)
            $out.Rc4Count = $rc4Events.Count
            $out.Rc4 = @(& $group @($rc4Events | ForEach-Object {
                $p = $_.Properties
                if ($_.Id -eq 4768) { "$($p[0].Value)|krbtgt|$(& $ip $p[9].Value)|0x$('{0:X}' -f [int]$p[7].Value)" }
                else { "$($p[0].Value)|$($p[2].Value)|$(& $ip $p[6].Value)|0x$('{0:X}' -f [int]$p[5].Value)" }
            }))
        }
        if ($out.KerberosAudit -or $out.AuditPolicyRead) {
            $failed = @(& $read 'Security' "*[System[(EventID=4768 or EventID=4769) and $time]] and *[EventData[Data[@Name='Status']='0xe' or Data[@Name='Status']='0xE']]" $MaxEvents)
            $out.EtypeFailureCount = $failed.Count
            $out.EtypeFailures = @(& $group @($failed | ForEach-Object {
                $p = $_.Properties
                if ($_.Id -eq 4768) { "$($p[0].Value)|krbtgt|$(& $ip $p[9].Value)" } else { "$($p[0].Value)|$($p[2].Value)|$(& $ip $p[6].Value)" }
            }))
        }
        $kerberosOldest = & $oldest 'Security' "*[System[(EventID=4768 or EventID=4769) and $time]]"
        if ($kerberosOldest) {
            $out.KerberosSince = $kerberosOldest; $out.KerberosFailureSince = $kerberosOldest
            foreach ($kind in @(4768, '0cce9242-69ae-11d9-bed3-505054503030'), @(4769, '0cce9240-69ae-11d9-bed3-505054503030')) {
                # Aciertos y errores llevan el mismo número: los separa la palabra clave del evento
                $out.KerberosSince = & $auditedSince $out.KerberosSince $kind[1] '%%8449' '%%8448' (& $oldest 'Security' "*[System[EventID=$($kind[0]) and band(Keywords,9007199254740992) and $time]]")
                $out.KerberosFailureSince = & $auditedSince $out.KerberosFailureSince $kind[1] '%%8451' '%%8450' (& $oldest 'Security' "*[System[EventID=$($kind[0]) and band(Keywords,4503599627370496) and $time]]")
            }
        }
        $out.KerberosRead = $true
    }
    catch { $errors.Add("Kerberos: $($_.Exception.Message)") }

    # KB5073381: eventos 201 a 209 del KDC en el registro System
    $out.KdcEvents = @(); $firstInWindow = $null; $wasOff = $false
    try {
        $kdc = @(& $read 'System' "*[System[(EventID>=201 and EventID<=209) and $time]]" 2000 | Where-Object { $_.ProviderName -match 'Kerberos-Key-Distribution|Kdc' })
        $out.KdcEvents = @($kdc | Group-Object Id | ForEach-Object { "$($_.Name)|$($_.Count)|$((("$($_.Group[0].Message)") -split "`r?`n")[0])" })
        # El KDC solo anota cuando hay algo que decir: cuenta desde cuándo hay registro, no el primer evento del plazo (en un DC
        # tranquilo ese llega horas después y el resultado nunca se daba por bueno)
        $out.KdcSince = & $oldest 'System' '*'
        # Apagado al empezar el plazo: un Windows encendido escribe en System al menos una vez al día (evento 6013). Solo consta si
        # el registro llega más atrás: si no, es que se ha reciclado o vaciado
        $firstInWindow = & $oldest 'System' "*[System[$time]]"
        $wasOff = $firstInWindow -and $out.KdcSince -and $out.KdcSince -lt (Get-Date).AddDays(-$Days) -and $firstInWindow -gt (Get-Date).AddDays(-$Days).AddHours(25)
        if ($wasOff) { $out.KdcSince = $firstInWindow }
        $out.KdcRead = $true
    }
    catch { $errors.Add("eventos del KDC: $($_.Exception.Message)") }

    # LDAP: resúmenes de cada 24 horas (2887, conexiones sin firma o en claro admitidas; 2888, rechazadas porque el DC exige la
    # firma) y, si el diagnóstico está activo, el detalle por cliente (2889, en los dos casos)
    $out.LdapSimple = 0; $out.LdapUnsigned = 0; $out.LdapRejected = 0
    $ntdsKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    $regValue = { param([string]$Path, [string]$Name) try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null } }
    $out.LdapIntegrity = & $regValue $ntdsKey 'LDAPServerIntegrity'
    $out.LdapEnforce = & $regValue $ntdsKey 'LDAPServerEnforceIntegrity'
    $out.Build = [int](& $regValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'CurrentBuildNumber')
    $out.Ldap2889Enabled = $false; $out.Ldap2889 = @()
    try {
        foreach ($summary in @(& $read 'Directory Service' "*[System[(EventID=2887 or EventID=2888) and $time]]" 100)) {
            $simpleBinds = [int]"$($summary.Properties[0].Value)"
            $unsignedBinds = [int]"$($summary.Properties[1].Value)"
            if ($summary.Id -eq 2888) { $out.LdapRejected += $simpleBinds + $unsignedBinds } else { $out.LdapSimple += $simpleBinds; $out.LdapUnsigned += $unsignedBinds }
        }
        $diag = try { [int](Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics' -Name '16 LDAP Interface Events' -ErrorAction Stop).'16 LDAP Interface Events' } catch { 0 }
        $out.Ldap2889Enabled = $diag -ge 2
        if ($out.Ldap2889Enabled) {
            $out.Ldap2889 = @(& $group @(& $read 'Directory Service' "*[System[EventID=2889 and $time]]" $MaxEvents | ForEach-Object {
                $kind = if ("$($_.Properties[2].Value)" -eq '1') { 'simple en claro' } else { 'sin firma' }
                "$(& $ip $_.Properties[0].Value)|$($_.Properties[1].Value)|$kind"
            }))
        }
        $out.LdapSince = & $oldest 'Directory Service' '*'
        if ($wasOff -and (-not $out.LdapSince -or $firstInWindow -gt $out.LdapSince)) { $out.LdapSince = $firstInWindow }
        $out.LdapRead = $true
    }
    catch { $errors.Add("LDAP: $($_.Exception.Message)") }

    # NTLMv1 en los inicios de sesión en este DC (4624) y, si está la auditoría de NTLM del dominio, el NTLM que pasa por él (8004)
    $out.LogonAudit = $false; $out.NtlmV1 = @(); $out.NtlmV1Count = 0; $out.NtlmV1Anonymous = 0
    $out.NtlmAudit = $false; $out.Ntlm = @(); $out.NtlmCount = 0
    try {
        if ($out.AuditPolicyRead) { $out.LogonAudit = [bool]((& $auditBits '0CCE9215-69AE-11D9-BED3-505054503030') -band 1) }
        else { $out.LogonAudit = @(& $read 'Security' "*[System[EventID=4624 and $time]]" 1).Count -gt 0 }
        if ($out.LogonAudit) {
            # Los inicios de sesión anónimos (S-1-5-7) se anotan como NTLM V1 aunque no lo usen: no cuentan (KB 4090105)
            $v1All = @(& $read 'Security' "*[System[EventID=4624 and $time]] and *[EventData[Data[@Name='LmPackageName']='NTLM V1']]" $MaxEvents)
            $v1 = @($v1All | Where-Object { "$($_.Properties[4].Value)" -ne 'S-1-5-7' })
            $out.NtlmV1Anonymous = $v1All.Count - $v1.Count
            $out.NtlmV1AnonymousLimited = $v1All.Count -ge $MaxEvents
            $out.NtlmV1Limited = $out.NtlmV1AnonymousLimited
            if ($out.NtlmV1Limited -and $out.NtlmV1Anonymous -gt 0) {
                # Los anónimos han ocupado parte del tope y no se ve lo anterior: se vuelve a leer sin ellos
                $v1 = @(& $read 'Security' "*[System[EventID=4624 and $time]] and *[EventData[Data[@Name='LmPackageName']='NTLM V1' and Data[@Name='TargetUserSid']!='S-1-5-7']]" $MaxEvents)
                $out.NtlmV1Limited = $v1.Count -ge $MaxEvents
            }
            $out.NtlmV1Count = $v1.Count
            $out.NtlmV1 = @(& $group @($v1 | ForEach-Object { "$($_.Properties[5].Value)|$(& $ip $_.Properties[18].Value)|$($_.Properties[11].Value)" }))
            $out.LogonSince = & $oldest 'Security' "*[System[EventID=4624 and $time]]"
            if ($out.LogonSince) { $out.LogonSince = & $auditedSince $out.LogonSince '0cce9215-69ae-11d9-bed3-505054503030' '%%8449' '%%8448' $out.LogonSince }
        }
        $out.LogonRead = $true
    }
    catch { $errors.Add("inicios de sesión (NTLMv1): $($_.Exception.Message)") }
    try {
        $auditLevel = try { [int](Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name 'AuditNTLMInDomain' -ErrorAction Stop).AuditNTLMInDomain } catch { 0 }
        $out.NtlmAudit = $auditLevel -gt 0
        if ($out.NtlmAudit) {
            $ntlm = @(& $read 'Microsoft-Windows-NTLM/Operational' "*[System[EventID=8004 and $time]]" $MaxEvents)
            $out.NtlmCount = $ntlm.Count
            $out.Ntlm = @(& $group @($ntlm | ForEach-Object { "$($_.Properties[1].Value)|$($_.Properties[3].Value)" }))
            $out.NtlmSince = & $oldest 'Microsoft-Windows-NTLM/Operational' "*[System[EventID=8004 and $time]]"
        }
        $out.NtlmRead = $true
    }
    catch { $errors.Add("NTLM: $($_.Exception.Message)") }

    # SMB1: si está habilitado y, con la auditoría de acceso (Windows Server 2016 o posterior), quién lo usa
    $out.Smb1Enabled = $null; $out.Smb1AuditAvailable = $false; $out.Smb1Audit = $false; $out.Smb1 = @(); $out.Smb1Count = 0; $out.Smb1Unread = $false
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        $out.Smb1Enabled = [bool]$smb.EnableSMB1Protocol
        $out.Smb1AuditAvailable = [bool]$smb.PSObject.Properties['AuditSmb1Access']
        $out.Smb1Audit = $out.Smb1AuditAvailable -and [bool]$smb.AuditSmb1Access
        if ($out.Smb1Enabled -and $out.Smb1Audit) {
            $smbEvents = @(& $read 'Microsoft-Windows-SMBServer/Audit' "*[System[EventID=3000 and $time]]" $MaxEvents)
            $out.Smb1Count = $smbEvents.Count
            $out.Smb1 = @(& $group @($smbEvents | ForEach-Object { "$($_.Properties[0].Value)" }))
        }
    }
    catch { $out.Smb1Unread = $true; $errors.Add("SMB1: $($_.Exception.Message)") }
    $out.Errors = @($errors)
    New-Object PSObject -Property $out
}

# Cómo activar cada auditoría que falta y cómo dejarla como estaba. La opción solo lo explica (decidido el 05/12).
$script:ProtocolAuditHelp = @{
    Kerberos = @(
        "Auditoría de Kerberos (eventos 4768 y 4769) en los DCs. Si una GPO define la auditoría, cámbialo en la GPO; si no, en cada DC:"
        '  auditpol /set /subcategory:"{0CCE9242-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable   (servicio de autenticación Kerberos)'
        '  auditpol /set /subcategory:"{0CCE9240-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable   (operaciones de vales de servicio Kerberos)'
        '  Para dejarlo como estaba: el mismo comando, con disable solo en lo que no estaba activo. Míralo antes de cambiar nada: auditpol /get /category:*'
    )
    Ldap = @(
        "Detalle por cliente de LDAP sin firma (evento 2889), en cada DC; se aplica en el acto, sin reiniciar:"
        '  reg add "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics" /v "16 LDAP Interface Events" /t REG_DWORD /d 2 /f'
        '  Para desactivarlo: el mismo comando con /d 0. Genera un evento por conexión sin firma: no lo dejes activo semanas.'
    )
    Logon = @(
        "Auditoría de inicio de sesión (evento 4624, que indica si se usó NTLMv1), en cada DC:"
        '  auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable'
        '  Para dejarlo como estaba: /success:disable. Si una GPO define la auditoría, cámbialo en la GPO.'
    )
    Ntlm = @(
        "Auditoría de NTLM del dominio (evento 8004 en Microsoft-Windows-NTLM/Operational): en la GPO de los DCs,"
        "  Configuración del equipo > Directivas > Configuración de Windows > Configuración de seguridad > Directivas locales > Opciones de seguridad >"
        "  'Seguridad de red: restringir NTLM: auditar la autenticación NTLM en este dominio' = 'Habilitar todo'. Para dejarlo como estaba: 'Deshabilitar'."
    )
    Smb1 = @(
        "Auditoría de acceso por SMB1 (evento 3000 en Microsoft-Windows-SMBServer/Audit), en cada DC que sale arriba con la auditoría de SMB1 sin activar:"
        '  Set-SmbServerConfiguration -AuditSmb1Access $true -Force     (para desactivarla: -AuditSmb1Access $false)'
    )
}

function Show-ProtocolAuditHelp {
    param([Parameter(Mandatory)][string]$Key)
    foreach ($line in $script:ProtocolAuditHelp[$Key]) { Write-Host "      $line" -ForegroundColor DarkGray }
}

function Test-LegacyProtocolUsage {
    Write-Host ""
    Write-Host "=== Protocolos antiguos en uso (solo lectura: no se realiza ningún cambio) ===" -ForegroundColor Cyan
    Write-Log INFO "Inicio de la revisión de protocolos antiguos en uso."
    Reset-SessionSection -Key 'Protocolos' -Capture
    if (-not (Test-TaskRequirement -Task 'Protocolos antiguos en uso' -OnDC -DomainAdmin)) { return }
    $days = 7
    Write-Host "Quién usa todavía RC4, LDAP sin firma, NTLMv1 o SMB1: lo que se romperá al endurecer el dominio. Se leen los registros de" -ForegroundColor DarkGray
    Write-Host "eventos de los DCs del dominio de los últimos $days días. Si una fuente no tiene la auditoría activa, se dice y se explica cómo activarla." -ForegroundColor DarkGray

    try { $dcs = @(Get-ADDomainController -Filter * -ErrorAction Stop | Sort-Object HostName) }
    catch {
        Write-Host "ERROR: no se pudo obtener la lista de DCs del dominio: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log ERROR "Protocolos: no se pudo obtener la lista de DCs: $($_.Exception.Message)"
        return
    }
    $localFqdn = Get-LocalFqdn
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($dc in $dcs) {
        $short = $dc.HostName.Split('.')[0]
        Write-Host "  Leyendo $short..." -ForegroundColor DarkGray
        try {
            if ($dc.HostName -eq $localFqdn) { $data = & $script:ProtocolUsageCollector $days 20000 }
            elseif (-not (Test-TcpPort -ComputerName $dc.HostName -Port 5985)) { throw 'no responde por WinRM (5985)' }
            else { $data = Invoke-Command -ComputerName $dc.HostName -ScriptBlock $script:ProtocolUsageCollector -ArgumentList $days, 20000 -ErrorAction Stop }
            foreach ($failedPart in @($data.Errors)) { Write-Status AVISO "$($short): no se pudo leer $failedPart" }
            # Los eventos de System y los inicios de sesión de antes de su promoción son de cuando no era DC: no cuentan
            $promotedOn = try { (Get-ADObject -Identity $dc.NTDSSettingsObjectDN -Properties whenCreated -ErrorAction Stop).whenCreated } catch { $null }
            # Un RODC se puede preparar mucho antes de unirle su servidor: cuenta desde que se activó su cuenta de equipo
            if ($promotedOn -and $dc.IsReadOnly -and $dc.ComputerObjectDN) {
                try {
                    $enabledOn = (Get-ADReplicationAttributeMetadata -Object $dc.ComputerObjectDN -Server $localFqdn -Properties userAccountControl -ErrorAction Stop | Where-Object { $_.AttributeName -eq 'userAccountControl' } | Select-Object -First 1).LastOriginatingChangeTime
                    if ($enabledOn -and $enabledOn -gt $promotedOn) { $promotedOn = $enabledOn }
                }
                catch { Write-Log INFO "Protocolos: no se pudo leer desde cuándo está activa la cuenta de $($short): $($_.Exception.Message)" }
            }
            if ($promotedOn) { foreach ($sinceName in 'KdcSince', 'LogonSince') { if ($data.$sinceName -and $data.$sinceName -lt $promotedOn) { $data.$sinceName = $promotedOn } } }
            # Claves que ve su KDC (4768) y evento 42: aparte, para que un fallo aquí no quite los datos de los protocolos
            $keys = $null
            try {
                if ($dc.HostName -eq $localFqdn) { $keys = & $script:KdcKeyEvidenceCollector $days 300 30 }
                else { $keys = Invoke-Command -ComputerName $dc.HostName -ScriptBlock $script:KdcKeyEvidenceCollector -ArgumentList $days, 300, 30 -ErrorAction Stop }
                foreach ($failedPart in @($keys.Errors)) { Write-Status AVISO "$($short): no se pudieron leer los $failedPart" }
            }
            catch { Write-Status AVISO "$($short): no se pudieron leer las claves que ve su KDC: $($_.Exception.Message)" }
            $results.Add([PSCustomObject]@{ Short = $short; Data = $data; Keys = $keys; IsReadOnly = [bool]$dc.IsReadOnly })
        }
        catch {
            Write-Status AVISO "no se han podido leer los eventos de $($dc.HostName): $($_.Exception.Message). Sus datos no están en este informe."
        }
    }
    if ($results.Count -eq 0) { return }
    $list = { param($Items, [int]$Take = 10) @($Items | Select-Object -First $Take) }
    # Entradas de una lista de todos los DCs, con el DC al final ('...|DC'); sin las vacías (un DC sin datos). Primero las que
    # más se repiten, sean del DC que sean
    $entries = {
        param([string]$Property, $From = $results)
        $all = @($From | ForEach-Object { $dcName = $_.Short; @($_.Data.$Property) | Where-Object { "$_" } | ForEach-Object { "$_|$dcName" } })
        if ($Property -eq 'KdcEvents') { return $all }
        @($all | Sort-Object @{ Expression = { [int](($_ -split '\|')[-2]) }; Descending = $true })
    }
    $namesOf = { param($Items) Join-SpanishList @($Items | ForEach-Object { $_.Short }) }
    # Los recuentos se detienen en MaxEvents por DC: con alguno en el tope, el total es un mínimo
    $countText = {
        param([string]$Property)
        $total = ($results | ForEach-Object { [int]$_.Data.$Property } | Measure-Object -Sum).Sum
        if (@($results | Where-Object { [int]$_.Data.$Property -ge [int]$_.Data.MaxEvents -and [int]$_.Data.MaxEvents -gt 0 }).Count -gt 0) { "al menos $total" } else { "$total" }
    }
    # Conclusión de una fuente en la que no ha salido nada: OK solo en los DCs con datos de todo el plazo. En los demás se
    # dice desde cuándo hay datos: unas horas no bastan para desactivar un protocolo
    $windowStart = (Get-Date).AddDays(-$days).AddHours(2)
    # Lo que se queda sin datos bastantes, para que el resumen no lo dé por bueno: en pantalla son INFO, que no llegan a él
    $partial = [ordered]@{}
    $markPartial = {
        param([string]$Source, [string[]]$Dcs)
        if (-not $partial.Contains($Source)) { $partial[$Source] = New-Object System.Collections.Generic.List[string] }
        foreach ($name in $Dcs) { if (-not $partial[$Source].Contains($name)) { $partial[$Source].Add($name) } }
    }
    $sourceNames = @{ KerberosSince = 'Kerberos con RC4'; KerberosFailureSince = 'peticiones rechazadas'; KdcSince = 'eventos del KDC'; LdapSince = 'LDAP sin firma'; LogonSince = 'NTLMv1' }
    # Las primeras entradas de una lista, para la línea que va al resumen; la lista completa queda también en el log
    $summaryOf = {
        param([string[]]$Texts, [int]$Max = 3)
        "$((@($Texts | Select-Object -First $Max)) -join '; ')$(if ($Texts.Count -gt $Max) { "; y $($Texts.Count - $Max) más" })"
    }
    $showList = {
        param([string[]]$Texts, [string]$Color, [int]$Max)
        foreach ($text in @($Texts | Select-Object -First $Max)) { Write-Host "      $text" -ForegroundColor $Color; Write-Log INFO "Protocolos: $text" }
        if ($Texts.Count -gt $Max) { Write-Host "      ... y $($Texts.Count - $Max) más." -ForegroundColor $Color }
    }
    $nothing = {
        param($Items, [string]$SinceProperty, [string]$Text, [string]$Suffix)
        & $markPartial $sourceNames[$SinceProperty] @($Items | Where-Object { -not $_.Data.$SinceProperty -or $_.Data.$SinceProperty -gt $windowStart } | ForEach-Object { $_.Short })
        $full = @($Items | Where-Object { $_.Data.$SinceProperty -and $_.Data.$SinceProperty -le $windowStart })
        if ($full.Count -gt 0) { Write-Status OK "$Text en $days días en $(& $namesOf $full).$Suffix" }
        foreach ($entry in @($Items | Where-Object { $_.Data.$SinceProperty -and $_.Data.$SinceProperty -gt $windowStart })) {
            $since = $entry.Data.$SinceProperty
            Write-Status INFO "$Text en $($entry.Short), pero solo hay datos desde el $($since.ToString('dd/MM/yyyy HH:mm')) (hace $(Format-Age ((Get-Date) - $since))): no basta para darlo por bueno.$Suffix"
        }
        $empty = @($Items | Where-Object { -not $_.Data.$SinceProperty })
        if ($empty.Count -gt 0) { Write-Status INFO "sin datos en $(& $namesOf $empty): su registro no tiene ningún evento de este tipo en $days días." }
    }
    # DCs en los que no se pudo leer la fuente (el error ya ha salido arriba)
    $notRead = {
        param([string]$ReadProperty, [string]$What)
        $failed = @($results | Where-Object { -not $_.Data.$ReadProperty })
        if ($failed.Count -gt 0) { Write-Status AVISO "sin datos de $What en $(& $namesOf $failed): no se han podido leer sus eventos." }
    }
    # Por qué no hay datos de una auditoría: leída con auditpol (no está activa) o deducida de que no hay eventos
    $noAuditText = {
        param([string[]]$Dcs, [string]$Events, [string]$What)
        $byPolicy = @($results | Where-Object { $Dcs -contains $_.Short -and $_.Data.AuditPolicyRead } | ForEach-Object { $_.Short })
        $byEvents = @($Dcs | Where-Object { $byPolicy -notcontains $_ })
        if ($byPolicy.Count -gt 0) { Write-Status AVISO "sin datos de $(Join-SpanishList $byPolicy): la auditoría de $What (eventos $Events) no está activa." }
        if ($byEvents.Count -gt 0) { Write-Status AVISO "sin datos de $(Join-SpanishList $byEvents): no hay eventos $Events en $days días (no se pudo leer la directiva de auditoría: la auditoría de $What no está activa o no ha habido actividad)." }
    }

    # --- 1. Kerberos con RC4 o DES ---
    Write-Host "`n[1/5] Kerberos con RC4 o DES (KB5073381: los DCs en su modo de cumplimiento pueden dejar de emitir tickets RC4)" -ForegroundColor DarkCyan
    & $notRead 'KerberosRead' 'Kerberos'
    $kerberosRead = @($results | Where-Object { $_.Data.KerberosRead })
    foreach ($entry in @($kerberosRead | Where-Object { $_.Data.KerberosAudit -and @($_.Data.KerberosMissing | Where-Object { $_ }).Count -gt 0 })) {
        Write-Status AVISO "$($entry.Short): solo audita la mitad de los tickets; faltan los eventos $(Join-SpanishList @($entry.Data.KerberosMissing))."
    }
    $noAudit = @($kerberosRead | Where-Object { -not $_.Data.KerberosAudit } | ForEach-Object { $_.Short })
    # Con eventos de estos días, la auditoría se ha desactivado hace poco: lo que haya se muestra igual
    $stoppedAudit = @($kerberosRead | Where-Object { -not $_.Data.KerberosAudit -and $_.Data.KerberosSince } | ForEach-Object { $_.Short })
    if ($stoppedAudit.Count -gt 0) { Write-Status AVISO "$(Join-SpanishList $stoppedAudit): la auditoría de los tickets de Kerberos emitidos (eventos 4768/4769) no está activa ahora. Solo hay datos de cuando lo estaba." }
    $stoppedClean = @($kerberosRead | Where-Object { $stoppedAudit -contains $_.Short -and [int]$_.Data.Rc4Count -eq 0 } | ForEach-Object { $_.Short })
    if ($stoppedClean.Count -gt 0) { Write-Status INFO "en los datos que quedan en $(Join-SpanishList $stoppedClean) no hay ningún ticket con RC4 ni DES." -Indent 4 }
    $neverAudit = @($noAudit | Where-Object { $stoppedAudit -notcontains $_ })
    if ($neverAudit.Count -gt 0) { & $noAuditText $neverAudit '4768/4769' 'Kerberos' }
    $kerberosHelpShown = $noAudit.Count -gt 0 -or @($kerberosRead | Where-Object { @($_.Data.KerberosMissing | Where-Object { $_ }).Count -gt 0 }).Count -gt 0
    if ($kerberosHelpShown) { Show-ProtocolAuditHelp 'Kerberos' }
    # Con el nivel funcional anterior a 2008, el KDC cifra con RC4 todos los tickets de inicio de sesión, haya o no claves AES
    $domainLevel = try { [int](Get-ADDomain -Server $localFqdn -ErrorAction Stop).DomainMode } catch { -1 }
    $oldLevel = $domainLevel -ge 0 -and $domainLevel -lt 3
    $rc4 = @(& $entries 'Rc4')
    $rc4Total = ($results | ForEach-Object { [int]$_.Data.Rc4Count } | Measure-Object -Sum).Sum
    if ($rc4Total -gt 0) {
        $rc4Text = @($rc4 | ForEach-Object { $p = $_ -split '\|'; '{0} -> {1} desde {2} ({3}) en {4}: {5}' -f $p[0], $p[1], $p[2], $p[3], $p[5], (Format-Times $p[4]) })
        Write-Status AVISO "$(& $countText 'Rc4Count') ticket(s) emitidos con RC4 o DES en $days días: $(& $summaryOf $rc4Text)."
        # Con 3 o menos, el aviso ya los trae todos
        if ($rc4Text.Count -gt 3) {
            Write-Host "      Detalle (cuenta -> servicio, equipo que lo pide, cifrado y DC):" -ForegroundColor DarkGray
            & $showList $rc4Text 'Yellow' 15
        }
        # Un servicio con el nombre de otro dominio es el ticket de paso por la confianza: lo cifra la clave de la confianza
        $trustNames = @(try { Get-ADObject -SearchBase "CN=System,$((Get-ADDomain -Server $localFqdn -ErrorAction Stop).DistinguishedName)" -SearchScope OneLevel -LDAPFilter '(objectClass=trustedDomain)' -Properties trustPartner, flatName -Server $localFqdn -ErrorAction Stop | ForEach-Object { "$($_.trustPartner)"; "$($_.flatName)" } } catch { Write-Log INFO "No se pudieron leer las confianzas: $($_.Exception.Message)" }) | Where-Object { $_ }
        $trustTickets = @($rc4 | ForEach-Object { ("$_" -split '\|')[1] } | Where-Object { $trustNames -contains $_ } | Sort-Object -Unique)
        $accountTickets = @($rc4 | Where-Object { $trustNames -notcontains ("$_" -split '\|')[1] })
        if (-not $oldLevel -and $trustTickets.Count -gt 0) { Write-Status INFO "Los tickets hacia $(Join-SpanishList $trustTickets) son de paso a otro dominio: los cifra la clave de la confianza, no la de la cuenta, y no se arreglan cambiando contraseñas. Si aún no está activado, activa AES en los dos lados de la confianza (propiedades de la confianza > 'El otro dominio admite cifrado AES de Kerberos'); si ya lo está en este, son de antes de activarlo o falta en el otro lado." -Indent 4 }
        if (-not $oldLevel -and $accountTickets.Count -gt 0) { Write-Status INFO "Cuenta sin claves AES: cambia su contraseña (la cuenta que ejecuta el script, opción 100). Cuenta limitada a RC4 en msDS-SupportedEncryptionTypes (las lista la opción 7): incluye AES (0x18) si su servicio lo admite. Servicio o equipo que solo admite RC4: actualízalo o, como excepción, añade RC4 a su msDS-SupportedEncryptionTypes." -Indent 4 }
    }
    if ($oldLevel) { Write-Status AVISO "el nivel funcional del dominio es $(Get-FunctionalLevelName $domainLevel): con él, el KDC cifra con RC4 todos los tickets de inicio de sesión, aunque krbtgt y las cuentas tengan claves AES. Cambiar contraseñas no lo arregla: sube el nivel a Windows Server 2008 o superior (opción 9)." }
    # También con hallazgos en algún DC: los demás se nombran con lo que se ha visto en ellos
    # (los que solo auditan la mitad de los tickets ya tienen su AVISO: de ellos no se da por bueno)
    $rc4Clean = @($kerberosRead | Where-Object { $_.Data.KerberosAudit -and [int]$_.Data.Rc4Count -eq 0 -and @($_.Data.KerberosMissing | Where-Object { $_ }).Count -eq 0 })
    if ($rc4Clean.Count -gt 0) {
        & $nothing $rc4Clean 'KerberosSince' 'ningún ticket con RC4 ni DES'
        Write-Status INFO "Una cuenta sin claves AES puede no salir aquí, porque su ticket de inicio de sesión va cifrado con la clave de krbtgt: las que no las tienen están en la opción 7." -Indent 4
    }
    # Claves de krbtgt según el KDC de cada DC escribible (un RODC usa su propia cuenta krbtgt_NNNNN), en el 4768 más
    # reciente posterior a su último cambio de contraseña
    $krbtgtSet = try { (Get-ADUser -Identity "$((Get-ADDomain -Server $localFqdn -ErrorAction Stop).DomainSID.Value)-502" -Properties PasswordLastSet -Server $localFqdn -ErrorAction Stop).PasswordLastSet } catch { $null }
    # y el cifrado del TGT (los 4768 de cualquier DC 2008 o posterior lo traen): lo que usa el KDC, no solo lo que tiene
    $withoutEvidence = New-Object System.Collections.Generic.List[string]
    # Última prueba de claves AES de krbtgt en cada DC. Un evento 42 anterior a las claves de un 4768 ya está resuelto; si lo
    # posterior es solo un ticket con AES, los datos se contradicen (el mismo criterio que la cabecera)
    $krbtgtAesTime = @{}
    $krbtgtKeysTime = @{}
    if (-not $krbtgtSet) { Write-Status AVISO 'no se pudo leer cuándo se cambió la contraseña de krbtgt: no se valoran sus claves con los eventos del KDC (opción 7 para las fechas).' }
    foreach ($r in @($results | Where-Object { $krbtgtSet -and -not $_.IsReadOnly -and $_.Keys })) {
        $seen = $r.Keys.Krbtgt
        $tgt = $r.Keys.KrbtgtTicket
        $legacy = $r.Keys.LegacyTickets
        $tgtNew = [bool]($tgt -and $krbtgtSet -and $tgt.Time -ge $krbtgtSet)
        $aesTimes = @($(if ($tgtNew) { $tgt.Time }); $(if ($seen -and $seen.Time -ge $krbtgtSet -and "$($seen.Keys)" -match 'AES') { $seen.Time }))
        $krbtgtAesTime[$r.Short] = @($aesTimes | Where-Object { $_ } | Sort-Object -Descending) | Select-Object -First 1
        $krbtgtKeysTime[$r.Short] = if ($seen -and $seen.Time -ge $krbtgtSet -and "$($seen.Keys)" -match 'AES') { $seen.Time }
        # Con un evento 42 posterior no se afirma nada aquí: lo dice el apartado 2, con el mismo criterio que la cabecera (manda
        # la prueba más reciente). Con el nivel anterior a 2008 ya se ha dicho qué pasa
        $krbtgtWeak = $r.Keys.Weak['krbtgt']
        if ($krbtgtWeak -and $krbtgtWeak.Time -ge $krbtgtSet -and (-not $krbtgtKeysTime[$r.Short] -or $krbtgtWeak.Time -ge $krbtgtKeysTime[$r.Short])) { continue }
        if ($oldLevel) { continue }
        # Un ticket con RC4 puede deberse a la cuenta que lo pide: solo hace dudar de krbtgt si no hay ninguno con AES y son varias
        $onlyLegacy = [bool](-not $tgtNew -and $legacy -and $krbtgtSet -and $legacy.Time -ge $krbtgtSet -and @($legacy.Accounts).Count -ge 3)
        # Los -> krbtgt de la lista de arriba son inicios de sesión de clientes o cuentas que solo admiten RC4: no contradicen al resto
        $exceptText = if (@($r.Data.Rc4 | Where-Object { "$_" -like '*|krbtgt|*' }).Count -gt 0) { ", salvo los que salen arriba, de clientes o cuentas que solo admiten RC4$(if ($krbtgtSet -and $krbtgtSet -gt (Get-Date).AddDays(-$days)) { ' o de antes del último cambio de contraseña de krbtgt' })" } else { '' }
        $legacyText = if ($onlyLegacy) { "los $($legacy.Count) tickets de inicio de sesión vistos, de $(@($legacy.Accounts).Count) cuentas, van todos con $($legacy.Name)" } else { '' }
        if ($seen -and $krbtgtSet -and $seen.Time -ge $krbtgtSet) {
            if ("$($seen.Keys)" -notmatch 'AES') { Write-Status FALLO "el KDC de $($r.Short) solo tiene claves $($seen.Keys) para krbtgt: un DC con Windows Server 2025 no podrá emitir tickets de inicio de sesión. Procedimiento para restablecerla: opción 9." }
            elseif ($onlyLegacy) { Write-Status AVISO "krbtgt tiene claves AES según el KDC de $($r.Short) ($($seen.Keys)), pero $($legacyText): comprueba el nivel funcional del dominio (opción 9) y si krbtgt o esas cuentas están limitadas a RC4." }
            else { Write-Status OK "krbtgt tiene claves AES según el KDC de $($r.Short) ($($seen.Keys))$(if ($tgtNew) { "; los tickets de inicio de sesión van con $($tgt.Name)$exceptText" })." }
        }
        elseif ($tgtNew) { Write-Status OK "el KDC de $($r.Short) cifra los tickets de inicio de sesión con $($tgt.Name)$($exceptText): krbtgt tiene claves AES." }
        elseif ($onlyLegacy) { Write-Status AVISO "en $($r.Short), $($legacyText): puede que krbtgt no tenga claves AES o que esas cuentas no las tengan. Compruébalo con la opción 7; el procedimiento para restablecer krbtgt está en la opción 9." }
        elseif ($r.Keys.Audit4768) { $withoutEvidence.Add($r.Short) }
    }
    if ($withoutEvidence.Count -gt 0) {
        Write-Status INFO "$(Join-SpanishList $withoutEvidence): ningún ticket con AES posterior al último cambio de contraseña de krbtgt; las claves de krbtgt se deducen por fechas (opción 7)."
    }

    # --- 2. Peticiones rechazadas por el cifrado y eventos del KDC ---
    Write-Host "`n[2/5] Peticiones rechazadas por el cifrado y eventos del KDC (42 y 201 a 209)" -ForegroundColor DarkCyan
    $failures = @(& $entries 'EtypeFailures')
    $failureTotal = ($results | ForEach-Object { [int]$_.Data.EtypeFailureCount } | Measure-Object -Sum).Sum
    if ($failureTotal -gt 0) {
        $failureText = @($failures | ForEach-Object { $p = $_ -split '\|'; '{0} -> {1} desde {2} en {3}: {4}' -f $p[0], $p[1], $p[2], $p[4], (Format-Times $p[3]) })
        Write-Status FALLO "$(& $countText 'EtypeFailureCount') petición(es) Kerberos rechazadas porque el KDC no admite el cifrado (KDC_ERR_ETYPE_NOTSUPP, 0xE): ya están fallando: $(& $summaryOf $failureText)."
        if ($failureText.Count -gt 3) { & $showList $failureText 'Red' 10 }
    }
    $failureClean = @($kerberosRead | Where-Object { [int]$_.Data.EtypeFailureCount -eq 0 })
    if ($failureClean.Count -gt 0) {
        $failureAudited = @($failureClean | Where-Object { $_.Data.KerberosFailureAudit })
        $failureUnknown = @($failureClean | Where-Object { $null -eq $_.Data.KerberosFailureAudit } | ForEach-Object { $_.Short })
        $failureOff = @($failureClean | Where-Object { $_.Data.KerberosFailureAudit -eq $false } | ForEach-Object { $_.Short })
        if ($failureAudited.Count -gt 0) { & $nothing $failureAudited 'KerberosFailureSince' 'ninguna petición rechazada por el cifrado' ' Auditoría de errores de Kerberos activa.' }
        if ($failureOff.Count -gt 0) {
            & $markPartial 'peticiones rechazadas' $failureOff
            Write-Status INFO "sin datos de peticiones rechazadas en $(Join-SpanishList $failureOff): la auditoría de errores de Kerberos no está activa$(if ($kerberosHelpShown) { ' (/failure:enable en los comandos de arriba)' } else { '. Se activa con /failure:enable en estos comandos:' })$(if ($kerberosHelpShown) { '.' })"
            if (-not $kerberosHelpShown) { Show-ProtocolAuditHelp 'Kerberos' }
        }
        if ($failureUnknown.Count -gt 0) { Write-Status INFO "ninguna petición rechazada por el cifrado en $(Join-SpanishList $failureUnknown) (solo se registran si la auditoría de errores de Kerberos está activa)." }
    }
    $kdcEvents = & $entries 'KdcEvents'
    foreach ($entry in $kdcEvents) {
        # Id|veces|primera línea del mensaje|DC (el mensaje podría contener '|')
        $p = $entry -split '\|'
        $message = if ($p.Count -gt 3) { $p[2..($p.Count - 2)] -join '|' } else { '' }
        $blocked = [int]$p[0] -in 203, 204, 208, 209
        $text = "evento $($p[0]) del KDC en $($p[-1]): $(Format-Times $p[1]). $message"
        if ($blocked) { Write-Status FALLO "$text (peticiones bloqueadas por KB5073381)" } else { Write-Status AVISO "$text (configuración que depende de RC4)" }
    }
    & $notRead 'KdcRead' 'eventos del KDC'
    $kdcClean = @($results | Where-Object { $_.Data.KdcRead -and @($_.Data.KdcEvents | Where-Object { "$_" }).Count -eq 0 })
    # Sin las claves en los 4768 faltan ya las actualizaciones de 2025: tampoco puede anotar estos eventos. En 2012 y 2012 R2 los
    # 4768 nunca las llevan, tampoco con las actualizaciones de pago al día: ahí no se sabe
    $kdcOld = @($kdcClean | Where-Object { $_.Keys -and $_.Keys.Audit4768 -and -not $_.Keys.KeyFields -and [int]$_.Data.Build -ge 14393 })
    $kdcClean = @($kdcClean | Where-Object { $kdcOld -notcontains $_ })
    if ($kdcOld.Count -gt 0) {
        & $markPartial 'eventos del KDC' @($kdcOld | ForEach-Object { $_.Short })
        Write-Status INFO "sin datos de los eventos 201 a 209 en $(& $namesOf $kdcOld): solo los anota un DC con las actualizaciones de Windows de enero de 2026 o posteriores, y ahí no constan ni las de 2025."
    }
    if ($kdcClean.Count -gt 0) {
        & $nothing $kdcClean 'KdcSince' 'ningún evento 201 a 209 del KDC'
        Write-Status INFO "Los eventos 201 a 209 solo los anota un DC con las actualizaciones de Windows de enero de 2026 o posteriores: en uno sin ellas, que no salgan no significa nada." -Indent 4
    }
    # Evento 42 (KB5021131): cuentas sin claves seguras (AES), en los últimos 30 días. Si la contraseña se cambió después,
    # ya no cuenta
    foreach ($r in @($results | Where-Object { $_.Keys })) {
        foreach ($name in @($r.Keys.Weak.Keys | Sort-Object)) {
            $weak = $r.Keys.Weak[$name]
            $setDate = if ($name -eq 'krbtgt') { $krbtgtSet } else { try { (Get-ADUser -Identity $name -Properties PasswordLastSet -Server $localFqdn -ErrorAction Stop).PasswordLastSet } catch { $null } }
            $text = "evento 42 del KDC en $($r.Short): carece de claves seguras (AES) para '$name' ($(Format-Times $weak.Times) en 30 días, la última el $($weak.Time.ToString('dd/MM/yyyy HH:mm')))"
            if ($setDate -and $weak.Time -lt $setDate) { Write-Status INFO "$text; su contraseña se cambió después ($($setDate.ToString('dd/MM/yyyy HH:mm'))): resuelto si no vuelve a aparecer." }
            elseif ($name -eq 'krbtgt' -and $krbtgtKeysTime[$r.Short] -and $krbtgtKeysTime[$r.Short] -gt $weak.Time) { Write-Status INFO "$text; después, el $($krbtgtKeysTime[$r.Short].ToString('dd/MM/yyyy HH:mm')), ese KDC ya tenía claves AES de krbtgt: resuelto si no vuelve a aparecer." }
            elseif ($name -eq 'krbtgt' -and $krbtgtAesTime[$r.Short] -and $krbtgtAesTime[$r.Short] -gt $weak.Time) { Write-Status AVISO "$text; pero después, el $($krbtgtAesTime[$r.Short].ToString('dd/MM/yyyy HH:mm')), ese KDC cifró un ticket de inicio de sesión con AES. Los datos se contradicen: no se puede asegurar que krbtgt tenga claves AES. Ante la duda, restablécela (procedimiento en la opción 9)." }
            elseif ($name -eq 'krbtgt' -and -not $r.IsReadOnly -and $oldLevel) { Write-Status FALLO "$text. Sube antes el nivel funcional del dominio (apartado 1); si después sigue saliendo, restablece krbtgt (procedimiento en la opción 9)." }
            # Las claves de krbtgt son las mismas en todos los DCs escribibles: si otro las tiene, puede faltar replicar su contraseña
            elseif ($name -eq 'krbtgt' -and -not $r.IsReadOnly -and @($krbtgtAesTime.Keys | Where-Object { $_ -ne $r.Short -and $krbtgtAesTime[$_] }).Count -gt 0) { Write-Status FALLO "$text. En $(Join-SpanishList @($krbtgtAesTime.Keys | Where-Object { $_ -ne $r.Short -and $krbtgtAesTime[$_] } | Sort-Object)) krbtgt sí tiene claves AES: comprueba antes que $($r.Short) replica bien (opción 1). Si está bien y el evento sigue saliendo, restablece krbtgt (procedimiento en la opción 9)." }
            elseif ($name -eq 'krbtgt' -and -not $r.IsReadOnly) { Write-Status FALLO "$text. krbtgt cifra los tickets de inicio de sesión de todo el dominio: restablécela (procedimiento en la opción 9)." }
            else { Write-Status AVISO "$text. Cambia su contraseña: así se generan sus claves AES." }
        }
    }
    # Solo los DCs en los que se han podido leer esos eventos
    $weakClean = @($results | Where-Object { $_.Keys -and @($_.Keys.Errors | Where-Object { "$_" -like 'eventos 42*' }).Count -eq 0 -and @($_.Keys.Weak.Keys | Where-Object { $_ }).Count -eq 0 })
    if ($weakClean.Count -gt 0) {
        & $nothing $weakClean 'KdcSince' 'ningún evento 42 del KDC (cuentas sin claves seguras)'
        # Con las claves en los 4768 (2025) están también las de noviembre de 2022, que traen el evento 42
        if (@($weakClean | Where-Object { -not $_.Keys.KeyFields }).Count -gt 0) { Write-Status INFO "El evento 42 solo lo anota un DC con las actualizaciones de Windows de noviembre de 2022 o posteriores." -Indent 4 }
    }

    # --- 3. LDAP sin firma o en claro ---
    Write-Host "`n[3/5] LDAP sin firma o con contraseña en claro" -ForegroundColor DarkCyan
    & $notRead 'LdapRead' 'LDAP'
    $ldapRead = @($results | Where-Object { $_.Data.LdapRead })
    # Un DC que ya exige la firma (Windows Server 2025, de serie) no admite esas conexiones: las rechaza
    $signing = @($ldapRead | Where-Object { (Get-LdapSecurityState -Integrity $_.Data.LdapIntegrity -Enforce $_.Data.LdapEnforce -Build ([int]$_.Data.Build)).SigningRequired })
    $open = @($ldapRead | Where-Object { $signing -notcontains $_ })
    $showClients = {
        param($From)
        $detail = @(& $entries 'Ldap2889' $From)
        if ($detail.Count -eq 0) { return }
        Write-Host "      Clientes (dirección, cuenta, tipo y DC):" -ForegroundColor DarkGray
        & $showList @($detail | ForEach-Object { $p = $_ -split '\|'; '{0} ({1}), {2}, en {3}: {4}' -f $p[0], $p[1], $p[2], $p[4], (Format-Times $p[3]) }) 'Yellow' 10
    }
    $hasDetail = { param($Item) @($Item.Data.Ldap2889 | Where-Object { "$_" }).Count -gt 0 }
    $ldapWithoutDetail = New-Object System.Collections.Generic.List[string]
    # Admitidas: también las de un DC que ahora exige la firma, si su resumen es de antes de exigirla
    $admitted = @($ldapRead | Where-Object { [int]$_.Data.LdapSimple + [int]$_.Data.LdapUnsigned -gt 0 -or ($open -contains $_ -and (& $hasDetail $_)) })
    if ($admitted.Count -gt 0) {
        $simple = ($admitted | ForEach-Object { [int]$_.Data.LdapSimple } | Measure-Object -Sum).Sum
        $unsigned = ($admitted | ForEach-Object { [int]$_.Data.LdapUnsigned } | Measure-Object -Sum).Sum
        if ($simple + $unsigned -gt 0) { Write-Status AVISO "en $(& $namesOf $admitted), en $days días (eventos 2887): $unsigned conexión(es) LDAP sin firma y $simple con contraseña en claro (bind simple sin SSL/TLS). Fallarán al exigir la firma LDAP." }
        else { Write-Status AVISO "en $(& $namesOf $admitted), conexiones LDAP sin firma o con contraseña en claro desde que está activo el diagnóstico (eventos 2889; aún no hay resumen diario 2887). Fallarán al exigir la firma LDAP." }
        & $showClients @($admitted | Where-Object { $open -contains $_ })
        foreach ($entry in $admitted) { if (-not $entry.Data.Ldap2889Enabled) { $ldapWithoutDetail.Add($entry.Short) } }
    }
    $rejecting = @($ldapRead | Where-Object { [int]$_.Data.LdapRejected -gt 0 -or ($signing -contains $_ -and (& $hasDetail $_)) })
    if ($rejecting.Count -gt 0) {
        $rejected = ($rejecting | ForEach-Object { [int]$_.Data.LdapRejected } | Measure-Object -Sum).Sum
        $rejectedText = if ($rejected -gt 0) { "$rejected conexión(es) LDAP sin firma o con contraseña en claro rechazadas en $days días (eventos 2888)" } else { 'conexiones LDAP sin firma o con contraseña en claro rechazadas desde que está activo el diagnóstico (eventos 2889)' }
        Write-Status FALLO "en $(& $namesOf $rejecting), $($rejectedText): exige la firma, así que esos clientes ya están fallando. Configúralos con LDAPS o con firma."
        & $showClients @($rejecting | Where-Object { $signing -contains $_ })
        foreach ($entry in $rejecting) { if (-not $entry.Data.Ldap2889Enabled -and -not $ldapWithoutDetail.Contains($entry.Short)) { $ldapWithoutDetail.Add($entry.Short) } }
    }
    # Sin nada: el resumen sale cada 24 horas, así que con el DC recién arrancado todavía no se sabe. El detalle por cliente
    # (diagnóstico activo) tampoco basta: solo cuenta desde que se activó
    $ldapClean = @($ldapRead | Where-Object { $admitted -notcontains $_ -and $rejecting -notcontains $_ })
    $tooSoon = @($ldapClean | Where-Object { $_.Data.BootTime -and $_.Data.BootTime -gt (Get-Date).AddHours(-25) })
    if ($tooSoon.Count -gt 0) { & $markPartial 'LDAP sin firma' @($tooSoon | ForEach-Object { $_.Short }) }
    foreach ($entry in $tooSoon) {
        $bootAge = Format-Age ((Get-Date) - $entry.Data.BootTime)
        if ($entry.Data.Ldap2889Enabled) {
            $noneText = if ($signing -contains $entry) { 'ninguna conexión LDAP rechazada por no ir firmada' } else { 'ninguna conexión LDAP sin firma ni en claro' }
            Write-Status INFO "$noneText en $($entry.Short) en el detalle por cliente (eventos 2889), pero arrancó hace $bootAge y el resumen sale cada 24 horas: no basta para darlo por bueno. Repite la opción mañana."
        }
        else { Write-Status INFO "sin datos de $($entry.Short): arrancó hace $bootAge y el resumen de conexiones sin firma sale cada 24 horas. Repite la opción mañana." }
    }
    $ldapKnown = @($ldapClean | Where-Object { $tooSoon -notcontains $_ })
    $knownOpen = @($ldapKnown | Where-Object { $open -contains $_ })
    $knownSigning = @($ldapKnown | Where-Object { $signing -contains $_ })
    if ($knownOpen.Count -gt 0) { & $nothing $knownOpen 'LdapSince' 'ninguna conexión LDAP sin firma ni en claro' }
    if ($knownSigning.Count -gt 0) { & $nothing $knownSigning 'LdapSince' 'ninguna conexión LDAP rechazada por no ir firmada' ' Ya exige la firma.' }
    if ($ldapWithoutDetail.Count -gt 0) {
        Write-Status INFO "sin el detalle por cliente en $(Join-SpanishList $ldapWithoutDetail): el diagnóstico de LDAP (evento 2889) no está activo." -Indent 4
        Show-ProtocolAuditHelp 'Ldap'
    }

    # --- 4. NTLMv1 y NTLM ---
    Write-Host "`n[4/5] NTLMv1 y NTLM" -ForegroundColor DarkCyan
    & $notRead 'LogonRead' 'inicios de sesión con NTLMv1'
    $logonRead = @($results | Where-Object { $_.Data.LogonRead })
    $noLogonAudit = @($logonRead | Where-Object { -not $_.Data.LogonAudit } | ForEach-Object { $_.Short })
    if ($noLogonAudit.Count -gt 0) {
        & $noAuditText $noLogonAudit '4624' 'inicio de sesión'
        Show-ProtocolAuditHelp 'Logon'
    }
    $v1Total = ($results | ForEach-Object { [int]$_.Data.NtlmV1Count } | Measure-Object -Sum).Sum
    $anonymousTotal = ($results | ForEach-Object { [int]$_.Data.NtlmV1Anonymous } | Measure-Object -Sum).Sum
    $anonymousLeast = if (@($results | Where-Object { $_.Data.NtlmV1AnonymousLimited }).Count -gt 0) { 'al menos ' } else { '' }
    if ($v1Total -gt 0) {
        $v1Text = @(@(& $entries 'NtlmV1') | ForEach-Object { $p = $_ -split '\|'; '{0} desde {1} ({2}) en {3}: {4}' -f $p[0], $p[1], $p[2], $p[4], (Format-Times $p[3]) })
        Write-Status AVISO "$(if (@($results | Where-Object { $_.Data.NtlmV1Limited }).Count -gt 0) { 'al menos ' })$v1Total inicio(s) de sesión con NTLMv1 en $days días: $(& $summaryOf $v1Text)."
        if ($v1Text.Count -gt 3) {
            Write-Host "      Detalle (cuenta, dirección, equipo y DC):" -ForegroundColor DarkGray
            & $showList $v1Text 'Yellow' 10
        }
        Write-Status INFO "Esos equipos o aplicaciones fallarán con el nivel de LAN Manager 5 y no funcionan con DCs Windows Server 2025 (que ya no incluyen NTLMv1)." -Indent 4
    }
    $v1Clean = @($logonRead | Where-Object { $_.Data.LogonAudit -and [int]$_.Data.NtlmV1Count -eq 0 })
    if ($v1Clean.Count -gt 0) { & $nothing $v1Clean 'LogonSince' 'ningún inicio de sesión con NTLMv1' }
    if ($anonymousTotal -gt 0) { Write-Status INFO "No se $(if ($anonymousTotal -eq 1 -and -not $anonymousLeast) { 'cuenta 1 inicio de sesión anónimo' } else { "cuentan $anonymousLeast$anonymousTotal inicios de sesión anónimos" }) (ANONYMOUS LOGON) en $(& $namesOf @($results | Where-Object { [int]$_.Data.NtlmV1Anonymous -gt 0 })): Windows $(if ($anonymousTotal -eq 1 -and -not $anonymousLeast) { 'lo anota como NTLM V1 aunque no lo use' } else { 'los anota como NTLM V1 aunque no lo usen' })." -Indent 4 }
    if (@($logonRead | Where-Object { $_.Data.LogonAudit }).Count -gt 0) { Write-Status INFO "Solo se ven los inicios de sesión en los propios DCs. Un equipo que use NTLMv1 contra otro servidor (archivos, impresión) no aparece aquí: mira el evento 4624 de ese servidor." -Indent 4 }
    & $notRead 'NtlmRead' 'NTLM en general'
    $ntlmAudited = @($results | Where-Object { $_.Data.NtlmRead -and $_.Data.NtlmAudit })
    $ntlmOff = @($results | Where-Object { $_.Data.NtlmRead -and -not $_.Data.NtlmAudit })
    if ($ntlmAudited.Count -gt 0 -and $ntlmOff.Count -gt 0) { Write-Status INFO "sin datos del uso de NTLM en general en $(& $namesOf $ntlmOff): la auditoría de NTLM del dominio no está activa en $(if ($ntlmOff.Count -eq 1) { 'él' } else { 'ellos' })." }
    if ($ntlmAudited.Count -eq 0 -and $ntlmOff.Count -gt 0) {
        Write-Status INFO "el uso de NTLM en general (no solo v1) no se puede ver en $(& $namesOf $ntlmOff): la auditoría de NTLM del dominio no está activa."
        Show-ProtocolAuditHelp 'Ntlm'
    }
    elseif ($ntlmAudited.Count -gt 0) {
        $ntlm = @(& $entries 'Ntlm' $ntlmAudited)
        $ntlmDates = @($ntlmAudited | Where-Object { $_.Data.NtlmSince } | ForEach-Object { $_.Data.NtlmSince } | Sort-Object -Descending)
        $ntlmPeriod = if ($ntlmDates.Count -gt 0 -and $ntlmDates[0] -gt $windowStart) { "desde el $($ntlmDates[0].ToString('dd/MM/yyyy HH:mm'))" } else { "en $days días" }
        $ntlmEmpty = @($ntlmAudited | Where-Object { -not $_.Data.NtlmSince })
        if ($ntlmEmpty.Count -lt $ntlmAudited.Count) { Write-Status INFO "$(& $countText 'NtlmCount') autenticación(es) NTLM a través de $(& $namesOf $ntlmAudited) $ntlmPeriod (evento 8004)$(if ($ntlm.Count -gt 0) { '; las que más:' } else { '.' })" }
        & $showList @($ntlm | ForEach-Object { $p = $_ -split '\|'; '{0} desde {1} en {2}: {3}' -f $p[0], $p[1], $p[3], (Format-Times $p[2]) }) 'DarkGray' 10
        if ($ntlmEmpty.Count -gt 0) { Write-Status INFO "ninguna autenticación NTLM a través de $(& $namesOf $ntlmEmpty) en $days días (evento 8004): si la auditoría se acaba de activar, todavía no dice nada." }
    }

    # --- 5. SMB1 ---
    Write-Host "`n[5/5] SMB1" -ForegroundColor DarkCyan
    foreach ($entry in $results) {
        $data = $entry.Data
        if ($null -eq $data.Smb1Enabled) { Write-Status AVISO "$($entry.Short): sin datos de SMB1: no se ha podido leer su configuración."; continue }
        if (-not $data.Smb1Enabled) { Write-Status OK "$($entry.Short): SMB1 deshabilitado (nadie puede usarlo)."; continue }
        if ($data.Smb1Unread) { Write-Status AVISO "$($entry.Short): SMB1 habilitado; sin datos de quién lo usa: no se han podido leer sus eventos (el motivo, arriba)."; continue }
        if ($data.Smb1Audit) {
            if ([int]$data.Smb1Count -gt 0) {
                Write-Status AVISO "$($entry.Short): SMB1 habilitado y en uso ($(if ([int]$data.Smb1Count -ge [int]$data.MaxEvents) { 'al menos ' })$($data.Smb1Count) acceso(s) en $days días): $(Join-SpanishList @($data.Smb1 | Where-Object { "$_" } | ForEach-Object { $p = $_ -split '\|'; "$($p[0]) ($($p[1]))" }) -Max 10)$(if (@($data.Smb1).Count -ge 30) { ' (contando solo los 30 que más lo usan)' })."
            }
            else { Write-Status AVISO "$($entry.Short): SMB1 habilitado, sin ningún acceso registrado en $days días (auditoría activa). Si la auditoría lleva activa ese tiempo, se puede deshabilitar (opción 7); si se activó hace poco, espera." }
        }
        elseif ($data.Smb1AuditAvailable) {
            Write-Status AVISO "$($entry.Short): SMB1 habilitado; sin datos de quién lo usa: la auditoría de SMB1 no está activa."
            $smb1Help = $true
        }
        else { Write-Status AVISO "$($entry.Short): SMB1 habilitado; su Windows no puede registrar quién lo usa. Retira ese DC o deshabilítalo cuando no quede ningún equipo con Windows XP o 2003, ni impresoras, escáneres o NAS antiguos que lo necesiten." }
    }
    if ($smb1Help) { Show-ProtocolAuditHelp 'Smb1' }
    if ($partial.Count -gt 0) {
        $partialText = @($partial.Keys | Where-Object { $partial[$_].Count -gt 0 } | ForEach-Object { "$_ ($(Join-SpanishList $partial[$_].ToArray()))" }) -join '; '
        if ($partialText) {
            # Al resumen (R): sin esto, "sin avisos ni fallos" se leería como que nadie usa ya esos protocolos
            Add-SessionLine -Key 'Protocolos' -Level INFO -Text "Sin datos de los $days días completos, no se puede dar por bueno: $partialText."
            if ($script:SessionSections.ContainsKey('Protocolos')) { $script:SessionSections['Protocolos'].Partial = $true }
            Write-Log INFO "Protocolos: sin datos de los $days días completos: $partialText."
        }
    }
    Write-Log INFO "Revisión de protocolos antiguos finalizada."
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
    Protocolos   = @{ Option = '10'; Title = 'Protocolos antiguos en uso' }
    Dependencias = @{ Option = '102'; Title = 'Dependencias del DC antiguo' }
    Retirada     = @{ Option = '103'; Title = 'Retirada de DCs' }
}

# Empieza (o vuelve a empezar) la sección de una tarea: cada ejecución describe el estado en ese momento.
# Con -Capture, los avisos y fallos que muestra la tarea se anotan solos en la sección.
function Reset-SessionSection {
    param([Parameter(Mandatory)][string]$Key, [switch]$Capture)
    # Partial: la tarea terminó, pero sin datos bastantes para dar por bueno lo que no ha encontrado
    $script:SessionSections[$Key] = [PSCustomObject]@{ Time = Get-Date; Interrupted = $false; Partial = $false; Lines = (New-Object System.Collections.Generic.List[object]) }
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

# Opción R. Lo que han averiguado y cambiado las tareas de esta sesión. No repite ninguna comprobación: cada sección lleva la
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
        if ($section.Partial) { $verdict += ', con datos incompletos' }
        # Interrumpida por un error: lo que falta por comprobar no se sabe, aunque no haya avisos
        if ($section.Interrupted) { $verdict = "INTERRUMPIDA, sin terminar ($verdict hasta ese momento)" }
        $color = if ($failCount -gt 0 -or $section.Interrupted) { 'Red' } elseif ($warnCount -gt 0 -or $section.Partial) { 'Yellow' } else { 'Green' }
        Write-Host ""
        # En una versión de Windows sin la opción 1, esas comprobaciones las hace la 2
        $optionNumber = if ($context.LegacyOs -and "$($info.Option)" -eq '1') { '2' } else { $info.Option }
        & $emit "$($info.Title) (opción $optionNumber, a las $($section.Time.ToString('HH:mm'))): $verdict" $color
        foreach ($line in $section.Lines) {
            & $emit ('  {0,-5}  {1}' -f $line.Level, $line.Text) $colors[$line.Level]
        }
    }

    # Último intento con cada equipo y puerto: un puerto que respondió después no aparece
    # El 389 solo se prueba si falla ADWS: si después respondió por ADWS, aquel fallo ya no dice nada
    $closed = @($script:SessionPorts.Values | Where-Object { -not $_.Open } | Where-Object {
        $adws = if ($_.Port -eq 389) { $script:SessionPorts["$("$($_.Host)".ToLowerInvariant())|9389"] }
        -not ($adws -and $adws.Open -and $adws.Time -gt $_.Time)
    } | Sort-Object Host, Port)
    if ($closed.Count -gt 0) {
        $portNames = @{ 9389 = 'ADWS'; 389 = 'LDAP'; 5985 = 'WinRM'; 53 = 'DNS'; 88 = 'Kerberos'; 135 = 'RPC'; 445 = 'SMB'; 636 = 'LDAPS'; 3268 = 'catálogo global' }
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
    $notRun = @($script:SessionSectionOrder.Values | ForEach-Object { $_.Option } | Where-Object { $_ -notin $runOptions } | Sort-Object { [int]$_ } -Unique)
    # En modo limitado solo cuentan las opciones que se pueden ejecutar; la 102, solo si aparece en el menú
    if ($context.LegacyOs) { $notRun = @($notRun | Where-Object { $_ -in $script:LegacyOptions }) }
    if (-not (Test-DependencyOptionAvailable)) { $notRun = @($notRun | Where-Object { $_ -ne '102' }) }
    if (-not (Test-RetiredDcOptionAvailable)) { $notRun = @($notRun | Where-Object { $_ -ne '103' }) }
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
        # Administrador del dominio por el grupo integrado (Administrators), sin estar en Domain Admins
        if ($context.BuiltinAdmin -and -not ($context.DomainAdmin -or $context.EnterpriseAdmin)) { 'Administrators (integrado)' }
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
    $null = Update-NetworkProfileStatus
    Show-NetworkProfileHeaderLine
    Show-RetiredDcHeaderLine
    Write-Host "--------------------------------------------------"
    # Lo que no se puede hacer desde aquí se indica en la propia opción, en gris, para no descubrirlo a mitad de la tarea
    $notDc = if (-not $context.IsDC) { 'no disponible: este equipo no es un DC' }
    $notAdmin = if (-not $context.CanManageDomain) { "requiere 'Domain Admins'" }
    $createLimit = if ($notDc) { $notDc }
                   elseif ($context.IsRODC) { 'no disponible en un RODC: requiere un DC escribible' }
                   else { $notAdmin }
    $recycleLimit = if (-not $context.EnterpriseAdmin) { "solo consulta: habilitarla requiere 'Enterprise Admins'" }
    $dnsLimit = if ($notDc) { $notDc }
                elseif ($context.IsRODC) { 'en un RODC solo comprueba: las zonas son de solo lectura' }
    $readOnlyAdminLimit = if ($notDc) { $notDc } else { $notAdmin }
    $createItem = @{ Text = ' 2. Crear usuario administrador (adm.solitium) [ejecuta antes las validaciones; si fallan, pide confirmación]'; Limit = $createLimit; Unavailable = $true }
    if ($context.LegacyOs) {
        # Modo limitado: el aviso va junto a las opciones, para que no se busquen las que no están
        Write-Host " MODO LIMITADO: $($context.OsName) es anterior a Windows Server 2016." -ForegroundColor Yellow
        Write-Host " Solo se puede crear la cuenta adm.solitium (opción 2), analizar las dependencias de este DC (opción 102) y, cuando hacen" -ForegroundColor Yellow
        Write-Host " falta, regenerar tus claves AES (100) o reparar el perfil de red (101). Las demás necesitan Windows Server 2016 o" -ForegroundColor Yellow
        Write-Host " posterior: ejecútalas en el DC nuevo cuando esté promovido." -ForegroundColor Yellow
        Write-Host "--------------------------------------------------"
        $menuItems = @($createItem)
    }
    else {
        # La opción 11 queda reservada para las instantáneas de volumen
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
            @{ Text = '10. Protocolos antiguos en uso: RC4, LDAP sin firma, NTLMv1 y SMB1 [solo lectura]'; Limit = $readOnlyAdminLimit; Unavailable = $true }
        )
    }
    foreach ($item in $menuItems) {
        if (-not $item.Limit) { Write-Host $item.Text; continue }
        # Las que no se pueden ejecutar, en gris; las que solo tienen una parte limitada, con la nota en gris
        if ($item.Limit -eq $notDc -or $item.Unavailable) { Write-Host "$($item.Text) [$($item.Limit)]" -ForegroundColor DarkGray }
        else { Write-Host $item.Text -NoNewline; Write-Host " [$($item.Limit)]" -ForegroundColor DarkGray }
    }
    # Opciones variables (100 en adelante): solo aparecen cuando este equipo o este dominio las necesitan, también en modo
    # limitado. Cada una conserva siempre su número, aparezca o no, para que las demás no cambien. Las correcciones (100,
    # 101), resaltadas; la 102 es un análisis y va sin resaltar.
    $variableShown = $false
    $separator = { if (-not $variableShown) { Write-Host "--------------------------------------------------" }; $true }
    if (Test-AesRegenerationNeeded) {
        $variableShown = & $separator
        $aesBlocker = Get-AesRegenerationBlocker
        Write-Host "100. >> Regenerar las claves AES de tu cuenta (login en DCs actualizados) <<" -ForegroundColor Black -BackgroundColor Yellow -NoNewline
        if ($aesBlocker) { Write-Host " [no disponible: $aesBlocker]" -ForegroundColor DarkGray } else { Write-Host '' }
    }
    if (Test-NetworkProfileRepairNeeded) {
        $variableShown = & $separator
        Write-Host "101. >> Reparar el perfil de red de la tarjeta (ahora: $(Get-NetworkCategoryName $script:NetworkProfile.Category)) <<" -ForegroundColor Black -BackgroundColor Yellow
    }
    # Opción 102: en modo completo, solo si el dominio tiene DCs anteriores a este; en modo limitado, siempre en un DC
    if (Test-DependencyOptionAvailable) {
        $variableShown = & $separator
        $dependencyText = if ($context.LegacyOs) { '102. Dependencias de este DC antiguo: roles, recursos, DNS, referencias y quién lo usa [solo lectura]' }
                          else { "102. Dependencias del DC antiguo ($(Join-SpanishList @(Get-OlderDomainControllers | ForEach-Object { $_.HostName.Split('.')[0] }))) y comparación con este [solo lectura]" }
        if ($readOnlyAdminLimit) { Write-Host "$dependencyText [$readOnlyAdminLimit]" -ForegroundColor DarkGray } else { Write-Host $dependencyText }
    }
    # Opción 103: solo con indicios de un DC retirado (nunca en modo limitado); es un análisis y va sin resaltar
    if (Test-RetiredDcOptionAvailable) {
        $variableShown = & $separator
        $retired = @($script:RetiredDcState.Candidates)
        $retiredNames = if ($retired.Count -gt 0) { " ($(@($retired | Select-Object -First 3 | ForEach-Object { Get-RetiredDcLabel $_ }) -join ', ')$(if ($retired.Count -gt 3) { ', ...' }))" } else { '' }
        $retiredText = "103. Retirada de DCs: restos y metadatos huérfanos$retiredNames [solo lectura]"
        if ($readOnlyAdminLimit) { Write-Host "$retiredText [$readOnlyAdminLimit]" -ForegroundColor DarkGray } else { Write-Host $retiredText }
    }
    # Cierre: siempre al final y con las mismas teclas
    Write-Host "--------------------------------------------------"
    Write-Host " R. Resumen de la sesión: lo averiguado y cambiado por las tareas ejecutadas"
    Write-Host " 0. Salir"
    $counts = Get-SessionCounts
    if ($counts.Tasks -gt 0 -or $counts.Changes -gt 0) {
        Write-Host "--------------------------------------------------"
        $countsColor = if ($counts.Failures -gt 0) { 'Red' } elseif ($counts.Warnings -gt 0) { 'Yellow' } else { 'DarkGray' }
        Write-Host " En esta sesión: $($counts.Failures) fallo(s), $($counts.Warnings) aviso(s) y $($counts.Changes) cambio(s) (opción R)" -ForegroundColor $countsColor
    }
    Write-Host "=================================================="
}

# Claves AES, DCs que este puede sustituir y DCs retirados: se leen al arrancar y se usan en la cabecera y en las opciones 100,
# 102 y 103. En una sesión larga se vuelven a leer al mostrar el menú, si tienen más de media hora.
function Update-StaleHeaderData {
    if (-not $script:HeaderReadAt -or $script:HeaderReadAt -gt (Get-Date).AddMinutes(-30)) { return }
    $script:HeaderReadAt = Get-Date
    $context = Get-RunContext
    Write-Host "Actualizando los datos de la cabecera (tienen más de media hora)..." -ForegroundColor DarkGray
    $previous = $script:AesStatus
    try { $null = Update-SessionAesStatus } catch { $script:AesStatus = $previous; Write-Log INFO "No se pudieron actualizar las claves AES: $($_.Exception.Message)" }
    if ($previous -and $previous.User.State -ne 'Unknown' -and $script:AesStatus.User.State -eq 'Unknown') { $script:AesStatus.User = $previous.User; $script:AesStatus.UserInLocalDomain = $previous.UserInLocalDomain }
    if ($context.LegacyOs -or -not $context.IsDC) { return }
    # Si ahora no se puede leer, se queda lo que había
    $previous = $script:OlderDcs
    $script:OlderDcs = $null
    $null = Get-OlderDomainControllers
    if ($null -eq $script:OlderDcs) { $script:OlderDcs = $previous }
    $previous = $script:RetiredDcState
    try { $null = Update-RetiredDcState } catch { Write-Log INFO "No se pudieron actualizar los DCs retirados: $($_.Exception.Message)" }
    if ($previous -and $previous.Checked -and -not $script:RetiredDcState.Checked) { $script:RetiredDcState = $previous }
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
        Write-Log AVISO "Modo limitado: $($context.OsCaption) es anterior a Windows Server 2016; solo están disponibles la creación de la cuenta (opción 2), las dependencias de este DC (opción 102) y, cuando hacen falta, las opciones 100 y 101."
        $limits = @(
            "MODO LIMITADO: este equipo tiene $($context.OsName), anterior a Windows Server 2016. Solo se puede crear la cuenta adm.solitium (opción 2), analizar las dependencias de este DC (opción 102) y, cuando hacen falta, regenerar tus claves AES (opción 100) o reparar el perfil de red (opción 101). El resto de opciones necesitan Windows Server 2016 o posterior: ejecútalas en el DC nuevo cuando esté promovido"
            if ($context.OsBuild -notin $script:LegacyTestedBuilds) { 'el modo limitado solo se ha probado en Windows Server 2012 R2: revisa los resultados con atención' }
            if (-not $context.IsDC) { 'este equipo no es un DC: no hay ninguna tarea disponible (la opción 2 requiere un DC escribible)' }
            elseif ($context.IsRODC) { 'este DC es de solo lectura (RODC): no se puede crear la cuenta' }
            if (-not $context.CanManageDomain) { "no perteneces a 'Domain Admins': no podrás crear la cuenta" }
            if (-not $context.EnterpriseAdmin) { "no perteneces a 'Enterprise Admins': no podrás añadir la cuenta a 'Enterprise Admins' y 'Schema Admins'" }
        )
    }
    else {
        $limits = @(
            if ($context.IsDC -and -not $context.OsTested) { "este DC tiene $($context.OsCaption) y el script solo se ha probado en $script:TestedVersionsText: revisa los resultados con atención. La opción 9 muestra la compatibilidad del entorno" }
            if (-not $context.IsDC) { 'este equipo no es un DC: solo funcionarán las opciones 4, 9 y R' }
            elseif ($context.IsRODC) { 'este DC es de solo lectura (RODC): no se pueden crear cuentas ni zonas DNS' }
            if (-not $context.CanManageDomain) { "no perteneces a 'Domain Admins': no podrás crear la cuenta ni zonas DNS" }
            if (-not $context.EnterpriseAdmin) { "no perteneces a 'Enterprise Admins': no podrás habilitar la Papelera ni añadir la cuenta a 'Enterprise Admins' y 'Schema Admins'" }
        )
    }
    try { Update-DefaultAdServer } catch { Write-Log INFO "No se pudo fijar el servidor por defecto de las consultas de AD: $($_.Exception.Message)" }
    # Claves AES de la cuenta que ejecuta el script y de krbtgt: cabecera del menú, avisos y opción 100.
    # Un error no previsto aquí no debe impedir arrancar la consola: se anota y se sigue sin esa línea.
    try { $null = Update-SessionAesStatus }
    catch {
        $script:AesStatus = $null
        Write-Log ERROR "No se pudieron comprobar las claves AES al arrancar: $($_.Exception.Message) ($($_.InvocationInfo.PositionMessage -replace '\s+', ' '))"
        Write-Host "AVISO: no se pudieron comprobar las claves AES de tu cuenta ni de krbtgt: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    # Perfil de red de la tarjeta (cabecera y opción 101) y DCs anteriores a este (opción 102), con la misma salvaguarda
    try {
        $null = Update-NetworkProfileStatus
        if (-not $context.LegacyOs -and $context.IsDC) { $null = Get-OlderDomainControllers }
    }
    catch {
        Write-Log ERROR "No se pudo comprobar el perfil de red o los DCs anteriores al arrancar: $($_.Exception.Message) ($($_.InvocationInfo.PositionMessage -replace '\s+', ' '))"
    }
    # Indicios de DCs retirados (opción 103): aparte, para que un fallo aquí no deje sin lo anterior
    try {
        if (-not $context.LegacyOs -and $context.IsDC) { $null = Update-RetiredDcState }
    }
    catch {
        Write-Log ERROR "No se pudieron buscar DCs retirados al arrancar: $($_.Exception.Message) ($($_.InvocationInfo.PositionMessage -replace '\s+', ' '))"
    }
    if ($limits) {
        Write-Host ""
        $limits | ForEach-Object { Write-Host "AVISO: $_." -ForegroundColor Yellow }
    }
    $aesShown = Show-AesStartupWarnings
    $networkShown = try { Show-NetworkProfileStartupWarning } catch { Write-Log ERROR "Aviso del perfil de red: $($_.Exception.Message)"; $false }
    if ($limits -or $aesShown -or $networkShown) {
        $null = Read-Host "Pulsa Enter para continuar"
    }

    $script:HeaderReadAt = Get-Date
    $continuar = $true
    while ($continuar) {
        # Un error al preparar el menú no cierra la consola: se dice, y se puede elegir igualmente
        try {
            Update-StaleHeaderData
            Show-Menu
        }
        catch {
            Write-Host "ERROR: el menú no se ha podido mostrar completo: $($_.Exception.Message)" -ForegroundColor Red
            Write-Log ERROR "Menú principal: $($_.Exception.Message) ($($_.InvocationInfo.PositionMessage -replace '\s+', ' '))"
        }
        $choice = "$(Read-Host "Selecciona una tarea")".Trim()
        Write-Log INFO "Menú principal: opción seleccionada '$choice'."

        if ($context.LegacyOs -and $choice -in '1', '3', '4', '5', '6', '7', '8', '9', '10', '11') {
            $available = @('la 2 (crear la cuenta)') + @(if (Test-AesRegenerationNeeded) { 'la 100' }) + @(if (Test-NetworkProfileRepairNeeded) { 'la 101' }) + @('la 102 (dependencias)', 'la R', 'la 0')
            Write-Host "La opción $choice no está disponible en modo limitado ($($context.OsName)): solo $(Join-SpanishList $available)." -ForegroundColor Red
            Write-Log AVISO "Opción $choice no disponible en modo limitado."
        }
        else {
            # Un error que la tarea no haya previsto no cierra la consola: se muestra, queda en el log y en el resumen,
            # y se vuelve al menú. Sin este try, el trap de arriba terminaría la sesión sin mostrar el resumen.
            $taskStart = Get-Date
            try {
                if ($choice -match '^\d+$' -and $choice -ne '0') { Update-DefaultAdServer }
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
                    '10' { Test-LegacyProtocolUsage }
                    # Opciones variables: solo existen mientras hacen falta
                    '100' {
                        if (Test-AesRegenerationNeeded) { $null = Invoke-AesKeyRegeneration }
                        else { Write-Host "Opción no válida: tu cuenta ya tiene claves AES." -ForegroundColor Red }
                    }
                    '101' {
                        if (Test-NetworkProfileRepairNeeded) { Invoke-NetworkProfileRepair }
                        else { Write-Host "Opción no válida: la tarjeta ya tiene el perfil de red Dominio." -ForegroundColor Red }
                    }
                    # Solo aparece si el dominio tiene DCs anteriores a este (o en modo limitado, en el propio DC antiguo)
                    '102' {
                        if (Test-DependencyOptionAvailable) { Test-OldDcDependencies }
                        else { Write-Host "Opción no válida: el dominio no tiene DCs que este pueda sustituir." -ForegroundColor Red }
                    }
                    # Solo aparece si hay indicios de un DC retirado
                    '103' {
                        if (Test-RetiredDcOptionAvailable) { Test-RetiredDcCleanup }
                        elseif ($context.LegacyOs) { Write-Host "Opción no válida." -ForegroundColor Red }
                        else { Write-Host "Opción no válida: no hay indicios de ningún DC retirado en este dominio." -ForegroundColor Red }
                    }
                    'R' { Show-SessionSummary }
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
                # Las secciones que esta opción había empezado a rellenar quedan a medias
                foreach ($sectionKey in @($script:SessionSections.Keys)) {
                    if ($script:SessionSectionOrder.Contains($sectionKey) -and "$($script:SessionSectionOrder[$sectionKey].Option)" -eq $choice -and $script:SessionSections[$sectionKey].Time -ge $taskStart) { $script:SessionSections[$sectionKey].Interrupted = $true }
                }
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