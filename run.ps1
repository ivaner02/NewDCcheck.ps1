# NewDCcheck.ps1 - lanzador de ConfigNuevoDC.ps1 con ejecucion en memoria (sin escribir archivos en disco).
# Uso, en una PowerShell como administrador en el DC (la primera parte activa TLS 1.2, que GitHub exige y que
# Windows Server 2012 R2 y 2016 no usan por defecto):
#   [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; irm https://raw.githubusercontent.com/ivaner02/NewDCcheck.ps1/main/run.ps1 | iex
#   (la rama main solo recibe versiones publicadas: es siempre la ultima. Para una version concreta, cambiar main por su etiqueta)
#
# Este archivo es solo ASCII a proposito: asi no necesita BOM y funciona con "irm | iex".
# ConfigNuevoDC.ps1 si lleva BOM (Windows PowerShell 5.1 lo necesita para leer las tildes desde disco),
# y el BOM rompe Invoke-Expression, por eso aqui se quita antes de ejecutarlo.
# Compatible con PowerShell 3.0 o posterior (modo limitado en Windows Server 2012 y 2012 R2).

& {
    $version  = 'v5.1'
    $url      = "https://raw.githubusercontent.com/ivaner02/NewDCcheck.ps1/$version/ConfigNuevoDC.ps1"
    $expected = '0913FE228593DFD42E44117CD40D921AED48A87AC31C82860060E65DA0DE010A'

    if ($PSVersionTable.PSVersion.Major -lt 3) {
        Write-Host "ERROR: NewDCcheck necesita PowerShell 3.0 o posterior (este equipo tiene la $($PSVersionTable.PSVersion))." -ForegroundColor Red
        return
    }
    # Por si se lanza sin la primera parte del comando de uso
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    Write-Host "NewDCcheck $version - obteniendo ConfigNuevoDC.ps1 en memoria..." -ForegroundColor Cyan
    try {
        $response = Invoke-WebRequest -Uri $url -UseBasicParsing -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo obtener el script desde $url : $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    # Se verifica el contenido exacto recibido antes de ejecutar nada. Con .NET: Get-FileHash -InputStream y
    # [IO.MemoryStream]::new no existen antes de PowerShell 5.0
    $bytes = $response.RawContentStream.ToArray()
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('X2') })
    if ($hash -ne $expected) {
        Write-Host "ERROR: el SHA-256 del script no coincide. No se ejecuta." -ForegroundColor Red
        Write-Host "  Esperado: $expected" -ForegroundColor Red
        Write-Host "  Recibido: $hash" -ForegroundColor Red
        return
    }
    Write-Host "SHA-256 verificado: $hash" -ForegroundColor DarkGray

    $code = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
    & ([scriptblock]::Create($code))
}
