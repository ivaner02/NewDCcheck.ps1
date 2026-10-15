# NewDCcheck.ps1 - lanzador de ConfigNuevoDC.ps1 con ejecucion en memoria (sin escribir archivos en disco).
# Uso, en una PowerShell como administrador en el DC:
#   irm https://raw.githubusercontent.com/ivaner02/NewDCcheck.ps1/v1.0/run.ps1 | iex
#
# Este archivo es solo ASCII a proposito: asi no necesita BOM y funciona con "irm | iex".
# ConfigNuevoDC.ps1 si lleva BOM (Windows PowerShell 5.1 lo necesita para leer las tildes desde disco),
# y el BOM rompe Invoke-Expression, por eso aqui se quita antes de ejecutarlo.

& {
    $version  = 'v1.0'
    $url      = "https://raw.githubusercontent.com/ivaner02/NewDCcheck.ps1/$version/ConfigNuevoDC.ps1"
    $expected = '781347CE63FB75E93B591287027A8CC7D64BE452DD7668FF141EF05DC31E41BF'

    Write-Host "NewDCcheck $version - obteniendo ConfigNuevoDC.ps1 en memoria..." -ForegroundColor Cyan
    try {
        $response = Invoke-WebRequest -Uri $url -UseBasicParsing -ErrorAction Stop
    }
    catch {
        Write-Host "ERROR: no se pudo obtener el script desde $url : $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    # Se verifica el contenido exacto recibido antes de ejecutar nada
    $bytes = $response.RawContentStream.ToArray()
    $hash = (Get-FileHash -InputStream ([IO.MemoryStream]::new($bytes)) -Algorithm SHA256).Hash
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
