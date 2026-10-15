# NewDCcheck.ps1

Consola de comprobación y configuración inicial de un controlador de dominio de Active Directory (`ConfigNuevoDC.ps1`), ejecutable en memoria directamente desde GitHub.

## Ejecución

En el DC, en una PowerShell **como administrador**:

```powershell
irm https://raw.githubusercontent.com/ivaner02/NewDCcheck.ps1/v1.0/run.ps1 | iex
```

- No se escribe ningún archivo del script en disco: `run.ps1` obtiene `ConfigNuevoDC.ps1` en memoria, **verifica su SHA-256** y lo ejecuta.
- La directiva de ejecución no aplica (no se ejecuta ningún `.ps1` desde disco). Defender (AMSI) sí analiza el contenido.
- Requiere el módulo `ActiveDirectory` (presente en cualquier DC) y una consola elevada.

También puede descargarse `ConfigNuevoDC.ps1` y ejecutarse desde disco. En ese caso el log se guarda en la carpeta `Logs` junto al script.

## Opciones del menú

| Opción | Tarea | Cambia algo |
|---|---|---|
| 1 | Validaciones de salud y replicación (dcdiag, replicación, hora, SYSVOL) | No |
| 2 | Crear la cuenta administrativa `adm.solitium` (exige que la opción 1 no tenga fallos) | Sí |
| 3 | Habilitar la Papelera de reciclaje de AD (irreversible, pide confirmación) | Sí |
| 4 | Auditar los miembros de los grupos privilegiados | No |
| 5 | Comprobaciones de DNS (ofrece crear la zona inversa) | Opcional |
| 6 | Configuración NTP (en el PDC ofrece configurar NTP externo) | Opcional |
| 7 | Revisión de seguridad de AD, con exportación opcional a CSV | No |
| 8 | Comprobar si AD tiene registrada una copia de seguridad reciente (Veeam con *Application-aware processing*) | No |

Todo cambio pide confirmación antes de aplicarse.

## Registro

Cada acción queda registrada en:

- `C:\ProgramData\ConfigNuevoDC\Logs\ConfigNuevoDC_<fecha>.log` al ejecutarlo en memoria.
- `<carpeta del script>\Logs\` al ejecutarlo desde disco.

La ruta se muestra al salir. Las contraseñas nunca se escriben en el log.

## Versiones

`run.ps1` de cada versión apunta a la `ConfigNuevoDC.ps1` de esa misma etiqueta y lleva su SHA-256. Para publicar una versión nueva: actualizar el script, recalcular el hash en `run.ps1`, cambiar `$version` y crear la etiqueta.
