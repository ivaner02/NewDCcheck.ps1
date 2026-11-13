# NewDCcheck.ps1

Consola de comprobación y configuración inicial de un controlador de dominio de Active Directory (`ConfigNuevoDC.ps1`), ejecutable en memoria directamente desde GitHub. Está pensada para el DC que recibe el control en una migración: revisa el entorno y aplica la configuración inicial (cuenta administrativa, Papelera de Reciclaje, DNS, hora…).

## Ejecución

En el DC, en una PowerShell **como administrador**:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; irm https://raw.githubusercontent.com/ivaner02/NewDCcheck.ps1/main/run.ps1 | iex
```

El comando ejecuta siempre la última versión publicada. Para una versión concreta, cambia `main` por su etiqueta (por ejemplo, `v3.0`).

- La primera parte activa TLS 1.2, que GitHub exige. Windows Server 2012 R2 y 2016 no lo usan por defecto y, sin ella, la descarga falla con "No se puede crear un canal seguro SSL/TLS".
- No se escribe ningún archivo del script en disco: `run.ps1` obtiene `ConfigNuevoDC.ps1` en memoria, **verifica su SHA-256** y lo ejecuta.
- La directiva de ejecución no aplica (no se ejecuta ningún `.ps1` desde disco). Defender (AMSI) sí analiza el contenido.

También puede descargarse `ConfigNuevoDC.ps1` y ejecutarse desde disco. En ese caso el log se guarda en la carpeta `Logs` junto al script.

## Requisitos

Al arrancar, el script comprueba:

- consola elevada;
- módulo `ActiveDirectory` (presente en cualquier DC);
- modo de lenguaje `FullLanguage`. Con AppLocker o WDAC en modo restringido no se ejecuta: el script no está firmado;
- PowerShell 5.1 desde Windows Server 2016, o 3.0 en versiones anteriores (modo limitado);
- el servicio ADWS en marcha en el propio DC. Si está parado, ofrece arrancarlo; si aún no atiende el directorio (DC o servicio recién arrancado), espera hasta 5 minutos.

## Opciones del menú

| Opción | Qué hace | ¿Cambia algo? |
|---|---|---|
| 1 | Salud y replicación: titulares de los roles FSMO, `dcdiag`, replicación entrante de todos los DCs, desfase horario con el emulador PDC, SYSVOL, catálogo global y disco | Solo reintenta replicar las particiones con errores de conexión antiguos |
| 2 | Crea la cuenta `adm.solitium` tras las validaciones de la opción 1: OU a elegir, contraseña generada (24 caracteres) o manual, sin caducidad y no delegable. Grupos: Domain Admins, Administrators y Group Policy Creator Owners, y en el dominio raíz Enterprise Admins y Schema Admins (sí por defecto) | Sí |
| 3 | Habilita la Papelera de Reciclaje en el maestro de nombres de dominio (Enterprise Admins, nivel 2008 R2 o superior; pide escribir `CONFIRMAR` porque es irreversible) | Sí |
| 4 | Audita los grupos privilegiados: cuentas inactivas, sin inicios de sesión, deshabilitadas o con contraseña que no caduca | No |
| 5 | DNS: servidores de las tarjetas de red, reenviadores, zonas inversas y PTR, registros SRV, alias `_msdcs` y actualizaciones seguras | Opcional: zona inversa y registro del PTR |
| 6 | Hora: jerarquía, desfase, NTP externo en el emulador PDC del dominio raíz, emulador PDC de un dominio hijo y sincronización con Hyper-V o VMware | Opcional: jerarquía o NTP externo |
| 7 | Revisión de seguridad de AD (unas 30 comprobaciones), con exportación opcional a CSV | No |
| 8 | Copia de seguridad: última copia de cada partición frente a la vida útil de los objetos eliminados | No |
| 9 | Compatibilidad del entorno: versiones de Windows, niveles funcionales, FRS o DFSR y DCs del bosque; qué versiones se pueden promover, fin de soporte y hasta dónde se pueden subir los niveles | No |
| 10 | Resumen de la sesión: lo que ha averiguado cada opción, los cambios hechos y los equipos y puertos que no han respondido (se muestra también al salir y queda en el log) | No |
| 11 | **Solo aparece, resaltada, si tu cuenta no tiene claves AES** (ver abajo). Las regenera sin cambiar la contraseña: pide la actual, la comprueba contra el DC (3 intentos) y vuelve a ponerla. Necesita un DC escribible del dominio de la cuenta y Domain Admins; si no se puede, explica por qué | Sí |

Todo cambio pide confirmación antes de aplicarse. Al terminar cada opción, cualquier tecla vuelve al menú (Mayús, Ctrl, Alt y similares no cuentan, para no borrar el resultado sin querer); para salir, la opción 0.

**Opción 2 con fallos críticos en las validaciones:** explica los fallos y sus consecuencias (replicación e inicio de sesión con Kerberos) y pide escribir `CREAR` para crear la cuenta igualmente. Solo cancela sin preguntar si no responde el titular de los roles FSMO del propio dominio.

## Claves AES: inicio de sesión en DCs actualizados

Los DCs con las actualizaciones de Windows desde julio de 2026 (KB5073381, de Windows Server 2012 a 2025) ya no aceptan RC4 en Kerberos. Una cuenta cuya contraseña no se ha cambiado nunca en un DC con Windows Server 2008 o posterior solo tiene claves RC4: **no puede iniciar sesión en esos DCs aunque la contraseña sea correcta** ("La credencial no es válida"). Es el caso típico del Administrador de dominios que vienen de Windows Server 2003, o de un dominio creado con 2008 o posterior cuya contraseña del Administrador viene de la cuenta local, de antes de la promoción.

Al arrancar, el script lo comprueba para la cuenta que lo ejecuta y para `krbtgt`:

- **Cabecera del menú:** `Claves AES (login en DCs actualizados):` con el resultado de cada cuenta: «sí» en verde, «NO» en blanco sobre rojo, «dudoso» en negro sobre amarillo. Lo dudoso se trata como NO: regenerar las claves con la misma contraseña no tiene coste.
- **Aviso al arrancar** si falta en alguna de las dos. Para la cuenta propia, remite a la opción 11; para `krbtgt`, explica el procedimiento (restablecerla una vez en un DC escribible, esperar a la replicación, no repetir antes de 10 horas) con el enlace al manual de Microsoft. El script no toca `krbtgt`.
- **Opción 7:** hallazgos de `krbtgt`, cuentas privilegiadas y otras cuentas habilitadas sin claves AES, y cuentas configuradas para usar solo RC4 o DES.
- **Opción 9:** apartado con lo mismo, la fecha del primer DC con Windows Server 2008 y los DCs anteriores que quedan.

Cómo lo deduce, sin leer las claves: por la fecha de la contraseña frente a la llegada del primer DC 2008 al dominio y la última subida del nivel funcional, y por el DC en que se cambió (metadatos de replicación). Las cuentas migradas de otro dominio (`sIDHistory`) con la contraseña de los días de la migración quedan como dudosas. Límite: ver **Claves AES** en [Limitaciones](#limitaciones).

## Situaciones que tiene en cuenta

- **DCs caídos:** distingue los apagados o aislados de los que solo tienen ADWS bloqueado por un cortafuegos (en ese caso recurre a LDAP). Un titular de roles del dominio caído bloquea la opción 2; uno de los roles del bosque solo genera un aviso.
- **DCs que no replican:** aviso o fallo según los días sin replicar, y aviso de los que superan la vida útil de los objetos eliminados.
- **Roles FSMO sin titular.**
- **Arranques:** DC recién arrancado y arranque conjunto de varios DCs (errores de replicación transitorios).
- **Hora:** `Advertising` tras traspasar el emulador PDC (dcdiag en español o inglés), jerarquía invertida y sincronización con el host de virtualización.
- **Cuenta:** la busca en todos los DCs antes de crearla y deshace la cuenta a medio crear si algo falla.
- **Papelera de Reciclaje:** roles FSMO repartidos entre varios DCs.
- **DNS:** zonas inversas pendientes de llegar por replicación o creadas en otro dominio del bosque.
- **Nombres de DC de más de 15 caracteres.**
- **Transcripción de PowerShell por directiva:** recomienda la contraseña manual, que no aparece en pantalla.

## Compatibilidad

| Entorno | Estado |
|---|---|
| Windows Server 2016, 2019, 2022 y 2025: DC escribible o RODC, dominio raíz o hijo, en español o inglés | Todas las opciones (probado) |
| Windows Server 2012 R2 | **Modo limitado:** solo las opciones 2, 10, 11 (si hace falta) y 0, para crear la cuenta y regenerar las claves AES nada más llegar a un entorno antiguo; el resto, en el DC nuevo (probado) |
| Windows Server 2012 | Modo limitado (sin probar) |
| RODC | Sin las opciones 2 y 11; la opción 5 solo comprueba |
| Equipo que no es DC (con RSAT) | Opciones 4, 9 y 10 |
| DCs con Windows Server 2008 o 2003 en el dominio (sin ejecutar allí el script) | Los tiene en cuenta (por LDAP si no tienen ADWS) y la opción 9 los señala |

## Limitaciones

- **Windows Server 2008 R2 sin WMF:** no funciona, porque PowerShell 2.0 no puede leer el script. Con WMF 3.0 o posterior arrancaría en modo limitado (sin probar), pero la comprobación de replicación fallaría: su módulo de AD no tiene esos cmdlets.
- **Windows Server 2008 y 2003:** no funciona (no hay módulo `ActiveDirectory`). La cuenta se crea desde un DC moderno del dominio o a mano.
- **Solo informa, sin corregir,** de la replicación, los roles FSMO, la migración de FRS a DFSR, los niveles funcionales, las copias de seguridad y los hallazgos de la opción 7.
- **Cuenta:** siempre `adm.solitium`.
- **Ámbito:** el propio DC y su bosque, sin confianzas entre bosques.
- **Sin modo desatendido.**
- **Hora:** solo detecta Hyper-V y VMware.
- **`Advertising`:** solo se reconoce con dcdiag en español o inglés.
- **Claves AES:** el script no lee las claves de las cuentas (haría falta replicar secretos, como hace un ataque DCSync); las deduce por la fecha de la contraseña y el DC en que se cambió. No detecta una contraseña puesta directamente como hash: copiada por una herramienta de migración entre dominios (ADMT y similares; con `sIDHistory` y contraseña de los 30 días siguientes a la migración, sí la marca como dudosa), o por herramientas como DSInternals o mimikatz. Esas cuentas no tienen claves AES aunque el script diga "sí". Ante la duda, regenerarlas con la misma contraseña (opción 11, o cambiándola) no tiene coste.

## Registro

Cada acción queda registrada en:

- `C:\ProgramData\ConfigNuevoDC\Logs\ConfigNuevoDC_<fecha>.log` al ejecutarlo en memoria;
- `<carpeta del script>\Logs\` al ejecutarlo desde disco.

La ruta se muestra al salir. Las contraseñas nunca se escriben en el log.

## Versiones

`run.ps1` de cada versión apunta a la `ConfigNuevoDC.ps1` de esa misma etiqueta y lleva su SHA-256. La rama `main` solo recibe versiones publicadas, así que su `run.ps1` es el de la última. Las etiquetas publicadas no se modifican: una corrección se publica como versión nueva.

| Versión | Cambios |
|---|---|
| v3.0 | **Claves AES:** comprobación al arrancar de la cuenta propia y de `krbtgt` (cabecera en colores y aviso), opción 11 para regenerarlas con la misma contraseña (también en 2012 R2) y hallazgos en las opciones 7 y 9. **Correcciones:** un error no previsto en una opción ya no cierra la consola (se muestra, queda en el log y en el resumen); el contexto del DC leído a medias se vuelve a leer; un fallo de `w32tm` (servicio de hora parado) ya no se toma por la fuente horaria; opción 5 en un DC sin servicio DNS propio, con solo servidores DNS IPv6, o con un servidor que responde pero no resuelve el dominio; opción 6: valida los servidores NTP escritos y sale si el emulador PDC no tiene titular; opción 8: antigüedad de la copia en días u horas ("hace 1 días"); Papelera: el cambio queda en el resumen aunque falle la consulta posterior; se ignoran los espacios delante de las respuestas. Probado en Windows Server 2012 R2, 2016, 2019, 2022 y 2025, con RODC, dominio hijo y DCs actualizados en modo de cumplimiento. |
| v2.1 | Cualquier tecla vuelve al menú tras cada opción; se sale con la 0. Si ADWS aún no atiende el directorio (DC recién arrancado), lo explica y espera en lugar de parar; con ADWS parado en Windows Server 2012 R2, ofrece arrancarlo (antes fallaba la carga del módulo). El comando de ejecución usa la rama `main`: siempre la última versión. |
| v2.0 | Opción 9 (compatibilidad del entorno) y opción 10 (resumen de la sesión). Modo limitado en Windows Server 2012 y 2012 R2 (PowerShell 3.0 o posterior). La opción 2 pide confirmación con fallos críticos en lugar de cancelar. Lanzador compatible con PowerShell 3.0 y con TLS 1.2. Probado en Windows Server 2012 R2, 2016, 2019, 2022 y 2025, con RODC y dominio hijo. |
| v1.0 | Primera versión: opciones 1 a 8. Probada en Windows Server 2025. En 2012 R2 no funciona; en 2016 necesita la línea de TLS 1.2 delante del comando. |
