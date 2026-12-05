# NewDCcheck.ps1

Consola de comprobación y configuración inicial de un controlador de dominio de Active Directory (`ConfigNuevoDC.ps1`), ejecutable en memoria directamente desde GitHub. Está pensada para el DC que recibe el control en una migración: revisa el entorno, aplica la configuración inicial (cuenta administrativa, Papelera de Reciclaje, DNS, hora…) y ayuda a preparar la retirada del DC antiguo.

## Ejecución

En el DC, en una PowerShell **como administrador**:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; irm https://raw.githubusercontent.com/ivaner02/NewDCcheck.ps1/main/run.ps1 | iex
```

El comando ejecuta siempre la última versión publicada. Para una versión concreta, cambia `main` por su etiqueta (por ejemplo, `v4.0`).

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

Las opciones 10 y 102 leen los demás DCs por WinRM (puerto 5985), activo de serie en los DCs con el perfil de red Dominio.

## Menú

La cabecera muestra el equipo, los permisos, la versión de Windows, las [claves AES](#claves-aes-inicio-de-sesión-en-dcs-actualizados) de tu cuenta y de `krbtgt`, y el [perfil de red](#perfil-de-red-de-la-tarjeta) de la tarjeta. Debajo, las opciones en tres bloques:

```
 1-10  Opciones generales
--------------------------------------------------
 100   Opciones variables: solo aparecen cuando hacen falta
 101
 102
--------------------------------------------------
 R     Resumen de la sesión
 0     Salir
```

**Cambio de numeración desde la v3.0:** el resumen de la sesión pasa de la opción 10 a la **R**, y la regeneración de las claves AES, de la 11 a la **100**. La 10 es ahora la de protocolos antiguos.

### Opciones generales

| Opción | Qué hace | ¿Cambia algo? |
|---|---|---|
| 1 | Salud y replicación: titulares de los roles FSMO, `dcdiag`, replicación entrante de todos los DCs, desfase horario con el emulador PDC, SYSVOL, catálogo global, disco y perfil de red de la tarjeta (con los puertos de AD que el firewall bloquea si no es Dominio) | Solo reintenta replicar las particiones con errores de conexión antiguos |
| 2 | Crea la cuenta `adm.solitium` tras las validaciones de la opción 1: OU a elegir, contraseña generada (24 caracteres) o manual, sin caducidad y no delegable. Grupos: Domain Admins, Administrators y Group Policy Creator Owners, y en el dominio raíz Enterprise Admins y Schema Admins (sí por defecto) | Sí |
| 3 | Habilita la Papelera de Reciclaje en el maestro de nombres de dominio (Enterprise Admins, nivel 2008 R2 o superior; pide escribir `CONFIRMAR` porque es irreversible) | Sí |
| 4 | Audita los grupos privilegiados: cuentas inactivas, sin inicios de sesión, deshabilitadas o con contraseña que no caduca | No |
| 5 | DNS: servidores de las tarjetas de red, reenviadores, zonas inversas y PTR, registros SRV, alias `_msdcs` y actualizaciones seguras. **Nuevo:** sitios y subredes (clientes sin sitio, subredes sin sitio, DCs fuera de toda subred, sitios sin DC), zonas en el ámbito de Windows 2000, caducidad y limpieza de la zona del dominio, y restos de DCs retirados | Opcional: zona inversa y registro del PTR |
| 6 | Hora: jerarquía, desfase, NTP externo en el emulador PDC del dominio raíz, emulador PDC de un dominio hijo y sincronización con Hyper-V o VMware | Opcional: jerarquía o NTP externo |
| 7 | Revisión de seguridad de AD (unas 30 comprobaciones), con exportación opcional a CSV. En SMB1, firma LDAP, NTLM y claves AES remite a la opción 10 para ver quién los usa | No |
| 8 | Copia de seguridad: última copia de cada partición frente a la vida útil de los objetos eliminados | No |
| 9 | Compatibilidad del entorno: versiones de Windows, niveles funcionales, FRS o DFSR y DCs del bosque; qué versiones se pueden promover, fin de soporte y hasta dónde se pueden subir los niveles. **Nuevo:** versión del esquema, confianzas (tipo, dirección y cifrado) y servidores Exchange frente a la matriz de compatibilidad con los DCs y los niveles funcionales | No |
| 10 | **Protocolos antiguos en uso:** quién usa todavía lo que se romperá al endurecer el dominio, en los registros de eventos de los últimos 7 días de todos los DCs del dominio. Ver [abajo](#protocolos-antiguos-opción-10) | No |

### Opciones variables

Cada una conserva su número aparezca o no.

| Opción | Cuándo aparece | Qué hace | ¿Cambia algo? |
|---|---|---|---|
| 100 | Resaltada, si tu cuenta no tiene claves AES (ver [abajo](#claves-aes-inicio-de-sesión-en-dcs-actualizados)) | Las regenera sin cambiar la contraseña: pide la actual, la comprueba contra el DC (3 intentos) y vuelve a ponerla. Necesita un DC escribible del dominio de la cuenta y Domain Admins; si no se puede, explica por qué | Sí |
| 101 | Resaltada, si la tarjeta de red no tiene el perfil Dominio | Fuerza una nueva detección del perfil, de menos a más riesgo. Ver [abajo](#perfil-de-red-de-la-tarjeta) | Sí (la red, temporalmente) |
| 102 | Si el dominio tiene DCs con un Windows anterior al de este. En el modo limitado, siempre: analiza el propio DC antiguo | **Dependencias del DC antiguo** y comparación con este. Ver [abajo](#dependencias-del-dc-antiguo-opción-102) | No |

Todo cambio pide confirmación antes de aplicarse. Al terminar cada opción, cualquier tecla vuelve al menú (Mayús, Ctrl, Alt y similares no cuentan, para no borrar el resultado sin querer); para salir, la opción 0.

**Opción 2 con fallos críticos en las validaciones:** explica los fallos y sus consecuencias (replicación e inicio de sesión con Kerberos) y pide escribir `CREAR` para crear la cuenta igualmente. Solo cancela sin preguntar si no responde el titular de los roles FSMO del propio dominio. Si el perfil de red no es Dominio, lo nombra y remite a la opción 101.

**Opción R:** resumen de la sesión: lo que ha averiguado cada opción, los cambios hechos y los equipos y puertos que no han respondido. Se muestra también al salir y queda en el log.

## Perfil de red de la tarjeta

Es habitual que un DC arranque con la tarjeta en el perfil de red **Público** en lugar de **Dominio**: Windows detecta el dominio buscando un DC por DNS al arrancar y, si en ese momento su DNS preferido u otro DC aún no responden, se queda en Público hasta el siguiente cambio de red. Mientras dura, las reglas del firewall que solo valen para el perfil Dominio no se aplican: GPO, WinRM, SMB y, según la configuración, la replicación.

- **Cabecera:** "Perfil de red: Dominio" en verde, o el perfil actual en blanco sobre rojo.
- **Aviso al arrancar** y **FALLO en la opción 1**, con los puertos de AD (DNS, Kerberos, RPC, LDAP, SMB, catálogo global, WinRM, ADWS…) que las reglas del firewall solo permiten con el perfil Dominio. Es una predicción a partir de las reglas activas, locales y de GPO.
- **Opción 101**, que se detiene en cuanto el perfil vuelve a Dominio:
  1. Añade y quita una ruta temporal hacia una dirección de documentación (192.0.2.123). No corta la red.
  2. Reinicia el servicio de reconocimiento de ubicación de red (`NlaSvc`). Solo hasta Windows Server 2019: desde 2022 el servicio Lista de redes no se deja parar y el paso se salta.
  3. Desactiva y reactiva la tarjeta. **Corta la red unos segundos** y pide confirmación aparte. Antes, programa una tarea que reactiva la tarjeta a los 2 minutos por si no vuelve. Por Escritorio remoto hay que escribir `RECONECTAR`: la sesión se corta y el script sigue.

  Si nada lo arregla, explica qué revisar (DNS preferido, `nltest /dsgetdc`, registro `NetworkProfile/Operational`). La reparación no quita la causa: si vuelve a pasar en cada arranque, revisa el orden de los servidores DNS (opción 5).

## Protocolos antiguos (opción 10)

Lee los registros de eventos de todos los DCs del dominio (el propio en local y el resto por WinRM) y agrupa por cliente:

| Apartado | Eventos |
|---|---|
| Kerberos con RC4 o DES | 4768 y 4769 con esos cifrados |
| Peticiones rechazadas por el cifrado y eventos del KDC de KB5073381 | 4768 y 4769 con el error 0xE, y 201 a 209 del KDC |
| LDAP sin firma o con contraseña en claro | 2887 (resumen diario) y 2889 (por cliente) |
| NTLMv1 y NTLM | 4624 y 8004 |
| SMB1 | 3000 |

Si una fuente no tiene la auditoría activa dice "sin datos: la auditoría no está activa" (nunca "OK") y explica el comando o la directiva para activarla. **No activa nada.** Los inicios de sesión anónimos que Windows registra como "NTLM V1" no cuentan como uso de NTLMv1.

## Dependencias del DC antiguo (opción 102)

Desde el DC nuevo, pregunta qué DC antiguo analizar y lo lee por WinRM; si WinRM no responde, propone ejecutar el script en el propio DC antiguo (en el modo limitado también está disponible).

- **Dependencias:** roles y servicios que no son de AD (DHCP, entidad certificadora, NPS, WINS, impresión, DFS, IIS, WSUS, Entra Connect, agentes de copia), recursos compartidos propios, zonas DNS no integradas en AD (desaparecen al degradarlo), reenviadores condicionales, referencias a su nombre o IP (scripts de inicio, carpetas personales y perfiles de los usuarios, archivos de las GPO y de NETLOGON, alias y registros DNS), SPN no estándar en su cuenta de equipo y quién lo sigue usando (autenticaciones de los últimos 7 días por IP de cliente y sesiones SMB abiertas).
- **Diferencias con este DC:** zonas DNS, reenviadores y archivos de NETLOGON que solo están en el antiguo, catálogo global, carpetas de SYSVOL y versiones de las GPO, endurecimiento distinto en cada uno y servicios necesarios (DNS, KDC, DFSR, W32Time, ADWS) parados en el nuevo.

Tiene su propio apartado en el resumen de la sesión.

## Claves AES: inicio de sesión en DCs actualizados

Los DCs con las actualizaciones de Windows desde julio de 2026 (KB5073381, de Windows Server 2012 a 2025) ya no aceptan RC4 en Kerberos. Una cuenta cuya contraseña no se ha cambiado nunca en un DC con Windows Server 2008 o posterior solo tiene claves RC4: **no puede iniciar sesión en esos DCs aunque la contraseña sea correcta** ("La credencial no es válida"). Es el caso típico del Administrador de dominios que vienen de Windows Server 2003, o de un dominio creado con 2008 o posterior cuya contraseña del Administrador viene de la cuenta local, de antes de la promoción.

Al arrancar, el script lo comprueba para la cuenta que lo ejecuta y para `krbtgt`:

- **Cabecera del menú:** `Claves AES (login en DCs actualizados):` con el resultado de cada cuenta: «sí» en verde, «NO» en blanco sobre rojo, «dudoso» en negro sobre amarillo. Lo dudoso se trata como NO: regenerar las claves con la misma contraseña no tiene coste.
- **Aviso al arrancar** si falta en alguna de las dos. Para la cuenta propia, remite a la opción 100; para `krbtgt`, explica el procedimiento (restablecerla una vez en un DC escribible, esperar a la replicación, no repetir antes de 10 horas) con el enlace al manual de Microsoft. El script no toca `krbtgt`.
- **Opción 7:** hallazgos de `krbtgt`, cuentas privilegiadas y otras cuentas habilitadas sin claves AES, y cuentas configuradas para usar solo RC4 o DES.
- **Opción 9:** apartado con lo mismo, la fecha del primer DC con Windows Server 2008 y los DCs anteriores que quedan.
- **Opción 10:** qué clientes y cuentas piden todavía tickets RC4.

Cómo lo deduce, sin leer las claves: por la fecha de la contraseña frente a la llegada del primer DC 2008 al dominio y la última subida del nivel funcional, y por el DC en que se cambió (metadatos de replicación). Las cuentas migradas de otro dominio (`sIDHistory`) con la contraseña de los días de la migración quedan como dudosas. Límite: ver **Claves AES** en [Limitaciones](#limitaciones).

## Situaciones que tiene en cuenta

- **DCs caídos:** distingue los apagados o aislados de los que solo tienen ADWS bloqueado por un cortafuegos (en ese caso recurre a LDAP). Un titular de roles del dominio caído bloquea la opción 2; uno de los roles del bosque solo genera un aviso.
- **DCs que no replican:** aviso o fallo según los días sin replicar, y aviso de los que superan la vida útil de los objetos eliminados.
- **Roles FSMO sin titular.**
- **Arranques:** DC recién arrancado, arranque conjunto de varios DCs (errores de replicación transitorios) y tarjeta en el perfil Público tras arrancar.
- **Hora:** `Advertising` tras traspasar el emulador PDC (dcdiag en español o inglés), jerarquía invertida y sincronización con el host de virtualización.
- **Cuenta:** la busca en todos los DCs antes de crearla y deshace la cuenta a medio crear si algo falla.
- **Papelera de Reciclaje:** roles FSMO repartidos entre varios DCs.
- **DNS:** zonas inversas pendientes de llegar por replicación o creadas en otro dominio del bosque. Los registros sin renovarse solo se señalan si la caducidad está activa (sin ella, Windows no actualiza sus fechas).
- **Nombres de DC de más de 15 caracteres.**
- **Transcripción de PowerShell por directiva:** recomienda la contraseña manual, que no aparece en pantalla.

## Compatibilidad

| Entorno | Estado |
|---|---|
| Windows Server 2016, 2019, 2022 y 2025: DC escribible o RODC, dominio raíz o hijo, en español o inglés | Todas las opciones (probado) |
| Windows Server 2012 R2 | **Modo limitado:** solo las opciones 2, 100 y 101 (si hacen falta), 102, R y 0: crear la cuenta, regenerar las claves AES, reparar el perfil de red y ver las dependencias del DC antiguo nada más llegar; el resto, en el DC nuevo (probado) |
| Windows Server 2012 | Modo limitado (sin probar) |
| RODC | Sin las opciones 2 y 100; la opción 5 solo comprueba |
| Equipo que no es DC (con RSAT) | Opciones 4, 9 y R |
| DCs con Windows Server 2008 o 2003 en el dominio (sin ejecutar allí el script) | Los tiene en cuenta (por LDAP si no tienen ADWS) y la opción 9 los señala |

## Limitaciones

- **Windows Server 2008 R2 sin WMF:** no funciona, porque PowerShell 2.0 no puede leer el script. Con WMF 3.0 o posterior arrancaría en modo limitado (sin probar), pero la comprobación de replicación fallaría: su módulo de AD no tiene esos cmdlets.
- **Windows Server 2008 y 2003:** no funciona (no hay módulo `ActiveDirectory`). La cuenta se crea desde un DC moderno del dominio o a mano.
- **Solo informa, sin corregir,** de la replicación, los roles FSMO, la migración de FRS a DFSR, los niveles funcionales, las copias de seguridad, los hallazgos de la opción 7, los protocolos antiguos (no activa auditorías) y las dependencias del DC antiguo.
- **Cuenta:** siempre `adm.solitium`.
- **Ámbito:** el propio DC y su bosque, sin confianzas entre bosques.
- **Sin modo desatendido.**
- **Hora:** solo detecta Hyper-V y VMware.
- **`Advertising`:** solo se reconoce con dcdiag en español o inglés.
- **Perfil de red:** la predicción de puertos no ve firewalls de terceros ni reglas IPsec. En Windows Server 2022 y 2025 no se pudo provocar un perfil Público real en el laboratorio: la opción 101 se probó allí simulando el perfil, con cada paso ejecutado de verdad.
- **Opciones 10 y 102:** sin WinRM hacia un DC, ese DC no se lee (se dice cuál). La opción 10 no se ha probado con tráfico real de NTLMv1 ni con los eventos 201 a 209 del KDC, y la parte de Exchange de la opción 9, sin servidores Exchange reales.
- **Claves AES:** el script no lee las claves de las cuentas (haría falta replicar secretos, como hace un ataque DCSync); las deduce por la fecha de la contraseña y el DC en que se cambió. No detecta una contraseña puesta directamente como hash: copiada por una herramienta de migración entre dominios (ADMT y similares; con `sIDHistory` y contraseña de los 30 días siguientes a la migración, sí la marca como dudosa), o por herramientas como DSInternals o mimikatz. Esas cuentas no tienen claves AES aunque el script diga "sí". Ante la duda, regenerarlas con la misma contraseña (opción 100, o cambiándola) no tiene coste.

## Registro

Cada acción queda registrada en:

- `C:\ProgramData\ConfigNuevoDC\Logs\ConfigNuevoDC_<fecha>.log` al ejecutarlo en memoria;
- `<carpeta del script>\Logs\` al ejecutarlo desde disco.

La ruta se muestra al salir. Las contraseñas nunca se escriben en el log.

## Versiones

`run.ps1` de cada versión apunta a la `ConfigNuevoDC.ps1` de esa misma etiqueta y lleva su SHA-256. La rama `main` solo recibe versiones publicadas, así que su `run.ps1` es el de la última. Las etiquetas publicadas no se modifican: una corrección se publica como versión nueva.

| Versión | Cambios |
|---|---|
| v4.0 | **Menú en tres bloques:** generales (1 a 10), variables desde el 100 (solo cuando hacen falta) y cierre (R y 0). Cambia la numeración: el resumen pasa a la R y las claves AES, a la 100. **Perfil de red:** cabecera, aviso al arrancar, FALLO en la opción 1 con los puertos de AD bloqueados y opción 101 para repararlo. **Opción 10:** protocolos antiguos en uso (RC4 y DES, LDAP sin firma, NTLMv1, SMB1) en todos los DCs, explicando las auditorías que faltan. **Opción 102:** dependencias del DC antiguo y comparación con el nuevo, también en el modo limitado. **Opción 5:** sitios, subredes, caducidad de DNS y restos de DCs retirados. **Opción 9:** esquema, confianzas y Exchange. Probado en Windows Server 2012 R2, 2016, 2019, 2022 y 2025, con RODC, dominio hijo (también con una cuenta del raíz) y un DC 2022 nuevo en un dominio con DCs 2012 R2. |
| v3.0 | **Claves AES:** comprobación al arrancar de la cuenta propia y de `krbtgt` (cabecera en colores y aviso), opción 11 para regenerarlas con la misma contraseña (también en 2012 R2) y hallazgos en las opciones 7 y 9. **Correcciones:** un error no previsto en una opción ya no cierra la consola (se muestra, queda en el log y en el resumen); el contexto del DC leído a medias se vuelve a leer; un fallo de `w32tm` (servicio de hora parado) ya no se toma por la fuente horaria; opción 5 en un DC sin servicio DNS propio, con solo servidores DNS IPv6, o con un servidor que responde pero no resuelve el dominio; opción 6: valida los servidores NTP escritos y sale si el emulador PDC no tiene titular; opción 8: antigüedad de la copia en días u horas ("hace 1 días"); Papelera: el cambio queda en el resumen aunque falle la consulta posterior; se ignoran los espacios delante de las respuestas. Probado en Windows Server 2012 R2, 2016, 2019, 2022 y 2025, con RODC, dominio hijo y DCs actualizados en modo de cumplimiento. |
| v2.1 | Cualquier tecla vuelve al menú tras cada opción; se sale con la 0. Si ADWS aún no atiende el directorio (DC recién arrancado), lo explica y espera en lugar de parar; con ADWS parado en Windows Server 2012 R2, ofrece arrancarlo (antes fallaba la carga del módulo). El comando de ejecución usa la rama `main`: siempre la última versión. |
| v2.0 | Opción 9 (compatibilidad del entorno) y opción 10 (resumen de la sesión). Modo limitado en Windows Server 2012 y 2012 R2 (PowerShell 3.0 o posterior). La opción 2 pide confirmación con fallos críticos en lugar de cancelar. Lanzador compatible con PowerShell 3.0 y con TLS 1.2. Probado en Windows Server 2012 R2, 2016, 2019, 2022 y 2025, con RODC y dominio hijo. |
| v1.0 | Primera versión: opciones 1 a 8. Probada en Windows Server 2025. En 2012 R2 no funciona; en 2016 necesita la línea de TLS 1.2 delante del comando. |
