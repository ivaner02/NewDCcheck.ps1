# NewDCcheck.ps1

Consola en español para comprobar y configurar un controlador de dominio (DC) de Active Directory (`ConfigNuevoDC.ps1`), que se ejecuta en memoria directamente desde GitHub. Está pensada para el DC que recibe el control en una migración: revisa el entorno, aplica la configuración inicial (cuenta administrativa, Papelera de Reciclaje, DNS, hora…) y ayuda a preparar la retirada del DC antiguo.

- [Ejecución](#ejecución) y [requisitos](#requisitos)
- [Menú](#menú)
- Con más detalle: [instantáneas de disco](#instantáneas-de-disco-opción-4), [protocolos antiguos](#protocolos-antiguos-opción-11), [claves AES](#claves-aes-opción-100), [perfil de red](#perfil-de-red-opción-101), [dependencias del DC antiguo](#dependencias-del-dc-antiguo-opción-102) y [retirada de DCs](#retirada-de-dcs-opción-103)
- [Compatibilidad](#compatibilidad), [limitaciones](#limitaciones), [registro](#registro) y [versiones](#versiones)

## Ejecución

En el DC, en una ventana de Windows PowerShell **como administrador**:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; irm https://raw.githubusercontent.com/ivaner02/NewDCcheck.ps1/main/run.ps1 | iex
```

Ejecuta siempre la última versión publicada. Para una concreta, cambia `main` por su etiqueta (por ejemplo, `v5.2`).

- La primera parte activa TLS 1.2, que GitHub exige. Windows Server 2012 R2 y 2016 no lo usan por defecto y, sin ella, la descarga falla con «No se puede crear un canal seguro SSL/TLS».
- `run.ps1` descarga `ConfigNuevoDC.ps1` en memoria, **verifica su SHA-256** y lo ejecuta. No escribe el script en disco.
- La directiva de ejecución no se aplica, porque no se ejecuta ningún `.ps1` desde disco. Defender (AMSI) sí analiza el contenido.

También se puede descargar `ConfigNuevoDC.ps1` y ejecutarlo desde disco.

## Requisitos

El script los comprueba al arrancar:

- Consola elevada, en Windows PowerShell 5.1 (3.0 o posterior en Windows Server 2012 y 2012 R2). En PowerShell 6 o 7 se detiene.
- Módulo `ActiveDirectory`, presente en cualquier DC.
- Modo de lenguaje `FullLanguage`: con AppLocker o WDAC en modo restringido no se ejecuta, porque el script no está firmado.
- Servicio ADWS en marcha en el propio DC. Si está parado, ofrece arrancarlo; si el DC acaba de arrancar, espera hasta 5 minutos.

Las opciones 11, 102 y 103 leen los demás DCs por WinRM (puerto 5985), activo de serie en los DCs con el perfil de red Dominio.

## Menú

La cabecera muestra el equipo, tus permisos, la versión de Windows, las claves AES de tu cuenta y de `krbtgt`, y el perfil de red de la tarjeta. Todo cambio pide confirmación antes de aplicarse.

> **La numeración cambia en la v5.0:** la opción 4 es nueva y las que iban de la 4 a la 10 pasan a ser de la 5 a la 11.

### Opciones generales

| Opción | Qué hace | ¿Cambia algo? |
|---|---|---|
| 1 | **Salud y replicación:** roles FSMO, `dcdiag`, replicación de todos los DCs, SYSVOL (DFSR o FRS), hora, catálogo global, disco y perfil de red | Solo reintenta replicar las particiones con errores de conexión antiguos |
| 2 | **Crear la cuenta `adm.solitium`**, después de pasar las validaciones de la opción 1. Eliges la OU y si la contraseña se genera (24 caracteres) o la escribes; no caduca. La añade a Domain Admins, Administrators y Group Policy Creator Owners y, si aceptas, en el dominio raíz también a Enterprise Admins y Schema Admins | Sí |
| 3 | **Papelera de Reciclaje de AD:** la habilita. Es irreversible, así que pide escribir `CONFIRMAR`. Requiere Enterprise Admins y nivel funcional 2008 R2 o superior | Sí |
| 4 | **Instantáneas de disco** (Versiones anteriores): las habilita en los discos que elijas y avisa de las copias perdidas. Ver [abajo](#instantáneas-de-disco-opción-4) | Sí |
| 5 | **Grupos privilegiados:** cuentas inactivas, deshabilitadas, con contraseña que no caduca o de otro bosque, y grupos que incluyen a cualquiera («Todos», «Usuarios autentificados») | No |
| 6 | **DNS:** servidores de las tarjetas, reenviadores, registros de los DCs y los que Windows no ha podido registrar, zonas inversas y PTR, actualizaciones seguras, sitios y subredes, caducidad de registros y restos de DCs retirados | Opcional: zona inversa y registro del PTR |
| 7 | **Hora:** jerarquía, desfase, NTP externo en el emulador PDC del dominio raíz, sincronización con Hyper-V o VMware y configuración fijada por una GPO | Opcional: jerarquía o NTP externo |
| 8 | **Seguridad de AD:** unas 30 comprobaciones (directiva de contraseñas, `krbtgt`, delegaciones, contraseñas guardadas en las GPO…), con exportación opcional a CSV | No |
| 9 | **Copia de seguridad de AD:** última copia de cada partición. En un DC escribible solo da OK si tiene una propia de los últimos 7 días | No |
| 10 | **Compatibilidad del entorno:** versiones de Windows y fin de soporte, niveles funcionales, FRS o DFSR, esquema, confianzas y Exchange. Dice qué versiones se pueden promover y hasta dónde se pueden subir los niveles | No |
| 11 | **Protocolos antiguos en uso:** quién usa todavía RC4, LDAP sin firma, NTLMv1 o SMB1. Ver [abajo](#protocolos-antiguos-opción-11) | No |

Si las validaciones de la opción 2 dan fallos críticos, explica las consecuencias y pide escribir `CREAR` para seguir. Solo cancela sin preguntar si no responde un titular de los roles FSMO del propio dominio.

### Opciones variables

Solo aparecen cuando hacen falta, siempre con el mismo número. En el modo limitado, la 102 aparece siempre y analiza el propio DC antiguo.

| Opción | Cuándo aparece | Qué hace | ¿Cambia algo? |
|---|---|---|---|
| 100 | Tu cuenta no tiene claves AES, o es dudoso | **Regenera las claves AES** con la misma contraseña. Ver [abajo](#claves-aes-opción-100) | Sí |
| 101 | La tarjeta de red no tiene el perfil Dominio | **Repara el perfil de red.** Ver [abajo](#perfil-de-red-opción-101) | Sí (la red, temporalmente) |
| 102 | Hay DCs con un Windows anterior al de este, o con el mismo si este se promovió hace menos de 180 días y el otro ya estaba | **Dependencias del DC antiguo** y comparación con este. Ver [abajo](#dependencias-del-dc-antiguo-opción-102) | No |
| 103 | Hay indicios de un DC retirado | **Retirada de DCs:** restos en AD, en DNS y en los DCs que siguen. Ver [abajo](#retirada-de-dcs-opción-103) | No |

### Cierre

- **R:** resumen de la sesión, con lo averiguado, los cambios hechos y los equipos que no han respondido. También sale al terminar y queda en el log.
- **0:** salir.

## Instantáneas de disco (opción 4)

Lista los discos del servidor y habilita las instantáneas en uno o varios, con los valores predeterminados de Windows:

- **Horario:** de lunes a viernes, a las 7:00 y a las 12:00. La primera copia se hace en el momento.
- **Espacio:** hasta el 10 % del disco, en el propio disco. Si ya había espacio reservado, se conserva.
- **Conservación:** al llegar a 64 copias o llenarse el espacio, Windows borra las más antiguas.

Sirven para recuperar archivos borrados o cambiados, no como copia de seguridad: están en el mismo disco.

**En el disco de AD** también se pueden habilitar, pero no lo reviertas a una instantánea ni recuperes de ella la base de datos (`NTDS.dit`): el DC dejaría de replicar bien. Para AD, usa la copia del estado del sistema.

Si Windows ha perdido copias o no ha podido hacerlas (eventos de volsnap), dice cuándo y por qué, y avisa si no queda ninguna anterior.

La opción no cambia ni quita las que ya existen. El horario y el espacio se ajustan en Propiedades del disco > Instantáneas.

## Protocolos antiguos (opción 11)

Busca en los registros de eventos de los últimos 7 días de todos los DCs del dominio quién usa todavía lo que fallará al endurecerlo, y lo agrupa por cliente:

| Apartado | Eventos |
|---|---|
| Kerberos con RC4 o DES, en el ticket o en la clave de sesión | 4768 y 4769 |
| Peticiones rechazadas por el cifrado y avisos del KDC | 4768 y 4769 con el error 0xE; 42 y 201 a 209 del KDC (KB5073381) |
| LDAP sin firma o con contraseña en claro | 2887 y 2888 (resúmenes diarios) y 2889 (por cliente) |
| NTLMv1, LM y NTLM | 4624 y 8004; 4030 a 4033 para el uso contra otros servidores que el DC valida |
| SMB1 | 3000 |

Solo da por bueno «ninguno en 7 días» si el registro abarca los 7 días y la auditoría ya estaba activa. Si no hay auditoría dice «sin datos» y explica cómo activarla, pero **no activa nada**. Los eventos 201 a 209 solo los anota un DC con las actualizaciones de enero de 2026 o posteriores. Los 4030 a 4033 tampoco los tienen todos los Windows: el script mira cuáles define cada DC y dice si faltan. Para saber quién usa SMB1, un 2012 R2 necesita la actualización KB4022720 o una posterior.

## Claves AES (opción 100)

Un DC con Windows Server 2025, o uno en el modo de cumplimiento de KB5073381, puede rechazar el inicio de sesión de una cuenta que solo tiene claves RC4, **aunque la contraseña sea correcta** («La credencial no es válida»). Le pasa a las cuentas cuya contraseña no se ha cambiado nunca en un DC con Windows Server 2008 o posterior. Es típico del Administrador de dominios que vienen de Windows Server 2003.

El script lo comprueba al arrancar para tu cuenta y para `krbtgt`, y lo muestra en la cabecera: «sí», «sí (deducido)», «NO» o «dudoso».

- **Tu cuenta:** la opción 100 pide la contraseña actual, la comprueba y vuelve a poner la misma. Lo dudoso se trata como un NO: regenerarlas no afecta a los servicios ni a las sesiones. Requiere un DC escribible del dominio de la cuenta y Domain Admins. Si el emulador PDC tiene una contraseña más reciente, se detiene para no deshacer el cambio.
- **`krbtgt`:** el script no la toca. La opción 10 explica el procedimiento: restablecerla una vez en un DC escribible, esperar a la replicación y no repetirlo antes de que caduquen los tickets (10 horas, o más si la directiva del dominio los alarga), contando desde que el cambio llega a todos los DCs. Si se acaba de cambiar, lo avisa.
- **El resto de las cuentas:** las que no tienen claves AES salen en la opción 8, y las privilegiadas, también en la 10.

Para saberlo no lee las claves, porque exigiría replicar secretos. Mira primero lo que ha anotado el KDC del DC (cifrado de los tickets, claves disponibles en los eventos 4768, 202, 204, 207 y 209, y evento 42). Solo si no hay nada posterior al último cambio de contraseña lo deduce de las fechas, y dice que es deducido.

## Perfil de red (opción 101)

A veces un DC arranca con la tarjeta en el perfil **Público** en lugar de **Dominio**, porque su DNS u otro DC aún no respondían. Mientras dura, no se aplican las reglas del firewall que solo valen para el perfil Dominio, y pueden fallar GPO, WinRM, SMB o la replicación. El script lo avisa al arrancar, y la opción 1 lista los puertos de AD afectados.

La opción 101 va de menos a más riesgo y se detiene en cuanto vuelve el perfil Dominio:

1. Añade y quita una ruta temporal. No corta la red.
2. Reinicia el servicio `NlaSvc`. Solo hasta Windows Server 2019: desde 2022 no se deja parar.
3. Desactiva y reactiva la tarjeta. **Corta la red unos segundos** y pide confirmación aparte. Antes programa una tarea que la reactiva a los 2 minutos por si no vuelve. Por Escritorio remoto hay que escribir `RECONECTAR`: la sesión se corta y el script sigue.

No quita la causa: si pasa en cada arranque, revisa el orden de los servidores DNS (opción 6).

## Dependencias del DC antiguo (opción 102)

Desde el DC nuevo, lee el antiguo por WinRM. Si no responde, se puede ejecutar el script en el propio DC antiguo.

- **Lo que tiene:** roles que no son de AD (DHCP, entidad certificadora, NPS, impresión, DFS, IIS, WSUS, Entra Connect…), agentes de copia, recursos compartidos, impresoras, zonas DNS que no están en AD (se pierden al degradarlo), reenviadores condicionales, SPN no estándar y servidores a los que deja copiar sus zonas DNS (transferencia de zona).
- **Lo que apunta a él,** por su nombre o su IP: scripts, carpetas y perfiles de los usuarios, GPO, NETLOGON, registros y delegaciones DNS, destinos DFS y la configuración de los demás DCs (DNS, hora y DHCP).
- **Quién lo sigue usando:** autenticaciones de los últimos 7 días, sesiones SMB abiertas, quién entra en él con NTLM o con un enlace LDAP simple (4624) y qué contraseñas NTLM valida (4776).
- **Qué falta en este DC:** zonas, reenviadores, archivos de NETLOGON, versiones de las GPO, catálogo global, endurecimiento y servicios parados.

## Retirada de DCs (opción 103)

Busca lo que queda de un DC ya degradado, retirado a la fuerza o apagado sin degradar:

- **AD:** NTDS Settings, objeto de servidor, conexiones de replicación, cuenta de equipo, roles FSMO y particiones DNS a su nombre, grupos de replicación DFS y rutas de los usuarios que apuntan a él.
- **DNS:** registros SRV, A, NS, MX, alias `_msdcs`, PTR y delegaciones.
- **Los DCs que siguen:** servidores DNS, reenviadores, zonas con su IP como maestro, hora y DHCP.
- **GPO, NETLOGON y DFS** que lo nombran o usan su IP.

Termina con «retirada LIMPIA» o con lo que queda y cómo quitarlo. Si no ha podido leer algo, no dice LIMPIA e indica qué falta. De un DC que no responde da también su último rastro en AD, que es un indicio y no una prueba de que ya no exista.

**Antes de borrar nada:**

- Recién retirado, puede faltar solo la replicación. Repite la opción en 15-30 minutos y, si sigue igual, ejecútala en otro DC.
- El equipo `AzureADKerberos` y la cuenta `krbtgt_AzureAD` son de Microsoft Entra Kerberos, no restos de un RODC. El script los reconoce y avisa de no borrarlos.
- Un DC apagado más tiempo que la vida útil de los objetos eliminados no se debe volver a conectar.

## Compatibilidad

| Entorno | Estado |
|---|---|
| Windows Server 2016, 2019, 2022 y 2025: DC escribible o RODC, dominio raíz o hijo, en español o inglés | Todas las opciones (probado) |
| Windows Server 2012 R2 | **Modo limitado:** opciones 2, 100, 101, 102, R y 0 (probado) |
| Windows Server 2012 | Modo limitado (sin probar) |
| RODC | Sin las opciones 2 y 100; la opción 6 solo comprueba |
| Equipo que no es DC, con RSAT | Opciones 3, 5, 10 y R |
| Dominio con nivel funcional 2003 y SYSVOL con FRS (un 2012 R2 y un 2016) | Según la versión de cada DC, con la retirada del 2012 R2 (probado) |
| DCs con Windows Server 2008 o 2003 en el dominio, sin ejecutar allí el script | Los tiene en cuenta, y la opción 10 los señala |
| Dos bosques con una confianza entre ellos | Opciones 5, 8 y 10 con administradores del otro bosque, también con ese bosque apagado (probado) |

## Limitaciones

**No funciona**

- **Windows Server 2008 y 2003:** no se puede ejecutar allí.
- **Windows Server 2008 R2:** no se puede con su PowerShell 2.0. Con WMF 3.0 o posterior arrancaría en modo limitado, sin probar y sin poder comprobar la replicación.
- **Modo desatendido:** no lo hay.

**Lo que no hace**

- **Solo informa, sin corregir,** de la replicación, los roles FSMO, la migración de FRS a DFSR, los niveles funcionales, las copias de seguridad, la seguridad, los protocolos antiguos, las dependencias y los restos de DCs retirados.
- **Cuenta:** el nombre es siempre `adm.solitium`.
- **Ámbito:** el propio DC y su bosque. De los demás bosques solo muestra la confianza y los administradores que vienen de ellos.

**Lo que puede no ver**

- **DCs sin WinRM:** las opciones 11, 102 y 103 no los leen, y dicen cuáles son.
- **DHCP (102 y 103):** solo lee los servidores DHCP que son DCs, y no las opciones de IPv6.
- **Hora:** solo reconoce la virtualización con Hyper-V y VMware.
- **Firewall (1 y 101):** no ve los de terceros ni las reglas IPsec.
- **Claves AES:** en un RODC, o con la auditoría de Kerberos desactivada, solo se deducen. La deducción no detecta una contraseña copiada como hash, por ejemplo con ADMT o DSInternals.
- **`dcdiag`:** la prueba `Advertising` solo se interpreta en español o inglés.
- **RODC preparado y aún sin servidor, de otro dominio del bosque:** las opciones 6 y 103 pueden no reconocerlo.
- **Retirada entre sitios que replican cada varias horas (103):** pasada una hora, la cuenta del DC retirado sale como FALLO aunque solo falte replicar. El texto lo avisa.

**Sin probar con un caso real**

- **Instantáneas (4):** que se ejecuten solas a su hora. Se ha comprobado que la tarea queda programada y se ha lanzado a mano. De los eventos de copias perdidas solo se ha visto el 36.
- **DNS (6):** la elección de servidor DNS en un DC con varias tarjetas de red, los eventos del cliente DNS (8003 a 8020) y el evento 5813 de Netlogon (un DC rechaza los registros que le pide un RODC).
- **Hora (7):** VMware Tools en un Windows en español.
- **Exchange (10).**
- **Protocolos antiguos (11):** tráfico real de NTLMv1, eventos 201 y 206 a 209 del KDC, 4032 y 4033 de NTLM y resumen 2888 de LDAP.
- **Perfil Público en Windows Server 2022 y 2025 (101):** se simuló el perfil, y los pasos se ejecutaron de verdad.
- **Retirada (103):** Microsoft Entra Kerberos en un dominio sincronizado. Antes de borrar algo con «AzureAD» en el nombre, compruébalo con `Get-AzureADKerberosServer`.
- **Objetos duplicados (`CNF`) de un DC (1 y 103).**
- **SYSVOL con FRS y DCs con Windows Server 2022 o 2025 (1 y 10):** que la migración los deje parados está documentado solo para 2019. En 2022 y 2025 es una suposición, y sale como AVISO.
- **Eventos:** SYSVOL parado (2213 y 4012 de DFSR) y evento 42 del KDC.
- **Cuentas:** equipos con «contraseña no requerida» sin usar, Administrador integrado deshabilitado y cuenta de otro bosque con el nombre traducido.

## Registro

Cada acción queda en un log, cuya ruta se muestra al salir. Las contraseñas nunca se escriben en él.

- **Ejecutado en memoria:** `C:\ProgramData\ConfigNuevoDC\Logs\`
- **Ejecutado desde disco:** carpeta `Logs`, junto al script

## Versiones

`main` siempre tiene la última versión publicada. Las etiquetas no se modifican: una corrección sale como versión nueva. Los números de opción de cada fila son los de esa versión, y el detalle de cada una está en el README de su etiqueta.

| Versión | Cambios |
|---|---|
| v5.2 | Auditoría completa del código, para quitar OK y avisos falsos. **Protocolos antiguos (11):** ya no da OK de RC4 a un equipo que recibe un ticket AES con clave de sesión RC4, y cuenta los inicios con LM. **DCs que no responden (1, 2, 3, 6 y 7):** uno encendido con los servicios de AD parados ya no sale como apagado. **Replicación (1 y 2):** un DC que lleva semanas sin replicar ya no pasa las validaciones por no haber dado error en el último intento. **`krbtgt`:** el plazo para repetir el cambio cuenta desde que llega a todos los DCs. **Retirada de DCs (103):** muestra los restos de un DC reinstalado con el mismo nombre en otro sitio, no se confunde con un registro DNS comodín y no da por retirado a otro DC si el aislado es este. **DNS (6):** en un DC con varias tarjetas usa la IP registrada, y ya no aconseja borrar una zona inversa que es copia o reenvío de otra. **Copia de seguridad (9):** no cuenta una anterior a la promoción del DC. **Seguridad (8):** comprueba quién tiene el derecho de unir equipos al dominio |
| v5.1 | Revisión completa del código. **Retirada de DCs (103):** ya no aconseja borrar un DC en marcha cuya cuenta no se ha podido leer, ni da por «LIMPIA» la de uno que sigue encendido o que conserva roles FSMO. **`krbtgt`:** avisa si se acaba de cambiar y usa la vida de los tickets del dominio. **Copia de seguridad (9):** no da por restaurable una más antigua que la vida útil de los objetos eliminados. **Resumen (R):** una sección por cada DC revisado. **Novedades:** registros DNS fallidos (6), copias perdidas (4), NTLM contra otros servidores (11), y transferencias de zona y uso de NTLM (102) |
| v5.0 | **Opción 4 nueva:** instantáneas de disco. Las opciones 4 a 10 pasan a ser de la 5 a la 11. **Retirada de DCs (103):** corrige casos en los que aconsejaba retirar o borrar un DC en marcha: si el aislado es este DC, si otro DC tiene el mismo nombre corto o si se ha renombrado. **`krbtgt`:** ya no aconseja restablecerla otra vez por un evento anterior a la llegada de la contraseña nueva. **Zonas inversas (6):** antes de crear una, avisa si no ha podido leer las que hay o si ya la da otro DNS. **Hora (7):** comprueba la fuente después del cambio. **Claves AES (100):** no repone una contraseña antigua. Además, más casos en los que lo no leído salía como correcto |
| v4.2 | Revisión completa del código, para no dar un OK sin haber leído los datos ni un FALLO sin motivo. La opción 102 mira también DHCP, DFS, delegaciones DNS y la configuración de los demás DCs. La 103 reconoce Microsoft Entra Kerberos |
| v4.1 | Opción 103 (retirada de DCs). Claves AES comprobadas en el KDC antes que deducidas |
| v4.0 | Menú en tres bloques. Protocolos antiguos (10), perfil de red (101) y dependencias del DC antiguo (102) |
| v3.0 | Comprobación y regeneración de las claves AES |
| v2.1 | Espera a ADWS en un DC recién arrancado. El comando usa siempre la última versión |
| v2.0 | Compatibilidad del entorno, resumen de la sesión y modo limitado en Windows Server 2012 y 2012 R2 |
| v1.0 | Primera versión |
