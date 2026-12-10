# Despliegue en Microsoft Azure Automation — Gobernanza de Identidades Austranet (ISO/IEC 27001:2022)

Esta guía documenta el despliegue paso a paso en **Azure Automation Account** tanto para el motor en **Python 3.10+** (`../automatizacion_azure_python/RB_Austranet_GobernanzaIdentidades.py`) como en **PowerShell 7.2+** (`RB-Austranet-GobernanzaIdentidades.ps1`), operando con **System-Assigned Managed Identity** y **cero contraseñas o secretos en el código**, alineada con el análisis de las 495 identidades de Entra ID y los documentos `SGSI-POL-03`, `SGSI-POL-04`, `SGSI-PRO-06` y `SGSI-PRO-07`.

## Archivos incluidos

| Archivo | Rol | Frecuencia |
| :--- | :--- | :--- |
| `../automatizacion_azure_python/RB_Austranet_GobernanzaIdentidades.py` | **Runbook principal en Python 3.10+** (100% librería estándar, sin subir paquetes `.whl` externos). | Programado (*Schedules*) |
| `RB-Austranet-GobernanzaIdentidades.ps1` | **Runbook equivalente en PowerShell 7.2+** autocontenido para Azure Automation Account. | Programado (*Schedules*) |
| `Setup-AzureAutomation-Austranet.ps1` | **Aprovisionamiento inicial (compartido por ambos motores):** otorga permisos mínimos de Microsoft Graph a la Managed Identity, configura Exchange Online RBAC for Applications acotado a un único buzón remitente (sin `Mail.Send` global en Entra ID) y crea las 3 listas de SharePoint. | Una sola vez (Admin TI) |

---

## Principios de diseño para Azure Automation

1. **Archivo autocontenido:** Ejecutable en el sandbox aislado de Azure Automation sin dependencias de scripts auxiliares.
2. **Único módulo obligatorio (`Microsoft.Graph.Authentication`):** Usa llamadas REST directas a Graph v1.0 (`Invoke-MgGraphRequest`) con paginación `@odata.nextLink` y manejo de `HTTP 429/500/502/503/504` respetando `Retry-After`, manteniendo el consumo dentro del límite de 400 MB del sandbox.
3. **Autenticación Zero-Secrets:** Producción opera con `Connect-MgGraph -Identity` (Managed Identity). Solo para pruebas locales administrativas admite `-ModoInteractivo:$true`.
4. **Seguridad por defecto (`-Simulacion:$true`):** El modo simulación no realiza cambios en Entra ID ni escribe en las listas de SharePoint (salvo habilitación explícita de `-RegistrarBitacoraEnSimulacion:$true`).
5. **Privacidad en logs (NDA / Ley N.º 21.719):** Los logs de consola enmascaran UPNs (`ab***@dominio`), almacenando el detalle trazable únicamente en las listas restringidas de SharePoint.
6. **Inactividad resistente a fuerza bruta:** Prioriza `lastSuccessfulSignInDateTime` (inicios de sesión exitosos interactivos y no interactivos), evitando que intentos fallidos en `lastSignInDateTime` reinicien los días de inactividad.

---

## Paso a paso de despliegue en Azure Portal

### 1. Configurar la Azure Automation Account
1. Abrir o crear la **Automation Account** en el Grupo de Recursos asignado.
2. Ir a **Account Settings → Identity → System assigned → Status: On** y copiar el **Object (principal) ID**.
3. Ir a **Shared Resources → Modules → Add a module** (PowerShell Gallery, Runtime **7.2**):
   * **Obligatorio:** `Microsoft.Graph.Authentication`
   * **Opcional (solo si se habilita conversión automática a buzón compartido en Offboarding):** `ExchangeOnlineManagement`

### 2. Ejecutar aprovisionamiento IAM + SharePoint + Correo (una sola vez)
Desde PowerShell 7 en un equipo administrativo de TI:

```powershell
.\Setup-AzureAutomation-Austranet.ps1 `
    -ManagedIdentityObjectId "<OBJECT-ID-MANAGED-IDENTITY>" `
    -SharePointSiteUrl "https://<tenant>.sharepoint.com/sites/Soporte" `
    -BuzonRemitente "automatizacion@austranet.com" `
    -CorreoResponsableTI "soporte@austranet.com" `
    -UsarSitesSelected:$true `
    -ConfigurarExchangeRbac:$true
```

> **Nota técnica sobre permisos:**
> * **Exchange RBAC for Applications:** Al mantener `-ConfigurarExchangeRbac:$true`, el script **omite** deliberadamente asignar `Mail.Send` global en Entra ID, garantizando que la Managed Identity solo pueda enviar correos desde el buzón definido en `-BuzonRemitente`. Se recomienda verificar con `Test-ServicePrincipalAuthorization -Identity "<ObjectId>" -Resource "<BuzonRemitente>"`.
> * **`Sites.Selected` en SharePoint:** El endpoint `POST /sites/{siteId}/permissions` requiere permiso de aplicación `Sites.FullControl.All`; si el setup se ejecuta con sesión delegada, el script indicará el comando equivalente de `PnP.PowerShell` (`Grant-PnPAzureADAppSitePermission`) para completar el permiso granular sobre el sitio.

### 3. Crear Variables en Azure Automation
En **Shared Resources → Variables** (texto plano, sin secretos):
* `Austranet_SharePointSiteUrl` → URL del sitio SharePoint (ej. `https://<tenant>.sharepoint.com/sites/Soporte`)
* `Austranet_BuzonRemitente` → Buzón remitente dedicado (ej. `automatizacion@austranet.com`)
* `Austranet_GrupoExclusionId` → Object ID del grupo Entra ID de cuentas excluidas (emergencia, servicio, excepciones)
* `Austranet_TenantDomain` → `<tenant>.onmicrosoft.com` (solo si se activa conversión automática en Exchange Online)

### 4. Importar y publicar el Runbook (Python 3.10 o PowerShell 7.2)
1. Ir a **Process Automation → Runbooks → Import a runbook**.
2. Elegir el motor preferido por TI (ambos comparten las mismas Variables, listas de SharePoint y máquina de estados):
   * **Opción A — Python (recomendada, cero módulos externos):** seleccionar `automatizacion_azure_python/RB_Austranet_GobernanzaIdentidades.py`, tipo **Python**, runtime **3.10** (no requiere instalar paquetes adicionales).
   * **Opción B — PowerShell:** seleccionar `automatizacion_azure_powershell/RB-Austranet-GobernanzaIdentidades.ps1`, tipo **PowerShell**, runtime **7.2** (con el módulo `Microsoft.Graph.Authentication` del paso 1.3).
3. Publicar el Runbook (**Publish**).

### 5. Pruebas escalonadas antes de producción
Ejecutar desde **Start** en Azure Automation en este orden:
1. **Un usuario en simulación:**
   * PowerShell: `-Fase CicloDiario -Simulacion $true -SoloUPN "prueba@austranet.com"`
   * Python (`PARAMETERS`): `--fase CicloDiario --simulacion true --solo-upn prueba@austranet.com`
2. **Grupo piloto en simulación:**
   * PowerShell: `-Fase CicloDiario -Simulacion $true -GrupoPilotoId "<ObjectId-GrupoPiloto>"`
   * Python (`PARAMETERS`): `--fase CicloDiario --simulacion true --grupo-piloto-id <ObjectId-GrupoPiloto>`
3. **Universo interno completo (`Member`) en simulación:**
   * PowerShell: `-Fase CicloDiario -Simulacion $true`
   * Python (`PARAMETERS`): `--fase CicloDiario --simulacion true` (validar métricas y recepción del correo consolidado `[SIMULACION]`).
4. **Auditoría MFA:**
   * PowerShell: `-Fase AuditoriaMFA -Simulacion $true`
   * Python (`PARAMETERS`): `--fase AuditoriaMFA --simulacion true` (validar cobertura de los 15 roles administrativos y confirmar estado `enabled` en Conditional Access).
5. **Activación en producción:** configurar los *Schedules* con simulación desactivada (`-Simulacion $false` en PowerShell o `--simulacion false` en Python) tras validación técnica.

---

## Schedules recomendados en Azure Automation

| Schedule | Frecuencia y hora | Parámetros PowerShell / Python (`PARAMETERS`) | Objetivo SGSI |
| :--- | :--- | :--- | :--- |
| `SCH-Diario-Identidades` | Diario · 22:00 hrs | PS: `-Fase CicloDiario -Simulacion $false`<br/>PY: `--fase CicloDiario --simulacion false` | Detecta inactividad real, bloquea automáticamente cuentas nuevas `>= 5` días hábiles sin primer acceso (cierre ventana sin MFA), bloquea inactivos `> 60` días aprobados en SharePoint y envía alertas consolidadas. |
| `SCH-Semanal-Offboarding` | Viernes · 22:30 hrs | PS: `-Fase Offboarding -Simulacion $false`<br/>PY: `--fase Offboarding --simulacion false` | Convierte buzones compartidos (si corresponde) y retira licencias M365 solo con aprobación + respaldo OneDrive confirmado. |
| `SCH-Semanal-Eliminacion` | Domingo · 23:00 hrs | PS: `-Fase Eliminar -Simulacion $false`<br/>PY: `--fase Eliminar --simulacion false` | Elimina cuentas tras retención cumplida (`>= 60` días), aprobación explícita y sin buzón compartido dependiente. |
| `SCH-45Dias-AuditoriaMFA` | Cada 45 días · 08:00 hrs | PS: `-Fase AuditoriaMFA -Simulacion $false`<br/>PY: `--fase AuditoriaMFA --simulacion false` | Verificación periódica `SGSI-PRO-07` de MFA en los 15 roles administrativos y evidencia ISO 27001 Cláusulas 9.1 / 9.2. |

---

## Máquina de estados unificada

* `Activo` → Habilitada con login exitoso `< 30 días` (o cuenta nueva dentro del plazo inicial de 5 días hábiles).
* `Alerta_Preventiva` → Sin login exitoso entre `30` y `60` días (inclusive).
* `Candidato_Bloqueo_5d` → Cuenta nueva creada hace `>= 5` días hábiles sin primer login exitoso ni MFA → transita automáticamente a `Bloqueado_SinPrimerAcceso`.
* `Pendiente_Revision` → Inactiva `> 60 días` (`>= 61` días) sin login exitoso; notifica y espera decisión en SharePoint (`AprobacionBloqueo = Aprobado` o registro de excepción formal).
* `Excepcion_Vigente` / `Excepcion_Vencida` → Control de excepciones aprobadas con fecha de caducidad (meta `SGSI-PRO-07`: `0%` vencidas).
* `Protegida_Privilegiada_Inactiva` / `Protegida_Servicio_Inactiva` → **Nunca bloqueadas automáticamente**; escalamiento SLA `2 días hábiles` (Ciberseguridad) / `10 días hábiles` (TI).
* `Bloqueado_SinPrimerAcceso` / `Bloqueado_Inactividad` → `accountEnabled = false` + sesiones revocadas en Entra ID.
* `Offboarding_Pendiente` → Bloqueada `>= 30 días` con licencias activas o respaldo pendiente (incluye cuentas con buzón compartido pendientes de conversión y retiro de licencia).
* `Offboarding_Completado` → Respaldo verificado y licencias retiradas; esperando cumplimiento de retención.
* `Retencion_Buzon_Compartido` → Estado protegido (no se elimina automáticamente para preservar el buzón compartido).
* `Pendiente_Eliminacion` → Retención cumplida (`>= 60 días`), sin buzón compartido; espera `AprobacionEliminacion = Aprobado`.
* `Eliminado` → Eliminada en Entra ID (*soft-delete* 30 días) y registrada en bitácora.
* `Pendiente_Validacion_Datos` / `Cuenta_Hibrida_ADLocal` → Salvaguardas para telemetría ausente / solo intentos fallidos sin fecha de creación, cuentas pre-abril 2020 o cuentas sincronizadas desde AD local.
