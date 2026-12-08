# Despliegue en Microsoft Azure Automation — Gobernanza de Identidades Austranet (ISO/IEC 27001:2022)

Esta carpeta contiene la automatización **enfocada exclusivamente en Azure Automation Account (PowerShell 7.2+)** con **Identidad Administrada (Managed Identity)** y **cero contraseñas/secretos en el código**, construida sobre las definiciones de las reuniones con Franco, el diagnóstico real de las 495 cuentas de Entra ID y los documentos `SGSI-POL-04`, `SGSI-PRO-06` y `SGSI-PRO-07`.

## Archivos en esta carpeta

| Archivo | Rol | Frecuencia |
| :--- | :--- | :--- |
| `RB-Austranet-GobernanzaIdentidades.ps1` | **Runbook principal autocontenido** para subir directamente a Azure Automation Account (PowerShell 7.2). | Programado (Schedules) |
| `Setup-AzureAutomation-Austranet.ps1` | **Aprovisionamiento inicial:** otorga permisos de mínimo privilegio a la Managed Identity, restringe `Mail.Send` a un único buzón remitente en Exchange Online (corrige el fallo de correo del prototipo) y crea las 3 listas de SharePoint. | Una sola vez (por TI) |

---

## Por qué está diseñado específicamente para Azure Automation

1. **Un solo archivo autocontenido:** Azure Automation ejecuta Runbooks aislados en sandbox; no depende de scripts locales auxiliares.
2. **Solo 1 módulo Graph (`Microsoft.Graph.Authentication`):** usa llamadas directas REST v1.0 (`Invoke-MgGraphRequest`) con paginación `@odata.nextLink` y reintentos ante HTTP `429/503/504`, evitando el límite de memoria de 400 MB del sandbox de Azure Automation y escalando a miles de usuarios.
3. **Autenticación Zero-Secrets:** en producción usa `Connect-MgGraph -Identity` (System-Assigned Managed Identity). Solo para pruebas locales en el PC de Franco admite `-ModoInteractivo:$true`.
4. **Parámetros `[bool]` y `Automation Variables`:** compatibles nativamente con la interfaz de **Schedules** de Azure Automation, con **`-Simulacion:$true` activado por defecto** como barrera contra cambios accidentales.
5. **Privacidad en logs (NDA / Ley 21.719):** la salida estándar del job enmascara UPNs (`ab***@dominio`), guardando el detalle únicamente en las listas de SharePoint con acceso restringido a TI, SGSI y Auditoría Interna.

---

## Paso a paso de despliegue en Azure Portal

### 1. Configurar la Azure Automation Account
1. Abrir (o crear) la **Automation Account** en el Grupo de Recursos correspondiente.
2. Ir a **Account Settings → Identity → System assigned → Status: On** y copiar el **Object (principal) ID**.
3. Ir a **Shared Resources → Modules → Add a module** (PowerShell Gallery, Runtime **7.2**):
   * **Obligatorio:** `Microsoft.Graph.Authentication`
   * **Opcional (solo si se activa conversión automática a buzón compartido en Offboarding):** `ExchangeOnlineManagement`

### 2. Ejecutar aprovisionamiento IAM + SharePoint + Correo (una sola vez)
Desde PowerShell 7 en el equipo del administrador (Franco):

```powershell
.\Setup-AzureAutomation-Austranet.ps1 `
    -ManagedIdentityObjectId "<OBJECT-ID-MANAGED-IDENTITY>" `
    -SharePointSiteUrl "https://<tenant>.sharepoint.com/sites/Soporte" `
    -BuzonRemitente "automatizacion@austranet.cl" `
    -CorreoResponsableTI "franco@austranet.cl" `
    -UsarSitesSelected:$true `
    -ConfigurarExchangeRbac:$true
```

### 3. Crear Variables en Azure Automation
En **Shared Resources → Variables**, crear como texto plano (no hay secretos):
* `Austranet_SharePointSiteUrl` → URL del sitio SharePoint (ej. `https://<tenant>.sharepoint.com/sites/Soporte`)
* `Austranet_BuzonRemitente` → Buzón dedicado configurado en el paso 2
* `Austranet_GrupoExclusionId` → Object ID del grupo Entra ID de cuentas excluidas (emergencia, servicio, excepciones)
* `Austranet_TenantDomain` → `<tenant>.onmicrosoft.com` (solo si se usa conversión automática en Exchange Online)

### 4. Importar y publicar el Runbook
1. Ir a **Process Automation → Runbooks → Import a runbook**.
2. Seleccionar `RB-Austranet-GobernanzaIdentidades.ps1`, tipo **PowerShell**, runtime **7.2**.
3. Abrir el Runbook y hacer clic en **Publish**.

### 5. Pruebas escalonadas antes de producción (obligatorio)
Ejecutar desde **Start** en Azure Automation en este orden:
1. **Un solo usuario en simulación:** `-Fase CicloDiario -Simulacion $true -SoloUPN "prueba@austranet.cl"`
2. **Grupo piloto en simulación:** `-Fase CicloDiario -Simulacion $true -GrupoPilotoId "<ObjectId-GrupoPiloto>"`
3. **Universo completo interno (`Member`) en simulación:** `-Fase CicloDiario -Simulacion $true` (validar que coincida con los ~65 candidatos a bloqueo y que llegue el correo `[SIMULACION]`).
4. **Auditoría MFA:** `-Fase AuditoriaMFA -Simulacion $true` (validar los 15 roles administrativos y confirmar que la política de Conditional Access esté en `enabled` y no en `enabledForReportingButNotEnforced`).
5. **Activación en producción:** cambiar `-Simulacion $false` en los Schedules tras validar con Franco.

---

## Schedules recomendados en Azure Automation

| Schedule | Frecuencia y hora | Parámetros del Runbook | Objetivo SGSI |
| :--- | :--- | :--- | :--- |
| `SCH-Diario-Identidades` | Diario · 22:00 hrs | `-Fase CicloDiario -Simulacion $false` | Detecta inactivos, **bloquea automáticamente cuentas nuevas >5d sin primer login (cierre ventana sin MFA)**, bloquea inactivos >60d **aprobados** en SharePoint y envía alertas consolidadas. |
| `SCH-Semanal-Offboarding` | Viernes · 22:30 hrs | `-Fase Offboarding -Simulacion $false` | Retira licencias M365 solo con aprobación + respaldo OneDrive confirmado y respetando buzones compartidos. |
| `SCH-Semanal-Eliminacion` | Domingo · 23:00 hrs | `-Fase Eliminar -Simulacion $false` | Elimina cuentas tras retención cumplida, aprobación explícita y sin buzón compartido dependiente. |
| `SCH-45Dias-AuditoriaMFA` | Cada 45 días · 08:00 hrs | `-Fase AuditoriaMFA -Simulacion $false` | Verificación independiente `SGSI-PRO-07` de MFA en los 15 roles administrativos y evidencia ISO 27001 Cláusulas 9.1 / 9.2. |

---

## Máquina de estados unificada (reemplaza la "cuarentena" del prototipo)

* `Activo` → Habilitada con actividad `< 30 días` (o cuenta nueva dentro del plazo inicial de 5 días).
* `Alerta_Preventiva` → Sin actividad entre `30` y `59` días.
* `Candidato_Bloqueo_5d` → Cuenta nueva creada hace `>= 5` días (hábiles/corridos configurables) sin primer login ni MFA → pasa automáticamente a `Bloqueado_SinPrimerAcceso`.
* `Pendiente_Revision` → Inactiva `> 60 días`; notifica y espera decisión en SharePoint (`AprobacionBloqueo = Aprobado` o excepción formal).
* `Excepcion_Vigente` / `Excepcion_Vencida` → Control de excepciones aprobadas con caducidad (meta PRO-07: `0%` vencidas).
* `Protegida_Privilegiada_Inactiva` / `Protegida_Servicio_Inactiva` → **Nunca bloqueadas automáticamente**; alerta SLA 2 días hábiles (Ciberseguridad) / 10 días hábiles (TI).
* `Bloqueado_SinPrimerAcceso` / `Bloqueado_Inactividad` → `accountEnabled = false` + sesiones revocadas.
* `Offboarding_Pendiente` → Bloqueada `>= 30 días` con licencias activas o respaldo pendiente.
* `Offboarding_Completado` → Respaldo verificado y licencias retiradas; esperando retención.
* `Retencion_Buzon_Compartido` → Estado protegido (no se elimina automáticamente para no romper el buzón compartido).
* `Pendiente_Eliminacion` → Retención cumplida (`>= 60 días`), sin buzón compartido; espera `AprobacionEliminacion = Aprobado`.
* `Eliminado` → Eliminada en Entra ID (*soft-delete* 30 días) y cerrada en bitácora.
* `Pendiente_Validacion_Datos` / `Cuenta_Hibrida_ADLocal` → Salvaguardas para cuentas pre-2020 sin telemetría o sincronizadas desde AD local.
