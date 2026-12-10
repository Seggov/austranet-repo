# Gobernanza de Identidades — Austranet SpA (Azure Automation)

Runbooks autocontenidos en **Python 3.10+** y **PowerShell 7.2+** para automatizar el ciclo de vida de cuentas y el control periódico de MFA en Microsoft Entra ID (ISO/IEC 27001:2022 · `SGSI-POL-03`, `SGSI-POL-04`, `SGSI-PRO-06`, `SGSI-PRO-07`), validados offline con `100%` de paridad de estados (`16/16 PASS` en Python y `12/12 PASS` en PowerShell).

## Contenido del repositorio

| Carpeta / Archivo | Descripción |
| :--- | :--- |
| `automatizacion_azure_python/RB_Austranet_GobernanzaIdentidades.py` | **Runbook Python 3.10+** sin dependencias externas (no requiere subir paquetes `.whl`), listo para Azure Automation Account con *Managed Identity*. |
| `automatizacion_azure_powershell/RB-Austranet-GobernanzaIdentidades.ps1` | **Runbook PowerShell 7.2+** equivalente con llamadas REST directas a Microsoft Graph v1.0. |
| `automatizacion_azure_powershell/Setup-AzureAutomation-Austranet.ps1` | **Aprovisionamiento único (Administrador TI):** asigna permisos mínimos de Graph a la *Managed Identity*, configura *Exchange RBAC* acotado al buzón remitente y crea las 3 listas de SharePoint. |
| `automatizacion_azure_powershell/README_DESPLIEGUE_AZURE.md` | **Guía paso a paso de integración y pruebas en Azure Automation** (válida para ambos motores: Python y PowerShell). |
| `data/` | Dataset anonimizado (`495` cuentas: `189` `Member` / `306` `Guest`) para validación reproducible. |
| `pruebas_logs/` | Suites de pruebas offline, mocks HTTP y evidencias de ejecución en Python y PowerShell. |

## Por qué el CSV en `data/` es anónimo y qué cambios se hicieron

- **Por qué se anonimizó:** El archivo real (`data/local_privado/exportUsers_2026-10-28(in).csv`) contiene nombres reales, correos corporativos e IDs del tenant protegidos por NDA, `SGSI-POL-03` y la Ley N.º 21.719. Nunca se sube a GitHub; el archivo en `data/` es su espejo anónimo y produce exactamente la misma distribución de estados (`189` `Member` / `306` `Guest`).
- **Columnas modificadas (4 de 8, en las 495 filas):**
  - `id`: reemplazado por UUID v5 sintético.
  - `displayName`: cambiado por etiquetas genéricas (`Colaborador Interno N`, `Invitado Externo N`, `Admin Corporativo N`, `Cuenta Servicio alerta/soporte N`).
  - `userPrincipalName`: cambiado a dominios ficticios (`austranet-demo.cl` y `austranetdemo.onmicrosoft.com`), conservando solo prefijos técnicos (`admin-`, `svc-`) para mantener activas las reglas de exclusión.
  - `identities`: reescrito con `issuer` y `issuerAssignedId` ficticios.
- **Columnas intactas (4 de 8, sin cambios):** `userType`, `accountEnabled`, `creationType` y `signInActivity` (fechas reales de actividad).

## Pruebas Offline

Las pruebas de robustez se ejecutan de forma local y segura principalmente con **Python** (sin requerir permisos administrativos ni conexión a Azure); PowerShell permanece separado en su propia carpeta. Ver instrucciones breves en cada subcarpeta:

- Python: [pruebas_logs/python/README.md](pruebas_logs/python/README.md) → `python .\pruebas_logs\python\probar_python.py`
- PowerShell: [pruebas_logs/powershell/README.md](pruebas_logs/powershell/README.md) → `powershell -ExecutionPolicy Bypass -File .\pruebas_logs\powershell\probar_powershell.ps1`

## Integración en Azure Automation (Pasos para Administrador TI)

1. **Habilitar System-Assigned Managed Identity** en la Azure Automation Account.
2. **Ejecutar una única vez `Setup-AzureAutomation-Austranet.ps1`** (requiere rol administrativo en Entra ID / Exchange / SharePoint) para otorgar permisos mínimos de Graph, restringir el envío de correo con *Exchange RBAC for Applications* y crear las 3 listas SGSI en SharePoint.
3. **Configurar las Variables** `Austranet_SharePointSiteUrl`, `Austranet_BuzonRemitente` y `Austranet_GrupoExclusionId` en Azure Automation.
4. **Importar el Runbook elegido** (`RB_Austranet_GobernanzaIdentidades.py` en runtime **Python 3.10** o `RB-Austranet-GobernanzaIdentidades.ps1` en runtime **PowerShell 7.2**) y ejecutar las pruebas escalonadas con simulación activa antes de pasar a producción.

Detalle completo de comandos, permisos y *Schedules* en [automatizacion_azure_powershell/README_DESPLIEGUE_AZURE.md](automatizacion_azure_powershell/README_DESPLIEGUE_AZURE.md).
