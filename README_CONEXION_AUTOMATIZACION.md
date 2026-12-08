# Conexión al Sistema — Automatización Austranet (PowerShell y Python)

Ambas versiones corren en **Azure Automation Account** y se conectan sin contraseñas ni secretos mediante **System-Assigned Managed Identity** hacia **Microsoft Graph API v1.0** (Entra ID, las 3 listas de SharePoint y envío de correos por el buzón remitente dedicado).

---

## 1. PowerShell (`automatizacion_azure_powershell/RB-Austranet-GobernanzaIdentidades.ps1`)
* **Producción (Azure Automation · PowerShell 7.2):**
  * Módulo requerido: `Microsoft.Graph.Authentication` (y opcional `ExchangeOnlineManagement` para convertir buzones a *Shared*).
  * Conexión automática sin credenciales: `Connect-MgGraph -Identity` (y `Connect-ExchangeOnline -ManagedIdentity -Organization <tenant>`).
  * Configuración: lee `Get-AutomationVariable` (`Austranet_SharePointSiteUrl`, `Austranet_BuzonRemitente`, `Austranet_GrupoExclusionId`, `Austranet_TenantDomain`).
* **Pruebas locales (PC del administrador):**
  * Ejecutar con `-ModoInteractivo $true` → abre login delegado con `Connect-MgGraph -Scopes ...`.

## 2. Python (`automatizacion_azure_python/RB_Austranet_GobernanzaIdentidades.py`)
* **Producción (Azure Automation · Python 3.10):**
  * Sin paquetes externos obligatorios (usa solo librería estándar + `automationassets` nativo de Azure).
  * Conexión automática sin credenciales: solicita el token Bearer de Graph a `IDENTITY_ENDPOINT` usando el header `X-IDENTITY-HEADER` (variables inyectadas por Azure Automation para la Managed Identity) y consulta Graph REST v1.0 por HTTPS (`Authorization: Bearer <token>`).
  * Configuración: lee `automationassets.get_automation_variable(...)` con los mismos nombres de variables.
* **Pruebas locales (PC del administrador):**
  * Ejecutar con `--modo-interactivo true` → usa `AZURE_GRAPH_TOKEN` (variable de entorno) o login interactivo vía `azure-identity`.

## 3. Aprovisionamiento previo (común para ambos)
Ejecutar **una sola vez** `automatizacion_azure_powershell/Setup-AzureAutomation-Austranet.ps1` como administrador para otorgar a la misma **Managed Identity** los permisos mínimos en Graph, el rol `User Administrator`, el permiso `Sites.Selected` en SharePoint y la restricción **Exchange RBAC for Applications** sobre el buzón remitente.
