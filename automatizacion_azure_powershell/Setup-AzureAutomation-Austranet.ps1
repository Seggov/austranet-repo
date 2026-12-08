<#
.SYNOPSIS
    Aprovisionamiento inicial (una sola vez) para la Azure Automation Account de Austranet SpA.

.DESCRIPTION
    Ejecutado una unica vez por el Administrador de TI con permisos elevados para:
      1) Otorgar a la System-Assigned Managed Identity de la Azure Automation Account los
         permisos de aplicacion exactos en Microsoft Graph bajo principio de minimo privilegio.
      2) Asignar el rol de Entra ID 'User Administrator' a la Managed Identity (evita Global Admin).
      3) Configurar RBAC for Applications en Exchange Online para restringir el envio de correo
         EXCLUSIVAMENTE al buzon remitente dedicado (sin otorgar Mail.Send global en Entra ID).
      4) Crear/validar las 3 listas de SharePoint con sus esquemas exactos via Microsoft Graph:
         - SGSI_EstadoIdentidades
         - SGSI_ResponsablesNotificacion (con filas iniciales precargadas)
         - SGSI_BitacoraAuditoria
      5) Imprimir / guiar las Azure Automation Variables a configurar en el portal.

.NOTES
    Requiere modulos locales: Microsoft.Graph.Authentication y (para paso Exchange) ExchangeOnlineManagement.
    NO almacena contraseñas ni secretos; todo se basa en Managed Identity + IAM.
#>

[CmdletBinding()]
param(
    # Object ID (Principal ID) de la System-Assigned Managed Identity de la Azure Automation Account
    [Parameter(Mandatory = $true)]
    [string]$ManagedIdentityObjectId,

    # URL del sitio de SharePoint donde residen las 3 listas SGSI (ej: https://austranet.sharepoint.com/sites/Soporte)
    [Parameter(Mandatory = $true)]
    [string]$SharePointSiteUrl,

    # Buzon remitente dedicado autorizado para enviar alertas (ej: automatizacion@austranet.com)
    [Parameter(Mandatory = $true)]
    [string]$BuzonRemitente,

    # Correo por defecto para precargar en la lista SGSI_ResponsablesNotificacion (ej: soporte@austranet.com)
    [Parameter(Mandatory = $true)]
    [string]$CorreoResponsableTI,

    # Opcional: usar Sites.Selected en lugar de Sites.ReadWrite.All (maximo minimo privilegio)
    [Parameter(Mandatory = $false)]
    [bool]$UsarSitesSelected = $true,

    # Opcional: configurar RBAC for Applications en Exchange Online para acotar Mail.Send
    [Parameter(Mandatory = $false)]
    [bool]$ConfigurarExchangeRbac = $true,

    # Opcional: otorgar permiso Exchange.ManageAsApp + Exchange Recipient Admin para convertir buzones a Shared
    [Parameter(Mandatory = $false)]
    [bool]$HabilitarOffboardingBuzonCompartido = $false
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$GraphAppId = '00000003-0000-0000-c000-000000000000' # AppId universal de Microsoft Graph
$UserAdminRoleTemplateId = 'fe930be7-5e62-47db-91af-98c3a49a38b1' # Rol Entra ID: User Administrator

Write-Host "=== 1) Conectando a Microsoft Graph (sesion administrativa temporal de setup) ===" -ForegroundColor Cyan
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
Connect-MgGraph -Scopes @(
    'Application.Read.All',
    'AppRoleAssignment.ReadWrite.All',
    'RoleManagement.ReadWrite.Directory',
    'Sites.FullControl.All'
) -NoWelcome | Out-Null

# Obtener Service Principal de Microsoft Graph y de la Managed Identity
$graphSp = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '$GraphAppId'" -OutputType Hashtable)['value'][0]
$miSp    = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$ManagedIdentityObjectId" -OutputType Hashtable
Write-Host "Managed Identity encontrada: $($miSp['displayName']) | AppId=$($miSp['appId']) | ObjectId=$($miSp['id'])" -ForegroundColor Green

# ==============================================================================
# 2) ASIGNAR PERMISOS DE APLICACION EN MICROSOFT GRAPH A LA MANAGED IDENTITY
# ==============================================================================
Write-Host "`n=== 2) Asignando permisos de aplicacion Microsoft Graph (minimo privilegio) ===" -ForegroundColor Cyan

$permisosRequeridos = @(
    'AuditLog.Read.All',                 # Leer signInActivity
    'User.ReadWrite.All',                # Leer usuarios, bloquear, revocar sesiones, retirar licencias
    'GroupMember.Read.All',              # Leer grupos de exclusion y piloto
    'RoleManagement.Read.Directory',     # Proteger los 15 roles administrativos
    'Policy.Read.All',                   # Auditar estado de politicas Conditional Access (MFA)
    'UserAuthenticationMethod.Read.All', # Auditar metodos MFA de administradores
    'Reports.Read.All',                  # Leer userRegistrationDetails (MFA)
    $(if ($UsarSitesSelected) { 'Sites.Selected' } else { 'Sites.ReadWrite.All' })
)
# IMPORTANTE (Principio de Minimo Privilegio Microsoft 365):
# Cuando se usa Exchange RBAC for Applications ($ConfigurarExchangeRbac=$true), NO debe asignarse
# Mail.Send a nivel global en Entra ID, ya que el permiso global de Entra ID anula el alcance acotado de RBAC.
if (-not $ConfigurarExchangeRbac) {
    Write-Warning "ConfigurarExchangeRbac=false: asignando Mail.Send global en Entra ID (menor aislamiento; recomendado activar Exchange RBAC)."
    $permisosRequeridos += 'Mail.Send'
}

$asignacionesActuales = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$ManagedIdentityObjectId/appRoleAssignments" -OutputType Hashtable)['value']
$rolesYaAsignados = @($asignacionesActuales | ForEach-Object { [string]$_['appRoleId'] })

foreach ($permiso in $permisosRequeridos) {
    $appRole = $graphSp['appRoles'] | Where-Object { $_['value'] -eq $permiso -and $_['allowedMemberTypes'] -contains 'Application' } | Select-Object -First 1
    if ($null -eq $appRole) {
        Write-Warning "No se encontro AppRole '$permiso' en Microsoft Graph."
        continue
    }
    $roleId = [string]$appRole['id']
    if ($rolesYaAsignados -contains $roleId) {
        Write-Host "  [OK] Ya asignado: $permiso" -ForegroundColor DarkGray
        continue
    }

    $body = @{
        principalId = $ManagedIdentityObjectId
        resourceId  = [string]$graphSp['id']
        appRoleId   = $roleId
    } | ConvertTo-Json
    Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$ManagedIdentityObjectId/appRoleAssignments" -Body $body -ContentType 'application/json' | Out-Null
    Write-Host "  [+] Asignado: $permiso" -ForegroundColor Green
}

# ==============================================================================
# 3) ASIGNAR ROL ENTRA ID 'USER ADMINISTRATOR' A LA MANAGED IDENTITY
# ==============================================================================
Write-Host "`n=== 3) Validando rol Entra ID 'User Administrator' ===" -ForegroundColor Cyan
$asigRolExistente = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '$ManagedIdentityObjectId' and roleDefinitionId eq '$UserAdminRoleTemplateId'" -OutputType Hashtable)['value']
if ($asigRolExistente.Count -gt 0) {
    Write-Host "  [OK] La Managed Identity ya posee el rol User Administrator." -ForegroundColor DarkGray
}
else {
    $bodyRol = @{
        '@odata.type'    = '#microsoft.graph.unifiedRoleAssignment'
        principalId      = $ManagedIdentityObjectId
        roleDefinitionId = $UserAdminRoleTemplateId
        directoryScopeId = '/'
    } | ConvertTo-Json
    Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments" -Body $bodyRol -ContentType 'application/json' | Out-Null
    Write-Host "  [+] Rol 'User Administrator' asignado correctamente." -ForegroundColor Green
}

# ==============================================================================
# 4) CONFIGURAR PERMISO GRANULAR SITES.SELECTED Y CREAR LAS 3 LISTAS SHAREPOINT
# ==============================================================================
Write-Host "`n=== 4) Configurando sitio y las 3 listas de SharePoint ===" -ForegroundColor Cyan
$uriObj = [System.Uri]$SharePointSiteUrl
$siteGraphUri = "https://graph.microsoft.com/v1.0/sites/$($uriObj.Host):$($uriObj.AbsolutePath.TrimEnd('/'))"
$site = Invoke-MgGraphRequest -Method GET -Uri $siteGraphUri -OutputType Hashtable
$siteId = [string]$site['id']
Write-Host "  Sitio resuelto: $($site['displayName']) ($siteId)" -ForegroundColor Green

if ($UsarSitesSelected) {
    try {
        $permisosSitio = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/sites/$siteId/permissions" -OutputType Hashtable)['value']
        $yaTienePermisoSitio = $false
        foreach ($ps in $permisosSitio) {
            if ($ps['grantedToIdentitiesV2']) {
                foreach ($g in $ps['grantedToIdentitiesV2']) {
                    if ($g['application'] -and $g['application']['id'] -eq $miSp['appId']) {
                        $yaTienePermisoSitio = $true
                    }
                }
            }
        }
        if (-not $yaTienePermisoSitio) {
            $bodySitio = @{
                roles = @('write')
                grantedToIdentities = @(
                    @{
                        application = @{
                            id          = [string]$miSp['appId']
                            displayName = [string]$miSp['displayName']
                        }
                    }
                )
            } | ConvertTo-Json -Depth 6
            Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/sites/$siteId/permissions" -Body $bodySitio -ContentType 'application/json' | Out-Null
            Write-Host "  [+] Permiso granular Sites.Selected ('write') concedido solo a este sitio." -ForegroundColor Green
        }
        else {
            Write-Host "  [OK] Permiso granular Sites.Selected ya existia en este sitio." -ForegroundColor DarkGray
        }
    }
    catch {
        Write-Warning "  [!] POST /sites/{siteId}/permissions requiere permiso de APLICACION Sites.FullControl.All (no delegado). Conceder permiso granular mediante PnP.PowerShell (Grant-PnPAzureADAppSitePermission -AppId '$($miSp['appId'])' -DisplayName '$($miSp['displayName'])' -Site '$SharePointSiteUrl' -Permissions Write) o ejecutar con -UsarSitesSelected:`$false."
    }
}

function Ensure-SharePointList {
    param(
        [string]$SiteId,
        [string]$DisplayName,
        [string]$Description,
        [array]$Columns
    )
    $listas = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/sites/$SiteId/lists?`$select=id,displayName" -OutputType Hashtable)['value']
    $existente = $listas | Where-Object { $_['displayName'] -eq $DisplayName } | Select-Object -First 1
    if ($null -ne $existente) {
        Write-Host "  [OK] Lista '$DisplayName' ya existe (Id=$($existente['id']))." -ForegroundColor DarkGray
        return [string]$existente['id']
    }

    $payload = @{
        displayName = $DisplayName
        description = $Description
        columns     = $Columns
        list        = @{ template = 'genericList' }
    } | ConvertTo-Json -Depth 10

    $creada = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/sites/$SiteId/lists" -Body $payload -ContentType 'application/json' -OutputType Hashtable
    Write-Host "  [+] Lista '$DisplayName' creada (Id=$($creada['id']))." -ForegroundColor Green
    return [string]$creada['id']
}

# Definicion Lista 1: SGSI_EstadoIdentidades
$colsEstado = @(
    @{ name = 'ObjectId';                 text = @{} },
    @{ name = 'UPN';                      text = @{} },
    @{ name = 'DisplayName';              text = @{} },
    @{ name = 'UserType';                 text = @{} },
    @{ name = 'TipoCuenta';               text = @{} },
    @{ name = 'AccountEnabledEntra';      text = @{} },
    @{ name = 'RolesAdministrativos';     text = @{ allowMultipleLines = $true } },
    @{ name = 'FechaCreacionEntra';       text = @{} },
    @{ name = 'UltimoLoginRegistrado';    text = @{} },
    @{ name = 'DiasSinActividad';         number = @{ decimalPlaces = 'none' } },
    @{ name = 'DiasBloqueado';            number = @{ decimalPlaces = 'none' } },
    @{ name = 'CantidadLicencias';        number = @{ decimalPlaces = 'none' } },
    @{ name = 'EstadoCicloVida';          text = @{} },
    @{ name = 'MotivoEstado';             text = @{ allowMultipleLines = $true } },
    @{ name = 'FechaDeteccion';           text = @{} },
    @{ name = 'FechaBloqueo';             text = @{} },
    @{ name = 'MotivoBloqueo';            text = @{ allowMultipleLines = $true } },
    @{ name = 'AprobacionBloqueo';        choice = @{ choices = @('Pendiente', 'Aprobado', 'Rechazado'); displayAs = 'dropDownMenu' } },
    @{ name = 'AprobacionOffboarding';    choice = @{ choices = @('Pendiente', 'Aprobado', 'Rechazado'); displayAs = 'dropDownMenu' } },
    @{ name = 'AprobacionEliminacion';    choice = @{ choices = @('Pendiente', 'Aprobado', 'Rechazado'); displayAs = 'dropDownMenu' } },
    @{ name = 'TieneExcepcion';           choice = @{ choices = @('No', 'Si'); displayAs = 'dropDownMenu' } },
    @{ name = 'MotivoExcepcion';          text = @{ allowMultipleLines = $true } },
    @{ name = 'AprobadorExcepcion';       text = @{} },
    @{ name = 'FechaVencimientoExcepcion'; text = @{} },
    @{ name = 'BuzonCompartidoDependiente'; choice = @{ choices = @('No', 'Si'); displayAs = 'dropDownMenu' } },
    @{ name = 'RespaldoOneDriveVerificado'; choice = @{ choices = @('Pendiente', 'Si', 'NoAplica'); displayAs = 'dropDownMenu' } },
    @{ name = 'LicenciasRetiradas';       choice = @{ choices = @('No', 'Si', 'Parcial'); displayAs = 'dropDownMenu' } },
    @{ name = 'FechaUltimaActualizacion'; text = @{} },
    @{ name = 'FechaUltimaNotificacion';  text = @{} },
    @{ name = 'FechaEliminacion';         text = @{} }
)
$idListaEstado = Ensure-SharePointList -SiteId $siteId -DisplayName 'SGSI_EstadoIdentidades' -Description 'Maestro del ciclo de vida de identidades y aprobaciones (ISO 27001)' -Columns $colsEstado

# Definicion Lista 2: SGSI_ResponsablesNotificacion
$colsResp = @(
    @{ name = 'Evento';         text = @{} },
    @{ name = 'CorreosDestino'; text = @{ allowMultipleLines = $true } },
    @{ name = 'Activo';         boolean = @{} },
    @{ name = 'Descripcion';    text = @{ allowMultipleLines = $true } }
)
$idListaResp = Ensure-SharePointList -SiteId $siteId -DisplayName 'SGSI_ResponsablesNotificacion' -Description 'Destinatarios configurables por evento del Runbook SGSI' -Columns $colsResp

# Precargar eventos base si la Lista 2 esta vacia
$itemsResp = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/sites/$siteId/lists/$idListaResp/items?`$top=50" -OutputType Hashtable)['value']
if ($itemsResp.Count -eq 0) {
    $eventosBase = @(
        @{ Evento = 'Default';                Desc = 'Destinatario de respaldo para cualquier evento' },
        @{ Evento = 'SimulacionWhatIf';       Desc = 'Correos generados durante pruebas con Simulacion=$true' },
        @{ Evento = 'BloqueoCuentaNueva5d';   Desc = 'Bloqueos ejecutados (incluye regla 5 dias sin MFA)' },
        @{ Evento = 'Inactivos60d';           Desc = 'Solicitud de aprobacion de bloqueo (>60 dias inactivos)' },
        @{ Evento = 'PrivilegiadasInactivas'; Desc = 'Alerta prioritaria Ciberseguridad (SLA 2 dias habiles)' },
        @{ Evento = 'ServiciosInactivos';     Desc = 'Validacion tecnica cuentas de servicio (SLA 10 dias habiles)' },
        @{ Evento = 'ExcepcionesVencidas';    Desc = 'Alerta SGSI por excepciones vencidas (meta 0%)' },
        @{ Evento = 'Offboarding';            Desc = 'Resumen de offboarding y retiro de licencias' },
        @{ Evento = 'Eliminacion';            Desc = 'Resumen de eliminaciones definitivas autorizadas' },
        @{ Evento = 'AuditoriaMFA';           Desc = 'Reporte periodico MFA de los 15 roles administrativos' },
        @{ Evento = 'ErroresEjecucion';       Desc = 'Alertas tecnicas ante fallos del Runbook' }
    )
    foreach ($eb in $eventosBase) {
        $bodyItem = @{
            fields = @{
                Title          = $eb.Evento
                Evento         = $eb.Evento
                CorreosDestino = $CorreoResponsableTI
                Activo         = $true
                Descripcion    = $eb.Desc
            }
        } | ConvertTo-Json -Depth 5
        Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/sites/$siteId/lists/$idListaResp/items" -Body $bodyItem -ContentType 'application/json' | Out-Null
    }
    Write-Host "  [+] Precargados $($eventosBase.Count) eventos base en SGSI_ResponsablesNotificacion." -ForegroundColor Green
}

# Definicion Lista 3: SGSI_BitacoraAuditoria
$colsBitacora = @(
    @{ name = 'RunId';                  text = @{} },
    @{ name = 'FechaHoraUtc';           text = @{} },
    @{ name = 'Fase';                   text = @{} },
    @{ name = 'ModoEjecucion';          text = @{} },
    @{ name = 'ObjectId';               text = @{} },
    @{ name = 'UPN';                    text = @{} },
    @{ name = 'EstadoAnterior';         text = @{} },
    @{ name = 'EstadoNuevo';            text = @{} },
    @{ name = 'AccionEjecutada';        text = @{} },
    @{ name = 'CriterioSGSI';           text = @{} },
    @{ name = 'Aprobador';              text = @{} },
    @{ name = 'Resultado';              text = @{} },
    @{ name = 'VerificacionPostAccion'; text = @{ allowMultipleLines = $true } },
    @{ name = 'Detalle';                text = @{ allowMultipleLines = $true } }
)
$idListaBitacora = Ensure-SharePointList -SiteId $siteId -DisplayName 'SGSI_BitacoraAuditoria' -Description 'Evidencia inmutable de ejecuciones para auditoria ISO 27001' -Columns $colsBitacora

# ==============================================================================
# 5) EXCHANGE ONLINE: RBAC FOR APPLICATIONS (CORRIGE FALLO DE ENVIO DE CORREO)
# ==============================================================================
if ($ConfigurarExchangeRbac) {
    Write-Host "`n=== 5) Configurando Exchange Online RBAC for Applications (acota Mail.Send a 1 buzon) ===" -ForegroundColor Cyan
    Import-Module ExchangeOnlineManagement -ErrorAction Stop
    Connect-ExchangeOnline -ShowBanner:$false | Out-Null

    $scopeName = 'Austranet-Scope-BuzonAutomatizacion'
    $spName    = "SP-Automation-Austranet"
    $assignName = 'Austranet-RBAC-MailSend-SoloRemitente'

    if (-not (Get-ServicePrincipal -Identity $ManagedIdentityObjectId -ErrorAction SilentlyContinue)) {
        New-ServicePrincipal -AppId ([string]$miSp['appId']) -ObjectId $ManagedIdentityObjectId -DisplayName $spName | Out-Null
        Write-Host "  [+] Service Principal registrado en Exchange Online." -ForegroundColor Green
    }

    if (-not (Get-ManagementScope -Identity $scopeName -ErrorAction SilentlyContinue)) {
        New-ManagementScope -Name $scopeName -RecipientRestrictionFilter "PrimarySmtpAddress -eq '$BuzonRemitente'" | Out-Null
        Write-Host "  [+] ManagementScope creado solo para el buzon '$BuzonRemitente'." -ForegroundColor Green
    }

    if (-not (Get-ManagementRoleAssignment -Identity $assignName -ErrorAction SilentlyContinue)) {
        New-ManagementRoleAssignment -Name $assignName -Role 'Application Mail.Send' -App $ManagedIdentityObjectId -CustomResourceScope $scopeName | Out-Null
        Write-Host "  [+] Rol 'Application Mail.Send' restringido exclusivamente al buzon '$BuzonRemitente'." -ForegroundColor Green
    }
    Write-Host "  [i] Validar autorizacion efectiva con: Test-ServicePrincipalAuthorization -Identity '$ManagedIdentityObjectId' -Resource '$BuzonRemitente'" -ForegroundColor DarkGray

    if ($HabilitarOffboardingBuzonCompartido) {
        Write-Host "  [i] Para convertir buzones a Shared via Managed Identity, asignar tambien Exchange.ManageAsApp y rol Exchange Recipient Administrator." -ForegroundColor Yellow
    }

    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
}

Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null

Write-Host "`n=== SETUP COMPLETADO ===" -ForegroundColor Green
Write-Host "Crea estas Variables en tu Azure Automation Account (Shared Resources -> Variables):" -ForegroundColor Cyan
Write-Host "  Austranet_SharePointSiteUrl = $SharePointSiteUrl"
Write-Host "  Austranet_BuzonRemitente    = $BuzonRemitente"
Write-Host "  Austranet_GrupoExclusionId  = <ObjectId-del-Grupo-Exclusiones-SGSI>"
Write-Host "  Austranet_TenantDomain      = <tu-tenant>.onmicrosoft.com"
