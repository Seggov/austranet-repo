<#
.SYNOPSIS
    Runbook de Azure Automation (PowerShell 7.2+) para Gobernanza del Ciclo de Vida
    de Identidades y Control MFA en Microsoft Entra ID — Austranet SpA (ISO/IEC 27001:2022).

.DESCRIPTION
    Runbook autocontenido disenado especificamente para ejecutarse de forma desatendida
    en Azure Automation Account usando System-Assigned Managed Identity (cero secretos
    ni contraseñas en codigo).

    Implementa el flujo formalizado del SGSI (SGSI-POL-04, SGSI-PRO-06, SGSI-PRO-07,
    SGSI-POL-03 y Leyes 21.663 / 21.719) sobre Microsoft Graph API v1.0 y 3 listas de
    SharePoint:
      1) SGSI_EstadoIdentidades         -> Maestro de estado y aprobaciones humanas
      2) SGSI_ResponsablesNotificacion  -> Destinatarios configurables por evento
      3) SGSI_BitacoraAuditoria         -> Evidencia inmutable (ISO 27001 A.8.15 / 9.1 / 9.2)

    Por que usa Invoke-MgGraphRequest con un unico modulo (Microsoft.Graph.Authentication):
    En Azure Automation existe limite de memoria del sandbox (400 MB) y carga lenta de
    multiples submodulos. Usar solo Microsoft.Graph.Authentication minimiza dependencias,
    acelera el arranque y evita conflictos de versiones.

.NOTES
    Runtime objetivo : Azure Automation PowerShell 7.2 / 7.4
    Modulo requerido : Microsoft.Graph.Authentication
    Modulo opcional  : ExchangeOnlineManagement (solo si -ConvertirBuzonCompartidoEnOffboarding:$true)
    Controles ISO    : A.5.15, A.5.16, A.5.17, A.5.18, A.8.2, A.8.3, A.8.5, A.8.15; Clausulas 9.1 y 9.2
    Seguridad        : Simulacion ($true) activada por defecto para prevenir cambios accidentales.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('CicloDiario', 'Detectar', 'Bloquear', 'Notificar', 'Offboarding', 'Eliminar', 'AuditoriaMFA')]
    [string]$Fase = 'CicloDiario',

    # En Azure Automation se usa [bool] en lugar de [switch] para compatibilidad directa con Schedules
    [Parameter(Mandatory = $false)]
    [bool]$Simulacion = $true,

    # Produccion en Azure = $false (Managed Identity). Pruebas locales de TI = $true (login delegado)
    [Parameter(Mandatory = $false)]
    [bool]$ModoInteractivo = $false,

    # En modo Simulacion no escribe en Lista 3 (Bitacora) salvo activacion explicita
    [Parameter(Mandatory = $false)]
    [bool]$RegistrarBitacoraEnSimulacion = $false,

    # Filtros de prueba acotada
    [Parameter(Mandatory = $false)]
    [string]$SoloUPN = '',

    [Parameter(Mandatory = $false)]
    [string]$GrupoPilotoId = '',

    # Configuracion de infraestructura (si se deja vacio, lee Azure Automation Variables)
    [Parameter(Mandatory = $false)]
    [string]$SharePointSiteUrl = '',

    [Parameter(Mandatory = $false)]
    [string]$BuzonRemitente = '',

    [Parameter(Mandatory = $false)]
    [string]$GrupoExclusionId = '',

    [Parameter(Mandatory = $false)]
    [string]$TenantDomain = '',

    # Nombres de las 3 listas de SharePoint
    [Parameter(Mandatory = $false)]
    [string]$ListaEstadoNombre = 'SGSI_EstadoIdentidades',

    [Parameter(Mandatory = $false)]
    [string]$ListaResponsablesNombre = 'SGSI_ResponsablesNotificacion',

    [Parameter(Mandatory = $false)]
    [string]$ListaBitacoraNombre = 'SGSI_BitacoraAuditoria',

    # Umbrales normativos parametrizables (SGSI-PRO-06 y SGSI-PRO-07)
    [Parameter(Mandatory = $false)]
    [int]$DiasCuentaNuevaSinLogin = 5,

    [Parameter(Mandatory = $false)]
    [bool]$UsarDiasHabilesCuentaNueva = $true,

    [Parameter(Mandatory = $false)]
    [int]$DiasAlertaPreventiva = 30,

    [Parameter(Mandatory = $false)]
    [int]$DiasInactividadBloqueo = 60,

    [Parameter(Mandatory = $false)]
    [int]$DiasBloqueoParaOffboarding = 30,

    [Parameter(Mandatory = $false)]
    [int]$DiasBloqueoParaEliminacion = 60,

    [Parameter(Mandatory = $false)]
    [int]$DiasReenvioNotificacion = 7,

    # Gobierno semiautomatizado: cuentas nuevas (>5d sin MFA) se bloquean automatico;
    # cuentas inactivas (>60d) requieren aprobacion explicita en SharePoint por defecto.
    [Parameter(Mandatory = $false)]
    [bool]$BloquearInactivosSoloConAprobacion = $true,

    # Circuit Breaker anti-bloqueo masivo: si en produccion se supera este tope, aborta bloqueos y alerta a TI
    [Parameter(Mandatory = $false)]
    [int]$MaxBloqueosPorCorrida = 25,

    # Activar solo cuando ExchangeOnlineManagement + Managed Identity esten configurados
    [Parameter(Mandatory = $false)]
    [bool]$ConvertirBuzonCompartidoEnOffboarding = $false,

    # Fase 1 = solo Member internos ($false). Fase 2 = habilitar invitados externos Guest ($true)
    [Parameter(Mandatory = $false)]
    [bool]$IncluirInvitadosFase2 = $false,

    [Parameter(Mandatory = $false)]
    [int]$DiasInactividadInvitados = 90,

    # Prefijos / palabras clave de cuentas tecnicas o de servicio que NUNCA se bloquean automaticamente
    [Parameter(Mandatory = $false)]
    [string[]]$PrefijosExclusion = @(
        'adm-', 'admin', 'svc-', 'service', 'breakglass', 'emergencia',
        'soporte', 'support', 'alerta', 'backup', 'sync', 'synch'
    )
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# CONSTANTES DE GOBERNANZA (15 ROLES ADMINISTRATIVOS ACORDADOS + FECHA TELEMETRIA)
# ==============================================================================
$script:RolesAdministrativosProtegidos = @(
    'Authentication Administrator',
    'Authentication Policy Administrator',
    'Billing Administrator',
    'Conditional Access Administrator',
    'Exchange Administrator',
    'Exchange Recipient Administrator',
    'External ID User Flow Administrator',
    'External ID User Flow Attribute Administrator',
    'Global Administrator',
    'Helpdesk Administrator',
    'Privileged Authentication Administrator',
    'Security Administrator',
    'Service Support Administrator',
    'SharePoint Administrator',
    'User Administrator'
)

# Entra ID registra signInActivity desde abril 2020 y lastSuccessfulSignInDateTime desde diciembre 2023
$script:FechaInicioTelemetriaEntra = [datetime]::new(2020, 4, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
$script:FechaInicioLastSuccessful  = [datetime]::new(2023, 12, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
$script:FechaEjecucionUtc = [datetime]::UtcNow
$script:FechaEjecucionIso = $script:FechaEjecucionUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
$script:RunId = "RUN-$($script:FechaEjecucionUtc.ToString('yyyyMMdd-HHmmss'))"
$script:EsAzureAutomation = [bool](Get-Command -Name 'Get-AutomationVariable' -ErrorAction SilentlyContinue)

# Contenedores en memoria para correos consolidados y resumen ejecutivo
$script:EventosNotificacion = @{
    Inactivos60d           = [System.Collections.Generic.List[hashtable]]::new()
    PrivilegiadasInactivas = [System.Collections.Generic.List[hashtable]]::new()
    ServiciosInactivos     = [System.Collections.Generic.List[hashtable]]::new()
    ExcepcionesVencidas    = [System.Collections.Generic.List[hashtable]]::new()
    BloqueosEjecutados     = [System.Collections.Generic.List[hashtable]]::new()
    OffboardingEjecutado   = [System.Collections.Generic.List[hashtable]]::new()
    EliminacionEjecutada   = [System.Collections.Generic.List[hashtable]]::new()
    AuditoriaMFA           = [System.Collections.Generic.List[hashtable]]::new()
    ErroresEjecucion       = [System.Collections.Generic.List[hashtable]]::new()
}

$script:Metricas = [ordered]@{
    RunId                       = $script:RunId
    Fase                        = $Fase
    Modo                        = if ($Simulacion) { 'SIMULACION' } else { 'PRODUCCION' }
    Entorno                     = if ($script:EsAzureAutomation) { 'AzureAutomation' } else { 'Local' }
    TotalEvaluados              = 0
    ActivosConformes            = 0
    AlertaPreventiva            = 0
    CandidatosBloqueo5d         = 0
    PendientesRevision60d       = 0
    ExcepcionesVigentes         = 0
    ExcepcionesVencidas         = 0
    ProtegidasEspeciales        = 0
    BloqueosAplicados           = 0
    OffboardingAplicados        = 0
    LicenciasRecuperadas        = 0
    EliminacionesAplicadas      = 0
    CorreosEnviados             = 0
    Errores                     = 0
}

# ==============================================================================
# UTILIDADES DE LOGGING, PRIVACIDAD (LEY 21.719 / NDA) Y VARIABLES DE AZURE
# ==============================================================================
function Write-RunbookLog {
    param(
        [Parameter(Mandatory = $true)][string]$Mensaje,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK')][string]$Nivel = 'INFO'
    )
    $ts = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ssZ')
    $linea = "[$ts][$($script:RunId)][$Nivel] $Mensaje"
    switch ($Nivel) {
        'WARN'  { Write-Warning $linea }
        'ERROR' { Write-Error -Message $linea -ErrorAction Continue }
        default { Write-Output $linea }
    }
}

function Get-MaskedUpn {
    <# Enmascara UPN en logs de consola Azure Automation para proteger PII (NDA / Ley 21.719). #>
    param([string]$Upn)
    if ([string]::IsNullOrWhiteSpace($Upn)) { return '<vacio>' }
    $partes = $Upn.Split('@')
    if ($partes.Count -ne 2) { return '***' }
    $local = $partes[0]
    $vis = if ($local.Length -le 2) { $local.Substring(0, 1) } else { $local.Substring(0, 2) }
    return "${vis}***@$($partes[1])"
}

function Get-ConfigValue {
    <# Prioridad: 1) Parametro del Runbook -> 2) Azure Automation Variable -> 3) Valor por defecto #>
    param(
        [string]$ParamValue,
        [string]$AutomationVarName,
        [string]$DefaultValue = ''
    )
    if (-not [string]::IsNullOrWhiteSpace($ParamValue)) {
        return $ParamValue.Trim()
    }
    if ($script:EsAzureAutomation -and -not [string]::IsNullOrWhiteSpace($AutomationVarName)) {
        try {
            $val = Get-AutomationVariable -Name $AutomationVarName -ErrorAction Stop
            if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                return ([string]$val).Trim()
            }
        }
        catch {
            Write-RunbookLog "Automation Variable '$AutomationVarName' no definida; usando valor por defecto." 'WARN'
        }
    }
    return $DefaultValue
}

function Get-DiasHabilesTranscurridos {
    <# Cuenta dias habiles (lunes a viernes) entre una fecha UTC inicial y una fecha UTC final. #>
    param(
        [Parameter(Mandatory = $true)][datetime]$InicioUtc,
        [Parameter(Mandatory = $true)][datetime]$FinUtc
    )
    if ($FinUtc -le $InicioUtc) { return 0 }
    $actual = $InicioUtc.Date.AddDays(1)
    $limite = $FinUtc.Date
    $habiles = 0
    while ($actual -le $limite) {
        if ($actual.DayOfWeek -ne [DayOfWeek]::Saturday -and $actual.DayOfWeek -ne [DayOfWeek]::Sunday) {
            $habiles++
        }
        $actual = $actual.AddDays(1)
    }
    return $habiles
}

function ConvertTo-SafeDateUtc {
    param([object]$Valor)
    if ($null -eq $Valor -or [string]::IsNullOrWhiteSpace([string]$Valor)) { return $null }
    try {
        return ([datetimeoffset]::Parse([string]$Valor, [System.Globalization.CultureInfo]::InvariantCulture)).UtcDateTime
    }
    catch {
        return $null
    }
}

# ==============================================================================
# AUTENTICACION EN MICROSOFT GRAPH Y WRAPPER RESILIENTE (PAGINACION + REINTENTOS)
# ==============================================================================
function Connect-GraphParaRunbook {
    if (-not (Get-Module -ListAvailable -Name 'Microsoft.Graph.Authentication')) {
        throw "Falta el modulo 'Microsoft.Graph.Authentication' en la Azure Automation Account."
    }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

    if ($ModoInteractivo) {
        Write-RunbookLog "Conectando a Microsoft Graph en modo INTERACTIVO (solo pruebas locales)..." 'WARN'
        $scopes = @(
            'User.ReadWrite.All',
            'AuditLog.Read.All',
            'GroupMember.Read.All',
            'RoleManagement.Read.Directory',
            'Sites.ReadWrite.All',
            'Mail.Send',
            'Policy.Read.All',
            'UserAuthenticationMethod.Read.All',
            'Reports.Read.All'
        )
        Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
    }
    else {
        Write-RunbookLog "Conectando a Microsoft Graph con System-Assigned Managed Identity (sin secretos)..." 'INFO'
        Connect-MgGraph -Identity -NoWelcome | Out-Null
    }

    $ctx = Get-MgContext
    if ($null -eq $ctx) {
        throw "No se pudo establecer sesion con Microsoft Graph."
    }
    Write-RunbookLog "Conexion Graph activa. TenantId=$($ctx.TenantId) | AuthType=$($ctx.AuthType)" 'OK'
}

function Invoke-GraphSafe {
    <# Ejecuta llamadas REST a Microsoft Graph v1.0 con reintentos ante throttling (429/503/504). #>
    param(
        [Parameter(Mandatory = $true)][ValidateSet('GET', 'POST', 'PATCH', 'DELETE')][string]$Method,
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $false)][object]$Body = $null,
        [Parameter(Mandatory = $false)][hashtable]$Headers = @{},
        [int]$MaxReintentos = 5
    )

    $intento = 0
    while ($true) {
        $intento++
        try {
            $reqParams = @{
                Method      = $Method
                Uri         = $Uri
                OutputType  = 'Hashtable'
                ErrorAction = 'Stop'
            }
            if ($Headers.Count -gt 0) {
                $reqParams['Headers'] = $Headers
            }
            if ($null -ne $Body) {
                $reqParams['Body'] = ($Body | ConvertTo-Json -Depth 12 -Compress)
                $reqParams['ContentType'] = 'application/json; charset=utf-8'
            }
            return Invoke-MgGraphRequest @reqParams
        }
        catch {
            $statusCode = $null
            $retryAfter = $null
            if ($_.Exception.PSObject.Properties['ResponseStatusCode']) {
                $statusCode = [int]$_.Exception.ResponseStatusCode
            }
            elseif ($_.Exception.Message -match '\b(429|500|502|503|504)\b') {
                $statusCode = [int]$Matches[1]
            }
            if ($_.Exception.PSObject.Properties['Response'] -and $null -ne $_.Exception.Response) {
                try {
                    $raHeader = $_.Exception.Response.Headers['Retry-After']
                    if ($raHeader -and ([string]$raHeader) -match '^\d+$') {
                        $retryAfter = [int]$raHeader
                    }
                }
                catch {}
            }
            if ($null -eq $retryAfter -and $_.Exception.Message -match 'Retry-After[:=\s]+(\d+)') {
                $retryAfter = [int]$Matches[1]
            }

            $esTransitorio = $statusCode -in @(429, 500, 502, 503, 504)
            if ($esTransitorio -and $intento -le $MaxReintentos) {
                $esperaSeg = if ($retryAfter) { [math]::Min(60, [int]$retryAfter) } else { [math]::Min(60, [int][math]::Pow(2, $intento)) }
                Write-RunbookLog "Graph HTTP $statusCode en $Method $Uri. Reintento $intento/$MaxReintentos en ${esperaSeg}s..." 'WARN'
                Start-Sleep -Seconds $esperaSeg
                continue
            }
            throw
        }
    }
}

function Get-GraphAllPages {
    <# Recorre automaticamente @odata.nextLink para escalar a miles de usuarios o items. #>
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [hashtable]$Headers = @{}
    )
    $resultados = [System.Collections.Generic.List[hashtable]]::new()
    $siguiente = $Uri
    while (-not [string]::IsNullOrWhiteSpace($siguiente)) {
        $resp = Invoke-GraphSafe -Method 'GET' -Uri $siguiente -Headers $Headers
        if ($resp -and $resp.ContainsKey('value') -and $null -ne $resp['value']) {
            foreach ($elem in $resp['value']) {
                $resultados.Add($elem)
            }
        }
        $siguiente = if ($resp -and $resp.ContainsKey('@odata.nextLink')) { [string]$resp['@odata.nextLink'] } else { '' }
    }
    return $resultados
}

# ==============================================================================
# INTEGRACION SHAREPOINT (3 LISTAS VIA MICROSOFT GRAPH — MISMA MANAGED IDENTITY)
# ==============================================================================
function Initialize-SharePointContext {
    param([Parameter(Mandatory = $true)][string]$SiteUrl)

    $uriObj = [System.Uri]$SiteUrl
    $hostname = $uriObj.Host
    $path = $uriObj.AbsolutePath.TrimEnd('/')
    $siteGraphUri = if ([string]::IsNullOrWhiteSpace($path)) {
        "https://graph.microsoft.com/v1.0/sites/$hostname"
    }
    else {
        "https://graph.microsoft.com/v1.0/sites/${hostname}:${path}"
    }

    $site = Invoke-GraphSafe -Method 'GET' -Uri $siteGraphUri
    $siteId = [string]$site['id']

    $listas = Get-GraphAllPages -Uri "https://graph.microsoft.com/v1.0/sites/$siteId/lists?`$select=id,displayName,name"
    $mapaListas = @{}
    foreach ($l in $listas) {
        $mapaListas[[string]$l['displayName']] = [string]$l['id']
        if ($l.ContainsKey('name') -and $l['name']) {
            $mapaListas[[string]$l['name']] = [string]$l['id']
        }
    }

    foreach ($requerida in @($ListaEstadoNombre, $ListaResponsablesNombre, $ListaBitacoraNombre)) {
        if (-not $mapaListas.ContainsKey($requerida)) {
            throw "No se encontro la lista '$requerida' en SharePoint ($SiteUrl). Ejecuta primero Setup-AzureAutomation-Austranet.ps1."
        }
    }

    Write-RunbookLog "SharePoint conectado. SiteId resuelto y 3 listas SGSI validadas." 'OK'
    return @{
        SiteId               = $siteId
        ListaEstadoId        = $mapaListas[$ListaEstadoNombre]
        ListaResponsablesId  = $mapaListas[$ListaResponsablesNombre]
        ListaBitacoraId      = $mapaListas[$ListaBitacoraNombre]
    }
}

function Get-SharePointItemsByListId {
    param(
        [Parameter(Mandatory = $true)][string]$SiteId,
        [Parameter(Mandatory = $true)][string]$ListId
    )
    $uri = "https://graph.microsoft.com/v1.0/sites/$SiteId/lists/$ListId/items?`$expand=fields&`$top=999"
    return Get-GraphAllPages -Uri $uri
}

function Save-EstadoUsuarioSharePoint {
    <# Crea o actualiza (upsert idempotente por ObjectId) un registro en Lista 1. #>
    param(
        [Parameter(Mandatory = $true)][hashtable]$SpCtx,
        [Parameter(Mandatory = $true)][hashtable]$Campos,
        [string]$ExistingItemId = ''
    )

    if ($Simulacion) {
        return
    }

    if ([string]::IsNullOrWhiteSpace($ExistingItemId)) {
        $uri = "https://graph.microsoft.com/v1.0/sites/$($SpCtx.SiteId)/lists/$($SpCtx.ListaEstadoId)/items"
        $creado = Invoke-GraphSafe -Method 'POST' -Uri $uri -Body @{ fields = $Campos }
        return [string]$creado['id']
    }
    else {
        $uri = "https://graph.microsoft.com/v1.0/sites/$($SpCtx.SiteId)/lists/$($SpCtx.ListaEstadoId)/items/$ExistingItemId/fields"
        Invoke-GraphSafe -Method 'PATCH' -Uri $uri -Body $Campos | Out-Null
        return $ExistingItemId
    }
}

function Add-BitacoraAuditoria {
    <# Inserta evidencia inmutable (append-only) en Lista 3 (ISO 27001 A.8.15 / Cl. 9.1 / 9.2). #>
    param(
        [Parameter(Mandatory = $true)][hashtable]$SpCtx,
        [Parameter(Mandatory = $true)][string]$ObjectId,
        [Parameter(Mandatory = $true)][string]$UPN,
        [Parameter(Mandatory = $true)][string]$EstadoAnterior,
        [Parameter(Mandatory = $true)][string]$EstadoNuevo,
        [Parameter(Mandatory = $true)][string]$AccionEjecutada,
        [Parameter(Mandatory = $true)][string]$CriterioSGSI,
        [Parameter(Mandatory = $true)][string]$Resultado,
        [string]$Aprobador = 'Automatizacion_SGSI',
        [string]$VerificacionPostAccion = 'N/A',
        [string]$Detalle = ''
    )

    $registro = @{
        Title                  = "$($script:RunId) | $AccionEjecutada"
        RunId                  = $script:RunId
        FechaHoraUtc           = $script:FechaEjecucionIso
        Fase                   = $Fase
        ModoEjecucion          = if ($Simulacion) { 'Simulacion' } else { 'Produccion' }
        ObjectId               = $ObjectId
        UPN                    = $UPN
        EstadoAnterior         = $EstadoAnterior
        EstadoNuevo            = $EstadoNuevo
        AccionEjecutada        = $AccionEjecutada
        CriterioSGSI           = $CriterioSGSI
        Aprobador              = $Aprobador
        Resultado              = $Resultado
        VerificacionPostAccion = $VerificacionPostAccion
        Detalle                = if ($Detalle.Length -gt 2000) { $Detalle.Substring(0, 2000) } else { $Detalle }
    }

    if ($Simulacion -and -not $RegistrarBitacoraEnSimulacion) {
        Write-RunbookLog "[SIMULACION][BITACORA] $AccionEjecutada | $(Get-MaskedUpn $UPN) | $EstadoAnterior -> $EstadoNuevo ($Resultado)" 'INFO'
        return
    }

    try {
        $uri = "https://graph.microsoft.com/v1.0/sites/$($SpCtx.SiteId)/lists/$($SpCtx.ListaBitacoraId)/items"
        Invoke-GraphSafe -Method 'POST' -Uri $uri -Body @{ fields = $registro } | Out-Null
    }
    catch {
        Write-RunbookLog "No se pudo escribir en Lista 3 (Bitacora) para $(Get-MaskedUpn $UPN): $($_.Exception.Message)" 'ERROR'
    }
}

function Get-MapaResponsables {
    param([Parameter(Mandatory = $true)][hashtable]$SpCtx)

    $items = Get-SharePointItemsByListId -SiteId $SpCtx.SiteId -ListId $SpCtx.ListaResponsablesId
    $mapa = @{}
    foreach ($it in $items) {
        $f = $it['fields']
        $evento = [string]$f['Evento']
        $activo = $true
        if ($f.ContainsKey('Activo') -and $null -ne $f['Activo']) {
            $activo = [bool]$f['Activo']
        }
        $correosRaw = [string]$f['CorreosDestino']
        if ($activo -and -not [string]::IsNullOrWhiteSpace($evento) -and -not [string]::IsNullOrWhiteSpace($correosRaw)) {
            $destinatarios = @(
                $correosRaw -split '[,;]' |
                ForEach-Object { $_.Trim() } |
                Where-Object { $_ -match '^[^@\s]+@[^@\s]+\.[^@\s]+$' } |
                Select-Object -Unique
            )
            if ($destinatarios.Count -gt 0) {
                $mapa[$evento.Trim()] = $destinatarios
            }
        }
    }
    return $mapa
}

# ==============================================================================
# CARGA DE INVENTARIO ENTRA ID, ROLES PRIVILEGIADOS Y GRUPOS DE EXCLUSION/PILOTO
# ==============================================================================
function Get-MiembrosGrupoTransitivo {
    param([string]$GroupId)
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ([string]::IsNullOrWhiteSpace($GroupId)) { return $set }

    $miembros = Get-GraphAllPages -Uri "https://graph.microsoft.com/v1.0/groups/$GroupId/transitiveMembers?`$select=id"
    foreach ($m in $miembros) {
        if ($m.ContainsKey('id') -and $m['id']) {
            [void]$set.Add([string]$m['id'])
        }
    }
    return $set
}

function Get-MapaRolesAdministrativos {
    <# Obtiene asignaciones activas de los 15 roles administrativos protegidos. #>
    $mapaPorUsuario = @{}
    $rolesDetalle = [System.Collections.Generic.List[hashtable]]::new()

    $roles = Get-GraphAllPages -Uri "https://graph.microsoft.com/v1.0/directoryRoles?`$expand=members(`$select=id,userPrincipalName,displayName,accountEnabled)"
    foreach ($rol in $roles) {
        $nombreRol = [string]$rol['displayName']
        if ($script:RolesAdministrativosProtegidos -notcontains $nombreRol) {
            continue
        }
        $miembros = if ($rol.ContainsKey('members') -and $null -ne $rol['members']) { $rol['members'] } else { @() }
        $rolesDetalle.Add(@{
            RoleId         = [string]$rol['id']
            RoleTemplateId = [string]$rol['roleTemplateId']
            RoleName       = $nombreRol
            Members        = $miembros
        })
        foreach ($m in $miembros) {
            $uid = [string]$m['id']
            if ([string]::IsNullOrWhiteSpace($uid)) { continue }
            if (-not $mapaPorUsuario.ContainsKey($uid)) {
                $mapaPorUsuario[$uid] = [System.Collections.Generic.List[string]]::new()
            }
            if (-not $mapaPorUsuario[$uid].Contains($nombreRol)) {
                $mapaPorUsuario[$uid].Add($nombreRol)
            }
        }
    }
    Write-RunbookLog "Roles administrativos protegidos cargados: $($rolesDetalle.Count) roles activos, $($mapaPorUsuario.Count) identidades con privilegios." 'INFO'
    return @{
        PorUsuario = $mapaPorUsuario
        Detalle    = $rolesDetalle
    }
}

function Get-UsuariosEntraAlcance {
    param(
        [string]$TargetUpn,
        [System.Collections.Generic.HashSet[string]]$PilotoSet
    )
    $select = 'id,displayName,userPrincipalName,mail,userType,accountEnabled,createdDateTime,signInActivity,assignedLicenses,onPremisesSyncEnabled'

    if (-not [string]::IsNullOrWhiteSpace($TargetUpn)) {
        $upnEsc = [uri]::EscapeDataString($TargetUpn.Trim())
        Write-RunbookLog "Modo prueba acotada: consultando solo UPN $(Get-MaskedUpn $TargetUpn)." 'WARN'
        $u = Invoke-GraphSafe -Method 'GET' -Uri "https://graph.microsoft.com/v1.0/users/${upnEsc}?`$select=$select"
        return @($u)
    }

    $filtro = if ($IncluirInvitadosFase2) { '' } else { "&`$filter=userType%20eq%20'Member'" }
    $uri = "https://graph.microsoft.com/v1.0/users?`$select=$select&`$top=999$filtro"
    $todos = Get-GraphAllPages -Uri $uri

    if ($null -ne $PilotoSet -and $PilotoSet.Count -gt 0) {
        $filtrados = @($todos | Where-Object { $PilotoSet.Contains([string]$_['id']) })
        Write-RunbookLog "Grupo piloto activo: reducidos de $($todos.Count) a $($filtrados.Count) usuarios." 'WARN'
        return $filtrados
    }
    return $todos
}

# ==============================================================================
# LOGICA DE CLASIFICACION Y MAQUINA DE ESTADOS SGSI (SIN AMBIGUEDADES)
# ==============================================================================
function Get-ActividadUsuario {
    <#
      Evalua signInActivity siguiendo guia oficial de Microsoft Learn:
        - Prioriza lastSuccessfulSignInDateTime (cubre logins exitosos interactivos y no interactivos;
          ignora intentos fallidos / ataques de fuerza bruta en lastSignInDateTime).
        - Para cuentas historicas anteriores a dic-2023 (sin backfill de lastSuccessfulSignInDateTime),
          usa el ultimo registro previo a dic-2023.
        - Si solo existen intentos posteriores a dic-2023 sin ningun login exitoso, marca SoloIntentosFallidos.
    #>
    param([hashtable]$Usuario)

    $s = if ($Usuario.ContainsKey('signInActivity') -and $null -ne $Usuario['signInActivity']) { $Usuario['signInActivity'] } else { @{} }
    $dtExitoso     = ConvertTo-SafeDateUtc ($s['lastSuccessfulSignInDateTime'])
    $dtInteractivo = ConvertTo-SafeDateUtc ($s['lastSignInDateTime'])
    $dtNoInteract  = ConvertTo-SafeDateUtc ($s['lastNonInteractiveSignInDateTime'])

    $intentos = @($dtInteractivo, $dtNoInteract | Where-Object { $null -ne $_ })
    $ultimoIntento = if ($intentos.Count -gt 0) { ($intentos | Sort-Object -Descending | Select-Object -First 1) } else { $null }

    $ultimaFecha = $null
    $soloIntentosFallidos = $false
    $intentosFallidosPosteriores = $false

    if ($null -ne $dtExitoso) {
        $ultimaFecha = $dtExitoso
        if ($null -ne $ultimoIntento -and $ultimoIntento -gt $dtExitoso) {
            $intentosFallidosPosteriores = $true
        }
    }
    elseif ($null -ne $ultimoIntento) {
        $intentosPre2024 = @($intentos | Where-Object { $_ -lt $script:FechaInicioLastSuccessful })
        if ($intentosPre2024.Count -gt 0) {
            $ultimaFecha = ($intentosPre2024 | Sort-Object -Descending | Select-Object -First 1)
            if ($ultimoIntento -ge $script:FechaInicioLastSuccessful) {
                $intentosFallidosPosteriores = $true
            }
        }
        else {
            # Solo existen intentos post-dic-2023 y CERO accesos exitosos registrados
            $soloIntentosFallidos = $true
            $intentosFallidosPosteriores = $true
        }
    }

    $diasInactividad = if ($null -ne $ultimaFecha) {
        [math]::Max(0, [int][math]::Floor(($script:FechaEjecucionUtc - $ultimaFecha).TotalDays))
    }
    else {
        $null
    }

    return @{
        TieneActividad              = ($null -ne $ultimaFecha)
        SoloIntentosFallidos        = $soloIntentosFallidos
        IntentosFallidosPosteriores = $intentosFallidosPosteriores
        UltimoLoginExitoso          = $dtExitoso
        UltimoLoginInteractivo      = $dtInteractivo
        UltimoLoginNoInteract       = $dtNoInteract
        UltimaActividadUtc          = $ultimaFecha
        DiasSinActividad            = $diasInactividad
    }
}

function Test-EsCuentaEspecialPorPrefijo {
    param([string]$Upn, [string]$DisplayName)
    $u = if ([string]::IsNullOrEmpty($Upn)) { '' } else { $Upn.ToLowerInvariant() }
    $d = if ([string]::IsNullOrEmpty($DisplayName)) { '' } else { $DisplayName.ToLowerInvariant() }
    foreach ($pref in $PrefijosExclusion) {
        $p = $pref.ToLowerInvariant().Trim()
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        if ($u.StartsWith($p) -or $u -match "(^|[._-])$([regex]::Escape($p))" -or $d -match "\b$([regex]::Escape($p))") {
            return $true
        }
    }
    return $false
}

function Resolve-ClasificacionUsuario {
    <#
      Maquina de estados oficial sin ambiguedades (reemplaza "cuarentena" del prototipo):
        Activo | Excepcion_Vigente | Excepcion_Vencida | Alerta_Preventiva |
        Pendiente_Revision | Candidato_Bloqueo_5d | Bloqueado_SinPrimerAcceso |
        Bloqueado_Inactividad | Offboarding_Pendiente | Offboarding_Completado |
        Retencion_Buzon_Compartido | Pendiente_Eliminacion | Eliminado |
        Protegida_Privilegiada_Inactiva | Protegida_Servicio_Inactiva |
        Pendiente_Validacion_Datos | Cuenta_Hibrida_ADLocal
    #>
    param(
        [hashtable]$Usuario,
        [hashtable]$RegistroPrevio,
        [string[]]$RolesAdmin,
        [bool]$EnGrupoExclusion
    )

    $uid = [string]$Usuario['id']
    $upn = [string]$Usuario['userPrincipalName']
    $dn  = [string]$Usuario['displayName']
    $userType = [string]$Usuario['userType']
    $enabled = [bool]$Usuario['accountEnabled']
    $creacionUtc = ConvertTo-SafeDateUtc ($Usuario['createdDateTime'])
    $esHibrida = ($Usuario.ContainsKey('onPremisesSyncEnabled') -and [bool]$Usuario['onPremisesSyncEnabled'])
    $licencias = @()
    if ($Usuario.ContainsKey('assignedLicenses') -and $null -ne $Usuario['assignedLicenses']) {
        $licencias = @($Usuario['assignedLicenses'] | ForEach-Object { [string]$_['skuId'] })
    }

    $act = Get-ActividadUsuario -Usuario $Usuario
    $esPrivilegiada = ($RolesAdmin.Count -gt 0)
    $esEspecialPrefijo = Test-EsCuentaEspecialPorPrefijo -Upn $upn -DisplayName $dn
    $buzonCompartido = ($null -ne $RegistroPrevio -and ([string]$RegistroPrevio['BuzonCompartidoDependiente']) -eq 'Si')

    $tipoCuenta = if ($userType -eq 'Guest') {
        'Invitado_Externo'
    }
    elseif ($esPrivilegiada) {
        'Cuenta_Privilegiada'
    }
    elseif ($buzonCompartido) {
        'Buzon_Compartido'
    }
    elseif ($EnGrupoExclusion -or $esEspecialPrefijo) {
        'Cuenta_Servicio_o_Excluida'
    }
    else {
        'Colaborador_Interno'
    }

    # Evaluar excepcion documental en SharePoint
    $tieneExcepcionVigente = $false
    $excepcionVencida = $false
    if ($null -ne $RegistroPrevio -and ([string]$RegistroPrevio['TieneExcepcion']) -eq 'Si') {
        $venceUtc = ConvertTo-SafeDateUtc ($RegistroPrevio['FechaVencimientoExcepcion'])
        if ($null -ne $venceUtc -and $venceUtc -ge $script:FechaEjecucionUtc) {
            $tieneExcepcionVigente = $true
        }
        else {
            $excepcionVencida = $true
        }
    }

    $estadoPrevio = if ($null -ne $RegistroPrevio) { [string]$RegistroPrevio['EstadoCicloVida'] } else { 'SinRegistro' }
    $fechaBloqueoPrev = if ($null -ne $RegistroPrevio) { ConvertTo-SafeDateUtc ($RegistroPrevio['FechaBloqueo']) } else { $null }

    $estadoNuevo = 'Activo'
    $criterio = 'SGSI-POL-04 Operacion Normal'
    $motivo = ''
    $diasBloqueado = 0

    # --- RAMA 1: Cuenta sincronizada desde Active Directory local (no mutable en nube) ---
    if ($esHibrida) {
        $estadoNuevo = 'Cuenta_Hibrida_ADLocal'
        $criterio = 'Restriccion tecnica AD Connect'
        $motivo = 'Cuenta sincronizada desde AD local; gestionar bloqueo/baja en AD on-premise.'
    }
    # --- RAMA 2: Excepcion formal vigente en SharePoint ---
    elseif ($tieneExcepcionVigente) {
        $estadoNuevo = 'Excepcion_Vigente'
        $criterio = 'SGSI-PRO-07 Excepcion Formal Aprobada'
        $motivo = "Excepcion vigente hasta $($RegistroPrevio['FechaVencimientoExcepcion'])."
    }
    # --- RAMA 3: Cuenta YA deshabilitada/bloqueada en Entra ID ---
    elseif (-not $enabled) {
        # Calcular dias bloqueada: priorizar FechaBloqueo registrada en SharePoint; fallback a ultima actividad exitosa
        $baseBloqueo = if ($null -ne $fechaBloqueoPrev) { $fechaBloqueoPrev } elseif ($act.TieneActividad) { $act.UltimaActividadUtc } else { $creacionUtc }
        $diasBloqueado = if ($null -ne $baseBloqueo) { [math]::Max(0, [int][math]::Floor(($script:FechaEjecucionUtc - $baseBloqueo).TotalDays)) } else { 0 }
        $licenciasRetiradas = ($licencias.Count -eq 0)

        # Si sostiene un buzon compartido: permitir fase de Offboarding si aun posee licencias pagas;
        # una vez sin licencias (o antes del plazo de offboarding), queda protegida contra eliminacion definitiva.
        if ($buzonCompartido) {
            if ((-not $licenciasRetiradas) -and $estadoPrevio -ne 'Retencion_Buzon_Compartido' -and $diasBloqueado -ge $DiasBloqueoParaOffboarding) {
                $estadoNuevo = 'Offboarding_Pendiente'
                $criterio = 'Microsoft M365 - Conversion Buzon Compartido y Retiro Licencias'
                $motivo = "Bloqueada hace $diasBloqueado dias con buzon compartido y $($licencias.Count) licencia(s); convertir a Shared antes de retirar licencias."
            }
            else {
                $estadoNuevo = 'Retencion_Buzon_Compartido'
                $criterio = 'Microsoft M365 - Conservacion Buzon Compartido'
                $motivo = 'Cuenta bloqueada protegida contra eliminacion para mantener activo su buzon compartido.'
            }
        }
        else {
            if ($estadoPrevio -eq 'Offboarding_Completado' -and $diasBloqueado -ge $DiasBloqueoParaEliminacion) {
                $estadoNuevo = 'Pendiente_Eliminacion'
                $criterio = 'SGSI-PRO-06 Retencion Post-Bloqueo Cumplida'
                $motivo = "Cuenta bloqueada hace $diasBloqueado dias con offboarding completo; lista para validar eliminacion."
            }
            elseif ($diasBloqueado -ge $DiasBloqueoParaOffboarding -and (-not $licenciasRetiradas -or $estadoPrevio -ne 'Offboarding_Completado')) {
                $estadoNuevo = 'Offboarding_Pendiente'
                $criterio = 'SGSI-PRO-06 / Optimizacion Licencias M365'
                $motivo = "Bloqueada hace $diasBloqueado dias con $($licencias.Count) licencia(s) asignada(s) o respaldo pendiente."
            }
            elseif ($estadoPrevio -eq 'Bloqueado_SinPrimerAcceso') {
                $estadoNuevo = 'Bloqueado_SinPrimerAcceso'
                $criterio = 'SGSI-PRO-07 Regla 5 dias sin MFA'
                $motivo = "Permanece bloqueada por no completar primer inicio de sesion ($diasBloqueado dias bloqueada)."
            }
            elseif ($estadoPrevio -eq 'Offboarding_Completado') {
                $estadoNuevo = 'Offboarding_Completado'
                $criterio = 'SGSI-PRO-06 Periodo de Retencion'
                $motivo = "En retencion post-offboarding ($diasBloqueado/$DiasBloqueoParaEliminacion dias)."
            }
            else {
                $estadoNuevo = 'Bloqueado_Inactividad'
                $criterio = 'SGSI-PRO-06 Cuenta Deshabilitada'
                $motivo = "Cuenta deshabilitada en ventana de retencion ($diasBloqueado dias)."
            }
        }
    }
    # --- RAMA 4: Cuenta habilitada protegida (15 roles admin, grupo exclusion o prefijo servicio) ---
    elseif ($esPrivilegiada -or $EnGrupoExclusion -or $esEspecialPrefijo) {
        $inactivaEspecial = (-not $act.TieneActividad) -or ($act.DiasSinActividad -gt $DiasInactividadBloqueo)
        if ($inactivaEspecial) {
            if ($esPrivilegiada) {
                $estadoNuevo = 'Protegida_Privilegiada_Inactiva'
                $criterio = 'SGSI-PRO-07 Cuenta Privilegiada Inactiva (SLA 2 dias habiles)'
                $motivo = "NO bloquear automaticamente. Roles: $($RolesAdmin -join ', '). Requiere validacion de Ciberseguridad."
            }
            else {
                $estadoNuevo = 'Protegida_Servicio_Inactiva'
                $criterio = 'SGSI-PRO-07 Cuenta Servicio/Excluida Inactiva (SLA 10 dias habiles)'
                $motivo = 'NO bloquear automaticamente. Validar dependencia tecnica o vigencia de exclusion.'
            }
        }
        else {
            $estadoNuevo = 'Activo'
            $criterio = 'SGSI-PRO-06 Cuenta Especial Activa'
            $motivo = 'Cuenta protegida activa; sujeta a control MFA y revision semestral.'
        }
    }
    # --- RAMA 5: Invitados externos (solo si Fase 2 esta habilitada) ---
    elseif ($userType -eq 'Guest') {
        if (-not $act.TieneActividad -or $act.DiasSinActividad -gt $DiasInactividadInvitados) {
            $estadoNuevo = 'Pendiente_Eliminacion'
            $criterio = 'Fase 2 - Depuracion Invitados Externos'
            $motivo = "Invitado sin actividad sobre umbral ($DiasInactividadInvitados dias); sin offboarding."
        }
        else {
            $estadoNuevo = 'Activo'
            $criterio = 'Fase 2 - Invitado Activo'
            $motivo = 'Invitado externo con actividad reciente.'
        }
    }
    # --- RAMA 6: Colaborador interno regular habilitado ---
    else {
        if (-not $act.TieneActividad) {
            # Crucial: cruzar signInActivity vacio (o solo intentos fallidos) con createdDateTime (Microsoft Learn)
            if ($null -eq $creacionUtc) {
                $estadoNuevo = 'Pendiente_Validacion_Datos'
                if ($act.SoloIntentosFallidos) {
                    $criterio = 'Alerta Seguridad - Solo Intentos Fallidos Sin Acceso Exitoso'
                    $motivo = 'Existen intentos recientes en signInActivity pero CERO accesos exitosos registrados; validar posible fuerza bruta y fecha de creacion.'
                }
                else {
                    $criterio = 'Validacion de Integridad de Datos'
                    $motivo = 'Sin fecha de creacion ni signInActivity; validar manualmente.'
                }
            }
            elseif ($creacionUtc -lt $script:FechaInicioTelemetriaEntra) {
                $estadoNuevo = 'Pendiente_Validacion_Datos'
                $criterio = 'Microsoft Learn - Cuenta Pre-2020 Sin Telemetria'
                $motivo = "Creada en $($creacionUtc.ToString('yyyy-MM-dd')) (anterior a telemetria Entra ID); revisar antes de bloquear."
            }
            else {
                $diasDesdeCreacion = if ($UsarDiasHabilesCuentaNueva) {
                    Get-DiasHabilesTranscurridos -InicioUtc $creacionUtc -FinUtc $script:FechaEjecucionUtc
                }
                else {
                    [int][math]::Floor(($script:FechaEjecucionUtc - $creacionUtc).TotalDays)
                }

                if ($diasDesdeCreacion -ge $DiasCuentaNuevaSinLogin) {
                    $estadoNuevo = 'Candidato_Bloqueo_5d'
                    $criterio = 'SGSI-PRO-07 Regla 5 dias - Cierre Ventana Sin MFA'
                    $notaFallidos = if ($act.SoloIntentosFallidos) { ' [Alerta: intentos fallidos detectados sin primer acceso exitoso]' } else { '' }
                    $motivo = "Cuenta creada hace $diasDesdeCreacion dias ($(if($UsarDiasHabilesCuentaNueva){'habiles'}else{'corridos'})) sin primer login exitoso ni MFA registrado; riesgo de fuerza bruta.$notaFallidos"
                }
                else {
                    $estadoNuevo = 'Activo'
                    $criterio = 'SGSI-PRO-07 Cuenta Nueva en Plazo Inicial'
                    $motivo = "Cuenta nueva dentro del plazo inicial ($diasDesdeCreacion/$DiasCuentaNuevaSinLogin dias)."
                }
            }
        }
        elseif ($act.DiasSinActividad -gt $DiasInactividadBloqueo) {
            $estadoNuevo = if ($excepcionVencida) { 'Excepcion_Vencida' } else { 'Pendiente_Revision' }
            $criterio = 'SGSI-PRO-06 Inactividad > 60 dias'
            $notaFallidos = if ($act.IntentosFallidosPosteriores) { ' [Alerta: intentos fallidos recientes ignorados]' } else { '' }
            $motivo = "Sin inicio de sesion exitoso hace $($act.DiasSinActividad) dias (umbral: $DiasInactividadBloqueo).$notaFallidos"
        }
        elseif ($act.DiasSinActividad -ge $DiasAlertaPreventiva) {
            $estadoNuevo = 'Alerta_Preventiva'
            $criterio = 'SGSI-PRO-07 Monitoreo Preventivo'
            $motivo = "Inactividad preventiva de $($act.DiasSinActividad) dias (rango $DiasAlertaPreventiva-$DiasInactividadBloqueo)."
        }
        else {
            $estadoNuevo = 'Activo'
            $criterio = 'SGSI-POL-04 Conforme'
            $motivo = "Actividad reciente hace $($act.DiasSinActividad) dias."
        }
    }

    return @{
        ObjectId             = $uid
        UPN                  = $upn
        DisplayName          = $dn
        UserType             = $userType
        TipoCuenta           = $tipoCuenta
        AccountEnabled       = $enabled
        RolesAdmin           = ($RolesAdmin -join '; ')
        EsProtegida          = ($esPrivilegiada -or $EnGrupoExclusion -or $esEspecialPrefijo -or $esHibrida)
        FechaCreacionIso     = if ($creacionUtc) { $creacionUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
        UltimoLoginIso       = if ($act.UltimaActividadUtc) { $act.UltimaActividadUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
        DiasSinActividad     = $act.DiasSinActividad
        DiasBloqueado        = $diasBloqueado
        CantidadLicencias    = $licencias.Count
        LicenciasSkus        = $licencias
        EstadoAnterior       = $estadoPrevio
        EstadoNuevo          = $estadoNuevo
        CriterioSGSI         = $criterio
        Motivo               = $motivo
        ExcepcionVencida     = $excepcionVencida
    }
}

# ==============================================================================
# FASE 1: DETECCION Y SINCRONIZACION CON SHAREPOINT (SOLO LECTURA EN ENTRA ID)
# ==============================================================================
function Invoke-FaseDetectar {
    param(
        [hashtable]$SpCtx,
        [hashtable]$MapaEstadoSp,
        [array]$Usuarios,
        [hashtable]$RolesInfo,
        [System.Collections.Generic.HashSet[string]]$ExclusionSet
    )

    Write-RunbookLog "=== INICIANDO FASE: DETECTAR ($($Usuarios.Count) cuentas en alcance) ===" 'INFO'
    $evaluaciones = [System.Collections.Generic.List[hashtable]]::new()

    foreach ($u in $Usuarios) {
        try {
            $script:Metricas.TotalEvaluados++
            $uid = [string]$u['id']
            $prevItem = if ($MapaEstadoSp.ContainsKey($uid)) { $MapaEstadoSp[$uid] } else { $null }
            $prevFields = if ($null -ne $prevItem) { $prevItem['fields'] } else { $null }
            $prevItemId = if ($null -ne $prevItem) { [string]$prevItem['id'] } else { '' }

            $rolesU = if ($RolesInfo.PorUsuario.ContainsKey($uid)) { @($RolesInfo.PorUsuario[$uid]) } else { @() }
            $enExcl = $ExclusionSet.Contains($uid)

            $ev = Resolve-ClasificacionUsuario -Usuario $u -RegistroPrevio $prevFields -RolesAdmin $rolesU -EnGrupoExclusion $enExcl
            $ev['SharePointItemId'] = $prevItemId
            $ev['PrevFields'] = $prevFields
            $evaluaciones.Add($ev)

            # Acumular metricas y cola de notificaciones
            switch ($ev.EstadoNuevo) {
                'Activo'                         { $script:Metricas.ActivosConformes++ }
                'Alerta_Preventiva'              { $script:Metricas.AlertaPreventiva++ }
                'Excepcion_Vigente'              { $script:Metricas.ExcepcionesVigentes++ }
                'Excepcion_Vencida'              {
                    $script:Metricas.ExcepcionesVencidas++
                    $script:EventosNotificacion.ExcepcionesVencidas.Add($ev)
                }
                'Candidato_Bloqueo_5d'           {
                    $script:Metricas.CandidatosBloqueo5d++
                }
                'Pendiente_Revision'             {
                    $script:Metricas.PendientesRevision60d++
                    $aprobVal = if ($null -ne $prevFields) { [string]$prevFields['AprobacionBloqueo'] } else { 'Pendiente' }
                    if ($aprobVal -eq 'Rechazado') {
                        $ev['Motivo'] = "$($ev.Motivo) [Bloqueo rechazado en SharePoint: formalizar excepcion con fecha de vencimiento]"
                    }
                    elseif ($aprobVal -ne 'Aprobado') {
                        $script:EventosNotificacion.Inactivos60d.Add($ev)
                    }
                }
                'Protegida_Privilegiada_Inactiva' {
                    $script:Metricas.ProtegidasEspeciales++
                    $script:EventosNotificacion.PrivilegiadasInactivas.Add($ev)
                }
                'Protegida_Servicio_Inactiva'    {
                    $script:Metricas.ProtegidasEspeciales++
                    $script:EventosNotificacion.ServiciosInactivos.Add($ev)
                }
            }

            # Preparar campos para Lista 1 (preserva aprobaciones y excepciones ingresadas por humanos)
            $camposSp = @{
                Title                   = $ev.UPN
                ObjectId                = $ev.ObjectId
                UPN                     = $ev.UPN
                DisplayName             = $ev.DisplayName
                UserType                = $ev.UserType
                TipoCuenta              = $ev.TipoCuenta
                AccountEnabledEntra     = if ($ev.AccountEnabled) { 'Si' } else { 'No' }
                RolesAdministrativos    = $ev.RolesAdmin
                FechaCreacionEntra      = $ev.FechaCreacionIso
                UltimoLoginRegistrado   = $ev.UltimoLoginIso
                DiasSinActividad        = if ($null -ne $ev.DiasSinActividad) { [int]$ev.DiasSinActividad } else { -1 }
                DiasBloqueado           = [int]$ev.DiasBloqueado
                CantidadLicencias       = [int]$ev.CantidadLicencias
                EstadoCicloVida         = $ev.EstadoNuevo
                MotivoEstado            = $ev.Motivo
                FechaUltimaActualizacion = $script:FechaEjecucionIso
            }

            if ([string]::IsNullOrWhiteSpace($prevItemId)) {
                $camposSp['FechaDeteccion'] = $script:FechaEjecucionIso
                $camposSp['AprobacionBloqueo'] = 'Pendiente'
                $camposSp['AprobacionOffboarding'] = 'Pendiente'
                $camposSp['AprobacionEliminacion'] = 'Pendiente'
                $camposSp['TieneExcepcion'] = 'No'
                $camposSp['BuzonCompartidoDependiente'] = 'No'
                $camposSp['RespaldoOneDriveVerificado'] = 'Pendiente'
                $camposSp['LicenciasRetiradas'] = if ($ev.CantidadLicencias -eq 0) { 'Si' } else { 'No' }
            }

            $itemIdActual = Save-EstadoUsuarioSharePoint -SpCtx $SpCtx -Campos $camposSp -ExistingItemId $prevItemId
            if ($itemIdActual) {
                $ev['SharePointItemId'] = $itemIdActual
            }

            # Registrar en Bitacora solo cuando hay cambio de estado relevante (evita ruido diario innecesario)
            if ($ev.EstadoAnterior -ne $ev.EstadoNuevo -and $ev.EstadoNuevo -ne 'Activo') {
                Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId $ev.ObjectId -UPN $ev.UPN `
                    -EstadoAnterior $ev.EstadoAnterior -EstadoNuevo $ev.EstadoNuevo `
                    -AccionEjecutada 'DeteccionYClasificacion' -CriterioSGSI $ev.CriterioSGSI `
                    -Resultado 'Exitoso' -Detalle $ev.Motivo
            }
        }
        catch {
            $script:Metricas.Errores++
            $upnErr = [string]$u['userPrincipalName']
            Write-RunbookLog "Error detectando $(Get-MaskedUpn $upnErr): $($_.Exception.Message)" 'ERROR'
            $script:EventosNotificacion.ErroresEjecucion.Add(@{
                UPN = $upnErr; Fase = 'Detectar'; Error = $_.Exception.Message
            })
        }
    }

    Write-RunbookLog "Fase DETECTAR finalizada. Evaluados=$($script:Metricas.TotalEvaluados) | 5d=$($script:Metricas.CandidatosBloqueo5d) | >60d=$($script:Metricas.PendientesRevision60d) | Protegidas=$($script:Metricas.ProtegidasEspeciales)" 'OK'
    return $evaluaciones
}

# ==============================================================================
# FASE 2: BLOQUEO Y REVOCACION DE SESIONES (5 DIAS AUTOMATICO / >60D APROBADO)
# ==============================================================================
function Invoke-FaseBloquear {
    param(
        [hashtable]$SpCtx,
        [System.Collections.Generic.List[hashtable]]$Evaluaciones
    )

    Write-RunbookLog "=== INICIANDO FASE: BLOQUEAR (Simulacion=$Simulacion | CircuitBreaker=$MaxBloqueosPorCorrida) ===" 'INFO'

    # 1) Pre-seleccionar candidatos antes de ejecutar cualquier mutacion (permite evaluar Circuit Breaker)
    $colaBloqueo = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($ev in $Evaluaciones) {
        if ($ev.EsProtegida -or -not $ev.AccountEnabled) {
            continue
        }

        $debeBloquear = $false
        $estadoDestino = ''
        $aprobador = 'Automatizacion_SGSI'

        # Escenario A: Regla de 5 dias (cuentas nuevas sin primer login / sin MFA -> bloqueo automatico)
        if ($ev.EstadoNuevo -eq 'Candidato_Bloqueo_5d') {
            $debeBloquear = $true
            $estadoDestino = 'Bloqueado_SinPrimerAcceso'
            $aprobador = 'Politica_Automatica_5d_MFA'
        }
        # Escenario B: Inactividad > 60 dias (semiautomatizado: requiere AprobacionBloqueo = Aprobado en SharePoint)
        elseif ($ev.EstadoNuevo -in @('Pendiente_Revision', 'Excepcion_Vencida')) {
            $aprobSp = if ($null -ne $ev.PrevFields) { [string]$ev.PrevFields['AprobacionBloqueo'] } else { 'Pendiente' }
            if ($aprobSp -eq 'Aprobado' -or (-not $BloquearInactivosSoloConAprobacion)) {
                $debeBloquear = $true
                $estadoDestino = 'Bloqueado_Inactividad'
                $aprobador = if ($aprobSp -eq 'Aprobado') { 'Responsable_SharePoint' } else { 'Politica_Inactividad_60d' }
            }
        }

        if ($debeBloquear) {
            $colaBloqueo.Add(@{
                Ev            = $ev
                EstadoDestino = $estadoDestino
                Aprobador     = $aprobador
            })
        }
    }

    # 2) Evaluar Circuit Breaker anti-bloqueo masivo
    if ($MaxBloqueosPorCorrida -gt 0 -and $colaBloqueo.Count -gt $MaxBloqueosPorCorrida) {
        $msgCb = "CIRCUIT BREAKER ACTIVADO: se detectaron $($colaBloqueo.Count) cuentas a bloquear (tope seguro: $MaxBloqueosPorCorrida). Revision manual obligatoria antes de bloquear masivamente."
        if (-not $Simulacion) {
            Write-RunbookLog $msgCb 'ERROR'
            $script:Metricas.Errores++
            Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId 'CIRCUIT-BREAKER' -UPN 'SGSI-GUARDRAIL' `
                -EstadoAnterior 'PreBloqueo' -EstadoNuevo 'BloqueoAbortadoPorSeguridad' `
                -AccionEjecutada 'CircuitBreakerAntiBloqueoMasivo' -CriterioSGSI 'Continuidad Operacional / Guardrail SGSI' `
                -Resultado 'Abortado' -Detalle $msgCb
            $script:EventosNotificacion.ErroresEjecucion.Add(@{
                UPN = 'CIRCUIT-BREAKER'; Fase = 'Bloquear'; Error = $msgCb
            })
            return
        }
        else {
            Write-RunbookLog "[SIMULACION] ADVERTENCIA: $msgCb En produccion se abortaria automaticamente." 'WARN'
        }
    }

    foreach ($itemCola in $colaBloqueo) {
        $ev            = $itemCola.Ev
        $estadoDestino = $itemCola.EstadoDestino
        $aprobador     = $itemCola.Aprobador

        try {
            if ($Simulacion) {
                Write-RunbookLog "[SIMULACION] Se bloquearia y revocaria sesiones de $(Get-MaskedUpn $ev.UPN) -> $estadoDestino ($($ev.CriterioSGSI))" 'INFO'
                $script:Metricas.BloqueosAplicados++
                $script:EventosNotificacion.BloqueosEjecutados.Add(@{
                    UPN = $ev.UPN; EstadoNuevo = $estadoDestino; CriterioSGSI = $ev.CriterioSGSI; Motivo = "[SIMULACION] $($ev.Motivo)"
                })
                Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId $ev.ObjectId -UPN $ev.UPN `
                    -EstadoAnterior $ev.EstadoNuevo -EstadoNuevo $estadoDestino `
                    -AccionEjecutada 'SimulacionBloqueoYRevocacion' -CriterioSGSI $ev.CriterioSGSI `
                    -Aprobador $aprobador -Resultado 'Simulado' -VerificacionPostAccion 'N/A (WhatIf)' -Detalle $ev.Motivo
                continue
            }

            # 1) Bloquear inicio de sesion en Entra ID
            Invoke-GraphSafe -Method 'PATCH' -Uri "https://graph.microsoft.com/v1.0/users/$($ev.ObjectId)" -Body @{
                accountEnabled = $false
            } | Out-Null

            # 2) Revocar sesiones y refresh tokens activos
            Invoke-GraphSafe -Method 'POST' -Uri "https://graph.microsoft.com/v1.0/users/$($ev.ObjectId)/revokeSignInSessions" | Out-Null

            # 3) Verificacion post-accion obligatoria para evidencia de auditoria
            $verif = Invoke-GraphSafe -Method 'GET' -Uri "https://graph.microsoft.com/v1.0/users/$($ev.ObjectId)?`$select=accountEnabled"
            $bloqueadoOk = (-not [bool]$verif['accountEnabled'])
            $verifTexto = if ($bloqueadoOk) { 'Confirmado accountEnabled=false en Entra ID' } else { 'ADVERTENCIA: accountEnabled sigue true' }

            if (-not $bloqueadoOk) {
                throw "Fallo la verificacion post-bloqueo para $(Get-MaskedUpn $ev.UPN)."
            }

            # 4) Actualizar Lista 1 y registrar evidencia en Lista 3
            Save-EstadoUsuarioSharePoint -SpCtx $SpCtx -ExistingItemId $ev.SharePointItemId -Campos @{
                AccountEnabledEntra      = 'No'
                EstadoCicloVida          = $estadoDestino
                FechaBloqueo             = $script:FechaEjecucionIso
                MotivoBloqueo            = $ev.Motivo
                FechaUltimaActualizacion = $script:FechaEjecucionIso
            } | Out-Null

            Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId $ev.ObjectId -UPN $ev.UPN `
                -EstadoAnterior $ev.EstadoNuevo -EstadoNuevo $estadoDestino `
                -AccionEjecutada 'BloqueoYRevocacionSesiones' -CriterioSGSI $ev.CriterioSGSI `
                -Aprobador $aprobador -Resultado 'Exitoso' -VerificacionPostAccion $verifTexto -Detalle $ev.Motivo

            $script:Metricas.BloqueosAplicados++
            $script:EventosNotificacion.BloqueosEjecutados.Add(@{
                UPN = $ev.UPN; EstadoNuevo = $estadoDestino; CriterioSGSI = $ev.CriterioSGSI; Motivo = $ev.Motivo
            })
            Write-RunbookLog "Bloqueo y revocacion verificados para $(Get-MaskedUpn $ev.UPN) -> $estadoDestino" 'OK'
        }
        catch {
            $script:Metricas.Errores++
            Write-RunbookLog "Error bloqueando $(Get-MaskedUpn $ev.UPN): $($_.Exception.Message)" 'ERROR'
            Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId $ev.ObjectId -UPN $ev.UPN `
                -EstadoAnterior $ev.EstadoNuevo -EstadoNuevo $ev.EstadoNuevo `
                -AccionEjecutada 'BloqueoYRevocacionSesiones' -CriterioSGSI $ev.CriterioSGSI `
                -Resultado 'Error' -Detalle $_.Exception.Message
            $script:EventosNotificacion.ErroresEjecucion.Add(@{
                UPN = $ev.UPN; Fase = 'Bloquear'; Error = $_.Exception.Message
            })
        }
    }
}

# ==============================================================================
# FASE 3: OFFBOARDING (RESPALDO VERIFICADO -> BUZON COMPARTIDO -> RETIRAR LICENCIAS)
# ==============================================================================
function Invoke-FaseOffboarding {
    param(
        [hashtable]$SpCtx,
        [System.Collections.Generic.List[hashtable]]$Evaluaciones,
        [string]$OrgDomain
    )

    Write-RunbookLog "=== INICIANDO FASE: OFFBOARDING (Simulacion=$Simulacion) ===" 'INFO'
    $exoConectado = $false

    foreach ($ev in $Evaluaciones) {
        if ($ev.AccountEnabled -or $ev.EsProtegida) { continue }
        if ($ev.EstadoNuevo -ne 'Offboarding_Pendiente') { continue }

        $prev = $ev.PrevFields
        if ($null -eq $prev) { continue }

        $aprobOff   = [string]$prev['AprobacionOffboarding']
        $respaldoOk = ([string]$prev['RespaldoOneDriveVerificado']) -in @('Si', 'NoAplica')
        $reqShared  = ([string]$prev['BuzonCompartidoDependiente']) -eq 'Si'

        # Reglas de seguridad: no retirar licencias sin aprobacion ni verificacion de respaldo (OneDrive 93d / Ley 21.719)
        if ($aprobOff -ne 'Aprobado') { continue }
        if (-not $respaldoOk) {
            Write-RunbookLog "Offboarding retenido para $(Get-MaskedUpn $ev.UPN): falta confirmacion de respaldo OneDrive/Correo." 'WARN'
            continue
        }

        try {
            $skus = @($ev.LicenciasSkus)
            $estadoFinal = if ($reqShared) { 'Retencion_Buzon_Compartido' } else { 'Offboarding_Completado' }

            if ($Simulacion) {
                Write-RunbookLog "[SIMULACION] Offboarding de $(Get-MaskedUpn $ev.UPN): BuzonCompartido=$reqShared | Retirar $($skus.Count) licencia(s) -> $estadoFinal" 'INFO'
                $script:Metricas.OffboardingAplicados++
                $script:Metricas.LicenciasRecuperadas += $skus.Count
                $script:EventosNotificacion.OffboardingEjecutado.Add(@{
                    UPN = $ev.UPN; Licencias = $skus.Count; BuzonCompartido = $reqShared; EstadoNuevo = $estadoFinal; Simulacion = $true
                })
                continue
            }

            # ORDEN CRITICO MICROSOFT: Convertir a buzon compartido ANTES de retirar licencia de Exchange
            if ($reqShared) {
                if (-not $ConvertirBuzonCompartidoEnOffboarding) {
                    Write-RunbookLog "Offboarding detenido para $(Get-MaskedUpn $ev.UPN): requiere buzon compartido pero ConvertirBuzonCompartidoEnOffboarding=false." 'WARN'
                    continue
                }
                if (-not $exoConectado) {
                    if ([string]::IsNullOrWhiteSpace($OrgDomain)) {
                        throw "Se requiere TenantDomain (ej. austranet.onmicrosoft.com) para Connect-ExchangeOnline -ManagedIdentity."
                    }
                    Import-Module ExchangeOnlineManagement -ErrorAction Stop
                    if ($ModoInteractivo) {
                        Connect-ExchangeOnline -ShowBanner:$false | Out-Null
                    }
                    else {
                        Connect-ExchangeOnline -ManagedIdentity -Organization $OrgDomain -ShowBanner:$false | Out-Null
                    }
                    $exoConectado = $true
                }
                Set-Mailbox -Identity $ev.UPN -Type Shared -ErrorAction Stop
                Write-RunbookLog "Buzon convertido a Shared previo a retiro de licencias: $(Get-MaskedUpn $ev.UPN)" 'OK'
            }

            # Retirar licencias asignadas en Entra ID
            if ($skus.Count -gt 0) {
                Invoke-GraphSafe -Method 'POST' -Uri "https://graph.microsoft.com/v1.0/users/$($ev.ObjectId)/assignLicense" -Body @{
                    addLicenses    = @()
                    removeLicenses = $skus
                } | Out-Null
            }

            # Verificacion posterior
            $verif = Invoke-GraphSafe -Method 'GET' -Uri "https://graph.microsoft.com/v1.0/users/$($ev.ObjectId)?`$select=assignedLicenses"
            $restantes = if ($verif['assignedLicenses']) { @($verif['assignedLicenses']).Count } else { 0 }

            Save-EstadoUsuarioSharePoint -SpCtx $SpCtx -ExistingItemId $ev.SharePointItemId -Campos @{
                EstadoCicloVida          = $estadoFinal
                CantidadLicencias        = $restantes
                LicenciasRetiradas       = if ($restantes -eq 0) { 'Si' } else { 'Parcial' }
                FechaUltimaActualizacion = $script:FechaEjecucionIso
            } | Out-Null

            Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId $ev.ObjectId -UPN $ev.UPN `
                -EstadoAnterior $ev.EstadoNuevo -EstadoNuevo $estadoFinal `
                -AccionEjecutada 'OffboardingYRetiroLicencias' -CriterioSGSI 'SGSI-PRO-06 Baja y Conservacion' `
                -Aprobador 'Responsable_SharePoint' -Resultado 'Exitoso' `
                -VerificacionPostAccion "Licencias retiradas=$($skus.Count), restantes=$restantes, BuzonCompartido=$reqShared" `
                -Detalle "SKUs retirados: $($skus -join ', ')"

            $script:Metricas.OffboardingAplicados++
            $script:Metricas.LicenciasRecuperadas += $skus.Count
            $script:EventosNotificacion.OffboardingEjecutado.Add(@{
                UPN = $ev.UPN; Licencias = $skus.Count; BuzonCompartido = $reqShared; EstadoNuevo = $estadoFinal; Simulacion = $false
            })
        }
        catch {
            $script:Metricas.Errores++
            Write-RunbookLog "Error en Offboarding de $(Get-MaskedUpn $ev.UPN): $($_.Exception.Message)" 'ERROR'
            Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId $ev.ObjectId -UPN $ev.UPN `
                -EstadoAnterior $ev.EstadoNuevo -EstadoNuevo $ev.EstadoNuevo `
                -AccionEjecutada 'OffboardingYRetiroLicencias' -CriterioSGSI 'SGSI-PRO-06' `
                -Resultado 'Error' -Detalle $_.Exception.Message
            $script:EventosNotificacion.ErroresEjecucion.Add(@{
                UPN = $ev.UPN; Fase = 'Offboarding'; Error = $_.Exception.Message
            })
        }
    }

    if ($exoConectado) {
        Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }
}

# ==============================================================================
# FASE 4: ELIMINACION CONTROLADA (SOLO CON APROBACION + SIN BUZON COMPARTIDO)
# ==============================================================================
function Invoke-FaseEliminar {
    param(
        [hashtable]$SpCtx,
        [System.Collections.Generic.List[hashtable]]$Evaluaciones
    )

    Write-RunbookLog "=== INICIANDO FASE: ELIMINAR (Simulacion=$Simulacion) ===" 'INFO'

    foreach ($ev in $Evaluaciones) {
        if ($ev.EsProtegida) { continue }
        if ($ev.EstadoNuevo -ne 'Pendiente_Eliminacion') { continue }

        $prev = $ev.PrevFields
        if ($null -eq $prev) { continue }

        # Barreras obligatorias antes de eliminar definitivamente (pasa a soft-delete 30d en Entra ID)
        $aprobElim  = ([string]$prev['AprobacionEliminacion']) -eq 'Aprobado'
        $sinShared  = ([string]$prev['BuzonCompartidoDependiente']) -ne 'Si'
        $respaldoOk = ($ev.UserType -eq 'Guest') -or (([string]$prev['RespaldoOneDriveVerificado']) -in @('Si', 'NoAplica'))
        $sinLic     = ($ev.CantidadLicencias -eq 0) -or ($ev.UserType -eq 'Guest')

        if (-not ($aprobElim -and $sinShared -and $respaldoOk -and $sinLic)) {
            continue
        }

        try {
            if ($Simulacion) {
                Write-RunbookLog "[SIMULACION] Se eliminaria cuenta $(Get-MaskedUpn $ev.UPN) (DiasBloqueado=$($ev.DiasBloqueado))." 'INFO'
                $script:Metricas.EliminacionesAplicadas++
                $script:EventosNotificacion.EliminacionEjecutada.Add(@{
                    UPN = $ev.UPN; DiasBloqueado = $ev.DiasBloqueado; Simulacion = $true
                })
                continue
            }

            Invoke-GraphSafe -Method 'DELETE' -Uri "https://graph.microsoft.com/v1.0/users/$($ev.ObjectId)" | Out-Null

            # Verificacion posterior: confirmar que el usuario ya no existe en directorio activo
            $eliminadoConfirmado = $false
            try {
                Invoke-GraphSafe -Method 'GET' -Uri "https://graph.microsoft.com/v1.0/users/$($ev.ObjectId)?`$select=id" | Out-Null
            }
            catch {
                if ($_.Exception.Message -match '404|Request_ResourceNotFound') {
                    $eliminadoConfirmado = $true
                }
            }

            Save-EstadoUsuarioSharePoint -SpCtx $SpCtx -ExistingItemId $ev.SharePointItemId -Campos @{
                EstadoCicloVida          = 'Eliminado'
                FechaEliminacion         = $script:FechaEjecucionIso
                FechaUltimaActualizacion = $script:FechaEjecucionIso
            } | Out-Null

            Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId $ev.ObjectId -UPN $ev.UPN `
                -EstadoAnterior $ev.EstadoNuevo -EstadoNuevo 'Eliminado' `
                -AccionEjecutada 'EliminacionDefinitivaSoftDelete' -CriterioSGSI 'SGSI-PRO-06 / PRO-07 Eliminacion Autorizada' `
                -Aprobador 'Responsable_SharePoint' -Resultado 'Exitoso' `
                -VerificacionPostAccion (if ($eliminadoConfirmado) { 'Confirmado 404 en Entra ID (en papelera 30d)' } else { 'Pendiente propagacion' }) `
                -Detalle "Eliminada tras $($ev.DiasBloqueado) dias bloqueada."

            $script:Metricas.EliminacionesAplicadas++
            $script:EventosNotificacion.EliminacionEjecutada.Add(@{
                UPN = $ev.UPN; DiasBloqueado = $ev.DiasBloqueado; Simulacion = $false
            })
            Write-RunbookLog "Eliminacion verificada para $(Get-MaskedUpn $ev.UPN)." 'OK'
        }
        catch {
            $script:Metricas.Errores++
            Write-RunbookLog "Error eliminando $(Get-MaskedUpn $ev.UPN): $($_.Exception.Message)" 'ERROR'
            Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId $ev.ObjectId -UPN $ev.UPN `
                -EstadoAnterior $ev.EstadoNuevo -EstadoNuevo $ev.EstadoNuevo `
                -AccionEjecutada 'EliminacionDefinitivaSoftDelete' -CriterioSGSI 'SGSI-PRO-06' `
                -Resultado 'Error' -Detalle $_.Exception.Message
            $script:EventosNotificacion.ErroresEjecucion.Add(@{
                UPN = $ev.UPN; Fase = 'Eliminar'; Error = $_.Exception.Message
            })
        }
    }
}

# ==============================================================================
# FASE 5: AUDITORIA MFA EN LOS 15 ROLES ADMINISTRATIVOS Y KPIs SGSI (CADA 45 DIAS)
# ==============================================================================
function Invoke-FaseAuditoriaMFA {
    param(
        [hashtable]$SpCtx,
        [hashtable]$RolesInfo
    )

    Write-RunbookLog "=== INICIANDO FASE: AUDITORIA MFA (15 ROLES ADMIN + CONDITIONAL ACCESS) ===" 'INFO'

    # 1) Revisar politicas de Conditional Access que exigen MFA a roles
    $politicasCA = Get-GraphAllPages -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"
    $politicasMfaAdmin = @()
    foreach ($p in $politicasCA) {
        $grant = $p['grantControls']
        $conds = $p['conditions']
        $condUsers = if ($null -ne $conds) { $conds['users'] } else { $null }
        $condApps  = if ($null -ne $conds) { $conds['applications'] } else { $null }
        $pideMfa = ($null -ne $grant) -and (
            ($null -ne $grant['builtInControls'] -and ($grant['builtInControls'] -contains 'mfa')) -or
            ($grant.ContainsKey('authenticationStrength') -and $null -ne $grant['authenticationStrength'])
        )
        $incluyeRoles = ($null -ne $condUsers -and $null -ne $condUsers['includeRoles'] -and @($condUsers['includeRoles']).Count -gt 0)
        if ($pideMfa -and $incluyeRoles) {
            $politicasMfaAdmin += @{
                DisplayName   = [string]$p['displayName']
                State         = [string]$p['state']   # enabled | enabledForReportingButNotEnforced | disabled
                RolesCount    = @($condUsers['includeRoles']).Count
                ExcludedCount = if ($condUsers['excludeUsers']) { @($condUsers['excludeUsers']).Count } else { 0 }
                AllApps       = ($null -ne $condApps -and $null -ne $condApps['includeApplications'] -and ($condApps['includeApplications'] -contains 'All'))
            }
        }
    }

    # 2) Consultar registro real de metodos MFA por usuario (Graph Reports API)
    $regMfaPorId = @{}
    try {
        $regs = Get-GraphAllPages -Uri "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails"
        foreach ($r in $regs) {
            $regMfaPorId[[string]$r['id']] = $r
        }
    }
    catch {
        Write-RunbookLog "No se pudo leer reports/authenticationMethods/userRegistrationDetails (requiere UserAuthenticationMethod.Read.All / Reports.Read.All): $($_.Exception.Message)" 'WARN'
    }

    # 3) Cruzar los titulares de los 15 roles con su estado MFA
    $sinMfa = 0
    foreach ($uid in $RolesInfo.PorUsuario.Keys) {
        $rolesTexto = ($RolesInfo.PorUsuario[$uid] -join '; ')
        $reg = if ($regMfaPorId.ContainsKey($uid)) { $regMfaPorId[$uid] } else { $null }
        $mfaRegistrado = if ($null -ne $reg) { [bool]$reg['isMfaRegistered'] } else { $false }
        $upn = if ($null -ne $reg) { [string]$reg['userPrincipalName'] } else { $uid }
        $metodos = if ($null -ne $reg -and $reg['methodsRegistered']) { ($reg['methodsRegistered'] -join ', ') } else { 'Sin dato' }

        if (-not $mfaRegistrado) { $sinMfa++ }

        $script:EventosNotificacion.AuditoriaMFA.Add(@{
            UPN           = $upn
            Roles         = $rolesTexto
            MfaRegistrado = $mfaRegistrado
            Metodos       = $metodos
        })
    }

    $resumenCA = ($politicasMfaAdmin | ForEach-Object { "$($_.DisplayName) [$($_.State) | Roles=$($_.RolesCount) | AllApps=$($_.AllApps) | Excl=$($_.ExcludedCount)]" }) -join ' ; '
    if ([string]::IsNullOrWhiteSpace($resumenCA)) { $resumenCA = 'ALERTA: No se detecto politica Conditional Access MFA sobre roles.' }

    Add-BitacoraAuditoria -SpCtx $SpCtx -ObjectId 'AUDITORIA-MFA' -UPN 'SGSI-A.8.5' `
        -EstadoAnterior 'RevisionProgramada' -EstadoNuevo (if ($sinMfa -eq 0) { 'Conforme' } else { 'ConBrechas' }) `
        -AccionEjecutada 'AuditoriaMFA_15Roles' -CriterioSGSI 'ISO 27001 A.8.2 / A.8.5 / SGSI-PRO-07' `
        -Resultado (if ($sinMfa -eq 0) { 'Exitoso' } else { 'Hallazgo' }) `
        -VerificacionPostAccion "Admins=$($RolesInfo.PorUsuario.Count), SinMFA=$sinMfa" `
        -Detalle "Politicas CA: $resumenCA"

    Write-RunbookLog "Auditoria MFA finalizada. Admins evaluados=$($RolesInfo.PorUsuario.Count) | Sin MFA registrado=$sinMfa | CA: $resumenCA" 'OK'
}

# ==============================================================================
# FASE 6: NOTIFICACIONES CONSOLIDADAS POR BUZON REMITENTE DEDICADO (GRAPH MAIL)
# ==============================================================================
function Send-CorreoConsolidadoGraph {
    param(
        [Parameter(Mandatory = $true)][string]$Remitente,
        [Parameter(Mandatory = $true)][string[]]$Destinatarios,
        [Parameter(Mandatory = $true)][string]$Asunto,
        [Parameter(Mandatory = $true)][string]$HtmlBody
    )

    if ([string]::IsNullOrWhiteSpace($Remitente)) {
        Write-RunbookLog "BuzonRemitente no configurado; se omite envio de correo '$Asunto'." 'WARN'
        return
    }
    if ($Destinatarios.Count -eq 0) {
        Write-RunbookLog "Sin destinatarios configurados para '$Asunto'." 'WARN'
        return
    }

    $prefijo = if ($Simulacion) { '[SIMULACION] ' } else { '' }
    $toRecipients = @($Destinatarios | ForEach-Object { @{ emailAddress = @{ address = $_ } } })

    $payload = @{
        message         = @{
            subject      = "${prefijo}[Austranet SGSI] $Asunto"
            body         = @{
                contentType = 'HTML'
                content     = $HtmlBody
            }
            toRecipients = $toRecipients
        }
        saveToSentItems = $true
    }

    $remEsc = [uri]::EscapeDataString($Remitente)
    Invoke-GraphSafe -Method 'POST' -Uri "https://graph.microsoft.com/v1.0/users/${remEsc}/sendMail" -Body $payload | Out-Null
    $script:Metricas.CorreosEnviados++
    Write-RunbookLog "Correo enviado correctamente -> Asunto: '${prefijo}[Austranet SGSI] $Asunto' ($($Destinatarios.Count) destinatario(s))." 'OK'
}

function ConvertTo-HtmlTablaEventos {
    param(
        [string]$Titulo,
        [string]$Subtitulo,
        [array]$Filas,
        [string[]]$Columnas
    )
    $ths = ($Columnas | ForEach-Object { "<th style='background:#0F2942;color:#FFFFFF;padding:8px;text-align:left;border:1px solid #CBD5E1;'>$_</th>" }) -join ''
    $trs = foreach ($fila in $Filas) {
        $tds = ($Columnas | ForEach-Object {
            $val = [System.Net.WebUtility]::HtmlEncode([string]$fila[$_])
            "<td style='padding:7px;border:1px solid #CBD5E1;'>$val</td>"
        }) -join ''
        "<tr>$tds</tr>"
    }
    return @"
<html><body style="font-family:Segoe UI,Arial,sans-serif;color:#1E293B;font-size:13px;">
  <h2 style="color:#0F2942;margin-bottom:4px;">$Titulo</h2>
  <p style="color:#475569;margin-top:0;">$Subtitulo</p>
  <p><b>RunId:</b> $($script:RunId) | <b>Modo:</b> $($script:Metricas.Modo) | <b>Fecha UTC:</b> $($script:FechaEjecucionIso)</p>
  <table style="border-collapse:collapse;width:100%;font-size:12px;">
    <thead><tr>$ths</tr></thead>
    <tbody>$($trs -join "`n")</tbody>
  </table>
  <p style="margin-top:16px;font-size:11px;color:#64748B;">
    Mensaje automatizado por Azure Automation Account (Managed Identity) — SGSI ISO/IEC 27001:2022 Austranet SpA.
    Informacion confidencial (SGSI-POL-03 / Ley 21.719).
  </p>
</body></html>
"@
}

function Invoke-FaseNotificar {
    param(
        [hashtable]$SpCtx,
        [hashtable]$MapaResponsables,
        [string]$Remitente
    )

    Write-RunbookLog "=== INICIANDO FASE: NOTIFICAR (Buzon remitente configurado: $([bool]$Remitente)) ===" 'INFO'

    # Filtro anti-spam para inactivos >60d en produccion: no reenviar antes de $DiasReenvioNotificacion
    $inactivosParaNotificar = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($item in $script:EventosNotificacion.Inactivos60d) {
        if ($Simulacion) {
            $inactivosParaNotificar.Add($item)
            continue
        }
        $ultNotif = if ($null -ne $item.PrevFields) { ConvertTo-SafeDateUtc ($item.PrevFields['FechaUltimaNotificacion']) } else { $null }
        if ($null -eq $ultNotif -or ($script:FechaEjecucionUtc - $ultNotif).TotalDays -ge $DiasReenvioNotificacion) {
            $inactivosParaNotificar.Add($item)
        }
    }

    $despacho = @(
        @{
            ClaveEvento = 'BloqueoCuentaNueva5d'
            Lista       = $script:EventosNotificacion.BloqueosEjecutados
            Asunto      = "Reporte de Bloqueos de Cuentas ($($script:EventosNotificacion.BloqueosEjecutados.Count))"
            Subtitulo   = 'Cuentas bloqueadas (o simuladas) con revocacion de sesiones conforme a SGSI-PRO-06 / PRO-07 (incluye regla 5 dias sin MFA).'
            Columnas    = @('UPN', 'EstadoNuevo', 'CriterioSGSI', 'Motivo')
        },
        @{
            ClaveEvento = 'Inactivos60d'
            Lista       = $inactivosParaNotificar
            Asunto      = "Aprobacion Requerida: Cuentas Inactivas > $DiasInactividadBloqueo dias ($($inactivosParaNotificar.Count))"
            Subtitulo   = "Revisar en lista SharePoint '$ListaEstadoNombre' y marcar AprobacionBloqueo = Aprobado o registrar excepcion formal (plazo 5 dias habiles, SGSI-PRO-07)."
            Columnas    = @('UPN', 'DisplayName', 'DiasSinActividad', 'EstadoNuevo', 'Motivo')
        },
        @{
            ClaveEvento = 'PrivilegiadasInactivas'
            Lista       = $script:EventosNotificacion.PrivilegiadasInactivas
            Asunto      = "ALERTA PRIORITARIA: Cuentas Privilegiadas Inactivas ($($script:EventosNotificacion.PrivilegiadasInactivas.Count))"
            Subtitulo   = 'No bloqueadas automaticamente. Requieren validacion de Ciberseguridad en <= 2 dias habiles (SGSI-PRO-07).'
            Columnas    = @('UPN', 'RolesAdmin', 'DiasSinActividad', 'Motivo')
        },
        @{
            ClaveEvento = 'ServiciosInactivos'
            Lista       = $script:EventosNotificacion.ServiciosInactivos
            Asunto      = "Revision Tecnica: Cuentas de Servicio o Excluidas Inactivas ($($script:EventosNotificacion.ServiciosInactivos.Count))"
            Subtitulo   = 'No bloqueadas automaticamente. Validar dependencia tecnica en <= 10 dias habiles (SGSI-PRO-07).'
            Columnas    = @('UPN', 'DisplayName', 'DiasSinActividad', 'Motivo')
        },
        @{
            ClaveEvento = 'ExcepcionesVencidas'
            Lista       = $script:EventosNotificacion.ExcepcionesVencidas
            Asunto      = "ALERTA SGSI: Excepciones de Acceso Vencidas ($($script:EventosNotificacion.ExcepcionesVencidas.Count))"
            Subtitulo   = 'Indicador SGSI-PRO-07 exige 0% excepciones vencidas. Renovar aprobacion o proceder a bloqueo.'
            Columnas    = @('UPN', 'DisplayName', 'DiasSinActividad', 'Motivo')
        },
        @{
            ClaveEvento = 'Offboarding'
            Lista       = $script:EventosNotificacion.OffboardingEjecutado
            Asunto      = "Resumen de Offboarding y Retiro de Licencias ($($script:EventosNotificacion.OffboardingEjecutado.Count))"
            Subtitulo   = 'Cuentas procesadas con verificacion previa de respaldo y proteccion de buzones compartidos.'
            Columnas    = @('UPN', 'Licencias', 'BuzonCompartido', 'EstadoNuevo')
        },
        @{
            ClaveEvento = 'Eliminacion'
            Lista       = $script:EventosNotificacion.EliminacionEjecutada
            Asunto      = "Resumen de Eliminacion Controlada ($($script:EventosNotificacion.EliminacionEjecutada.Count))"
            Subtitulo   = 'Cuentas eliminadas tras aprobacion explicita y retencion cumplida (en soft-delete 30 dias en Entra ID).'
            Columnas    = @('UPN', 'DiasBloqueado')
        },
        @{
            ClaveEvento = 'AuditoriaMFA'
            Lista       = $script:EventosNotificacion.AuditoriaMFA
            Asunto      = "Auditoria Periodica MFA - 15 Roles Administrativos ($($script:EventosNotificacion.AuditoriaMFA.Count))"
            Subtitulo   = 'Control independiente ISO 27001 A.8.2 / A.8.5 (verificar cuentas con MfaRegistrado=False).'
            Columnas    = @('UPN', 'Roles', 'MfaRegistrado', 'Metodos')
        },
        @{
            ClaveEvento = 'ErroresEjecucion'
            Lista       = $script:EventosNotificacion.ErroresEjecucion
            Asunto      = "ALERTA TECNICA: Errores en Runbook ($($script:EventosNotificacion.ErroresEjecucion.Count))"
            Subtitulo   = 'Se detectaron excepciones tecnicas durante la ejecucion desatendida.'
            Columnas    = @('UPN', 'Fase', 'Error')
        }
    )

    # Acotar envio de correos a los eventos propios de la fase ejecutada (evita duplicar alertas diarias en corridas semanales)
    $clavesPermitidas = switch ($Fase) {
        'Offboarding'  { @('Offboarding', 'ErroresEjecucion') }
        'Eliminar'     { @('Eliminacion', 'ErroresEjecucion') }
        'AuditoriaMFA' { @('AuditoriaMFA', 'ErroresEjecucion') }
        default        { @('BloqueoCuentaNueva5d', 'Inactivos60d', 'PrivilegiadasInactivas', 'ServiciosInactivos', 'ExcepcionesVencidas', 'ErroresEjecucion') }
    }

    foreach ($d in $despacho) {
        if ($clavesPermitidas -notcontains $d.ClaveEvento) { continue }
        if ($d.Lista.Count -eq 0) { continue }

        # En modo simulacion, si existe destinatario especifico para SimulacionWhatIf, priorizarlo
        $destinatarios = @()
        if ($Simulacion -and $MapaResponsables.ContainsKey('SimulacionWhatIf')) {
            $destinatarios = $MapaResponsables['SimulacionWhatIf']
        }
        elseif ($MapaResponsables.ContainsKey($d.ClaveEvento)) {
            $destinatarios = $MapaResponsables[$d.ClaveEvento]
        }
        elseif ($MapaResponsables.ContainsKey('Default')) {
            $destinatarios = $MapaResponsables['Default']
        }

        if ($destinatarios.Count -eq 0) {
            Write-RunbookLog "Sin destinatario en '$ListaResponsablesNombre' para evento '$($d.ClaveEvento)'." 'WARN'
            continue
        }

        try {
            $html = ConvertTo-HtmlTablaEventos -Titulo $d.Asunto -Subtitulo $d.Subtitulo -Filas $d.Lista -Columnas $d.Columnas
            Send-CorreoConsolidadoGraph -Remitente $Remitente -Destinatarios $destinatarios -Asunto $d.Asunto -HtmlBody $html

            # Actualizar FechaUltimaNotificacion en Lista 1 cuando aplique (control anti-spam en produccion)
            if (-not $Simulacion -and $d.ClaveEvento -eq 'Inactivos60d') {
                foreach ($fila in $d.Lista) {
                    if ($fila.ContainsKey('SharePointItemId') -and $fila['SharePointItemId']) {
                        Save-EstadoUsuarioSharePoint -SpCtx $SpCtx -ExistingItemId $fila['SharePointItemId'] -Campos @{
                            FechaUltimaNotificacion = $script:FechaEjecucionIso
                        } | Out-Null
                    }
                }
            }
        }
        catch {
            $script:Metricas.Errores++
            Write-RunbookLog "Fallo enviando correo '$($d.ClaveEvento)': $($_.Exception.Message)" 'ERROR'
        }
    }
}

# ==============================================================================
# PUNTO DE ENTRADA PRINCIPAL DEL RUNBOOK
# ==============================================================================
try {
    Write-RunbookLog "Inicio Runbook Gobernanza Identidades Austranet | Fase=$Fase | Simulacion=$Simulacion | AzureAutomation=$($script:EsAzureAutomation)" 'INFO'

    # 1) Resolver configuracion desde Parametros o Azure Automation Variables
    $spUrlResuelta      = Get-ConfigValue -ParamValue $SharePointSiteUrl -AutomationVarName 'Austranet_SharePointSiteUrl'
    $remitenteResuelto  = Get-ConfigValue -ParamValue $BuzonRemitente    -AutomationVarName 'Austranet_BuzonRemitente'
    $grupoExclResuelto  = Get-ConfigValue -ParamValue $GrupoExclusionId  -AutomationVarName 'Austranet_GrupoExclusionId'
    $tenantDomResuelto  = Get-ConfigValue -ParamValue $TenantDomain      -AutomationVarName 'Austranet_TenantDomain'

    if ([string]::IsNullOrWhiteSpace($spUrlResuelta)) {
        throw "Debe especificar -SharePointSiteUrl o crear la Azure Automation Variable 'Austranet_SharePointSiteUrl'."
    }

    # 2) Autenticar via Managed Identity (o interactivo solo en pruebas locales)
    Connect-GraphParaRunbook

    # 3) Inicializar listas SharePoint y cargar responsables
    $spCtx = Initialize-SharePointContext -SiteUrl $spUrlResuelta
    $mapaResponsables = Get-MapaResponsables -SpCtx $spCtx

    # 4) Cargar roles administrativos protegidos (15 roles)
    $rolesInfo = Get-MapaRolesAdministrativos

    if ($Fase -eq 'AuditoriaMFA') {
        Invoke-FaseAuditoriaMFA -SpCtx $spCtx -RolesInfo $rolesInfo
        Invoke-FaseNotificar -SpCtx $spCtx -MapaResponsables $mapaResponsables -Remitente $remitenteResuelto
    }
    else {
        # Cargar grupos de exclusion/piloto y snapshot actual de Lista 1 (indexado por ObjectId)
        $exclusionSet = Get-MiembrosGrupoTransitivo -GroupId $grupoExclResuelto
        $pilotoSet    = Get-MiembrosGrupoTransitivo -GroupId $GrupoPilotoId

        $itemsEstado = Get-SharePointItemsByListId -SiteId $spCtx.SiteId -ListId $spCtx.ListaEstadoId
        $mapaEstadoSp = @{}
        foreach ($it in $itemsEstado) {
            $oid = [string]$it['fields']['ObjectId']
            if (-not [string]::IsNullOrWhiteSpace($oid)) {
                $mapaEstadoSp[$oid] = $it
            }
        }

        $usuarios = Get-UsuariosEntraAlcance -TargetUpn $SoloUPN -PilotoSet $pilotoSet
        $evaluaciones = Invoke-FaseDetectar -SpCtx $spCtx -MapaEstadoSp $mapaEstadoSp -Usuarios $usuarios -RolesInfo $rolesInfo -ExclusionSet $exclusionSet

        switch ($Fase) {
            'CicloDiario' {
                Invoke-FaseBloquear  -SpCtx $spCtx -Evaluaciones $evaluaciones
                Invoke-FaseNotificar -SpCtx $spCtx -MapaResponsables $mapaResponsables -Remitente $remitenteResuelto
            }
            'Detectar' {
                # Ya ejecutado arriba; no muta cuentas ni envia correos
            }
            'Bloquear' {
                Invoke-FaseBloquear  -SpCtx $spCtx -Evaluaciones $evaluaciones
                Invoke-FaseNotificar -SpCtx $spCtx -MapaResponsables $mapaResponsables -Remitente $remitenteResuelto
            }
            'Notificar' {
                Invoke-FaseNotificar -SpCtx $spCtx -MapaResponsables $mapaResponsables -Remitente $remitenteResuelto
            }
            'Offboarding' {
                Invoke-FaseOffboarding -SpCtx $spCtx -Evaluaciones $evaluaciones -OrgDomain $tenantDomResuelto
                Invoke-FaseNotificar   -SpCtx $spCtx -MapaResponsables $mapaResponsables -Remitente $remitenteResuelto
            }
            'Eliminar' {
                Invoke-FaseEliminar  -SpCtx $spCtx -Evaluaciones $evaluaciones
                Invoke-FaseNotificar -SpCtx $spCtx -MapaResponsables $mapaResponsables -Remitente $remitenteResuelto
            }
        }
    }

    Write-RunbookLog "=== RESUMEN EJECUTIVO DE LA CORRIDA ===" 'OK'
    Write-Output ($script:Metricas | ConvertTo-Json -Depth 4)
}
catch {
    Write-RunbookLog "FALLO CRITICO DEL RUNBOOK: $($_.Exception.Message)" 'ERROR'
    throw
}
finally {
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch {}
}
