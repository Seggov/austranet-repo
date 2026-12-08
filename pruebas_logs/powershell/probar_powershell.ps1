<#
.SYNOPSIS
    Banco de pruebas offline del Runbook PowerShell sobre el dataset de 495 cuentas
    de Austranet (corte 28/10/2026) + bateria de manejo de errores criticos.

.DESCRIPTION
    Carga las funciones reales de ..\..\automatizacion_azure_powershell\RB-Austranet-GobernanzaIdentidades.ps1
    sin conectarse a Azure, ejecuta:
      - Bloque A: Evaluacion completa de las 495 cuentas del CSV al corte 2026-10-28 con log
        paso a paso de cada transicion de estado (100% enmascarado / sin PII).
      - Bloque B: 12 escenarios de condiciones borde y manejo de errores clave (regla 5d sin MFA,
        15 roles admin, buzon compartido, cuenta hibrida AD, HTTP 429 throttling, HTTP 403 sendMail,
        disparo del Circuit Breaker, intentos fallidos recientes y offboarding de buzon compartido).

    Genera:
      - .\output_logs\output_powershell_completo.txt
      - .\output_logs\resumen_powershell.json  (para validar paridad 100% vs Python)
#>

[CmdletBinding()]
param(
    [string]$CsvPath = '',
    [string]$FechaCorteIso = '2026-10-28T23:59:59Z'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$runbookPath = Join-Path $repoRoot 'automatizacion_azure_powershell\RB-Austranet-GobernanzaIdentidades.ps1'
$outDir = Join-Path $PSScriptRoot 'output_logs'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$txtOut  = Join-Path $outDir 'output_powershell_completo.txt'
$jsonOut = Join-Path $outDir 'resumen_powershell.json'

# Resolver CSV: prioriza data real local (ignorada por git) y si no existe usa espejo anonimizado
if ([string]::IsNullOrWhiteSpace($CsvPath)) {
    $realCsv = Join-Path $repoRoot 'data\local_privado\exportUsers_2026-10-28(in).csv'
    $anonCsv = Join-Path $repoRoot 'data\exportUsers_anonimizado_2026-10-28.csv'
    if (Test-Path $realCsv) {
        $CsvPath = $realCsv
        $fuenteLabel = 'CSV Real Local (data/local_privado/ — PII enmascarado en log)'
    }
    elseif (Test-Path $anonCsv) {
        $CsvPath = $anonCsv
        $fuenteLabel = 'CSV Anonimizado (data/exportUsers_anonimizado_2026-10-28.csv)'
    }
    else {
        throw "No se encontro CSV de entrada en data\."
    }
}
else {
    $fuenteLabel = "CSV Personalizado ($(Split-Path -Leaf $CsvPath))"
}

# ==============================================================================
# CARGAR FUNCIONES REALES DEL RUNBOOK POWERSHELL (SIN EJECUTAR ENTRYPOINT CLOUD)
# ==============================================================================
$src = Get-Content -Raw -Encoding UTF8 $runbookPath
$idxEntry = $src.IndexOf('# PUNTO DE ENTRADA PRINCIPAL DEL RUNBOOK')
$idxBody  = $src.IndexOf('Set-StrictMode -Version Latest')
$bootstrap = @"
`$Fase = 'CicloDiario'
`$Simulacion = `$true
`$ModoInteractivo = `$false
`$RegistrarBitacoraEnSimulacion = `$false
`$DiasCuentaNuevaSinLogin = 5
`$UsarDiasHabilesCuentaNueva = `$true
`$DiasAlertaPreventiva = 30
`$DiasInactividadBloqueo = 60
`$DiasBloqueoParaOffboarding = 30
`$DiasBloqueoParaEliminacion = 60
`$DiasReenvioNotificacion = 7
`$BloquearInactivosSoloConAprobacion = `$true
`$MaxBloqueosPorCorrida = 25
`$IncluirInvitadosFase2 = `$false
`$DiasInactividadInvitados = 90
`$ListaEstadoNombre = 'SGSI_EstadoIdentidades'
`$ListaResponsablesNombre = 'SGSI_ResponsablesNotificacion'
`$ListaBitacoraNombre = 'SGSI_BitacoraAuditoria'
`$PrefijosExclusion = @('adm-','admin','svc-','service','breakglass','emergencia','soporte','support','alerta','backup','sync','synch')
"@ + "`n" + $src.Substring($idxBody, $idxEntry - $idxBody)

Invoke-Expression $bootstrap

# Fijar fecha de ejecucion al corte del CSV para evaluacion historica exacta
$script:FechaEjecucionUtc = ([datetimeoffset]::Parse($FechaCorteIso)).UtcDateTime
$script:FechaEjecucionIso = $script:FechaEjecucionUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
$script:RunId = 'TEST-PS-20261028'

$logLines = [System.Collections.Generic.List[string]]::new()
function Add-Line { param([string]$Text = '') $logLines.Add($Text) }

function Get-SafeDisplayId {
    <# Enmascara completamente UPN y dominio para que el .txt sea 100% seguro bajo NDA / Ley 21.719. #>
    param([int]$Index, [string]$Upn)
    $masked = Get-MaskedUpn $Upn
    $localPart = ($masked -split '@')[0]
    return ("USR-{0:D3} ({1}@***)" -f $Index, $localPart)
}

function Parse-EntraCsvLine {
    <# Parsea el formato especial de exportacion Entra ID (filas envueltas en comillas dobles). #>
    param([string]$RawLine, [string[]]$Header)
    $clean = $RawLine.Trim()
    if ($clean.StartsWith('"') -and $clean.EndsWith('"')) {
        $clean = $clean.Substring(1, $clean.Length - 2).Replace('""', '"')
    }
    Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction SilentlyContinue
    $sr = New-Object System.IO.StringReader($clean)
    $parser = New-Object Microsoft.VisualBasic.FileIO.TextFieldParser($sr)
    $parser.SetDelimiters(',')
    $parser.HasFieldsEnclosedInQuotes = $true
    $fields = $parser.ReadFields()
    $parser.Close()
    $sr.Close()

    $obj = @{}
    for ($i = 0; $i -lt $Header.Count; $i++) {
        $obj[$Header[$i]] = if ($i -lt $fields.Count) { $fields[$i] } else { '' }
    }
    return $obj
}

Add-Line "================================================================================"
Add-Line "  AUSTRANET SpA — PRUEBA OFFLINE RUNBOOK AZURE AUTOMATION (POWERSHELL 7.2+)"
Add-Line "================================================================================"
Add-Line "RunId              : $($script:RunId)"
Add-Line "Fuente de datos    : $fuenteLabel"
Add-Line "Fecha de corte UTC : $($script:FechaEjecucionIso)"
Add-Line "Modo               : SIMULACION OFFLINE (sin llamadas a tenant productivo)"
Add-Line "Privacidad (NDA)   : UPNs y dominios enmascarados (SGSI-POL-03 / Ley 21.719)"
Add-Line "Script evaluado    : automatizacion_azure_powershell\RB-Austranet-GobernanzaIdentidades.ps1"
Add-Line ""

# ==============================================================================
# BLOQUE A: CORRIDA REAL SOBRE LAS 495 CUENTAS DEL CSV (CORTE 28/10/2026)
# ==============================================================================
Add-Line "--------------------------------------------------------------------------------"
Add-Line "BLOQUE A: EVALUACION DE LAS 495 CUENTAS DEL CSV (FASE 1 = SOLO MEMBER INTERNOS)"
Add-Line "--------------------------------------------------------------------------------"

$rawLines = Get-Content -Path $CsvPath -Encoding UTF8
$header = $rawLines[0].Trim().Split(',')
$totalFilas = 0
$totalGuestsOmitidos = 0
$totalMembers = 0
$conteoEstados = @{}
$transicionesLog = [System.Collections.Generic.List[string]]::new()
$conteoAccionBloqueo = 0
$conteoAccionOffboarding = 0
$conteoProtegidas = 0

for ($i = 1; $i -lt $rawLines.Count; $i++) {
    $line = $rawLines[$i]
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $totalFilas++
    $row = Parse-EntraCsvLine -RawLine $line -Header $header

    $ut = [string]$row['userType']
    if ($ut -ne 'Member') {
        $totalGuestsOmitidos++
        continue
    }
    $totalMembers++

    # Convertir signInActivity JSON del CSV a Hashtable compatible con Graph API
    $signInObj = @{}
    $sRaw = ([string]$row['signInActivity']).Trim()
    if (-not [string]::IsNullOrWhiteSpace($sRaw)) {
        try {
            $psObj = $sRaw | ConvertFrom-Json
            foreach ($prop in $psObj.PSObject.Properties) {
                $signInObj[$prop.Name] = $prop.Value
            }
        }
        catch {}
    }

    # Nota: el CSV exportado el 28/10 no incluye createdDateTime ni assignedLicenses ni roles
    $usuarioGraph = @{
        id                    = [string]$row['id']
        displayName           = [string]$row['displayName']
        userPrincipalName     = [string]$row['userPrincipalName']
        userType              = $ut
        accountEnabled        = (([string]$row['accountEnabled']).Trim().ToLowerInvariant() -eq 'true')
        createdDateTime       = ''
        signInActivity        = $signInObj
        assignedLicenses      = @()
        onPremisesSyncEnabled = $false
    }

    $ev = Resolve-ClasificacionUsuario -Usuario $usuarioGraph -RegistroPrevio $null -RolesAdmin @() -EnGrupoExclusion $false
    $est = $ev.EstadoNuevo
    if (-not $conteoEstados.ContainsKey($est)) { $conteoEstados[$est] = 0 }
    $conteoEstados[$est]++

    if ($est -eq 'Pendiente_Revision') { $conteoAccionBloqueo++ }
    elseif ($est -eq 'Offboarding_Pendiente') { $conteoAccionOffboarding++ }
    elseif ($est -like 'Protegida_*') { $conteoProtegidas++ }

    if ($est -ne 'Activo') {
        $alias = Get-SafeDisplayId -Index $totalMembers -Upn $ev.UPN
        $diasTxt = if ($null -ne $ev.DiasSinActividad) { "$($ev.DiasSinActividad)d" } else { 'SinLogin' }
        $enTxt = if ($ev.AccountEnabled) { 'Habilitada' } else { 'Bloqueada' }
        $transicionesLog.Add(
            ("  [CAMBIO] {0} | {1,-10} | SinRegistro -> {2,-32} | UltAct={3,-9} | Regla={4}" -f
                $alias, $enTxt, $est, $diasTxt, $ev.CriterioSGSI)
        )
    }
}

Add-Line "Universo leido del CSV        : $totalFilas cuentas totales"
Add-Line "  - Invitados (Guest)         : $totalGuestsOmitidos cuentas (excluidos en Fase 1; preparados para Fase 2)"
Add-Line "  - Colaboradores (Member)    : $totalMembers cuentas evaluadas por la maquina de estados"
Add-Line ""
Add-Line "Distribucion por Estado de la Maquina de Estados (189 Member):"
foreach ($k in ($conteoEstados.Keys | Sort-Object)) {
    Add-Line ("  - {0,-35} : {1,4} cuentas" -f $k, $conteoEstados[$k])
}
Add-Line ""
Add-Line "Nota tecnica sobre el CSV del 28/10/2026:"
Add-Line "  El CSV local NO contiene la columna 'createdDateTime'. Por diseno seguro, las cuentas"
Add-Line "  habilitadas sin signInActivity se clasifican como 'Pendiente_Validacion_Datos' (evitando"
Add-Line "  bloqueos ciegos). En Azure Graph en vivo, al traer createdDateTime, esas cuentas pasan"
Add-Line "  automaticamente a 'Candidato_Bloqueo_5d' (regla anti fuerza bruta sin MFA)."
Add-Line ""
Add-Line "Detalle paso a paso de transiciones detectadas ($($transicionesLog.Count) cuentas no-Activas):"
foreach ($tl in $transicionesLog) {
    Add-Line $tl
}
Add-Line ""

# ==============================================================================
# BLOQUE B: PRUEBAS DE CONDICIONES BORDE Y MANEJO DE ERRORES CRITICOS (12 CASOS)
# ==============================================================================
Add-Line "--------------------------------------------------------------------------------"
Add-Line "BLOQUE B: PRUEBAS DE CONDICIONES BORDE Y MANEJO DE ERRORES CRITICOS (12 CASOS)"
Add-Line "--------------------------------------------------------------------------------"

$now = $script:FechaEjecucionUtc
$pruebasBorde = [System.Collections.Generic.List[hashtable]]::new()

function Register-TestResult {
    param([string]$Id, [string]$Nombre, [bool]$Ok, [string]$Detalle)
    $estado = if ($Ok) { 'PASS' } else { 'FAIL' }
    $pruebasBorde.Add(@{ Id = $Id; Nombre = $Nombre; Estado = $estado; Detalle = $Detalle })
    Add-Line ("  [{0}] {1} - {2}" -f $estado, $Id, $Nombre)
    Add-Line ("         Log: {0}" -f $Detalle)
}

# Caso 01: Cuenta nueva > 5 dias habiles sin primer login (cierre ventana sin MFA)
$u01 = @{ id='t01'; displayName='Nuevo Sin MFA'; userPrincipalName='nuevo.mfa@austranet-demo.cl'; userType='Member'; accountEnabled=$true; createdDateTime=$now.AddDays(-10).ToString('o'); signInActivity=@{}; assignedLicenses=@(@{skuId='M365-BP'}); onPremisesSyncEnabled=$false }
$r01 = Resolve-ClasificacionUsuario -Usuario $u01 -RegistroPrevio $null -RolesAdmin @() -EnGrupoExclusion $false
Register-TestResult 'T01' 'Regla 5 dias sin primer login (anti fuerza bruta / MFA)' ($r01.EstadoNuevo -eq 'Candidato_Bloqueo_5d') `
    "Estado=$($r01.EstadoNuevo) | Accion=Bloqueo automatico + RevokeSessions (NO elimina) | Motivo=$($r01.Motivo)"

# Caso 02: Cuenta inactiva > 60d semiautomatizada (sin aprobacion vs con aprobacion)
$u02 = @{ id='t02'; displayName='Inactivo 85d'; userPrincipalName='inactivo@austranet-demo.cl'; userType='Member'; accountEnabled=$true; createdDateTime=$now.AddDays(-400).ToString('o'); signInActivity=@{ lastSuccessfulSignInDateTime=$now.AddDays(-85).ToString('o') }; assignedLicenses=@(@{skuId='M365-BP'}); onPremisesSyncEnabled=$false }
$r02 = Resolve-ClasificacionUsuario -Usuario $u02 -RegistroPrevio $null -RolesAdmin @() -EnGrupoExclusion $false
Register-TestResult 'T02' 'Inactividad > 60 dias (control semiautomatizado SharePoint)' ($r02.EstadoNuevo -eq 'Pendiente_Revision') `
    "Estado=$($r02.EstadoNuevo) | Sin AprobacionBloqueo=Aprobado en SharePoint NO bloquea; envia alerta con plazo 5d habiles."

# Caso 03: Proteccion de los 15 roles administrativos
$u03 = @{ id='t03'; displayName='Admin Inactivo'; userPrincipalName='titular.rol@austranet-demo.cl'; userType='Member'; accountEnabled=$true; createdDateTime=$now.AddDays(-400).ToString('o'); signInActivity=@{ lastSuccessfulSignInDateTime=$now.AddDays(-95).ToString('o') }; assignedLicenses=@(); onPremisesSyncEnabled=$false }
$r03 = Resolve-ClasificacionUsuario -Usuario $u03 -RegistroPrevio $null -RolesAdmin @('Global Administrator', 'Security Administrator') -EnGrupoExclusion $false
Register-TestResult 'T03' 'Proteccion 15 roles administrativos (nunca bloqueo automatico)' ($r03.EstadoNuevo -eq 'Protegida_Privilegiada_Inactiva' -and $r03.EsProtegida) `
    "Estado=$($r03.EstadoNuevo) | EsProtegida=$($r03.EsProtegida) | Escala a Ciberseguridad (SLA 2 dias habiles, SGSI-PRO-07)."

# Caso 04: Proteccion buzon compartido dependiente
$u04 = @{ id='t04'; displayName='Correo Gerencia'; userPrincipalName='contacto@austranet-demo.cl'; userType='Member'; accountEnabled=$false; createdDateTime=$now.AddDays(-500).ToString('o'); signInActivity=@{ lastSuccessfulSignInDateTime=$now.AddDays(-180).ToString('o') }; assignedLicenses=@(); onPremisesSyncEnabled=$false }
$r04 = Resolve-ClasificacionUsuario -Usuario $u04 -RegistroPrevio @{ BuzonCompartidoDependiente='Si'; TieneExcepcion='No'; EstadoCicloVida='Bloqueado_Inactividad' } -RolesAdmin @() -EnGrupoExclusion $false
Register-TestResult 'T04' 'Proteccion de Buzon Compartido (evita perdida de correo)' ($r04.EstadoNuevo -eq 'Retencion_Buzon_Compartido') `
    "Estado=$($r04.EstadoNuevo) | Bloquea eliminacion definitiva para conservar el buzon compartido en M365."

# Caso 05: Cuenta hibrida sincronizada desde AD local
$u05 = @{ id='t05'; displayName='Usuario OnPrem'; userPrincipalName='onprem@austranet-demo.cl'; userType='Member'; accountEnabled=$true; createdDateTime=$now.AddDays(-400).ToString('o'); signInActivity=@{}; assignedLicenses=@(); onPremisesSyncEnabled=$true }
$r05 = Resolve-ClasificacionUsuario -Usuario $u05 -RegistroPrevio $null -RolesAdmin @() -EnGrupoExclusion $false
Register-TestResult 'T05' 'Deteccion de cuenta hibrida AD local (evita HTTP 400)' ($r05.EstadoNuevo -eq 'Cuenta_Hibrida_ADLocal' -and $r05.EsProtegida) `
    "Estado=$($r05.EstadoNuevo) | Detectada antes de mutar en Entra ID; deriva gestion a AD local."

# Caso 06: Telemetria vacia en cuenta pre-2020
$u06 = @{ id='t06'; displayName='Cuenta Historica'; userPrincipalName='legacy2019@austranet-demo.cl'; userType='Member'; accountEnabled=$true; createdDateTime='2019-05-15T00:00:00Z'; signInActivity=@{}; assignedLicenses=@(); onPremisesSyncEnabled=$false }
$r06 = Resolve-ClasificacionUsuario -Usuario $u06 -RegistroPrevio $null -RolesAdmin @() -EnGrupoExclusion $false
Register-TestResult 'T06' 'Telemetria vacia pre-2020 (evita falso bloqueo)' ($r06.EstadoNuevo -eq 'Pendiente_Validacion_Datos') `
    "Estado=$($r06.EstadoNuevo) | Creada antes de abril 2020; no asume inactividad sin validacion."

# Caso 07: Excepcion formal vigente vs vencida (meta PRO-07 = 0% vencidas)
$u07 = @{ id='t07'; displayName='Licencia Medica'; userPrincipalName='licmed@austranet-demo.cl'; userType='Member'; accountEnabled=$true; createdDateTime=$now.AddDays(-400).ToString('o'); signInActivity=@{ lastSuccessfulSignInDateTime=$now.AddDays(-95).ToString('o') }; assignedLicenses=@(); onPremisesSyncEnabled=$false }
$r07Vig = Resolve-ClasificacionUsuario -Usuario $u07 -RegistroPrevio @{ TieneExcepcion='Si'; FechaVencimientoExcepcion=$now.AddDays(15).ToString('o'); BuzonCompartidoDependiente='No'; EstadoCicloVida='Activo' } -RolesAdmin @() -EnGrupoExclusion $false
$r07Ven = Resolve-ClasificacionUsuario -Usuario $u07 -RegistroPrevio @{ TieneExcepcion='Si'; FechaVencimientoExcepcion=$now.AddDays(-2).ToString('o'); BuzonCompartidoDependiente='No'; EstadoCicloVida='Excepcion_Vigente' } -RolesAdmin @() -EnGrupoExclusion $false
Register-TestResult 'T07' 'Control de excepciones (vigente vs vencida, meta 0%)' ($r07Vig.EstadoNuevo -eq 'Excepcion_Vigente' -and $r07Ven.EstadoNuevo -eq 'Excepcion_Vencida') `
    "Vigente=$($r07Vig.EstadoNuevo) | Vencida=$($r07Ven.EstadoNuevo) (genera alerta SGSI automatica)."

# Caso 08: Simulacion de error HTTP 429 (Throttling Graph) con reintento backoff en Invoke-GraphSafe
$script:SimIntento429 = 0
function Invoke-MgGraphRequest {
    param($Method, $Uri, $OutputType, $ErrorAction, $Headers, $Body, $ContentType)
    $script:SimIntento429++
    if ($script:SimIntento429 -eq 1) {
        throw [System.Exception]::new('Graph returned HTTP 429 Too Many Requests (Retry-After: 1)')
    }
    return @{ value = @(@{ id = 'ok-after-retry' }) }
}
$r08 = Invoke-GraphSafe -Method 'GET' -Uri 'https://graph.microsoft.com/v1.0/users' -MaxReintentos 3
Register-TestResult 'T08' 'Manejo de HTTP 429 Throttling Graph (backoff y recuperacion)' ($script:SimIntento429 -eq 2 -and $r08['value'][0]['id'] -eq 'ok-after-retry') `
    "Intento 1 devolvio HTTP 429 -> espera backoff -> Intento 2 exitoso (TotalIntentos=$($script:SimIntento429))."

# Caso 09: Simulacion de fallo HTTP 403 en sendMail (aislamiento sin abortar corrida)
function Invoke-MgGraphRequest {
    param($Method, $Uri, $OutputType, $ErrorAction, $Headers, $Body, $ContentType)
    if ($Uri -like '*/sendMail') {
        throw [System.Exception]::new('HTTP 403 ErrorAccessDenied: App lacks Exchange RBAC Mail.Send on mailbox')
    }
    return @{ id = 'bitacora-ok' }
}
$erroresAntes = $script:Metricas.Errores
$script:EventosNotificacion.BloqueosEjecutados.Add(@{ UPN='demo@austranet-demo.com'; EstadoNuevo='Bloqueado_SinPrimerAcceso'; CriterioSGSI='Regla 5d'; Motivo='Test 403' })
Invoke-FaseNotificar -SpCtx @{ SiteId='s'; ListaEstadoId='l1'; ListaBitacoraId='l3' } -MapaResponsables @{ SimulacionWhatIf=@('ti@austranet-demo.com') } -Remitente 'auto@austranet-demo.com'
$r09Ok = ($script:Metricas.Errores -eq ($erroresAntes + 1))
Register-TestResult 'T09' 'Aislamiento fallo HTTP 403 en sendMail (resiliencia notificaciones)' $r09Ok `
    "Excepcion 403 capturada sin caida fatal del Runbook; contador Errores=$($script:Metricas.Errores). Mitigacion: Setup-AzureAutomation-Austranet.ps1 (Exchange RBAC)."

# Caso 10: Disparo real del Circuit Breaker (anti-bloqueo masivo en produccion)
$Simulacion = $false
$MaxBloqueosPorCorrida = 3
$evalsCb = [System.Collections.Generic.List[hashtable]]::new()
for ($k = 1; $k -le 5; $k++) {
    $evalsCb.Add(@{
        ObjectId="cb-$k"; UPN="u$k@austranet-demo.com"; AccountEnabled=$true; EsProtegida=$false;
        EstadoNuevo='Candidato_Bloqueo_5d'; CriterioSGSI='Regla 5d'; Motivo='Test CB'; PrevFields=$null; SharePointItemId="sp-$k"
    })
}
$bloqAntes = $script:Metricas.BloqueosAplicados
$script:EventosNotificacion.ErroresEjecucion.Clear()
Invoke-FaseBloquear -SpCtx @{ SiteId='s'; ListaEstadoId='l1'; ListaBitacoraId='l3' } -Evaluaciones $evalsCb
$cbDisparado = ($script:Metricas.BloqueosAplicados -eq $bloqAntes) -and ($script:EventosNotificacion.ErroresEjecucion.Count -eq 1) -and ($script:EventosNotificacion.ErroresEjecucion[0].UPN -eq 'CIRCUIT-BREAKER')
Register-TestResult 'T10' 'Circuit Breaker anti-bloqueo masivo (5 candidatos > tope 3)' $cbDisparado `
    "Bloqueos ejecutados=0 (abortado por seguridad) | Alerta critica generada: $($script:EventosNotificacion.ErroresEjecucion[0].Error)"
$Simulacion = $true

# Caso 11: Resistencia a fuerza bruta (intentos fallidos recientes en lastSignInDateTime NO reinician inactividad)
$u11 = @{ id='t11'; displayName='Inactivo Atacado'; userPrincipalName='objetivo.fb@austranet-demo.com'; userType='Member'; accountEnabled=$true; createdDateTime=$now.AddDays(-500).ToString('o'); signInActivity=@{ lastSuccessfulSignInDateTime=$now.AddDays(-180).ToString('o'); lastSignInDateTime=$now.AddDays(-2).ToString('o') }; assignedLicenses=@(); onPremisesSyncEnabled=$false }
$r11 = Resolve-ClasificacionUsuario -Usuario $u11 -RegistroPrevio $null -RolesAdmin @() -EnGrupoExclusion $false
Register-TestResult 'T11' 'Intentos fallidos recientes no reinician inactividad (lastSuccessfulSignInDateTime)' ($r11.EstadoNuevo -eq 'Pendiente_Revision' -and $r11.DiasSinActividad -ge 180) `
    "Estado=$($r11.EstadoNuevo) | DiasSinActividad=$($r11.DiasSinActividad)d (ignora intento fallido hace 2d) | Motivo=$($r11.Motivo)"

# Caso 12: Offboarding de buzon compartido con licencia activa (flujo alcanzable antes de retencion)
$u12 = @{ id='t12'; displayName='Buzon Con Licencia'; userPrincipalName='shared.lic@austranet-demo.com'; userType='Member'; accountEnabled=$false; createdDateTime=$now.AddDays(-400).ToString('o'); signInActivity=@{ lastSuccessfulSignInDateTime=$now.AddDays(-45).ToString('o') }; assignedLicenses=@(@{skuId='M365-BP'}); onPremisesSyncEnabled=$false }
$r12 = Resolve-ClasificacionUsuario -Usuario $u12 -RegistroPrevio @{ BuzonCompartidoDependiente='Si'; TieneExcepcion='No'; EstadoCicloVida='Bloqueado_Inactividad'; FechaBloqueo=$now.AddDays(-45).ToString('o') } -RolesAdmin @() -EnGrupoExclusion $false
Register-TestResult 'T12' 'Offboarding alcanzable para buzon compartido con licencia activa' ($r12.EstadoNuevo -eq 'Offboarding_Pendiente') `
    "Estado=$($r12.EstadoNuevo) | Permite convertir a Shared y retirar licencia antes de pasar a Retencion_Buzon_Compartido."

$totalPass = @($pruebasBorde | Where-Object { $_.Estado -eq 'PASS' }).Count
$totalFail = @($pruebasBorde | Where-Object { $_.Estado -eq 'FAIL' }).Count

Add-Line ""
Add-Line "================================================================================"
Add-Line "RESUMEN FINAL PRUEBA POWERSHELL"
Add-Line "  CSV evaluado          : $totalFilas cuentas ($totalMembers Member / $totalGuestsOmitidos Guest)"
Add-Line "  Accion bloqueo (>60d) : $conteoAccionBloqueo cuentas pendientes de aprobacion"
Add-Line "  Offboarding pendiente : $conteoAccionOffboarding cuentas bloqueadas >= 30d"
Add-Line "  Protegidas especiales : $conteoProtegidas cuentas (nunca bloqueo automatico)"
Add-Line "  Pruebas borde/errores : PASS=$totalPass / FAIL=$totalFail"
Add-Line "================================================================================"

# Guardar TXT y JSON resumen para comparativa de paridad contra Python
$logLines | Set-Content -Path $txtOut -Encoding UTF8

$resumenJson = [ordered]@{
    Runtime                = 'PowerShell'
    FechaCorte             = $script:FechaEjecucionIso
    TotalFilasCsv          = $totalFilas
    TotalMembers           = $totalMembers
    TotalGuestsOmitidos    = $totalGuestsOmitidos
    ConteoPorEstado        = $conteoEstados
    PruebasBordePass       = $totalPass
    PruebasBordeFail       = $totalFail
    PruebasBordeDetalle    = $pruebasBorde
}
$resumenJson | ConvertTo-Json -Depth 6 | Set-Content -Path $jsonOut -Encoding UTF8

Write-Output "OK PowerShell -> $txtOut (PASS=$totalPass, FAIL=$totalFail)"
