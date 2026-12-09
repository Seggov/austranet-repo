#!/usr/bin/env python3
"""
Runbook de Azure Automation (Python 3.10+) para Gobernanza del Ciclo de Vida
de Identidades y Control MFA en Microsoft Entra ID — Austranet SpA (ISO/IEC 27001:2022).

Disenado especificamente para ejecutarse de forma desatendida en Azure Automation Account:
  - Cero dependencias externas obligatorias (100% biblioteca estandar de Python 3.10+):
    no requiere subir paquetes .whl a Azure Automation para correr en produccion.
  - Autenticacion Zero-Secrets via System-Assigned Managed Identity usando
    IDENTITY_ENDPOINT + IDENTITY_HEADER inyectados nativamente por Azure Automation.
  - Lectura nativa de Azure Automation Variables via modulo 'automationassets'.
  - Misma maquina de estados limpia y 3 listas de SharePoint que la version PowerShell:
      1) SGSI_EstadoIdentidades
      2) SGSI_ResponsablesNotificacion
      3) SGSI_BitacoraAuditoria
  - Cumple SGSI-POL-04, SGSI-PRO-06, SGSI-PRO-07, SGSI-POL-03, Leyes 21.663 / 21.719
    y controles ISO/IEC 27001:2022 (A.5.15-A.5.18, A.8.2, A.8.3, A.8.5, A.8.15; Cl. 9.1/9.2).

Seguridad: --simulacion true activado por defecto para evitar cambios accidentales.
"""

from __future__ import annotations

import argparse
import email.utils
import html
import json
import os
import re
import shlex
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import automationassets  # type: ignore  # Modulo nativo en Azure Automation Python Runbooks
    ES_AZURE_AUTOMATION = True
except ImportError:
    automationassets = None
    ES_AZURE_AUTOMATION = False

# ==============================================================================
# CONSTANTES DE GOBERNANZA (15 ROLES ADMINISTRATIVOS ACORDADOS + FECHA TELEMETRIA)
# ==============================================================================
ROLES_ADMIN_PROTEGIDOS: Set[str] = {
    "Authentication Administrator",
    "Authentication Policy Administrator",
    "Billing Administrator",
    "Conditional Access Administrator",
    "Exchange Administrator",
    "Exchange Recipient Administrator",
    "External ID User Flow Administrator",
    "External ID User Flow Attribute Administrator",
    "Global Administrator",
    "Helpdesk Administrator",
    "Privileged Authentication Administrator",
    "Security Administrator",
    "Service Support Administrator",
    "SharePoint Administrator",
    "User Administrator",
}

PREFIJOS_EXCLUSION_DEFAULT: List[str] = [
    "adm-", "admin", "svc-", "service", "breakglass", "emergencia",
    "soporte", "support", "alerta", "backup", "sync", "synch",
]

# Entra ID registra signInActivity desde abril 2020 y lastSuccessfulSignInDateTime desde diciembre 2023
FECHA_INICIO_TELEMETRIA_ENTRA = datetime(2020, 4, 1, 0, 0, 0, tzinfo=timezone.utc)
FECHA_INICIO_LAST_SUCCESSFUL = datetime(2023, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
GRAPH_RESOURCE = "https://graph.microsoft.com/"
GRAPH_BASE = "https://graph.microsoft.com/v1.0"


# ==============================================================================
# UTILIDADES DE LOGGING, PRIVACIDAD (LEY 21.719 / NDA), FECHAS Y CONFIG AZURE
# ==============================================================================
def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in ("1", "true", "t", "yes", "y", "si", "sí"):
        return True
    if s in ("0", "false", "f", "no", "n"):
        return False
    raise argparse.ArgumentTypeError(f"Valor booleano invalido: '{value}'")


def mask_upn(upn: Optional[str]) -> str:
    """Enmascara UPN en logs de consola Azure Automation para proteger PII (NDA / Ley 21.719)."""
    if not upn or not upn.strip():
        return "<vacio>"
    parts = upn.strip().split("@")
    if len(parts) != 2:
        return "***"
    local, domain = parts
    vis = local[:1] if len(local) <= 2 else local[:2]
    return f"{vis}***@{domain}"


def parse_iso_utc(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def dias_habiles_transcurridos(inicio_utc: datetime, fin_utc: datetime) -> int:
    """Cuenta dias habiles (lunes a viernes) entre inicio_utc y fin_utc."""
    if fin_utc <= inicio_utc:
        return 0
    actual = inicio_utc.date() + timedelta(days=1)
    limite = fin_utc.date()
    habiles = 0
    while actual <= limite:
        if actual.weekday() < 5:  # 0=Lun .. 4=Vie
            habiles += 1
        actual += timedelta(days=1)
    return habiles


def get_config_value(param_value: str, automation_var_name: str, default: str = "") -> str:
    """Prioridad: 1) Argumento del Runbook -> 2) Azure Automation Variable -> 3) Default."""
    if param_value and param_value.strip():
        return param_value.strip()
    if ES_AZURE_AUTOMATION and automation_var_name:
        try:
            val = automationassets.get_automation_variable(automation_var_name)
            if val is not None and str(val).strip():
                return str(val).strip()
        except Exception:
            pass
    env_val = os.environ.get(automation_var_name, "").strip()
    if env_val:
        return env_val
    return default


# ==============================================================================
# AUTENTICACION ZERO-SECRETS (MANAGED IDENTITY EN AZURE AUTOMATION)
# ==============================================================================
def get_graph_token_managed_identity(timeout_sec: int = 30) -> str:
    """
    Obtiene un token Bearer para Microsoft Graph usando la System-Assigned Managed Identity
    de Azure Automation Account sin librerias externas ni secretos.
    """
    endpoint = os.environ.get("IDENTITY_ENDPOINT")
    header = os.environ.get("IDENTITY_HEADER")

    if endpoint and header:
        sep = "&" if "?" in endpoint else "?"
        candidate_queries = [
            urllib.parse.urlencode({"resource": GRAPH_RESOURCE}),
            urllib.parse.urlencode({"resource": GRAPH_RESOURCE, "api-version": "2019-08-01"}),
        ]
        last_err: Optional[Exception] = None
        for idx, query in enumerate(candidate_queries):
            url = f"{endpoint}{sep}{query}"
            req = urllib.request.Request(
                url,
                headers={"X-IDENTITY-HEADER": header, "Metadata": "true"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                token = data.get("access_token")
                if not token:
                    raise RuntimeError("IDENTITY_ENDPOINT no devolvio access_token.")
                return str(token)
            except urllib.error.HTTPError as err:
                last_err = err
                if err.code == 400 and idx == 0:
                    continue
                raise
        if last_err:
            raise last_err

    # Fallback opcional si corre en otro host Azure con azure-identity instalado
    try:
        from azure.identity import ManagedIdentityCredential  # type: ignore

        cred = ManagedIdentityCredential()
        return cred.get_token("https://graph.microsoft.com/.default").token
    except Exception as exc:
        raise RuntimeError(
            "No se detecto IDENTITY_ENDPOINT/IDENTITY_HEADER de Azure Automation Managed Identity. "
            "Habilita System-Assigned Managed Identity en la Automation Account o usa --modo-interactivo true para pruebas locales."
        ) from exc


def get_graph_token_interactive(tenant_id: str = "", client_id: str = "") -> str:
    """
    Solo para pruebas locales de TI. No usar en produccion.
    Soporta: 1) Variable AZURE_GRAPH_TOKEN -> 2) azure-identity InteractiveBrowserCredential / AzureCliCredential.
    """
    env_token = os.environ.get("AZURE_GRAPH_TOKEN", "").strip()
    if env_token:
        return env_token

    scopes = [
        "User.ReadWrite.All",
        "AuditLog.Read.All",
        "GroupMember.Read.All",
        "RoleManagement.Read.Directory",
        "Sites.ReadWrite.All",
        "Mail.Send",
        "Policy.Read.All",
        "UserAuthenticationMethod.Read.All",
        "Reports.Read.All",
    ]
    try:
        from azure.identity import InteractiveBrowserCredential  # type: ignore

        kwargs: Dict[str, Any] = {}
        if tenant_id:
            kwargs["tenant_id"] = tenant_id
        if client_id:
            kwargs["client_id"] = client_id
        cred = InteractiveBrowserCredential(**kwargs)
        return cred.get_token(*[f"https://graph.microsoft.com/{s}" for s in scopes]).token
    except ImportError as exc:
        raise RuntimeError(
            "Modo interactivo local requiere 'pip install azure-identity' o definir la variable de entorno AZURE_GRAPH_TOKEN."
        ) from exc


# ==============================================================================
# CLIENTE MICROSOFT GRAPH RESILIENTE (PAGINACION + REINTENTOS 429/503/504)
# ==============================================================================
class GraphClient:
    def __init__(self, access_token: str, run_id: str) -> None:
        self.access_token = access_token
        self.run_id = run_id

    def log(self, mensaje: str, nivel: str = "INFO") -> None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        line = f"[{ts}][{self.run_id}][{nivel}] {mensaje}"
        if nivel == "ERROR":
            print(line, file=sys.stderr, flush=True)
        else:
            print(line, flush=True)

    def request(
        self,
        method: str,
        url: str,
        body: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        max_retries: int = 5,
    ) -> Optional[Dict[str, Any]]:
        full_url = url if url.startswith("http") else f"{GRAPH_BASE}{url}"
        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Accept": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)

        data_bytes: Optional[bytes] = None
        if body is not None:
            data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"

        for intento in range(1, max_retries + 2):
            req = urllib.request.Request(full_url, data=data_bytes, headers=headers, method=method.upper())
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                    if not raw:
                        return None
                    return json.loads(raw.decode("utf-8"))
            except urllib.error.HTTPError as err:
                status = err.code
                err_body = ""
                try:
                    err_body = err.read().decode("utf-8", errors="ignore")
                except Exception:
                    pass

                if status in (429, 500, 502, 503, 504) and intento <= max_retries:
                    retry_after = err.headers.get("Retry-After") if err.headers else None
                    wait_sec = min(60, 2 ** intento)
                    if retry_after:
                        ra_clean = retry_after.strip()
                        if ra_clean.isdigit():
                            wait_sec = min(120, max(1, int(ra_clean)))
                        else:
                            try:
                                dt_ra = email.utils.parsedate_to_datetime(ra_clean)
                                if dt_ra.tzinfo is None:
                                    dt_ra = dt_ra.replace(tzinfo=timezone.utc)
                                delta_s = int((dt_ra - datetime.now(timezone.utc)).total_seconds())
                                wait_sec = min(120, max(1, delta_s))
                            except Exception:
                                pass
                    self.log(
                        f"Graph HTTP {status} en {method} {full_url}. Reintento {intento}/{max_retries} en {wait_sec}s...",
                        "WARN",
                    )
                    time.sleep(wait_sec)
                    continue
                raise RuntimeError(f"Graph HTTP {status} en {method} {full_url}: {err_body[:500]}") from err
            except (urllib.error.URLError, TimeoutError, OSError) as net_err:
                if intento <= max_retries:
                    wait_sec = min(60, 2 ** intento)
                    self.log(
                        f"Error transitorio de red en {method} {full_url} ({net_err}). Reintento {intento}/{max_retries} en {wait_sec}s...",
                        "WARN",
                    )
                    time.sleep(wait_sec)
                    continue
                raise RuntimeError(f"Fallo de red en {method} {full_url} tras {max_retries} reintentos: {net_err}") from net_err
        return None

    def get_all_pages(self, url: str, extra_headers: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        next_url: Optional[str] = url
        while next_url:
            resp = self.request("GET", next_url, extra_headers=extra_headers)
            if resp and isinstance(resp.get("value"), list):
                items.extend(resp["value"])
            next_url = resp.get("@odata.nextLink") if resp else None
        return items


# ==============================================================================
# MOTOR DE CLASIFICACION Y GOBERNANZA (MAQUINA DE ESTADOS UNIFICADA)
# ==============================================================================
def evaluar_actividad_usuario(usuario: Dict[str, Any], ahora_utc: datetime) -> Dict[str, Any]:
    """
    Evalua signInActivity siguiendo guia oficial de Microsoft Learn:
      - Prioriza lastSuccessfulSignInDateTime (cubre logins exitosos interactivos y no interactivos;
        ignora intentos fallidos / ataques de fuerza bruta en lastSignInDateTime).
      - Para cuentas historicas anteriores a dic-2023 (sin backfill de lastSuccessfulSignInDateTime),
        usa el ultimo registro previo a dic-2023.
      - Si solo existen intentos posteriores a dic-2023 sin ningun login exitoso, marca solo_intentos_fallidos.
    """
    s = usuario.get("signInActivity") or {}
    dt_exitoso = parse_iso_utc(s.get("lastSuccessfulSignInDateTime"))
    dt_interactivo = parse_iso_utc(s.get("lastSignInDateTime"))
    dt_no_interact = parse_iso_utc(s.get("lastNonInteractiveSignInDateTime"))

    intentos = [d for d in (dt_interactivo, dt_no_interact) if d is not None]
    ultimo_intento = max(intentos) if intentos else None

    ultima: Optional[datetime] = None
    solo_intentos_fallidos = False
    intentos_fallidos_posteriores = False

    if dt_exitoso is not None:
        ultima = dt_exitoso
        if ultimo_intento is not None and ultimo_intento > dt_exitoso:
            intentos_fallidos_posteriores = True
    elif ultimo_intento is not None:
        intentos_pre2024 = [d for d in intentos if d < FECHA_INICIO_LAST_SUCCESSFUL]
        if intentos_pre2024:
            ultima = max(intentos_pre2024)
            if ultimo_intento >= FECHA_INICIO_LAST_SUCCESSFUL:
                intentos_fallidos_posteriores = True
        else:
            solo_intentos_fallidos = True
            intentos_fallidos_posteriores = True

    dias_inact = max(0, (ahora_utc - ultima).days) if ultima is not None else None

    return {
        "tiene_actividad": ultima is not None,
        "solo_intentos_fallidos": solo_intentos_fallidos,
        "intentos_fallidos_posteriores": intentos_fallidos_posteriores,
        "ultima_actividad_utc": ultima,
        "dias_sin_actividad": dias_inact,
    }


def es_cuenta_especial_por_prefijo(upn: str, display_name: str, prefijos: List[str]) -> bool:
    local = (upn or "").lower().split("@", 1)[0]
    d = (display_name or "").lower()
    for pref in prefijos:
        p = pref.strip().lower()
        if not p:
            continue
        esc = re.escape(p)
        if local.startswith(p) or re.search(rf"(^|[._-]){esc}", local) or re.search(rf"\b{esc}", d):
            return True
    return False


def clasificar_usuario(
    usuario: Dict[str, Any],
    registro_previo: Optional[Dict[str, Any]],
    roles_admin: List[str],
    en_grupo_exclusion: bool,
    ahora_utc: datetime,
    cfg: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Maquina de estados limpia (sin ambiguedad de 'cuarentena'):
      Activo | Excepcion_Vigente | Excepcion_Vencida | Alerta_Preventiva |
      Pendiente_Revision | Candidato_Bloqueo_5d | Bloqueado_SinPrimerAcceso |
      Bloqueado_Inactividad | Offboarding_Pendiente | Offboarding_Completado |
      Retencion_Buzon_Compartido | Pendiente_Eliminacion | Eliminado |
      Protegida_Privilegiada_Inactiva | Protegida_Servicio_Inactiva |
      Pendiente_Validacion_Datos | Cuenta_Hibrida_ADLocal
    """
    uid = str(usuario.get("id", ""))
    upn = str(usuario.get("userPrincipalName", ""))
    dn = str(usuario.get("displayName", ""))
    user_type = str(usuario.get("userType", ""))
    enabled = bool(usuario.get("accountEnabled", False))
    creacion_utc = parse_iso_utc(usuario.get("createdDateTime"))
    es_hibrida = bool(usuario.get("onPremisesSyncEnabled", False))
    licencias = [str(lic.get("skuId")) for lic in (usuario.get("assignedLicenses") or []) if lic.get("skuId")]

    act = evaluar_actividad_usuario(usuario, ahora_utc)
    es_privilegiada = len(roles_admin) > 0
    es_prefijo = es_cuenta_especial_por_prefijo(upn, dn, cfg["prefijos_exclusion"])
    buzon_compartido = bool(registro_previo and str(registro_previo.get("BuzonCompartidoDependiente", "")) == "Si")

    if user_type == "Guest":
        tipo_cuenta = "Invitado_Externo"
    elif es_privilegiada:
        tipo_cuenta = "Cuenta_Privilegiada"
    elif buzon_compartido:
        tipo_cuenta = "Buzon_Compartido"
    elif en_grupo_exclusion or es_prefijo:
        tipo_cuenta = "Cuenta_Servicio_o_Excluida"
    else:
        tipo_cuenta = "Colaborador_Interno"

    tiene_excepcion_vigente = False
    excepcion_vencida = False
    if registro_previo and str(registro_previo.get("TieneExcepcion", "")) == "Si":
        vence_utc = parse_iso_utc(registro_previo.get("FechaVencimientoExcepcion"))
        if vence_utc is not None and vence_utc >= ahora_utc:
            tiene_excepcion_vigente = True
        else:
            excepcion_vencida = True

    estado_previo = str(registro_previo.get("EstadoCicloVida", "SinRegistro")) if registro_previo else "SinRegistro"
    fecha_bloqueo_prev = parse_iso_utc(registro_previo.get("FechaBloqueo")) if registro_previo else None

    estado_nuevo = "Activo"
    criterio = "SGSI-POL-04 Operacion Normal"
    motivo = ""
    dias_bloqueado = 0

    if es_hibrida:
        estado_nuevo = "Cuenta_Hibrida_ADLocal"
        criterio = "Restriccion tecnica AD Connect"
        motivo = "Cuenta sincronizada desde AD local; gestionar bloqueo/baja en AD on-premise."
    elif tiene_excepcion_vigente:
        estado_nuevo = "Excepcion_Vigente"
        criterio = "SGSI-PRO-07 Excepcion Formal Aprobada"
        motivo = f"Excepcion vigente hasta {registro_previo.get('FechaVencimientoExcepcion', '')}."
    elif not enabled:
        base_bloq = fecha_bloqueo_prev or act["ultima_actividad_utc"] or creacion_utc
        dias_bloqueado = max(0, (ahora_utc - base_bloq).days) if base_bloq else 0
        licencias_retiradas = len(licencias) == 0

        if buzon_compartido:
            if (not licencias_retiradas) and estado_previo != "Retencion_Buzon_Compartido" and dias_bloqueado >= cfg["dias_bloqueo_offboarding"]:
                estado_nuevo = "Offboarding_Pendiente"
                criterio = "Microsoft M365 - Conversion Buzon Compartido y Retiro Licencias"
                motivo = f"Bloqueada hace {dias_bloqueado} dias con buzon compartido y {len(licencias)} licencia(s); convertir a Shared antes de retirar licencias."
            else:
                estado_nuevo = "Retencion_Buzon_Compartido"
                criterio = "Microsoft M365 - Conservacion Buzon Compartido"
                motivo = "Cuenta bloqueada protegida contra eliminacion para mantener activo su buzon compartido."
        else:
            if estado_previo == "Offboarding_Completado" and dias_bloqueado >= cfg["dias_bloqueo_eliminacion"]:
                estado_nuevo = "Pendiente_Eliminacion"
                criterio = "SGSI-PRO-06 Retencion Post-Bloqueo Cumplida"
                motivo = f"Cuenta bloqueada hace {dias_bloqueado} dias con offboarding completo; lista para validar eliminacion."
            elif dias_bloqueado >= cfg["dias_bloqueo_offboarding"] and (not licencias_retiradas or estado_previo != "Offboarding_Completado"):
                estado_nuevo = "Offboarding_Pendiente"
                criterio = "SGSI-PRO-06 / Optimizacion Licencias M365"
                motivo = f"Bloqueada hace {dias_bloqueado} dias con {len(licencias)} licencia(s) asignada(s) o respaldo pendiente."
            elif estado_previo == "Bloqueado_SinPrimerAcceso":
                estado_nuevo = "Bloqueado_SinPrimerAcceso"
                criterio = "SGSI-PRO-07 Regla 5 dias sin MFA"
                motivo = f"Permanece bloqueada por no completar primer inicio de sesion ({dias_bloqueado} dias bloqueada)."
            elif estado_previo == "Offboarding_Completado":
                estado_nuevo = "Offboarding_Completado"
                criterio = "SGSI-PRO-06 Periodo de Retencion"
                motivo = f"En retencion post-offboarding ({dias_bloqueado}/{cfg['dias_bloqueo_eliminacion']} dias)."
            else:
                estado_nuevo = "Bloqueado_Inactividad"
                criterio = "SGSI-PRO-06 Cuenta Deshabilitada"
                motivo = f"Cuenta deshabilitada en ventana de retencion ({dias_bloqueado} dias)."
    elif es_privilegiada or en_grupo_exclusion or es_prefijo:
        inactiva_esp = (not act["tiene_actividad"]) or (act["dias_sin_actividad"] > cfg["dias_inactividad_bloqueo"])
        if inactiva_esp:
            if es_privilegiada:
                estado_nuevo = "Protegida_Privilegiada_Inactiva"
                criterio = "SGSI-PRO-07 Cuenta Privilegiada Inactiva (SLA 2 dias habiles)"
                motivo = f"NO bloquear automaticamente. Roles: {', '.join(roles_admin)}. Requiere validacion de Ciberseguridad."
            else:
                estado_nuevo = "Protegida_Servicio_Inactiva"
                criterio = "SGSI-PRO-07 Cuenta Servicio/Excluida Inactiva (SLA 10 dias habiles)"
                motivo = "NO bloquear automaticamente. Validar dependencia tecnica o vigencia de exclusion."
        else:
            estado_nuevo = "Activo"
            criterio = "SGSI-PRO-06 Cuenta Especial Activa"
            motivo = "Cuenta protegida activa; sujeta a control MFA y revision semestral."
    elif user_type == "Guest":
        if (not act["tiene_actividad"]) or (act["dias_sin_actividad"] > cfg["dias_inactividad_invitados"]):
            estado_nuevo = "Pendiente_Eliminacion"
            criterio = "Fase 2 - Depuracion Invitados Externos"
            motivo = f"Invitado sin actividad sobre umbral ({cfg['dias_inactividad_invitados']} dias); sin offboarding."
        else:
            estado_nuevo = "Activo"
            criterio = "Fase 2 - Invitado Activo"
            motivo = "Invitado externo con actividad reciente."
    else:
        if not act["tiene_actividad"]:
            if creacion_utc is None:
                estado_nuevo = "Pendiente_Validacion_Datos"
                if act["solo_intentos_fallidos"]:
                    criterio = "Alerta Seguridad - Solo Intentos Fallidos Sin Acceso Exitoso"
                    motivo = "Existen intentos recientes en signInActivity pero CERO accesos exitosos registrados; validar posible fuerza bruta y fecha de creacion."
                else:
                    criterio = "Validacion de Integridad de Datos"
                    motivo = "Sin fecha de creacion ni signInActivity; validar manualmente."
            elif creacion_utc < FECHA_INICIO_TELEMETRIA_ENTRA:
                estado_nuevo = "Pendiente_Validacion_Datos"
                criterio = "Microsoft Learn - Cuenta Pre-2020 Sin Telemetria"
                motivo = f"Creada en {creacion_utc.strftime('%Y-%m-%d')} (anterior a telemetria Entra ID); revisar antes de bloquear."
            else:
                dias_creacion = (
                    dias_habiles_transcurridos(creacion_utc, ahora_utc)
                    if cfg["usar_dias_habiles_cuenta_nueva"]
                    else max(0, (ahora_utc - creacion_utc).days)
                )
                if dias_creacion >= cfg["dias_cuenta_nueva_sin_login"]:
                    estado_nuevo = "Candidato_Bloqueo_5d"
                    criterio = "SGSI-PRO-07 Regla 5 dias - Cierre Ventana Sin MFA"
                    tipo_d = "habiles" if cfg["usar_dias_habiles_cuenta_nueva"] else "corridos"
                    nota_f = " [Alerta: intentos fallidos detectados sin primer acceso exitoso]" if act["solo_intentos_fallidos"] else ""
                    motivo = f"Cuenta creada hace {dias_creacion} dias ({tipo_d}) sin primer login exitoso ni MFA registrado; riesgo de fuerza bruta.{nota_f}"
                else:
                    estado_nuevo = "Activo"
                    criterio = "SGSI-PRO-07 Cuenta Nueva en Plazo Inicial"
                    motivo = f"Cuenta nueva dentro del plazo inicial ({dias_creacion}/{cfg['dias_cuenta_nueva_sin_login']} dias)."
        elif act["dias_sin_actividad"] > cfg["dias_inactividad_bloqueo"]:
            estado_nuevo = "Excepcion_Vencida" if excepcion_vencida else "Pendiente_Revision"
            criterio = "SGSI-PRO-06 Inactividad > 60 dias"
            nota_f = " [Alerta: intentos fallidos recientes ignorados]" if act["intentos_fallidos_posteriores"] else ""
            motivo = f"Sin inicio de sesion exitoso hace {act['dias_sin_actividad']} dias (umbral: {cfg['dias_inactividad_bloqueo']}).{nota_f}"
        elif act["dias_sin_actividad"] >= cfg["dias_alerta_preventiva"]:
            estado_nuevo = "Alerta_Preventiva"
            criterio = "SGSI-PRO-07 Monitoreo Preventivo"
            motivo = f"Inactividad preventiva de {act['dias_sin_actividad']} dias (rango {cfg['dias_alerta_preventiva']}-{cfg['dias_inactividad_bloqueo']})."
        else:
            estado_nuevo = "Activo"
            criterio = "SGSI-POL-04 Conforme"
            motivo = f"Actividad reciente hace {act['dias_sin_actividad']} dias."

    return {
        "ObjectId": uid,
        "UPN": upn,
        "DisplayName": dn,
        "UserType": user_type,
        "TipoCuenta": tipo_cuenta,
        "AccountEnabled": enabled,
        "RolesAdmin": "; ".join(roles_admin),
        "EsProtegida": es_privilegiada or en_grupo_exclusion or es_prefijo or es_hibrida,
        "FechaCreacionIso": creacion_utc.strftime("%Y-%m-%dT%H:%M:%SZ") if creacion_utc else "",
        "UltimoLoginIso": act["ultima_actividad_utc"].strftime("%Y-%m-%dT%H:%M:%SZ") if act["ultima_actividad_utc"] else "",
        "DiasSinActividad": act["dias_sin_actividad"],
        "DiasBloqueado": dias_bloqueado,
        "CantidadLicencias": len(licencias),
        "LicenciasSkus": licencias,
        "EstadoAnterior": estado_previo,
        "EstadoNuevo": estado_nuevo,
        "CriterioSGSI": criterio,
        "Motivo": motivo,
        "ExcepcionVencida": excepcion_vencida,
    }


# ==============================================================================
# ORQUESTADOR PRINCIPAL DEL RUNBOOK PYTHON
# ==============================================================================
class GobernanzaRunbook:
    def __init__(self, graph: GraphClient, args: argparse.Namespace, cfg: Dict[str, Any]) -> None:
        self.graph = graph
        self.args = args
        self.cfg = cfg
        self.ahora_utc = datetime.now(timezone.utc)
        self.ahora_iso = self.ahora_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.run_id = graph.run_id
        self.sp_ctx: Dict[str, str] = {}
        self.admin_upn_fallback: Dict[str, str] = {}
        self.eventos: Dict[str, List[Dict[str, Any]]] = {
            "BloqueosEjecutados": [],
            "Inactivos60d": [],
            "PrivilegiadasInactivas": [],
            "ServiciosInactivos": [],
            "ExcepcionesVencidas": [],
            "OffboardingEjecutado": [],
            "EliminacionEjecutada": [],
            "AuditoriaMFA": [],
            "ErroresEjecucion": [],
        }
        self.metricas: Dict[str, Any] = {
            "RunId": self.run_id,
            "Fase": args.fase,
            "Modo": "SIMULACION" if args.simulacion else "PRODUCCION",
            "Entorno": "AzureAutomation_Python" if ES_AZURE_AUTOMATION else "Local_Python",
            "TotalEvaluados": 0,
            "ActivosConformes": 0,
            "AlertaPreventiva": 0,
            "CandidatosBloqueo5d": 0,
            "PendientesRevision60d": 0,
            "ExcepcionesVigentes": 0,
            "ExcepcionesVencidas": 0,
            "ProtegidasEspeciales": 0,
            "BloqueosAplicados": 0,
            "OffboardingAplicados": 0,
            "LicenciasRecuperadas": 0,
            "EliminacionesAplicadas": 0,
            "CorreosEnviados": 0,
            "Errores": 0,
        }

    # --- SharePoint 3 Listas via Microsoft Graph ---
    @staticmethod
    def normalize_sharepoint_site_url(site_url: str) -> str:
        raw = (site_url or "").strip()
        if not raw:
            return ""
        if "://" not in raw:
            raw = f"https://{raw}"
        parsed = urllib.parse.urlparse(raw)
        if not parsed.netloc:
            raise RuntimeError(f"URL de SharePoint invalida: {site_url}")
        path = parsed.path.rstrip("/")
        m = re.match(r"^/(sites|teams)/([^/]+)", path, flags=re.IGNORECASE)
        if m:
            path = f"/{m.group(1)}/{m.group(2)}"
        elif re.search(r"/(SitePages|Lists|Shared%20Documents|_layouts)(/|$)", path, flags=re.IGNORECASE):
            path = re.split(r"/(SitePages|Lists|Shared%20Documents|_layouts)(/|$)", path, maxsplit=1, flags=re.IGNORECASE)[0].rstrip("/")
        return f"{parsed.scheme}://{parsed.netloc}{path}"

    def init_sharepoint(self, site_url: str) -> None:
        clean_url = self.normalize_sharepoint_site_url(site_url)
        parsed = urllib.parse.urlparse(clean_url)
        path = parsed.path.rstrip("/")
        site_uri = f"/sites/{parsed.netloc}:{path}" if path else f"/sites/{parsed.netloc}"
        site = self.graph.request("GET", site_uri)
        if not site or not site.get("id"):
            raise RuntimeError(f"No se pudo resolver el sitio SharePoint: {site_url}")
        site_id = str(site["id"])

        listas = self.graph.get_all_pages(f"/sites/{site_id}/lists?$select=id,displayName,name")
        mapa: Dict[str, str] = {}
        for l in listas:
            if l.get("displayName"):
                mapa[str(l["displayName"])] = str(l["id"])
            if l.get("name"):
                mapa[str(l["name"])] = str(l["id"])

        for req_name in (self.args.lista_estado, self.args.lista_responsables, self.args.lista_bitacora):
            if req_name not in mapa:
                raise RuntimeError(
                    f"Falta la lista '{req_name}' en SharePoint ({site_url}). Ejecuta Setup-AzureAutomation-Austranet.ps1."
                )

        self.sp_ctx = {
            "SiteId": site_id,
            "ListaEstadoId": mapa[self.args.lista_estado],
            "ListaResponsablesId": mapa[self.args.lista_responsables],
            "ListaBitacoraId": mapa[self.args.lista_bitacora],
        }
        self.graph.log("SharePoint conectado y 3 listas SGSI validadas.", "OK")

    def get_sp_items(self, list_id: str) -> List[Dict[str, Any]]:
        return self.graph.get_all_pages(
            f"/sites/{self.sp_ctx['SiteId']}/lists/{list_id}/items?$expand=fields&$top=999"
        )

    def save_estado_sp(self, campos: Dict[str, Any], existing_item_id: str = "") -> str:
        if self.args.simulacion:
            return existing_item_id
        if not existing_item_id:
            creado = self.graph.request(
                "POST",
                f"/sites/{self.sp_ctx['SiteId']}/lists/{self.sp_ctx['ListaEstadoId']}/items",
                body={"fields": campos},
            )
            return str(creado["id"]) if creado else ""
        self.graph.request(
            "PATCH",
            f"/sites/{self.sp_ctx['SiteId']}/lists/{self.sp_ctx['ListaEstadoId']}/items/{existing_item_id}/fields",
            body=campos,
        )
        return existing_item_id

    def add_bitacora(
        self,
        object_id: str,
        upn: str,
        estado_ant: str,
        estado_nvo: str,
        accion: str,
        criterio: str,
        resultado: str,
        aprobador: str = "Automatizacion_SGSI",
        verif: str = "N/A",
        detalle: str = "",
    ) -> None:
        registro = {
            "Title": f"{self.run_id} | {accion}",
            "RunId": self.run_id,
            "FechaHoraUtc": self.ahora_iso,
            "Fase": self.args.fase,
            "ModoEjecucion": "Simulacion" if self.args.simulacion else "Produccion",
            "ObjectId": object_id,
            "UPN": upn,
            "EstadoAnterior": estado_ant,
            "EstadoNuevo": estado_nvo,
            "AccionEjecutada": accion,
            "CriterioSGSI": criterio,
            "Aprobador": aprobador,
            "Resultado": resultado,
            "VerificacionPostAccion": verif,
            "Detalle": detalle[:2000],
        }
        if self.args.simulacion and not getattr(self.args, "registrar_bitacora_en_simulacion", False):
            self.graph.log(f"[SIMULACION][BITACORA] {accion} | {mask_upn(upn)} | {estado_ant} -> {estado_nvo} ({resultado})", "INFO")
            return
        try:
            self.graph.request(
                "POST",
                f"/sites/{self.sp_ctx['SiteId']}/lists/{self.sp_ctx['ListaBitacoraId']}/items",
                body={"fields": registro},
            )
        except Exception as exc:
            self.graph.log(f"No se pudo escribir bitacora para {mask_upn(upn)}: {exc}", "ERROR")

    def get_mapa_responsables(self) -> Dict[str, List[str]]:
        items = self.get_sp_items(self.sp_ctx["ListaResponsablesId"])
        mapa: Dict[str, List[str]] = {}
        email_re = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
        for it in items:
            f = it.get("fields") or {}
            evento = str(f.get("Evento", "")).strip()
            raw_activo = f.get("Activo", True)
            try:
                activo = parse_bool(raw_activo)
            except Exception:
                activo = bool(raw_activo)
            correos_raw = str(f.get("CorreosDestino", ""))
            if activo and evento and correos_raw:
                dests = sorted({c.strip() for c in re.split(r"[,;]", correos_raw) if email_re.match(c.strip())})
                if dests:
                    mapa[evento] = dests
        return mapa

    # --- Inventario Entra ID, Roles y Grupos ---
    def get_miembros_grupo(self, group_id: str) -> Set[str]:
        gid = (group_id or "").strip()
        if not gid:
            return set()
        members = self.graph.get_all_pages(f"/groups/{urllib.parse.quote(gid, safe='')}/transitiveMembers?$select=id")
        return {str(m["id"]) for m in members if m.get("id")}

    def get_roles_admin(self) -> Dict[str, List[str]]:
        por_usuario: Dict[str, List[str]] = {}
        roles = self.graph.get_all_pages("/directoryRoles?$expand=members")
        for rol in roles:
            nombre = str(rol.get("displayName", ""))
            if nombre not in ROLES_ADMIN_PROTEGIDOS:
                continue
            for m in rol.get("members") or []:
                odata_type = str(m.get("@odata.type", "")).lower()
                uid = str(m.get("id", ""))
                if not uid:
                    continue
                # Excluir Service Principals / Managed Identities (no son usuarios humanos ni tienen MFA humano)
                if odata_type == "#microsoft.graph.serviceprincipal":
                    continue
                # Si el rol esta asignado a un grupo (role-assignable group), expandir sus usuarios humanos
                if odata_type == "#microsoft.graph.group":
                    try:
                        grp_users = self.graph.get_all_pages(
                            f"/groups/{urllib.parse.quote(uid, safe='')}/transitiveMembers/microsoft.graph.user?$select=id,userPrincipalName"
                        )
                        for gu in grp_users:
                            guid = str(gu.get("id", ""))
                            if not guid:
                                continue
                            por_usuario.setdefault(guid, [])
                            if nombre not in por_usuario[guid]:
                                por_usuario[guid].append(nombre)
                            if gu.get("userPrincipalName"):
                                self.admin_upn_fallback[guid] = str(gu["userPrincipalName"])
                    except Exception as exc:
                        self.graph.log(f"No se pudo expandir grupo con rol '{nombre}' ({uid}): {exc}", "WARN")
                    continue
                por_usuario.setdefault(uid, [])
                if nombre not in por_usuario[uid]:
                    por_usuario[uid].append(nombre)
                if m.get("userPrincipalName"):
                    self.admin_upn_fallback[uid] = str(m["userPrincipalName"])
        self.graph.log(f"Roles admin protegidos cargados: {len(por_usuario)} identidades humanas privilegiadas.", "INFO")
        return por_usuario

    def get_usuarios_alcance(self, piloto_set: Set[str]) -> List[Dict[str, Any]]:
        select = (
            "id,displayName,userPrincipalName,mail,userType,accountEnabled,"
            "createdDateTime,signInActivity,assignedLicenses,onPremisesSyncEnabled"
        )
        if self.args.solo_upn and self.args.solo_upn.strip():
            upn_q = urllib.parse.quote(self.args.solo_upn.strip(), safe="")
            self.graph.log(f"Prueba acotada a un solo UPN: {mask_upn(self.args.solo_upn)}", "WARN")
            u = self.graph.request("GET", f"/users/{upn_q}?$select={select}")
            return [u] if u else []

        # Microsoft Graph limita $top <= 500 cuando $select incluye signInActivity; 100 es seguro y pagina via @odata.nextLink
        filtro = "" if self.args.incluir_invitados_fase2 else "&$filter=userType%20eq%20'Member'"
        todos = self.graph.get_all_pages(f"/users?$select={select}&$top=100{filtro}")
        if self.args.grupo_piloto_id and self.args.grupo_piloto_id.strip():
            filtrados = [u for u in todos if str(u.get("id", "")) in piloto_set]
            self.graph.log(f"Grupo piloto activo: reducidos de {len(todos)} a {len(filtrados)} usuarios.", "WARN")
            return filtrados
        return todos

    # --- Fase 1: Detectar ---
    def fase_detectar(
        self,
        usuarios: List[Dict[str, Any]],
        mapa_estado_sp: Dict[str, Dict[str, Any]],
        roles_por_uid: Dict[str, List[str]],
        exclusion_set: Set[str],
    ) -> List[Dict[str, Any]]:
        self.graph.log(f"=== FASE DETECTAR ({len(usuarios)} cuentas en alcance) ===", "INFO")
        evaluaciones: List[Dict[str, Any]] = []

        for u in usuarios:
            try:
                self.metricas["TotalEvaluados"] += 1
                uid = str(u.get("id", ""))
                prev_item = mapa_estado_sp.get(uid)
                prev_fields = prev_item.get("fields") if prev_item else None
                prev_item_id = str(prev_item.get("id", "")) if prev_item else ""

                ev = clasificar_usuario(
                    usuario=u,
                    registro_previo=prev_fields,
                    roles_admin=roles_por_uid.get(uid, []),
                    en_grupo_exclusion=(uid in exclusion_set),
                    ahora_utc=self.ahora_utc,
                    cfg=self.cfg,
                )
                ev["SharePointItemId"] = prev_item_id
                ev["PrevFields"] = prev_fields
                evaluaciones.append(ev)

                est = ev["EstadoNuevo"]
                if est == "Activo":
                    self.metricas["ActivosConformes"] += 1
                elif est == "Alerta_Preventiva":
                    self.metricas["AlertaPreventiva"] += 1
                elif est == "Excepcion_Vigente":
                    self.metricas["ExcepcionesVigentes"] += 1
                elif est == "Excepcion_Vencida":
                    self.metricas["ExcepcionesVencidas"] += 1
                    self.eventos["ExcepcionesVencidas"].append(ev)
                elif est == "Candidato_Bloqueo_5d":
                    self.metricas["CandidatosBloqueo5d"] += 1
                elif est == "Pendiente_Revision":
                    self.metricas["PendientesRevision60d"] += 1
                    aprob_val = str(prev_fields.get("AprobacionBloqueo", "Pendiente")) if prev_fields else "Pendiente"
                    if aprob_val == "Rechazado":
                        ev["Motivo"] = f"{ev['Motivo']} [Bloqueo rechazado en SharePoint: formalizar excepcion con fecha de vencimiento]"
                    elif aprob_val != "Aprobado" and self.args.bloquear_inactivos_solo_con_aprobacion:
                        self.eventos["Inactivos60d"].append(ev)
                elif est == "Protegida_Privilegiada_Inactiva":
                    self.metricas["ProtegidasEspeciales"] += 1
                    self.eventos["PrivilegiadasInactivas"].append(ev)
                elif est == "Protegida_Servicio_Inactiva":
                    self.metricas["ProtegidasEspeciales"] += 1
                    self.eventos["ServiciosInactivos"].append(ev)

                campos: Dict[str, Any] = {
                    "Title": ev["UPN"],
                    "ObjectId": ev["ObjectId"],
                    "UPN": ev["UPN"],
                    "DisplayName": ev["DisplayName"],
                    "UserType": ev["UserType"],
                    "TipoCuenta": ev["TipoCuenta"],
                    "AccountEnabledEntra": "Si" if ev["AccountEnabled"] else "No",
                    "RolesAdministrativos": ev["RolesAdmin"],
                    "FechaCreacionEntra": ev["FechaCreacionIso"],
                    "UltimoLoginRegistrado": ev["UltimoLoginIso"],
                    "DiasSinActividad": ev["DiasSinActividad"] if ev["DiasSinActividad"] is not None else -1,
                    "DiasBloqueado": ev["DiasBloqueado"],
                    "CantidadLicencias": ev["CantidadLicencias"],
                    "EstadoCicloVida": est,
                    "MotivoEstado": ev["Motivo"],
                    "FechaUltimaActualizacion": self.ahora_iso,
                }
                if not prev_item_id:
                    campos.update({
                        "FechaDeteccion": self.ahora_iso,
                        "AprobacionBloqueo": "Pendiente",
                        "AprobacionOffboarding": "Pendiente",
                        "AprobacionEliminacion": "Pendiente",
                        "TieneExcepcion": "No",
                        "BuzonCompartidoDependiente": "No",
                        "RespaldoOneDriveVerificado": "Pendiente",
                        "LicenciasRetiradas": "Si" if ev["CantidadLicencias"] == 0 else "No",
                    })
                elif ev["AccountEnabled"] and est in ("Activo", "Alerta_Preventiva", "Excepcion_Vigente"):
                    pf = prev_fields or {}
                    if (
                        str(pf.get("AprobacionBloqueo", "Pendiente")) != "Pendiente"
                        or str(pf.get("AprobacionOffboarding", "Pendiente")) != "Pendiente"
                        or str(pf.get("AprobacionEliminacion", "Pendiente")) != "Pendiente"
                        or str(pf.get("FechaBloqueo", "")).strip()
                    ):
                        campos.update({
                            "AprobacionBloqueo": "Pendiente",
                            "AprobacionOffboarding": "Pendiente",
                            "AprobacionEliminacion": "Pendiente",
                            "FechaBloqueo": "",
                            "MotivoBloqueo": "",
                        })

                ev["SharePointItemId"] = self.save_estado_sp(campos, prev_item_id)

                if ev["EstadoAnterior"] != est and est != "Activo":
                    self.add_bitacora(
                        ev["ObjectId"], ev["UPN"], ev["EstadoAnterior"], est,
                        "DeteccionYClasificacion", ev["CriterioSGSI"], "Exitoso", detalle=ev["Motivo"]
                    )
            except Exception as exc:
                self.metricas["Errores"] += 1
                upn_err = str(u.get("userPrincipalName", ""))
                self.graph.log(f"Error detectando {mask_upn(upn_err)}: {exc}", "ERROR")
                self.eventos["ErroresEjecucion"].append({"UPN": upn_err, "Fase": "Detectar", "Error": str(exc)})

        self.graph.log(
            f"DETECTAR OK | Evaluados={self.metricas['TotalEvaluados']} | 5d={self.metricas['CandidatosBloqueo5d']} | "
            f">60d={self.metricas['PendientesRevision60d']} | Protegidas={self.metricas['ProtegidasEspeciales']}",
            "OK",
        )
        return evaluaciones

    # --- Fase 2: Bloquear y Revocar Sesiones (con Circuit Breaker anti-bloqueo masivo) ---
    def fase_bloquear(self, evaluaciones: List[Dict[str, Any]]) -> None:
        max_bloq = int(getattr(self.args, "max_bloqueos_por_corrida", 25))
        self.graph.log(f"=== FASE BLOQUEAR (Simulacion={self.args.simulacion} | CircuitBreaker={max_bloq}) ===", "INFO")

        cola_bloqueo: List[Tuple[Dict[str, Any], str, str]] = []
        for ev in evaluaciones:
            if ev["EsProtegida"] or not ev["AccountEnabled"]:
                continue

            debe_bloquear = False
            estado_dest = ""
            aprobador = "Automatizacion_SGSI"

            if ev["EstadoNuevo"] == "Candidato_Bloqueo_5d":
                debe_bloquear = True
                estado_dest = "Bloqueado_SinPrimerAcceso"
                aprobador = "Politica_Automatica_5d_MFA"
            elif ev["EstadoNuevo"] in ("Pendiente_Revision", "Excepcion_Vencida"):
                prev = ev.get("PrevFields") or {}
                aprob_sp = str(prev.get("AprobacionBloqueo", "Pendiente"))
                if aprob_sp == "Aprobado" or (not self.args.bloquear_inactivos_solo_con_aprobacion):
                    debe_bloquear = True
                    estado_dest = "Bloqueado_Inactividad"
                    aprobador = "Responsable_SharePoint" if aprob_sp == "Aprobado" else "Politica_Inactividad_60d"

            if debe_bloquear:
                cola_bloqueo.append((ev, estado_dest, aprobador))

        if max_bloq > 0 and len(cola_bloqueo) > max_bloq:
            msg_cb = (
                f"CIRCUIT BREAKER ACTIVADO: se detectaron {len(cola_bloqueo)} cuentas a bloquear "
                f"(tope seguro: {max_bloq}). Revision manual obligatoria antes de bloquear masivamente."
            )
            if not self.args.simulacion:
                self.graph.log(msg_cb, "ERROR")
                self.metricas["Errores"] += 1
                self.add_bitacora(
                    "CIRCUIT-BREAKER", "SGSI-GUARDRAIL", "PreBloqueo", "BloqueoAbortadoPorSeguridad",
                    "CircuitBreakerAntiBloqueoMasivo", "Continuidad Operacional / Guardrail SGSI",
                    "Abortado", detalle=msg_cb,
                )
                self.eventos["ErroresEjecucion"].append({"UPN": "CIRCUIT-BREAKER", "Fase": "Bloquear", "Error": msg_cb})
                return
            self.graph.log(f"[SIMULACION] ADVERTENCIA: {msg_cb} En produccion se abortaria automaticamente.", "WARN")

        for ev, estado_dest, aprobador in cola_bloqueo:
            try:
                if self.args.simulacion:
                    self.graph.log(f"[SIMULACION] Bloquearia y revocaria sesiones de {mask_upn(ev['UPN'])} -> {estado_dest}", "INFO")
                    self.metricas["BloqueosAplicados"] += 1
                    self.eventos["BloqueosEjecutados"].append({
                        "UPN": ev["UPN"], "EstadoNuevo": estado_dest,
                        "CriterioSGSI": ev["CriterioSGSI"], "Motivo": f"[SIMULACION] {ev['Motivo']}",
                    })
                    self.add_bitacora(
                        ev["ObjectId"], ev["UPN"], ev["EstadoNuevo"], estado_dest,
                        "SimulacionBloqueoYRevocacion", ev["CriterioSGSI"], "Simulado",
                        aprobador=aprobador, verif="N/A (WhatIf)", detalle=ev["Motivo"],
                    )
                    continue

                self.graph.request("PATCH", f"/users/{ev['ObjectId']}", body={"accountEnabled": False})
                self.graph.request("POST", f"/users/{ev['ObjectId']}/revokeSignInSessions", body={})

                verif = self.graph.request("GET", f"/users/{ev['ObjectId']}?$select=accountEnabled")
                if not verif or bool(verif.get("accountEnabled", True)):
                    raise RuntimeError(f"Verificacion post-bloqueo fallo para {mask_upn(ev['UPN'])}.")

                self.save_estado_sp(
                    {
                        "AccountEnabledEntra": "No",
                        "EstadoCicloVida": estado_dest,
                        "FechaBloqueo": self.ahora_iso,
                        "MotivoBloqueo": ev["Motivo"],
                        "FechaUltimaActualizacion": self.ahora_iso,
                    },
                    ev["SharePointItemId"],
                )
                self.add_bitacora(
                    ev["ObjectId"], ev["UPN"], ev["EstadoNuevo"], estado_dest,
                    "BloqueoYRevocacionSesiones", ev["CriterioSGSI"], "Exitoso",
                    aprobador=aprobador, verif="Confirmado accountEnabled=false en Entra ID", detalle=ev["Motivo"],
                )
                self.metricas["BloqueosAplicados"] += 1
                self.eventos["BloqueosEjecutados"].append({
                    "UPN": ev["UPN"], "EstadoNuevo": estado_dest,
                    "CriterioSGSI": ev["CriterioSGSI"], "Motivo": ev["Motivo"],
                })
                self.graph.log(f"Bloqueo verificado para {mask_upn(ev['UPN'])} -> {estado_dest}", "OK")
            except Exception as exc:
                self.metricas["Errores"] += 1
                self.graph.log(f"Error bloqueando {mask_upn(ev['UPN'])}: {exc}", "ERROR")
                self.add_bitacora(
                    ev["ObjectId"], ev["UPN"], ev["EstadoNuevo"], ev["EstadoNuevo"],
                    "BloqueoYRevocacionSesiones", ev["CriterioSGSI"], "Error", detalle=str(exc),
                )
                self.eventos["ErroresEjecucion"].append({"UPN": ev["UPN"], "Fase": "Bloquear", "Error": str(exc)})

    # --- Fase 3: Offboarding (Retiro de Licencias con Resguardo OneDrive/Buzon Compartido) ---
    def fase_offboarding(self, evaluaciones: List[Dict[str, Any]]) -> None:
        self.graph.log(f"=== FASE OFFBOARDING (Simulacion={self.args.simulacion}) ===", "INFO")
        for ev in evaluaciones:
            if ev["AccountEnabled"] or ev["EsProtegida"] or ev["EstadoNuevo"] != "Offboarding_Pendiente":
                continue
            prev = ev.get("PrevFields") or {}
            if str(prev.get("AprobacionOffboarding", "")) != "Aprobado":
                continue
            if str(prev.get("RespaldoOneDriveVerificado", "")) not in ("Si", "NoAplica"):
                self.graph.log(f"Offboarding retenido ({mask_upn(ev['UPN'])}): falta confirmar respaldo OneDrive.", "WARN")
                continue

            req_shared = str(prev.get("BuzonCompartidoDependiente", "")) == "Si"
            if req_shared and not self.args.asumir_buzon_compartido_ya_convertido:
                self.graph.log(
                    f"Offboarding retenido ({mask_upn(ev['UPN'])}): convertir primero el buzon a Shared en Exchange antes de retirar licencia.",
                    "WARN",
                )
                continue

            try:
                skus: List[str] = ev["LicenciasSkus"]
                estado_final = "Retencion_Buzon_Compartido" if req_shared else "Offboarding_Completado"
                if self.args.simulacion:
                    self.graph.log(f"[SIMULACION] Offboarding {mask_upn(ev['UPN'])}: retirar {len(skus)} licencia(s) -> {estado_final}", "INFO")
                    self.metricas["OffboardingAplicados"] += 1
                    self.metricas["LicenciasRecuperadas"] += len(skus)
                    self.eventos["OffboardingEjecutado"].append({
                        "UPN": ev["UPN"], "Licencias": len(skus),
                        "BuzonCompartido": req_shared, "EstadoNuevo": estado_final,
                    })
                    continue

                if skus:
                    self.graph.request(
                        "POST",
                        f"/users/{ev['ObjectId']}/assignLicense",
                        body={"addLicenses": [], "removeLicenses": skus},
                    )
                verif = self.graph.request("GET", f"/users/{ev['ObjectId']}?$select=assignedLicenses")
                restantes = len((verif or {}).get("assignedLicenses") or [])

                self.save_estado_sp(
                    {
                        "EstadoCicloVida": estado_final,
                        "CantidadLicencias": restantes,
                        "LicenciasRetiradas": "Si" if restantes == 0 else "Parcial",
                        "FechaUltimaActualizacion": self.ahora_iso,
                    },
                    ev["SharePointItemId"],
                )
                self.add_bitacora(
                    ev["ObjectId"], ev["UPN"], ev["EstadoNuevo"], estado_final,
                    "OffboardingYRetiroLicencias", "SGSI-PRO-06 Baja y Conservacion", "Exitoso",
                    aprobador="Responsable_SharePoint",
                    verif=f"Retiradas={len(skus)}, restantes={restantes}, BuzonCompartido={req_shared}",
                    detalle=", ".join(skus),
                )
                self.metricas["OffboardingAplicados"] += 1
                self.metricas["LicenciasRecuperadas"] += len(skus)
                self.eventos["OffboardingEjecutado"].append({
                    "UPN": ev["UPN"], "Licencias": len(skus),
                    "BuzonCompartido": req_shared, "EstadoNuevo": estado_final,
                })
            except Exception as exc:
                self.metricas["Errores"] += 1
                self.graph.log(f"Error en Offboarding {mask_upn(ev['UPN'])}: {exc}", "ERROR")
                self.add_bitacora(
                    ev["ObjectId"], ev["UPN"], ev["EstadoNuevo"], ev["EstadoNuevo"],
                    "OffboardingYRetiroLicencias", "SGSI-PRO-06", "Error", detalle=str(exc),
                )
                self.eventos["ErroresEjecucion"].append({"UPN": ev["UPN"], "Fase": "Offboarding", "Error": str(exc)})

    # --- Fase 4: Eliminacion Controlada ---
    def fase_eliminar(self, evaluaciones: List[Dict[str, Any]]) -> None:
        self.graph.log(f"=== FASE ELIMINAR (Simulacion={self.args.simulacion}) ===", "INFO")
        for ev in evaluaciones:
            if ev["EsProtegida"] or ev["EstadoNuevo"] != "Pendiente_Eliminacion":
                continue
            prev = ev.get("PrevFields") or {}
            aprob = str(prev.get("AprobacionEliminacion", "")) == "Aprobado"
            sin_shared = str(prev.get("BuzonCompartidoDependiente", "")) != "Si"
            respaldo_ok = (ev["UserType"] == "Guest") or (str(prev.get("RespaldoOneDriveVerificado", "")) in ("Si", "NoAplica"))
            sin_lic = (ev["CantidadLicencias"] == 0) or (ev["UserType"] == "Guest")
            if not (aprob and sin_shared and respaldo_ok and sin_lic):
                continue

            try:
                if self.args.simulacion:
                    self.graph.log(f"[SIMULACION] Eliminaria {mask_upn(ev['UPN'])} (DiasBloqueado={ev['DiasBloqueado']})", "INFO")
                    self.metricas["EliminacionesAplicadas"] += 1
                    self.eventos["EliminacionEjecutada"].append({"UPN": ev["UPN"], "DiasBloqueado": ev["DiasBloqueado"]})
                    continue

                self.graph.request("DELETE", f"/users/{ev['ObjectId']}")
                confirmado_404 = False
                try:
                    self.graph.request("GET", f"/users/{ev['ObjectId']}?$select=id")
                except Exception as exc:
                    if "404" in str(exc) or "Request_ResourceNotFound" in str(exc):
                        confirmado_404 = True

                self.save_estado_sp(
                    {
                        "EstadoCicloVida": "Eliminado",
                        "FechaEliminacion": self.ahora_iso,
                        "FechaUltimaActualizacion": self.ahora_iso,
                    },
                    ev["SharePointItemId"],
                )
                self.add_bitacora(
                    ev["ObjectId"], ev["UPN"], ev["EstadoNuevo"], "Eliminado",
                    "EliminacionDefinitivaSoftDelete", "SGSI-PRO-06 / PRO-07 Eliminacion Autorizada", "Exitoso",
                    aprobador="Responsable_SharePoint",
                    verif="Confirmado 404 (soft-delete 30d)" if confirmado_404 else "Pendiente propagacion",
                    detalle=f"Eliminada tras {ev['DiasBloqueado']} dias bloqueada.",
                )
                self.metricas["EliminacionesAplicadas"] += 1
                self.eventos["EliminacionEjecutada"].append({"UPN": ev["UPN"], "DiasBloqueado": ev["DiasBloqueado"]})
            except Exception as exc:
                self.metricas["Errores"] += 1
                self.graph.log(f"Error eliminando {mask_upn(ev['UPN'])}: {exc}", "ERROR")
                self.add_bitacora(
                    ev["ObjectId"], ev["UPN"], ev["EstadoNuevo"], ev["EstadoNuevo"],
                    "EliminacionDefinitivaSoftDelete", "SGSI-PRO-06", "Error", detalle=str(exc),
                )
                self.eventos["ErroresEjecucion"].append({"UPN": ev["UPN"], "Fase": "Eliminar", "Error": str(exc)})

    # --- Fase 5: Auditoria MFA 15 Roles Admin ---
    def fase_auditoria_mfa(self, roles_por_uid: Dict[str, List[str]]) -> None:
        self.graph.log("=== FASE AUDITORIA MFA (15 ROLES ADMIN + CONDITIONAL ACCESS) ===", "INFO")
        resumen_ca: List[str] = []
        tiene_ca_activa = False
        error_lectura_mfa = False

        try:
            politicas = self.graph.get_all_pages("/identity/conditionalAccess/policies")
            for p in politicas:
                grant = p.get("grantControls") or {}
                conds = p.get("conditions") or {}
                c_users = conds.get("users") or {}
                c_apps = conds.get("applications") or {}
                pide_mfa = ("mfa" in (grant.get("builtInControls") or [])) or (grant.get("authenticationStrength") is not None)
                incl_roles = c_users.get("includeRoles") or []
                incl_all_users = "All" in (c_users.get("includeUsers") or [])
                if pide_mfa and (incl_roles or incl_all_users):
                    state = str(p.get("state", ""))
                    if state == "enabled":
                        tiene_ca_activa = True
                    all_apps = "All" in (c_apps.get("includeApplications") or [])
                    excl = len(c_users.get("excludeUsers") or [])
                    alcance_usr = "AllUsers" if incl_all_users else f"Roles={len(incl_roles)}"
                    resumen_ca.append(f"{p.get('displayName')} [{state} | {alcance_usr} | AllApps={all_apps} | Excl={excl}]")
        except Exception as exc:
            error_lectura_mfa = True
            self.metricas["Errores"] += 1
            self.graph.log(f"No se pudo leer politicas Conditional Access: {exc}", "WARN")
            self.eventos["ErroresEjecucion"].append({"UPN": "CONDITIONAL-ACCESS", "Fase": "AuditoriaMFA", "Error": str(exc)})

        reg_mfa: Dict[str, Dict[str, Any]] = {}
        try:
            for r in self.graph.get_all_pages("/reports/authenticationMethods/userRegistrationDetails"):
                if r.get("id"):
                    reg_mfa[str(r["id"])] = r
        except Exception as exc:
            error_lectura_mfa = True
            self.metricas["Errores"] += 1
            self.graph.log(f"No se pudo leer userRegistrationDetails: {exc}", "WARN")
            self.eventos["ErroresEjecucion"].append({"UPN": "MFA-REGISTRATION", "Fase": "AuditoriaMFA", "Error": str(exc)})

        sin_mfa = 0
        for uid, roles_list in roles_por_uid.items():
            reg = reg_mfa.get(uid)
            mfa_ok = bool(reg.get("isMfaRegistered", False)) if reg else False
            if not mfa_ok:
                sin_mfa += 1
            upn_mostrar = str(reg.get("userPrincipalName", "")) if reg else ""
            if not upn_mostrar:
                upn_mostrar = self.admin_upn_fallback.get(uid, uid)
            self.eventos["AuditoriaMFA"].append({
                "UPN": upn_mostrar,
                "Roles": "; ".join(roles_list),
                "MfaRegistrado": mfa_ok,
                "Metodos": ", ".join(reg.get("methodsRegistered") or []) if reg else "Sin dato",
            })

        ca_txt = " ; ".join(resumen_ca) if resumen_ca else "ALERTA: Sin politica Conditional Access MFA detectada."
        conforme = (sin_mfa == 0) and tiene_ca_activa and (not error_lectura_mfa)
        self.add_bitacora(
            "AUDITORIA-MFA", "SGSI-A.8.5", "RevisionProgramada",
            "Conforme" if conforme else "ConBrechas",
            "AuditoriaMFA_15Roles", "ISO 27001 A.8.2 / A.8.5 / SGSI-PRO-07",
            "Exitoso" if conforme else "Hallazgo",
            verif=f"AdminsHumanos={len(roles_por_uid)}, SinMFA={sin_mfa}, CA_Activa={tiene_ca_activa}",
            detalle=f"Politicas CA: {ca_txt}",
        )
        self.graph.log(
            f"Auditoria MFA OK | AdminsHumanos={len(roles_por_uid)} | SinMFA={sin_mfa} | CA_Activa={tiene_ca_activa} | {ca_txt}",
            "OK",
        )

    # --- Fase 6: Notificaciones Consolidadas via Graph Mail ---
    def _build_html_table(self, titulo: str, subtitulo: str, filas: List[Dict[str, Any]], cols: List[str]) -> str:
        ths = "".join(
            f"<th style='background:#0F2942;color:#FFF;padding:8px;text-align:left;border:1px solid #CBD5E1;'>{html.escape(c)}</th>"
            for c in cols
        )
        trs = []
        for fila in filas:
            tds = "".join(
                f"<td style='padding:7px;border:1px solid #CBD5E1;'>{html.escape(str(fila.get(c, '')))}</td>"
                for c in cols
            )
            trs.append(f"<tr>{tds}</tr>")
        return (
            "<html><body style='font-family:Segoe UI,Arial,sans-serif;color:#1E293B;font-size:13px;'>"
            f"<h2 style='color:#0F2942;margin-bottom:4px;'>{html.escape(titulo)}</h2>"
            f"<p style='color:#475569;margin-top:0;'>{html.escape(subtitulo)}</p>"
            f"<p><b>RunId:</b> {self.run_id} | <b>Modo:</b> {self.metricas['Modo']} | <b>Fecha UTC:</b> {self.ahora_iso}</p>"
            f"<table style='border-collapse:collapse;width:100%;font-size:12px;'><thead><tr>{ths}</tr></thead>"
            f"<tbody>{''.join(trs)}</tbody></table>"
            "<p style='margin-top:16px;font-size:11px;color:#64748B;'>Mensaje automatizado por Azure Automation (Python Managed Identity) — "
            "SGSI ISO/IEC 27001:2022 Austranet SpA. Informacion confidencial (SGSI-POL-03 / Ley 21.719).</p></body></html>"
        )

    def fase_notificar(self, mapa_resp: Dict[str, List[str]], remitente: str) -> None:
        self.graph.log(f"=== FASE NOTIFICAR (Remitente configurado={bool(remitente)}) ===", "INFO")
        if not remitente:
            self.graph.log("BuzonRemitente no configurado; omitiendo envio de correos.", "WARN")
            return

        # Anti-spam en produccion para inactivos >60d
        inactivos_notif: List[Dict[str, Any]] = []
        for item in self.eventos["Inactivos60d"]:
            if self.args.simulacion:
                inactivos_notif.append(item)
                continue
            prev = item.get("PrevFields") or {}
            ult = parse_iso_utc(prev.get("FechaUltimaNotificacion"))
            if ult is None or (self.ahora_utc - ult).days >= self.args.dias_reenvio_notificacion:
                inactivos_notif.append(item)

        despacho: List[Tuple[str, List[Dict[str, Any]], str, str, List[str]]] = [
            ("BloqueoCuentaNueva5d", self.eventos["BloqueosEjecutados"],
             f"Reporte de Bloqueos de Cuentas ({len(self.eventos['BloqueosEjecutados'])})",
             "Bloqueos ejecutados/simulados con revocacion de sesiones (incluye regla 5 dias sin MFA).",
             ["UPN", "EstadoNuevo", "CriterioSGSI", "Motivo"]),
            ("Inactivos60d", inactivos_notif,
             f"Aprobacion Requerida: Inactivos > {self.cfg['dias_inactividad_bloqueo']} dias ({len(inactivos_notif)})",
             f"Marcar AprobacionBloqueo=Aprobado o registrar excepcion en '{self.args.lista_estado}' (plazo 5 dias habiles).",
             ["UPN", "DisplayName", "DiasSinActividad", "EstadoNuevo", "Motivo"]),
            ("PrivilegiadasInactivas", self.eventos["PrivilegiadasInactivas"],
             f"ALERTA PRIORITARIA: Cuentas Privilegiadas Inactivas ({len(self.eventos['PrivilegiadasInactivas'])})",
             "No bloqueadas automaticamente. Validacion Ciberseguridad <= 2 dias habiles (SGSI-PRO-07).",
             ["UPN", "RolesAdmin", "DiasSinActividad", "Motivo"]),
            ("ServiciosInactivos", self.eventos["ServiciosInactivos"],
             f"Revision Tecnica: Cuentas de Servicio Inactivas ({len(self.eventos['ServiciosInactivos'])})",
             "No bloqueadas automaticamente. Validar dependencia tecnica <= 10 dias habiles (SGSI-PRO-07).",
             ["UPN", "DisplayName", "DiasSinActividad", "Motivo"]),
            ("ExcepcionesVencidas", self.eventos["ExcepcionesVencidas"],
             f"ALERTA SGSI: Excepciones Vencidas ({len(self.eventos['ExcepcionesVencidas'])})",
             "Meta SGSI-PRO-07: 0% excepciones vencidas. Renovar aprobacion o proceder a bloqueo.",
             ["UPN", "DisplayName", "DiasSinActividad", "Motivo"]),
            ("Offboarding", self.eventos["OffboardingEjecutado"],
             f"Resumen Offboarding y Licencias ({len(self.eventos['OffboardingEjecutado'])})",
             "Retiro de licencias tras verificacion de respaldo y proteccion de buzones compartidos.",
             ["UPN", "Licencias", "BuzonCompartido", "EstadoNuevo"]),
            ("Eliminacion", self.eventos["EliminacionEjecutada"],
             f"Resumen Eliminacion Controlada ({len(self.eventos['EliminacionEjecutada'])})",
             "Cuentas eliminadas tras retencion y aprobacion explicita (en soft-delete 30d).",
             ["UPN", "DiasBloqueado"]),
            ("AuditoriaMFA", self.eventos["AuditoriaMFA"],
             f"Auditoria Periodica MFA - 15 Roles Admin ({len(self.eventos['AuditoriaMFA'])})",
             "Control independiente ISO 27001 A.8.2 / A.8.5.",
             ["UPN", "Roles", "MfaRegistrado", "Metodos"]),
            ("ErroresEjecucion", self.eventos["ErroresEjecucion"],
             f"ALERTA TECNICA: Errores en Runbook ({len(self.eventos['ErroresEjecucion'])})",
             "Excepciones detectadas durante la ejecucion desatendida.",
             ["UPN", "Fase", "Error"]),
        ]

        # Acotar envio de correos a los eventos propios de la fase ejecutada
        if self.args.fase == "Offboarding":
            claves_permitidas = {"Offboarding", "ErroresEjecucion"}
        elif self.args.fase == "Eliminar":
            claves_permitidas = {"Eliminacion", "ErroresEjecucion"}
        elif self.args.fase == "AuditoriaMFA":
            claves_permitidas = {"AuditoriaMFA", "ErroresEjecucion"}
        else:
            claves_permitidas = {
                "BloqueoCuentaNueva5d", "Inactivos60d", "PrivilegiadasInactivas",
                "ServiciosInactivos", "ExcepcionesVencidas", "ErroresEjecucion",
            }

        rem_q = urllib.parse.quote(remitente.strip(), safe="")
        pref = "[SIMULACION] " if self.args.simulacion else ""
        for clave, lista, asunto, subtitulo, cols in despacho:
            if clave not in claves_permitidas:
                continue
            if not lista:
                continue
            dests = (
                mapa_resp.get("SimulacionWhatIf")
                if (self.args.simulacion and mapa_resp.get("SimulacionWhatIf"))
                else (mapa_resp.get(clave) or mapa_resp.get("Default") or [])
            )
            if not dests:
                self.graph.log(f"Sin destinatarios configurados para evento '{clave}'.", "WARN")
                continue
            try:
                body_html = self._build_html_table(asunto, subtitulo, lista, cols)
                payload = {
                    "message": {
                        "subject": f"{pref}[Austranet SGSI] {asunto}",
                        "body": {"contentType": "HTML", "content": body_html},
                        "toRecipients": [{"emailAddress": {"address": d}} for d in dests],
                    },
                    "saveToSentItems": True,
                }
                self.graph.request("POST", f"/users/{rem_q}/sendMail", body=payload)
                self.metricas["CorreosEnviados"] += 1
                self.graph.log(f"Correo enviado: '{pref}[Austranet SGSI] {asunto}' ({len(dests)} dest.).", "OK")

                if (not self.args.simulacion) and clave == "Inactivos60d":
                    for fila in lista:
                        if fila.get("SharePointItemId"):
                            self.save_estado_sp({"FechaUltimaNotificacion": self.ahora_iso}, fila["SharePointItemId"])
            except Exception as exc:
                self.metricas["Errores"] += 1
                self.graph.log(f"Error enviando correo '{clave}': {exc}", "ERROR")


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Runbook Azure Automation Python — Gobernanza Identidades Austranet SGSI")
    p.add_argument("--fase", default="CicloDiario",
                   choices=["CicloDiario", "Detectar", "Bloquear", "Notificar", "Offboarding", "Eliminar", "AuditoriaMFA"])
    p.add_argument("--simulacion", type=parse_bool, default=True)
    p.add_argument("--modo-interactivo", type=parse_bool, default=False)
    p.add_argument("--registrar-bitacora-en-simulacion", type=parse_bool, default=False)
    p.add_argument("--solo-upn", default="")
    p.add_argument("--grupo-piloto-id", default="")
    p.add_argument("--sharepoint-site-url", default="")
    p.add_argument("--buzon-remitente", default="")
    p.add_argument("--grupo-exclusion-id", default="")
    p.add_argument("--lista-estado", default="SGSI_EstadoIdentidades")
    p.add_argument("--lista-responsables", default="SGSI_ResponsablesNotificacion")
    p.add_argument("--lista-bitacora", default="SGSI_BitacoraAuditoria")
    p.add_argument("--dias-cuenta-nueva", type=int, default=5)
    p.add_argument("--usar-dias-habiles", type=parse_bool, default=True)
    p.add_argument("--dias-alerta-preventiva", type=int, default=30)
    p.add_argument("--dias-inactividad-bloqueo", type=int, default=60)
    p.add_argument("--dias-bloqueo-offboarding", type=int, default=30)
    p.add_argument("--dias-bloqueo-eliminacion", type=int, default=60)
    p.add_argument("--dias-reenvio-notificacion", type=int, default=7)
    p.add_argument("--bloquear-inactivos-solo-con-aprobacion", type=parse_bool, default=True)
    p.add_argument("--max-bloqueos-por-corrida", type=int, default=25)
    p.add_argument("--asumir-buzon-compartido-ya-convertido", type=parse_bool, default=False)
    p.add_argument("--incluir-invitados-fase2", type=parse_bool, default=False)
    p.add_argument("--dias-inactividad-invitados", type=int, default=90)
    p.add_argument("--prefijos-exclusion", default=",".join(PREFIJOS_EXCLUSION_DEFAULT))
    return p


def normalize_azure_argv(raw_argv: Optional[List[str]] = None) -> List[str]:
    """
    Normaliza sys.argv[1:] para Azure Automation Python Runbooks:
      - Descarta argumentos vacios ("") inyectados por el portal o Schedules sin parametros.
      - Si un elemento agrupa multiples flags con espacios (ej. '--fase CicloDiario --simulacion true'),
        lo divide de forma segura con shlex.split.
    """
    items = sys.argv[1:] if raw_argv is None else raw_argv
    norm: List[str] = []
    for item in items:
        if item is None:
            continue
        s = str(item).strip()
        if not s:
            continue
        if s.startswith("-") and (" " in s or "\t" in s):
            norm.extend(shlex.split(s))
        else:
            norm.append(s)
    return norm


def main() -> int:
    args = build_arg_parser().parse_args(normalize_azure_argv())
    run_id = f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"

    sp_url = get_config_value(args.sharepoint_site_url, "Austranet_SharePointSiteUrl")
    remitente = get_config_value(args.buzon_remitente, "Austranet_BuzonRemitente")
    grupo_excl_id = get_config_value(args.grupo_exclusion_id, "Austranet_GrupoExclusionId")

    if not sp_url:
        print(f"[{run_id}][ERROR] Falta --sharepoint-site-url o la Azure Automation Variable 'Austranet_SharePointSiteUrl'.", file=sys.stderr)
        return 1

    token = get_graph_token_interactive() if args.modo_interactivo else get_graph_token_managed_identity()
    graph = GraphClient(access_token=token, run_id=run_id)
    graph.log(f"Inicio Runbook Python | Fase={args.fase} | Simulacion={args.simulacion} | AzureAutomation={ES_AZURE_AUTOMATION}", "INFO")

    cfg = {
        "dias_cuenta_nueva_sin_login": args.dias_cuenta_nueva,
        "usar_dias_habiles_cuenta_nueva": args.usar_dias_habiles,
        "dias_alerta_preventiva": args.dias_alerta_preventiva,
        "dias_inactividad_bloqueo": args.dias_inactividad_bloqueo,
        "dias_bloqueo_offboarding": args.dias_bloqueo_offboarding,
        "dias_bloqueo_eliminacion": args.dias_bloqueo_eliminacion,
        "dias_inactividad_invitados": args.dias_inactividad_invitados,
        "prefijos_exclusion": [p.strip() for p in args.prefijos_exclusion.split(",") if p.strip()],
    }

    rb = GobernanzaRunbook(graph=graph, args=args, cfg=cfg)
    rb.init_sharepoint(sp_url)
    mapa_resp = rb.get_mapa_responsables()
    roles_por_uid = rb.get_roles_admin()

    if args.fase == "AuditoriaMFA":
        rb.fase_auditoria_mfa(roles_por_uid)
        rb.fase_notificar(mapa_resp, remitente)
    else:
        exclusion_set = rb.get_miembros_grupo(grupo_excl_id)
        piloto_set = rb.get_miembros_grupo(args.grupo_piloto_id)

        items_sp = rb.get_sp_items(rb.sp_ctx["ListaEstadoId"])
        mapa_estado_sp = {
            str((it.get("fields") or {}).get("ObjectId", "")): it
            for it in items_sp
            if (it.get("fields") or {}).get("ObjectId")
        }

        usuarios = rb.get_usuarios_alcance(piloto_set)
        evaluaciones = rb.fase_detectar(usuarios, mapa_estado_sp, roles_por_uid, exclusion_set)

        if args.fase == "CicloDiario":
            rb.fase_bloquear(evaluaciones)
            rb.fase_notificar(mapa_resp, remitente)
        elif args.fase == "Bloquear":
            rb.fase_bloquear(evaluaciones)
            rb.fase_notificar(mapa_resp, remitente)
        elif args.fase == "Notificar":
            rb.fase_notificar(mapa_resp, remitente)
        elif args.fase == "Offboarding":
            rb.fase_offboarding(evaluaciones)
            rb.fase_notificar(mapa_resp, remitente)
        elif args.fase == "Eliminar":
            rb.fase_eliminar(evaluaciones)
            rb.fase_notificar(mapa_resp, remitente)

    graph.log("=== RESUMEN EJECUTIVO ===", "OK")
    print(json.dumps(rb.metricas, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
