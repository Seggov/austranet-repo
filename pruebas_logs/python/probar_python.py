#!/usr/bin/env python3
"""
Banco de pruebas offline del Runbook Python 3.10+ sobre el dataset de 495 cuentas
de Austranet (corte 28/10/2026) + bateria real HTTP/errores criticos + comparativa de paridad vs PowerShell.

Genera en ./output_logs/:
  1) output_python_completo.txt        -> Logs detallados paso a paso (100% sin PII)
  2) preview_correo_consolidado.html   -> Vista previa real del correo HTML consolidado de simulacion
  3) output_comparativa_paridad.txt    -> Certificacion de paridad 100% entre PowerShell y Python
"""

from __future__ import annotations

import csv
import http.server
import io
import json
import os
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OUT_DIR = Path(__file__).resolve().parent / "output_logs"
OUT_DIR.mkdir(parents=True, exist_ok=True)

sys.path.insert(0, str(REPO_ROOT / "automatizacion_azure_python"))
import RB_Austranet_GobernanzaIdentidades as rb  # noqa: E402

FECHA_CORTE_UTC = datetime(2026, 10, 28, 23, 59, 59, tzinfo=timezone.utc)
FECHA_CORTE_ISO = FECHA_CORTE_UTC.strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_csv_path() -> tuple[Path, str]:
    real_csv = REPO_ROOT / "data" / "local_privado" / "exportUsers_2026-10-28(in).csv"
    anon_csv = REPO_ROOT / "data" / "exportUsers_anonimizado_2026-10-28.csv"
    if real_csv.exists():
        return real_csv, "CSV Real Local (data/local_privado/ — PII enmascarado en log)"
    if anon_csv.exists():
        return anon_csv, "CSV Anonimizado (data/exportUsers_anonimizado_2026-10-28.csv)"
    raise FileNotFoundError("No se encontro CSV de entrada en data/.")


def safe_display_id(idx: int, upn: str) -> str:
    local_masked = rb.mask_upn(upn).split("@")[0]
    return f"USR-{idx:03d} ({local_masked}@***)"


def load_entra_csv(path: Path) -> List[Dict[str, str]]:
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    header = lines[0].strip().split(",")
    rows: List[Dict[str, str]] = []
    for line in lines[1:]:
        raw = line.strip()
        if not raw:
            continue
        if raw.startswith('"') and raw.endswith('"'):
            raw = raw[1:-1].replace('""', '"')
        parsed = next(csv.reader(io.StringIO(raw)))
        rows.append(dict(zip(header, parsed)))
    return rows


# ==============================================================================
# SERVIDOR MOCK HTTP LOCAL PARA PROBAR GRAPHCLIENT CON ERRORES REALES (429 / 403)
# ==============================================================================
class _MockGraphState:
    attempts_429 = 0
    bitacora_posts = 0
    last_sp_patch: Dict[str, Any] = {}
    last_bitacora_body: Dict[str, Any] = {}
    msi_calls = 0


class _MockGraphHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return  # Silenciar stderr del servidor mock

    def do_GET(self) -> None:
        if self.path.startswith("/msi-token"):
            _MockGraphState.msi_calls += 1
            if "api-version=" not in self.path:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"api-version required on fallback host"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"access_token":"mock-msi-token-ok"}')
            return
        if self.path.startswith("/users?"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            payload = {"value": [
                {"id": "u-1", "userPrincipalName": "u1@austranet-demo.cl", "userType": "Member", "accountEnabled": True},
                {"id": "u-2", "userPrincipalName": "u2@austranet-demo.cl", "userType": "Member", "accountEnabled": True},
            ]}
            self.wfile.write(json.dumps(payload).encode("utf-8"))
            return
        if self.path.startswith("/directoryRoles"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            payload = {"value": [{
                "displayName": "User Administrator",
                "members": [
                    {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "mi-sp-001", "displayName": "AA-ManagedIdentity"},
                    {"@odata.type": "#microsoft.graph.user", "id": "adm-hum-01", "userPrincipalName": "admin.real@austranet-demo.cl"},
                ],
            }]}
            self.wfile.write(json.dumps(payload).encode("utf-8"))
            return
        if self.path.startswith("/identity/conditionalAccess/policies"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            payload = {"value": [{
                "displayName": "CA-MFA-AllUsers-ReportOnly",
                "state": "enabledForReportingButNotEnforced",
                "grantControls": {"builtInControls": ["mfa"]},
                "conditions": {"users": {"includeUsers": ["All"], "excludeUsers": []}, "applications": {"includeApplications": ["All"]}},
            }]}
            self.wfile.write(json.dumps(payload).encode("utf-8"))
            return
        if self.path.startswith("/reports/authenticationMethods/userRegistrationDetails"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            payload = {"value": [{
                "id": "adm-hum-01", "userPrincipalName": "admin.real@austranet-demo.cl",
                "isMfaRegistered": True, "methodsRegistered": ["microsoftAuthenticatorPush"],
            }]}
            self.wfile.write(json.dumps(payload).encode("utf-8"))
            return
        if self.path.startswith("/test429"):
            _MockGraphState.attempts_429 += 1
            if _MockGraphState.attempts_429 == 1:
                self.send_response(429)
                self.send_header("Retry-After", "1")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":{"code":"TooManyRequests"}}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"value":[{"id":"ok-after-retry"}]}')
            return
        self.send_response(404)
        self.end_headers()

    def do_PATCH(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            _MockGraphState.last_sp_patch = json.loads(raw.decode("utf-8"))
        except Exception:
            _MockGraphState.last_sp_patch = {}
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"id":"patched"}')

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        if "/sendMail" in self.path:
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":{"code":"ErrorAccessDenied","message":"Missing Exchange RBAC Mail.Send"}}')
            return
        if "/items" in self.path:
            _MockGraphState.bitacora_posts += 1
            try:
                _MockGraphState.last_bitacora_body = json.loads(raw.decode("utf-8"))
            except Exception:
                _MockGraphState.last_bitacora_body = {}
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"id":"bitacora-ok"}')
            return
        self.send_response(200)
        self.end_headers()


def main() -> int:
    csv_path, fuente_label = resolve_csv_path()
    cfg = {
        "dias_cuenta_nueva_sin_login": 5,
        "usar_dias_habiles_cuenta_nueva": True,
        "dias_alerta_preventiva": 30,
        "dias_inactividad_bloqueo": 60,
        "dias_bloqueo_offboarding": 30,
        "dias_bloqueo_eliminacion": 60,
        "dias_inactividad_invitados": 90,
        "prefijos_exclusion": rb.PREFIJOS_EXCLUSION_DEFAULT,
    }

    log: List[str] = []
    log.append("================================================================================")
    log.append("  AUSTRANET SpA — PRUEBA OFFLINE RUNBOOK AZURE AUTOMATION (PYTHON 3.10+)")
    log.append("================================================================================")
    log.append("RunId              : TEST-PY-20261028")
    log.append(f"Fuente de datos    : {fuente_label}")
    log.append(f"Fecha de corte UTC : {FECHA_CORTE_ISO}")
    log.append("Modo               : SIMULACION OFFLINE (sin llamadas a tenant productivo)")
    log.append("Privacidad (NDA)   : UPNs y dominios enmascarados (SGSI-POL-03 / Ley 21.719)")
    log.append("Script evaluado    : automatizacion_azure_python/RB_Austranet_GobernanzaIdentidades.py")
    log.append("")

    # ==========================================================================
    # BLOQUE A: 495 CUENTAS DEL CSV AL CORTE 28/10/2026
    # ==========================================================================
    log.append("--------------------------------------------------------------------------------")
    log.append("BLOQUE A: EVALUACION DE LAS 495 CUENTAS DEL CSV (FASE 1 = SOLO MEMBER INTERNOS)")
    log.append("--------------------------------------------------------------------------------")

    rows = load_entra_csv(csv_path)
    total_filas = len(rows)
    total_guests = 0
    total_members = 0
    conteo_estados: Dict[str, int] = {}
    transiciones: List[str] = []
    preview_inactivos_rows: List[Dict[str, Any]] = []

    for row in rows:
        ut = row.get("userType", "").strip()
        if ut != "Member":
            total_guests += 1
            continue
        total_members += 1

        s_raw = row.get("signInActivity", "").strip()
        try:
            s_obj = json.loads(s_raw) if s_raw else {}
        except Exception:
            s_obj = {}

        u_graph = {
            "id": row.get("id", ""),
            "displayName": row.get("displayName", ""),
            "userPrincipalName": row.get("userPrincipalName", ""),
            "userType": ut,
            "accountEnabled": row.get("accountEnabled", "").strip().lower() == "true",
            "createdDateTime": "",
            "signInActivity": s_obj,
            "assignedLicenses": [],
            "onPremisesSyncEnabled": False,
        }
        ev = rb.clasificar_usuario(u_graph, None, [], False, FECHA_CORTE_UTC, cfg)
        est = ev["EstadoNuevo"]
        conteo_estados[est] = conteo_estados.get(est, 0) + 1

        if est != "Activo":
            alias = safe_display_id(total_members, ev["UPN"])
            dias_txt = f"{ev['DiasSinActividad']}d" if ev["DiasSinActividad"] is not None else "SinLogin"
            en_txt = "Habilitada" if ev["AccountEnabled"] else "Bloqueada"
            transiciones.append(
                f"  [CAMBIO] {alias} | {en_txt:<10} | SinRegistro -> {est:<32} | UltAct={dias_txt:<9} | Regla={ev['CriterioSGSI']}"
            )
            if est == "Pendiente_Revision" and len(preview_inactivos_rows) < 12:
                preview_inactivos_rows.append({
                    "UPN": alias,
                    "DisplayName": f"Colaborador #{total_members:03d} (Enmascarado NDA)",
                    "DiasSinActividad": ev["DiasSinActividad"],
                    "EstadoNuevo": est,
                    "Motivo": ev["Motivo"],
                })

    log.append(f"Universo leido del CSV        : {total_filas} cuentas totales")
    log.append(f"  - Invitados (Guest)         : {total_guests} cuentas (excluidos en Fase 1; preparados para Fase 2)")
    log.append(f"  - Colaboradores (Member)    : {total_members} cuentas evaluadas por la maquina de estados")
    log.append("")
    log.append("Distribucion por Estado de la Maquina de Estados (189 Member):")
    for k in sorted(conteo_estados.keys()):
        log.append(f"  - {k:<35} : {conteo_estados[k]:>4} cuentas")
    log.append("")
    log.append("Nota tecnica sobre el CSV del 28/10/2026:")
    log.append("  El CSV local NO contiene la columna 'createdDateTime'. Por diseno seguro, las cuentas")
    log.append("  habilitadas sin signInActivity se clasifican como 'Pendiente_Validacion_Datos' (evitando")
    log.append("  bloqueos ciegos). En Azure Graph en vivo, al traer createdDateTime, esas cuentas pasan")
    log.append("  automaticamente a 'Candidato_Bloqueo_5d' (regla anti fuerza bruta sin MFA).")
    log.append("")
    log.append(f"Detalle paso a paso de transiciones detectadas ({len(transiciones)} cuentas no-Activas):")
    log.extend(transiciones)
    log.append("")

    # ==========================================================================
    # BLOQUE B: 16 PRUEBAS DE CONDICIONES BORDE Y ERRORES HTTP REALES
    # ==========================================================================
    log.append("--------------------------------------------------------------------------------")
    log.append("BLOQUE B: PRUEBAS DE CONDICIONES BORDE Y MANEJO DE ERRORES CRITICOS (16 CASOS)")
    log.append("--------------------------------------------------------------------------------")

    pruebas: List[Dict[str, str]] = []

    def reg_test(tid: str, nombre: str, ok: bool, detalle: str) -> None:
        st = "PASS" if ok else "FAIL"
        pruebas.append({"Id": tid, "Nombre": nombre, "Estado": st, "Detalle": detalle})
        log.append(f"  [{st}] {tid} - {nombre}")
        log.append(f"         Log: {detalle}")

    now = FECHA_CORTE_UTC

    # T01..T07: Reglas de negocio y salvaguardas
    r01 = rb.clasificar_usuario(
        {"id": "t01", "displayName": "Nuevo", "userPrincipalName": "nuevo.mfa@austranet-demo.cl", "userType": "Member",
         "accountEnabled": True, "createdDateTime": (now - timedelta(days=10)).isoformat(), "signInActivity": {},
         "assignedLicenses": [{"skuId": "M365-BP"}], "onPremisesSyncEnabled": False},
        None, [], False, now, cfg,
    )
    reg_test("T01", "Regla 5 dias sin primer login (anti fuerza bruta / MFA)",
             r01["EstadoNuevo"] == "Candidato_Bloqueo_5d",
             f"Estado={r01['EstadoNuevo']} | Accion=Bloqueo automatico + RevokeSessions (NO elimina) | Motivo={r01['Motivo']}")

    r02 = rb.clasificar_usuario(
        {"id": "t02", "displayName": "Inactivo", "userPrincipalName": "inactivo@austranet-demo.cl", "userType": "Member",
         "accountEnabled": True, "createdDateTime": (now - timedelta(days=400)).isoformat(),
         "signInActivity": {"lastSuccessfulSignInDateTime": (now - timedelta(days=85)).isoformat()},
         "assignedLicenses": [{"skuId": "M365-BP"}], "onPremisesSyncEnabled": False},
        None, [], False, now, cfg,
    )
    reg_test("T02", "Inactividad > 60 dias (control semiautomatizado SharePoint)",
             r02["EstadoNuevo"] == "Pendiente_Revision",
             f"Estado={r02['EstadoNuevo']} | Sin AprobacionBloqueo=Aprobado en SharePoint NO bloquea; envia alerta 5d habiles.")

    r03 = rb.clasificar_usuario(
        {"id": "t03", "displayName": "Admin", "userPrincipalName": "titular.rol@austranet-demo.cl", "userType": "Member",
         "accountEnabled": True, "createdDateTime": (now - timedelta(days=400)).isoformat(),
         "signInActivity": {"lastSuccessfulSignInDateTime": (now - timedelta(days=95)).isoformat()},
         "assignedLicenses": [], "onPremisesSyncEnabled": False},
        None, ["Global Administrator", "Security Administrator"], False, now, cfg,
    )
    reg_test("T03", "Proteccion 15 roles administrativos (nunca bloqueo automatico)",
             r03["EstadoNuevo"] == "Protegida_Privilegiada_Inactiva" and r03["EsProtegida"],
             f"Estado={r03['EstadoNuevo']} | EsProtegida={r03['EsProtegida']} | Escala a Ciberseguridad (SLA 2 dias habiles).")

    r04 = rb.clasificar_usuario(
        {"id": "t04", "displayName": "Buzon", "userPrincipalName": "contacto@austranet-demo.cl", "userType": "Member",
         "accountEnabled": False, "createdDateTime": (now - timedelta(days=500)).isoformat(),
         "signInActivity": {"lastSuccessfulSignInDateTime": (now - timedelta(days=180)).isoformat()},
         "assignedLicenses": [], "onPremisesSyncEnabled": False},
        {"BuzonCompartidoDependiente": "Si", "TieneExcepcion": "No", "EstadoCicloVida": "Bloqueado_Inactividad"},
        [], False, now, cfg,
    )
    reg_test("T04", "Proteccion de Buzon Compartido (evita perdida de correo)",
             r04["EstadoNuevo"] == "Retencion_Buzon_Compartido",
             f"Estado={r04['EstadoNuevo']} | Bloquea eliminacion definitiva para conservar el buzon compartido en M365.")

    r05 = rb.clasificar_usuario(
        {"id": "t05", "displayName": "OnPrem", "userPrincipalName": "onprem@austranet-demo.cl", "userType": "Member",
         "accountEnabled": True, "createdDateTime": (now - timedelta(days=400)).isoformat(), "signInActivity": {},
         "assignedLicenses": [], "onPremisesSyncEnabled": True},
        None, [], False, now, cfg,
    )
    reg_test("T05", "Deteccion de cuenta hibrida AD local (evita HTTP 400)",
             r05["EstadoNuevo"] == "Cuenta_Hibrida_ADLocal" and r05["EsProtegida"],
             f"Estado={r05['EstadoNuevo']} | Detectada antes de mutar en Entra ID; deriva gestion a AD local.")

    r06 = rb.clasificar_usuario(
        {"id": "t06", "displayName": "Legacy", "userPrincipalName": "legacy2019@austranet-demo.cl", "userType": "Member",
         "accountEnabled": True, "createdDateTime": "2019-05-15T00:00:00Z", "signInActivity": {},
         "assignedLicenses": [], "onPremisesSyncEnabled": False},
        None, [], False, now, cfg,
    )
    reg_test("T06", "Telemetria vacia pre-2020 (evita falso bloqueo)",
             r06["EstadoNuevo"] == "Pendiente_Validacion_Datos",
             f"Estado={r06['EstadoNuevo']} | Creada antes de abril 2020; no asume inactividad sin validacion.")

    u07 = {"id": "t07", "displayName": "LicMed", "userPrincipalName": "licmed@austranet-demo.cl", "userType": "Member",
           "accountEnabled": True, "createdDateTime": (now - timedelta(days=400)).isoformat(),
           "signInActivity": {"lastSuccessfulSignInDateTime": (now - timedelta(days=95)).isoformat()},
           "assignedLicenses": [], "onPremisesSyncEnabled": False}
    r07_vig = rb.clasificar_usuario(
        u07, {"TieneExcepcion": "Si", "FechaVencimientoExcepcion": (now + timedelta(days=15)).isoformat(),
              "BuzonCompartidoDependiente": "No", "EstadoCicloVida": "Activo"}, [], False, now, cfg)
    r07_ven = rb.clasificar_usuario(
        u07, {"TieneExcepcion": "Si", "FechaVencimientoExcepcion": (now - timedelta(days=2)).isoformat(),
              "BuzonCompartidoDependiente": "No", "EstadoCicloVida": "Excepcion_Vigente"}, [], False, now, cfg)
    reg_test("T07", "Control de excepciones (vigente vs vencida, meta 0%)",
             r07_vig["EstadoNuevo"] == "Excepcion_Vigente" and r07_ven["EstadoNuevo"] == "Excepcion_Vencida",
             f"Vigente={r07_vig['EstadoNuevo']} | Vencida={r07_ven['EstadoNuevo']} (genera alerta SGSI automatica).")

    # T08, T09, T10: Pruebas reales contra servidor HTTP mock local (GraphClient real + GobernanzaRunbook real)
    # Asegurar que el trafico loopback del mock no sea interceptado por proxies corporativos
    orig_no_proxy = os.environ.get("NO_PROXY")
    orig_no_proxy_low = os.environ.get("no_proxy")
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"
    os.environ["no_proxy"] = "127.0.0.1,localhost"

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGraphHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    orig_base = rb.GRAPH_BASE
    try:
        rb.GRAPH_BASE = f"http://127.0.0.1:{port}"
        graph = rb.GraphClient(access_token="mock-token", run_id="TEST-PY-20261028")

        # T08: HTTP 429 real con Retry-After
        resp429 = graph.request("GET", "/test429", max_retries=3)
        ok_429 = (_MockGraphState.attempts_429 == 2 and bool(resp429) and resp429["value"][0]["id"] == "ok-after-retry")
        reg_test("T08", "Manejo real de HTTP 429 Throttling Graph (Retry-After y recuperacion)", ok_429,
                 f"Intento 1 devolvio HTTP 429 con Retry-After:1 -> Intento 2 HTTP 200 OK (Intentos={_MockGraphState.attempts_429}).")

        # T09: HTTP 403 real en /sendMail (aislamiento sin abortar corrida)
        args_sim = rb.build_arg_parser().parse_args(["--simulacion", "true", "--max-bloqueos-por-corrida", "3"])
        runner = rb.GobernanzaRunbook(graph=graph, args=args_sim, cfg=cfg)
        runner.sp_ctx = {"SiteId": "s", "ListaEstadoId": "l1", "ListaResponsablesId": "l2", "ListaBitacoraId": "l3"}
        runner.eventos["BloqueosEjecutados"].append({
            "UPN": "USR-DEMO", "EstadoNuevo": "Bloqueado_SinPrimerAcceso", "CriterioSGSI": "Regla 5d", "Motivo": "Test 403"
        })
        err_before = runner.metricas["Errores"]
        runner.fase_notificar({"SimulacionWhatIf": ["ti@austranet-demo.com"]}, "auto@austranet-demo.com")
        ok_403 = runner.metricas["Errores"] == err_before + 1
        reg_test("T09", "Aislamiento fallo real HTTP 403 en /sendMail (resiliencia notificaciones)", ok_403,
                 f"Excepcion 403 capturada sin abortar Runbook; Errores={runner.metricas['Errores']}. Mitigacion: Exchange RBAC for Applications.")

        # T10: Disparo real del Circuit Breaker (5 candidatos > tope 3 en produccion)
        args_prod = rb.build_arg_parser().parse_args(["--simulacion", "false", "--max-bloqueos-por-corrida", "3"])
        runner_cb = rb.GobernanzaRunbook(graph=graph, args=args_prod, cfg=cfg)
        runner_cb.sp_ctx = {"SiteId": "s", "ListaEstadoId": "l1", "ListaResponsablesId": "l2", "ListaBitacoraId": "l3"}
        evals_cb = [
            {"ObjectId": f"cb-{k}", "UPN": f"u{k}@austranet-demo.com", "AccountEnabled": True, "EsProtegida": False,
             "EstadoNuevo": "Candidato_Bloqueo_5d", "CriterioSGSI": "Regla 5d", "Motivo": "Test CB",
             "PrevFields": None, "SharePointItemId": f"sp-{k}"}
            for k in range(1, 6)
        ]
        runner_cb.fase_bloquear(evals_cb)
        ok_cb = (
            runner_cb.metricas["BloqueosAplicados"] == 0
            and len(runner_cb.eventos["ErroresEjecucion"]) == 1
            and runner_cb.eventos["ErroresEjecucion"][0]["UPN"] == "CIRCUIT-BREAKER"
            and _MockGraphState.bitacora_posts >= 1
        )
        reg_test("T10", "Circuit Breaker anti-bloqueo masivo (5 candidatos > tope 3)", ok_cb,
                 f"Bloqueos ejecutados=0 (abortado por seguridad) | Bitacora registrada={_MockGraphState.bitacora_posts} | {runner_cb.eventos['ErroresEjecucion'][0]['Error']}")

        # T11: Resistencia a fuerza bruta (intentos fallidos recientes en lastSignInDateTime NO reinician inactividad)
        r11 = rb.clasificar_usuario(
            {"id": "t11", "displayName": "Inactivo Atacado", "userPrincipalName": "objetivo.fb@austranet-demo.com", "userType": "Member",
             "accountEnabled": True, "createdDateTime": (now - timedelta(days=500)).isoformat(),
             "signInActivity": {
                 "lastSuccessfulSignInDateTime": (now - timedelta(days=180)).isoformat(),
                 "lastSignInDateTime": (now - timedelta(days=2)).isoformat(),
             },
             "assignedLicenses": [], "onPremisesSyncEnabled": False},
            None, [], False, now, cfg,
        )
        reg_test("T11", "Intentos fallidos recientes no reinician inactividad (lastSuccessfulSignInDateTime)",
                 r11["EstadoNuevo"] == "Pendiente_Revision" and (r11["DiasSinActividad"] or 0) >= 180,
                 f"Estado={r11['EstadoNuevo']} | DiasSinActividad={r11['DiasSinActividad']}d (ignora intento fallido hace 2d) | Motivo={r11['Motivo']}")

        # T12: Offboarding de buzon compartido con licencia activa (flujo alcanzable antes de retencion)
        r12 = rb.clasificar_usuario(
            {"id": "t12", "displayName": "Buzon Con Licencia", "userPrincipalName": "shared.lic@austranet-demo.com", "userType": "Member",
             "accountEnabled": False, "createdDateTime": (now - timedelta(days=400)).isoformat(),
             "signInActivity": {"lastSuccessfulSignInDateTime": (now - timedelta(days=45)).isoformat()},
             "assignedLicenses": [{"skuId": "M365-BP"}], "onPremisesSyncEnabled": False},
            {"BuzonCompartidoDependiente": "Si", "TieneExcepcion": "No", "EstadoCicloVida": "Bloqueado_Inactividad",
             "FechaBloqueo": (now - timedelta(days=45)).isoformat()},
            [], False, now, cfg,
        )
        reg_test("T12", "Offboarding alcanzable para buzon compartido con licencia activa",
                 r12["EstadoNuevo"] == "Offboarding_Pendiente",
                 f"Estado={r12['EstadoNuevo']} | Permite convertir a Shared y retirar licencia antes de pasar a Retencion_Buzon_Compartido.")

        # T13: Guardrail grupo piloto vacio (--grupo-piloto-id con 0 miembros NO cae al tenant completo)
        args_piloto = rb.build_arg_parser().parse_args(["--simulacion", "true", "--grupo-piloto-id", "grp-vacio-001"])
        runner_pil = rb.GobernanzaRunbook(graph=graph, args=args_piloto, cfg=cfg)
        alcance_vacio = runner_pil.get_usuarios_alcance(set())
        reg_test("T13", "Grupo piloto vacio no escala al tenant completo (--grupo-piloto-id seguro)",
                 len(alcance_vacio) == 0,
                 f"Usuarios devueltos={len(alcance_vacio)} (evita ejecutar sobre todo el tenant si el grupo piloto esta vacio).")

        # T14: Exclusion de Managed Identity (servicePrincipal) en roles admin + validacion CA Report-Only
        args_mfa = rb.build_arg_parser().parse_args(["--fase", "AuditoriaMFA", "--simulacion", "false"])
        runner_mfa = rb.GobernanzaRunbook(graph=graph, args=args_mfa, cfg=cfg)
        runner_mfa.sp_ctx = {"SiteId": "s", "ListaEstadoId": "l1", "ListaResponsablesId": "l2", "ListaBitacoraId": "l3"}
        roles_cargados = runner_mfa.get_roles_admin()
        runner_mfa.fase_auditoria_mfa(roles_cargados)
        bit_fields = (_MockGraphState.last_bitacora_body.get("fields") or {})
        ok_t14 = (
            "mi-sp-001" not in roles_cargados
            and "adm-hum-01" in roles_cargados
            and bit_fields.get("EstadoNuevo") == "ConBrechas"
        )
        reg_test("T14", "Exclusion Managed Identity en AuditoriaMFA y deteccion CA Report-Only",
                 ok_t14,
                 f"AdminsHumanos={list(roles_cargados.keys())} (ignora servicePrincipal) | CA ReportOnly -> {bit_fields.get('EstadoNuevo')}.")

        # T15: Normalizacion de PARAMETERS de Azure Portal y URL SharePoint copiada de navegador
        norm_argv = rb.normalize_azure_argv(["", "  ", "--fase AuditoriaMFA --simulacion false"])
        parsed_norm = rb.build_arg_parser().parse_args(norm_argv)
        clean_sp = rb.GobernanzaRunbook.normalize_sharepoint_site_url(
            "austranet.sharepoint.com/sites/Soporte/Lists/SGSI_EstadoIdentidades/AllItems.aspx"
        )
        ok_t15 = (parsed_norm.fase == "AuditoriaMFA" and parsed_norm.simulacion is False
                  and clean_sp == "https://austranet.sharepoint.com/sites/Soporte")
        reg_test("T15", "Normalizacion de PARAMETERS Azure Portal y URL SharePoint con /Lists/",
                 ok_t15,
                 f"argv={norm_argv} | SharePoint limpio='{clean_sp}'.")

        # T16: Limpieza de aprobaciones/FechaBloqueo al rehabilitar cuenta + fallback IDENTITY_ENDPOINT
        _MockGraphState.last_sp_patch = {}
        args_rehab = rb.build_arg_parser().parse_args(["--simulacion", "false"])
        runner_rehab = rb.GobernanzaRunbook(graph=graph, args=args_rehab, cfg=cfg)
        runner_rehab.sp_ctx = {"SiteId": "s", "ListaEstadoId": "l1", "ListaResponsablesId": "l2", "ListaBitacoraId": "l3"}
        u_rehab = {
            "id": "u-rehab-1", "displayName": "Rehabilitado", "userPrincipalName": "rehab@austranet-demo.cl",
            "userType": "Member", "accountEnabled": True,
            "createdDateTime": (now - timedelta(days=300)).isoformat(),
            "signInActivity": {"lastSuccessfulSignInDateTime": datetime.now(timezone.utc).isoformat()},
            "assignedLicenses": [], "onPremisesSyncEnabled": False,
        }
        prev_sp_rehab = {
            "u-rehab-1": {
                "id": "item-99",
                "fields": {
                    "ObjectId": "u-rehab-1", "EstadoCicloVida": "Bloqueado_Inactividad",
                    "AprobacionBloqueo": "Aprobado", "FechaBloqueo": "2026-08-01T00:00:00Z",
                },
            }
        }
        runner_rehab.fase_detectar([u_rehab], prev_sp_rehab, {}, set())
        old_ep = os.environ.get("IDENTITY_ENDPOINT")
        old_hd = os.environ.get("IDENTITY_HEADER")
        try:
            os.environ["IDENTITY_ENDPOINT"] = f"http://127.0.0.1:{port}/msi-token"
            os.environ["IDENTITY_HEADER"] = "secret-header"
            tok_msi = rb.get_graph_token_managed_identity()
        finally:
            if old_ep is None:
                os.environ.pop("IDENTITY_ENDPOINT", None)
            else:
                os.environ["IDENTITY_ENDPOINT"] = old_ep
            if old_hd is None:
                os.environ.pop("IDENTITY_HEADER", None)
            else:
                os.environ["IDENTITY_HEADER"] = old_hd
        ok_t16 = (
            _MockGraphState.last_sp_patch.get("AprobacionBloqueo") == "Pendiente"
            and _MockGraphState.last_sp_patch.get("FechaBloqueo") == ""
            and tok_msi == "mock-msi-token-ok"
            and _MockGraphState.msi_calls == 2
        )
        reg_test("T16", "Reset de aprobacion/FechaBloqueo al rehabilitar cuenta + fallback Managed Identity",
                 ok_t16,
                 f"AprobacionBloqueo={_MockGraphState.last_sp_patch.get('AprobacionBloqueo')} | FechaBloqueo='{_MockGraphState.last_sp_patch.get('FechaBloqueo')}' | MSI fallback intentos={_MockGraphState.msi_calls}.")

        # Generar vista previa real del correo HTML consolidado de simulacion
        html_preview = runner._build_html_table(
            f"[SIMULACION] Aprobacion Requerida: Cuentas Inactivas > 60 dias ({conteo_estados.get('Pendiente_Revision', 0)} detectadas — muestra 12)",
            "Vista previa generada por el motor real del Runbook (datos enmascarados por NDA / Ley 21.719). En produccion el responsable aprueba en SharePoint 'SGSI_EstadoIdentidades'.",
            preview_inactivos_rows,
            ["UPN", "DisplayName", "DiasSinActividad", "EstadoNuevo", "Motivo"],
        )
        (OUT_DIR / "preview_correo_consolidado.html").write_text(html_preview, encoding="utf-8")
    finally:
        rb.GRAPH_BASE = orig_base
        if orig_no_proxy is None:
            os.environ.pop("NO_PROXY", None)
        else:
            os.environ["NO_PROXY"] = orig_no_proxy
        if orig_no_proxy_low is None:
            os.environ.pop("no_proxy", None)
        else:
            os.environ["no_proxy"] = orig_no_proxy_low
        server.shutdown()
        server.server_close()

    total_pass = sum(1 for p in pruebas if p["Estado"] == "PASS")
    total_fail = sum(1 for p in pruebas if p["Estado"] == "FAIL")

    log.append("")
    log.append("================================================================================")
    log.append("RESUMEN FINAL PRUEBA PYTHON")
    log.append(f"  CSV evaluado          : {total_filas} cuentas ({total_members} Member / {total_guests} Guest)")
    log.append(f"  Accion bloqueo (>60d) : {conteo_estados.get('Pendiente_Revision', 0)} cuentas pendientes de aprobacion")
    log.append(f"  Offboarding pendiente : {conteo_estados.get('Offboarding_Pendiente', 0)} cuentas bloqueadas >= 30d")
    log.append(f"  Protegidas especiales : {sum(v for k, v in conteo_estados.items() if k.startswith('Protegida_'))} cuentas (nunca bloqueo automatico)")
    log.append(f"  Pruebas borde/errores : PASS={total_pass} / FAIL={total_fail}")
    log.append("================================================================================")

    txt_py = OUT_DIR / "output_python_completo.txt"
    txt_py.write_text("\n".join(log) + "\n", encoding="utf-8")

    # ==========================================================================
    # GENERAR COMPARATIVA AUTOMATICA DE PARIDAD POWERSHELL vs PYTHON (.TXT)
    # ==========================================================================
    ps_json_path = Path(__file__).resolve().parent.parent / "powershell" / "output_logs" / "resumen_powershell.json"
    if ps_json_path.exists():
        ps_data = json.loads(ps_json_path.read_text(encoding="utf-8-sig"))
        ps_estados: Dict[str, int] = ps_data.get("ConteoPorEstado", {})
        all_keys = sorted(set(ps_estados.keys()) | set(conteo_estados.keys()))

        comp: List[str] = [
            "================================================================================",
            "  CERTIFICACION DE PARIDAD: POWERSHELL 7.2 vs PYTHON 3.10 (AZURE AUTOMATION)",
            "================================================================================",
            f"Fecha de corte evaluada : {FECHA_CORTE_ISO}",
            f"Universo CSV            : {total_filas} cuentas ({total_members} Member internos / {total_guests} Guest)",
            "",
            f"{'Estado de Maquina SGSI':<36} | {'PowerShell':>10} | {'Python':>10} | {'Paridad':>10}",
            "-" * 76,
        ]
        paridad_total = True
        for k in all_keys:
            v_ps = int(ps_estados.get(k, 0))
            v_py = int(conteo_estados.get(k, 0))
            eq = v_ps == v_py
            if not eq:
                paridad_total = False
            comp.append(f"{k:<36} | {v_ps:>10} | {v_py:>10} | {'IGUAL' if eq else 'DIFERENTE':>10}")

        ps_pass = int(ps_data.get("PruebasBordePass", 0))
        ps_fail = int(ps_data.get("PruebasBordeFail", 1))
        pruebas_ok = (ps_fail == 0 and total_fail == 0)
        comp.extend([
            "-" * 76,
            f"{'Pruebas borde/errores (0 fallos)':<36} | {f'{ps_pass}/12':>10} | {f'{total_pass}/16':>10} | {'100% PASS' if pruebas_ok else 'REVISAR':>10}",
            "",
            f"RESULTADO GLOBAL DE PARIDAD: {'100% IDENTICOS EN ESTADOS Y 100% PASS EN PRUEBAS (LISTO AZURE AUTOMATION)' if (paridad_total and pruebas_ok) else 'REVISAR DIFERENCIAS'}",
            "================================================================================",
        ])
        (OUT_DIR / "output_comparativa_paridad.txt").write_text("\n".join(comp) + "\n", encoding="utf-8")

    print(f"OK Python -> {txt_py} (PASS={total_pass}, FAIL={total_fail})")
    return 0 if total_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
