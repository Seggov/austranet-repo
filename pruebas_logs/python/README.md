# Pruebas Offline — Python

Valida el motor real de [RB_Austranet_GobernanzaIdentidades.py](../../automatizacion_azure_python/RB_Austranet_GobernanzaIdentidades.py) de forma local, sin conectarse a Azure ni modificar cuentas reales.

## Qué hace `probar_python.py`

1. **Clasificación masiva sobre CSV (495 cuentas):** evalúa las `189` cuentas internas (`Member`) y excluye las `306` invitadas (`Guest`) en Fase 1, usando `data/local_privado/` si existe localmente o el espejo anonimizado `data/exportUsers_anonimizado_2026-10-28.csv`.
2. **Pruebas de robustez y casos borde (`T01`–`T16`, `16/16 PASS`):**
   - Regla de 5 días sin primer login (bloqueo anti fuerza bruta sin MFA), inactividad `> 60` días con aprobación en SharePoint, protección de 15 roles admin, buzones compartidos, cuentas híbridas AD local, telemetría vacía pre-2020, excepciones vigentes/vencidas e intentos fallidos recientes (`lastSignInDateTime`).
   - Servidor HTTP mock local para `HTTP 429` (`Retry-After`), `HTTP 403` en `/sendMail`, *Circuit Breaker*, resguardo de `--grupo-piloto-id` vacío, exclusión de Managed Identity en `AuditoriaMFA` con validación de Conditional Access activo (`enabled`), normalización de `PARAMETERS`/URL SharePoint y limpieza de aprobaciones al rehabilitar cuentas.

## Ejecución

```powershell
python .\pruebas_logs\python\probar_python.py
```

## Salidas (`output_logs/`)

- `output_python_completo.txt` — Log paso a paso enmascarado (sin PII) y resultado de `T01`–`T16`.
- `preview_correo_consolidado.html` — Vista previa del correo HTML de notificación consolidada.
- `output_comparativa_paridad.txt` — Comparativa automática contra PowerShell (si existe su resumen).
