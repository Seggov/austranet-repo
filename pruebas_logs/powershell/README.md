# Pruebas Offline — PowerShell

Valida las funciones reales de [RB-Austranet-GobernanzaIdentidades.ps1](../../automatizacion_azure_powershell/RB-Austranet-GobernanzaIdentidades.ps1) en modo offline, sin conectarse a Microsoft Cloud ni ejecutar cambios en el tenant.

## Qué hace `probar_powershell.ps1`

1. **Evaluación sobre CSV (495 cuentas):** carga el motor del Runbook PowerShell y clasifica las `189` cuentas `Member` (`306` `Guest` excluidas en Fase 1) priorizando `data/local_privado/` si existe en local o `data/exportUsers_anonimizado_2026-10-28.csv`.
2. **Batería de 12 casos borde y errores (`T01`–`T12`):** verifica exactamente las mismas reglas de negocio, salvaguardas (`15` roles admin, buzón compartido, AD híbrido, intentos fallidos) y errores simulados (`HTTP 429`, `HTTP 403` en envío de correo y *Circuit Breaker*) que la suite de Python.

## Ejecución

```powershell
powershell -ExecutionPolicy Bypass -File .\pruebas_logs\powershell\probar_powershell.ps1
```

## Salidas (`output_logs/`)

- `output_powershell_completo.txt` — Log paso a paso enmascarado (sin PII) y resultado de `T01`–`T12`.
- `resumen_powershell.json` — Conteos por estado y pruebas usados para validar paridad contra Python.
