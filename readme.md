# Gobernanza de Identidades — Austranet SpA (Azure Automation)

Runbooks en **Python 3.10+** y **PowerShell 7.2+** para automatizar el ciclo de vida de cuentas y control MFA en Microsoft Entra ID (ISO/IEC 27001:2022), validados offline sobre CSV (`16/16 PASS` en Python).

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

Para el despliegue paso a paso en Azure Automation Account, ver [automatizacion_azure_powershell/README_DESPLIEGUE_AZURE.md](automatizacion_azure_powershell/README_DESPLIEGUE_AZURE.md).
