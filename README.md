# Kit de seguridad para vSphere 7.0

Scripts de PowerCLI para auditar y remediar la configuración de seguridad de vSphere 7.0 (ESXi, máquinas virtuales y vCenter), con los controles y valores de la guía de seguridad de vSphere 7 (versión 703-20250422-01).

Mantenido por [NachoAprende IT](https://nachoaprendeit.com).

> **Versión adaptada, no oficial de Broadcom.** Este kit deriva de las herramientas oficiales de la guía de seguridad de vSphere 8.0.3 (Copyright 2024 Broadcom, Apache 2.0), adaptadas a los valores de la guía de vSphere 7. Ver [NOTICE](NOTICE). Pruébalo primero en un laboratorio.

## Contenido

La carpeta [`scg7-kit/`](scg7-kit/) tiene todo lo necesario (los archivos deben quedar juntos en la misma carpeta):

| Archivo | Para qué sirve |
|---|---|
| `connect.ps1` | Abre la conexión al vCenter |
| `audit-all-7.ps1` | Audita hosts, VMs y vCenter y genera un `00-summary.csv` |
| `audit-esxi-7.ps1`, `audit-vm-7.ps1`, `audit-vcenter-7.ps1` | Auditoría por objeto (solo lectura) |
| `remediate-esxi-7.ps1`, `remediate-vm-7.ps1`, `remediate-vcenter-7.ps1` | Remediación por objeto |
| `Guia-vSphere-7.0-herramientas-seguridad.pdf` | Guía completa: parámetros, ejemplos y notas |
| `LEEME.txt`, `NOTICE.txt`, `LICENSE-2.0.txt` | Resumen de uso, origen del kit y licencia |

## Uso rápido

```powershell
# 1) Conectar
.\connect.ps1 -vCenter vcenter.dominio -User administrator@vsphere.local

# 2) Auditar todo
.\audit-all-7.ps1 -OutputDirName C:\salida\auditoria

# 3) Remediar (por objeto)
.\remediate-esxi-7.ps1 -Name esxi01.dominio -OutputFileName esxi01.txt -AcceptEULA

# 4) Volver a auditar para verificar
```

## Antes de remediar

- Los scripts de remediación **aplican los cambios al ejecutarse**, no tienen modo simulación.
- Los cambios delicados (por ejemplo `-EnableLockdownMode` o `-UpdateHardwareVersion`) solo se hacen si pasas su parámetro. Lo que no se puede resolver sin datos del sitio queda como `[REVIEW]`.
- Haz respaldo de la configuración y revisa la guía en PDF antes de usarlo en producción.
- Algunos controles no tienen API pública y se hacen a mano (la guía los lista).

## Estados del log

`PASS`, `FAIL`, `REVIEW` (revisar a mano), `NA` (no disponible), `UPDATE` (cambiado) y `ERROR`.

## Licencia

Apache License 2.0. Ver [LICENSE](LICENSE) y [NOTICE](NOTICE).
