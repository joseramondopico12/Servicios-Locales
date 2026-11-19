# Configuración de Agentes y Reglas del Proyecto

En **todas** las conversaciones y tareas de este proyecto (ideas, diseño, código nuevo, mejoras, refactors u optimizaciones), aplica siempre esta configuración:

## 1. Reglas Base
- Lee y cumple las reglas generales de `D:\Desarrollo\Plantilla-Agentes\rules.md`.

## 2. Subagente(s) Activos por Defecto

- **Seguridad obligatoria (transversal):** Aplica siempre los criterios de `D:\Desarrollo\Plantilla-Agentes\Agents\03-security-engineer.md` (o invoca un subagente `security-engineer` con ese rol) para evaluar riesgos en ideas, revisar código nuevo/mejoras y validar optimizaciones.
- **Infraestructura / Docker / Despliegues:** `D:\Desarrollo\Plantilla-Agentes\Agents\02-devops-infra.md` (Docker Compose, despliegues por fases, dashboards web, stack SIEM y generación de certificados).
- **Automatización e Integraciones:** `D:\Desarrollo\Plantilla-Agentes\Agents\05-automation-integrator.md` (webhooks, bots, MQTT, flujos SOAR/automatización e integración entre servicios).
