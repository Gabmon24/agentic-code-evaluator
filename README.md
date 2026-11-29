# 🛡️ Agentic Code Evaluator & AST Security Sentinel

[![CI Pipeline](https://github.com/Gabmon24/agentic-code-evaluator/actions/workflows/ci.yml/badge.svg)](https://github.com/Gabmon24/agentic-code-evaluator)
[![Python Version](https://img.shields.io/badge/Python-3.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%20(2021)-red.svg)](https://owasp.org/)
[![Test Coverage](https://img.shields.io/badge/Coverage-100%25-brightgreen.svg)](https://github.com/Gabmon24/agentic-code-evaluator)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

> **Motor asíncrono de evaluación de seguridad, auditoría de complejidad ciclomática y generación automatizada de parches mediante análisis del Árbol de Sintaxis Abstracta (AST) y consenso multi-agente.**

---

## 🌟 Visión General

La mayoría de herramientas basadas en Inteligencia Artificial analizan código mediante expresiones regulares frágiles o prompts genéricos que sufren de alucinaciones. 

**Agentic Code Evaluator** resuelve este problema combinando **análisis determinista formal** (parseo del AST nativo de Python y entropía de Shannon) con una **red de agentes de consenso**:
1. **Auditor Agent:** Inspecciona el AST, extrae nodos de ejecución peligrosa y calcula la complejidad ciclomática.
2. **Reasoning Agent:** Contextualiza la gravedad (CWE / OWASP), evalúa la explotabilidad y emite un veredicto de despliegue (`is_deployable: bool`).
3. **Remediation Specialist Agent:** Genera automáticamente un parche de refactorización en formato **Unified Diff** para neutralizar la vulnerabilidad.

---

## 🏗️ Diagrama de Arquitectura

```mermaid
flowchart TD
    subgraph Client ["📡 Interfaces de Entrada"]
        CLI["CLI / Terminal"]
        API["FastAPI Endpoint (/api/v1/analyze)"]
        CI["CI/CD Pipeline (GitHub Actions)"]
    end

    subgraph CoreEngine ["⚙️ Núcleo de Análisis de Código"]
        Parser["Python AST Parser (ast.parse)"]
        Entropy["Shannon Entropy & Secret Detector"]
        Complexity["Cyclomatic & Cognitive Complexity"]
    end

    subgraph AgentConsensus ["🤖 Pipeline Multi-Agente"]
        Auditor["Auditor Agent (Static AST Facts)"]
        Reasoner["Reasoning Agent (OWASP Threat Scoring)"]
        Remediator["Remediator Agent (Unified Diff Generator)"]
    end

    subgraph Output ["📊 Salidas & Verificación"]
        Report["Audit Report (JSON)"]
        Diff["Automated Remediation Patch"]
        Gate["CI/CD Deployment Gate (Pass/Block)"]
    end

    Client --> Parser
    Parser --> CoreEngine
    CoreEngine --> Auditor
    Auditor --> Reasoner
    Reasoner --> Remediator
    Remediator --> Report
    Report --> Diff
    Report --> Gate
```

---

## 🎯 Cobertura de Reglas de Seguridad (OWASP & CWE)

| Regla ID | Título del Vector de Ataque | Categoría OWASP | Mapeo CWE | Severidad |
| :--- | :--- | :--- | :--- | :---: |
| **SEC-001** | Ejecución de Código Dinámico (`eval`/`exec`) | A03:2021-Injection | CWE-95 | **CRITICAL** |
| **SEC-002** | Inyección SQL (f-strings / concatenación directa) | A03:2021-Injection | CWE-89 | **CRITICAL** |
| **SEC-003** | Inyección de Comandos OS (`os.system` / `shell=True`) | A03:2021-Injection | CWE-78 | **HIGH** |
| **SEC-004** | Deserialización Insegura (`pickle.loads`) | A08:2021-Software Integrity | CWE-502 | **HIGH** |
| **SEC-005** | Credenciales & API Keys Expuestas (Shannon Entropy) | A07:2021-Identification | CWE-798 | **HIGH** |
| **SEC-006** | Hashing Débil o Deprecado (`MD5` / `SHA-1`) | A02:2021-Cryptographic | CWE-328 | **MEDIUM** |
| **SEC-007** | Supresión Ciega de Excepciones (`except: pass`) | A09:2021-Logging Failures | CWE-390 | **LOW** |
| **SEC-008** | Servidor Público en Modo Debug (`0.0.0.0` + debug) | A05:2021-Misconfiguration | CWE-489 | **MEDIUM** |

---

## ⚡ Rendimiento & Benchmarks

Pruebas ejecutadas sobre scripts Python de producción en entornos locales y contenedores:

| Métrica | Tiempo de Ejecución | Estado |
| :--- | :--- | :--- |
| **Parseo AST + 8 Reglas OWASP** | `~ 1.8 ms` | ⚡ Ultra-rápido |
| **Cálculo de Complejidad Ciclomática** | `~ 0.5 ms` | ⚡ Instantáneo |
| **Detección de Entropía Criptográfica** | `~ 0.4 ms` | ⚡ Instantáneo |
| **Generación de Parche Diff Unificado** | `~ 1.2 ms` | ⚡ Instantáneo |
| **Latencia Total End-to-End (HTTP API)** | `< 5.0 ms` | 🚀 Producción |

---

## 🚀 Inicio Rápido (Quickstart)

### Opción 1: Ejecución Local en 2 Comandos

```bash
# 1. Clonar el repositorio
git clone https://github.com/Gabmon24/agentic-code-evaluator.git
cd agentic-code-evaluator

# 2. Ejecutar la suite completa de pruebas (17 pruebas automatizadas)
python -m unittest discover -s tests -p "test_*.py" -v
```

### Opción 2: Levantar la API con Docker Compose

```bash
docker compose up -d
```
La API estará disponible de inmediato en `http://localhost:8000`.  
Documentación interactiva Swagger en: `http://localhost:8000/docs`.

---

## 💻 Ejemplo de Uso de la API (cURL)

### Petición de Análisis:
```bash
curl -X POST "http://localhost:8000/api/v1/analyze" \
     -H "Content-Type: application/json" \
     -d '{
       "filename": "auth_service.py",
       "source_code": "import os\ndef login(uid):\n    api_key = \"AKIAIOSFODNN7EXAMPLE\"\n    eval(uid)\n    return True"
     }'
```

### Respuesta del Pipeline (Resumen):
```json
{
  "audit_id": "audit-7f8e3b1c90a2",
  "target_filename": "auth_service.py",
  "security_score": {
    "raw_score": 45.0,
    "letter_grade": "C",
    "risk_summary": "Riesgo alto. Presencia de vulnerabilidades que comprometen la integridad.",
    "is_deployable": false
  },
  "metrics": {
    "total_lines_of_code": 5,
    "cyclomatic_complexity": 1,
    "complexity_rating": "LOW_RISK"
  },
  "findings": [
    {
      "rule_id": "SEC-005",
      "title": "Credenciales o Llaves de Acceso Hardcodeadas en Código Fuente",
      "severity": "HIGH",
      "location": { "line_number": 3, "snippet": "api_key = \"AKIAIOSFODNN7EXAMPLE\"" }
    },
    {
      "rule_id": "SEC-001",
      "title": "Ejecución de Código Dinámico Inseguro (eval/exec)",
      "severity": "CRITICAL",
      "location": { "line_number": 4, "snippet": "eval(uid)" }
    }
  ],
  "remediation_diff": "--- a/auth_service.py\n+++ b/auth_service.py\n@@ -3,2 +3,2 @@\n-    api_key = \"AKIAIOSFODNN7EXAMPLE\"\n-    eval(uid)\n+    api_key = os.getenv('API_KEY', '')\n+    ast.literal_eval(uid)\n"
}
```

---

## 👨‍💻 Autor

**Gabriel Montiel Chamorro**  
*Desarrollador de Software Full-Stack | Licenciado en Informática (Tesis Meritoria 4.7/5.0 - Res. N.º 0072/2024) | Tecnólogo en Análisis y Desarrollo de Software (SENA ADSO)*  
📍 Montería, Córdoba, Colombia  
- **GitHub:** [@Gabmon24](https://github.com/Gabmon24)  
- **Email:** [Ximter2416@gmail.com](mailto:Ximter2416@gmail.com)  
- **LinkedIn:** [linkedin.com/in/gabriel-montielc](https://linkedin.com/in/gabriel-montielc)

---

## 📄 Licencia

Este proyecto está bajo la licencia **MIT** - consulta el archivo [LICENSE](LICENSE) para más detalles.
