"""
Rule definitions and metadata for security audits.
Mapped to OWASP Top 10 (2021) and MITRE CWE specifications.
"""

from core.models import SeverityLevel, OWASPCategory


SECURITY_RULES_REGISTRY = {
    "SEC-001": {
        "title": "Ejecución de Código Dinámico Inseguro (eval/exec)",
        "description": "Uso directo de funciones eval() o exec() que pueden permitir ejecución remota de código arbitrario.",
        "severity": SeverityLevel.CRITICAL,
        "owasp_category": OWASPCategory.A03_INJECTION,
        "cwe_id": "CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code",
        "remediation": "Reemplazar eval/exec por analizadores seguros como ast.literal_eval() para estructuras de datos, o despachadores basados en diccionarios.",
        "exploitability_score": 9.8,
    },
    "SEC-002": {
        "title": "Vulnerabilidad Potencial de Inyección SQL (Concatenación Directa)",
        "description": "Se detectó concatenación de cadenas o uso de f-strings dentro de llamadas a execute() o consultas a base de datos.",
        "severity": SeverityLevel.CRITICAL,
        "owasp_category": OWASPCategory.A03_INJECTION,
        "cwe_id": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
        "remediation": "Utilizar consultas parametrizadas (e.g. cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))) o un ORM seguro como SQLAlchemy 2.0.",
        "exploitability_score": 9.4,
    },
    "SEC-003": {
        "title": "Inyección de Comandos del Sistema Operativo (shell=True / os.system)",
        "description": "Invocación de procesos del sistema con el intérprete de shell activado o mediante os.system().",
        "severity": SeverityLevel.HIGH,
        "owasp_category": OWASPCategory.A03_INJECTION,
        "cwe_id": "CWE-78: Improper Neutralization of Special Elements used in an OS Command",
        "remediation": "Pasar argumentos como lista a subprocess.run(['cmd', 'arg1']) con shell=False explícito, evitando la interpretación de metacaracteres.",
        "exploitability_score": 8.7,
    },
    "SEC-004": {
        "title": "Deserialización Insegura de Objetos (pickle / yaml inseguro)",
        "description": "Uso de pickle.loads() o yaml.load() sin cargador seguro con datos no confiables.",
        "severity": SeverityLevel.HIGH,
        "owasp_category": OWASPCategory.A08_SOFTWARE_INTEGRITY,
        "cwe_id": "CWE-502: Deserialization of Untrusted Data",
        "remediation": "Utilizar formatos de intercambio seguros como JSON o Protocol Buffers. En YAML, usar yaml.safe_load().",
        "exploitability_score": 8.9,
    },
    "SEC-005": {
        "title": "Credenciales o Llaves de Acceso Hardcodeadas en Código Fuente",
        "description": "Detección de patrones de API Keys, tokens privados o contraseñas con alta entropía incrustadas en el código.",
        "severity": SeverityLevel.HIGH,
        "owasp_category": OWASPCategory.A07_IDENTIFICATION_FAILURES,
        "cwe_id": "CWE-798: Use of Hard-coded Credentials",
        "remediation": "Extraer las credenciales a variables de entorno (.env) o gestores de secretos (AWS Secrets Manager / Vault).",
        "exploitability_score": 8.5,
    },
    "SEC-006": {
        "title": "Algoritmo Criptográfico Débil o Deprecado (MD5 / SHA-1)",
        "description": "Uso de algoritmos de hash criptográficamente rotos susceptibles a ataques de colisión.",
        "severity": SeverityLevel.MEDIUM,
        "owasp_category": OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES,
        "cwe_id": "CWE-328: Use of Weak Hash",
        "remediation": "Migrar a SHA-256 / SHA-512 para integridad, o bcrypt / argon2id para hashing seguro de contraseñas.",
        "exploitability_score": 6.0,
    },
    "SEC-007": {
        "title": "Supresión Silenciosa de Excepciones (Blind Exception Catch)",
        "description": "Bloque try-except que captura excepciones genéricas y las descarta con pass, ocultando fallos críticos.",
        "severity": SeverityLevel.LOW,
        "owasp_category": OWASPCategory.A09_LOGGING_FAILURES,
        "cwe_id": "CWE-390: Detection of Error Condition Without Action",
        "remediation": "Capturar tipos de excepción específicos y registrar el error con el módulo logging estructurado.",
        "exploitability_score": 3.5,
    },
    "SEC-008": {
        "title": "Configuración Insegura de Servidor en Modo Debug",
        "description": "Servidor enlazado a interfaz pública 0.0.0.0 con modo depuración activo en código productivo.",
        "severity": SeverityLevel.MEDIUM,
        "owasp_category": OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        "cwe_id": "CWE-489: Active Debug Code",
        "remediation": "Desactivar debug=True en producción y enlazar a 127.0.0.1 salvo que esté detrás de un reverse proxy.",
        "exploitability_score": 6.8,
    },
}
