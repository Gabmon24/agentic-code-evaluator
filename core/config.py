"""
Configuration settings for the Agentic Code Evaluator.
Supports environment-based overrides for enterprise deployment.
"""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    APP_NAME: str = "Agentic Code Evaluator & AST Security Sentinel"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = os.getenv("APP_ENV", "production")
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8000"))
    DEBUG: bool = os.getenv("DEBUG", "false").lower() in ("true", "1")

    # Security Thresholds
    BLOCK_ON_SEVERITY: str = os.getenv("BLOCK_ON_SEVERITY", "HIGH")
    MIN_ACCEPTABLE_SCORE: float = float(os.getenv("MIN_ACCEPTABLE_SCORE", "70.0"))
    MAX_CYCLOMATIC_COMPLEXITY: int = int(os.getenv("MAX_CYCLOMATIC_COMPLEXITY", "15"))

    # Agent Engine Configuration
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "deterministic")  # deterministic | ollama | openai
    LLM_MODEL: str = os.getenv("LLM_MODEL", "llama3.2:latest")
    OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")


settings = Settings()
