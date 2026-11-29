"""
FastAPI Application Entrypoint.
Configures middleware, CORS, security headers, and router mounting.
"""

import time
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from core.config import settings
from api.routes import router


def create_application() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "Enterprise-grade Multi-Agent Code Security and Complexity Evaluator. "
            "Parses Python Abstract Syntax Trees (AST) to detect OWASP vulnerabilities, "
            "calculates cyclomatic metrics, and synthesizes automated remediation diffs."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # CORS configuration
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Performance and latency telemetry middleware
    @app.middleware("http")
    async def add_process_time_header(request: Request, call_next):
        start_time = time.perf_counter()
        response = await call_next(request)
        process_time = (time.perf_counter() - start_time) * 1000  # ms
        response.headers["X-Process-Time-Ms"] = f"{process_time:.2f}"
        response.headers["X-Engine"] = "AST-Sentinel-V1"
        return response

    # Mount routes
    app.include_router(router)

    return app


app = create_application()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api.app:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)
