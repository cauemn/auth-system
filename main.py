# main.py
import logging
from fastapi import FastAPI, Request
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from auth_system.auth import routes as auth_routes
from auth_system.logging_config import setup_logging

# Setup logging
setup_logging()
logger = logging.getLogger("auth_system")

limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title = "Sistema de Autenticação",
    description = "API para um sistema de autenticação reutilizável.",
    version = "1.0.0",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Middleware para logar todas as requisições HTTP recebidas e suas respectivas respostas.
# Isso é útil para depuração e para ter um registro de auditoria de alto nível.
@app.middleware("http")
async def log_requests(request: Request, call_next):
    logger.info(f"Requisição: {request.method} {request.url}")
    response = await call_next(request)
    logger.info(f"Resposta: {response.status_code}")
    return response

@app.get("/", tags=["Root"])
def read_root() -> dict[str, str]:
    return {"message": "Bem-vindo - Sistema de Autenticação!"}

app.include_router(auth_routes.router)