# auth/routes.py
import logging
from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import func
from fastapi.security import OAuth2PasswordRequestForm
from datetime import timedelta
from config import settings
from slowapi import Limiter
from slowapi.util import get_remote_address

from . import crud, schemas, security, models, email
from .models import User
from .database import AsyncSessionLocal

router = APIRouter(
    prefix = "/auth",
    tags = ["Authentication"]
)

# Configura um limitador de requisições para proteger contra ataques de força bruta.
# A chave é o endereço de IP do cliente, garantindo que o limite é por usuário.
limiter = Limiter(key_func=get_remote_address)
logger = logging.getLogger("auth_system.routes")

async def get_db_session() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()

@router.post(
    "/register",
    response_model = schemas.UserPublic,
    status_code = status.HTTP_201_CREATED,
    summary = "Registra novo usuário",
    description = "Cria um novo usuário e retorna os dados públicos do usuário criado."
)
@limiter.limit("5/minute") # Limita a 5 requisições por minuto por IP.
async def register_new_user(
    request: Request,
    user_data: schemas.UserCreate,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db_session)
) -> User:
    logger.info(f"Iniciando registro para o e-mail: {user_data.email}")
    existing_user = await crud.get_user_by_email(db, email=user_data.email)
    if existing_user:
        logger.warning(f"Tentativa de registro com e-mail já existente: {user_data.email}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="O e-mail fornecido já está em uso. Por favor, tente fazer login ou use um e-mail diferente.",
        )
    
    created_user = await crud.create_user(db=db, user=user_data)
    logger.info(f"Usuário {created_user.email} criado com sucesso")
    
    token = security.create_email_confirmation_token(created_user.email)
    # O envio de e-mail é uma operação de I/O que pode ser lenta.
    # Usar BackgroundTasks permite que a resposta seja enviada ao cliente imediatamente,
    # enquanto o e-mail é enviado em segundo plano.
    background_tasks.add_task(
        email.send_confirmation_email, created_user, token
    )
    
    return created_user


@router.post(
    "/login",
    response_model=schemas.Token,
    summary="Realiza o login de um usuário"
)
@limiter.limit("10/minute") # Limite mais brando para o login.
async def login_for_access_token(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: AsyncSession = Depends(get_db_session)
) -> dict[str, str]:
    logger.info(f"Tentativa de login para o usuário: {form_data.username}")
    user = await crud.get_user_by_email(db, email=form_data.username)

    if not user or not security.verify_password(form_data.password, user.password_hash):
        logger.warning(f"Falha na tentativa de login para o usuário: {form_data.username}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="E-mail ou senha incorretos",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if not user.is_confirmed:
        logger.warning(f"Tentativa de login de usuário não confirmado: {form_data.username}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="E-mail não confirmado. Por favor, verifique sua caixa de entrada."
        )
    
    user.last_login_at = func.now()
    await db.commit()
    logger.info(f"Usuário {form_data.username} logado com sucesso")
    
    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = security.create_access_token(
        data={"sub": user.email}, expires_delta=access_token_expires
    )
    
    refresh_token_expires = timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    refresh_token = security.create_refresh_token(
        data={"sub": user.email}, expires_delta=refresh_token_expires
    )

    return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

@router.post("/token/refresh", response_model=schemas.Token)
async def refresh_token(
    current_user: models.User = Depends(security.get_user_from_refresh_token),
) -> dict[str, str]:
    logger.info(f"Renovando token para o usuário: {current_user.email}")
    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = security.create_access_token(
        data={"sub": current_user.email}, expires_delta=access_token_expires
    )
    
    refresh_token_expires = timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    refresh_token = security.create_refresh_token(
        data={"sub": current_user.email}, expires_delta=refresh_token_expires
    )
    
    return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}


@router.get(
    "/users/me",
    response_model=schemas.UserPublic,
    summary="Obtém os dados do usuário logado"
)
async def read_users_me(
    current_user: models.User = Depends(security.get_current_user)
) -> User:
    return current_user


@router.get(
    "/confirm-email/{token}",
    summary="Confirma o e-mail de um usuário"
)
async def confirm_email(token: str, db: AsyncSession = Depends(get_db_session)):
    logger.info(f"Confirmando e-mail para o token: {token}")
    email_address = security.verify_email_confirmation_token(token)
    
    if not email_address:
        logger.warning(f"Token de confirmação de e-mail inválido ou expirado: {token}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Token de confirmação inválido ou expirado."
        )
        
    user = await crud.get_user_by_email(db, email=email_address)
    
    if not user:
        logger.warning(f"Usuário não encontrado para confirmação de e-mail: {email_address}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuário não encontrado."
        )
        
    if user.is_confirmed:
        logger.info(f"E-mail já confirmado para o usuário: {email_address}")
        return {"message": "E-mail já foi confirmado."}
        
    user.is_confirmed = True
    await db.commit()
    logger.info(f"E-mail confirmado com sucesso para o usuário: {email_address}")
    
    return {"message": "E-mail confirmado com sucesso!"}


@router.post(
    "/forgot-password",
    status_code=status.HTTP_200_OK,
    summary="Inicia o fluxo de redefinição de senha"
)
@limiter.limit("5/minute")
async def forgot_password(
    request: Request,
    request_data: schemas.ForgotPasswordSchema,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db_session)
):
    logger.info(f"Solicitação de redefinição de senha para o e-mail: {request_data.email}")
    user = await crud.get_user_by_email(db, email = request_data.email)

    # Propositalmente, não informamos ao cliente se o e-mail foi encontrado ou não.
    # Isso previne que um atacante use este endpoint para descobrir (enumerar) quais e-mails
    # estão cadastrados no sistema. A tarefa de envio de e-mail é agendada apenas se o usuário existir.
    if user:
        token = security.create_password_reset_token(user.email)
        background_tasks.add_task(
            email.send_password_reset_email, user, token
        )
        
    return {"message": "Se um usuário com este e-mail existir, um link de redefinição de senha será enviado."}


@router.post(
    "/reset-password",
    status_code=status.HTTP_200_OK,
    summary="Redefine a senha do usuário"
)
@limiter.limit("5/minute")
async def reset_password(
    request: Request,
    request_data: schemas.ResetPasswordSchema,
    db: AsyncSession = Depends(get_db_session)
):
    logger.info(f"Tentativa de redefinição de senha para o token: {request_data.token}")
    email_from_token = security.verify_password_reset_token(request_data.token)
    if not email_from_token:
        logger.warning(f"Token de redefinição de senha inválido ou expirado: {request_data.token}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Token inválido ou expirado."
        )
    
    user = await crud.get_user_by_email(db, email = email_from_token)
    if not user:
        logger.warning(f"Usuário não encontrado para redefinição de senha: {email_from_token}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuário não encontrado."
        )
    
    await crud.update_user_password(
        db = db, user = user, new_password = request_data.new_password
    )
    logger.info(f"Senha redefinida com sucesso para o usuário: {email_from_token}")
    
    return {"message": "Sua senha foi redefinida com sucesso."}
