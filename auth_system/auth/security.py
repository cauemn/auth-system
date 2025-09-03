# auth/security.py
from datetime import datetime, timedelta, timezone
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext

from config import settings
from . import crud, models
from .database import AsyncSessionLocal

# Configura o contexto do passlib para hashing de senhas, usando bcrypt como o esquema padrão.
# Bcrypt é uma escolha forte e padrão da indústria para armazenar senhas de forma segura.
pwd_context = CryptContext(schemes = ["bcrypt"], deprecated = "auto")

# Define o esquema de segurança OAuth2. 
# "tokenUrl" aponta para o endpoint de login que o cliente deve usar para obter o token.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl = "/auth/login")
oauth2_scheme_refresh = OAuth2PasswordBearer(tokenUrl="/auth/token/refresh")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


# Cria um JSON Web Token (JWT) de acesso.
# Estes tokens são de curta duração e usados para autenticar a maioria das requisições à API.
def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire: datetime = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    
    # Adiciona o tempo de expiração e um "scope" ao payload para identificar o tipo de token.
    to_encode.update({"exp": expire, "scope": "access_token"})
    encoded_jwt: str = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    
    return encoded_jwt

# Cria um JSON Web Token (JWT) de atualização (refresh).
# Estes tokens são de longa duração e usados exclusivamente para obter um novo access token.
def create_refresh_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire: datetime = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(days=7)
    
    to_encode.update({"exp": expire, "scope": "refresh_token"})
    encoded_jwt: str = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    
    return encoded_jwt


# Dependência do FastAPI para obter o usuário atual a partir de um access token.
# Valida o token, extrai o email (subject) e busca o usuário no banco de dados.
async def get_current_user(
    token: str = Depends(oauth2_scheme),
) -> models.User:
    credentials_exception = HTTPException(
        status_code = status.HTTP_401_UNAUTHORIZED,
        detail="Não foi possível validar as credenciais",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(
            token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
        )
        
        # O "scope" garante que apenas um access token possa ser usado aqui.
        if payload.get("scope") != "access_token":
            raise credentials_exception
        
        email: str | None = payload.get("sub")
        if email is None:
            raise credentials_exception
            
    except JWTError:
        raise credentials_exception

    async with AsyncSessionLocal() as session:
        user = await crud.get_user_by_email(session, email=email)
        if user is None:
            raise credentials_exception
        
        return user

# Dependência para obter o usuário a partir de um refresh token.
# Similar ao get_current_user, mas valida o scope de "refresh_token".
async def get_user_from_refresh_token(
    token: str = Depends(oauth2_scheme_refresh),
) -> models.User:
    credentials_exception = HTTPException(
        status_code = status.HTTP_401_UNAUTHORIZED,
        detail="Não foi possível validar as credenciais do token de atualização",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(
            token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
        )
        
        if payload.get("scope") != "refresh_token":
            raise credentials_exception
        
        email: str | None = payload.get("sub")
        if email is None:
            raise credentials_exception
            
    except JWTError:
        raise credentials_exception

    async with AsyncSessionLocal() as session:
        user = await crud.get_user_by_email(session, email=email)
        if user is None:
            raise credentials_exception
        
        return user


# Cria um token específico para a confirmação de e-mail.
# O uso de um "scope" dedicado aumenta a segurança, impedindo que este token
# seja usado para outras finalidades, como resetar a senha.
def create_email_confirmation_token(email: str) -> str:
    expires_delta = timedelta(hours = 1)
    expire: datetime = datetime.now(timezone.utc) + expires_delta
    
    to_encode = {
        "sub": email,
        "exp": expire,
        "scope": "email_confirmation" 
    }
    encoded_jwt: str = jwt.encode(to_encode, settings.SECRET_KEY, algorithm = settings.ALGORITHM)
    return encoded_jwt


def verify_email_confirmation_token(token: str) -> str | None:
    try:
        payload = jwt.decode(
            token, settings.SECRET_KEY, algorithms = [settings.ALGORITHM]
        )

        if payload.get("scope") != "email_confirmation":
            return None
        
        email: str | None = payload.get("sub")
        return email
    except JWTError:
        return None
    

# Cria um token específico para a redefinição de senha.
def create_password_reset_token(email: str) -> str:
    expires_delta = timedelta(minutes=30)
    expire = datetime.now(timezone.utc) + expires_delta
    
    to_encode = {
        "sub": email,
        "exp": expire,
        "scope": "password_reset" 
    }
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt

def verify_password_reset_token(token: str) -> str | None:
    try:
        payload = jwt.decode(
            token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
        )

        if payload.get("scope") != "password_reset":
            return None
        
        email: str | None = payload.get("sub")
        return email
    except JWTError:
        return None

# Dependência que garante que o usuário obtido pelo token está ativo (e-mail confirmado).
# Pode ser adicionada a endpoints que só devem ser acessíveis por usuários confirmados.
async def get_current_active_user(
    current_user: models.User = Depends(get_current_user),
) -> models.User:
    if not current_user.is_confirmed:
        raise HTTPException(status_code=400, detail="Inactive user")
    return current_user