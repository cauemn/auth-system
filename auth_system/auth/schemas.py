# auth/schemas.py
from pydantic import BaseModel, EmailStr, field_validator
import re


# Schemas de usuário
# ------------------
class UserCreate(BaseModel):
    email: EmailStr
    password: str
    first_name: str
    last_name: str

    # Validador do Pydantic que garante a complexidade da senha no momento do registro.
    # Esta é uma camada de validação importante para garantir a segurança das contas.
    @field_validator('password')
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError('A senha deve ter pelo menos 8 caracteres.')
        if not re.search(r'\d', v):
            raise ValueError('A senha deve conter pelo menos um número.')
        if not re.search(r'[A-Z]', v):
            raise ValueError('A senha deve conter pelo menos uma letra maiúscula.')
        if not re.search(r'[a-z]', v):
            raise ValueError('A senha deve conter pelo menos uma letra minúscula.')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('A senha deve conter pelo menos um caractere especial.')
        return v


class UserPublic(BaseModel):
    id: int
    email: EmailStr
    first_name: str
    last_name: str

    class Config:
        from_attributes = True
            
# Schemas de token
# ----------------
class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"

class TokenData(BaseModel):
    sub: str    


# Schemas de redefinição de senha
# -------------------------------
class ForgotPasswordSchema(BaseModel):
    email: EmailStr

class ResetPasswordSchema(BaseModel):
    token: str
    new_password: str

    # Reutiliza a mesma lógica de validação para garantir que a nova senha também seja forte.
    @field_validator('new_password')
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError('A senha deve ter pelo menos 8 caracteres.')
        if not re.search(r'\d', v):
            raise ValueError('A senha deve conter pelo menos um número.')
        if not re.search(r'[A-Z]', v):
            raise ValueError('A senha deve conter pelo menos uma letra maiúscula.')
        if not re.search(r'[a-z]', v):
            raise ValueError('A senha deve conter pelo menos uma letra minúscula.')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('A senha deve conter pelo menos um caractere especial.')
        return v
