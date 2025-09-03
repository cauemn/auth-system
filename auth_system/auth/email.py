# auth/email.py
from fastapi_mail import FastMail, MessageSchema, ConnectionConfig
from config import settings
from .models import User

conf = ConnectionConfig(
    MAIL_USERNAME=settings.MAIL_USERNAME,
    MAIL_PASSWORD=settings.MAIL_PASSWORD,
    MAIL_FROM=settings.MAIL_FROM,
    MAIL_PORT=settings.MAIL_PORT,
    MAIL_SERVER=settings.MAIL_SERVER,
    MAIL_STARTTLS=settings.MAIL_STARTTLS,
    MAIL_SSL_TLS=settings.MAIL_SSL_TLS,
    USE_CREDENTIALS=True,
    VALIDATE_CERTS=True
)

async def send_confirmation_email(user: User, token: str):


    confirmation_url = f"{settings.CLIENT_URL}/auth/confirm-email/{token}"

    html_body: str = f"""
    <html>
        <body>
            <h1>Olá, {user.first_name}!</h1>
            <p>Obrigado por se registrar. Por favor, clique no link abaixo para confirmar seu e-mail:</p>
            <a href="{confirmation_url}">Confirmar E-mail</a>
            <p>Se você não se registrou, por favor ignore este e-mail.</p>
        </body>
    </html>
    """

    message = MessageSchema(
        subject="Confirme seu registro",
        recipients=[user.email],
        body=html_body,
        subtype="html"
    )

    fm = FastMail(conf)
    await fm.send_message(message)
    print(f"E-mail de confirmação enviado para {user.email}")


async def send_password_reset_email(user: User, token: str) -> None:

    reset_url: str = f"{settings.CLIENT_URL}/reset-password?token={token}"

    html_body: str = f"""
    <html>
        <body>
            <h1>Olá, {user.first_name}.</h1>
            <p>Recebemos uma solicitação para redefinir sua senha. Se foi você, clique no link abaixo para criar uma nova senha:</p>
            <a href="{reset_url}">{reset_url}</a>
            <p>Este link expirará em 30 minutos.</p>
            <p>Se você não solicitou uma redefinição de senha, pode ignorar este e-mail com segurança.</p>
        </body>
    </html>
    """

    message = MessageSchema(
        subject="Redefinição de Senha",
        recipients=[user.email],
        body=html_body,
        subtype="html"
    )

    fm = FastMail(conf)
    await fm.send_message(message)
    print(f"E-mail de redefinição de senha enviado para {user.email}")
