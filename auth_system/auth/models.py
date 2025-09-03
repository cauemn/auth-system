# auth/models.py
import enum
from sqlalchemy.sql import func
from sqlalchemy import Column, Integer, String, Enum, Boolean, DateTime
from .database import Base

class UserRole(enum.Enum):
    USER = "user"
    EMPLOYEE = "employee"
    ADMIN = "admin"

class User(Base):
    __tablename__: str = 'users'

    id: Column[int] = Column(Integer, primary_key=True, index=True)
    email: Column[str] = Column(String(100), unique=True, index=True, nullable=False)
    password_hash: Column[str] = Column(String(128), nullable=False)
    first_name: Column[str] = Column(String(30), nullable=False)
    last_name: Column[str] = Column(String(30), nullable=False)
    role: Column[str] = Column(Enum(UserRole), nullable=False, default=UserRole.USER)
    is_confirmed: Column[bool] = Column(Boolean, nullable=False, default=False)
    confirmation_sent_at= Column(DateTime(timezone=True), server_default=func.now())
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    def __repr__(self) -> str:
        return f"<User {self.email}>"
