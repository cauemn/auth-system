# auth/crud.py
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from . import models, schemas, security


async def get_user_by_email(db: AsyncSession, email: str) -> models.User | None:

    query = select(models.User).filter(models.User.email == email)
    result = await db.execute(query)
    return result.scalars().first()


async def create_user(db: AsyncSession, user: schemas.UserCreate) -> models.User:
    
    hash_password: str = security.get_password_hash(user.password)

    db_user = models.User(
        email = user.email,
        password_hash = hash_password,
        first_name = user.first_name,
        last_name = user.last_name
    )

    db.add(db_user)
    await db.commit()
    await db.refresh(db_user)

    return db_user


async def update_user_password(db: AsyncSession, user: models.User, new_password: str) -> models.User:

    hashed_password = security.get_password_hash(new_password)
    user.password_hash = hashed_password
    
    db.add(user)
    
    await db.commit()
    await db.refresh(user)
    
    return user
