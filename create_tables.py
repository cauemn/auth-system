# create_tables.py
import asyncio

from auth_system.auth.database import engine, Base

async def init_db() -> None:

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    print("Tabelas criadas com sucesso.")

if __name__ == "__main__":
    asyncio.run(init_db())