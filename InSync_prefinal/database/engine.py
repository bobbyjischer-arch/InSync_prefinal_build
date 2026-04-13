import asyncpg
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from config import DATABASE_URL

# ── URL helpers ───────────────────────────────────────────────────────────────

def _to_async_url(url: str) -> str:
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+asyncpg://", 1)
    return url


def _parse_db_name(url: str) -> str:
    """Extract the database name from a postgres URL."""
    # e.g. postgresql://user:pass@host/dbname  →  "dbname"
    return url.rstrip("/").rsplit("/", 1)[-1]


def _url_with_db(url: str, db_name: str) -> str:
    """Replace the database name in a postgres URL."""
    base = url.rstrip("/").rsplit("/", 1)[0]
    return f"{base}/{db_name}"


ASYNC_DATABASE_URL = _to_async_url(DATABASE_URL)

engine = create_async_engine(ASYNC_DATABASE_URL, echo=False, future=True)
AsyncSessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


# ── Helpers ───────────────────────────────────────────────────────────────────

async def _ensure_database_exists() -> None:
    """
    Connect to the 'postgres' system database and CREATE the target database
    if it does not already exist.  asyncpg is used directly because SQLAlchemy
    cannot issue CREATE DATABASE inside a transaction block.
    """
    target_db = _parse_db_name(DATABASE_URL)
    # Build a DSN that points to the 'postgres' maintenance database
    sys_dsn = _url_with_db(DATABASE_URL, "postgres").replace("postgresql://", "", 1)
    # asyncpg.connect() accepts "user:pass@host/dbname" style
    conn = await asyncpg.connect(f"postgresql://{sys_dsn}")
    try:
        exists = await conn.fetchval(
            "SELECT 1 FROM pg_database WHERE datname = $1", target_db
        )
        if not exists:
            # CREATE DATABASE cannot run inside a transaction
            await conn.execute(f'CREATE DATABASE "{target_db}"')
            print(f"[DB] Database '{target_db}' created.")
        else:
            print(f"[DB] Database '{target_db}' already exists.")
    finally:
        await conn.close()


# ── Public API ────────────────────────────────────────────────────────────────

async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


async def init_db():
    """Ensure the database exists, then create all tables."""
    await _ensure_database_exists()
    from database.models import Base
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    print("[DB] Tables ready.")
