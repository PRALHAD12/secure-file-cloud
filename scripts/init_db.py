"""Initialize or verify the database schema (Neon PostgreSQL or local SQLite).

Usage:
    python scripts/init_db.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.config import Settings  # noqa: E402
from backend.db import Database  # noqa: E402


def main():
    cfg = Settings()
    db = Database(cfg.database_url, cfg.data_dir / "activity.db", database_url_unpooled=cfg.database_url_unpooled)
    db.init()
    mode = "PostgreSQL (Neon)" if db.is_pg else f"SQLite ({db.sqlite_path})"
    print(f"Database initialized successfully: {mode}")


if __name__ == "__main__":
    main()

