"""Check the configured verification database without printing credentials."""
import os
from app.verification import connect


def main():
    database_url = os.getenv("DATABASE_URL", "").strip()
    backend = "Neon/PostgreSQL" if database_url else "local SQLite"
    db = connect()
    try:
        db.execute("SELECT 1").fetchone()
        print(f"Database connection successful ({backend}).")
    finally:
        db.close()


if __name__ == "__main__":
    main()
