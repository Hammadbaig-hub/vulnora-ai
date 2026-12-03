"""Create all database tables.

Run from the project root:   python -m database.init_db
"""

from backend.config import get_settings
from database.session import Database


def main() -> None:
    settings = get_settings()
    db = Database(settings.database_url)
    db.create_all()
    print(f"Database ready: {settings.database_url}")
    db.dispose()


if __name__ == "__main__":
    main()
