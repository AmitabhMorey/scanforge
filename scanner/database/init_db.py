"""
Database initialization script.
"""

import asyncio
from datetime import datetime

from passlib.context import CryptContext
from sqlalchemy.orm import Session

from scanner.database.base import SessionLocal, create_tables
from scanner.models import User

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def create_admin_user(db: Session) -> None:
    """Create default admin user if it doesn't exist."""
    admin_user = db.query(User).filter(User.username == "admin").first()
    if not admin_user:
        hashed_password = pwd_context.hash("admin123")
        admin_user = User(
            username="admin",
            email="admin@scanner.local",
            hashed_password=hashed_password,
            role="admin",
            is_active=True,
            is_superuser=True,
            is_verified=True,
            created_at=datetime.utcnow(),
        )
        db.add(admin_user)
        db.commit()
        print("Created default admin user (username: admin, password: admin123)")
    else:
        print("Admin user already exists")


def init_database() -> None:
    """Initialize the database with tables and default data."""
    print("Creating database tables...")
    create_tables()
    print("Database tables created successfully")

    print("Creating default admin user...")
    db = SessionLocal()
    try:
        create_admin_user(db)
    finally:
        db.close()

    print("Database initialization completed")


if __name__ == "__main__":
    init_database()