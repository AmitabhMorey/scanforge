"""
Database adapter for FastAPI-Users.
"""

from fastapi import Depends
from fastapi_users.db import SQLAlchemyBaseUserTableUUID, SQLAlchemyUserDatabase
from sqlalchemy.orm import Session

from scanner.database.base import get_db
from scanner.models.user import User


async def get_user_db(session: Session = Depends(get_db)):
    """Get user database dependency."""
    yield SQLAlchemyUserDatabase(session, User)