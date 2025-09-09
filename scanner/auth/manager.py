"""
User manager for FastAPI-Users.
"""

import logging
from typing import Optional

from fastapi import Depends, Request
from fastapi_users import BaseUserManager, IntegerIDMixin
from fastapi_users.db import SQLAlchemyUserDatabase

from scanner.config import get_settings
from scanner.models.user import User

logger = logging.getLogger(__name__)
settings = get_settings()


class UserManager(IntegerIDMixin, BaseUserManager[User, int]):
    """User manager for authentication operations."""

    reset_password_token_secret = settings.secret_key
    verification_token_secret = settings.secret_key

    async def on_after_register(self, user: User, request: Optional[Request] = None):
        """Called after user registration."""
        logger.info(f"User {user.id} has registered with email {user.email}")

    async def on_after_login(
        self,
        user: User,
        request: Optional[Request] = None,
    ):
        """Called after user login."""
        logger.info(f"User {user.id} logged in")

    async def on_after_logout(self, user: User, request: Optional[Request] = None):
        """Called after user logout."""
        logger.info(f"User {user.id} logged out")

    async def on_after_request_verify(
        self, user: User, token: str, request: Optional[Request] = None
    ):
        """Called after verification request."""
        logger.info(f"Verification requested for user {user.id}")

    async def on_after_verify(
        self, user: User, request: Optional[Request] = None
    ):
        """Called after user verification."""
        logger.info(f"User {user.id} has been verified")

    async def validate_password(
        self,
        password: str,
        user: User,
    ) -> None:
        """
        Validate password strength.
        
        Args:
            password: Password to validate
            user: User object
            
        Raises:
            InvalidPasswordException: If password is invalid
        """
        if len(password) < 8:
            raise ValueError("Password should be at least 8 characters")
        
        if password.lower() in [user.email.lower(), user.username.lower()]:
            raise ValueError("Password should not contain email or username")


async def get_user_manager(user_db: SQLAlchemyUserDatabase = Depends()):
    """Get user manager dependency."""
    yield UserManager(user_db)