"""
Authentication dependencies and utilities.
"""

from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi_users import FastAPIUsers

from scanner.auth.backend import auth_backend
from scanner.auth.database import get_user_db
from scanner.auth.manager import get_user_manager
from scanner.models.user import User

# FastAPI Users instance
fastapi_users = FastAPIUsers[User, int](
    get_user_manager,
    [auth_backend],
)

# Current user dependencies
current_active_user = fastapi_users.current_user(active=True)
current_superuser = fastapi_users.current_user(active=True, superuser=True)


async def current_admin_user(
    current_user: User = Depends(current_active_user),
) -> User:
    """
    Dependency to get current admin user.
    
    Args:
        current_user: Current authenticated user
        
    Returns:
        User object if user is admin
        
    Raises:
        HTTPException: If user is not admin
    """
    if not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    return current_user


async def current_analyst_or_admin_user(
    current_user: User = Depends(current_active_user),
) -> User:
    """
    Dependency to get current analyst or admin user.
    
    Args:
        current_user: Current authenticated user
        
    Returns:
        User object if user is analyst or admin
        
    Raises:
        HTTPException: If user doesn't have required permissions
    """
    if not (current_user.is_admin or current_user.is_analyst):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analyst or admin access required"
        )
    return current_user


def get_current_user_optional() -> Optional[User]:
    """
    Optional current user dependency.
    
    Returns:
        User object if authenticated, None otherwise
    """
    return fastapi_users.current_user(optional=True)