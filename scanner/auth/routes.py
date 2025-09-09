"""
Authentication routes.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPBearer
from sqlalchemy.orm import Session

from scanner.auth.dependencies import current_admin_user, fastapi_users
from scanner.auth.models import UserCreate, UserRead, UserUpdate
from scanner.database.base import get_db
from scanner.models.user import User

# Security scheme
security = HTTPBearer()

# Create router
auth_router = APIRouter()

# Include FastAPI Users routes
auth_router.include_router(
    fastapi_users.get_auth_router(backend=fastapi_users.authenticator.backends[0]),
    prefix="/jwt",
    tags=["auth"],
)

auth_router.include_router(
    fastapi_users.get_register_router(UserRead, UserCreate),
    prefix="/register",
    tags=["auth"],
)

auth_router.include_router(
    fastapi_users.get_reset_password_router(),
    prefix="/reset-password",
    tags=["auth"],
)

auth_router.include_router(
    fastapi_users.get_verify_router(UserRead),
    prefix="/verify",
    tags=["auth"],
)


@auth_router.get("/users", response_model=list[UserRead], tags=["users"])
async def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(current_admin_user),
    skip: int = 0,
    limit: int = 100,
):
    """
    List all users (admin only).
    
    Args:
        db: Database session
        current_user: Current admin user
        skip: Number of records to skip
        limit: Maximum number of records to return
        
    Returns:
        List of users
    """
    users = db.query(User).offset(skip).limit(limit).all()
    return users


@auth_router.get("/users/{user_id}", response_model=UserRead, tags=["users"])
async def get_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_admin_user),
):
    """
    Get user by ID (admin only).
    
    Args:
        user_id: User ID
        db: Database session
        current_user: Current admin user
        
    Returns:
        User object
        
    Raises:
        HTTPException: If user not found
    """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    return user


@auth_router.patch("/users/{user_id}", response_model=UserRead, tags=["users"])
async def update_user(
    user_id: int,
    user_update: UserUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_admin_user),
):
    """
    Update user (admin only).
    
    Args:
        user_id: User ID
        user_update: User update data
        db: Database session
        current_user: Current admin user
        
    Returns:
        Updated user object
        
    Raises:
        HTTPException: If user not found
    """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # Update user fields
    update_data = user_update.dict(exclude_unset=True)
    for field, value in update_data.items():
        if hasattr(user, field):
            setattr(user, field, value)
    
    db.commit()
    db.refresh(user)
    return user


@auth_router.delete("/users/{user_id}", tags=["users"])
async def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_admin_user),
):
    """
    Delete user (admin only).
    
    Args:
        user_id: User ID
        db: Database session
        current_user: Current admin user
        
    Returns:
        Success message
        
    Raises:
        HTTPException: If user not found or trying to delete self
    """
    if user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own account"
        )
    
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    db.delete(user)
    db.commit()
    return {"message": "User deleted successfully"}


@auth_router.get("/me", response_model=UserRead, tags=["auth"])
async def get_current_user_info(
    current_user: User = Depends(fastapi_users.current_user()),
):
    """
    Get current user information.
    
    Args:
        current_user: Current authenticated user
        
    Returns:
        Current user object
    """
    return current_user