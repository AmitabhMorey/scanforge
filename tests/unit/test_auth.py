"""
Unit tests for authentication system.
"""

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from unittest.mock import MagicMock

from scanner.auth.dependencies import current_admin_user, current_analyst_or_admin_user
from scanner.auth.manager import UserManager
from scanner.database.base import Base
from scanner.models.user import User


@pytest.fixture
def db_session():
    """Create a test database session."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    session = SessionLocal()
    yield session
    session.close()


@pytest.fixture
def admin_user():
    """Create an admin user."""
    return User(
        id=1,
        username="admin",
        email="admin@test.com",
        hashed_password="hashed_password",
        role="admin",
        is_active=True,
        is_superuser=True,
    )


@pytest.fixture
def analyst_user():
    """Create an analyst user."""
    return User(
        id=2,
        username="analyst",
        email="analyst@test.com",
        hashed_password="hashed_password",
        role="analyst",
        is_active=True,
        is_superuser=False,
    )


@pytest.fixture
def inactive_user():
    """Create an inactive user."""
    return User(
        id=3,
        username="inactive",
        email="inactive@test.com",
        hashed_password="hashed_password",
        role="analyst",
        is_active=False,
        is_superuser=False,
    )


class TestUserModel:
    """Test User model properties."""

    def test_admin_user_properties(self, admin_user):
        """Test admin user properties."""
        assert admin_user.is_admin is True
        assert admin_user.is_analyst is False

    def test_analyst_user_properties(self, analyst_user):
        """Test analyst user properties."""
        assert analyst_user.is_admin is False
        assert analyst_user.is_analyst is True

    def test_superuser_is_admin(self):
        """Test that superuser is considered admin."""
        superuser = User(
            username="super",
            email="super@test.com",
            role="analyst",  # Role is analyst but is_superuser=True
            is_superuser=True,
        )
        assert superuser.is_admin is True


class TestAuthDependencies:
    """Test authentication dependencies."""

    @pytest.mark.asyncio
    async def test_current_admin_user_success(self, admin_user):
        """Test current_admin_user with admin user."""
        result = await current_admin_user(admin_user)
        assert result == admin_user

    @pytest.mark.asyncio
    async def test_current_admin_user_failure(self, analyst_user):
        """Test current_admin_user with non-admin user."""
        with pytest.raises(HTTPException) as exc_info:
            await current_admin_user(analyst_user)
        
        assert exc_info.value.status_code == 403
        assert "Admin access required" in exc_info.value.detail

    @pytest.mark.asyncio
    async def test_current_analyst_or_admin_user_with_admin(self, admin_user):
        """Test current_analyst_or_admin_user with admin user."""
        result = await current_analyst_or_admin_user(admin_user)
        assert result == admin_user

    @pytest.mark.asyncio
    async def test_current_analyst_or_admin_user_with_analyst(self, analyst_user):
        """Test current_analyst_or_admin_user with analyst user."""
        result = await current_analyst_or_admin_user(analyst_user)
        assert result == analyst_user

    @pytest.mark.asyncio
    async def test_current_analyst_or_admin_user_failure(self):
        """Test current_analyst_or_admin_user with unauthorized user."""
        unauthorized_user = User(
            username="unauthorized",
            email="unauthorized@test.com",
            role="viewer",  # Not analyst or admin
            is_active=True,
        )
        
        with pytest.raises(HTTPException) as exc_info:
            await current_analyst_or_admin_user(unauthorized_user)
        
        assert exc_info.value.status_code == 403
        assert "Analyst or admin access required" in exc_info.value.detail


class TestUserManager:
    """Test UserManager class."""

    @pytest.fixture
    def user_manager(self):
        """Create a UserManager instance."""
        user_db = MagicMock()
        return UserManager(user_db)

    @pytest.mark.asyncio
    async def test_validate_password_too_short(self, user_manager, analyst_user):
        """Test password validation with short password."""
        with pytest.raises(ValueError, match="at least 8 characters"):
            await user_manager.validate_password("short", analyst_user)

    @pytest.mark.asyncio
    async def test_validate_password_contains_email(self, user_manager, analyst_user):
        """Test password validation with email in password."""
        with pytest.raises(ValueError, match="should not contain email"):
            await user_manager.validate_password("analyst@test.com", analyst_user)

    @pytest.mark.asyncio
    async def test_validate_password_contains_username(self, user_manager, analyst_user):
        """Test password validation with username in password."""
        with pytest.raises(ValueError, match="should not contain.*username"):
            await user_manager.validate_password("analyst123", analyst_user)

    @pytest.mark.asyncio
    async def test_validate_password_valid(self, user_manager, analyst_user):
        """Test password validation with valid password."""
        # Should not raise any exception
        await user_manager.validate_password("validpassword123", analyst_user)

    @pytest.mark.asyncio
    async def test_on_after_register(self, user_manager, analyst_user):
        """Test on_after_register callback."""
        # Should not raise any exception
        await user_manager.on_after_register(analyst_user)

    @pytest.mark.asyncio
    async def test_on_after_login(self, user_manager, analyst_user):
        """Test on_after_login callback."""
        # Should not raise any exception
        await user_manager.on_after_login(analyst_user)

    @pytest.mark.asyncio
    async def test_on_after_logout(self, user_manager, analyst_user):
        """Test on_after_logout callback."""
        # Should not raise any exception
        await user_manager.on_after_logout(analyst_user)

    @pytest.mark.asyncio
    async def test_on_after_request_verify(self, user_manager, analyst_user):
        """Test on_after_request_verify callback."""
        # Should not raise any exception
        await user_manager.on_after_request_verify(analyst_user, "token")

    @pytest.mark.asyncio
    async def test_on_after_verify(self, user_manager, analyst_user):
        """Test on_after_verify callback."""
        # Should not raise any exception
        await user_manager.on_after_verify(analyst_user)


class TestAuthSchemas:
    """Test authentication schemas."""

    def test_user_read_schema(self):
        """Test UserRead schema."""
        from scanner.auth.models import UserRead
        
        user_data = {
            "id": 1,
            "username": "testuser",
            "email": "test@example.com",
            "role": "analyst",
            "is_active": True,
            "is_superuser": False,
            "is_verified": False,
        }
        
        user_read = UserRead(**user_data)
        assert user_read.id == 1
        assert user_read.username == "testuser"
        assert user_read.email == "test@example.com"
        assert user_read.role == "analyst"

    def test_user_create_schema(self):
        """Test UserCreate schema."""
        from scanner.auth.models import UserCreate
        
        user_data = {
            "username": "newuser",
            "email": "new@example.com",
            "password": "password123",
            "role": "analyst",
        }
        
        user_create = UserCreate(**user_data)
        assert user_create.username == "newuser"
        assert user_create.email == "new@example.com"
        assert user_create.password == "password123"
        assert user_create.role == "analyst"

    def test_user_create_schema_defaults(self):
        """Test UserCreate schema with defaults."""
        from scanner.auth.models import UserCreate
        
        user_data = {
            "username": "newuser",
            "email": "new@example.com",
            "password": "password123",
        }
        
        user_create = UserCreate(**user_data)
        assert user_create.role == "analyst"  # Default role
        assert user_create.is_active is True  # Default active

    def test_user_update_schema(self):
        """Test UserUpdate schema."""
        from scanner.auth.models import UserUpdate
        
        user_data = {
            "username": "updateduser",
            "role": "admin",
        }
        
        user_update = UserUpdate(**user_data)
        assert user_update.username == "updateduser"
        assert user_update.role == "admin"
        assert user_update.email is None  # Optional field not set

    def test_user_update_schema_empty(self):
        """Test UserUpdate schema with no fields."""
        from scanner.auth.models import UserUpdate
        
        user_update = UserUpdate()
        assert user_update.username is None
        assert user_update.email is None
        assert user_update.password is None
        assert user_update.role is None