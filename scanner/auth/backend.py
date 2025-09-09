"""
Authentication backends for FastAPI-Users.
"""

from fastapi_users.authentication import (
    AuthenticationBackend,
    BearerTransport,
    JWTAuthentication,
)

from scanner.config import get_settings

settings = get_settings()

# Bearer token transport
bearer_transport = BearerTransport(tokenUrl="auth/jwt/login")

# JWT authentication
jwt_authentication = JWTAuthentication(
    secret=settings.jwt_secret_key,
    lifetime_seconds=settings.jwt_expire_minutes * 60,
    tokenUrl="auth/jwt/login",
)

# Authentication backend
auth_backend = AuthenticationBackend(
    name="jwt",
    transport=bearer_transport,
    get_strategy=lambda: jwt_authentication,
)