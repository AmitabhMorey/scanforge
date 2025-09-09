"""
Integration tests for FastAPI application.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from unittest.mock import MagicMock, patch

from scanner.database.base import Base, get_db
from scanner.main import app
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
def test_client(db_session):
    """Create a test client with database override."""
    def override_get_db():
        try:
            yield db_session
        finally:
            pass
    
    app.dependency_overrides[get_db] = override_get_db
    
    with TestClient(app) as client:
        yield client
    
    app.dependency_overrides.clear()


@pytest.fixture
def admin_user(db_session):
    """Create an admin user in the database."""
    user = User(
        username="admin",
        email="admin@test.com",
        hashed_password="$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW",  # "secret"
        role="admin",
        is_active=True,
        is_superuser=True,
        is_verified=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


class TestHealthEndpoints:
    """Test health and status endpoints."""

    def test_health_check(self, test_client):
        """Test health check endpoint."""
        response = test_client.get("/health")
        assert response.status_code == 200
        
        data = response.json()
        assert data["status"] == "healthy"
        assert "version" in data
        assert "services" in data

    def test_system_status(self, test_client):
        """Test system status endpoint."""
        response = test_client.get("/status")
        assert response.status_code == 200
        
        data = response.json()
        assert data["application"] == "Automated Network Scanner Suite"
        assert "version" in data
        assert "debug" in data

    def test_root_endpoint(self, test_client):
        """Test root endpoint."""
        response = test_client.get("/")
        assert response.status_code == 200
        
        data = response.json()
        assert "message" in data
        assert "version" in data


class TestMiddleware:
    """Test middleware functionality."""

    def test_security_headers(self, test_client):
        """Test security headers are added."""
        response = test_client.get("/health")
        
        # Check security headers
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["X-XSS-Protection"] == "1; mode=block"
        assert "Strict-Transport-Security" in response.headers
        assert "Content-Security-Policy" in response.headers

    def test_process_time_header(self, test_client):
        """Test process time header is added."""
        response = test_client.get("/health")
        
        assert "X-Process-Time" in response.headers
        # Should be a valid float
        process_time = float(response.headers["X-Process-Time"])
        assert process_time >= 0

    def test_cors_headers(self, test_client):
        """Test CORS headers."""
        response = test_client.options("/health")
        
        # CORS headers should be present
        assert "Access-Control-Allow-Origin" in response.headers


class TestErrorHandling:
    """Test error handling."""

    def test_404_error(self, test_client):
        """Test 404 error handling."""
        response = test_client.get("/nonexistent")
        assert response.status_code == 404
        
        data = response.json()
        assert data["error"] == "HTTP Exception"
        assert data["status_code"] == 404

    def test_validation_error(self, test_client):
        """Test validation error handling."""
        # Send invalid JSON to an endpoint that expects valid data
        response = test_client.post(
            "/auth/register",
            json={"invalid": "data"}  # Missing required fields
        )
        
        assert response.status_code == 422
        data = response.json()
        assert data["error"] == "Validation Error"
        assert "detail" in data


class TestAuthentication:
    """Test authentication endpoints."""

    def test_register_endpoint_exists(self, test_client):
        """Test that register endpoint exists."""
        response = test_client.post("/auth/register", json={
            "username": "testuser",
            "email": "test@example.com",
            "password": "password123"
        })
        
        # Should not be 404 (endpoint exists)
        assert response.status_code != 404

    def test_login_endpoint_exists(self, test_client):
        """Test that login endpoint exists."""
        response = test_client.post("/auth/jwt/login", data={
            "username": "testuser",
            "password": "password123"
        })
        
        # Should not be 404 (endpoint exists)
        assert response.status_code != 404

    def test_me_endpoint_requires_auth(self, test_client):
        """Test that /me endpoint requires authentication."""
        response = test_client.get("/auth/me")
        
        # Should require authentication
        assert response.status_code == 401


class TestAPIRoutes:
    """Test API route structure."""

    def test_scans_route_exists(self, test_client):
        """Test that scans route exists."""
        response = test_client.get("/api/scans")
        
        # Should not be 404 (route exists, even if not implemented)
        assert response.status_code != 404

    def test_schedules_route_exists(self, test_client):
        """Test that schedules route exists."""
        response = test_client.get("/api/schedules")
        
        # Should not be 404 (route exists, even if not implemented)
        assert response.status_code != 404

    def test_reports_route_exists(self, test_client):
        """Test that reports route exists."""
        response = test_client.get("/api/reports")
        
        # Should not be 404 (route exists, even if not implemented)
        assert response.status_code != 404

    def test_config_route_exists(self, test_client):
        """Test that config route exists."""
        response = test_client.get("/api/config")
        
        # Should not be 404 (route exists, even if not implemented)
        assert response.status_code != 404


class TestApplicationLifespan:
    """Test application lifespan events."""

    @patch('scanner.main.ScanManager')
    @patch('scanner.main.SchedulerService')
    def test_lifespan_startup(self, mock_scheduler, mock_scan_manager):
        """Test application startup."""
        mock_scheduler_instance = MagicMock()
        mock_scheduler.return_value = mock_scheduler_instance
        
        mock_scan_manager_instance = MagicMock()
        mock_scan_manager.return_value = mock_scan_manager_instance
        
        # Create test client (triggers lifespan events)
        with TestClient(app) as client:
            # Verify services were initialized
            mock_scan_manager.assert_called_once()
            mock_scheduler.assert_called_once()
            mock_scheduler_instance.start.assert_called_once()

    def test_openapi_schema_generation(self, test_client):
        """Test OpenAPI schema generation."""
        response = test_client.get("/openapi.json")
        
        # Should generate valid OpenAPI schema
        assert response.status_code == 200
        schema = response.json()
        assert "openapi" in schema
        assert "info" in schema
        assert schema["info"]["title"] == "Automated Network Scanner Suite"