"""
Integration tests for configuration management API endpoints.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from unittest.mock import MagicMock, patch

from scanner.database.base import Base, get_db
from scanner.main import app
from scanner.models import User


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
    """Create an admin user."""
    user = User(
        username="admin",
        email="admin@test.com",
        hashed_password="$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW",
        role="admin",
        is_active=True,
        is_superuser=True,
        is_verified=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def analyst_user(db_session):
    """Create an analyst user."""
    user = User(
        username="analyst",
        email="analyst@test.com",
        hashed_password="$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW",
        role="analyst",
        is_active=True,
        is_superuser=False,
        is_verified=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


class TestConfigurationAPI:
    """Test configuration management API endpoints."""

    def test_get_system_config_admin(self, test_client, admin_user):
        """Test getting system configuration as admin."""
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.get("/api/config/")
        
        assert response.status_code == 200
        data = response.json()
        
        # Check required fields are present
        assert "max_concurrent_scans" in data
        assert "scan_timeout" in data
        assert "nmap_path" in data
        assert "smtp_configured" in data
        assert "shodan_api_key_configured" in data
        assert "alert_threshold_critical" in data
        assert "jwt_expire_minutes" in data
        assert "debug" in data
        assert "log_level" in data

    def test_get_system_config_analyst_forbidden(self, test_client, analyst_user):
        """Test that analysts cannot access system configuration."""
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.side_effect = HTTPException(status_code=403, detail="Admin access required")
            
            response = test_client.get("/api/config/")
        
        assert response.status_code == 403

    def test_update_system_config(self, test_client, admin_user):
        """Test updating system configuration."""
        update_data = {
            "max_concurrent_scans": 5,
            "scan_timeout": 1800,
            "log_level": "DEBUG",
            "alert_threshold_medium": True,
        }
        
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.put("/api/config/", json=update_data)
        
        assert response.status_code == 200
        data = response.json()
        assert data["message"] == "Configuration updated successfully"
        assert "updated_fields" in data
        assert len(data["updated_fields"]) == 4

    def test_update_system_config_validation_error(self, test_client, admin_user):
        """Test configuration update with validation errors."""
        update_data = {
            "max_concurrent_scans": 0,  # Invalid: must be >= 1
            "scan_timeout": 30,  # Invalid: must be >= 60
            "log_level": "INVALID",  # Invalid log level
        }
        
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.put("/api/config/", json=update_data)
        
        assert response.status_code == 422

    def test_update_notification_recipients(self, test_client, admin_user):
        """Test updating notification recipients."""
        update_data = {
            "notification_recipients": ["admin@example.com", "security@example.com"]
        }
        
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.put("/api/config/", json=update_data)
        
        assert response.status_code == 200

    def test_update_invalid_email_recipients(self, test_client, admin_user):
        """Test updating with invalid email addresses."""
        update_data = {
            "notification_recipients": ["invalid-email", "admin@example.com"]
        }
        
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.put("/api/config/", json=update_data)
        
        assert response.status_code == 422

    def test_test_notification_success(self, test_client, admin_user):
        """Test sending test notification successfully."""
        test_data = {
            "recipients": ["test@example.com"],
            "message": "This is a test notification"
        }
        
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            with patch('scanner.services.notification.NotificationService') as mock_service_class:
                mock_service = MagicMock()
                mock_service._is_configured.return_value = True
                mock_service.send_system_alert.return_value = True
                mock_service_class.return_value = mock_service
                
                response = test_client.post("/api/config/test-notification", json=test_data)
        
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "success"
        assert data["recipients"] == ["test@example.com"]

    def test_test_notification_smtp_not_configured(self, test_client, admin_user):
        """Test test notification when SMTP is not configured."""
        test_data = {
            "message": "This is a test notification"
        }
        
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            with patch('scanner.services.notification.NotificationService') as mock_service_class:
                mock_service = MagicMock()
                mock_service._is_configured.return_value = False
                mock_service_class.return_value = mock_service
                
                response = test_client.post("/api/config/test-notification", json=test_data)
        
        assert response.status_code == 400
        assert "SMTP is not properly configured" in response.json()["detail"]

    def test_test_notification_failure(self, test_client, admin_user):
        """Test test notification failure."""
        test_data = {
            "message": "This is a test notification"
        }
        
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            with patch('scanner.services.notification.NotificationService') as mock_service_class:
                mock_service = MagicMock()
                mock_service._is_configured.return_value = True
                mock_service.send_system_alert.return_value = False
                mock_service_class.return_value = mock_service
                
                response = test_client.post("/api/config/test-notification", json=test_data)
        
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "failed"

    def test_validate_configuration(self, test_client, admin_user):
        """Test configuration validation."""
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            with patch('subprocess.run') as mock_subprocess:
                mock_subprocess.return_value.returncode = 0
                
                response = test_client.get("/api/config/validation")
        
        assert response.status_code == 200
        data = response.json()
        
        assert "valid" in data
        assert "warnings" in data
        assert "errors" in data
        assert "checks" in data
        
        # Should have checks for various components
        assert "nmap" in data["checks"]
        assert "shodan" in data["checks"]
        assert "smtp" in data["checks"]
        assert "database" in data["checks"]

    def test_validate_configuration_nmap_error(self, test_client, admin_user):
        """Test configuration validation with Nmap error."""
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            with patch('subprocess.run') as mock_subprocess:
                mock_subprocess.side_effect = FileNotFoundError("Nmap not found")
                
                response = test_client.get("/api/config/validation")
        
        assert response.status_code == 200
        data = response.json()
        
        assert data["valid"] is False
        assert "Nmap not accessible" in data["errors"]
        assert data["checks"]["nmap"]["status"] == "error"

    def test_get_default_configuration(self, test_client, admin_user):
        """Test getting default configuration values."""
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.get("/api/config/defaults")
        
        assert response.status_code == 200
        data = response.json()
        
        assert "scanning" in data
        assert "notifications" in data
        assert "security" in data
        assert "application" in data
        
        # Check some default values
        assert data["scanning"]["max_concurrent_scans"] == 3
        assert data["notifications"]["smtp_port"] == 587
        assert data["security"]["jwt_expire_minutes"] == 30

    def test_reset_configuration(self, test_client, admin_user):
        """Test resetting configuration to defaults."""
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post("/api/config/reset")
        
        assert response.status_code == 200
        data = response.json()
        assert "Configuration reset to defaults successfully" in data["message"]
        assert "note" in data

    def test_configuration_endpoints_require_admin(self, test_client, analyst_user):
        """Test that all configuration endpoints require admin access."""
        endpoints = [
            ("GET", "/api/config/"),
            ("PUT", "/api/config/"),
            ("POST", "/api/config/test-notification"),
            ("GET", "/api/config/validation"),
            ("GET", "/api/config/defaults"),
            ("POST", "/api/config/reset"),
        ]
        
        for method, endpoint in endpoints:
            with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
                mock_auth.side_effect = HTTPException(status_code=403, detail="Admin access required")
                
                if method == "GET":
                    response = test_client.get(endpoint)
                elif method == "PUT":
                    response = test_client.put(endpoint, json={})
                elif method == "POST":
                    response = test_client.post(endpoint, json={})
                
                assert response.status_code == 403, f"Endpoint {method} {endpoint} should require admin access"

    def test_smtp_configuration_fields(self, test_client, admin_user):
        """Test SMTP configuration fields."""
        update_data = {
            "smtp_server": "smtp.gmail.com",
            "smtp_port": 587,
            "smtp_username": "test@gmail.com",
            "smtp_password": "app_password",
        }
        
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.put("/api/config/", json=update_data)
        
        assert response.status_code == 200
        data = response.json()
        assert len(data["updated_fields"]) == 4

    def test_alert_threshold_configuration(self, test_client, admin_user):
        """Test alert threshold configuration."""
        update_data = {
            "alert_threshold_critical": True,
            "alert_threshold_high": True,
            "alert_threshold_medium": True,
            "alert_threshold_low": False,
            "alert_threshold_info": False,
        }
        
        with patch('scanner.auth.dependencies.current_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.put("/api/config/", json=update_data)
        
        assert response.status_code == 200
        data = response.json()
        assert len(data["updated_fields"]) == 5