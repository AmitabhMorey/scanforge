"""
Integration tests for scan management API endpoints.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from unittest.mock import AsyncMock, MagicMock, patch

from scanner.database.base import Base, get_db
from scanner.main import app, get_scan_manager
from scanner.models import ScanExecution, ScanJob, ScanResult, User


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
def mock_scan_manager():
    """Create a mock scan manager."""
    manager = AsyncMock()
    return manager


@pytest.fixture
def test_client(db_session, mock_scan_manager):
    """Create a test client with database and scan manager overrides."""
    def override_get_db():
        try:
            yield db_session
        finally:
            pass
    
    def override_get_scan_manager():
        return mock_scan_manager
    
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_scan_manager] = override_get_scan_manager
    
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


@pytest.fixture
def test_scan_job(db_session, admin_user):
    """Create a test scan job."""
    job = ScanJob(
        name="Test Scan",
        description="Test scan job",
        targets='["192.168.1.1", "192.168.1.2"]',
        scan_type="tcp_syn",
        tools='["nmap"]',
        exclusions='[]',
        options='{}',
        created_by=admin_user.id,
    )
    db_session.add(job)
    db_session.commit()
    return job


@pytest.fixture
def auth_headers_admin(test_client, admin_user):
    """Get authentication headers for admin user."""
    # Mock authentication for testing
    with patch('scanner.auth.dependencies.current_active_user') as mock_current_user:
        mock_current_user.return_value = admin_user
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_analyst_admin:
            mock_analyst_admin.return_value = admin_user
            yield {"Authorization": "Bearer fake-token"}


@pytest.fixture
def auth_headers_analyst(test_client, analyst_user):
    """Get authentication headers for analyst user."""
    # Mock authentication for testing
    with patch('scanner.auth.dependencies.current_active_user') as mock_current_user:
        mock_current_user.return_value = analyst_user
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_analyst_admin:
            mock_analyst_admin.return_value = analyst_user
            yield {"Authorization": "Bearer fake-token"}


class TestScanJobCRUD:
    """Test scan job CRUD operations."""

    def test_create_scan_job(self, test_client, auth_headers_admin):
        """Test creating a scan job."""
        scan_data = {
            "name": "New Scan Job",
            "description": "Test description",
            "targets": ["192.168.1.1", "10.0.0.1"],
            "scan_type": "tcp_syn",
            "tools": ["nmap"],
            "exclusions": ["192.168.1.100"],
            "options": {"timing": "4"},
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=1, is_admin=True)
            
            response = test_client.post(
                "/api/scans/",
                json=scan_data,
                headers=auth_headers_admin
            )
        
        assert response.status_code == 201
        data = response.json()
        assert data["name"] == "New Scan Job"
        assert data["targets"] == ["192.168.1.1", "10.0.0.1"]
        assert data["scan_type"] == "tcp_syn"
        assert data["tools"] == ["nmap"]

    def test_create_scan_job_invalid_data(self, test_client, auth_headers_admin):
        """Test creating scan job with invalid data."""
        scan_data = {
            "name": "",  # Invalid: empty name
            "targets": [],  # Invalid: empty targets
            "scan_type": "invalid_type",  # Invalid scan type
            "tools": ["invalid_tool"],  # Invalid tool
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=1, is_admin=True)
            
            response = test_client.post(
                "/api/scans/",
                json=scan_data,
                headers=auth_headers_admin
            )
        
        assert response.status_code == 422

    def test_list_scan_jobs(self, test_client, test_scan_job, auth_headers_admin):
        """Test listing scan jobs."""
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=1, is_admin=True)
            
            response = test_client.get("/api/scans/", headers=auth_headers_admin)
        
        assert response.status_code == 200
        data = response.json()
        assert data["total"] >= 1
        assert len(data["items"]) >= 1
        assert data["items"][0]["name"] == "Test Scan"

    def test_get_scan_job(self, test_client, test_scan_job, auth_headers_admin):
        """Test getting a specific scan job."""
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=test_scan_job.created_by, is_admin=True)
            
            response = test_client.get(f"/api/scans/{test_scan_job.id}", headers=auth_headers_admin)
        
        assert response.status_code == 200
        data = response.json()
        assert data["id"] == test_scan_job.id
        assert data["name"] == "Test Scan"

    def test_get_scan_job_not_found(self, test_client, auth_headers_admin):
        """Test getting non-existent scan job."""
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=1, is_admin=True)
            
            response = test_client.get("/api/scans/999", headers=auth_headers_admin)
        
        assert response.status_code == 404

    def test_update_scan_job(self, test_client, test_scan_job, auth_headers_admin):
        """Test updating a scan job."""
        update_data = {
            "name": "Updated Scan Job",
            "description": "Updated description",
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=test_scan_job.created_by, is_admin=True)
            
            response = test_client.patch(
                f"/api/scans/{test_scan_job.id}",
                json=update_data,
                headers=auth_headers_admin
            )
        
        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "Updated Scan Job"
        assert data["description"] == "Updated description"

    def test_delete_scan_job(self, test_client, test_scan_job, auth_headers_admin):
        """Test deleting a scan job."""
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=test_scan_job.created_by, is_admin=True)
            
            response = test_client.delete(f"/api/scans/{test_scan_job.id}", headers=auth_headers_admin)
        
        assert response.status_code == 200
        assert response.json()["message"] == "Scan job deleted successfully"


class TestScanExecution:
    """Test scan execution endpoints."""

    def test_trigger_scan(self, test_client, test_scan_job, auth_headers_admin, mock_scan_manager):
        """Test triggering a scan."""
        # Mock scan execution
        mock_execution = MagicMock()
        mock_execution.id = 1
        mock_execution.job_id = test_scan_job.id
        mock_execution.status = "completed"
        mock_execution.started_at = None
        mock_execution.completed_at = None
        mock_execution.error_message = None
        mock_execution.results_count = 5
        mock_execution.duration = 30.5
        
        mock_scan_manager.execute_scan.return_value = mock_execution
        
        trigger_data = {"options": {"timing": "4"}}
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=test_scan_job.created_by, is_admin=True)
            
            response = test_client.post(
                f"/api/scans/{test_scan_job.id}/trigger",
                json=trigger_data,
                headers=auth_headers_admin
            )
        
        assert response.status_code == 200
        data = response.json()
        assert data["job_id"] == test_scan_job.id
        assert data["status"] == "completed"
        assert data["results_count"] == 5

    def test_trigger_scan_inactive_job(self, test_client, test_scan_job, auth_headers_admin, db_session):
        """Test triggering scan on inactive job."""
        # Make job inactive
        test_scan_job.is_active = False
        db_session.commit()
        
        trigger_data = {"options": {}}
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=test_scan_job.created_by, is_admin=True)
            
            response = test_client.post(
                f"/api/scans/{test_scan_job.id}/trigger",
                json=trigger_data,
                headers=auth_headers_admin
            )
        
        assert response.status_code == 400
        assert "inactive" in response.json()["detail"]

    def test_list_scan_executions(self, test_client, test_scan_job, auth_headers_admin, db_session):
        """Test listing scan executions."""
        # Create test execution
        execution = ScanExecution(
            job_id=test_scan_job.id,
            status="completed",
            results_count=3,
        )
        db_session.add(execution)
        db_session.commit()
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=test_scan_job.created_by, is_admin=True)
            
            response = test_client.get(
                f"/api/scans/{test_scan_job.id}/executions",
                headers=auth_headers_admin
            )
        
        assert response.status_code == 200
        data = response.json()
        assert data["total"] >= 1
        assert len(data["items"]) >= 1

    def test_get_scan_results(self, test_client, test_scan_job, auth_headers_admin, db_session):
        """Test getting scan results."""
        # Create test execution and result
        execution = ScanExecution(
            job_id=test_scan_job.id,
            status="completed",
            results_count=1,
        )
        db_session.add(execution)
        db_session.commit()
        
        result = ScanResult(
            execution_id=execution.id,
            target="192.168.1.1",
            tool="nmap",
            findings='[{"type": "port", "port": 80}]',
            severity="medium",
            metadata='{}',
        )
        db_session.add(result)
        db_session.commit()
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=test_scan_job.created_by, is_admin=True)
            
            response = test_client.get(
                f"/api/scans/{test_scan_job.id}/results",
                headers=auth_headers_admin
            )
        
        assert response.status_code == 200
        data = response.json()
        assert data["total"] >= 1
        assert len(data["items"]) >= 1
        assert data["items"][0]["target"] == "192.168.1.1"


class TestAccessControl:
    """Test access control for scan endpoints."""

    def test_analyst_cannot_see_other_jobs(self, test_client, test_scan_job, analyst_user, db_session):
        """Test that analyst cannot see jobs created by others."""
        # Create another user's job
        other_job = ScanJob(
            name="Other User Job",
            targets='["10.0.0.1"]',
            scan_type="tcp_syn",
            tools='["nmap"]',
            created_by=999,  # Different user
        )
        db_session.add(other_job)
        db_session.commit()
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = analyst_user
            
            response = test_client.get("/api/scans/")
        
        assert response.status_code == 200
        data = response.json()
        # Should not see the other user's job
        job_names = [item["name"] for item in data["items"]]
        assert "Other User Job" not in job_names

    def test_analyst_cannot_access_other_job_details(self, test_client, test_scan_job, analyst_user):
        """Test that analyst cannot access other user's job details."""
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = analyst_user
            
            response = test_client.get(f"/api/scans/{test_scan_job.id}")
        
        assert response.status_code == 403

    def test_admin_can_see_all_jobs(self, test_client, test_scan_job, admin_user, analyst_user, db_session):
        """Test that admin can see all jobs."""
        # Create analyst's job
        analyst_job = ScanJob(
            name="Analyst Job",
            targets='["10.0.0.1"]',
            scan_type="tcp_syn",
            tools='["nmap"]',
            created_by=analyst_user.id,
        )
        db_session.add(analyst_job)
        db_session.commit()
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.get("/api/scans/")
        
        assert response.status_code == 200
        data = response.json()
        # Should see both jobs
        job_names = [item["name"] for item in data["items"]]
        assert "Test Scan" in job_names
        assert "Analyst Job" in job_names


class TestPagination:
    """Test pagination functionality."""

    def test_scan_list_pagination(self, test_client, auth_headers_admin, db_session, admin_user):
        """Test scan list pagination."""
        # Create multiple scan jobs
        for i in range(25):
            job = ScanJob(
                name=f"Scan Job {i}",
                targets='["192.168.1.1"]',
                scan_type="tcp_syn",
                tools='["nmap"]',
                created_by=admin_user.id,
            )
            db_session.add(job)
        db_session.commit()
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = MagicMock(id=admin_user.id, is_admin=True)
            
            # Test first page
            response = test_client.get("/api/scans/?page=1&size=10", headers=auth_headers_admin)
            assert response.status_code == 200
            data = response.json()
            assert len(data["items"]) == 10
            assert data["page"] == 1
            assert data["size"] == 10
            assert data["total"] >= 25
            
            # Test second page
            response = test_client.get("/api/scans/?page=2&size=10", headers=auth_headers_admin)
            assert response.status_code == 200
            data = response.json()
            assert len(data["items"]) == 10
            assert data["page"] == 2