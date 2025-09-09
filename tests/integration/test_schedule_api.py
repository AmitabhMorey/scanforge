"""
Integration tests for scheduling API endpoints.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from unittest.mock import AsyncMock, MagicMock, patch

from scanner.database.base import Base, get_db
from scanner.main import app, get_scheduler_service
from scanner.models import ScanJob, User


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
def mock_scheduler():
    """Create a mock scheduler service."""
    scheduler = AsyncMock()
    return scheduler


@pytest.fixture
def test_client(db_session, mock_scheduler):
    """Create a test client with database and scheduler overrides."""
    def override_get_db():
        try:
            yield db_session
        finally:
            pass
    
    def override_get_scheduler():
        return mock_scheduler
    
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_scheduler_service] = override_get_scheduler
    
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
        name="Test Scheduled Scan",
        description="Test scan job for scheduling",
        targets='["192.168.1.1"]',
        scan_type="tcp_syn",
        tools='["nmap"]',
        created_by=admin_user.id,
    )
    db_session.add(job)
    db_session.commit()
    return job


class TestScheduleCreation:
    """Test schedule creation endpoints."""

    def test_schedule_scan_job(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test scheduling a scan job."""
        mock_scheduler.schedule_job.return_value = "scheduler_job_123"
        
        schedule_data = {
            "scan_job_id": test_scan_job.id,
            "schedule_expression": "0 9 * * *",  # Daily at 9 AM
            "options": {"timezone": "UTC"}
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post("/api/schedules/", json=schedule_data)
        
        assert response.status_code == 201
        data = response.json()
        assert data["message"] == "Scan job scheduled successfully"
        assert data["scan_job_id"] == test_scan_job.id
        assert data["scheduler_job_id"] == "scheduler_job_123"
        assert data["schedule_expression"] == "0 9 * * *"
        
        # Verify scheduler was called
        mock_scheduler.schedule_job.assert_called_once()

    def test_schedule_scan_job_invalid_expression(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test scheduling with invalid expression."""
        mock_scheduler.schedule_job.side_effect = ValueError("Invalid cron expression")
        
        schedule_data = {
            "scan_job_id": test_scan_job.id,
            "schedule_expression": "invalid expression",
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post("/api/schedules/", json=schedule_data)
        
        assert response.status_code == 400
        assert "Invalid schedule expression" in response.json()["detail"]

    def test_schedule_nonexistent_job(self, test_client, admin_user):
        """Test scheduling non-existent scan job."""
        schedule_data = {
            "scan_job_id": 999,
            "schedule_expression": "0 9 * * *",
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post("/api/schedules/", json=schedule_data)
        
        assert response.status_code == 404
        assert "Scan job not found" in response.json()["detail"]

    def test_schedule_inactive_job(self, test_client, test_scan_job, admin_user, db_session):
        """Test scheduling inactive scan job."""
        # Make job inactive
        test_scan_job.is_active = False
        db_session.commit()
        
        schedule_data = {
            "scan_job_id": test_scan_job.id,
            "schedule_expression": "0 9 * * *",
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post("/api/schedules/", json=schedule_data)
        
        assert response.status_code == 400
        assert "inactive" in response.json()["detail"]

    def test_schedule_validation(self, test_client, test_scan_job, admin_user):
        """Test schedule request validation."""
        # Empty schedule expression
        schedule_data = {
            "scan_job_id": test_scan_job.id,
            "schedule_expression": "",
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post("/api/schedules/", json=schedule_data)
        
        assert response.status_code == 422


class TestScheduleManagement:
    """Test schedule management endpoints."""

    def test_list_scheduled_jobs(self, test_client, admin_user, mock_scheduler):
        """Test listing scheduled jobs."""
        mock_scheduler.list_scheduled_jobs.return_value = [
            {
                "scan_job_id": 1,
                "scheduler_job_id": "job_1",
                "name": "Scan: Test Job",
                "next_run_time": "2023-12-01T09:00:00",
                "trigger": "cron[hour='9']",
                "pending": False,
            },
            {
                "scan_job_id": 2,
                "scheduler_job_id": "job_2",
                "name": "Scan: Another Job",
                "next_run_time": "2023-12-01T10:00:00",
                "trigger": "cron[hour='10']",
                "pending": False,
            }
        ]
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.get("/api/schedules/")
        
        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 2
        assert len(data["schedules"]) == 2
        assert data["schedules"][0]["scan_job_id"] == 1

    def test_list_scheduled_jobs_analyst_filter(self, test_client, analyst_user, mock_scheduler, db_session):
        """Test that analysts only see their own scheduled jobs."""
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
        
        mock_scheduler.list_scheduled_jobs.return_value = [
            {
                "scan_job_id": analyst_job.id,
                "scheduler_job_id": "job_analyst",
                "name": "Scan: Analyst Job",
                "next_run_time": "2023-12-01T09:00:00",
                "trigger": "cron[hour='9']",
                "pending": False,
            },
            {
                "scan_job_id": 999,  # Other user's job
                "scheduler_job_id": "job_other",
                "name": "Scan: Other Job",
                "next_run_time": "2023-12-01T10:00:00",
                "trigger": "cron[hour='10']",
                "pending": False,
            }
        ]
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = analyst_user
            
            response = test_client.get("/api/schedules/")
        
        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 1  # Only analyst's job
        assert data["schedules"][0]["scan_job_id"] == analyst_job.id

    def test_get_scheduled_job(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test getting specific scheduled job."""
        mock_scheduler.get_job_status.return_value = {
            "id": "scheduler_job_123",
            "name": "Scan: Test Job",
            "next_run_time": "2023-12-01T09:00:00",
            "trigger": "cron[hour='9']",
            "pending": False,
        }
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.get(f"/api/schedules/{test_scan_job.id}")
        
        assert response.status_code == 200
        data = response.json()
        assert data["scan_job_id"] == test_scan_job.id
        assert data["scheduler_job_id"] == "scheduler_job_123"

    def test_get_scheduled_job_not_found(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test getting non-existent scheduled job."""
        mock_scheduler.get_job_status.return_value = None
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.get(f"/api/schedules/{test_scan_job.id}")
        
        assert response.status_code == 404
        assert "Scheduled job not found" in response.json()["detail"]

    def test_update_scheduled_job(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test updating scheduled job."""
        mock_scheduler.reschedule_job.return_value = "new_scheduler_job_123"
        
        update_data = {
            "schedule_expression": "0 10 * * *",  # Change to 10 AM
            "options": {"timezone": "EST"}
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.put(f"/api/schedules/{test_scan_job.id}", json=update_data)
        
        assert response.status_code == 200
        data = response.json()
        assert data["message"] == "Scheduled job updated successfully"
        assert data["schedule_expression"] == "0 10 * * *"
        
        # Verify scheduler was called
        mock_scheduler.reschedule_job.assert_called_once()

    def test_unschedule_job(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test unscheduling a job."""
        mock_scheduler.unschedule_job.return_value = True
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.delete(f"/api/schedules/{test_scan_job.id}")
        
        assert response.status_code == 200
        assert response.json()["message"] == "Job unscheduled successfully"
        
        # Verify scheduler was called
        mock_scheduler.unschedule_job.assert_called_once_with(test_scan_job.id)

    def test_unschedule_job_not_found(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test unscheduling non-existent job."""
        mock_scheduler.unschedule_job.return_value = False
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.delete(f"/api/schedules/{test_scan_job.id}")
        
        assert response.status_code == 404
        assert "Scheduled job not found" in response.json()["detail"]


class TestScheduleControl:
    """Test schedule control endpoints (pause, resume, trigger)."""

    def test_pause_scheduled_job(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test pausing a scheduled job."""
        mock_scheduler.pause_job.return_value = True
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post(f"/api/schedules/{test_scan_job.id}/pause")
        
        assert response.status_code == 200
        assert response.json()["message"] == "Scheduled job paused successfully"
        
        # Verify scheduler was called
        mock_scheduler.pause_job.assert_called_once_with(test_scan_job.id)

    def test_resume_scheduled_job(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test resuming a scheduled job."""
        mock_scheduler.resume_job.return_value = True
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post(f"/api/schedules/{test_scan_job.id}/resume")
        
        assert response.status_code == 200
        assert response.json()["message"] == "Scheduled job resumed successfully"
        
        # Verify scheduler was called
        mock_scheduler.resume_job.assert_called_once_with(test_scan_job.id)

    def test_trigger_scheduled_job_now(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test triggering a scheduled job immediately."""
        mock_scheduler.trigger_job_now.return_value = True
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post(f"/api/schedules/{test_scan_job.id}/trigger")
        
        assert response.status_code == 200
        assert response.json()["message"] == "Scheduled job triggered successfully"
        
        # Verify scheduler was called
        mock_scheduler.trigger_job_now.assert_called_once_with(test_scan_job.id)

    def test_trigger_inactive_job(self, test_client, test_scan_job, admin_user, db_session):
        """Test triggering inactive job."""
        # Make job inactive
        test_scan_job.is_active = False
        db_session.commit()
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post(f"/api/schedules/{test_scan_job.id}/trigger")
        
        assert response.status_code == 400
        assert "inactive" in response.json()["detail"]

    def test_pause_job_not_found(self, test_client, test_scan_job, admin_user, mock_scheduler):
        """Test pausing non-existent scheduled job."""
        mock_scheduler.pause_job.return_value = False
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.post(f"/api/schedules/{test_scan_job.id}/pause")
        
        assert response.status_code == 404
        assert "Scheduled job not found" in response.json()["detail"]


class TestSchedulerStats:
    """Test scheduler statistics endpoint."""

    def test_get_scheduler_stats_admin(self, test_client, admin_user, mock_scheduler):
        """Test getting scheduler stats as admin."""
        mock_scheduler.get_scheduler_stats.return_value = {
            "running": True,
            "scheduled_jobs_count": 5,
            "pending_jobs": 2,
            "next_run_time": "2023-12-01T09:00:00",
        }
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = admin_user
            
            response = test_client.get("/api/schedules/stats/scheduler")
        
        assert response.status_code == 200
        data = response.json()
        assert data["running"] is True
        assert data["scheduled_jobs_count"] == 5

    def test_get_scheduler_stats_analyst_forbidden(self, test_client, analyst_user):
        """Test that analysts cannot access scheduler stats."""
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = analyst_user
            
            response = test_client.get("/api/schedules/stats/scheduler")
        
        assert response.status_code == 403
        assert "Admin access required" in response.json()["detail"]


class TestAccessControl:
    """Test access control for scheduling endpoints."""

    def test_analyst_cannot_schedule_other_jobs(self, test_client, test_scan_job, analyst_user):
        """Test that analyst cannot schedule other user's jobs."""
        schedule_data = {
            "scan_job_id": test_scan_job.id,
            "schedule_expression": "0 9 * * *",
        }
        
        with patch('scanner.auth.dependencies.current_analyst_or_admin_user') as mock_auth:
            mock_auth.return_value = analyst_user
            
            response = test_client.post("/api/schedules/", json=schedule_data)
        
        assert response.status_code == 403
        assert "Access denied" in response.json()["detail"]

    def test_analyst_cannot_access_other_scheduled_jobs(self, test_client, test_scan_job, analyst_user, mock_scheduler):
        """Test that analyst cannot access other user's scheduled jobs."""
        mock_scheduler.get_job_status.return_value = {
            "id": "scheduler_job_123",
            "name": "Scan: Test Job",
            "next_run_time": "2023-12-01T09:00:00",
            "trigger": "cron[hour='9']",
            "pending": False,
        }
        
        with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
            mock_auth.return_value = analyst_user
            
            response = test_client.get(f"/api/schedules/{test_scan_job.id}")
        
        assert response.status_code == 403
        assert "Access denied" in response.json()["detail"]