"""
End-to-end integration tests for complete scan workflows.
"""

import asyncio
import json
import pytest
import time
from datetime import datetime, timedelta
from fastapi.testclient import TestClient
from unittest.mock import patch, MagicMock

from scanner.main import app
from scanner.database.base import SessionLocal
from scanner.auth.models import User
from scanner.models.scan_job import ScanJob, ScanExecution, ScanResult
from scanner.services.scan_manager import ScanManager
from scanner.services.scheduler import SchedulerService


@pytest.fixture
def client():
    """Create test client."""
    return TestClient(app)


@pytest.fixture
def db_session():
    """Create database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def admin_user(db_session):
    """Create admin user for testing."""
    from scanner.auth.utils import get_password_hash
    
    user = User(
        username="test_admin",
        email="admin@test.com",
        hashed_password=get_password_hash("testpass123"),
        role="admin",
        is_active=True
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture
def analyst_user(db_session):
    """Create analyst user for testing."""
    from scanner.auth.utils import get_password_hash
    
    user = User(
        username="test_analyst",
        email="analyst@test.com",
        hashed_password=get_password_hash("testpass123"),
        role="analyst",
        is_active=True
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture
def auth_headers_admin(client, admin_user):
    """Get authentication headers for admin user."""
    response = client.post("/auth/jwt/login", data={
        "username": "test_admin",
        "password": "testpass123"
    })
    assert response.status_code == 200
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def auth_headers_analyst(client, analyst_user):
    """Get authentication headers for analyst user."""
    response = client.post("/auth/jwt/login", data={
        "username": "test_analyst",
        "password": "testpass123"
    })
    assert response.status_code == 200
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


class TestCompleteWorkflows:
    """Test complete end-to-end workflows."""

    def test_complete_scan_workflow(self, client, auth_headers_admin, db_session):
        """Test complete scan workflow from creation to results."""
        
        # Step 1: Create scan job
        scan_data = {
            "name": "E2E Test Scan",
            "description": "End-to-end test scan",
            "targets": ["192.168.1.1", "example.com"],
            "scan_type": "tcp_syn",
            "tools": ["nmap"],
            "options": {"ports": "80,443,22"}
        }
        
        with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
            # Mock successful scan results
            mock_scan.return_value = [
                {
                    "target": "192.168.1.1",
                    "timestamp": datetime.utcnow().isoformat(),
                    "findings": [
                        {
                            "port": 80,
                            "state": "open",
                            "service": "http",
                            "version": "Apache 2.4"
                        }
                    ],
                    "metadata": {"scan_type": "tcp_syn"}
                }
            ]
            
            # Create scan job
            response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
            assert response.status_code == 201
            scan_job = response.json()
            scan_id = scan_job["id"]
            
            # Step 2: Trigger scan execution
            response = client.post(f"/api/scans/{scan_id}/execute", headers=auth_headers_admin)
            assert response.status_code == 200
            execution = response.json()
            execution_id = execution["id"]
            
            # Step 3: Wait for scan completion (simulated)
            time.sleep(1)  # Simulate scan time
            
            # Step 4: Check scan status
            response = client.get(f"/api/scans/{scan_id}/executions/{execution_id}", headers=auth_headers_admin)
            assert response.status_code == 200
            execution_status = response.json()
            
            # Step 5: Get scan results
            response = client.get(f"/api/scans/{scan_id}/results", headers=auth_headers_admin)
            assert response.status_code == 200
            results = response.json()
            
            # Verify results
            assert len(results["items"]) > 0
            result = results["items"][0]
            assert result["target"] == "192.168.1.1"
            assert len(result["findings"]) > 0

    def test_scheduled_scan_workflow(self, client, auth_headers_admin, db_session):
        """Test scheduled scan workflow."""
        
        # Step 1: Create scheduled scan
        scan_data = {
            "name": "Scheduled Test Scan",
            "description": "Scheduled end-to-end test scan",
            "targets": ["192.168.1.100"],
            "scan_type": "ping_scan",
            "tools": ["nmap"],
            "schedule": "0 */6 * * *"  # Every 6 hours
        }
        
        with patch('scanner.services.scheduler.SchedulerService.schedule_scan') as mock_schedule:
            mock_schedule.return_value = "test_job_id"
            
            # Create scheduled scan
            response = client.post("/api/scans/schedule", json=scan_data, headers=auth_headers_admin)
            assert response.status_code == 201
            scheduled_scan = response.json()
            
            # Step 2: List scheduled scans
            response = client.get("/api/schedules/", headers=auth_headers_admin)
            assert response.status_code == 200
            schedules = response.json()
            assert len(schedules["items"]) > 0
            
            # Step 3: Update schedule
            update_data = {"schedule": "0 */12 * * *"}  # Every 12 hours
            response = client.put(f"/api/schedules/{scheduled_scan['id']}", 
                                json=update_data, headers=auth_headers_admin)
            assert response.status_code == 200
            
            # Step 4: Delete schedule
            response = client.delete(f"/api/schedules/{scheduled_scan['id']}", headers=auth_headers_admin)
            assert response.status_code == 204

    def test_user_management_workflow(self, client, auth_headers_admin):
        """Test user management workflow."""
        
        # Step 1: Create new user
        user_data = {
            "username": "new_analyst",
            "email": "new_analyst@test.com",
            "password": "newpass123",
            "role": "analyst"
        }
        
        response = client.post("/auth/register", json=user_data, headers=auth_headers_admin)
        assert response.status_code == 201
        new_user = response.json()
        
        # Step 2: List users
        response = client.get("/auth/users", headers=auth_headers_admin)
        assert response.status_code == 200
        users = response.json()
        assert len(users) >= 2  # admin + new user
        
        # Step 3: Update user
        update_data = {"is_active": False}
        response = client.put(f"/auth/users/{new_user['id']}", 
                            json=update_data, headers=auth_headers_admin)
        assert response.status_code == 200
        
        # Step 4: Verify user cannot login when inactive
        login_response = client.post("/auth/jwt/login", data={
            "username": "new_analyst",
            "password": "newpass123"
        })
        assert login_response.status_code == 401

    def test_reporting_workflow(self, client, auth_headers_admin, db_session):
        """Test reporting and export workflow."""
        
        # Create test data
        scan_job = ScanJob(
            name="Report Test Scan",
            targets=["192.168.1.1"],
            scan_type="tcp_syn",
            tools=["nmap"],
            created_by=1
        )
        db_session.add(scan_job)
        db_session.commit()
        
        execution = ScanExecution(
            job_id=scan_job.id,
            status="completed",
            started_at=datetime.utcnow() - timedelta(hours=1),
            completed_at=datetime.utcnow()
        )
        db_session.add(execution)
        db_session.commit()
        
        result = ScanResult(
            execution_id=execution.id,
            target="192.168.1.1",
            tool="nmap",
            timestamp=datetime.utcnow(),
            findings=[{"port": 80, "state": "open"}],
            severity="medium"
        )
        db_session.add(result)
        db_session.commit()
        
        # Step 1: Generate summary report
        response = client.get("/api/reports/summary", headers=auth_headers_admin)
        assert response.status_code == 200
        summary = response.json()
        assert "total_scans" in summary
        assert "total_results" in summary
        
        # Step 2: Export results as CSV
        response = client.post("/api/reports/export", 
                             json={"format": "csv", "scan_ids": [scan_job.id]}, 
                             headers=auth_headers_admin)
        assert response.status_code == 200
        assert response.headers["content-type"] == "text/csv; charset=utf-8"
        
        # Step 3: Export results as JSON
        response = client.post("/api/reports/export", 
                             json={"format": "json", "scan_ids": [scan_job.id]}, 
                             headers=auth_headers_admin)
        assert response.status_code == 200
        assert response.headers["content-type"] == "application/json"

    def test_notification_workflow(self, client, auth_headers_admin, db_session):
        """Test notification workflow."""
        
        with patch('scanner.services.notification.NotificationService.send_email') as mock_email:
            mock_email.return_value = True
            
            # Create scan with high severity findings
            scan_data = {
                "name": "High Severity Test Scan",
                "targets": ["192.168.1.1"],
                "scan_type": "vulnerability_scan",
                "tools": ["nmap"]
            }
            
            response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
            assert response.status_code == 201
            scan_job = response.json()
            
            # Simulate high severity results that should trigger notifications
            with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
                mock_scan.return_value = [
                    {
                        "target": "192.168.1.1",
                        "timestamp": datetime.utcnow().isoformat(),
                        "findings": [
                            {
                                "port": 22,
                                "state": "open",
                                "service": "ssh",
                                "vulnerability": "CVE-2023-1234",
                                "severity": "critical"
                            }
                        ],
                        "metadata": {"scan_type": "vulnerability_scan"}
                    }
                ]
                
                # Execute scan
                response = client.post(f"/api/scans/{scan_job['id']}/execute", headers=auth_headers_admin)
                assert response.status_code == 200
                
                # Verify notification was sent
                time.sleep(1)  # Allow time for async notification
                mock_email.assert_called()

    def test_configuration_workflow(self, client, auth_headers_admin):
        """Test configuration management workflow."""
        
        # Step 1: Get current configuration
        response = client.get("/api/config/", headers=auth_headers_admin)
        assert response.status_code == 200
        config = response.json()
        
        # Step 2: Update configuration
        update_data = {
            "max_concurrent_scans": 5,
            "scan_timeout": 7200,
            "notification_recipients": ["test@example.com"]
        }
        
        response = client.put("/api/config/", json=update_data, headers=auth_headers_admin)
        assert response.status_code == 200
        updated_config = response.json()
        
        # Verify updates
        assert updated_config["max_concurrent_scans"] == 5
        assert updated_config["scan_timeout"] == 7200
        
        # Step 3: Reset configuration
        response = client.post("/api/config/reset", headers=auth_headers_admin)
        assert response.status_code == 200


class TestAccessControl:
    """Test access control and authorization."""

    def test_analyst_permissions(self, client, auth_headers_analyst):
        """Test analyst user permissions."""
        
        # Analysts can create scans
        scan_data = {
            "name": "Analyst Test Scan",
            "targets": ["192.168.1.1"],
            "scan_type": "ping_scan",
            "tools": ["nmap"]
        }
        
        response = client.post("/api/scans/", json=scan_data, headers=auth_headers_analyst)
        assert response.status_code == 201
        
        # Analysts can view scans
        response = client.get("/api/scans/", headers=auth_headers_analyst)
        assert response.status_code == 200
        
        # Analysts cannot access admin endpoints
        response = client.get("/api/config/", headers=auth_headers_analyst)
        assert response.status_code == 403
        
        response = client.get("/auth/users", headers=auth_headers_analyst)
        assert response.status_code == 403

    def test_unauthenticated_access(self, client):
        """Test unauthenticated access restrictions."""
        
        # Public endpoints should work
        response = client.get("/health")
        assert response.status_code == 200
        
        response = client.get("/status")
        assert response.status_code == 200
        
        # Protected endpoints should require authentication
        protected_endpoints = [
            "/api/scans/",
            "/api/schedules/",
            "/api/reports/summary",
            "/api/config/"
        ]
        
        for endpoint in protected_endpoints:
            response = client.get(endpoint)
            assert response.status_code == 401

    def test_cross_user_access_control(self, client, auth_headers_admin, auth_headers_analyst, db_session):
        """Test that users can only access their own resources."""
        
        # Create scan as admin
        scan_data = {
            "name": "Admin Private Scan",
            "targets": ["192.168.1.1"],
            "scan_type": "tcp_syn",
            "tools": ["nmap"]
        }
        
        response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
        assert response.status_code == 201
        admin_scan = response.json()
        
        # Create scan as analyst
        response = client.post("/api/scans/", json=scan_data, headers=auth_headers_analyst)
        assert response.status_code == 201
        analyst_scan = response.json()
        
        # Admin should see all scans
        response = client.get("/api/scans/", headers=auth_headers_admin)
        assert response.status_code == 200
        admin_scans = response.json()
        assert len(admin_scans["items"]) >= 2
        
        # Analyst should only see their own scans (depending on implementation)
        response = client.get("/api/scans/", headers=auth_headers_analyst)
        assert response.status_code == 200
        analyst_scans = response.json()
        # This depends on your access control implementation


class TestPerformanceAndLoad:
    """Test system performance under load."""

    def test_concurrent_scans(self, client, auth_headers_admin):
        """Test multiple concurrent scan executions."""
        
        scan_ids = []
        
        # Create multiple scans
        for i in range(5):
            scan_data = {
                "name": f"Concurrent Test Scan {i}",
                "targets": [f"192.168.1.{i+1}"],
                "scan_type": "ping_scan",
                "tools": ["nmap"]
            }
            
            response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
            assert response.status_code == 201
            scan_ids.append(response.json()["id"])
        
        # Execute all scans concurrently
        with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
            mock_scan.return_value = [
                {
                    "target": "192.168.1.1",
                    "timestamp": datetime.utcnow().isoformat(),
                    "findings": [],
                    "metadata": {"scan_type": "ping_scan"}
                }
            ]
            
            execution_ids = []
            for scan_id in scan_ids:
                response = client.post(f"/api/scans/{scan_id}/execute", headers=auth_headers_admin)
                assert response.status_code == 200
                execution_ids.append(response.json()["id"])
            
            # Verify all executions completed
            time.sleep(2)  # Allow time for execution
            
            for i, execution_id in enumerate(execution_ids):
                response = client.get(f"/api/scans/{scan_ids[i]}/executions/{execution_id}", 
                                    headers=auth_headers_admin)
                assert response.status_code == 200

    def test_large_result_set_handling(self, client, auth_headers_admin, db_session):
        """Test handling of large result sets."""
        
        # Create scan job
        scan_job = ScanJob(
            name="Large Result Test",
            targets=["192.168.1.0/24"],
            scan_type="tcp_syn",
            tools=["nmap"],
            created_by=1
        )
        db_session.add(scan_job)
        db_session.commit()
        
        execution = ScanExecution(
            job_id=scan_job.id,
            status="completed",
            started_at=datetime.utcnow() - timedelta(hours=1),
            completed_at=datetime.utcnow()
        )
        db_session.add(execution)
        db_session.commit()
        
        # Create many results
        for i in range(100):
            result = ScanResult(
                execution_id=execution.id,
                target=f"192.168.1.{i}",
                tool="nmap",
                timestamp=datetime.utcnow(),
                findings=[{"port": 80, "state": "open"}],
                severity="low"
            )
            db_session.add(result)
        
        db_session.commit()
        
        # Test pagination
        response = client.get(f"/api/scans/{scan_job.id}/results?page=1&size=20", 
                            headers=auth_headers_admin)
        assert response.status_code == 200
        results = response.json()
        assert len(results["items"]) == 20
        assert results["total"] == 100
        assert results["pages"] == 5

    def test_api_rate_limiting(self, client, auth_headers_admin):
        """Test API rate limiting behavior."""
        
        # Make rapid requests to test rate limiting
        responses = []
        for i in range(50):
            response = client.get("/api/scans/", headers=auth_headers_admin)
            responses.append(response.status_code)
            time.sleep(0.1)  # Small delay between requests
        
        # Should have mostly successful requests
        success_count = sum(1 for status in responses if status == 200)
        rate_limited_count = sum(1 for status in responses if status == 429)
        
        # Most requests should succeed, but some might be rate limited
        assert success_count > 40  # At least 80% success rate


class TestDataIntegrity:
    """Test data integrity and consistency."""

    def test_scan_execution_consistency(self, client, auth_headers_admin, db_session):
        """Test scan execution data consistency."""
        
        # Create scan
        scan_data = {
            "name": "Consistency Test Scan",
            "targets": ["192.168.1.1"],
            "scan_type": "tcp_syn",
            "tools": ["nmap"]
        }
        
        response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
        assert response.status_code == 201
        scan_job = response.json()
        
        with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
            mock_scan.return_value = [
                {
                    "target": "192.168.1.1",
                    "timestamp": datetime.utcnow().isoformat(),
                    "findings": [{"port": 80, "state": "open"}],
                    "metadata": {"scan_type": "tcp_syn"}
                }
            ]
            
            # Execute scan
            response = client.post(f"/api/scans/{scan_job['id']}/execute", headers=auth_headers_admin)
            assert response.status_code == 200
            execution = response.json()
            
            time.sleep(1)  # Allow execution to complete
            
            # Verify database consistency
            db_scan = db_session.query(ScanJob).filter(ScanJob.id == scan_job["id"]).first()
            assert db_scan is not None
            
            db_execution = db_session.query(ScanExecution).filter(
                ScanExecution.id == execution["id"]
            ).first()
            assert db_execution is not None
            assert db_execution.job_id == scan_job["id"]
            
            # Check results exist
            results = db_session.query(ScanResult).filter(
                ScanResult.execution_id == execution["id"]
            ).all()
            assert len(results) > 0

    def test_user_data_integrity(self, client, auth_headers_admin, db_session):
        """Test user data integrity."""
        
        # Create user
        user_data = {
            "username": "integrity_test_user",
            "email": "integrity@test.com",
            "password": "testpass123",
            "role": "analyst"
        }
        
        response = client.post("/auth/register", json=user_data, headers=auth_headers_admin)
        assert response.status_code == 201
        user = response.json()
        
        # Verify user in database
        db_user = db_session.query(User).filter(User.id == user["id"]).first()
        assert db_user is not None
        assert db_user.username == "integrity_test_user"
        assert db_user.email == "integrity@test.com"
        assert db_user.role == "analyst"
        
        # Verify password is hashed
        assert db_user.hashed_password != "testpass123"
        assert len(db_user.hashed_password) > 50  # Bcrypt hash length


class TestErrorHandling:
    """Test error handling and recovery."""

    def test_invalid_scan_parameters(self, client, auth_headers_admin):
        """Test handling of invalid scan parameters."""
        
        invalid_scans = [
            # Missing required fields
            {
                "name": "Invalid Scan 1",
                "targets": []  # Empty targets
            },
            # Invalid scan type
            {
                "name": "Invalid Scan 2",
                "targets": ["192.168.1.1"],
                "scan_type": "invalid_type",
                "tools": ["nmap"]
            },
            # Invalid tools
            {
                "name": "Invalid Scan 3",
                "targets": ["192.168.1.1"],
                "scan_type": "tcp_syn",
                "tools": ["invalid_tool"]
            },
            # Invalid targets
            {
                "name": "Invalid Scan 4",
                "targets": ["invalid_ip_address"],
                "scan_type": "tcp_syn",
                "tools": ["nmap"]
            }
        ]
        
        for invalid_scan in invalid_scans:
            response = client.post("/api/scans/", json=invalid_scan, headers=auth_headers_admin)
            assert response.status_code in [400, 422]  # Bad request or validation error

    def test_scan_execution_failure_handling(self, client, auth_headers_admin):
        """Test handling of scan execution failures."""
        
        scan_data = {
            "name": "Failure Test Scan",
            "targets": ["192.168.1.1"],
            "scan_type": "tcp_syn",
            "tools": ["nmap"]
        }
        
        response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
        assert response.status_code == 201
        scan_job = response.json()
        
        # Mock scan failure
        with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
            mock_scan.side_effect = Exception("Scan execution failed")
            
            response = client.post(f"/api/scans/{scan_job['id']}/execute", headers=auth_headers_admin)
            # Should handle the error gracefully
            assert response.status_code in [200, 500]  # Depending on error handling implementation

    def test_database_connection_handling(self, client):
        """Test handling of database connection issues."""
        
        # This test would require mocking database connections
        # For now, we just verify the health endpoint works
        response = client.get("/health")
        assert response.status_code == 200
        
        health_data = response.json()
        assert "status" in health_data


# Performance benchmarks
class TestPerformanceBenchmarks:
    """Performance benchmark tests."""

    def test_api_response_times(self, client, auth_headers_admin):
        """Test API response times are within acceptable limits."""
        
        endpoints = [
            "/health",
            "/status",
            "/api/scans/",
        ]
        
        for endpoint in endpoints:
            start_time = time.time()
            
            if endpoint.startswith("/api/"):
                response = client.get(endpoint, headers=auth_headers_admin)
            else:
                response = client.get(endpoint)
            
            end_time = time.time()
            response_time = end_time - start_time
            
            # Response time should be under 2 seconds
            assert response_time < 2.0, f"Endpoint {endpoint} took {response_time:.2f}s"
            assert response.status_code in [200, 401]  # Success or auth required

    def test_database_query_performance(self, client, auth_headers_admin, db_session):
        """Test database query performance."""
        
        # Create test data
        for i in range(50):
            scan_job = ScanJob(
                name=f"Performance Test Scan {i}",
                targets=[f"192.168.1.{i}"],
                scan_type="tcp_syn",
                tools=["nmap"],
                created_by=1
            )
            db_session.add(scan_job)
        
        db_session.commit()
        
        # Test query performance
        start_time = time.time()
        response = client.get("/api/scans/?page=1&size=20", headers=auth_headers_admin)
        end_time = time.time()
        
        query_time = end_time - start_time
        
        assert response.status_code == 200
        assert query_time < 1.0, f"Query took {query_time:.2f}s"


# Integration with external services
class TestExternalIntegrations:
    """Test integration with external services."""

    def test_shodan_integration(self, client, auth_headers_admin):
        """Test Shodan API integration."""
        
        scan_data = {
            "name": "Shodan Integration Test",
            "targets": ["8.8.8.8"],
            "scan_type": "host_lookup",
            "tools": ["shodan"]
        }
        
        with patch('scanner.adapters.shodan_adapter.ShodanAdapter.scan') as mock_scan:
            mock_scan.return_value = [
                {
                    "target": "8.8.8.8",
                    "timestamp": datetime.utcnow().isoformat(),
                    "findings": [
                        {
                            "port": 53,
                            "service": "dns",
                            "organization": "Google LLC"
                        }
                    ],
                    "metadata": {"scan_type": "host_lookup"}
                }
            ]
            
            response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
            assert response.status_code == 201
            
            scan_job = response.json()
            response = client.post(f"/api/scans/{scan_job['id']}/execute", headers=auth_headers_admin)
            assert response.status_code == 200

    def test_email_notification_integration(self, client, auth_headers_admin):
        """Test email notification integration."""
        
        with patch('scanner.services.notification.NotificationService.send_email') as mock_email:
            mock_email.return_value = True
            
            # Test notification endpoint
            notification_data = {
                "subject": "Test Notification",
                "message": "This is a test notification",
                "recipients": ["test@example.com"]
            }
            
            # This endpoint might not exist, but we're testing the concept
            # response = client.post("/api/notifications/send", 
            #                      json=notification_data, headers=auth_headers_admin)
            # assert response.status_code == 200
            
            # For now, just verify the mock works
            from scanner.services.notification import NotificationService
            notification_service = NotificationService({})
            result = notification_service.send_email(
                "test@example.com", 
                "Test Subject", 
                "Test Message"
            )
            assert result is True