"""
Performance and load testing for the Automated Network Scanner Suite.
"""

import asyncio
import concurrent.futures
import pytest
import time
import threading
from datetime import datetime, timedelta
from fastapi.testclient import TestClient
from unittest.mock import patch, MagicMock

from scanner.main import app
from scanner.database.base import SessionLocal
from scanner.auth.models import User
from scanner.models.scan_job import ScanJob, ScanExecution, ScanResult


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
        username="perf_admin",
        email="admin@perf.com",
        hashed_password=get_password_hash("perfpass123"),
        role="admin",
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
        "username": "perf_admin",
        "password": "perfpass123"
    })
    assert response.status_code == 200
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


class TestAPIPerformance:
    """Test API endpoint performance."""

    def test_health_endpoint_performance(self, client):
        """Test health endpoint response time."""
        response_times = []
        
        for _ in range(10):
            start_time = time.time()
            response = client.get("/health")
            end_time = time.time()
            
            assert response.status_code == 200
            response_times.append(end_time - start_time)
        
        avg_response_time = sum(response_times) / len(response_times)
        max_response_time = max(response_times)
        
        # Health endpoint should respond quickly
        assert avg_response_time < 0.1  # 100ms average
        assert max_response_time < 0.5   # 500ms maximum

    def test_scan_list_performance(self, client, auth_headers_admin, db_session):
        """Test scan list endpoint performance with large datasets."""
        # Create test data
        for i in range(100):
            scan_job = ScanJob(
                name=f"Performance Test Scan {i}",
                targets=[f"192.168.1.{i % 255}"],
                scan_type="tcp_syn",
                tools=["nmap"],
                created_by=1
            )
            db_session.add(scan_job)
        
        db_session.commit()
        
        # Test performance
        start_time = time.time()
        response = client.get("/api/scans/?page=1&size=20", headers=auth_headers_admin)
        end_time = time.time()
        
        assert response.status_code == 200
        response_time = end_time - start_time
        
        # Should respond within reasonable time even with large dataset
        assert response_time < 2.0  # 2 seconds maximum

    def test_concurrent_api_requests(self, client, auth_headers_admin):
        """Test API performance under concurrent load."""
        def make_request():
            response = client.get("/api/scans/", headers=auth_headers_admin)
            return response.status_code, time.time()
        
        # Make concurrent requests
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            start_time = time.time()
            futures = [executor.submit(make_request) for _ in range(50)]
            results = [future.result() for future in concurrent.futures.as_completed(futures)]
            end_time = time.time()
        
        # Analyze results
        successful_requests = sum(1 for status, _ in results if status == 200)
        total_time = end_time - start_time
        
        # Most requests should succeed
        assert successful_requests >= 45  # 90% success rate
        # Should handle concurrent load efficiently
        assert total_time < 10.0  # Complete within 10 seconds


class TestScanPerformance:
    """Test scan execution performance."""

    def test_single_scan_execution_time(self, client, auth_headers_admin):
        """Test single scan execution performance."""
        scan_data = {
            "name": "Performance Test Scan",
            "targets": ["192.168.1.1"],
            "scan_type": "ping_scan",
            "tools": ["nmap"]
        }
        
        with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
            # Simulate fast scan
            mock_scan.return_value = [
                {
                    "target": "192.168.1.1",
                    "timestamp": datetime.utcnow().isoformat(),
                    "findings": [],
                    "metadata": {"scan_type": "ping_scan"}
                }
            ]
            
            # Create scan
            response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
            assert response.status_code == 201
            scan_job = response.json()
            
            # Execute scan and measure time
            start_time = time.time()
            response = client.post(f"/api/scans/{scan_job['id']}/execute", headers=auth_headers_admin)
            end_time = time.time()
            
            assert response.status_code == 200
            execution_time = end_time - start_time
            
            # Scan execution should be fast (mocked)
            assert execution_time < 1.0  # 1 second maximum

    def test_multiple_concurrent_scans(self, client, auth_headers_admin):
        """Test performance with multiple concurrent scans."""
        scan_ids = []
        
        # Create multiple scans
        for i in range(5):
            scan_data = {
                "name": f"Concurrent Performance Scan {i}",
                "targets": [f"192.168.1.{i+1}"],
                "scan_type": "ping_scan",
                "tools": ["nmap"]
            }
            
            response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
            assert response.status_code == 201
            scan_ids.append(response.json()["id"])
        
        with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
            mock_scan.return_value = [
                {
                    "target": "192.168.1.1",
                    "timestamp": datetime.utcnow().isoformat(),
                    "findings": [],
                    "metadata": {"scan_type": "ping_scan"}
                }
            ]
            
            # Execute scans concurrently
            def execute_scan(scan_id):
                start_time = time.time()
                response = client.post(f"/api/scans/{scan_id}/execute", headers=auth_headers_admin)
                end_time = time.time()
                return response.status_code, end_time - start_time
            
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                futures = [executor.submit(execute_scan, scan_id) for scan_id in scan_ids]
                results = [future.result() for future in concurrent.futures.as_completed(futures)]
            
            # Analyze results
            successful_scans = sum(1 for status, _ in results if status == 200)
            avg_execution_time = sum(time for _, time in results) / len(results)
            
            assert successful_scans == 5  # All scans should succeed
            assert avg_execution_time < 2.0  # Average execution time should be reasonable


class TestDatabasePerformance:
    """Test database performance under load."""

    def test_large_result_set_insertion(self, db_session):
        """Test database performance with large result sets."""
        # Create scan job and execution
        scan_job = ScanJob(
            name="Large Result Set Test",
            targets=["192.168.1.0/24"],
            scan_type="tcp_syn",
            tools=["nmap"],
            created_by=1
        )
        db_session.add(scan_job)
        db_session.commit()
        
        execution = ScanExecution(
            job_id=scan_job.id,
            status="running",
            started_at=datetime.utcnow()
        )
        db_session.add(execution)
        db_session.commit()
        
        # Insert large number of results
        start_time = time.time()
        
        results = []
        for i in range(1000):
            result = ScanResult(
                execution_id=execution.id,
                target=f"192.168.1.{i % 255}",
                tool="nmap",
                timestamp=datetime.utcnow(),
                findings=[{"port": 80, "state": "open"}],
                severity="low"
            )
            results.append(result)
        
        db_session.add_all(results)
        db_session.commit()
        
        end_time = time.time()
        insertion_time = end_time - start_time
        
        # Should handle large insertions efficiently
        assert insertion_time < 5.0  # 5 seconds maximum for 1000 records

    def test_complex_query_performance(self, client, auth_headers_admin, db_session):
        """Test performance of complex database queries."""
        # Create test data with relationships
        for i in range(50):
            scan_job = ScanJob(
                name=f"Query Performance Test {i}",
                targets=[f"192.168.1.{i}"],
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
            
            for j in range(10):
                result = ScanResult(
                    execution_id=execution.id,
                    target=f"192.168.1.{i}",
                    tool="nmap",
                    timestamp=datetime.utcnow(),
                    findings=[{"port": 80 + j, "state": "open"}],
                    severity="medium"
                )
                db_session.add(result)
        
        db_session.commit()
        
        # Test complex query performance
        start_time = time.time()
        response = client.get("/api/reports/summary", headers=auth_headers_admin)
        end_time = time.time()
        
        assert response.status_code == 200
        query_time = end_time - start_time
        
        # Complex queries should complete within reasonable time
        assert query_time < 3.0  # 3 seconds maximum


class TestMemoryPerformance:
    """Test memory usage and performance."""

    def test_memory_usage_during_large_scans(self, client, auth_headers_admin):
        """Test memory usage during large scan operations."""
        import psutil
        import os
        
        # Get initial memory usage
        process = psutil.Process(os.getpid())
        initial_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        # Create large scan with many targets
        scan_data = {
            "name": "Memory Usage Test",
            "targets": [f"192.168.{i}.{j}" for i in range(1, 5) for j in range(1, 51)],  # 200 targets
            "scan_type": "ping_scan",
            "tools": ["nmap"]
        }
        
        with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
            # Simulate large result set
            mock_scan.return_value = [
                {
                    "target": f"192.168.1.{i}",
                    "timestamp": datetime.utcnow().isoformat(),
                    "findings": [{"port": 80, "state": "open"}] * 10,  # Multiple findings per target
                    "metadata": {"scan_type": "ping_scan"}
                }
                for i in range(1, 201)
            ]
            
            response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
            assert response.status_code == 201
            scan_job = response.json()
            
            response = client.post(f"/api/scans/{scan_job['id']}/execute", headers=auth_headers_admin)
            assert response.status_code == 200
            
            # Check memory usage after scan
            final_memory = process.memory_info().rss / 1024 / 1024  # MB
            memory_increase = final_memory - initial_memory
            
            # Memory increase should be reasonable
            assert memory_increase < 100  # Less than 100MB increase

    def test_memory_cleanup_after_scans(self, client, auth_headers_admin):
        """Test that memory is properly cleaned up after scans."""
        import gc
        import psutil
        import os
        
        process = psutil.Process(os.getpid())
        
        # Run multiple scans and check memory cleanup
        memory_readings = []
        
        for i in range(5):
            scan_data = {
                "name": f"Memory Cleanup Test {i}",
                "targets": [f"192.168.1.{j}" for j in range(1, 21)],  # 20 targets
                "scan_type": "ping_scan",
                "tools": ["nmap"]
            }
            
            with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
                mock_scan.return_value = [
                    {
                        "target": f"192.168.1.{j}",
                        "timestamp": datetime.utcnow().isoformat(),
                        "findings": [{"port": 80, "state": "open"}],
                        "metadata": {"scan_type": "ping_scan"}
                    }
                    for j in range(1, 21)
                ]
                
                response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
                assert response.status_code == 201
                scan_job = response.json()
                
                response = client.post(f"/api/scans/{scan_job['id']}/execute", headers=auth_headers_admin)
                assert response.status_code == 200
                
                # Force garbage collection
                gc.collect()
                
                # Record memory usage
                memory_usage = process.memory_info().rss / 1024 / 1024  # MB
                memory_readings.append(memory_usage)
        
        # Memory should not continuously increase
        memory_trend = memory_readings[-1] - memory_readings[0]
        assert memory_trend < 50  # Less than 50MB increase over 5 scans


class TestScalabilityLimits:
    """Test system scalability limits."""

    def test_maximum_concurrent_scans(self, client, auth_headers_admin):
        """Test system behavior at maximum concurrent scan limit."""
        # Create scans up to the limit
        scan_ids = []
        max_scans = 10  # Adjust based on system configuration
        
        for i in range(max_scans):
            scan_data = {
                "name": f"Scalability Test Scan {i}",
                "targets": [f"192.168.1.{i+1}"],
                "scan_type": "ping_scan",
                "tools": ["nmap"]
            }
            
            response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
            assert response.status_code == 201
            scan_ids.append(response.json()["id"])
        
        with patch('scanner.adapters.nmap_adapter.NmapAdapter.scan') as mock_scan:
            # Simulate slow scans to test concurrency
            def slow_scan(*args, **kwargs):
                time.sleep(0.5)  # Simulate scan time
                return [
                    {
                        "target": "192.168.1.1",
                        "timestamp": datetime.utcnow().isoformat(),
                        "findings": [],
                        "metadata": {"scan_type": "ping_scan"}
                    }
                ]
            
            mock_scan.side_effect = slow_scan
            
            # Execute all scans concurrently
            def execute_scan(scan_id):
                return client.post(f"/api/scans/{scan_id}/execute", headers=auth_headers_admin)
            
            start_time = time.time()
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_scans) as executor:
                futures = [executor.submit(execute_scan, scan_id) for scan_id in scan_ids]
                results = [future.result() for future in concurrent.futures.as_completed(futures)]
            end_time = time.time()
            
            # Analyze results
            successful_scans = sum(1 for response in results if response.status_code == 200)
            total_time = end_time - start_time
            
            # System should handle concurrent scans gracefully
            assert successful_scans >= max_scans * 0.8  # 80% success rate minimum
            # Should not take too long due to concurrency limits
            assert total_time < max_scans * 0.7  # Should be faster than sequential execution

    def test_large_target_list_handling(self, client, auth_headers_admin):
        """Test system performance with very large target lists."""
        # Create scan with large number of targets
        large_target_list = [f"192.168.{i}.{j}" for i in range(1, 11) for j in range(1, 101)]  # 1000 targets
        
        scan_data = {
            "name": "Large Target List Test",
            "targets": large_target_list,
            "scan_type": "ping_scan",
            "tools": ["nmap"]
        }
        
        # Test scan creation with large target list
        start_time = time.time()
        response = client.post("/api/scans/", json=scan_data, headers=auth_headers_admin)
        end_time = time.time()
        
        creation_time = end_time - start_time
        
        # Should handle large target lists efficiently
        assert response.status_code == 201
        assert creation_time < 5.0  # 5 seconds maximum for creation
        
        scan_job = response.json()
        assert len(scan_job["targets"]) == 1000

    def test_database_connection_pool_limits(self, client, auth_headers_admin):
        """Test database connection pool behavior under load."""
        def make_database_request():
            return client.get("/api/scans/", headers=auth_headers_admin)
        
        # Make many concurrent requests that require database access
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(make_database_request) for _ in range(100)]
            results = [future.result() for future in concurrent.futures.as_completed(futures)]
        
        # Analyze results
        successful_requests = sum(1 for response in results if response.status_code == 200)
        failed_requests = sum(1 for response in results if response.status_code >= 500)
        
        # Most requests should succeed even under high load
        assert successful_requests >= 90  # 90% success rate
        assert failed_requests <= 5  # Maximum 5% server errors


class TestPerformanceBenchmarks:
    """Performance benchmark tests for regression detection."""

    def test_api_response_time_benchmarks(self, client, auth_headers_admin):
        """Benchmark API response times for regression testing."""
        benchmarks = {
            "/health": 0.1,  # 100ms
            "/status": 0.2,  # 200ms
            "/api/scans/": 1.0,  # 1 second
        }
        
        for endpoint, max_time in benchmarks.items():
            response_times = []
            
            for _ in range(5):
                start_time = time.time()
                
                if endpoint.startswith("/api/"):
                    response = client.get(endpoint, headers=auth_headers_admin)
                else:
                    response = client.get(endpoint)
                
                end_time = time.time()
                
                assert response.status_code in [200, 401]  # Success or auth required
                response_times.append(end_time - start_time)
            
            avg_response_time = sum(response_times) / len(response_times)
            
            assert avg_response_time < max_time, f"Endpoint {endpoint} exceeded benchmark: {avg_response_time:.3f}s > {max_time}s"

    def test_throughput_benchmarks(self, client, auth_headers_admin):
        """Benchmark system throughput."""
        # Test requests per second
        request_count = 50
        start_time = time.time()
        
        for _ in range(request_count):
            response = client.get("/health")
            assert response.status_code == 200
        
        end_time = time.time()
        total_time = end_time - start_time
        requests_per_second = request_count / total_time
        
        # Should handle at least 20 requests per second
        assert requests_per_second >= 20, f"Throughput too low: {requests_per_second:.2f} req/s"