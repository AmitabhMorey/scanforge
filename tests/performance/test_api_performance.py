"""
Performance tests for API endpoints.
"""

import time
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from scanner.main import app


@pytest.fixture
def client():
    """Create test client."""
    return TestClient(app)


@pytest.mark.performance
def test_health_endpoint_performance(client, benchmark):
    """Test health endpoint performance."""
    def health_check():
        response = client.get("/health")
        assert response.status_code == 200
        return response
    
    result = benchmark(health_check)
    assert result.status_code == 200


@pytest.mark.performance
def test_status_endpoint_performance(client, benchmark):
    """Test status endpoint performance."""
    def status_check():
        response = client.get("/status")
        assert response.status_code == 200
        return response
    
    result = benchmark(status_check)
    assert result.status_code == 200


@pytest.mark.performance
def test_scans_list_performance(client, benchmark, auth_headers_admin):
    """Test scans list endpoint performance."""
    with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
        mock_auth.return_value.is_admin = True
        
        def list_scans():
            response = client.get("/api/scans/", headers=auth_headers_admin)
            return response
        
        result = benchmark(list_scans)
        # Should respond within 1 second
        assert benchmark.stats.stats.mean < 1.0


@pytest.mark.performance
def test_concurrent_requests(client):
    """Test concurrent request handling."""
    import concurrent.futures
    import threading
    
    def make_request():
        start_time = time.time()
        response = client.get("/health")
        end_time = time.time()
        return response.status_code, end_time - start_time
    
    # Test with 10 concurrent requests
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(make_request) for _ in range(10)]
        results = [future.result() for future in concurrent.futures.as_completed(futures)]
    
    # All requests should succeed
    status_codes = [result[0] for result in results]
    response_times = [result[1] for result in results]
    
    assert all(code == 200 for code in status_codes)
    # Average response time should be under 1 second
    assert sum(response_times) / len(response_times) < 1.0


@pytest.mark.performance
@pytest.mark.slow
def test_large_scan_results_performance(client, db_session, auth_headers_admin):
    """Test performance with large scan results."""
    from scanner.models import ScanJob, ScanExecution, ScanResult, User
    import json
    from datetime import datetime
    
    # Create test user
    user = User(
        username="perftest",
        email="perf@test.com",
        hashed_password="hash",
        role="admin",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    
    # Create scan job
    job = ScanJob(
        name="Performance Test Job",
        targets='["192.168.1.0/24"]',
        scan_type="tcp_syn",
        tools='["nmap"]',
        created_by=user.id,
    )
    db_session.add(job)
    db_session.commit()
    
    # Create scan execution
    execution = ScanExecution(
        job_id=job.id,
        status="completed",
        started_at=datetime.utcnow(),
        completed_at=datetime.utcnow(),
        results_count=1000,
    )
    db_session.add(execution)
    db_session.commit()
    
    # Create 1000 scan results
    results = []
    for i in range(1000):
        result = ScanResult(
            execution_id=execution.id,
            target=f"192.168.1.{i % 254 + 1}",
            tool="nmap",
            timestamp=datetime.utcnow(),
            findings=json.dumps([{
                "type": "open_port",
                "port": 80 + (i % 100),
                "service": "http",
                "severity": "medium"
            }]),
            severity="medium",
            metadata=json.dumps({"scan_duration": 30}),
        )
        results.append(result)
    
    db_session.add_all(results)
    db_session.commit()
    
    # Test performance of results endpoint
    with patch('scanner.auth.dependencies.current_active_user') as mock_auth:
        mock_auth.return_value = user
        
        start_time = time.time()
        response = client.get(f"/api/scans/{job.id}/results", headers=auth_headers_admin)
        end_time = time.time()
        
        assert response.status_code == 200
        # Should handle 1000 results within 2 seconds
        assert end_time - start_time < 2.0
        
        data = response.json()
        assert data["total"] == 1000


@pytest.mark.performance
def test_memory_usage_scan_execution():
    """Test memory usage during scan execution."""
    import psutil
    import os
    
    process = psutil.Process(os.getpid())
    initial_memory = process.memory_info().rss / 1024 / 1024  # MB
    
    # Simulate scan execution with large data
    from scanner.adapters.base import ScanResult
    from datetime import datetime
    
    results = []
    for i in range(10000):
        result = ScanResult(
            target=f"192.168.1.{i % 254 + 1}",
            timestamp=datetime.utcnow(),
            tool="nmap",
            status="success",
        )
        result.add_finding("test", f"Finding {i}", "medium")
        results.append(result)
    
    peak_memory = process.memory_info().rss / 1024 / 1024  # MB
    memory_increase = peak_memory - initial_memory
    
    # Memory increase should be reasonable (less than 100MB for 10k results)
    assert memory_increase < 100, f"Memory usage increased by {memory_increase}MB"
    
    # Cleanup
    del results


@pytest.mark.performance
def test_database_query_performance(db_session):
    """Test database query performance."""
    from scanner.models import User, ScanJob
    
    # Create test data
    users = []
    for i in range(100):
        user = User(
            username=f"user{i}",
            email=f"user{i}@test.com",
            hashed_password="hash",
            role="analyst",
        )
        users.append(user)
    
    db_session.add_all(users)
    db_session.commit()
    
    # Test query performance
    start_time = time.time()
    result = db_session.query(User).filter(User.role == "analyst").all()
    end_time = time.time()
    
    assert len(result) == 100
    # Query should complete within 100ms
    assert end_time - start_time < 0.1