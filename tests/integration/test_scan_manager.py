"""
Integration tests for scan manager.
"""

import asyncio
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from scanner.adapters.base import ScanResult
from scanner.adapters.registry import adapter_registry
from scanner.database.base import Base
from scanner.models import ScanExecution, ScanJob, User
from scanner.services.scan_manager import ScanManager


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
def test_user(db_session):
    """Create a test user."""
    user = User(
        username="testuser",
        email="test@example.com",
        hashed_password="hashed_password",
        role="analyst",
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def test_scan_job(db_session, test_user):
    """Create a test scan job."""
    job = ScanJob(
        name="Test Scan",
        targets='["192.168.1.1", "192.168.1.2"]',
        scan_type="tcp_syn",
        tools='["mock_tool"]',
        created_by=test_user.id,
    )
    db_session.add(job)
    db_session.commit()
    return job


@pytest.fixture
def mock_adapter():
    """Create a mock adapter."""
    class MockAdapter:
        def __init__(self, config):
            self.config = config
            
        @property
        def name(self):
            return "mock_tool"
            
        async def scan(self, targets, scan_type, options):
            results = []
            for target in targets:
                result = ScanResult(
                    target=target,
                    timestamp=datetime.utcnow(),
                    tool="mock_tool",
                    status="success"
                )
                result.add_finding("test_finding", "Test finding", "medium")
                results.append(result)
            return results
            
        def validate_config(self, config):
            return True
    
    return MockAdapter


@pytest.fixture
def scan_manager():
    """Create a scan manager instance."""
    config = {
        "max_concurrent_scans": 2,
        "scan_timeout": 30,
        "exclusion_lists": ["192.168.1.100"],
        "nmap_path": "/usr/bin/nmap",
        "shodan_api_key": "test_key",
    }
    return ScanManager(config)


class TestScanManager:
    """Test ScanManager class."""

    def test_scan_manager_initialization(self, scan_manager):
        """Test scan manager initialization."""
        assert scan_manager.max_concurrent_scans == 2
        assert scan_manager.scan_timeout == 30
        assert "192.168.1.100" in scan_manager.exclusion_lists

    @pytest.mark.asyncio
    async def test_execute_scan_success(self, scan_manager, test_scan_job, db_session, mock_adapter):
        """Test successful scan execution."""
        # Register mock adapter
        adapter_registry.register(mock_adapter)
        
        try:
            execution = await scan_manager.execute_scan(test_scan_job, db_session)
            
            assert execution.status == "completed"
            assert execution.results_count == 2  # Two targets
            assert execution.started_at is not None
            assert execution.completed_at is not None
            
            # Check that results were stored
            assert len(execution.results) == 2
            
        finally:
            # Clean up registry
            if "mock_tool" in adapter_registry._adapters:
                del adapter_registry._adapters["mock_tool"]

    @pytest.mark.asyncio
    async def test_execute_scan_with_exclusions(self, scan_manager, db_session, test_user, mock_adapter):
        """Test scan execution with target exclusions."""
        # Create job with exclusions
        job = ScanJob(
            name="Test Scan with Exclusions",
            targets='["192.168.1.1", "192.168.1.2", "192.168.1.100"]',
            scan_type="tcp_syn",
            tools='["mock_tool"]',
            exclusions='["192.168.1.2"]',  # Exclude one target
            created_by=test_user.id,
        )
        db_session.add(job)
        db_session.commit()
        
        # Register mock adapter
        adapter_registry.register(mock_adapter)
        
        try:
            execution = await scan_manager.execute_scan(job, db_session)
            
            assert execution.status == "completed"
            # Should only scan 192.168.1.1 (192.168.1.2 excluded by job, 192.168.1.100 excluded globally)
            assert execution.results_count == 1
            
        finally:
            # Clean up registry
            if "mock_tool" in adapter_registry._adapters:
                del adapter_registry._adapters["mock_tool"]

    @pytest.mark.asyncio
    async def test_execute_scan_tool_failure(self, scan_manager, test_scan_job, db_session):
        """Test scan execution when tool fails."""
        # Don't register any adapter, so tool lookup will fail
        
        execution = await scan_manager.execute_scan(test_scan_job, db_session)
        
        assert execution.status == "failed"
        assert execution.error_message is not None
        assert "not registered" in execution.error_message

    @pytest.mark.asyncio
    async def test_execute_scan_timeout(self, db_session, test_user, mock_adapter):
        """Test scan execution timeout."""
        # Create scan manager with very short timeout
        config = {
            "max_concurrent_scans": 1,
            "scan_timeout": 0.1,  # Very short timeout
            "exclusion_lists": [],
        }
        scan_manager = ScanManager(config)
        
        # Create job
        job = ScanJob(
            name="Timeout Test",
            targets='["192.168.1.1"]',
            scan_type="tcp_syn",
            tools='["slow_mock_tool"]',
            created_by=test_user.id,
        )
        db_session.add(job)
        db_session.commit()
        
        # Create slow mock adapter
        class SlowMockAdapter:
            def __init__(self, config):
                self.config = config
                
            @property
            def name(self):
                return "slow_mock_tool"
                
            async def scan(self, targets, scan_type, options):
                await asyncio.sleep(1)  # Sleep longer than timeout
                return []
                
            def validate_config(self, config):
                return True
        
        adapter_registry.register(SlowMockAdapter)
        
        try:
            execution = await scan_manager.execute_scan(job, db_session)
            
            assert execution.status == "failed"
            assert "timeout" in execution.error_message.lower()
            
        finally:
            # Clean up registry
            if "slow_mock_tool" in adapter_registry._adapters:
                del adapter_registry._adapters["slow_mock_tool"]

    @pytest.mark.asyncio
    async def test_concurrent_scan_limit(self, scan_manager, db_session, test_user, mock_adapter):
        """Test concurrent scan limiting."""
        # Register mock adapter
        adapter_registry.register(mock_adapter)
        
        # Create multiple jobs
        jobs = []
        for i in range(3):  # More than max_concurrent_scans (2)
            job = ScanJob(
                name=f"Concurrent Test {i}",
                targets='["192.168.1.1"]',
                scan_type="tcp_syn",
                tools='["mock_tool"]',
                created_by=test_user.id,
            )
            db_session.add(job)
            jobs.append(job)
        db_session.commit()
        
        try:
            # Start all scans concurrently
            tasks = [
                scan_manager.execute_scan(job, db_session)
                for job in jobs
            ]
            
            executions = await asyncio.gather(*tasks)
            
            # All should complete successfully
            for execution in executions:
                assert execution.status == "completed"
                
        finally:
            # Clean up registry
            if "mock_tool" in adapter_registry._adapters:
                del adapter_registry._adapters["mock_tool"]

    def test_filter_targets_with_exclusions(self, scan_manager):
        """Test target filtering with exclusions."""
        targets = ["192.168.1.1", "192.168.1.2", "192.168.1.100", "10.0.0.1"]
        job_exclusions = ["192.168.1.2", "10.0.0.0/24"]
        
        filtered = scan_manager._filter_targets(targets, job_exclusions)
        
        # Should exclude 192.168.1.2 (job exclusion), 192.168.1.100 (global), and 10.0.0.1 (network range)
        assert filtered == ["192.168.1.1"]

    def test_is_excluded_exact_match(self, scan_manager):
        """Test exact match exclusion."""
        exclusions = {"192.168.1.100", "example.com"}
        
        assert scan_manager._is_excluded("192.168.1.100", exclusions) is True
        assert scan_manager._is_excluded("example.com", exclusions) is True
        assert scan_manager._is_excluded("192.168.1.1", exclusions) is False

    def test_is_excluded_wildcard_match(self, scan_manager):
        """Test wildcard match exclusion."""
        exclusions = {"*.example.com", "192.168.1.*"}
        
        assert scan_manager._is_excluded("test.example.com", exclusions) is True
        assert scan_manager._is_excluded("192.168.1.50", exclusions) is True
        assert scan_manager._is_excluded("other.com", exclusions) is False

    def test_is_excluded_network_match(self, scan_manager):
        """Test network range exclusion."""
        exclusions = {"192.168.1.0/24", "10.0.0.0/8"}
        
        assert scan_manager._is_excluded("192.168.1.50", exclusions) is True
        assert scan_manager._is_excluded("10.5.5.5", exclusions) is True
        assert scan_manager._is_excluded("172.16.1.1", exclusions) is False

    def test_get_tool_config(self, scan_manager):
        """Test getting tool configuration."""
        nmap_config = scan_manager._get_tool_config("nmap")
        assert nmap_config["nmap_path"] == "/usr/bin/nmap"
        
        shodan_config = scan_manager._get_tool_config("shodan")
        assert shodan_config["api_key"] == "test_key"
        
        unknown_config = scan_manager._get_tool_config("unknown")
        assert unknown_config == {}

    def test_merge_target_results(self, scan_manager):
        """Test merging results from multiple tools."""
        # Create results from different tools for same target
        result1 = ScanResult(
            target="192.168.1.1",
            timestamp=datetime.utcnow(),
            tool="nmap",
            status="success"
        )
        result1.add_finding("port", "Port 80 open", "medium")
        
        result2 = ScanResult(
            target="192.168.1.1",
            timestamp=datetime.utcnow(),
            tool="shodan",
            status="success"
        )
        result2.add_finding("service", "HTTP service", "low")
        
        result3 = ScanResult(
            target="192.168.1.2",
            timestamp=datetime.utcnow(),
            tool="nmap",
            status="success"
        )
        result3.add_finding("port", "Port 22 open", "low")
        
        results = [result1, result2, result3]
        merged = scan_manager._merge_target_results(results)
        
        assert len(merged) == 2  # Two unique targets
        
        # Find merged result for 192.168.1.1
        merged_result = next(r for r in merged if r.target == "192.168.1.1")
        assert merged_result.tool == "merged"
        assert len(merged_result.findings) == 2  # Combined findings
        assert merged_result.metadata["merged_tools"] == ["nmap", "shodan"]

    @pytest.mark.asyncio
    async def test_cancel_scan(self, scan_manager, test_scan_job, db_session):
        """Test cancelling a running scan."""
        # Create a mock task
        mock_task = AsyncMock()
        scan_manager._running_scans[1] = mock_task
        
        # Create execution record
        execution = ScanExecution(
            job_id=test_scan_job.id,
            status="running",
            started_at=datetime.utcnow(),
        )
        db_session.add(execution)
        db_session.commit()
        
        # Cancel the scan
        result = await scan_manager.cancel_scan(execution.id, db_session)
        
        assert result is True
        mock_task.cancel.assert_called_once()
        
        # Check database was updated
        db_session.refresh(execution)
        assert execution.status == "cancelled"
        assert execution.error_message == "Scan cancelled by user"

    def test_get_scan_status(self, scan_manager, test_scan_job, db_session):
        """Test getting scan status."""
        # Create execution record
        execution = ScanExecution(
            job_id=test_scan_job.id,
            status="completed",
            started_at=datetime.utcnow(),
            completed_at=datetime.utcnow(),
            results_count=5,
        )
        db_session.add(execution)
        db_session.commit()
        
        status = scan_manager.get_scan_status(execution.id, db_session)
        
        assert status is not None
        assert status["id"] == execution.id
        assert status["status"] == "completed"
        assert status["results_count"] == 5
        assert "duration_seconds" in status

    def test_get_scan_status_not_found(self, scan_manager, db_session):
        """Test getting status for non-existent scan."""
        status = scan_manager.get_scan_status(999, db_session)
        assert status is None

    def test_list_running_scans(self, scan_manager):
        """Test listing running scans."""
        # Add some mock running scans
        scan_manager._running_scans[1] = AsyncMock()
        scan_manager._running_scans[2] = AsyncMock()
        
        running = scan_manager.list_running_scans()
        assert set(running) == {1, 2}

    @pytest.mark.asyncio
    async def test_cleanup_stale_scans(self, scan_manager, test_scan_job, db_session):
        """Test cleaning up stale scan executions."""
        # Create stale execution (marked as running but not in tracking)
        stale_execution = ScanExecution(
            job_id=test_scan_job.id,
            status="running",
            started_at=datetime.utcnow(),
        )
        db_session.add(stale_execution)
        db_session.commit()
        
        # Add a properly tracked execution
        scan_manager._running_scans[999] = AsyncMock()
        tracked_execution = ScanExecution(
            id=999,
            job_id=test_scan_job.id,
            status="running",
            started_at=datetime.utcnow(),
        )
        db_session.add(tracked_execution)
        db_session.commit()
        
        cleaned_count = await scan_manager.cleanup_stale_scans(db_session)
        
        assert cleaned_count == 1
        
        # Check stale execution was updated
        db_session.refresh(stale_execution)
        assert stale_execution.status == "failed"
        assert "interrupted" in stale_execution.error_message
        
        # Check tracked execution was not affected
        db_session.refresh(tracked_execution)
        assert tracked_execution.status == "running"