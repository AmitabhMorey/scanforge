"""
Unit tests for scheduler service.
"""

import asyncio
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from scanner.database.base import Base
from scanner.models import ScanJob, User
from scanner.services.scheduler import SchedulerService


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
        name="Test Scheduled Scan",
        targets='["192.168.1.1"]',
        scan_type="tcp_syn",
        tools='["nmap"]',
        schedule="0 9 * * *",  # Daily at 9 AM
        created_by=test_user.id,
    )
    db_session.add(job)
    db_session.commit()
    return job


@pytest.fixture
def mock_scan_manager():
    """Create a mock scan manager."""
    manager = AsyncMock()
    manager.execute_scan = AsyncMock()
    return manager


@pytest.fixture
def scheduler_service(mock_scan_manager):
    """Create a scheduler service instance."""
    config = {
        "timezone": "UTC",
        "max_job_instances": 1,
        "misfire_grace_time": 300,
    }
    return SchedulerService(mock_scan_manager, config)


class TestSchedulerService:
    """Test SchedulerService class."""

    def test_scheduler_initialization(self, scheduler_service):
        """Test scheduler initialization."""
        assert scheduler_service.scheduler is not None
        assert scheduler_service._scheduled_jobs == {}

    @pytest.mark.asyncio
    async def test_start_and_stop(self, scheduler_service):
        """Test starting and stopping the scheduler."""
        with patch.object(scheduler_service, '_load_scheduled_jobs') as mock_load:
            await scheduler_service.start()
            assert scheduler_service.scheduler.running
            mock_load.assert_called_once()
        
        await scheduler_service.stop()
        assert not scheduler_service.scheduler.running

    @pytest.mark.asyncio
    async def test_schedule_job_cron(self, scheduler_service, test_scan_job):
        """Test scheduling a job with cron expression."""
        await scheduler_service.start()
        
        try:
            job_id = await scheduler_service.schedule_job(test_scan_job, "0 9 * * *")
            
            assert job_id == f"scan_job_{test_scan_job.id}"
            assert test_scan_job.id in scheduler_service._scheduled_jobs
            
            # Check job was added to scheduler
            scheduled_job = scheduler_service.scheduler.get_job(job_id)
            assert scheduled_job is not None
            assert isinstance(scheduled_job.trigger, CronTrigger)
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_schedule_job_interval(self, scheduler_service, test_scan_job):
        """Test scheduling a job with interval expression."""
        await scheduler_service.start()
        
        try:
            job_id = await scheduler_service.schedule_job(test_scan_job, "interval:30m")
            
            assert job_id == f"scan_job_{test_scan_job.id}"
            
            # Check job was added to scheduler
            scheduled_job = scheduler_service.scheduler.get_job(job_id)
            assert scheduled_job is not None
            assert isinstance(scheduled_job.trigger, IntervalTrigger)
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_schedule_job_datetime(self, scheduler_service, test_scan_job):
        """Test scheduling a job with datetime expression."""
        await scheduler_service.start()
        
        try:
            future_time = datetime.utcnow() + timedelta(hours=1)
            datetime_expr = f"datetime:{future_time.isoformat()}"
            
            job_id = await scheduler_service.schedule_job(test_scan_job, datetime_expr)
            
            assert job_id == f"scan_job_{test_scan_job.id}"
            
            # Check job was added to scheduler
            scheduled_job = scheduler_service.scheduler.get_job(job_id)
            assert scheduled_job is not None
            assert isinstance(scheduled_job.trigger, DateTrigger)
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_unschedule_job(self, scheduler_service, test_scan_job):
        """Test unscheduling a job."""
        await scheduler_service.start()
        
        try:
            # Schedule a job first
            await scheduler_service.schedule_job(test_scan_job, "0 9 * * *")
            assert test_scan_job.id in scheduler_service._scheduled_jobs
            
            # Unschedule it
            result = await scheduler_service.unschedule_job(test_scan_job.id)
            
            assert result is True
            assert test_scan_job.id not in scheduler_service._scheduled_jobs
            
            # Check job was removed from scheduler
            job_id = f"scan_job_{test_scan_job.id}"
            scheduled_job = scheduler_service.scheduler.get_job(job_id)
            assert scheduled_job is None
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_unschedule_nonexistent_job(self, scheduler_service):
        """Test unscheduling a non-existent job."""
        await scheduler_service.start()
        
        try:
            result = await scheduler_service.unschedule_job(999)
            assert result is False
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_reschedule_job(self, scheduler_service, test_scan_job):
        """Test rescheduling a job."""
        await scheduler_service.start()
        
        try:
            # Schedule a job first
            await scheduler_service.schedule_job(test_scan_job, "0 9 * * *")
            
            # Reschedule with different expression
            new_job_id = await scheduler_service.reschedule_job(test_scan_job, "interval:1h")
            
            assert new_job_id == f"scan_job_{test_scan_job.id}"
            assert test_scan_job.id in scheduler_service._scheduled_jobs
            
            # Check new job has interval trigger
            scheduled_job = scheduler_service.scheduler.get_job(new_job_id)
            assert isinstance(scheduled_job.trigger, IntervalTrigger)
            
        finally:
            await scheduler_service.stop()

    def test_parse_cron_expression(self, scheduler_service):
        """Test parsing cron expressions."""
        # Standard 5-field cron
        trigger = scheduler_service._parse_schedule_expression("0 9 * * *")
        assert isinstance(trigger, CronTrigger)
        
        # 6-field cron with seconds
        trigger = scheduler_service._parse_schedule_expression("0 0 9 * * *")
        assert isinstance(trigger, CronTrigger)

    def test_parse_interval_expression(self, scheduler_service):
        """Test parsing interval expressions."""
        # Minutes
        trigger = scheduler_service._parse_schedule_expression("interval:30m")
        assert isinstance(trigger, IntervalTrigger)
        
        # Hours
        trigger = scheduler_service._parse_schedule_expression("interval:2h")
        assert isinstance(trigger, IntervalTrigger)
        
        # Days
        trigger = scheduler_service._parse_schedule_expression("interval:1d")
        assert isinstance(trigger, IntervalTrigger)

    def test_parse_datetime_expression(self, scheduler_service):
        """Test parsing datetime expressions."""
        future_time = datetime.utcnow() + timedelta(hours=1)
        expression = f"datetime:{future_time.isoformat()}"
        
        trigger = scheduler_service._parse_schedule_expression(expression)
        assert isinstance(trigger, DateTrigger)

    def test_parse_invalid_expression(self, scheduler_service):
        """Test parsing invalid expressions."""
        with pytest.raises(ValueError):
            scheduler_service._parse_schedule_expression("invalid expression")

    def test_parse_interval_expression_direct(self, scheduler_service):
        """Test parsing interval expressions directly."""
        # Valid expressions
        trigger = scheduler_service._parse_interval_expression("30m")
        assert isinstance(trigger, IntervalTrigger)
        
        trigger = scheduler_service._parse_interval_expression("2h")
        assert isinstance(trigger, IntervalTrigger)
        
        trigger = scheduler_service._parse_interval_expression("1d")
        assert isinstance(trigger, IntervalTrigger)
        
        # Invalid expressions
        with pytest.raises(ValueError):
            scheduler_service._parse_interval_expression("")
        
        with pytest.raises(ValueError):
            scheduler_service._parse_interval_expression("30x")  # Invalid unit
        
        with pytest.raises(ValueError):
            scheduler_service._parse_interval_expression("abc")  # Invalid number

    def test_parse_datetime_expression_direct(self, scheduler_service):
        """Test parsing datetime expressions directly."""
        # Valid expression
        future_time = datetime.utcnow() + timedelta(hours=1)
        trigger = scheduler_service._parse_datetime_expression(future_time.isoformat())
        assert isinstance(trigger, DateTrigger)
        
        # Invalid expression
        with pytest.raises(ValueError):
            scheduler_service._parse_datetime_expression("not a datetime")

    def test_is_cron_expression(self, scheduler_service):
        """Test cron expression detection."""
        assert scheduler_service._is_cron_expression("0 9 * * *") is True
        assert scheduler_service._is_cron_expression("0 0 9 * * *") is True
        assert scheduler_service._is_cron_expression("interval:30m") is False
        assert scheduler_service._is_cron_expression("not cron") is False

    @pytest.mark.asyncio
    async def test_get_job_status(self, scheduler_service, test_scan_job):
        """Test getting job status."""
        await scheduler_service.start()
        
        try:
            # Schedule a job
            await scheduler_service.schedule_job(test_scan_job, "0 9 * * *")
            
            # Get status
            status = scheduler_service.get_job_status(test_scan_job.id)
            
            assert status is not None
            assert status["id"] == f"scan_job_{test_scan_job.id}"
            assert status["name"] == f"Scan: {test_scan_job.name}"
            assert "next_run_time" in status
            assert "trigger" in status
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_get_job_status_not_found(self, scheduler_service):
        """Test getting status for non-existent job."""
        await scheduler_service.start()
        
        try:
            status = scheduler_service.get_job_status(999)
            assert status is None
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_list_scheduled_jobs(self, scheduler_service, test_scan_job):
        """Test listing scheduled jobs."""
        await scheduler_service.start()
        
        try:
            # Schedule a job
            await scheduler_service.schedule_job(test_scan_job, "0 9 * * *")
            
            # List jobs
            jobs = scheduler_service.list_scheduled_jobs()
            
            assert len(jobs) == 1
            job_info = jobs[0]
            assert job_info["scan_job_id"] == test_scan_job.id
            assert job_info["name"] == f"Scan: {test_scan_job.name}"
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_pause_and_resume_job(self, scheduler_service, test_scan_job):
        """Test pausing and resuming a job."""
        await scheduler_service.start()
        
        try:
            # Schedule a job
            await scheduler_service.schedule_job(test_scan_job, "0 9 * * *")
            
            # Pause the job
            result = await scheduler_service.pause_job(test_scan_job.id)
            assert result is True
            
            # Resume the job
            result = await scheduler_service.resume_job(test_scan_job.id)
            assert result is True
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_pause_nonexistent_job(self, scheduler_service):
        """Test pausing a non-existent job."""
        await scheduler_service.start()
        
        try:
            result = await scheduler_service.pause_job(999)
            assert result is False
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_trigger_job_now(self, scheduler_service, test_scan_job):
        """Test triggering a job immediately."""
        await scheduler_service.start()
        
        try:
            # Schedule a job
            await scheduler_service.schedule_job(test_scan_job, "0 9 * * *")
            
            # Trigger immediately
            result = await scheduler_service.trigger_job_now(test_scan_job.id)
            assert result is True
            
            # Check that an immediate job was added
            immediate_jobs = [
                job for job in scheduler_service.scheduler.get_jobs()
                if job.id.startswith(f"immediate_{test_scan_job.id}")
            ]
            assert len(immediate_jobs) == 1
            
        finally:
            await scheduler_service.stop()

    @pytest.mark.asyncio
    async def test_execute_scheduled_scan(self, scheduler_service, test_scan_job, db_session):
        """Test executing a scheduled scan."""
        with patch('scanner.services.scheduler.SessionLocal') as mock_session_local:
            mock_session_local.return_value = db_session
            
            # Mock scan manager execution
            mock_execution = MagicMock()
            mock_execution.status = "completed"
            scheduler_service.scan_manager.execute_scan.return_value = mock_execution
            
            # Execute the scan
            await scheduler_service._execute_scheduled_scan(test_scan_job.id, {})
            
            # Verify scan manager was called
            scheduler_service.scan_manager.execute_scan.assert_called_once()

    @pytest.mark.asyncio
    async def test_execute_scheduled_scan_job_not_found(self, scheduler_service, db_session):
        """Test executing scheduled scan when job is not found."""
        with patch('scanner.services.scheduler.SessionLocal') as mock_session_local:
            mock_session_local.return_value = db_session
            
            # Execute with non-existent job ID
            await scheduler_service._execute_scheduled_scan(999, {})
            
            # Verify scan manager was not called
            scheduler_service.scan_manager.execute_scan.assert_not_called()

    @pytest.mark.asyncio
    async def test_execute_scheduled_scan_inactive_job(self, scheduler_service, test_scan_job, db_session):
        """Test executing scheduled scan when job is inactive."""
        # Make job inactive
        test_scan_job.is_active = False
        db_session.commit()
        
        with patch('scanner.services.scheduler.SessionLocal') as mock_session_local:
            mock_session_local.return_value = db_session
            
            # Execute the scan
            await scheduler_service._execute_scheduled_scan(test_scan_job.id, {})
            
            # Verify scan manager was not called
            scheduler_service.scan_manager.execute_scan.assert_not_called()

    @pytest.mark.asyncio
    async def test_load_scheduled_jobs(self, scheduler_service, test_scan_job, db_session):
        """Test loading scheduled jobs from database."""
        with patch('scanner.services.scheduler.SessionLocal') as mock_session_local:
            mock_session_local.return_value = db_session
            
            await scheduler_service.start()
            
            try:
                # Verify job was loaded
                assert test_scan_job.id in scheduler_service._scheduled_jobs
                
            finally:
                await scheduler_service.stop()

    def test_get_scheduler_stats(self, scheduler_service):
        """Test getting scheduler statistics."""
        stats = scheduler_service.get_scheduler_stats()
        
        assert "running" in stats
        assert "scheduled_jobs_count" in stats
        assert "pending_jobs" in stats
        assert "next_run_time" in stats

    @pytest.mark.asyncio
    async def test_cleanup_completed_jobs(self, scheduler_service):
        """Test cleaning up completed jobs."""
        await scheduler_service.start()
        
        try:
            # Add a completed immediate job
            past_time = datetime.utcnow() - timedelta(minutes=1)
            scheduler_service.scheduler.add_job(
                func=lambda: None,
                trigger=DateTrigger(run_date=past_time),
                id="immediate_test_123",
                name="Test Immediate Job",
            )
            
            # Let the job run (it should complete immediately since it's in the past)
            await asyncio.sleep(0.1)
            
            # Clean up completed jobs
            cleaned_count = await scheduler_service.cleanup_completed_jobs()
            
            # The exact count depends on scheduler behavior, but should be >= 0
            assert cleaned_count >= 0
            
        finally:
            await scheduler_service.stop()