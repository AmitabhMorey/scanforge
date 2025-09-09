"""
Unit tests for database models.
"""

import json
from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from scanner.database.base import Base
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


class TestUser:
    """Test User model."""

    def test_user_creation(self, db_session):
        """Test user creation."""
        user = User(
            username="testuser",
            email="test@example.com",
            hashed_password="hashed_password",
            role="admin",
        )
        db_session.add(user)
        db_session.commit()

        assert user.id is not None
        assert user.username == "testuser"
        assert user.email == "test@example.com"
        assert user.role == "admin"
        assert user.is_active is True
        assert user.created_at is not None

    def test_user_roles(self, db_session):
        """Test user role properties."""
        admin_user = User(username="admin", email="admin@test.com", role="admin")
        analyst_user = User(username="analyst", email="analyst@test.com", role="analyst")

        assert admin_user.is_admin is True
        assert admin_user.is_analyst is False
        assert analyst_user.is_admin is False
        assert analyst_user.is_analyst is True


class TestScanJob:
    """Test ScanJob model."""

    def test_scan_job_creation(self, db_session, test_user):
        """Test scan job creation."""
        job = ScanJob(
            name="Test Scan",
            targets='["192.168.1.1", "192.168.1.2"]',
            scan_type="network",
            tools='["nmap", "shodan"]',
            created_by=test_user.id,
        )
        db_session.add(job)
        db_session.commit()

        assert job.id is not None
        assert job.name == "Test Scan"
        assert job.scan_type == "network"
        assert job.created_by == test_user.id
        assert job.is_active is True

    def test_targets_list_property(self, db_session, test_user):
        """Test targets list property."""
        job = ScanJob(
            name="Test Scan",
            targets='["192.168.1.1", "192.168.1.2"]',
            scan_type="network",
            tools='["nmap"]',
            created_by=test_user.id,
        )

        assert job.targets_list == ["192.168.1.1", "192.168.1.2"]

        job.targets_list = ["10.0.0.1", "10.0.0.2"]
        assert job.targets == '["10.0.0.1", "10.0.0.2"]'

    def test_tools_list_property(self, db_session, test_user):
        """Test tools list property."""
        job = ScanJob(
            name="Test Scan",
            targets='["192.168.1.1"]',
            scan_type="network",
            tools='["nmap", "shodan"]',
            created_by=test_user.id,
        )

        assert job.tools_list == ["nmap", "shodan"]

        job.tools_list = ["nmap"]
        assert job.tools == '["nmap"]'


class TestScanExecution:
    """Test ScanExecution model."""

    def test_scan_execution_creation(self, db_session, test_user):
        """Test scan execution creation."""
        job = ScanJob(
            name="Test Scan",
            targets='["192.168.1.1"]',
            scan_type="network",
            tools='["nmap"]',
            created_by=test_user.id,
        )
        db_session.add(job)
        db_session.commit()

        execution = ScanExecution(
            job_id=job.id,
            status="pending",
        )
        db_session.add(execution)
        db_session.commit()

        assert execution.id is not None
        assert execution.job_id == job.id
        assert execution.status == "pending"
        assert execution.is_running is False
        assert execution.is_completed is False

    def test_execution_duration(self, db_session, test_user):
        """Test execution duration calculation."""
        job = ScanJob(
            name="Test Scan",
            targets='["192.168.1.1"]',
            scan_type="network",
            tools='["nmap"]',
            created_by=test_user.id,
        )
        db_session.add(job)
        db_session.commit()

        start_time = datetime(2023, 1, 1, 10, 0, 0)
        end_time = datetime(2023, 1, 1, 10, 5, 30)

        execution = ScanExecution(
            job_id=job.id,
            status="completed",
            started_at=start_time,
            completed_at=end_time,
        )

        assert execution.duration == 330.0  # 5 minutes 30 seconds


class TestScanResult:
    """Test ScanResult model."""

    def test_scan_result_creation(self, db_session, test_user):
        """Test scan result creation."""
        job = ScanJob(
            name="Test Scan",
            targets='["192.168.1.1"]',
            scan_type="network",
            tools='["nmap"]',
            created_by=test_user.id,
        )
        db_session.add(job)
        db_session.commit()

        execution = ScanExecution(job_id=job.id, status="running")
        db_session.add(execution)
        db_session.commit()

        result = ScanResult(
            execution_id=execution.id,
            target="192.168.1.1",
            tool="nmap",
            findings='[{"port": 80, "service": "http"}]',
            severity="medium",
        )
        db_session.add(result)
        db_session.commit()

        assert result.id is not None
        assert result.target == "192.168.1.1"
        assert result.tool == "nmap"
        assert result.severity == "medium"

    def test_findings_list_property(self, db_session, test_user):
        """Test findings list property."""
        job = ScanJob(
            name="Test Scan",
            targets='["192.168.1.1"]',
            scan_type="network",
            tools='["nmap"]',
            created_by=test_user.id,
        )
        db_session.add(job)
        db_session.commit()

        execution = ScanExecution(job_id=job.id, status="running")
        db_session.add(execution)
        db_session.commit()

        findings_data = [{"port": 80, "service": "http"}, {"port": 443, "service": "https"}]
        result = ScanResult(
            execution_id=execution.id,
            target="192.168.1.1",
            tool="nmap",
            findings=json.dumps(findings_data),
        )

        assert result.findings_list == findings_data

        new_findings = [{"port": 22, "service": "ssh"}]
        result.findings_list = new_findings
        assert result.findings == json.dumps(new_findings)