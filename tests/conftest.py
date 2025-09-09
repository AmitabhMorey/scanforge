"""
Global pytest configuration and fixtures.
"""

import asyncio
import os
import tempfile
from typing import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from scanner.database.base import Base, get_db
from scanner.main import app
from scanner.models import User


@pytest.fixture(scope="session")
def event_loop():
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def temp_db():
    """Create a temporary database for testing."""
    # Create temporary file
    db_fd, db_path = tempfile.mkstemp(suffix='.db')
    os.close(db_fd)
    
    # Create engine and tables
    engine = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(engine)
    
    yield engine, db_path
    
    # Cleanup
    os.unlink(db_path)


@pytest.fixture
def db_session(temp_db):
    """Create a database session for testing."""
    engine, _ = temp_db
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
    """Create an admin user for testing."""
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
    db_session.refresh(user)
    return user


@pytest.fixture
def analyst_user(db_session):
    """Create an analyst user for testing."""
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
    db_session.refresh(user)
    return user


@pytest.fixture
def auth_headers_admin(admin_user):
    """Get authentication headers for admin user."""
    return {"Authorization": f"Bearer fake-admin-token"}


@pytest.fixture
def auth_headers_analyst(analyst_user):
    """Get authentication headers for analyst user."""
    return {"Authorization": f"Bearer fake-analyst-token"}


# Performance testing fixtures
@pytest.fixture
def performance_threshold():
    """Performance thresholds for testing."""
    return {
        "api_response_time": 1.0,  # seconds
        "scan_execution_time": 30.0,  # seconds
        "database_query_time": 0.1,  # seconds
    }


# Mock fixtures for external services
@pytest.fixture
def mock_nmap():
    """Mock Nmap for testing."""
    from unittest.mock import MagicMock
    return MagicMock()


@pytest.fixture
def mock_shodan():
    """Mock Shodan API for testing."""
    from unittest.mock import MagicMock
    return MagicMock()


@pytest.fixture
def mock_smtp():
    """Mock SMTP server for testing."""
    from unittest.mock import MagicMock
    return MagicMock()


# Test data fixtures
@pytest.fixture
def sample_scan_results():
    """Sample scan results for testing."""
    return [
        {
            "target": "192.168.1.1",
            "tool": "nmap",
            "findings": [
                {
                    "type": "open_port",
                    "port": 80,
                    "service": "http",
                    "severity": "medium"
                }
            ],
            "severity": "medium"
        },
        {
            "target": "192.168.1.2",
            "tool": "shodan",
            "findings": [
                {
                    "type": "vulnerability",
                    "cve": "CVE-2021-1234",
                    "severity": "high"
                }
            ],
            "severity": "high"
        }
    ]


@pytest.fixture
def sample_vulnerability_data():
    """Sample vulnerability data for testing."""
    return {
        "critical_count": 2,
        "high_count": 5,
        "medium_count": 10,
        "low_count": 15,
        "info_count": 20,
        "vulnerabilities": [
            {
                "target": "192.168.1.1",
                "severity": "critical",
                "description": "Critical vulnerability found",
                "cve": "CVE-2021-1234"
            }
        ]
    }