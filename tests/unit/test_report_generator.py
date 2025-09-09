"""
Unit tests for report generator service.
"""

import json
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from scanner.database.base import Base
from scanner.models import ScanExecution, ScanJob, ScanResult, User
from scanner.services.report_generator import ReportGenerator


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
def test_data(db_session, test_user):
    """Create test scan data."""
    # Create scan job
    job = ScanJob(
        name="Test Scan",
        targets='["192.168.1.1", "192.168.1.2"]',
        scan_type="tcp_syn",
        tools='["nmap"]',
        created_by=test_user.id,
    )
    db_session.add(job)
    db_session.commit()
    
    # Create scan executions
    execution1 = ScanExecution(
        job_id=job.id,
        status="completed",
        started_at=datetime.utcnow() - timedelta(days=1),
        completed_at=datetime.utcnow() - timedelta(days=1, hours=-1),
        results_count=2,
    )
    
    execution2 = ScanExecution(
        job_id=job.id,
        status="failed",
        started_at=datetime.utcnow() - timedelta(days=2),
        completed_at=datetime.utcnow() - timedelta(days=2, hours=-1),
        error_message="Test error",
        results_count=0,
    )
    
    db_session.add_all([execution1, execution2])
    db_session.commit()
    
    # Create scan results
    result1 = ScanResult(
        execution_id=execution1.id,
        target="192.168.1.1",
        tool="nmap",
        timestamp=datetime.utcnow() - timedelta(days=1),
        findings=json.dumps([
            {"type": "open_port", "port": 80, "service": "http", "severity": "medium"},
            {"type": "vulnerability", "cve": "CVE-2021-1234", "severity": "high"}
        ]),
        severity="high",
        metadata=json.dumps({"scan_duration": 30}),
    )
    
    result2 = ScanResult(
        execution_id=execution1.id,
        target="192.168.1.2",
        tool="nmap",
        timestamp=datetime.utcnow() - timedelta(days=1),
        findings=json.dumps([
            {"type": "open_port", "port": 22, "service": "ssh", "severity": "low"}
        ]),
        severity="low",
        metadata=json.dumps({"scan_duration": 25}),
    )
    
    db_session.add_all([result1, result2])
    db_session.commit()
    
    return {
        "user": test_user,
        "job": job,
        "executions": [execution1, execution2],
        "results": [result1, result2],
    }


@pytest.fixture
def report_generator():
    """Create a report generator instance."""
    return ReportGenerator()


class TestReportGenerator:
    """Test ReportGenerator class."""

    def test_generate_summary_report(self, report_generator, db_session, test_data):
        """Test generating summary report."""
        report = report_generator.generate_summary_report(db_session)
        
        assert "summary" in report
        assert "severity_distribution" in report
        assert "tool_usage" in report
        assert "generated_at" in report
        
        summary = report["summary"]
        assert summary["total_executions"] == 2
        assert summary["completed_executions"] == 1
        assert summary["failed_executions"] == 1
        assert summary["success_rate"] == 50.0
        assert summary["total_results"] == 2

    def test_generate_summary_report_with_user_filter(self, report_generator, db_session, test_data):
        """Test generating summary report with user filter."""
        report = report_generator.generate_summary_report(
            db_session, 
            user_id=test_data["user"].id
        )
        
        assert report["summary"]["total_executions"] == 2
        assert report["filters"]["user_id"] == test_data["user"].id

    def test_generate_summary_report_with_date_filter(self, report_generator, db_session, test_data):
        """Test generating summary report with date filter."""
        start_date = datetime.utcnow() - timedelta(days=1, hours=12)
        
        report = report_generator.generate_summary_report(
            db_session,
            start_date=start_date
        )
        
        # Should only include execution1 (more recent)
        assert report["summary"]["total_executions"] == 1
        assert report["filters"]["start_date"] is not None

    def test_generate_vulnerability_report(self, report_generator, db_session, test_data):
        """Test generating vulnerability report."""
        report = report_generator.generate_vulnerability_report(db_session)
        
        assert "vulnerabilities" in report
        assert "target_summary" in report
        assert "total_vulnerabilities" in report
        assert "unique_targets" in report
        
        # Should find vulnerabilities from findings
        assert report["total_vulnerabilities"] > 0
        assert report["unique_targets"] == 2

    def test_generate_vulnerability_report_with_severity_filter(self, report_generator, db_session, test_data):
        """Test generating vulnerability report with severity filter."""
        report = report_generator.generate_vulnerability_report(
            db_session,
            severity_filter=["high"]
        )
        
        # Should only include high severity results
        high_severity_vulns = [
            v for v in report["vulnerabilities"] 
            if v["severity"] == "high"
        ]
        assert len(high_severity_vulns) > 0

    def test_generate_trend_report(self, report_generator, db_session, test_data):
        """Test generating trend report."""
        report = report_generator.generate_trend_report(db_session, days=7)
        
        assert "execution_trend" in report
        assert "status_trend" in report
        assert "period" in report
        
        period = report["period"]
        assert period["days"] == 7
        assert "start_date" in period
        assert "end_date" in period

    def test_export_to_csv(self, report_generator, db_session, test_data):
        """Test exporting to CSV format."""
        csv_data = report_generator.export_to_csv(db_session)
        
        assert isinstance(csv_data, str)
        assert "Target,Tool,Timestamp" in csv_data
        assert "192.168.1.1" in csv_data
        assert "nmap" in csv_data

    def test_export_to_csv_without_findings(self, report_generator, db_session, test_data):
        """Test exporting to CSV without findings."""
        csv_data = report_generator.export_to_csv(db_session, include_findings=False)
        
        assert isinstance(csv_data, str)
        assert "Findings" not in csv_data.split('\n')[0]  # Header line

    def test_export_to_json(self, report_generator, db_session, test_data):
        """Test exporting to JSON format."""
        json_data = report_generator.export_to_json(db_session)
        
        assert isinstance(json_data, str)
        
        # Parse JSON to verify structure
        data = json.loads(json_data)
        assert "export_info" in data
        assert "results" in data
        assert data["export_info"]["total_results"] == 2
        assert len(data["results"]) == 2

    def test_export_to_excel(self, report_generator, db_session, test_data):
        """Test exporting to Excel format."""
        excel_data = report_generator.export_to_excel(db_session)
        
        assert isinstance(excel_data, bytes)
        assert len(excel_data) > 0

    def test_export_with_date_filter(self, report_generator, db_session, test_data):
        """Test export with date filter."""
        start_date = datetime.utcnow() - timedelta(days=1, hours=12)
        
        csv_data = report_generator.export_to_csv(
            db_session,
            start_date=start_date
        )
        
        # Should have fewer results due to date filter
        lines = csv_data.strip().split('\n')
        assert len(lines) <= 3  # Header + filtered results

    def test_empty_database(self, report_generator, db_session):
        """Test report generation with empty database."""
        report = report_generator.generate_summary_report(db_session)
        
        assert report["summary"]["total_executions"] == 0
        assert report["summary"]["success_rate"] == 0
        assert report["summary"]["total_results"] == 0

    def test_severity_distribution(self, report_generator, db_session, test_data):
        """Test severity distribution in summary report."""
        report = report_generator.generate_summary_report(db_session)
        
        severity_dist = report["severity_distribution"]
        assert "high" in severity_dist
        assert "low" in severity_dist
        assert severity_dist["high"] >= 1
        assert severity_dist["low"] >= 1

    def test_tool_usage_statistics(self, report_generator, db_session, test_data):
        """Test tool usage statistics in summary report."""
        report = report_generator.generate_summary_report(db_session)
        
        tool_usage = report["tool_usage"]
        assert "nmap" in tool_usage
        assert tool_usage["nmap"] >= 2  # Two results from nmap

    def test_vulnerability_sorting(self, report_generator, db_session, test_data):
        """Test that vulnerabilities are sorted by severity and timestamp."""
        report = report_generator.generate_vulnerability_report(db_session)
        
        vulnerabilities = report["vulnerabilities"]
        if len(vulnerabilities) > 1:
            # Check that high severity comes before low severity
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            for i in range(len(vulnerabilities) - 1):
                current_severity = vulnerabilities[i]["severity"]
                next_severity = vulnerabilities[i + 1]["severity"]
                
                current_order = severity_order.get(current_severity, 5)
                next_order = severity_order.get(next_severity, 5)
                
                assert current_order <= next_order

    def test_target_summary_in_vulnerability_report(self, report_generator, db_session, test_data):
        """Test target summary in vulnerability report."""
        report = report_generator.generate_vulnerability_report(db_session)
        
        target_summary = report["target_summary"]
        assert "192.168.1.1" in target_summary
        assert "192.168.1.2" in target_summary
        
        target1_summary = target_summary["192.168.1.1"]
        assert "total_findings" in target1_summary
        assert "severity_counts" in target1_summary
        assert target1_summary["total_findings"] > 0