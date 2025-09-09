"""
Scan-related models for jobs, executions, and results.
"""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from scanner.database.base import Base


class ScanJob(Base):
    """Scan job configuration model."""

    __tablename__ = "scan_jobs"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    description = Column(Text)
    targets = Column(Text, nullable=False)  # JSON array of targets
    scan_type = Column(String(50), nullable=False)
    tools = Column(Text, nullable=False)  # JSON array of tool names
    schedule = Column(String(100))  # Cron expression for scheduled scans
    exclusions = Column(Text)  # JSON array of excluded targets
    options = Column(Text)  # JSON object for scan options
    created_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    is_active = Column(Boolean, default=True)

    # Relationships
    created_by_user = relationship("User", back_populates="scan_jobs")
    executions = relationship("ScanExecution", back_populates="job")

    def __repr__(self) -> str:
        return f"<ScanJob(id={self.id}, name='{self.name}', type='{self.scan_type}')>"

    @property
    def targets_list(self) -> List[str]:
        """Get targets as a list."""
        try:
            return json.loads(self.targets) if self.targets else []
        except json.JSONDecodeError:
            return []

    @targets_list.setter
    def targets_list(self, value: List[str]) -> None:
        """Set targets from a list."""
        self.targets = json.dumps(value)

    @property
    def tools_list(self) -> List[str]:
        """Get tools as a list."""
        try:
            return json.loads(self.tools) if self.tools else []
        except json.JSONDecodeError:
            return []

    @tools_list.setter
    def tools_list(self, value: List[str]) -> None:
        """Set tools from a list."""
        self.tools = json.dumps(value)

    @property
    def exclusions_list(self) -> List[str]:
        """Get exclusions as a list."""
        try:
            return json.loads(self.exclusions) if self.exclusions else []
        except json.JSONDecodeError:
            return []

    @exclusions_list.setter
    def exclusions_list(self, value: List[str]) -> None:
        """Set exclusions from a list."""
        self.exclusions = json.dumps(value)

    @property
    def options_dict(self) -> Dict[str, Any]:
        """Get options as a dictionary."""
        try:
            return json.loads(self.options) if self.options else {}
        except json.JSONDecodeError:
            return {}

    @options_dict.setter
    def options_dict(self, value: Dict[str, Any]) -> None:
        """Set options from a dictionary."""
        self.options = json.dumps(value)


class ScanExecution(Base):
    """Scan execution instance model."""

    __tablename__ = "scan_executions"

    id = Column(Integer, primary_key=True, index=True)
    job_id = Column(Integer, ForeignKey("scan_jobs.id"), nullable=False)
    status = Column(String(20), nullable=False, default="pending")
    started_at = Column(DateTime)
    completed_at = Column(DateTime)
    error_message = Column(Text)
    results_count = Column(Integer, default=0)
    metadata = Column(Text)  # JSON object for execution metadata

    # Relationships
    job = relationship("ScanJob", back_populates="executions")
    results = relationship("ScanResult", back_populates="execution")

    def __repr__(self) -> str:
        return f"<ScanExecution(id={self.id}, job_id={self.job_id}, status='{self.status}')>"

    @property
    def duration(self) -> Optional[float]:
        """Get execution duration in seconds."""
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None

    @property
    def is_running(self) -> bool:
        """Check if execution is currently running."""
        return self.status == "running"

    @property
    def is_completed(self) -> bool:
        """Check if execution is completed."""
        return self.status in ["completed", "failed"]

    @property
    def metadata_dict(self) -> Dict[str, Any]:
        """Get metadata as a dictionary."""
        try:
            return json.loads(self.metadata) if self.metadata else {}
        except json.JSONDecodeError:
            return {}

    @metadata_dict.setter
    def metadata_dict(self, value: Dict[str, Any]) -> None:
        """Set metadata from a dictionary."""
        self.metadata = json.dumps(value)


class ScanResult(Base):
    """Individual scan result model."""

    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    execution_id = Column(Integer, ForeignKey("scan_executions.id"), nullable=False)
    target = Column(String(100), nullable=False, index=True)
    tool = Column(String(50), nullable=False, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    findings = Column(Text)  # JSON array of findings
    severity = Column(String(20), index=True)
    metadata = Column(Text)  # JSON object for result metadata

    # Relationships
    execution = relationship("ScanExecution", back_populates="results")

    def __repr__(self) -> str:
        return f"<ScanResult(id={self.id}, target='{self.target}', tool='{self.tool}')>"

    @property
    def findings_list(self) -> List[Dict[str, Any]]:
        """Get findings as a list of dictionaries."""
        try:
            return json.loads(self.findings) if self.findings else []
        except json.JSONDecodeError:
            return []

    @findings_list.setter
    def findings_list(self, value: List[Dict[str, Any]]) -> None:
        """Set findings from a list of dictionaries."""
        self.findings = json.dumps(value)

    @property
    def metadata_dict(self) -> Dict[str, Any]:
        """Get metadata as a dictionary."""
        try:
            return json.loads(self.metadata) if self.metadata else {}
        except json.JSONDecodeError:
            return {}

    @metadata_dict.setter
    def metadata_dict(self, value: Dict[str, Any]) -> None:
        """Set metadata from a dictionary."""
        self.metadata = json.dumps(value)