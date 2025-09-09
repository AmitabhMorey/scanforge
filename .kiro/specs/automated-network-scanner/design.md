# Design Document

## Overview

The Automated Network Scanner Suite is designed as a modular, extensible Python application that orchestrates multiple network scanning tools through a unified interface. The system follows a layered architecture with clear separation between scanning adapters, core business logic, data persistence, and user interface components. The design emphasizes security, scalability, and maintainability while providing a robust foundation for network security assessment operations.

## Architecture

### High-Level Architecture

```mermaid
graph TB
    subgraph "Web Layer"
        UI[Web Dashboard]
        API[REST API]
    end
    
    subgraph "Application Layer"
        AUTH[Authentication Service]
        SCHED[Scheduler Service]
        SCAN[Scan Manager]
        REPORT[Report Generator]
        NOTIFY[Notification Service]
    end
    
    subgraph "Adapter Layer"
        NMAP[Nmap Adapter]
        SHODAN[Shodan Adapter]
        PLUGIN[Plugin Interface]
    end
    
    subgraph "Data Layer"
        DB[(SQLite Database)]
        CONFIG[Configuration Store]
        LOGS[Log Files]
    end
    
    UI --> API
    API --> AUTH
    API --> SCAN
    API --> REPORT
    SCHED --> SCAN
    SCAN --> NMAP
    SCAN --> SHODAN
    SCAN --> PLUGIN
    SCAN --> DB
    NOTIFY --> CONFIG
    REPORT --> DB
    AUTH --> DB
```

### Technology Stack

- **Backend Framework**: FastAPI (chosen over Flask for better async support and automatic API documentation)
- **Database**: SQLite with SQLAlchemy ORM (easy migration path to PostgreSQL)
- **Scheduling**: APScheduler for robust job scheduling
- **Authentication**: FastAPI-Users for comprehensive auth with role-based access
- **Scanning Tools**: 
  - python-nmap library for Nmap integration
  - shodan library for Shodan API integration
- **Testing**: pytest with pytest-asyncio for async testing
- **Logging**: Python's built-in logging module with structured logging

## Components and Interfaces

### 1. Scan Adapters

#### Base Adapter Interface
```python
from abc import ABC, abstractmethod
from typing import Dict, List, Any
from dataclasses import dataclass

@dataclass
class ScanResult:
    target: str
    timestamp: datetime
    tool: str
    status: str
    findings: List[Dict[str, Any]]
    metadata: Dict[str, Any]

class ScanAdapter(ABC):
    @abstractmethod
    async def scan(self, targets: List[str], options: Dict[str, Any]) -> List[ScanResult]:
        pass
    
    @abstractmethod
    def validate_config(self, config: Dict[str, Any]) -> bool:
        pass
```

#### Nmap Adapter
- Wraps python-nmap library
- Handles subprocess execution with timeout controls
- Parses XML output to normalized format
- Supports common scan types (TCP SYN, UDP, service detection)

#### Shodan Adapter
- Integrates with Shodan API using official Python library
- Handles API key authentication and rate limiting
- Converts Shodan results to unified format
- Implements retry logic for API failures

### 2. Core Services

#### Scan Manager
- Orchestrates scan execution across multiple adapters
- Manages scan queues and concurrent execution limits
- Handles result aggregation and normalization
- Implements exclusion list filtering

#### Scheduler Service
- Uses APScheduler for job management
- Supports cron-like scheduling expressions
- Manages recurring and one-time scan jobs
- Provides job status monitoring and history

#### Authentication Service
- Implements JWT-based authentication
- Supports role-based access control (Admin, Analyst)
- Handles user registration, login, and session management
- Integrates with FastAPI security middleware

### 3. Web Interface

#### REST API Endpoints
```
POST /api/auth/login
POST /api/auth/logout
GET  /api/scans
POST /api/scans
GET  /api/scans/{scan_id}
DELETE /api/scans/{scan_id}
GET  /api/scans/{scan_id}/results
POST /api/scans/schedule
GET  /api/reports
POST /api/reports/export
GET  /api/config
PUT  /api/config
```

#### Web Dashboard
- Single-page application using modern JavaScript framework
- Real-time scan status updates via WebSocket
- Interactive result visualization with charts and tables
- Responsive design for mobile and desktop access

## Data Models

### Database Schema

```python
from sqlalchemy import Column, Integer, String, DateTime, Text, Boolean, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship

Base = declarative_base()

class User(Base):
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True)
    username = Column(String(50), unique=True, nullable=False)
    email = Column(String(100), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default='analyst')
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class ScanJob(Base):
    __tablename__ = 'scan_jobs'
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    targets = Column(Text, nullable=False)  # JSON array
    scan_type = Column(String(50), nullable=False)
    tools = Column(Text, nullable=False)  # JSON array
    schedule = Column(String(100))  # Cron expression
    exclusions = Column(Text)  # JSON array
    created_by = Column(Integer, ForeignKey('users.id'))
    created_at = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)

class ScanExecution(Base):
    __tablename__ = 'scan_executions'
    id = Column(Integer, primary_key=True)
    job_id = Column(Integer, ForeignKey('scan_jobs.id'))
    status = Column(String(20), nullable=False)  # pending, running, completed, failed
    started_at = Column(DateTime)
    completed_at = Column(DateTime)
    error_message = Column(Text)
    results_count = Column(Integer, default=0)

class ScanResult(Base):
    __tablename__ = 'scan_results'
    id = Column(Integer, primary_key=True)
    execution_id = Column(Integer, ForeignKey('scan_executions.id'))
    target = Column(String(100), nullable=False)
    tool = Column(String(50), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)
    findings = Column(Text)  # JSON data
    severity = Column(String(20))
    metadata = Column(Text)  # JSON data
```

### Configuration Model
```python
@dataclass
class SystemConfig:
    nmap_path: str = "/usr/bin/nmap"
    shodan_api_key: str = ""
    max_concurrent_scans: int = 3
    scan_timeout: int = 3600
    email_smtp_server: str = ""
    email_smtp_port: int = 587
    email_username: str = ""
    email_password: str = ""
    notification_recipients: List[str] = field(default_factory=list)
    log_level: str = "INFO"
    database_url: str = "sqlite:///scanner.db"
```

## Error Handling

### Exception Hierarchy
```python
class ScannerException(Exception):
    """Base exception for scanner system"""
    pass

class ScanAdapterException(ScannerException):
    """Exceptions from scan adapters"""
    pass

class ConfigurationException(ScannerException):
    """Configuration-related exceptions"""
    pass

class AuthenticationException(ScannerException):
    """Authentication and authorization exceptions"""
    pass
```

### Error Handling Strategy
- All exceptions are logged with full context and stack traces
- API endpoints return structured error responses with appropriate HTTP status codes
- Scan failures are recorded in the database with error details
- Critical errors trigger administrator notifications
- Graceful degradation when individual scan tools fail

## Testing Strategy

### Unit Testing
- Test coverage target: 90%+ for core business logic
- Mock external dependencies (Nmap, Shodan API)
- Test all scan adapters with various input scenarios
- Validate data model constraints and relationships

### Integration Testing
- End-to-end API testing with test database
- Database migration testing
- Authentication flow testing
- Scheduler integration testing

### Security Testing
- Input validation and sanitization testing
- Authentication and authorization testing
- SQL injection prevention testing
- XSS and CSRF protection testing

### Performance Testing
- Concurrent scan execution testing
- Database query performance testing
- Memory usage monitoring during large scans
- API response time benchmarking

## Security Considerations

### Authentication & Authorization
- JWT tokens with configurable expiration
- Password hashing using bcrypt
- Role-based access control with principle of least privilege
- Session management with secure cookie settings

### Data Protection
- Sensitive configuration data encrypted at rest
- API keys stored in environment variables or secure vault
- Database connection strings protected
- Audit logging for all administrative actions

### Network Security
- HTTPS enforcement for all web traffic
- Input validation and sanitization for all user inputs
- Rate limiting on API endpoints
- CORS configuration for web dashboard

### Scan Security
- Target validation to prevent scanning unauthorized networks
- Exclusion list enforcement at multiple layers
- Scan result sanitization before storage
- Privilege separation for scan execution

## Deployment Architecture

### Development Environment
- Docker Compose setup with all dependencies
- Hot-reload for development
- Separate test database
- Mock services for external APIs

### Production Environment
- Containerized deployment with Docker
- Environment-based configuration
- Reverse proxy (nginx) for HTTPS termination
- Log aggregation and monitoring
- Database backup and recovery procedures

## Monitoring and Observability

### Logging
- Structured logging with JSON format
- Log levels: DEBUG, INFO, WARNING, ERROR, CRITICAL
- Separate log files for different components
- Log rotation and retention policies

### Metrics
- Scan execution metrics (success rate, duration)
- API performance metrics
- System resource utilization
- User activity metrics

### Alerting
- Failed scan notifications
- System error alerts
- Performance threshold alerts
- Security event notifications