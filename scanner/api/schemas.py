"""
API schemas for request/response models.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, validator

from scanner.utils.validation import InputValidator, SecureBaseModel


class ScanJobCreate(SecureBaseModel):
    """Schema for creating a scan job."""
    
    name: str = Field(..., min_length=1, max_length=100, description="Scan job name")
    description: Optional[str] = Field(None, max_length=500, description="Job description")
    targets: List[str] = Field(..., min_items=1, max_items=1000, description="List of targets to scan")
    scan_type: str = Field(..., description="Type of scan to perform")
    tools: List[str] = Field(..., min_items=1, max_items=10, description="List of tools to use")
    exclusions: Optional[List[str]] = Field(default_factory=list, max_items=1000, description="Targets to exclude")
    options: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Scan options")
    schedule: Optional[str] = Field(None, description="Schedule expression for recurring scans")

    @validator('name')
    def validate_name(cls, v):
        """Validate scan name."""
        return InputValidator.validate_scan_name(v)

    @validator('targets')
    def validate_targets(cls, v):
        """Validate targets list."""
        return InputValidator.validate_targets(v)

    @validator('exclusions')
    def validate_exclusions(cls, v):
        """Validate exclusions list."""
        if v:
            return InputValidator.validate_targets(v)
        return v

    @validator('scan_type')
    def validate_scan_type(cls, v):
        """Validate scan type."""
        valid_types = [
            'tcp_syn', 'tcp_connect', 'udp', 'service_detection', 
            'os_detection', 'script_scan', 'ping_scan', 'comprehensive',
            'host_lookup', 'search', 'dns_lookup', 'port_scan', 'vulnerability_scan'
        ]
        if v not in valid_types:
            raise ValueError(f'Invalid scan type. Must be one of: {", ".join(valid_types)}')
        return v

    @validator('tools')
    def validate_tools(cls, v):
        """Validate tools list."""
        valid_tools = ['nmap', 'shodan']
        for tool in v:
            if tool not in valid_tools:
                raise ValueError(f'Invalid tool: {tool}. Must be one of: {", ".join(valid_tools)}')
        return v

    @validator('schedule')
    def validate_schedule(cls, v):
        """Validate schedule expression."""
        if v:
            return InputValidator.validate_cron_expression(v)
        return v

    @validator('options')
    def validate_options(cls, v):
        """Validate options dictionary."""
        if v:
            return InputValidator.validate_json_data(v, max_depth=5)
        return v


class ScanJobUpdate(SecureBaseModel):
    """Schema for updating a scan job."""
    
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    description: Optional[str] = Field(None, max_length=500)
    targets: Optional[List[str]] = Field(None, min_items=1, max_items=1000)
    scan_type: Optional[str] = None
    tools: Optional[List[str]] = Field(None, min_items=1, max_items=10)
    exclusions: Optional[List[str]] = Field(None, max_items=1000)
    options: Optional[Dict[str, Any]] = None
    schedule: Optional[str] = None
    is_active: Optional[bool] = None

    @validator('name')
    def validate_name(cls, v):
        """Validate scan name."""
        if v is not None:
            return InputValidator.validate_scan_name(v)
        return v

    @validator('targets')
    def validate_targets(cls, v):
        """Validate targets list."""
        if v is not None:
            return InputValidator.validate_targets(v)
        return v

    @validator('exclusions')
    def validate_exclusions(cls, v):
        """Validate exclusions list."""
        if v is not None:
            return InputValidator.validate_targets(v)
        return v

    @validator('scan_type')
    def validate_scan_type(cls, v):
        """Validate scan type."""
        if v is not None:
            valid_types = [
                'tcp_syn', 'tcp_connect', 'udp', 'service_detection', 
                'os_detection', 'script_scan', 'ping_scan', 'comprehensive',
                'host_lookup', 'search', 'dns_lookup', 'port_scan', 'vulnerability_scan'
            ]
            if v not in valid_types:
                raise ValueError(f'Invalid scan type. Must be one of: {", ".join(valid_types)}')
        return v

    @validator('tools')
    def validate_tools(cls, v):
        """Validate tools list."""
        if v is not None:
            valid_tools = ['nmap', 'shodan']
            for tool in v:
                if tool not in valid_tools:
                    raise ValueError(f'Invalid tool: {tool}. Must be one of: {", ".join(valid_tools)}')
        return v

    @validator('schedule')
    def validate_schedule(cls, v):
        """Validate schedule expression."""
        if v is not None:
            return InputValidator.validate_cron_expression(v)
        return v

    @validator('options')
    def validate_options(cls, v):
        """Validate options dictionary."""
        if v is not None:
            return InputValidator.validate_json_data(v, max_depth=5)
        return v


class ScanJobResponse(BaseModel):
    """Schema for scan job response."""
    
    id: int
    name: str
    description: Optional[str]
    targets: List[str]
    scan_type: str
    tools: List[str]
    exclusions: List[str]
    options: Dict[str, Any]
    schedule: Optional[str]
    created_by: int
    created_at: datetime
    updated_at: datetime
    is_active: bool

    class Config:
        from_attributes = True


class ScanExecutionResponse(BaseModel):
    """Schema for scan execution response."""
    
    id: int
    job_id: int
    status: str
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    error_message: Optional[str]
    results_count: int
    duration_seconds: Optional[float] = None

    class Config:
        from_attributes = True


class ScanResultResponse(BaseModel):
    """Schema for scan result response."""
    
    id: int
    execution_id: int
    target: str
    tool: str
    timestamp: datetime
    findings: List[Dict[str, Any]]
    severity: Optional[str]
    metadata: Dict[str, Any]

    class Config:
        from_attributes = True


class ScanTriggerRequest(SecureBaseModel):
    """Schema for triggering a scan."""
    
    options: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Additional scan options")

    @validator('options')
    def validate_options(cls, v):
        """Validate options dictionary."""
        if v:
            return InputValidator.validate_json_data(v, max_depth=5)
        return v


class ScanListResponse(BaseModel):
    """Schema for scan list response."""
    
    total: int
    items: List[ScanJobResponse]
    page: int
    size: int
    pages: int


class ExecutionListResponse(BaseModel):
    """Schema for execution list response."""
    
    total: int
    items: List[ScanExecutionResponse]
    page: int
    size: int
    pages: int


class ResultListResponse(BaseModel):
    """Schema for result list response."""
    
    total: int
    items: List[ScanResultResponse]
    page: int
    size: int
    pages: int