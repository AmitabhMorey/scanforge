"""
Application configuration using Pydantic settings.
"""

from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings."""

    # Database
    database_url: str = Field(default="sqlite:///./scanner.db")

    # Security
    secret_key: str = Field(default="your-secret-key-change-in-production")
    jwt_secret_key: str = Field(default="your-jwt-secret-key-change-in-production")
    jwt_algorithm: str = Field(default="HS256")
    jwt_expire_minutes: int = Field(default=30)
    
    # Security hardening
    enforce_https: bool = Field(default=True)
    redirect_https: bool = Field(default=True)
    max_request_size: int = Field(default=10485760)  # 10MB
    max_file_size: int = Field(default=5242880)      # 5MB
    
    # Rate limiting
    rate_limit_requests_per_minute: int = Field(default=100)
    rate_limit_requests_per_hour: int = Field(default=2000)
    rate_limit_burst_requests: int = Field(default=10)
    rate_limit_burst_window: int = Field(default=60)
    
    # Authentication rate limiting
    auth_rate_limit_per_minute: int = Field(default=5)
    auth_rate_limit_per_hour: int = Field(default=20)
    
    # Input validation
    max_targets_per_scan: int = Field(default=1000)
    max_scan_name_length: int = Field(default=100)
    max_description_length: int = Field(default=500)
    max_json_depth: int = Field(default=10)
    
    # CORS settings
    cors_allow_origins: List[str] = Field(default_factory=lambda: ["*"])
    cors_allow_credentials: bool = Field(default=True)
    cors_allow_methods: List[str] = Field(default_factory=lambda: ["*"])
    cors_allow_headers: List[str] = Field(default_factory=lambda: ["*"])
    
    # Trusted hosts
    trusted_hosts: List[str] = Field(default_factory=lambda: ["*"])

    # Shodan API
    shodan_api_key: str = Field(default="")

    # Nmap Configuration
    nmap_path: str = Field(default="/usr/bin/nmap")

    # Email Configuration
    smtp_server: str = Field(default="")
    smtp_port: int = Field(default=587)
    smtp_username: str = Field(default="")
    smtp_password: str = Field(default="")
    notification_recipients: List[str] = Field(default_factory=list)

    # Application Settings
    max_concurrent_scans: int = Field(default=3)
    scan_timeout: int = Field(default=3600)
    log_level: str = Field(default="INFO")

    # Development Settings
    debug: bool = Field(default=False)
    reload: bool = Field(default=False)

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()