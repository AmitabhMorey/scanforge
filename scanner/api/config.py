"""
Configuration management API endpoints.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, validator
from sqlalchemy.orm import Session

from scanner.auth.dependencies import current_admin_user
from scanner.config import get_settings
from scanner.database.base import get_db
from scanner.models import User

# Create router
router = APIRouter()


class SystemConfigResponse(BaseModel):
    """Schema for system configuration response."""
    
    # Scanning configuration
    max_concurrent_scans: int
    scan_timeout: int
    nmap_path: str
    nmap_max_rate: int
    shodan_api_key_configured: bool
    
    # Notification configuration
    smtp_configured: bool
    smtp_server: Optional[str]
    smtp_port: Optional[int]
    smtp_username: Optional[str]
    notification_recipients: List[str]
    
    # Alert thresholds
    alert_threshold_critical: bool
    alert_threshold_high: bool
    alert_threshold_medium: bool
    alert_threshold_low: bool
    alert_threshold_info: bool
    
    # Security configuration
    jwt_expire_minutes: int
    
    # Application settings
    debug: bool
    log_level: str


class SystemConfigUpdate(BaseModel):
    """Schema for system configuration update."""
    
    # Scanning configuration
    max_concurrent_scans: Optional[int] = Field(None, ge=1, le=10)
    scan_timeout: Optional[int] = Field(None, ge=60, le=7200)
    nmap_path: Optional[str] = None
    nmap_max_rate: Optional[int] = Field(None, ge=100, le=10000)
    shodan_api_key: Optional[str] = None
    
    # Notification configuration
    smtp_server: Optional[str] = None
    smtp_port: Optional[int] = Field(None, ge=1, le=65535)
    smtp_username: Optional[str] = None
    smtp_password: Optional[str] = None
    notification_recipients: Optional[List[str]] = None
    
    # Alert thresholds
    alert_threshold_critical: Optional[bool] = None
    alert_threshold_high: Optional[bool] = None
    alert_threshold_medium: Optional[bool] = None
    alert_threshold_low: Optional[bool] = None
    alert_threshold_info: Optional[bool] = None
    
    # Security configuration
    jwt_expire_minutes: Optional[int] = Field(None, ge=5, le=1440)
    
    # Application settings
    log_level: Optional[str] = None

    @validator('log_level')
    def validate_log_level(cls, v):
        """Validate log level."""
        if v is not None:
            valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
            if v.upper() not in valid_levels:
                raise ValueError(f"Invalid log level. Must be one of: {', '.join(valid_levels)}")
        return v.upper() if v else v

    @validator('notification_recipients')
    def validate_email_addresses(cls, v):
        """Validate email addresses."""
        if v is not None:
            import re
            email_pattern = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
            for email in v:
                if not email_pattern.match(email):
                    raise ValueError(f"Invalid email address: {email}")
        return v


class NotificationTestRequest(BaseModel):
    """Schema for notification test request."""
    
    recipients: Optional[List[str]] = None
    message: str = Field(default="This is a test notification from the Network Scanner system.")


@router.get("/", response_model=SystemConfigResponse)
async def get_system_config(
    current_user: User = Depends(current_admin_user),
):
    """
    Get current system configuration (admin only).
    
    Args:
        current_user: Current admin user
        
    Returns:
        System configuration
    """
    settings = get_settings()
    
    return SystemConfigResponse(
        # Scanning configuration
        max_concurrent_scans=settings.max_concurrent_scans,
        scan_timeout=settings.scan_timeout,
        nmap_path=settings.nmap_path,
        nmap_max_rate=getattr(settings, 'nmap_max_rate', 1000),
        shodan_api_key_configured=bool(settings.shodan_api_key),
        
        # Notification configuration
        smtp_configured=bool(settings.smtp_server and settings.smtp_username and settings.smtp_password),
        smtp_server=settings.smtp_server if settings.smtp_server else None,
        smtp_port=settings.smtp_port if settings.smtp_port else None,
        smtp_username=settings.smtp_username if settings.smtp_username else None,
        notification_recipients=settings.notification_recipients,
        
        # Alert thresholds
        alert_threshold_critical=getattr(settings, 'alert_threshold_critical', True),
        alert_threshold_high=getattr(settings, 'alert_threshold_high', True),
        alert_threshold_medium=getattr(settings, 'alert_threshold_medium', False),
        alert_threshold_low=getattr(settings, 'alert_threshold_low', False),
        alert_threshold_info=getattr(settings, 'alert_threshold_info', False),
        
        # Security configuration
        jwt_expire_minutes=settings.jwt_expire_minutes,
        
        # Application settings
        debug=settings.debug,
        log_level=settings.log_level,
    )


@router.put("/")
async def update_system_config(
    config_update: SystemConfigUpdate,
    current_user: User = Depends(current_admin_user),
):
    """
    Update system configuration (admin only).
    
    Args:
        config_update: Configuration updates
        current_user: Current admin user
        
    Returns:
        Success message
    """
    try:
        # Get current settings
        settings = get_settings()
        
        # Update configuration values
        update_data = config_update.dict(exclude_unset=True)
        
        # Apply updates to settings object
        for key, value in update_data.items():
            if hasattr(settings, key):
                setattr(settings, key, value)
        
        # Note: In a production system, you would want to persist these changes
        # to a configuration file or database. For now, they only persist
        # for the current application session.
        
        return {
            "message": "Configuration updated successfully",
            "updated_fields": list(update_data.keys()),
            "note": "Configuration changes are applied for the current session. Restart the application to revert to file-based configuration."
        }
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to update configuration: {str(e)}"
        )


@router.post("/test-notification")
async def test_notification(
    test_request: NotificationTestRequest,
    current_user: User = Depends(current_admin_user),
):
    """
    Send test notification (admin only).
    
    Args:
        test_request: Test notification request
        current_user: Current admin user
        
    Returns:
        Test result
    """
    try:
        from scanner.services.notification import NotificationService
        
        # Get current settings
        settings = get_settings()
        
        # Create notification service
        notification_config = {
            "smtp_server": settings.smtp_server,
            "smtp_port": settings.smtp_port,
            "smtp_username": settings.smtp_username,
            "smtp_password": settings.smtp_password,
            "notification_recipients": settings.notification_recipients,
        }
        
        notification_service = NotificationService(notification_config)
        
        # Check if SMTP is configured
        if not notification_service._is_configured():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="SMTP is not properly configured. Please configure SMTP settings first."
            )
        
        # Send test notification
        recipients = test_request.recipients or settings.notification_recipients
        
        success = await notification_service.send_system_alert(
            alert_type="info",
            message="Test Notification",
            details={
                "message": test_request.message,
                "sent_by": current_user.username,
                "test_time": str(datetime.utcnow()),
            },
            recipients=recipients,
        )
        
        if success:
            return {
                "message": "Test notification sent successfully",
                "recipients": recipients,
                "status": "success"
            }
        else:
            return {
                "message": "Failed to send test notification",
                "recipients": recipients,
                "status": "failed"
            }
            
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to send test notification: {str(e)}"
        )


@router.get("/validation")
async def validate_configuration(
    current_user: User = Depends(current_admin_user),
):
    """
    Validate current system configuration (admin only).
    
    Args:
        current_user: Current admin user
        
    Returns:
        Validation results
    """
    settings = get_settings()
    validation_results = {
        "valid": True,
        "warnings": [],
        "errors": [],
        "checks": {}
    }
    
    # Check Nmap configuration
    try:
        import subprocess
        result = subprocess.run(
            [settings.nmap_path, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            validation_results["checks"]["nmap"] = {
                "status": "valid",
                "message": "Nmap is accessible and working"
            }
        else:
            validation_results["checks"]["nmap"] = {
                "status": "error",
                "message": "Nmap executable found but returned error"
            }
            validation_results["errors"].append("Nmap configuration error")
            validation_results["valid"] = False
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        validation_results["checks"]["nmap"] = {
            "status": "error",
            "message": f"Nmap not accessible: {str(e)}"
        }
        validation_results["errors"].append("Nmap not accessible")
        validation_results["valid"] = False
    
    # Check Shodan API key
    if settings.shodan_api_key:
        try:
            import shodan
            api = shodan.Shodan(settings.shodan_api_key)
            info = api.info()
            validation_results["checks"]["shodan"] = {
                "status": "valid",
                "message": f"Shodan API key valid (Plan: {info.get('plan', 'unknown')})"
            }
        except Exception as e:
            validation_results["checks"]["shodan"] = {
                "status": "error",
                "message": f"Shodan API key invalid: {str(e)}"
            }
            validation_results["errors"].append("Invalid Shodan API key")
            validation_results["valid"] = False
    else:
        validation_results["checks"]["shodan"] = {
            "status": "warning",
            "message": "Shodan API key not configured"
        }
        validation_results["warnings"].append("Shodan API key not configured")
    
    # Check SMTP configuration
    smtp_configured = bool(
        settings.smtp_server and 
        settings.smtp_username and 
        settings.smtp_password
    )
    
    if smtp_configured:
        validation_results["checks"]["smtp"] = {
            "status": "valid",
            "message": "SMTP configuration appears complete"
        }
    else:
        validation_results["checks"]["smtp"] = {
            "status": "warning",
            "message": "SMTP not fully configured - notifications will not work"
        }
        validation_results["warnings"].append("SMTP not configured")
    
    # Check notification recipients
    if not settings.notification_recipients:
        validation_results["checks"]["notification_recipients"] = {
            "status": "warning",
            "message": "No notification recipients configured"
        }
        validation_results["warnings"].append("No notification recipients")
    else:
        validation_results["checks"]["notification_recipients"] = {
            "status": "valid",
            "message": f"{len(settings.notification_recipients)} notification recipients configured"
        }
    
    # Check database connectivity
    try:
        from scanner.database.base import SessionLocal
        db = SessionLocal()
        db.execute("SELECT 1")
        db.close()
        validation_results["checks"]["database"] = {
            "status": "valid",
            "message": "Database connection successful"
        }
    except Exception as e:
        validation_results["checks"]["database"] = {
            "status": "error",
            "message": f"Database connection failed: {str(e)}"
        }
        validation_results["errors"].append("Database connection failed")
        validation_results["valid"] = False
    
    return validation_results


@router.get("/defaults")
async def get_default_configuration(
    current_user: User = Depends(current_admin_user),
):
    """
    Get default configuration values (admin only).
    
    Args:
        current_user: Current admin user
        
    Returns:
        Default configuration values
    """
    return {
        "scanning": {
            "max_concurrent_scans": 3,
            "scan_timeout": 3600,
            "nmap_path": "/usr/bin/nmap",
            "nmap_max_rate": 1000,
        },
        "notifications": {
            "smtp_port": 587,
            "alert_threshold_critical": True,
            "alert_threshold_high": True,
            "alert_threshold_medium": False,
            "alert_threshold_low": False,
            "alert_threshold_info": False,
        },
        "security": {
            "jwt_expire_minutes": 30,
        },
        "application": {
            "log_level": "INFO",
            "debug": False,
        }
    }


@router.post("/reset")
async def reset_configuration(
    current_user: User = Depends(current_admin_user),
):
    """
    Reset configuration to defaults (admin only).
    
    Args:
        current_user: Current admin user
        
    Returns:
        Success message
    """
    try:
        # Get current settings
        settings = get_settings()
        
        # Reset to default values
        settings.max_concurrent_scans = 3
        settings.scan_timeout = 3600
        settings.jwt_expire_minutes = 30
        settings.log_level = "INFO"
        
        # Clear sensitive settings
        settings.shodan_api_key = ""
        settings.smtp_server = ""
        settings.smtp_username = ""
        settings.smtp_password = ""
        settings.notification_recipients = []
        
        return {
            "message": "Configuration reset to defaults successfully",
            "note": "Sensitive settings (API keys, SMTP credentials) have been cleared and must be reconfigured."
        }
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to reset configuration: {str(e)}"
        )