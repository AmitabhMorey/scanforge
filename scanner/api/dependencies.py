"""
API dependencies.
"""

from fastapi import Depends

from scanner.main import get_scan_manager, get_scheduler_service
from scanner.services.scan_manager import ScanManager
from scanner.services.scheduler import SchedulerService


def get_scan_manager_dependency() -> ScanManager:
    """Get scan manager dependency."""
    return get_scan_manager()


def get_scheduler_dependency() -> SchedulerService:
    """Get scheduler service dependency."""
    return get_scheduler_service()