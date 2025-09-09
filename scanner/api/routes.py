"""
Main API router.
"""

from fastapi import APIRouter

from scanner.api.scans import router as scans_router
from scanner.api.schedules import router as schedules_router
from scanner.api.reports import router as reports_router
from scanner.api.config import router as config_router

# Create main API router
api_router = APIRouter()

# Include sub-routers
api_router.include_router(scans_router, prefix="/scans", tags=["scans"])
api_router.include_router(schedules_router, prefix="/schedules", tags=["schedules"])
api_router.include_router(reports_router, prefix="/reports", tags=["reports"])
api_router.include_router(config_router, prefix="/config", tags=["config"])