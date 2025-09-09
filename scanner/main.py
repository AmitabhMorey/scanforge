"""
Main FastAPI application.
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from scanner.api.routes import api_router
from scanner.auth.routes import auth_router
from scanner.config import get_settings
from scanner.database.base import create_tables
from scanner.middleware.error_handling import ErrorHandlingMiddleware
from scanner.middleware.logging import LoggingMiddleware
from scanner.middleware.rate_limiting import AuthenticationRateLimitingMiddleware, RateLimitingMiddleware
from scanner.middleware.security import SecurityHeadersMiddleware, HTTPSRedirectMiddleware
from scanner.utils.logging import setup_logging
from scanner.services.scan_manager import ScanManager
from scanner.services.scheduler import SchedulerService

# Configure structured logging
setup_logging()
logger = logging.getLogger(__name__)

settings = get_settings()

# Global service instances
scan_manager: ScanManager = None
scheduler_service: SchedulerService = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    global scan_manager, scheduler_service
    
    logger.info("Starting up application...")
    
    # Create database tables
    create_tables()
    
    # Initialize services
    scan_manager = ScanManager(settings.dict())
    scheduler_service = SchedulerService(scan_manager, settings.dict())
    
    # Start scheduler
    await scheduler_service.start()
    
    # Clean up stale scans
    from scanner.database.base import SessionLocal
    db = SessionLocal()
    try:
        cleaned_count = await scan_manager.cleanup_stale_scans(db)
        if cleaned_count > 0:
            logger.info(f"Cleaned up {cleaned_count} stale scan executions")
    finally:
        db.close()
    
    logger.info("Application startup complete")
    
    yield
    
    logger.info("Shutting down application...")
    
    # Stop scheduler
    if scheduler_service:
        await scheduler_service.stop()
    
    logger.info("Application shutdown complete")


# Create FastAPI application
app = FastAPI(
    title="Automated Network Scanner Suite",
    description="A robust, extensible Python-based system for automated network scanning",
    version="1.0.0",
    docs_url="/docs" if settings.debug else None,
    redoc_url="/redoc" if settings.debug else None,
    lifespan=lifespan,
)

# Add middleware in correct order (last added = first executed)
app.add_middleware(LoggingMiddleware)

# HTTPS redirect middleware (should be first)
if settings.redirect_https and not settings.debug:
    app.add_middleware(HTTPSRedirectMiddleware, redirect_https=True)

# Security middleware
app.add_middleware(
    SecurityHeadersMiddleware, 
    enforce_https=settings.enforce_https and not settings.debug
)

# Rate limiting middleware
app.add_middleware(
    RateLimitingMiddleware,
    requests_per_minute=settings.rate_limit_requests_per_minute,
    requests_per_hour=settings.rate_limit_requests_per_hour,
    burst_requests=settings.rate_limit_burst_requests,
    burst_window=settings.rate_limit_burst_window
)

app.add_middleware(
    AuthenticationRateLimitingMiddleware,
    login_attempts_per_minute=settings.auth_rate_limit_per_minute,
    login_attempts_per_hour=settings.auth_rate_limit_per_hour
)

# Error handling middleware
app.add_middleware(ErrorHandlingMiddleware)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allow_origins if settings.debug else ["https://yourdomain.com"],
    allow_credentials=settings.cors_allow_credentials,
    allow_methods=settings.cors_allow_methods,
    allow_headers=settings.cors_allow_headers,
)

# Trusted host middleware
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=settings.trusted_hosts if settings.debug else ["yourdomain.com", "*.yourdomain.com"]
)

# Include routers
app.include_router(auth_router, prefix="/auth", tags=["authentication"])
app.include_router(api_router, prefix="/api", tags=["api"])


# Exception handlers
@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    """Handle HTTP exceptions."""
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": "HTTP Exception",
            "detail": exc.detail,
            "status_code": exc.status_code,
        }
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Handle request validation errors."""
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "Validation Error",
            "detail": exc.errors(),
            "body": exc.body,
        }
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """Handle general exceptions."""
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    
    if settings.debug:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "Internal Server Error",
                "detail": str(exc),
                "type": type(exc).__name__,
            }
        )
    else:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "Internal Server Error",
                "detail": "An unexpected error occurred",
            }
        )


# Health check endpoint
@app.get("/health", tags=["health"])
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "version": "1.0.0",
        "services": {
            "scheduler": scheduler_service.scheduler.running if scheduler_service else False,
            "scan_manager": scan_manager is not None,
        }
    }


# System status endpoint
@app.get("/status", tags=["system"])
async def system_status():
    """System status endpoint."""
    status_info = {
        "application": "Automated Network Scanner Suite",
        "version": "1.0.0",
        "debug": settings.debug,
    }
    
    if scheduler_service:
        status_info["scheduler"] = scheduler_service.get_scheduler_stats()
    
    if scan_manager:
        status_info["scan_manager"] = {
            "running_scans": len(scan_manager.list_running_scans()),
            "max_concurrent_scans": scan_manager.max_concurrent_scans,
        }
    
    return status_info


# Root endpoint
@app.get("/", tags=["root"])
async def root():
    """Root endpoint."""
    return {
        "message": "Automated Network Scanner Suite API",
        "version": "1.0.0",
        "docs": "/docs" if settings.debug else "Documentation not available in production",
    }


def get_scan_manager() -> ScanManager:
    """Get the global scan manager instance."""
    return scan_manager


def get_scheduler_service() -> SchedulerService:
    """Get the global scheduler service instance."""
    return scheduler_service