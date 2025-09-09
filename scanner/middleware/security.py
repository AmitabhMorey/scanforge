"""
Security headers middleware.
"""

from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Middleware for adding security headers."""

    def __init__(self, app, enforce_https: bool = True):
        """
        Initialize security headers middleware.
        
        Args:
            app: FastAPI application
            enforce_https: Whether to enforce HTTPS
        """
        super().__init__(app)
        self.enforce_https = enforce_https

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """
        Add security headers to response.
        
        Args:
            request: HTTP request
            call_next: Next middleware/handler
            
        Returns:
            HTTP response with security headers
        """
        # HTTPS enforcement
        if self.enforce_https and request.url.scheme != "https":
            # Allow health checks and development
            if not (request.url.path in ["/health", "/status"] or 
                   request.client and request.client.host in ["127.0.0.1", "localhost"]):
                return Response(
                    content='{"error": "HTTPS required"}',
                    status_code=426,  # Upgrade Required
                    headers={"Upgrade": "TLS/1.2"},
                    media_type="application/json"
                )
        
        response = await call_next(request)
        
        # Add comprehensive security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(), "
            "payment=(), usb=(), magnetometer=(), gyroscope=(), "
            "accelerometer=(), ambient-light-sensor=()"
        )
        
        # Enhanced Content Security Policy
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: https:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "media-src 'none'; "
            "object-src 'none'; "
            "child-src 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'self'; "
            "base-uri 'self'; "
            "upgrade-insecure-requests"
        )
        
        # Additional security headers
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        
        # Remove server information
        response.headers.pop("Server", None)
        
        return response


class HTTPSRedirectMiddleware(BaseHTTPMiddleware):
    """Middleware to redirect HTTP to HTTPS."""

    def __init__(self, app, redirect_https: bool = True):
        """
        Initialize HTTPS redirect middleware.
        
        Args:
            app: FastAPI application
            redirect_https: Whether to redirect HTTP to HTTPS
        """
        super().__init__(app)
        self.redirect_https = redirect_https

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """
        Redirect HTTP requests to HTTPS.
        
        Args:
            request: HTTP request
            call_next: Next middleware/handler
            
        Returns:
            HTTP response or redirect
        """
        if (self.redirect_https and 
            request.url.scheme == "http" and 
            request.client and 
            request.client.host not in ["127.0.0.1", "localhost"]):
            
            # Build HTTPS URL
            https_url = request.url.replace(scheme="https")
            
            return Response(
                status_code=301,  # Permanent redirect
                headers={"Location": str(https_url)}
            )
        
        return await call_next(request)