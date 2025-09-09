"""
Rate limiting middleware for API endpoints.
"""

import time
from collections import defaultdict, deque
from typing import Callable, Dict, Optional

from fastapi import HTTPException, Request, Response, status
from starlette.middleware.base import BaseHTTPMiddleware

from scanner.utils.exceptions import RateLimitException


class RateLimitingMiddleware(BaseHTTPMiddleware):
    """Rate limiting middleware using sliding window algorithm."""

    def __init__(
        self,
        app,
        requests_per_minute: int = 60,
        requests_per_hour: int = 1000,
        burst_requests: int = 10,
        burst_window: int = 60,
    ):
        """
        Initialize rate limiting middleware.
        
        Args:
            app: FastAPI application
            requests_per_minute: Maximum requests per minute per IP
            requests_per_hour: Maximum requests per hour per IP
            burst_requests: Maximum burst requests in burst_window
            burst_window: Burst window in seconds
        """
        super().__init__(app)
        self.requests_per_minute = requests_per_minute
        self.requests_per_hour = requests_per_hour
        self.burst_requests = burst_requests
        self.burst_window = burst_window
        
        # Storage for request tracking
        self.minute_requests: Dict[str, deque] = defaultdict(deque)
        self.hour_requests: Dict[str, deque] = defaultdict(deque)
        self.burst_requests_storage: Dict[str, deque] = defaultdict(deque)
        
        # Whitelist for certain endpoints
        self.whitelisted_paths = {
            "/health",
            "/status",
            "/docs",
            "/redoc",
            "/openapi.json",
        }

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """
        Process request with rate limiting.
        
        Args:
            request: HTTP request
            call_next: Next middleware/handler
            
        Returns:
            HTTP response
            
        Raises:
            HTTPException: If rate limit is exceeded
        """
        # Skip rate limiting for whitelisted paths
        if request.url.path in self.whitelisted_paths:
            return await call_next(request)
        
        # Get client IP
        client_ip = self._get_client_ip(request)
        current_time = time.time()
        
        # Check rate limits
        try:
            self._check_rate_limits(client_ip, current_time)
        except RateLimitException as e:
            return Response(
                content=f'{{"error": "Rate limit exceeded", "retry_after": {e.retry_after}}}',
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={
                    "Retry-After": str(e.retry_after),
                    "X-RateLimit-Limit": str(self.requests_per_minute),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(current_time + e.retry_after)),
                },
                media_type="application/json",
            )
        
        # Record the request
        self._record_request(client_ip, current_time)
        
        # Process request
        response = await call_next(request)
        
        # Add rate limit headers
        remaining = self._get_remaining_requests(client_ip, current_time)
        response.headers["X-RateLimit-Limit"] = str(self.requests_per_minute)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Reset"] = str(int(current_time + 60))
        
        return response

    def _get_client_ip(self, request: Request) -> str:
        """Get client IP address from request."""
        # Check for forwarded headers (behind proxy)
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip
        
        # Fallback to direct client IP
        if request.client:
            return request.client.host
        
        return "unknown"

    def _check_rate_limits(self, client_ip: str, current_time: float) -> None:
        """
        Check if client has exceeded rate limits.
        
        Args:
            client_ip: Client IP address
            current_time: Current timestamp
            
        Raises:
            RateLimitException: If rate limit is exceeded
        """
        # Clean old requests
        self._clean_old_requests(client_ip, current_time)
        
        # Check burst limit
        burst_requests = self.burst_requests_storage[client_ip]
        if len(burst_requests) >= self.burst_requests:
            raise RateLimitException(
                "Burst rate limit exceeded",
                retry_after=self.burst_window,
            )
        
        # Check per-minute limit
        minute_requests = self.minute_requests[client_ip]
        if len(minute_requests) >= self.requests_per_minute:
            raise RateLimitException(
                "Per-minute rate limit exceeded",
                retry_after=60,
            )
        
        # Check per-hour limit
        hour_requests = self.hour_requests[client_ip]
        if len(hour_requests) >= self.requests_per_hour:
            raise RateLimitException(
                "Per-hour rate limit exceeded",
                retry_after=3600,
            )

    def _record_request(self, client_ip: str, current_time: float) -> None:
        """Record a request for rate limiting."""
        self.burst_requests_storage[client_ip].append(current_time)
        self.minute_requests[client_ip].append(current_time)
        self.hour_requests[client_ip].append(current_time)

    def _clean_old_requests(self, client_ip: str, current_time: float) -> None:
        """Clean old requests from storage."""
        # Clean burst requests
        burst_requests = self.burst_requests_storage[client_ip]
        while burst_requests and current_time - burst_requests[0] > self.burst_window:
            burst_requests.popleft()
        
        # Clean minute requests
        minute_requests = self.minute_requests[client_ip]
        while minute_requests and current_time - minute_requests[0] > 60:
            minute_requests.popleft()
        
        # Clean hour requests
        hour_requests = self.hour_requests[client_ip]
        while hour_requests and current_time - hour_requests[0] > 3600:
            hour_requests.popleft()

    def _get_remaining_requests(self, client_ip: str, current_time: float) -> int:
        """Get remaining requests for the current minute."""
        self._clean_old_requests(client_ip, current_time)
        minute_requests = self.minute_requests[client_ip]
        return max(0, self.requests_per_minute - len(minute_requests))


class AuthenticationRateLimitingMiddleware(BaseHTTPMiddleware):
    """Specialized rate limiting for authentication endpoints."""

    def __init__(
        self,
        app,
        login_attempts_per_minute: int = 5,
        login_attempts_per_hour: int = 20,
    ):
        """
        Initialize authentication rate limiting.
        
        Args:
            app: FastAPI application
            login_attempts_per_minute: Max login attempts per minute per IP
            login_attempts_per_hour: Max login attempts per hour per IP
        """
        super().__init__(app)
        self.login_attempts_per_minute = login_attempts_per_minute
        self.login_attempts_per_hour = login_attempts_per_hour
        
        # Storage for failed login attempts
        self.failed_attempts_minute: Dict[str, deque] = defaultdict(deque)
        self.failed_attempts_hour: Dict[str, deque] = defaultdict(deque)
        
        # Authentication endpoints to monitor
        self.auth_endpoints = {
            "/auth/jwt/login",
            "/auth/register",
        }

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Process request with authentication rate limiting."""
        # Only apply to authentication endpoints
        if request.url.path not in self.auth_endpoints:
            return await call_next(request)
        
        client_ip = self._get_client_ip(request)
        current_time = time.time()
        
        # Check failed login attempts
        if request.method == "POST":
            try:
                self._check_failed_attempts(client_ip, current_time)
            except RateLimitException as e:
                return Response(
                    content=f'{{"error": "Too many failed login attempts", "retry_after": {e.retry_after}}}',
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    headers={"Retry-After": str(e.retry_after)},
                    media_type="application/json",
                )
        
        # Process request
        response = await call_next(request)
        
        # Record failed login attempts
        if (
            request.method == "POST" 
            and request.url.path == "/auth/jwt/login" 
            and response.status_code == 401
        ):
            self._record_failed_attempt(client_ip, current_time)
        
        return response

    def _get_client_ip(self, request: Request) -> str:
        """Get client IP address from request."""
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        
        if request.client:
            return request.client.host
        
        return "unknown"

    def _check_failed_attempts(self, client_ip: str, current_time: float) -> None:
        """Check if client has exceeded failed login attempt limits."""
        self._clean_old_attempts(client_ip, current_time)
        
        # Check per-minute limit
        minute_attempts = self.failed_attempts_minute[client_ip]
        if len(minute_attempts) >= self.login_attempts_per_minute:
            raise RateLimitException(
                "Too many failed login attempts per minute",
                retry_after=60,
            )
        
        # Check per-hour limit
        hour_attempts = self.failed_attempts_hour[client_ip]
        if len(hour_attempts) >= self.login_attempts_per_hour:
            raise RateLimitException(
                "Too many failed login attempts per hour",
                retry_after=3600,
            )

    def _record_failed_attempt(self, client_ip: str, current_time: float) -> None:
        """Record a failed login attempt."""
        self.failed_attempts_minute[client_ip].append(current_time)
        self.failed_attempts_hour[client_ip].append(current_time)

    def _clean_old_attempts(self, client_ip: str, current_time: float) -> None:
        """Clean old failed attempts from storage."""
        # Clean minute attempts
        minute_attempts = self.failed_attempts_minute[client_ip]
        while minute_attempts and current_time - minute_attempts[0] > 60:
            minute_attempts.popleft()
        
        # Clean hour attempts
        hour_attempts = self.failed_attempts_hour[client_ip]
        while hour_attempts and current_time - hour_attempts[0] > 3600:
            hour_attempts.popleft()