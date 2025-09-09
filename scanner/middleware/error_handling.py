"""
Enhanced error handling middleware.
"""

import logging
import traceback
from typing import Callable

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from scanner.utils.exceptions import ScannerException
from scanner.utils.logging import AuditLogger, log_exception

logger = logging.getLogger(__name__)
audit_logger = AuditLogger()


class ErrorHandlingMiddleware(BaseHTTPMiddleware):
    """Enhanced error handling middleware with structured logging."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """
        Process request with comprehensive error handling.
        
        Args:
            request: HTTP request
            call_next: Next middleware/handler
            
        Returns:
            HTTP response
        """
        try:
            response = await call_next(request)
            return response
            
        except ScannerException as e:
            # Handle custom scanner exceptions
            return await self._handle_scanner_exception(request, e)
            
        except ValueError as e:
            # Handle validation errors
            return await self._handle_validation_error(request, e)
            
        except PermissionError as e:
            # Handle permission errors
            return await self._handle_permission_error(request, e)
            
        except ConnectionError as e:
            # Handle connection errors
            return await self._handle_connection_error(request, e)
            
        except TimeoutError as e:
            # Handle timeout errors
            return await self._handle_timeout_error(request, e)
            
        except Exception as e:
            # Handle unexpected errors
            return await self._handle_unexpected_error(request, e)

    async def _handle_scanner_exception(
        self, 
        request: Request, 
        exception: ScannerException
    ) -> JSONResponse:
        """Handle custom scanner exceptions."""
        # Log the exception
        log_exception(
            logger, 
            exception, 
            context={
                "request_path": request.url.path,
                "request_method": request.method,
                "client_ip": request.client.host if request.client else None,
            }
        )
        
        # Log security event if it's an authentication exception
        if exception.__class__.__name__ == "AuthenticationException":
            audit_logger.log_security_event(
                event_type="authentication_failure",
                message=f"Authentication failed: {exception.message}",
                ip_address=request.client.host if request.client else None,
                details=exception.details,
            )
        
        # Determine HTTP status code based on exception type
        status_code_mapping = {
            "AuthenticationException": status.HTTP_401_UNAUTHORIZED,
            "ConfigurationException": status.HTTP_500_INTERNAL_SERVER_ERROR,
            "ValidationException": status.HTTP_400_BAD_REQUEST,
            "RateLimitException": status.HTTP_429_TOO_MANY_REQUESTS,
            "ResourceException": status.HTTP_507_INSUFFICIENT_STORAGE,
            "ScanAdapterException": status.HTTP_502_BAD_GATEWAY,
            "DatabaseException": status.HTTP_500_INTERNAL_SERVER_ERROR,
            "SchedulerException": status.HTTP_500_INTERNAL_SERVER_ERROR,
            "NotificationException": status.HTTP_500_INTERNAL_SERVER_ERROR,
        }
        
        status_code = status_code_mapping.get(
            exception.__class__.__name__, 
            status.HTTP_500_INTERNAL_SERVER_ERROR
        )
        
        # Prepare response
        response_data = {
            "error": True,
            "error_type": exception.__class__.__name__,
            "message": exception.message,
            "error_code": exception.error_code,
            "timestamp": str(request.state.start_time) if hasattr(request.state, 'start_time') else None,
        }
        
        # Add retry_after header for rate limit exceptions
        headers = {}
        if hasattr(exception, 'retry_after') and exception.retry_after:
            headers["Retry-After"] = str(exception.retry_after)
        
        return JSONResponse(
            status_code=status_code,
            content=response_data,
            headers=headers,
        )

    async def _handle_validation_error(
        self, 
        request: Request, 
        exception: ValueError
    ) -> JSONResponse:
        """Handle validation errors."""
        log_exception(
            logger, 
            exception, 
            context={
                "request_path": request.url.path,
                "request_method": request.method,
                "error_type": "validation_error",
            }
        )
        
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "error": True,
                "error_type": "ValidationError",
                "message": str(exception),
                "timestamp": str(request.state.start_time) if hasattr(request.state, 'start_time') else None,
            }
        )

    async def _handle_permission_error(
        self, 
        request: Request, 
        exception: PermissionError
    ) -> JSONResponse:
        """Handle permission errors."""
        log_exception(
            logger, 
            exception, 
            context={
                "request_path": request.url.path,
                "request_method": request.method,
                "error_type": "permission_error",
            }
        )
        
        # Log security event
        audit_logger.log_security_event(
            event_type="permission_denied",
            message=f"Permission denied: {str(exception)}",
            ip_address=request.client.host if request.client else None,
        )
        
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "error": True,
                "error_type": "PermissionError",
                "message": "Access denied",
                "timestamp": str(request.state.start_time) if hasattr(request.state, 'start_time') else None,
            }
        )

    async def _handle_connection_error(
        self, 
        request: Request, 
        exception: ConnectionError
    ) -> JSONResponse:
        """Handle connection errors."""
        log_exception(
            logger, 
            exception, 
            context={
                "request_path": request.url.path,
                "request_method": request.method,
                "error_type": "connection_error",
            }
        )
        
        return JSONResponse(
            status_code=status.HTTP_502_BAD_GATEWAY,
            content={
                "error": True,
                "error_type": "ConnectionError",
                "message": "Service temporarily unavailable",
                "timestamp": str(request.state.start_time) if hasattr(request.state, 'start_time') else None,
            }
        )

    async def _handle_timeout_error(
        self, 
        request: Request, 
        exception: TimeoutError
    ) -> JSONResponse:
        """Handle timeout errors."""
        log_exception(
            logger, 
            exception, 
            context={
                "request_path": request.url.path,
                "request_method": request.method,
                "error_type": "timeout_error",
            }
        )
        
        return JSONResponse(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            content={
                "error": True,
                "error_type": "TimeoutError",
                "message": "Request timed out",
                "timestamp": str(request.state.start_time) if hasattr(request.state, 'start_time') else None,
            }
        )

    async def _handle_unexpected_error(
        self, 
        request: Request, 
        exception: Exception
    ) -> JSONResponse:
        """Handle unexpected errors."""
        # Log full traceback for unexpected errors
        logger.error(
            f"Unexpected error in {request.method} {request.url.path}",
            extra={
                "exception_type": type(exception).__name__,
                "exception_message": str(exception),
                "request_path": request.url.path,
                "request_method": request.method,
                "client_ip": request.client.host if request.client else None,
                "traceback": traceback.format_exc(),
            },
            exc_info=True
        )
        
        # Log system event
        audit_logger.log_system_event(
            event_type="unexpected_error",
            message=f"Unexpected error: {type(exception).__name__}",
            details={
                "request_path": request.url.path,
                "request_method": request.method,
                "exception_message": str(exception),
            },
            severity="error",
        )
        
        # Return generic error message to avoid information disclosure
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": True,
                "error_type": "InternalServerError",
                "message": "An unexpected error occurred",
                "timestamp": str(request.state.start_time) if hasattr(request.state, 'start_time') else None,
            }
        )