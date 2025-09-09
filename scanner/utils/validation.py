"""
Input validation and sanitization utilities.
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

import validators
from pydantic import BaseModel, validator

from scanner.utils.exceptions import ValidationException


class InputValidator:
    """Utility class for input validation and sanitization."""

    # Regex patterns for common validations
    USERNAME_PATTERN = re.compile(r'^[a-zA-Z0-9_-]{3,50}$')
    EMAIL_PATTERN = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    SCAN_NAME_PATTERN = re.compile(r'^[a-zA-Z0-9\s_-]{1,100}$')
    CRON_PATTERN = re.compile(r'^(\*|[0-5]?\d)\s+(\*|[01]?\d|2[0-3])\s+(\*|[0-2]?\d|3[01])\s+(\*|[0-1]?\d)\s+(\*|[0-6])$')
    
    # Dangerous patterns to block
    SQL_INJECTION_PATTERNS = [
        re.compile(r"('|(\\')|(;)|(\\;)|(--)|(\s*(union|select|insert|delete|update|drop|create|alter|exec|execute)\s+)", re.IGNORECASE),
        re.compile(r"(\s*(or|and)\s+\w+\s*=\s*\w+)", re.IGNORECASE),
        re.compile(r"(\s*(or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?)", re.IGNORECASE),
    ]
    
    XSS_PATTERNS = [
        re.compile(r'<script[^>]*>.*?</script>', re.IGNORECASE | re.DOTALL),
        re.compile(r'javascript:', re.IGNORECASE),
        re.compile(r'on\w+\s*=', re.IGNORECASE),
        re.compile(r'<iframe[^>]*>.*?</iframe>', re.IGNORECASE | re.DOTALL),
        re.compile(r'<object[^>]*>.*?</object>', re.IGNORECASE | re.DOTALL),
        re.compile(r'<embed[^>]*>', re.IGNORECASE),
    ]
    
    PATH_TRAVERSAL_PATTERNS = [
        re.compile(r'\.\.[\\/]'),
        re.compile(r'[\\/]\.\.'),
        re.compile(r'%2e%2e%2f', re.IGNORECASE),
        re.compile(r'%2e%2e%5c', re.IGNORECASE),
        re.compile(r'\.\.%2f', re.IGNORECASE),
        re.compile(r'\.\.%5c', re.IGNORECASE),
    ]

    @classmethod
    def validate_username(cls, username: str) -> str:
        """
        Validate username format.
        
        Args:
            username: Username to validate
            
        Returns:
            Validated username
            
        Raises:
            ValidationException: If username is invalid
        """
        if not username or not isinstance(username, str):
            raise ValidationException("Username is required", field_name="username")
        
        username = username.strip()
        
        if not cls.USERNAME_PATTERN.match(username):
            raise ValidationException(
                "Username must be 3-50 characters long and contain only letters, numbers, underscores, and hyphens",
                field_name="username",
                field_value=username
            )
        
        return username

    @classmethod
    def validate_email(cls, email: str) -> str:
        """
        Validate email format.
        
        Args:
            email: Email to validate
            
        Returns:
            Validated email
            
        Raises:
            ValidationException: If email is invalid
        """
        if not email or not isinstance(email, str):
            raise ValidationException("Email is required", field_name="email")
        
        email = email.strip().lower()
        
        if not cls.EMAIL_PATTERN.match(email) or not validators.email(email):
            raise ValidationException(
                "Invalid email format",
                field_name="email",
                field_value=email
            )
        
        return email

    @classmethod
    def validate_scan_name(cls, name: str) -> str:
        """
        Validate scan job name.
        
        Args:
            name: Scan name to validate
            
        Returns:
            Validated scan name
            
        Raises:
            ValidationException: If name is invalid
        """
        if not name or not isinstance(name, str):
            raise ValidationException("Scan name is required", field_name="name")
        
        name = name.strip()
        
        if not cls.SCAN_NAME_PATTERN.match(name):
            raise ValidationException(
                "Scan name must be 1-100 characters long and contain only letters, numbers, spaces, underscores, and hyphens",
                field_name="name",
                field_value=name
            )
        
        # Check for dangerous patterns
        cls._check_dangerous_patterns(name, "name")
        
        return name

    @classmethod
    def validate_ip_address(cls, ip: str) -> str:
        """
        Validate IP address format.
        
        Args:
            ip: IP address to validate
            
        Returns:
            Validated IP address
            
        Raises:
            ValidationException: If IP is invalid
        """
        if not ip or not isinstance(ip, str):
            raise ValidationException("IP address is required", field_name="ip")
        
        ip = ip.strip()
        
        try:
            ipaddress.ip_address(ip)
            return ip
        except ValueError:
            raise ValidationException(
                "Invalid IP address format",
                field_name="ip",
                field_value=ip
            )

    @classmethod
    def validate_ip_network(cls, network: str) -> str:
        """
        Validate IP network/CIDR format.
        
        Args:
            network: IP network to validate
            
        Returns:
            Validated IP network
            
        Raises:
            ValidationException: If network is invalid
        """
        if not network or not isinstance(network, str):
            raise ValidationException("IP network is required", field_name="network")
        
        network = network.strip()
        
        try:
            ipaddress.ip_network(network, strict=False)
            return network
        except ValueError:
            raise ValidationException(
                "Invalid IP network format",
                field_name="network",
                field_value=network
            )

    @classmethod
    def validate_domain(cls, domain: str) -> str:
        """
        Validate domain name format.
        
        Args:
            domain: Domain to validate
            
        Returns:
            Validated domain
            
        Raises:
            ValidationException: If domain is invalid
        """
        if not domain or not isinstance(domain, str):
            raise ValidationException("Domain is required", field_name="domain")
        
        domain = domain.strip().lower()
        
        if not validators.domain(domain):
            raise ValidationException(
                "Invalid domain format",
                field_name="domain",
                field_value=domain
            )
        
        return domain

    @classmethod
    def validate_targets(cls, targets: List[str]) -> List[str]:
        """
        Validate list of scan targets.
        
        Args:
            targets: List of targets to validate
            
        Returns:
            List of validated targets
            
        Raises:
            ValidationException: If any target is invalid
        """
        if not targets or not isinstance(targets, list):
            raise ValidationException("At least one target is required", field_name="targets")
        
        if len(targets) > 1000:
            raise ValidationException(
                "Too many targets (maximum 1000)",
                field_name="targets",
                field_value=len(targets)
            )
        
        validated_targets = []
        
        for i, target in enumerate(targets):
            if not target or not isinstance(target, str):
                raise ValidationException(
                    f"Target {i+1} is invalid",
                    field_name="targets",
                    field_value=target
                )
            
            target = target.strip()
            
            # Try to validate as IP address
            try:
                cls.validate_ip_address(target)
                validated_targets.append(target)
                continue
            except ValidationException:
                pass
            
            # Try to validate as IP network
            try:
                cls.validate_ip_network(target)
                validated_targets.append(target)
                continue
            except ValidationException:
                pass
            
            # Try to validate as domain
            try:
                cls.validate_domain(target)
                validated_targets.append(target)
                continue
            except ValidationException:
                pass
            
            raise ValidationException(
                f"Target '{target}' is not a valid IP address, network, or domain",
                field_name="targets",
                field_value=target
            )
        
        return validated_targets

    @classmethod
    def validate_cron_expression(cls, cron: str) -> str:
        """
        Validate cron expression format.
        
        Args:
            cron: Cron expression to validate
            
        Returns:
            Validated cron expression
            
        Raises:
            ValidationException: If cron expression is invalid
        """
        if not cron or not isinstance(cron, str):
            raise ValidationException("Cron expression is required", field_name="schedule")
        
        cron = cron.strip()
        
        if not cls.CRON_PATTERN.match(cron):
            raise ValidationException(
                "Invalid cron expression format (expected: minute hour day month weekday)",
                field_name="schedule",
                field_value=cron
            )
        
        return cron

    @classmethod
    def sanitize_string(cls, text: str, max_length: int = 1000) -> str:
        """
        Sanitize string input by removing dangerous patterns.
        
        Args:
            text: Text to sanitize
            max_length: Maximum allowed length
            
        Returns:
            Sanitized text
            
        Raises:
            ValidationException: If text contains dangerous patterns
        """
        if not isinstance(text, str):
            return str(text) if text is not None else ""
        
        # Truncate if too long
        if len(text) > max_length:
            text = text[:max_length]
        
        # Check for dangerous patterns
        cls._check_dangerous_patterns(text, "text")
        
        # Remove null bytes
        text = text.replace('\x00', '')
        
        return text.strip()

    @classmethod
    def validate_json_data(cls, data: Dict[str, Any], max_depth: int = 10) -> Dict[str, Any]:
        """
        Validate JSON data structure.
        
        Args:
            data: JSON data to validate
            max_depth: Maximum nesting depth
            
        Returns:
            Validated JSON data
            
        Raises:
            ValidationException: If data is invalid
        """
        if not isinstance(data, dict):
            raise ValidationException("Data must be a JSON object", field_name="data")
        
        def check_depth(obj, current_depth=0):
            if current_depth > max_depth:
                raise ValidationException(
                    f"JSON data too deeply nested (max depth: {max_depth})",
                    field_name="data"
                )
            
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if not isinstance(key, str):
                        raise ValidationException(
                            "JSON object keys must be strings",
                            field_name="data"
                        )
                    check_depth(value, current_depth + 1)
            elif isinstance(obj, list):
                for item in obj:
                    check_depth(item, current_depth + 1)
        
        check_depth(data)
        return data

    @classmethod
    def _check_dangerous_patterns(cls, text: str, field_name: str) -> None:
        """
        Check text for dangerous patterns.
        
        Args:
            text: Text to check
            field_name: Field name for error reporting
            
        Raises:
            ValidationException: If dangerous patterns are found
        """
        # Check for SQL injection patterns
        for pattern in cls.SQL_INJECTION_PATTERNS:
            if pattern.search(text):
                raise ValidationException(
                    "Input contains potentially dangerous SQL patterns",
                    field_name=field_name,
                    field_value=text
                )
        
        # Check for XSS patterns
        for pattern in cls.XSS_PATTERNS:
            if pattern.search(text):
                raise ValidationException(
                    "Input contains potentially dangerous script patterns",
                    field_name=field_name,
                    field_value=text
                )
        
        # Check for path traversal patterns
        for pattern in cls.PATH_TRAVERSAL_PATTERNS:
            if pattern.search(text):
                raise ValidationException(
                    "Input contains potentially dangerous path traversal patterns",
                    field_name=field_name,
                    field_value=text
                )


class SecureBaseModel(BaseModel):
    """Base Pydantic model with security validations."""

    @validator('*', pre=True)
    def sanitize_strings(cls, v):
        """Sanitize all string inputs."""
        if isinstance(v, str):
            return InputValidator.sanitize_string(v)
        return v

    class Config:
        # Prevent extra fields
        extra = "forbid"
        # Validate assignment
        validate_assignment = True
        # Use enum values
        use_enum_values = True
        # Maximum string length
        anystr_strip_whitespace = True
        # Validate default values
        validate_all = True


class SecureStringValidator:
    """Additional string validation utilities."""
    
    @staticmethod
    def validate_filename(filename: str) -> str:
        """
        Validate filename for security.
        
        Args:
            filename: Filename to validate
            
        Returns:
            Validated filename
            
        Raises:
            ValidationException: If filename is invalid
        """
        if not filename or not isinstance(filename, str):
            raise ValidationException("Filename is required", field_name="filename")
        
        filename = filename.strip()
        
        # Check for dangerous patterns
        dangerous_patterns = [
            r'\.\.', r'/', r'\\', r':', r'\*', r'\?', r'"', r'<', r'>', r'\|',
            r'CON', r'PRN', r'AUX', r'NUL', r'COM[1-9]', r'LPT[1-9]'
        ]
        
        for pattern in dangerous_patterns:
            if re.search(pattern, filename, re.IGNORECASE):
                raise ValidationException(
                    f"Filename contains invalid characters or patterns: {pattern}",
                    field_name="filename",
                    field_value=filename
                )
        
        # Check length
        if len(filename) > 255:
            raise ValidationException(
                "Filename too long (maximum 255 characters)",
                field_name="filename",
                field_value=filename
            )
        
        return filename
    
    @staticmethod
    def validate_command_injection(text: str) -> str:
        """
        Check for command injection patterns.
        
        Args:
            text: Text to validate
            
        Returns:
            Validated text
            
        Raises:
            ValidationException: If dangerous patterns found
        """
        if not isinstance(text, str):
            return text
        
        # Command injection patterns
        dangerous_patterns = [
            r'[;&|`$(){}[\]<>]',  # Shell metacharacters
            r'\\x[0-9a-fA-F]{2}',  # Hex encoding
            r'%[0-9a-fA-F]{2}',    # URL encoding
            r'\$\{.*\}',           # Variable expansion
            r'`.*`',               # Command substitution
            r'\$\(.*\)',           # Command substitution
        ]
        
        for pattern in dangerous_patterns:
            if re.search(pattern, text):
                raise ValidationException(
                    f"Input contains potentially dangerous command patterns",
                    field_name="text",
                    field_value=text
                )
        
        return text
    
    @staticmethod
    def validate_ldap_injection(text: str) -> str:
        """
        Check for LDAP injection patterns.
        
        Args:
            text: Text to validate
            
        Returns:
            Validated text
            
        Raises:
            ValidationException: If dangerous patterns found
        """
        if not isinstance(text, str):
            return text
        
        # LDAP injection patterns
        dangerous_chars = ['(', ')', '*', '\\', '/', '\x00']
        
        for char in dangerous_chars:
            if char in text:
                raise ValidationException(
                    f"Input contains potentially dangerous LDAP characters",
                    field_name="text",
                    field_value=text
                )
        
        return text