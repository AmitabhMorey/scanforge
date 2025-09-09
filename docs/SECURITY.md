# Security Guide

This document outlines the security measures implemented in the Automated Network Scanner Suite and provides guidance for secure deployment and operation.

## Security Features

### 1. Input Validation and Sanitization

The application implements comprehensive input validation to prevent various injection attacks:

- **SQL Injection Prevention**: All database queries use parameterized statements and input validation
- **XSS Protection**: All user inputs are sanitized to remove dangerous script patterns
- **Path Traversal Prevention**: File paths and names are validated to prevent directory traversal attacks
- **Command Injection Prevention**: System commands are validated and sanitized
- **LDAP Injection Prevention**: LDAP queries are protected against injection attacks

### 2. Authentication and Authorization

- **JWT-based Authentication**: Secure token-based authentication with configurable expiration
- **Role-based Access Control**: Admin and Analyst roles with different permission levels
- **Password Security**: Bcrypt hashing with salt for password storage
- **Rate Limiting**: Protection against brute force attacks on authentication endpoints

### 3. API Security

- **Request Validation**: Comprehensive validation of all API requests using Pydantic models
- **Rate Limiting**: Configurable rate limits for API endpoints
- **CORS Configuration**: Proper Cross-Origin Resource Sharing configuration
- **Request Size Limits**: Protection against large payload attacks
- **JSON Depth Limits**: Prevention of deeply nested JSON attacks

### 4. Security Headers

The application sets comprehensive security headers:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `X-XSS-Protection: 1; mode=block`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- `Content-Security-Policy`: Restrictive CSP policy
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy`: Restrictive permissions policy

### 5. HTTPS Enforcement

- **HTTPS Redirect**: Automatic redirection from HTTP to HTTPS in production
- **HTTPS Enforcement**: Rejection of non-HTTPS requests in production
- **HSTS Headers**: HTTP Strict Transport Security headers

### 6. Database Security

- **Parameterized Queries**: All database operations use parameterized queries
- **Input Validation**: Database inputs are validated and sanitized
- **Access Control**: Database access is controlled through application layer
- **Query Validation**: Dynamic queries are validated against allowed tables and columns

## Configuration

### Environment Variables

Configure security settings using environment variables:

```bash
# Security Settings
ENFORCE_HTTPS=true
REDIRECT_HTTPS=true
SECRET_KEY=your-secret-key-here
JWT_SECRET_KEY=your-jwt-secret-key-here
JWT_EXPIRE_MINUTES=30

# Rate Limiting
RATE_LIMIT_REQUESTS_PER_MINUTE=100
RATE_LIMIT_REQUESTS_PER_HOUR=2000
AUTH_RATE_LIMIT_PER_MINUTE=5
AUTH_RATE_LIMIT_PER_HOUR=20

# Input Validation
MAX_TARGETS_PER_SCAN=1000
MAX_SCAN_NAME_LENGTH=100
MAX_DESCRIPTION_LENGTH=500
MAX_JSON_DEPTH=10

# CORS Settings (Production)
CORS_ALLOW_ORIGINS=["https://yourdomain.com"]
CORS_ALLOW_CREDENTIALS=true
TRUSTED_HOSTS=["yourdomain.com", "*.yourdomain.com"]
```

### Production Deployment

For production deployment, ensure:

1. **HTTPS Configuration**:
   ```bash
   ENFORCE_HTTPS=true
   REDIRECT_HTTPS=true
   ```

2. **Strong Secrets**:
   ```bash
   SECRET_KEY=$(openssl rand -hex 32)
   JWT_SECRET_KEY=$(openssl rand -hex 32)
   ```

3. **Restrictive CORS**:
   ```bash
   CORS_ALLOW_ORIGINS=["https://yourdomain.com"]
   TRUSTED_HOSTS=["yourdomain.com"]
   ```

4. **Database Security**:
   - Use PostgreSQL instead of SQLite for production
   - Configure database connection with SSL
   - Use database user with minimal required permissions

## Security Testing

### Running Security Tests

Execute the comprehensive security test suite:

```bash
# Run all security tests
./scripts/run_security_tests.sh

# Run specific security test categories
pytest tests/security/test_security.py::TestInputValidation -v
pytest tests/security/test_security.py::TestAPISecurity -v
pytest tests/security/test_security.py::TestPenetrationScenarios -v
```

### Security Scanning Tools

Use additional security scanning tools:

```bash
# Static code analysis for security issues
bandit -r scanner/

# Check for known vulnerabilities in dependencies
safety check

# Advanced static analysis
semgrep --config=auto scanner/
```

### Penetration Testing

The application includes penetration testing scenarios that test for:

- SQL Injection attacks
- XSS attacks
- Path traversal attacks
- Command injection attacks
- SSRF attacks
- XXE attacks
- NoSQL injection attacks
- LDAP injection attacks
- Timing attacks
- Information disclosure

## Security Best Practices

### For Administrators

1. **Regular Updates**: Keep all dependencies updated
2. **Security Monitoring**: Monitor logs for suspicious activity
3. **Access Control**: Regularly review user permissions
4. **Backup Security**: Ensure backups are encrypted and secure
5. **Network Security**: Use firewalls and network segmentation

### For Developers

1. **Input Validation**: Always validate and sanitize user inputs
2. **Parameterized Queries**: Never use string concatenation for SQL queries
3. **Error Handling**: Don't expose sensitive information in error messages
4. **Logging**: Log security events for monitoring
5. **Code Review**: Review code for security issues

### For Users

1. **Strong Passwords**: Use strong, unique passwords
2. **Regular Password Changes**: Change passwords regularly
3. **Secure Access**: Always access the application over HTTPS
4. **Session Management**: Log out when finished
5. **Suspicious Activity**: Report any suspicious activity

## Incident Response

### Security Incident Handling

1. **Detection**: Monitor logs and alerts for security incidents
2. **Containment**: Isolate affected systems
3. **Investigation**: Analyze the incident and determine impact
4. **Recovery**: Restore systems and data from secure backups
5. **Lessons Learned**: Update security measures based on findings

### Contact Information

For security issues or vulnerabilities:

- **Security Team**: security@yourcompany.com
- **Emergency Contact**: +1-XXX-XXX-XXXX

## Compliance

The application implements security controls that support compliance with:

- **OWASP Top 10**: Protection against common web application vulnerabilities
- **NIST Cybersecurity Framework**: Security controls aligned with NIST guidelines
- **ISO 27001**: Information security management practices

## Security Audit Log

The application maintains comprehensive audit logs including:

- Authentication attempts (successful and failed)
- Authorization decisions
- Administrative actions
- Configuration changes
- Scan operations
- Data access and modifications

Logs are structured in JSON format for easy analysis and include:

- Timestamp
- User ID and username
- Action performed
- Resource accessed
- IP address
- User agent
- Result (success/failure)

## Vulnerability Disclosure

If you discover a security vulnerability, please:

1. **Do not** disclose it publicly
2. Send details to security@yourcompany.com
3. Include steps to reproduce the issue
4. Allow reasonable time for response and fix
5. We will acknowledge receipt within 24 hours
6. We will provide updates on progress

## Security Checklist

### Pre-deployment Security Checklist

- [ ] All secrets are properly configured
- [ ] HTTPS is enforced
- [ ] Rate limiting is configured
- [ ] CORS is properly restricted
- [ ] Database is secured
- [ ] Security headers are enabled
- [ ] Input validation is comprehensive
- [ ] Error handling doesn't leak information
- [ ] Logging is configured
- [ ] Security tests pass
- [ ] Dependencies are up to date
- [ ] Static analysis tools pass

### Post-deployment Security Checklist

- [ ] Monitor security logs
- [ ] Regular security scans
- [ ] Dependency updates
- [ ] Access review
- [ ] Backup verification
- [ ] Incident response plan tested
- [ ] Security training completed
- [ ] Compliance requirements met

## References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [FastAPI Security](https://fastapi.tiangolo.com/tutorial/security/)
- [Pydantic Security](https://pydantic-docs.helpmanual.io/usage/validators/)
- [SQLAlchemy Security](https://docs.sqlalchemy.org/en/14/core/security.html)