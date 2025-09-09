# Operational Runbooks

This document contains step-by-step procedures for common operational tasks and incident response scenarios.

## Table of Contents

1. [Daily Operations](#daily-operations)
2. [Incident Response](#incident-response)
3. [Maintenance Procedures](#maintenance-procedures)
4. [Monitoring and Alerting](#monitoring-and-alerting)
5. [Backup and Recovery](#backup-and-recovery)
6. [Performance Tuning](#performance-tuning)
7. [Security Procedures](#security-procedures)

## Daily Operations

### Morning Health Check

**Frequency**: Daily at 9:00 AM  
**Duration**: 10 minutes  
**Owner**: Operations Team

#### Checklist

1. **Service Status Check**
   ```bash
   # Check all services are running
   docker-compose -f docker-compose.prod.yml ps
   
   # Expected: All services should show "Up" status
   ```

2. **Application Health Check**
   ```bash
   # Test application endpoints
   curl -f https://yourdomain.com/health
   curl -f https://yourdomain.com/status
   
   # Expected: HTTP 200 responses
   ```

3. **Database Health Check**
   ```bash
   # Check database connectivity
   docker-compose -f docker-compose.prod.yml exec db pg_isready -U scanner
   
   # Check active connections
   docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
   SELECT count(*) as active_connections FROM pg_stat_activity WHERE state = 'active';"
   
   # Expected: "accepting connections" and reasonable connection count
   ```

4. **Resource Usage Check**
   ```bash
   # Check system resources
   docker stats --no-stream
   
   # Check disk space
   df -h
   
   # Expected: CPU < 80%, Memory < 80%, Disk < 85%
   ```

5. **Log Review**
   ```bash
   # Check for errors in last 24 hours
   docker-compose -f docker-compose.prod.yml logs --since 24h | grep -i error
   
   # Check nginx access logs for anomalies
   docker-compose -f docker-compose.prod.yml logs nginx --since 24h | tail -100
   ```

#### Escalation

- If any check fails, follow the [Incident Response](#incident-response) procedures
- If resource usage is high, follow [Performance Issues](#performance-issues) runbook

### Backup Verification

**Frequency**: Daily at 10:00 AM  
**Duration**: 5 minutes  
**Owner**: Operations Team

#### Procedure

1. **Check Backup Status**
   ```bash
   # Verify last backup completed successfully
   docker-compose -f docker-compose.prod.yml logs backup --since 24h | grep -i "backup process completed"
   
   # List recent backups
   docker-compose -f docker-compose.prod.yml exec backup ls -la /backups/ | head -10
   ```

2. **Verify Backup Integrity**
   ```bash
   # Test latest backup file
   LATEST_BACKUP=$(docker-compose -f docker-compose.prod.yml exec backup ls -t /backups/scanner_backup_*.sql.gz | head -1)
   docker-compose -f docker-compose.prod.yml exec backup gzip -t "$LATEST_BACKUP"
   ```

3. **Check S3 Upload** (if configured)
   ```bash
   # Verify S3 backup upload
   aws s3 ls s3://your-backup-bucket/scanner-backups/ --recursive | tail -5
   ```

## Incident Response

### High-Level Incident Response Process

1. **Detect** - Identify the incident
2. **Assess** - Determine severity and impact
3. **Respond** - Take immediate action to contain
4. **Communicate** - Notify stakeholders
5. **Resolve** - Fix the root cause
6. **Review** - Post-incident analysis

### Application Down

**Severity**: Critical  
**Response Time**: Immediate  
**Owner**: On-call Engineer

#### Symptoms
- Health check endpoints returning errors
- Users unable to access the application
- Monitoring alerts firing

#### Investigation Steps

1. **Check Service Status**
   ```bash
   docker-compose -f docker-compose.prod.yml ps
   ```

2. **Check Application Logs**
   ```bash
   docker-compose -f docker-compose.prod.yml logs app --tail=100
   ```

3. **Check Dependencies**
   ```bash
   # Database
   docker-compose -f docker-compose.prod.yml exec db pg_isready
   
   # Redis
   docker-compose -f docker-compose.prod.yml exec redis redis-cli ping
   ```

#### Resolution Steps

1. **Restart Application**
   ```bash
   docker-compose -f docker-compose.prod.yml restart app
   ```

2. **If Database Issues**
   ```bash
   # Check database logs
   docker-compose -f docker-compose.prod.yml logs db --tail=50
   
   # Restart database if needed
   docker-compose -f docker-compose.prod.yml restart db
   ```

3. **If Complete System Failure**
   ```bash
   # Full system restart
   docker-compose -f docker-compose.prod.yml down
   docker-compose -f docker-compose.prod.yml up -d
   ```

#### Communication Template

```
INCIDENT: Scanner Application Down
STATUS: Investigating/Resolved
IMPACT: Users unable to access scanner application
ETA: [Estimated resolution time]
UPDATES: [Next update time]

Actions taken:
- [List actions]

Next steps:
- [List next steps]
```

### Database Performance Issues

**Severity**: High  
**Response Time**: 15 minutes  
**Owner**: Database Administrator

#### Symptoms
- Slow application response times
- Database connection timeouts
- High database CPU/memory usage

#### Investigation Steps

1. **Check Database Performance**
   ```bash
   # Check active queries
   docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
   SELECT pid, now() - pg_stat_activity.query_start AS duration, query 
   FROM pg_stat_activity 
   WHERE (now() - pg_stat_activity.query_start) > interval '5 minutes';"
   ```

2. **Check Resource Usage**
   ```bash
   # Database container resources
   docker stats scanner_db_prod --no-stream
   ```

3. **Check Slow Queries**
   ```bash
   docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
   SELECT query, calls, total_time, mean_time, rows
   FROM pg_stat_statements 
   ORDER BY total_time DESC 
   LIMIT 10;"
   ```

#### Resolution Steps

1. **Kill Long-Running Queries**
   ```bash
   # Identify and kill problematic queries
   docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
   SELECT pg_terminate_backend(pid) 
   FROM pg_stat_activity 
   WHERE (now() - pg_stat_activity.query_start) > interval '10 minutes';"
   ```

2. **Restart Database** (if necessary)
   ```bash
   docker-compose -f docker-compose.prod.yml restart db
   ```

3. **Scale Resources** (if needed)
   ```bash
   # Update docker-compose.prod.yml with more resources
   # Then restart the database service
   ```

### Security Incident

**Severity**: Critical  
**Response Time**: Immediate  
**Owner**: Security Team

#### Symptoms
- Unusual access patterns
- Failed authentication attempts
- Suspicious scan activities
- Security alerts from monitoring

#### Investigation Steps

1. **Check Access Logs**
   ```bash
   # Check nginx access logs for suspicious patterns
   docker-compose -f docker-compose.prod.yml logs nginx | grep -E "(40[1-4]|50[0-5])" | tail -100
   
   # Check authentication logs
   docker-compose -f docker-compose.prod.yml logs app | grep -i "auth\|login\|failed" | tail -50
   ```

2. **Check Active Sessions**
   ```bash
   # Check active user sessions (if session tracking is implemented)
   docker-compose -f docker-compose.prod.yml exec app python -c "
   from scanner.auth.utils import get_active_sessions
   print(get_active_sessions())
   "
   ```

3. **Check System Integrity**
   ```bash
   # Check for unauthorized changes
   docker-compose -f docker-compose.prod.yml exec app find /app -type f -newer /tmp/last_check
   ```

#### Response Steps

1. **Immediate Containment**
   ```bash
   # Block suspicious IPs (example)
   sudo ufw insert 1 deny from [SUSPICIOUS_IP]
   
   # Disable compromised user accounts
   docker-compose -f docker-compose.prod.yml exec app python -c "
   from scanner.auth.utils import disable_user
   disable_user('compromised_username')
   "
   ```

2. **Evidence Collection**
   ```bash
   # Collect logs
   docker-compose -f docker-compose.prod.yml logs > incident_logs_$(date +%Y%m%d_%H%M%S).txt
   
   # Create system snapshot
   docker-compose -f docker-compose.prod.yml exec app tar -czf /tmp/system_snapshot_$(date +%Y%m%d_%H%M%S).tar.gz /app
   ```

3. **System Hardening**
   ```bash
   # Force password reset for all users
   # Update security configurations
   # Apply security patches
   ```

## Maintenance Procedures

### Application Update

**Frequency**: As needed  
**Duration**: 30 minutes  
**Owner**: Development Team

#### Pre-Update Checklist

1. **Create Backup**
   ```bash
   docker-compose -f docker-compose.prod.yml exec backup /scripts/backup.sh
   ```

2. **Check System Resources**
   ```bash
   df -h
   docker system df
   ```

3. **Notify Users**
   ```bash
   # Send maintenance notification
   # Update status page
   ```

#### Update Procedure

1. **Pull Latest Code**
   ```bash
   git fetch origin
   git checkout main
   git pull origin main
   ```

2. **Build New Images**
   ```bash
   docker-compose -f docker-compose.prod.yml build --no-cache
   ```

3. **Run Database Migrations**
   ```bash
   docker-compose -f docker-compose.prod.yml run --rm app alembic upgrade head
   ```

4. **Deploy Update**
   ```bash
   docker-compose -f docker-compose.prod.yml up -d
   ```

5. **Verify Deployment**
   ```bash
   # Wait for services to start
   sleep 30
   
   # Check health
   curl -f https://yourdomain.com/health
   
   # Check logs for errors
   docker-compose -f docker-compose.prod.yml logs app --tail=50
   ```

#### Rollback Procedure

```bash
# If update fails, rollback to previous version
git checkout [PREVIOUS_COMMIT]
docker-compose -f docker-compose.prod.yml build --no-cache
docker-compose -f docker-compose.prod.yml up -d

# Restore database if needed
docker-compose -f docker-compose.prod.yml exec backup /scripts/restore.sh [BACKUP_FILE]
```

### SSL Certificate Renewal

**Frequency**: Every 60 days  
**Duration**: 10 minutes  
**Owner**: Operations Team

#### Procedure

1. **Check Certificate Expiration**
   ```bash
   openssl x509 -in docker/nginx/ssl/cert.pem -noout -dates
   ```

2. **Renew Certificate**
   ```bash
   # For Let's Encrypt
   sudo certbot renew --dry-run
   sudo certbot renew
   
   # Copy new certificates
   sudo cp /etc/letsencrypt/live/yourdomain.com/fullchain.pem docker/nginx/ssl/cert.pem
   sudo cp /etc/letsencrypt/live/yourdomain.com/privkey.pem docker/nginx/ssl/key.pem
   ```

3. **Restart Nginx**
   ```bash
   docker-compose -f docker-compose.prod.yml restart nginx
   ```

4. **Verify New Certificate**
   ```bash
   openssl s_client -connect yourdomain.com:443 -servername yourdomain.com | openssl x509 -noout -dates
   ```

## Monitoring and Alerting

### Alert Response Procedures

#### High CPU Usage Alert

**Threshold**: CPU > 80% for 5 minutes

1. **Investigate**
   ```bash
   # Check container CPU usage
   docker stats --no-stream
   
   # Check system processes
   top -p $(docker inspect -f '{{.State.Pid}}' scanner_app_prod)
   ```

2. **Identify Cause**
   ```bash
   # Check application logs for errors
   docker-compose -f docker-compose.prod.yml logs app --tail=100
   
   # Check for resource-intensive scans
   docker-compose -f docker-compose.prod.yml exec app python -c "
   from scanner.services.scan_manager import ScanManager
   sm = ScanManager()
   print(sm.list_running_scans())
   "
   ```

3. **Mitigate**
   ```bash
   # Scale application if needed
   docker-compose -f docker-compose.prod.yml up -d --scale app=2
   
   # Or restart application
   docker-compose -f docker-compose.prod.yml restart app
   ```

#### High Memory Usage Alert

**Threshold**: Memory > 85% for 5 minutes

1. **Investigate**
   ```bash
   # Check memory usage
   free -h
   docker stats --no-stream
   ```

2. **Clear Cache** (if safe)
   ```bash
   # Clear system cache
   sudo sync && sudo sysctl vm.drop_caches=3
   
   # Restart Redis to clear cache
   docker-compose -f docker-compose.prod.yml restart redis
   ```

3. **Scale Resources**
   ```bash
   # Add more memory to containers in docker-compose.prod.yml
   # Then restart services
   ```

#### Disk Space Alert

**Threshold**: Disk usage > 85%

1. **Investigate**
   ```bash
   # Check disk usage
   df -h
   du -sh /var/lib/docker/
   ```

2. **Clean Up**
   ```bash
   # Clean Docker resources
   docker system prune -f
   docker volume prune -f
   
   # Clean old logs
   docker-compose -f docker-compose.prod.yml logs --tail=0 app
   
   # Clean old backups
   find /backups -name "*.sql.gz" -mtime +30 -delete
   ```

3. **Expand Storage** (if needed)
   ```bash
   # Add more disk space to the system
   # Or configure log rotation
   ```

## Performance Tuning

### Database Optimization

#### Query Performance Analysis

```bash
# Enable query statistics
docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
"

# Analyze slow queries
docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
SELECT query, calls, total_time, mean_time, rows
FROM pg_stat_statements 
WHERE mean_time > 1000  -- queries taking more than 1 second
ORDER BY total_time DESC 
LIMIT 10;
"
```

#### Index Optimization

```bash
# Check missing indexes
docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
SELECT schemaname, tablename, attname, n_distinct, correlation 
FROM pg_stats 
WHERE schemaname = 'public' 
ORDER BY n_distinct DESC;
"

# Create indexes for frequently queried columns
docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_scan_results_timestamp ON scan_results(timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_scan_executions_status ON scan_executions(status);
"
```

### Application Performance

#### Connection Pool Tuning

```bash
# Monitor connection pool usage
docker-compose -f docker-compose.prod.yml logs app | grep -i "pool\|connection"

# Adjust pool settings in configuration
# DATABASE_POOL_SIZE=20
# DATABASE_MAX_OVERFLOW=30
```

#### Cache Optimization

```bash
# Monitor Redis cache hit rate
docker-compose -f docker-compose.prod.yml exec redis redis-cli info stats | grep keyspace

# Clear cache if needed
docker-compose -f docker-compose.prod.yml exec redis redis-cli flushall
```

## Security Procedures

### Security Audit

**Frequency**: Monthly  
**Duration**: 2 hours  
**Owner**: Security Team

#### Checklist

1. **Access Review**
   ```bash
   # Review user accounts
   docker-compose -f docker-compose.prod.yml exec app python -c "
   from scanner.auth.models import User
   from scanner.database.base import SessionLocal
   db = SessionLocal()
   users = db.query(User).all()
   for user in users:
       print(f'{user.username}: {user.role} - Active: {user.is_active}')
   "
   ```

2. **Log Analysis**
   ```bash
   # Check for suspicious activities
   docker-compose -f docker-compose.prod.yml logs nginx | grep -E "(40[1-4]|50[0-5])" | tail -100
   
   # Check failed authentication attempts
   docker-compose -f docker-compose.prod.yml logs app | grep -i "failed\|unauthorized" | tail -50
   ```

3. **Vulnerability Scan**
   ```bash
   # Scan Docker images
   docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
     aquasec/trivy image scanner_app_prod
   
   # Check for outdated packages
   docker-compose -f docker-compose.prod.yml exec app apt list --upgradable
   ```

4. **Configuration Review**
   ```bash
   # Check security configurations
   docker-compose -f docker-compose.prod.yml exec nginx nginx -T | grep -i ssl
   
   # Verify firewall rules
   sudo ufw status verbose
   ```

### Incident Documentation Template

```markdown
# Security Incident Report

**Incident ID**: INC-YYYY-MM-DD-XXX
**Date/Time**: [Incident timestamp]
**Severity**: [Critical/High/Medium/Low]
**Status**: [Open/Investigating/Resolved/Closed]

## Summary
[Brief description of the incident]

## Timeline
- **Detection**: [When was it detected]
- **Response**: [When response started]
- **Containment**: [When threat was contained]
- **Resolution**: [When incident was resolved]

## Impact
- **Systems Affected**: [List affected systems]
- **Data Compromised**: [Any data compromised]
- **Downtime**: [Duration of any downtime]

## Root Cause
[Description of what caused the incident]

## Actions Taken
1. [Action 1]
2. [Action 2]
3. [Action 3]

## Lessons Learned
- [Lesson 1]
- [Lesson 2]

## Preventive Measures
- [Measure 1]
- [Measure 2]

## Follow-up Actions
- [ ] [Action item 1]
- [ ] [Action item 2]
```

---

**Note**: This runbook should be reviewed and updated regularly based on operational experience and system changes. All procedures should be tested in a non-production environment before implementation.