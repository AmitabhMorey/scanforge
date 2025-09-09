# Deployment Guide

This guide provides comprehensive instructions for deploying the Automated Network Scanner Suite in production environments.

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Production Deployment](#production-deployment)
3. [Configuration](#configuration)
4. [SSL/TLS Setup](#ssltls-setup)
5. [Database Setup](#database-setup)
6. [Monitoring Setup](#monitoring-setup)
7. [Backup and Recovery](#backup-and-recovery)
8. [Maintenance](#maintenance)
9. [Troubleshooting](#troubleshooting)

## Prerequisites

### System Requirements

- **Operating System**: Linux (Ubuntu 20.04+ or CentOS 8+ recommended)
- **CPU**: 4+ cores
- **RAM**: 8GB+ (16GB recommended for production)
- **Storage**: 100GB+ SSD storage
- **Network**: Static IP address and domain name

### Software Requirements

- Docker 20.10+
- Docker Compose 2.0+
- Git
- OpenSSL (for SSL certificate generation)

### Installation Commands

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install -y docker.io docker-compose-plugin git openssl

# CentOS/RHEL
sudo yum install -y docker docker-compose git openssl

# Start Docker service
sudo systemctl enable docker
sudo systemctl start docker

# Add user to docker group
sudo usermod -aG docker $USER
```

## Production Deployment

### 1. Clone Repository

```bash
git clone https://github.com/yourorg/automated-network-scanner.git
cd automated-network-scanner
```

### 2. Environment Configuration

```bash
# Copy production environment template
cp .env.prod.example .env.prod

# Edit configuration (see Configuration section below)
nano .env.prod
```

### 3. SSL Certificate Setup

#### Option A: Let's Encrypt (Recommended)

```bash
# Install Certbot
sudo apt install -y certbot

# Generate certificate
sudo certbot certonly --standalone -d yourdomain.com -d www.yourdomain.com

# Copy certificates
sudo mkdir -p docker/nginx/ssl
sudo cp /etc/letsencrypt/live/yourdomain.com/fullchain.pem docker/nginx/ssl/cert.pem
sudo cp /etc/letsencrypt/live/yourdomain.com/privkey.pem docker/nginx/ssl/key.pem
sudo chown -R $USER:$USER docker/nginx/ssl
```

#### Option B: Self-Signed Certificate (Development)

```bash
# Create SSL directory
mkdir -p docker/nginx/ssl

# Generate self-signed certificate
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout docker/nginx/ssl/key.pem \
    -out docker/nginx/ssl/cert.pem \
    -subj "/C=US/ST=State/L=City/O=Organization/CN=yourdomain.com"
```

### 4. Deploy Application

```bash
# Build and start services
docker-compose -f docker-compose.prod.yml up -d

# Check service status
docker-compose -f docker-compose.prod.yml ps

# View logs
docker-compose -f docker-compose.prod.yml logs -f
```

### 5. Initial Setup

```bash
# Create admin user (if not created automatically)
docker-compose -f docker-compose.prod.yml exec app python -c "
from scanner.auth.utils import create_admin_user
create_admin_user('admin', 'admin@yourdomain.com', 'your_secure_password')
"

# Run database migrations
docker-compose -f docker-compose.prod.yml exec app alembic upgrade head
```

## Configuration

### Environment Variables

Edit `.env.prod` with your production values:

```bash
# Database Configuration
POSTGRES_DB=scanner_prod
POSTGRES_USER=scanner
POSTGRES_PASSWORD=your_secure_database_password

# Security Configuration
SECRET_KEY=$(openssl rand -hex 32)
JWT_SECRET_KEY=$(openssl rand -hex 32)

# Domain Configuration
DOMAIN_NAME=yourdomain.com
CORS_ALLOW_ORIGINS=["https://yourdomain.com"]
TRUSTED_HOSTS=["yourdomain.com"]

# Email Configuration
SMTP_SERVER=smtp.yourdomain.com
SMTP_USERNAME=scanner@yourdomain.com
SMTP_PASSWORD=your_smtp_password
NOTIFICATION_RECIPIENTS=["admin@yourdomain.com"]

# API Keys
SHODAN_API_KEY=your_shodan_api_key

# Admin User
ADMIN_EMAIL=admin@yourdomain.com
ADMIN_PASSWORD=your_secure_admin_password
```

### Security Configuration

```bash
# Generate secure secrets
openssl rand -hex 32  # For SECRET_KEY
openssl rand -hex 32  # For JWT_SECRET_KEY

# Set strong passwords
POSTGRES_PASSWORD=$(openssl rand -base64 32)
REDIS_PASSWORD=$(openssl rand -base64 32)
ADMIN_PASSWORD=$(openssl rand -base64 16)
```

## SSL/TLS Setup

### Automatic Certificate Renewal

Create a cron job for Let's Encrypt renewal:

```bash
# Edit crontab
crontab -e

# Add renewal job (runs twice daily)
0 12 * * * /usr/bin/certbot renew --quiet --deploy-hook "docker-compose -f /path/to/docker-compose.prod.yml restart nginx"
```

### SSL Configuration Verification

```bash
# Test SSL configuration
openssl s_client -connect yourdomain.com:443 -servername yourdomain.com

# Check certificate expiration
openssl x509 -in docker/nginx/ssl/cert.pem -noout -dates
```

## Database Setup

### PostgreSQL Configuration

The production setup uses PostgreSQL with the following optimizations:

```sql
-- Connect to PostgreSQL
docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod

-- Optimize for production
ALTER SYSTEM SET shared_buffers = '256MB';
ALTER SYSTEM SET effective_cache_size = '1GB';
ALTER SYSTEM SET maintenance_work_mem = '64MB';
ALTER SYSTEM SET checkpoint_completion_target = 0.9;
ALTER SYSTEM SET wal_buffers = '16MB';
ALTER SYSTEM SET default_statistics_target = 100;

-- Reload configuration
SELECT pg_reload_conf();
```

### Database Backup Setup

Backups are automatically configured in the production setup:

```bash
# Manual backup
docker-compose -f docker-compose.prod.yml exec backup /scripts/backup.sh

# Restore from backup
docker-compose -f docker-compose.prod.yml exec backup /scripts/restore.sh backup_file.sql.gz

# List available backups
docker-compose -f docker-compose.prod.yml exec backup /scripts/restore.sh --list
```

## Monitoring Setup

### Prometheus and Grafana

The production setup includes monitoring with Prometheus and Grafana:

```bash
# Access Grafana dashboard
# URL: https://yourdomain.com:3000
# Username: admin
# Password: (set in GRAFANA_ADMIN_PASSWORD)

# Access Prometheus
# URL: https://yourdomain.com:9090
```

### Custom Dashboards

Import the provided Grafana dashboards:

1. Log into Grafana
2. Go to "+" → Import
3. Upload dashboard files from `docker/grafana/dashboards/`

### Alerting Setup

Configure alerting in Grafana:

```bash
# Edit notification channels
# Go to Alerting → Notification channels
# Add email, Slack, or webhook notifications
```

## Backup and Recovery

### Automated Backups

Backups run automatically based on the schedule:

```bash
# Default: Daily at 2 AM
BACKUP_SCHEDULE=0 2 * * *

# Retention: 30 days
BACKUP_RETENTION_DAYS=30
```

### Manual Backup

```bash
# Create immediate backup
docker-compose -f docker-compose.prod.yml exec backup /scripts/backup.sh

# Backup with S3 upload
docker-compose -f docker-compose.prod.yml exec backup /scripts/backup.sh --upload
```

### Disaster Recovery

```bash
# Stop application
docker-compose -f docker-compose.prod.yml down

# Restore database
docker-compose -f docker-compose.prod.yml up -d db
docker-compose -f docker-compose.prod.yml exec backup /scripts/restore.sh --force backup_file.sql.gz

# Start application
docker-compose -f docker-compose.prod.yml up -d
```

## Maintenance

### Regular Maintenance Tasks

#### Weekly Tasks

```bash
# Update system packages
sudo apt update && sudo apt upgrade -y

# Clean Docker images
docker system prune -f

# Check disk space
df -h

# Review logs
docker-compose -f docker-compose.prod.yml logs --tail=100
```

#### Monthly Tasks

```bash
# Update application
git pull origin main
docker-compose -f docker-compose.prod.yml build --no-cache
docker-compose -f docker-compose.prod.yml up -d

# Database maintenance
docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "VACUUM ANALYZE;"

# Certificate renewal check
certbot certificates
```

### Log Management

```bash
# View application logs
docker-compose -f docker-compose.prod.yml logs -f app

# View nginx logs
docker-compose -f docker-compose.prod.yml logs -f nginx

# View database logs
docker-compose -f docker-compose.prod.yml logs -f db

# Log rotation (automatic with Docker)
# Logs are automatically rotated based on Docker daemon configuration
```

### Performance Monitoring

```bash
# Check resource usage
docker stats

# Monitor database performance
docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
SELECT query, calls, total_time, mean_time 
FROM pg_stat_statements 
ORDER BY total_time DESC 
LIMIT 10;"

# Check application metrics
curl -s http://localhost:8000/metrics | grep scanner_
```

## Troubleshooting

### Common Issues

#### Application Won't Start

```bash
# Check logs
docker-compose -f docker-compose.prod.yml logs app

# Check environment variables
docker-compose -f docker-compose.prod.yml exec app env | grep -E "(DATABASE|SECRET|JWT)"

# Verify database connection
docker-compose -f docker-compose.prod.yml exec app python -c "
from scanner.database.base import engine
print(engine.execute('SELECT 1').scalar())
"
```

#### Database Connection Issues

```bash
# Check database status
docker-compose -f docker-compose.prod.yml exec db pg_isready -U scanner

# Check database logs
docker-compose -f docker-compose.prod.yml logs db

# Test connection
docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "SELECT version();"
```

#### SSL Certificate Issues

```bash
# Check certificate validity
openssl x509 -in docker/nginx/ssl/cert.pem -noout -text

# Test SSL connection
openssl s_client -connect yourdomain.com:443

# Check nginx configuration
docker-compose -f docker-compose.prod.yml exec nginx nginx -t
```

#### Performance Issues

```bash
# Check resource usage
docker stats

# Check database performance
docker-compose -f docker-compose.prod.yml exec db psql -U scanner -d scanner_prod -c "
SELECT * FROM pg_stat_activity WHERE state = 'active';"

# Check application metrics
curl http://localhost:8000/metrics
```

### Health Checks

```bash
# Application health
curl -f http://localhost:8000/health

# Database health
docker-compose -f docker-compose.prod.yml exec db pg_isready

# All services health
docker-compose -f docker-compose.prod.yml ps
```

### Emergency Procedures

#### Service Recovery

```bash
# Restart all services
docker-compose -f docker-compose.prod.yml restart

# Restart specific service
docker-compose -f docker-compose.prod.yml restart app

# Force recreate containers
docker-compose -f docker-compose.prod.yml up -d --force-recreate
```

#### Database Recovery

```bash
# Stop application
docker-compose -f docker-compose.prod.yml stop app

# Restore from latest backup
docker-compose -f docker-compose.prod.yml exec backup /scripts/restore.sh --force $(ls -t /backups/scanner_backup_*.sql.gz | head -1)

# Start application
docker-compose -f docker-compose.prod.yml start app
```

## Security Considerations

### Firewall Configuration

```bash
# Configure UFW (Ubuntu)
sudo ufw enable
sudo ufw allow 22/tcp    # SSH
sudo ufw allow 80/tcp    # HTTP
sudo ufw allow 443/tcp   # HTTPS
sudo ufw deny 5432/tcp   # PostgreSQL (internal only)
sudo ufw deny 6379/tcp   # Redis (internal only)
```

### Regular Security Updates

```bash
# Update system packages
sudo apt update && sudo apt upgrade -y

# Update Docker images
docker-compose -f docker-compose.prod.yml pull
docker-compose -f docker-compose.prod.yml up -d

# Security scan
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/trivy image scanner_app_prod
```

### Access Control

- Use strong passwords for all accounts
- Enable two-factor authentication where possible
- Regularly review user access and permissions
- Monitor access logs for suspicious activity
- Use VPN for administrative access

## Support

For additional support:

- **Documentation**: Check the `/docs` directory
- **Issues**: Create an issue on GitHub
- **Security**: Contact security@yourdomain.com
- **Emergency**: Follow the emergency procedures above