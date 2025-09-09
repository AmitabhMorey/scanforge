#!/bin/bash

# Database backup script for Automated Network Scanner Suite

set -e

# Configuration
BACKUP_DIR="/backups"
LOG_FILE="/logs/backup.log"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
BACKUP_NAME="scanner_backup_${TIMESTAMP}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Logging function
log() {
    echo -e "${BLUE}[$(date '+%Y-%m-%d %H:%M:%S')]${NC} $1" | tee -a "$LOG_FILE"
}

log_success() {
    echo -e "${GREEN}[$(date '+%Y-%m-%d %H:%M:%S')] SUCCESS:${NC} $1" | tee -a "$LOG_FILE"
}

log_error() {
    echo -e "${RED}[$(date '+%Y-%m-%d %H:%M:%S')] ERROR:${NC} $1" | tee -a "$LOG_FILE"
}

log_warning() {
    echo -e "${YELLOW}[$(date '+%Y-%m-%d %H:%M:%S')] WARNING:${NC} $1" | tee -a "$LOG_FILE"
}

# Check required environment variables
check_environment() {
    local required_vars=(
        "POSTGRES_HOST"
        "POSTGRES_DB"
        "POSTGRES_USER"
        "POSTGRES_PASSWORD"
    )
    
    for var in "${required_vars[@]}"; do
        if [ -z "${!var}" ]; then
            log_error "Required environment variable $var is not set"
            exit 1
        fi
    done
}

# Create backup directory if it doesn't exist
create_backup_dir() {
    if [ ! -d "$BACKUP_DIR" ]; then
        mkdir -p "$BACKUP_DIR"
        log "Created backup directory: $BACKUP_DIR"
    fi
}

# Perform database backup
backup_database() {
    log "Starting database backup: $BACKUP_NAME"
    
    local backup_file="${BACKUP_DIR}/${BACKUP_NAME}.sql"
    local compressed_file="${backup_file}.gz"
    
    # Set PostgreSQL password
    export PGPASSWORD="$POSTGRES_PASSWORD"
    
    # Perform backup
    if pg_dump -h "$POSTGRES_HOST" -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
        --verbose --no-password --format=custom --compress=9 \
        --file="$backup_file"; then
        
        log_success "Database backup completed: $backup_file"
        
        # Compress backup
        if gzip "$backup_file"; then
            log_success "Backup compressed: $compressed_file"
            echo "$compressed_file"
        else
            log_error "Failed to compress backup"
            echo "$backup_file"
        fi
    else
        log_error "Database backup failed"
        exit 1
    fi
}

# Upload backup to S3 (if configured)
upload_to_s3() {
    local backup_file="$1"
    
    if [ -n "$S3_BUCKET" ] && [ -n "$AWS_ACCESS_KEY_ID" ] && [ -n "$AWS_SECRET_ACCESS_KEY" ]; then
        log "Uploading backup to S3: s3://$S3_BUCKET/"
        
        local s3_key="scanner-backups/$(basename "$backup_file")"
        
        if aws s3 cp "$backup_file" "s3://$S3_BUCKET/$s3_key"; then
            log_success "Backup uploaded to S3: s3://$S3_BUCKET/$s3_key"
        else
            log_error "Failed to upload backup to S3"
        fi
    else
        log_warning "S3 configuration not found, skipping upload"
    fi
}

# Clean up old backups
cleanup_old_backups() {
    local retention_days="${BACKUP_RETENTION_DAYS:-30}"
    
    log "Cleaning up backups older than $retention_days days"
    
    # Clean local backups
    find "$BACKUP_DIR" -name "scanner_backup_*.sql*" -type f -mtime +$retention_days -delete
    
    local deleted_count=$(find "$BACKUP_DIR" -name "scanner_backup_*.sql*" -type f -mtime +$retention_days | wc -l)
    if [ "$deleted_count" -gt 0 ]; then
        log_success "Deleted $deleted_count old local backups"
    fi
    
    # Clean S3 backups (if configured)
    if [ -n "$S3_BUCKET" ] && [ -n "$AWS_ACCESS_KEY_ID" ] && [ -n "$AWS_SECRET_ACCESS_KEY" ]; then
        local cutoff_date=$(date -d "$retention_days days ago" +%Y-%m-%d)
        
        aws s3 ls "s3://$S3_BUCKET/scanner-backups/" | while read -r line; do
            local file_date=$(echo "$line" | awk '{print $1}')
            local file_name=$(echo "$line" | awk '{print $4}')
            
            if [[ "$file_date" < "$cutoff_date" ]]; then
                aws s3 rm "s3://$S3_BUCKET/scanner-backups/$file_name"
                log "Deleted old S3 backup: $file_name"
            fi
        done
    fi
}

# Verify backup integrity
verify_backup() {
    local backup_file="$1"
    
    log "Verifying backup integrity: $(basename "$backup_file")"
    
    # Check if file exists and is not empty
    if [ ! -f "$backup_file" ] || [ ! -s "$backup_file" ]; then
        log_error "Backup file is missing or empty"
        return 1
    fi
    
    # For compressed files, test the compression
    if [[ "$backup_file" == *.gz ]]; then
        if gzip -t "$backup_file"; then
            log_success "Backup compression is valid"
        else
            log_error "Backup compression is corrupted"
            return 1
        fi
    fi
    
    # Test PostgreSQL dump format (if not compressed)
    if [[ "$backup_file" == *.sql ]] && ! [[ "$backup_file" == *.gz ]]; then
        export PGPASSWORD="$POSTGRES_PASSWORD"
        if pg_restore --list "$backup_file" > /dev/null 2>&1; then
            log_success "Backup format is valid"
        else
            log_error "Backup format is invalid"
            return 1
        fi
    fi
    
    return 0
}

# Send notification about backup status
send_notification() {
    local status="$1"
    local backup_file="$2"
    
    if [ -n "$NOTIFICATION_WEBHOOK" ]; then
        local message
        if [ "$status" = "success" ]; then
            message="✅ Database backup completed successfully: $(basename "$backup_file")"
        else
            message="❌ Database backup failed"
        fi
        
        curl -X POST "$NOTIFICATION_WEBHOOK" \
            -H "Content-Type: application/json" \
            -d "{\"text\": \"$message\"}" \
            > /dev/null 2>&1 || log_warning "Failed to send notification"
    fi
}

# Main backup function
main() {
    log "=== Starting backup process ==="
    
    # Check environment
    check_environment
    
    # Create backup directory
    create_backup_dir
    
    # Perform backup
    local backup_file
    backup_file=$(backup_database)
    
    # Verify backup
    if verify_backup "$backup_file"; then
        log_success "Backup verification passed"
        
        # Upload to S3
        upload_to_s3 "$backup_file"
        
        # Send success notification
        send_notification "success" "$backup_file"
        
        # Clean up old backups
        cleanup_old_backups
        
        log_success "Backup process completed successfully"
    else
        log_error "Backup verification failed"
        send_notification "failure"
        exit 1
    fi
    
    log "=== Backup process finished ==="
}

# Run main function
main "$@"