#!/bin/bash

# Database restore script for Automated Network Scanner Suite

set -e

# Configuration
BACKUP_DIR="/backups"
LOG_FILE="/logs/restore.log"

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

# Usage information
usage() {
    echo "Usage: $0 [OPTIONS] <backup_file>"
    echo ""
    echo "Options:"
    echo "  -h, --help              Show this help message"
    echo "  -f, --force             Force restore without confirmation"
    echo "  -d, --download          Download backup from S3 first"
    echo "  -l, --list              List available backups"
    echo "  --dry-run               Show what would be restored without doing it"
    echo ""
    echo "Examples:"
    echo "  $0 scanner_backup_20231201_120000.sql.gz"
    echo "  $0 --download --force scanner_backup_20231201_120000.sql.gz"
    echo "  $0 --list"
    exit 1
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

# List available backups
list_backups() {
    log "Available local backups:"
    
    if ls "$BACKUP_DIR"/scanner_backup_*.sql* 1> /dev/null 2>&1; then
        for backup in "$BACKUP_DIR"/scanner_backup_*.sql*; do
            local size=$(du -h "$backup" | cut -f1)
            local date=$(stat -c %y "$backup" | cut -d' ' -f1,2 | cut -d'.' -f1)
            echo "  $(basename "$backup") ($size, $date)"
        done
    else
        echo "  No local backups found"
    fi
    
    # List S3 backups if configured
    if [ -n "$S3_BUCKET" ] && [ -n "$AWS_ACCESS_KEY_ID" ] && [ -n "$AWS_SECRET_ACCESS_KEY" ]; then
        log "Available S3 backups:"
        aws s3 ls "s3://$S3_BUCKET/scanner-backups/" | while read -r line; do
            echo "  $line"
        done
    fi
}

# Download backup from S3
download_from_s3() {
    local backup_name="$1"
    local local_path="$BACKUP_DIR/$backup_name"
    
    if [ -n "$S3_BUCKET" ] && [ -n "$AWS_ACCESS_KEY_ID" ] && [ -n "$AWS_SECRET_ACCESS_KEY" ]; then
        log "Downloading backup from S3: $backup_name"
        
        local s3_key="scanner-backups/$backup_name"
        
        if aws s3 cp "s3://$S3_BUCKET/$s3_key" "$local_path"; then
            log_success "Backup downloaded: $local_path"
            echo "$local_path"
        else
            log_error "Failed to download backup from S3"
            exit 1
        fi
    else
        log_error "S3 configuration not found"
        exit 1
    fi
}

# Verify backup file
verify_backup_file() {
    local backup_file="$1"
    
    log "Verifying backup file: $(basename "$backup_file")"
    
    # Check if file exists
    if [ ! -f "$backup_file" ]; then
        log_error "Backup file not found: $backup_file"
        return 1
    fi
    
    # Check if file is not empty
    if [ ! -s "$backup_file" ]; then
        log_error "Backup file is empty: $backup_file"
        return 1
    fi
    
    # Test compression if it's a gzipped file
    if [[ "$backup_file" == *.gz ]]; then
        if ! gzip -t "$backup_file"; then
            log_error "Backup file is corrupted (gzip test failed)"
            return 1
        fi
    fi
    
    log_success "Backup file verification passed"
    return 0
}

# Create database backup before restore
create_pre_restore_backup() {
    log "Creating pre-restore backup..."
    
    local timestamp=$(date +"%Y%m%d_%H%M%S")
    local backup_name="pre_restore_backup_${timestamp}.sql"
    local backup_path="$BACKUP_DIR/$backup_name"
    
    export PGPASSWORD="$POSTGRES_PASSWORD"
    
    if pg_dump -h "$POSTGRES_HOST" -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
        --verbose --no-password --format=custom --compress=9 \
        --file="$backup_path"; then
        
        log_success "Pre-restore backup created: $backup_path"
        echo "$backup_path"
    else
        log_error "Failed to create pre-restore backup"
        exit 1
    fi
}

# Restore database from backup
restore_database() {
    local backup_file="$1"
    local force="$2"
    local dry_run="$3"
    
    log "Starting database restore from: $(basename "$backup_file")"
    
    # Set PostgreSQL password
    export PGPASSWORD="$POSTGRES_PASSWORD"
    
    # Prepare restore command
    local restore_cmd
    if [[ "$backup_file" == *.gz ]]; then
        restore_cmd="gunzip -c '$backup_file' | pg_restore -h '$POSTGRES_HOST' -U '$POSTGRES_USER' -d '$POSTGRES_DB' --verbose --clean --if-exists --no-owner --no-privileges"
    else
        restore_cmd="pg_restore -h '$POSTGRES_HOST' -U '$POSTGRES_USER' -d '$POSTGRES_DB' --verbose --clean --if-exists --no-owner --no-privileges '$backup_file'"
    fi
    
    if [ "$dry_run" = "true" ]; then
        log "DRY RUN: Would execute: $restore_cmd"
        return 0
    fi
    
    # Confirmation prompt
    if [ "$force" != "true" ]; then
        echo ""
        log_warning "This will REPLACE the current database with the backup data!"
        log_warning "Database: $POSTGRES_DB on $POSTGRES_HOST"
        log_warning "Backup: $(basename "$backup_file")"
        echo ""
        read -p "Are you sure you want to continue? (yes/no): " -r
        if [[ ! $REPLY =~ ^[Yy][Ee][Ss]$ ]]; then
            log "Restore cancelled by user"
            exit 0
        fi
    fi
    
    # Create pre-restore backup
    local pre_restore_backup
    pre_restore_backup=$(create_pre_restore_backup)
    
    # Perform restore
    log "Executing restore command..."
    
    if [[ "$backup_file" == *.gz ]]; then
        if gunzip -c "$backup_file" | pg_restore -h "$POSTGRES_HOST" -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
            --verbose --clean --if-exists --no-owner --no-privileges; then
            log_success "Database restore completed successfully"
        else
            log_error "Database restore failed"
            log_warning "Pre-restore backup available at: $pre_restore_backup"
            exit 1
        fi
    else
        if pg_restore -h "$POSTGRES_HOST" -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
            --verbose --clean --if-exists --no-owner --no-privileges "$backup_file"; then
            log_success "Database restore completed successfully"
        else
            log_error "Database restore failed"
            log_warning "Pre-restore backup available at: $pre_restore_backup"
            exit 1
        fi
    fi
    
    log_success "Restore process completed"
    log "Pre-restore backup saved at: $pre_restore_backup"
}

# Main function
main() {
    local backup_file=""
    local force=false
    local download=false
    local list_only=false
    local dry_run=false
    
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            -h|--help)
                usage
                ;;
            -f|--force)
                force=true
                shift
                ;;
            -d|--download)
                download=true
                shift
                ;;
            -l|--list)
                list_only=true
                shift
                ;;
            --dry-run)
                dry_run=true
                shift
                ;;
            -*)
                log_error "Unknown option: $1"
                usage
                ;;
            *)
                backup_file="$1"
                shift
                ;;
        esac
    done
    
    # Check environment
    check_environment
    
    # Handle list option
    if [ "$list_only" = "true" ]; then
        list_backups
        exit 0
    fi
    
    # Validate backup file argument
    if [ -z "$backup_file" ]; then
        log_error "Backup file not specified"
        usage
    fi
    
    log "=== Starting restore process ==="
    
    # Download from S3 if requested
    if [ "$download" = "true" ]; then
        backup_file=$(download_from_s3 "$backup_file")
    else
        # Check if it's a relative path
        if [[ "$backup_file" != /* ]]; then
            backup_file="$BACKUP_DIR/$backup_file"
        fi
    fi
    
    # Verify backup file
    if ! verify_backup_file "$backup_file"; then
        exit 1
    fi
    
    # Perform restore
    restore_database "$backup_file" "$force" "$dry_run"
    
    log "=== Restore process finished ==="
}

# Run main function with all arguments
main "$@"