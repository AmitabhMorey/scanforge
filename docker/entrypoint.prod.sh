#!/bin/bash

# Production entrypoint script for Automated Network Scanner Suite

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Wait for database to be ready
wait_for_db() {
    log_info "Waiting for database to be ready..."
    
    # Extract database connection details from DATABASE_URL
    if [[ $DATABASE_URL =~ postgresql://([^:]+):([^@]+)@([^:]+):([0-9]+)/(.+) ]]; then
        DB_HOST="${BASH_REMATCH[3]}"
        DB_PORT="${BASH_REMATCH[4]}"
        
        log_info "Checking PostgreSQL connection to ${DB_HOST}:${DB_PORT}..."
        
        # Wait for PostgreSQL to be ready
        for i in {1..30}; do
            if nc -z "$DB_HOST" "$DB_PORT"; then
                log_success "Database is ready!"
                return 0
            fi
            log_info "Waiting for database... (attempt $i/30)"
            sleep 2
        done
        
        log_error "Database is not ready after 60 seconds"
        exit 1
    else
        log_warning "Could not parse DATABASE_URL, skipping database check"
    fi
}

# Run database migrations
run_migrations() {
    log_info "Running database migrations..."
    
    if alembic upgrade head; then
        log_success "Database migrations completed successfully"
    else
        log_error "Database migrations failed"
        exit 1
    fi
}

# Create initial admin user if it doesn't exist
create_admin_user() {
    log_info "Checking for admin user..."
    
    python3 -c "
import os
import sys
sys.path.append('/app')

from scanner.database.base import SessionLocal
from scanner.auth.models import User
from scanner.auth.utils import get_password_hash

# Check if admin user exists
db = SessionLocal()
try:
    admin_user = db.query(User).filter(User.username == 'admin').first()
    if not admin_user:
        # Create admin user
        admin_password = os.getenv('ADMIN_PASSWORD', 'admin123')
        admin_user = User(
            username='admin',
            email=os.getenv('ADMIN_EMAIL', 'admin@example.com'),
            hashed_password=get_password_hash(admin_password),
            role='admin',
            is_active=True
        )
        db.add(admin_user)
        db.commit()
        print('Admin user created successfully')
    else:
        print('Admin user already exists')
finally:
    db.close()
"
    
    if [ $? -eq 0 ]; then
        log_success "Admin user setup completed"
    else
        log_error "Failed to setup admin user"
        exit 1
    fi
}

# Validate required environment variables
validate_environment() {
    log_info "Validating environment variables..."
    
    required_vars=(
        "DATABASE_URL"
        "SECRET_KEY"
        "JWT_SECRET_KEY"
    )
    
    missing_vars=()
    
    for var in "${required_vars[@]}"; do
        if [ -z "${!var}" ]; then
            missing_vars+=("$var")
        fi
    done
    
    if [ ${#missing_vars[@]} -ne 0 ]; then
        log_error "Missing required environment variables:"
        for var in "${missing_vars[@]}"; do
            log_error "  - $var"
        done
        exit 1
    fi
    
    log_success "Environment validation passed"
}

# Setup logging directory
setup_logging() {
    log_info "Setting up logging..."
    
    # Ensure log directory exists and has correct permissions
    mkdir -p /app/logs
    
    # Set log level from environment variable
    export LOG_LEVEL="${LOG_LEVEL:-INFO}"
    
    log_success "Logging setup completed"
}

# Cleanup function for graceful shutdown
cleanup() {
    log_info "Received shutdown signal, cleaning up..."
    
    # Kill any background processes
    jobs -p | xargs -r kill
    
    log_success "Cleanup completed"
    exit 0
}

# Set up signal handlers for graceful shutdown
trap cleanup SIGTERM SIGINT

# Main execution
main() {
    log_info "Starting Automated Network Scanner Suite..."
    log_info "Environment: ${ENVIRONMENT:-production}"
    
    # Validate environment
    validate_environment
    
    # Setup logging
    setup_logging
    
    # Wait for database (if using PostgreSQL)
    if [[ $DATABASE_URL == postgresql* ]]; then
        wait_for_db
    fi
    
    # Run database migrations
    run_migrations
    
    # Create admin user
    create_admin_user
    
    log_success "Initialization completed successfully"
    
    # Execute the main command
    log_info "Starting application with command: $@"
    exec "$@"
}

# Run main function with all arguments
main "$@"