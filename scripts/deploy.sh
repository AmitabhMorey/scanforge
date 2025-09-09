#!/bin/bash

# Production deployment script for Automated Network Scanner Suite

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
COMPOSE_FILE="docker-compose.prod.yml"
ENV_FILE=".env.prod"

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

# Function to check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Function to check prerequisites
check_prerequisites() {
    log_info "Checking prerequisites..."
    
    # Check Docker
    if ! command_exists docker; then
        log_error "Docker is not installed. Please install Docker first."
        exit 1
    fi
    
    # Check Docker Compose
    if ! command_exists docker-compose && ! docker compose version >/dev/null 2>&1; then
        log_error "Docker Compose is not installed. Please install Docker Compose first."
        exit 1
    fi
    
    # Check if running as root
    if [ "$EUID" -eq 0 ]; then
        log_warning "Running as root. Consider using a non-root user with Docker permissions."
    fi
    
    # Check environment file
    if [ ! -f "$PROJECT_DIR/$ENV_FILE" ]; then
        log_error "Environment file $ENV_FILE not found. Please create it from .env.prod.example"
        exit 1
    fi
    
    log_success "Prerequisites check passed"
}

# Function to validate environment configuration
validate_environment() {
    log_info "Validating environment configuration..."
    
    # Source environment file
    set -a
    source "$PROJECT_DIR/$ENV_FILE"
    set +a
    
    # Check required variables
    required_vars=(
        "POSTGRES_PASSWORD"
        "SECRET_KEY"
        "JWT_SECRET_KEY"
        "ADMIN_PASSWORD"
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
    
    # Check secret key lengths
    if [ ${#SECRET_KEY} -lt 32 ]; then
        log_error "SECRET_KEY must be at least 32 characters long"
        exit 1
    fi
    
    if [ ${#JWT_SECRET_KEY} -lt 32 ]; then
        log_error "JWT_SECRET_KEY must be at least 32 characters long"
        exit 1
    fi
    
    log_success "Environment validation passed"
}

# Function to check SSL certificates
check_ssl_certificates() {
    log_info "Checking SSL certificates..."
    
    local cert_path="$PROJECT_DIR/docker/nginx/ssl/cert.pem"
    local key_path="$PROJECT_DIR/docker/nginx/ssl/key.pem"
    
    if [ ! -f "$cert_path" ] || [ ! -f "$key_path" ]; then
        log_warning "SSL certificates not found. Generating self-signed certificates..."
        
        # Create SSL directory
        mkdir -p "$PROJECT_DIR/docker/nginx/ssl"
        
        # Generate self-signed certificate
        openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
            -keyout "$key_path" \
            -out "$cert_path" \
            -subj "/C=US/ST=State/L=City/O=Organization/CN=${DOMAIN_NAME:-localhost}" \
            >/dev/null 2>&1
        
        log_warning "Self-signed certificates generated. Consider using Let's Encrypt for production."
    else
        # Check certificate expiration
        local expiry_date=$(openssl x509 -in "$cert_path" -noout -enddate | cut -d= -f2)
        local expiry_epoch=$(date -d "$expiry_date" +%s)
        local current_epoch=$(date +%s)
        local days_until_expiry=$(( (expiry_epoch - current_epoch) / 86400 ))
        
        if [ $days_until_expiry -lt 30 ]; then
            log_warning "SSL certificate expires in $days_until_expiry days. Consider renewal."
        else
            log_success "SSL certificates are valid"
        fi
    fi
}

# Function to create backup before deployment
create_backup() {
    log_info "Creating pre-deployment backup..."
    
    # Check if database is running
    if docker-compose -f "$PROJECT_DIR/$COMPOSE_FILE" ps db | grep -q "Up"; then
        # Create backup
        docker-compose -f "$PROJECT_DIR/$COMPOSE_FILE" exec -T backup /scripts/backup.sh
        log_success "Pre-deployment backup created"
    else
        log_info "Database not running, skipping backup"
    fi
}

# Function to pull latest code
pull_latest_code() {
    log_info "Pulling latest code..."
    
    cd "$PROJECT_DIR"
    
    # Check if git repository
    if [ -d ".git" ]; then
        # Stash any local changes
        git stash push -m "Pre-deployment stash $(date)"
        
        # Pull latest changes
        git fetch origin
        git checkout main
        git pull origin main
        
        log_success "Latest code pulled"
    else
        log_warning "Not a git repository, skipping code pull"
    fi
}

# Function to build Docker images
build_images() {
    log_info "Building Docker images..."
    
    cd "$PROJECT_DIR"
    
    # Build images with no cache for production
    docker-compose -f "$COMPOSE_FILE" build --no-cache
    
    log_success "Docker images built"
}

# Function to run database migrations
run_migrations() {
    log_info "Running database migrations..."
    
    cd "$PROJECT_DIR"
    
    # Start database if not running
    docker-compose -f "$COMPOSE_FILE" up -d db
    
    # Wait for database to be ready
    log_info "Waiting for database to be ready..."
    for i in {1..30}; do
        if docker-compose -f "$COMPOSE_FILE" exec -T db pg_isready -U "${POSTGRES_USER:-scanner}" >/dev/null 2>&1; then
            break
        fi
        sleep 2
    done
    
    # Run migrations
    docker-compose -f "$COMPOSE_FILE" run --rm app alembic upgrade head
    
    log_success "Database migrations completed"
}

# Function to deploy application
deploy_application() {
    log_info "Deploying application..."
    
    cd "$PROJECT_DIR"
    
    # Deploy all services
    docker-compose -f "$COMPOSE_FILE" up -d
    
    # Wait for services to start
    log_info "Waiting for services to start..."
    sleep 30
    
    log_success "Application deployed"
}

# Function to verify deployment
verify_deployment() {
    log_info "Verifying deployment..."
    
    cd "$PROJECT_DIR"
    
    # Check service status
    local failed_services=()
    while IFS= read -r line; do
        if [[ $line == *"Exit"* ]] || [[ $line == *"Restarting"* ]]; then
            failed_services+=("$(echo "$line" | awk '{print $1}')")
        fi
    done < <(docker-compose -f "$COMPOSE_FILE" ps)
    
    if [ ${#failed_services[@]} -ne 0 ]; then
        log_error "Some services failed to start:"
        for service in "${failed_services[@]}"; do
            log_error "  - $service"
        done
        return 1
    fi
    
    # Test health endpoints
    local max_attempts=10
    local attempt=1
    
    while [ $attempt -le $max_attempts ]; do
        log_info "Testing health endpoint (attempt $attempt/$max_attempts)..."
        
        if curl -f -s http://localhost:8000/health >/dev/null 2>&1; then
            log_success "Health check passed"
            break
        fi
        
        if [ $attempt -eq $max_attempts ]; then
            log_error "Health check failed after $max_attempts attempts"
            return 1
        fi
        
        sleep 10
        ((attempt++))
    done
    
    # Check logs for errors
    local error_count=$(docker-compose -f "$COMPOSE_FILE" logs --tail=50 | grep -i error | wc -l)
    if [ "$error_count" -gt 0 ]; then
        log_warning "Found $error_count error messages in recent logs"
    fi
    
    log_success "Deployment verification passed"
}

# Function to show deployment status
show_status() {
    log_info "Deployment Status:"
    echo ""
    
    cd "$PROJECT_DIR"
    
    # Show service status
    docker-compose -f "$COMPOSE_FILE" ps
    echo ""
    
    # Show resource usage
    log_info "Resource Usage:"
    docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}"
    echo ""
    
    # Show endpoints
    log_info "Available Endpoints:"
    echo "  - Application: https://${DOMAIN_NAME:-localhost}"
    echo "  - Health Check: https://${DOMAIN_NAME:-localhost}/health"
    echo "  - API Documentation: https://${DOMAIN_NAME:-localhost}/docs (if enabled)"
    echo "  - Grafana: https://${DOMAIN_NAME:-localhost}:3000"
    echo "  - Prometheus: https://${DOMAIN_NAME:-localhost}:9090"
}

# Function to rollback deployment
rollback_deployment() {
    log_warning "Rolling back deployment..."
    
    cd "$PROJECT_DIR"
    
    # Stop current services
    docker-compose -f "$COMPOSE_FILE" down
    
    # Restore from backup if available
    local latest_backup=$(ls -t backups/scanner_backup_*.sql.gz 2>/dev/null | head -1)
    if [ -n "$latest_backup" ]; then
        log_info "Restoring from backup: $latest_backup"
        docker-compose -f "$COMPOSE_FILE" up -d db
        sleep 10
        docker-compose -f "$COMPOSE_FILE" exec -T backup /scripts/restore.sh --force "$latest_backup"
    fi
    
    # Revert to previous git commit
    if [ -d ".git" ]; then
        git reset --hard HEAD~1
        docker-compose -f "$COMPOSE_FILE" build --no-cache
    fi
    
    # Start services
    docker-compose -f "$COMPOSE_FILE" up -d
    
    log_warning "Rollback completed"
}

# Function to show usage
usage() {
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  -h, --help              Show this help message"
    echo "  -c, --check             Only run checks without deploying"
    echo "  -b, --backup            Create backup before deployment"
    echo "  -n, --no-build          Skip building Docker images"
    echo "  -m, --no-migrate        Skip database migrations"
    echo "  -v, --verify-only       Only verify existing deployment"
    echo "  -r, --rollback          Rollback to previous deployment"
    echo "  -s, --status            Show deployment status"
    echo "  --force                 Force deployment without confirmation"
    echo ""
    echo "Examples:"
    echo "  $0                      Full deployment with all steps"
    echo "  $0 --check             Check prerequisites and configuration"
    echo "  $0 --backup            Deploy with pre-deployment backup"
    echo "  $0 --rollback          Rollback to previous version"
}

# Main deployment function
main() {
    local check_only=false
    local create_backup_flag=false
    local no_build=false
    local no_migrate=false
    local verify_only=false
    local rollback=false
    local status_only=false
    local force=false
    
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            -h|--help)
                usage
                exit 0
                ;;
            -c|--check)
                check_only=true
                shift
                ;;
            -b|--backup)
                create_backup_flag=true
                shift
                ;;
            -n|--no-build)
                no_build=true
                shift
                ;;
            -m|--no-migrate)
                no_migrate=true
                shift
                ;;
            -v|--verify-only)
                verify_only=true
                shift
                ;;
            -r|--rollback)
                rollback=true
                shift
                ;;
            -s|--status)
                status_only=true
                shift
                ;;
            --force)
                force=true
                shift
                ;;
            *)
                log_error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done
    
    log_info "=== Automated Network Scanner Suite Deployment ==="
    log_info "Environment: Production"
    log_info "Timestamp: $(date)"
    echo ""
    
    # Change to project directory
    cd "$PROJECT_DIR"
    
    # Handle special modes
    if [ "$status_only" = true ]; then
        show_status
        exit 0
    fi
    
    if [ "$rollback" = true ]; then
        if [ "$force" != true ]; then
            read -p "Are you sure you want to rollback? (yes/no): " -r
            if [[ ! $REPLY =~ ^[Yy][Ee][Ss]$ ]]; then
                log_info "Rollback cancelled"
                exit 0
            fi
        fi
        rollback_deployment
        exit 0
    fi
    
    # Run checks
    check_prerequisites
    validate_environment
    check_ssl_certificates
    
    if [ "$check_only" = true ]; then
        log_success "All checks passed"
        exit 0
    fi
    
    if [ "$verify_only" = true ]; then
        verify_deployment
        exit 0
    fi
    
    # Confirmation prompt
    if [ "$force" != true ]; then
        echo ""
        log_warning "This will deploy the application to production"
        read -p "Are you sure you want to continue? (yes/no): " -r
        if [[ ! $REPLY =~ ^[Yy][Ee][Ss]$ ]]; then
            log_info "Deployment cancelled"
            exit 0
        fi
        echo ""
    fi
    
    # Deployment steps
    if [ "$create_backup_flag" = true ]; then
        create_backup
    fi
    
    pull_latest_code
    
    if [ "$no_build" != true ]; then
        build_images
    fi
    
    if [ "$no_migrate" != true ]; then
        run_migrations
    fi
    
    deploy_application
    
    # Verify deployment
    if verify_deployment; then
        log_success "=== Deployment completed successfully ==="
        show_status
    else
        log_error "=== Deployment verification failed ==="
        log_error "Check logs for details: docker-compose -f $COMPOSE_FILE logs"
        exit 1
    fi
}

# Trap errors and provide cleanup
trap 'log_error "Deployment failed at line $LINENO"' ERR

# Run main function with all arguments
main "$@"