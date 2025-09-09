#!/bin/bash

# Pre-commit code quality check script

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

# Function to check syntax
check_syntax() {
    log_info "Checking Python syntax..."
    
    local errors=0
    
    # Check all Python files for syntax errors
    while IFS= read -r -d '' file; do
        if ! python3 -m py_compile "$file" 2>/dev/null; then
            log_error "Syntax error in: $file"
            ((errors++))
        fi
    done < <(find . -name "*.py" -type f -print0)
    
    if [ $errors -eq 0 ]; then
        log_success "All Python files have valid syntax"
        return 0
    else
        log_error "Found $errors syntax errors"
        return 1
    fi
}

# Function to check imports
check_imports() {
    log_info "Checking for import issues..."
    
    # Check for common import problems
    local issues=0
    
    # Check for circular imports
    if grep -r "from scanner" scanner/ | grep -E "(from scanner\..*import.*scanner|import scanner\..*scanner)" >/dev/null 2>&1; then
        log_warning "Potential circular imports detected"
        ((issues++))
    fi
    
    # Check for missing __init__.py files (exclude __pycache__ directories)
    while IFS= read -r -d '' dir; do
        if [[ "$dir" != *"__pycache__"* ]] && [ ! -f "$dir/__init__.py" ]; then
            log_error "Missing __init__.py in: $dir"
            ((issues++))
        fi
    done < <(find scanner -type d -print0)
    
    if [ $issues -eq 0 ]; then
        log_success "Import structure looks good"
        return 0
    else
        log_warning "Found $issues import-related issues"
        return 0  # Don't fail on warnings
    fi
}

# Function to check file structure
check_file_structure() {
    log_info "Checking file structure..."
    
    local missing_files=()
    
    # Check for essential files
    essential_files=(
        "requirements.txt"
        "README.md"
        "scanner/__init__.py"
        "scanner/main.py"
        "scanner/config.py"
        "docker-compose.yml"
        "Dockerfile.prod"
    )
    
    for file in "${essential_files[@]}"; do
        if [ ! -f "$file" ]; then
            missing_files+=("$file")
        fi
    done
    
    if [ ${#missing_files[@]} -eq 0 ]; then
        log_success "All essential files present"
        return 0
    else
        log_error "Missing essential files:"
        for file in "${missing_files[@]}"; do
            log_error "  - $file"
        done
        return 1
    fi
}

# Function to check for common issues
check_common_issues() {
    log_info "Checking for common code issues..."
    
    local issues=0
    
    # Check for TODO/FIXME comments
    local todo_count=$(find . -name "*.py" -exec grep -l "TODO\|FIXME\|XXX\|HACK" {} \; 2>/dev/null | wc -l)
    if [ "$todo_count" -gt 0 ]; then
        log_warning "Found $todo_count files with TODO/FIXME comments"
    fi
    
    # Check for print statements (should use logging)
    local print_count=$(find scanner -name "*.py" -exec grep -l "print(" {} \; 2>/dev/null | wc -l)
    if [ "$print_count" -gt 0 ]; then
        log_warning "Found $print_count files with print() statements (consider using logging)"
    fi
    
    # Check for hardcoded secrets (exclude config defaults and test files)
    if grep -r -i "password.*=.*['\"][^\"']*[a-zA-Z0-9]{8,}[^\"']*['\"]" scanner/ --exclude="config.py" --exclude-dir="__pycache__" >/dev/null 2>&1; then
        log_error "Potential hardcoded passwords found"
        ((issues++))
    fi
    
    if grep -r -i "secret.*=.*['\"][^\"']*[a-zA-Z0-9]{16,}[^\"']*['\"]" scanner/ --exclude="config.py" --exclude-dir="__pycache__" >/dev/null 2>&1; then
        log_error "Potential hardcoded secrets found"
        ((issues++))
    fi
    
    if [ $issues -eq 0 ]; then
        log_success "No critical code issues found"
        return 0
    else
        log_error "Found $issues critical code issues"
        return 1
    fi
}

# Function to validate configuration files
check_config_files() {
    log_info "Validating configuration files..."
    
    local errors=0
    
    # Check requirements.txt
    if [ -f "requirements.txt" ]; then
        if [ ! -s "requirements.txt" ]; then
            log_error "requirements.txt is empty"
            ((errors++))
        else
            local req_count=$(wc -l < requirements.txt)
            log_success "requirements.txt has $req_count dependencies"
        fi
    fi
    
    # Check Docker files
    if [ -f "Dockerfile.prod" ]; then
        if ! grep -q "FROM python:" Dockerfile.prod; then
            log_error "Dockerfile.prod doesn't appear to be a valid Python Dockerfile"
            ((errors++))
        fi
    fi
    
    # Check docker-compose files
    if [ -f "docker-compose.yml" ]; then
        if ! grep -q "version:" docker-compose.yml; then
            log_error "docker-compose.yml missing version specification"
            ((errors++))
        fi
    fi
    
    if [ $errors -eq 0 ]; then
        log_success "Configuration files are valid"
        return 0
    else
        log_error "Found $errors configuration issues"
        return 1
    fi
}

# Function to check documentation
check_documentation() {
    log_info "Checking documentation..."
    
    local issues=0
    
    # Check README.md
    if [ -f "README.md" ]; then
        local readme_size=$(wc -c < README.md)
        if [ "$readme_size" -lt 1000 ]; then
            log_warning "README.md seems too short ($readme_size bytes)"
            ((issues++))
        else
            log_success "README.md looks comprehensive ($readme_size bytes)"
        fi
    else
        log_error "README.md is missing"
        ((issues++))
    fi
    
    # Check for docs directory
    if [ -d "docs" ]; then
        local doc_count=$(find docs -name "*.md" | wc -l)
        log_success "Found $doc_count documentation files"
    else
        log_warning "docs/ directory not found"
    fi
    
    return 0  # Don't fail on documentation issues
}

# Function to run basic tests
run_basic_tests() {
    log_info "Running basic tests..."
    
    # Check if pytest is available
    if command -v pytest >/dev/null 2>&1; then
        # Run a quick syntax check on test files
        if find tests -name "test_*.py" -exec python3 -m py_compile {} \; 2>/dev/null; then
            log_success "Test files have valid syntax"
        else
            log_error "Test files have syntax errors"
            return 1
        fi
    else
        log_warning "pytest not available, skipping test validation"
    fi
    
    return 0
}

# Main function
main() {
    log_info "🔍 Running Pre-commit Code Quality Check"
    log_info "======================================="
    echo ""
    
    local total_errors=0
    
    # Run all checks
    check_syntax || ((total_errors++))
    echo ""
    
    check_imports || ((total_errors++))
    echo ""
    
    check_file_structure || ((total_errors++))
    echo ""
    
    check_common_issues || ((total_errors++))
    echo ""
    
    check_config_files || ((total_errors++))
    echo ""
    
    check_documentation || ((total_errors++))
    echo ""
    
    run_basic_tests || ((total_errors++))
    echo ""
    
    # Final summary
    log_info "======================================="
    if [ $total_errors -eq 0 ]; then
        log_success "✅ All checks passed! Code is ready for commit."
        echo ""
        log_info "Next steps:"
        log_info "  1. git add ."
        log_info "  2. git commit -m 'Your commit message'"
        log_info "  3. git push origin main"
        exit 0
    else
        log_error "❌ Found $total_errors issues that need to be fixed before commit."
        echo ""
        log_info "Please fix the issues above and run this script again."
        exit 1
    fi
}

# Run main function
main "$@"