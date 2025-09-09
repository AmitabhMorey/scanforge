#!/bin/bash

# Test runner script for the Network Scanner Suite
set -e

echo "🧪 Running Network Scanner Test Suite"
echo "======================================"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if virtual environment is activated
if [[ "$VIRTUAL_ENV" == "" ]]; then
    print_warning "Virtual environment not detected. Consider activating one."
fi

# Install dependencies if needed
if [ "$1" == "--install" ]; then
    print_status "Installing dependencies..."
    pip install -r requirements.txt
fi

# Create logs directory
mkdir -p logs

# Run linting
print_status "Running code quality checks..."
echo "----------------------------------------"

print_status "Checking code formatting with black..."
if black --check scanner tests; then
    print_success "Code formatting is correct"
else
    print_error "Code formatting issues found. Run 'black scanner tests' to fix."
    exit 1
fi

print_status "Running flake8 linting..."
if flake8 scanner tests --count --statistics; then
    print_success "Linting passed"
else
    print_error "Linting issues found"
    exit 1
fi

print_status "Running type checking with mypy..."
if mypy scanner --ignore-missing-imports; then
    print_success "Type checking passed"
else
    print_warning "Type checking issues found"
fi

# Run security checks
print_status "Running security checks..."
echo "----------------------------------------"

if command -v bandit &> /dev/null; then
    print_status "Running bandit security scan..."
    bandit -r scanner -f json -o logs/bandit-report.json || true
    print_success "Security scan completed (check logs/bandit-report.json)"
else
    print_warning "Bandit not installed. Install with: pip install bandit"
fi

# Run tests
print_status "Running test suite..."
echo "----------------------------------------"

# Unit tests
print_status "Running unit tests..."
if pytest tests/unit -v --cov=scanner --cov-report=term-missing --cov-report=html:htmlcov --cov-report=xml:coverage.xml -m "not slow"; then
    print_success "Unit tests passed"
else
    print_error "Unit tests failed"
    exit 1
fi

# Integration tests
print_status "Running integration tests..."
if pytest tests/integration -v -m "not slow"; then
    print_success "Integration tests passed"
else
    print_error "Integration tests failed"
    exit 1
fi

# Security tests
print_status "Running security tests..."
if pytest tests/security -v; then
    print_success "Security tests passed"
else
    print_error "Security tests failed"
    exit 1
fi

# Performance tests (optional)
if [ "$1" == "--performance" ] || [ "$2" == "--performance" ]; then
    print_status "Running performance tests..."
    if pytest tests/performance -v --benchmark-only --benchmark-json=logs/benchmark.json; then
        print_success "Performance tests passed"
    else
        print_warning "Performance tests had issues"
    fi
fi

# Generate coverage report
print_status "Generating coverage report..."
if command -v coverage &> /dev/null; then
    coverage report --show-missing
    coverage html -d htmlcov
    print_success "Coverage report generated in htmlcov/"
fi

# Test summary
echo ""
echo "🎉 Test Suite Summary"
echo "===================="
print_success "All tests completed successfully!"
echo ""
echo "📊 Reports generated:"
echo "  - Coverage: htmlcov/index.html"
echo "  - Security: logs/bandit-report.json"
if [ -f "logs/benchmark.json" ]; then
    echo "  - Performance: logs/benchmark.json"
fi
echo ""
print_status "Test suite completed successfully! 🚀"