#!/bin/bash

# Security Test Runner Script
# This script runs comprehensive security tests for the scanner application

set -e

echo "🔒 Starting Security Test Suite"
echo "================================"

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

# Check if pytest is available
if ! command -v pytest &> /dev/null; then
    print_error "pytest is not installed. Please install it with: pip install pytest"
    exit 1
fi

# Set up test environment
print_status "Setting up test environment..."
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
export TESTING=true
export DATABASE_URL="sqlite:///./test_security.db"

# Create test database directory if it doesn't exist
mkdir -p tests/temp

# Run different categories of security tests
print_status "Running Input Validation Security Tests..."
pytest tests/security/test_security.py::TestInputValidation -v --tb=short

print_status "Running Database Security Tests..."
pytest tests/security/test_security.py::TestDatabaseSecurity -v --tb=short

print_status "Running API Security Tests..."
pytest tests/security/test_security.py::TestAPISecurity -v --tb=short

print_status "Running Rate Limiting Security Tests..."
pytest tests/security/test_security.py::TestRateLimitingSecurity -v --tb=short

print_status "Running Authentication Security Tests..."
pytest tests/security/test_security.py::TestAuthenticationSecurity -v --tb=short

print_status "Running Penetration Testing Scenarios..."
pytest tests/security/test_security.py::TestPenetrationScenarios -v --tb=short -m "not slow"

# Run all security tests with coverage
print_status "Running complete security test suite with coverage..."
pytest tests/security/ -v --cov=scanner --cov-report=html --cov-report=term-missing --tb=short -m security

# Run penetration tests separately (they might be slower)
print_status "Running penetration tests..."
pytest tests/security/ -v --tb=short -m penetration

# Generate security test report
print_status "Generating security test report..."
pytest tests/security/ --html=tests/temp/security_report.html --self-contained-html -m security

# Clean up test database
rm -f test_security.db

print_success "Security test suite completed!"
print_status "Coverage report available at: htmlcov/index.html"
print_status "Security test report available at: tests/temp/security_report.html"

echo ""
echo "🔒 Security Test Summary"
echo "======================="
echo "✅ Input validation tests"
echo "✅ Database security tests"
echo "✅ API security tests"
echo "✅ Rate limiting tests"
echo "✅ Authentication tests"
echo "✅ Penetration testing scenarios"
echo ""
print_success "All security tests completed successfully!"