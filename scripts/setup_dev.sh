#!/bin/bash

# Development environment setup script
set -e

echo "🚀 Setting up Network Scanner Development Environment"
echo "===================================================="

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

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

# Check Python version
print_status "Checking Python version..."
python_version=$(python3 --version 2>&1 | cut -d' ' -f2)
required_version="3.9"

if python3 -c "import sys; exit(0 if sys.version_info >= (3, 9) else 1)"; then
    print_success "Python $python_version is compatible"
else
    print_error "Python 3.9+ is required. Current version: $python_version"
    exit 1
fi

# Check if nmap is installed
print_status "Checking for nmap..."
if command -v nmap &> /dev/null; then
    nmap_version=$(nmap --version | head -n1)
    print_success "Found $nmap_version"
else
    print_warning "nmap not found. Please install nmap:"
    echo "  - macOS: brew install nmap"
    echo "  - Ubuntu/Debian: sudo apt-get install nmap"
    echo "  - CentOS/RHEL: sudo yum install nmap"
fi

# Create virtual environment
print_status "Creating virtual environment..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
    print_success "Virtual environment created"
else
    print_warning "Virtual environment already exists"
fi

# Activate virtual environment
print_status "Activating virtual environment..."
source venv/bin/activate

# Upgrade pip
print_status "Upgrading pip..."
pip install --upgrade pip

# Install dependencies
print_status "Installing Python dependencies..."
pip install -r requirements.txt

# Install development tools
print_status "Installing development tools..."
pip install pre-commit bandit safety

# Set up pre-commit hooks
print_status "Setting up pre-commit hooks..."
pre-commit install

# Create necessary directories
print_status "Creating project directories..."
mkdir -p logs
mkdir -p data
mkdir -p uploads

# Copy environment file
print_status "Setting up environment configuration..."
if [ ! -f ".env" ]; then
    cp .env.example .env
    print_success "Created .env file from template"
    print_warning "Please edit .env file with your configuration"
else
    print_warning ".env file already exists"
fi

# Initialize database
print_status "Initializing database..."
python -m scanner.database.init_db

# Run initial tests
print_status "Running initial test suite..."
if pytest tests/unit -x -q; then
    print_success "Initial tests passed"
else
    print_warning "Some tests failed - this is normal for initial setup"
fi

# Setup frontend (if Node.js is available)
if command -v node &> /dev/null; then
    print_status "Setting up frontend..."
    cd web
    
    if [ ! -f "package-lock.json" ]; then
        npm install
        print_success "Frontend dependencies installed"
    else
        print_warning "Frontend dependencies already installed"
    fi
    
    # Copy frontend environment file
    if [ ! -f ".env" ]; then
        cp .env.example .env
        print_success "Created frontend .env file"
    fi
    
    cd ..
else
    print_warning "Node.js not found. Frontend setup skipped."
    echo "  Install Node.js 18+ to set up the web dashboard"
fi

# Create development scripts
print_status "Creating development scripts..."

# Create run script
cat > run_dev.sh << 'EOF'
#!/bin/bash
source venv/bin/activate
uvicorn scanner.main:app --reload --host 0.0.0.0 --port 8000
EOF
chmod +x run_dev.sh

# Create frontend run script
cat > run_frontend.sh << 'EOF'
#!/bin/bash
cd web
npm run dev
EOF
chmod +x run_frontend.sh

print_success "Development scripts created:"
print_success "  - ./run_dev.sh (start backend)"
print_success "  - ./run_frontend.sh (start frontend)"

# Final setup summary
echo ""
echo "🎉 Development Environment Setup Complete!"
echo "=========================================="
echo ""
echo "📋 Next steps:"
echo "  1. Edit .env file with your configuration"
echo "  2. Start the backend: ./run_dev.sh"
echo "  3. Start the frontend: ./run_frontend.sh"
echo "  4. Visit http://localhost:3000 for the dashboard"
echo "  5. API documentation: http://localhost:8000/docs"
echo ""
echo "🔧 Useful commands:"
echo "  - Run tests: ./scripts/run_tests.sh"
echo "  - Format code: black scanner tests"
echo "  - Lint code: flake8 scanner tests"
echo "  - Type check: mypy scanner"
echo ""
print_success "Happy coding! 🚀"