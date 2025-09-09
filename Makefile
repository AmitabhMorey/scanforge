.PHONY: help install dev test lint format clean docker-build docker-up docker-down

help: ## Show this help message
	@echo 'Usage: make [target]'
	@echo ''
	@echo 'Targets:'
	@egrep '^(.+)\s*:.*?##\s*(.+)' $(MAKEFILE_LIST) | column -t -c 2 -s ':#'

install: ## Install dependencies
	pip install -r requirements.txt

dev: ## Install development dependencies
	pip install -r requirements.txt
	pre-commit install

test: ## Run tests
	pytest

test-cov: ## Run tests with coverage
	pytest --cov=scanner --cov-report=html --cov-report=term

lint: ## Run linting
	flake8 scanner tests
	mypy scanner

format: ## Format code
	black scanner tests
	isort scanner tests

clean: ## Clean up generated files
	find . -type f -name "*.pyc" -delete
	find . -type d -name "__pycache__" -delete
	rm -rf .coverage htmlcov/ .pytest_cache/ build/ dist/ *.egg-info/

docker-build: ## Build Docker image
	docker-compose build

docker-up: ## Start Docker containers
	docker-compose up -d

docker-down: ## Stop Docker containers
	docker-compose down

docker-logs: ## View Docker logs
	docker-compose logs -f

setup-env: ## Set up environment file
	cp .env.example .env
	@echo "Please edit .env file with your configuration"

init-db: ## Initialize database
	python -m scanner.database.init_db

run-dev: ## Run development server
	uvicorn scanner.main:app --reload --host 0.0.0.0 --port 8000