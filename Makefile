.PHONY: dev test format lint install

install:
	uv sync || pip install -r requirements-dev.txt

dev:
	./scripts/run_dev.sh

test:
	pytest tests -v

format:
	ruff format app tests scripts
	ruff check app tests scripts --fix

lint:
	ruff check app tests scripts
	ruff format --check app tests scripts
