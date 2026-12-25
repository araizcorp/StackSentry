.PHONY: install dev test lint scan clean

install:
	./install.sh

dev:
	python3 -m venv .venv
	.venv/bin/python -m pip install -e '.[dev]'

test:
	PYTHONPATH=src .venv/bin/python -m pytest -q

lint:
	.venv/bin/python -m ruff check src tests

scan:
	.venv/bin/stacksentry scan https://example.com

clean:
	find . -type d \( -name __pycache__ -o -name .pytest_cache -o -name .ruff_cache \) -prune -exec rm -rf {} +

