IMAGE ?= netscan:local
PYTHON ?= python

.PHONY: help install test lint fmt demo docker-build smoke clean

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install: ## install the package plus dev tools into the current environment
	$(PYTHON) -m pip install -e . -r requirements-dev.txt

test: ## run the test suite
	$(PYTHON) -m pytest

lint: ## ruff check + format check
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

fmt: ## apply ruff fixes and formatting
	$(PYTHON) -m ruff check --fix .
	$(PYTHON) -m ruff format .

demo: ## start local test services, scan them, regenerate examples/sample-report.md
	$(PYTHON) scripts/demo_scan.py

docker-build: ## build the image
	docker build -t $(IMAGE) .

smoke: ## build the image and scan a local test service with it
	./scripts/smoke_test.sh $(IMAGE)

clean:
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
