.PHONY: verify lint types test rates public lab install

export PATH := $(HOME)/.local/bin:$(PATH)

verify: lint types test rates public lab

install:
	python3 -m pip install --require-hashes -r requirements-dev.lock
	python3 -m pip install --no-deps -e .

lint:
	ruff check src tests validation
	ruff format --check src tests validation

types:
	mypy

test:
	pytest

rates:
	python3 validation/check_readme_rates.py

public:
	python3 validation/check_public.py

lab:
	bash validation/build_lab.sh
