ifneq ($(OS),Windows_NT)
SHELL := /bin/sh
endif
PYTHON ?= python
VENV ?= .venv
ifeq ($(OS),Windows_NT)
VENV_BIN := $(subst /,\,$(VENV))\Scripts
PYTHON_BIN := $(VENV_BIN)\python.exe
else
VENV_BIN := $(VENV)/bin
PYTHON_BIN := $(VENV_BIN)/python
endif
APP := $(PYTHON_BIN) -m arif.cli
DB_URL ?= sqlite+aiosqlite:///./artf.db

.PHONY: setup install format precommit test lint check demo report dist clean docker

setup:
	$(PYTHON) -m venv $(VENV)
	$(PYTHON_BIN) -m pip install --upgrade pip
	$(PYTHON_BIN) -m pip install -e ".[dev]"

install:
	$(PYTHON_BIN) -m pip install -e ".[dev]"

format:
	$(PYTHON_BIN) -m ruff format arif tests scripts
	$(PYTHON_BIN) -m ruff check --fix arif tests scripts

precommit:
	$(PYTHON_BIN) -m pre_commit run --all-files

test:
	$(PYTHON_BIN) -m pytest -q

lint:
	$(PYTHON_BIN) -m ruff format --check arif tests scripts
	$(PYTHON_BIN) -m ruff check arif tests scripts
	$(PYTHON_BIN) -m mypy --strict arif

check: lint test

demo:
	$(PYTHON_BIN) -c "import shutil; shutil.rmtree('runs/demo', ignore_errors=True)"
	$(APP) run --campaign demo --target mock --max-nodes 200 --seed 1337 --policy beam --out ./runs --database-url "$(DB_URL)"

report:
	$(PYTHON_BIN) scripts/generate_report.py --latest --database-url "$(DB_URL)"

dist:
	$(PYTHON_BIN) -m build

clean:
	$(PYTHON_BIN) -c "import shutil; [shutil.rmtree(p, ignore_errors=True) for p in ('runs/demo', 'runs-pg', 'dist', 'build', 'artf.db', '.pytest_cache', '.mypy_cache', '.ruff_cache')]"

ifeq ($(OS),Windows_NT)
docker:
	docker compose up --build
else
docker:
	UID=$$(id -u) GID=$$(id -g) docker compose up --build
endif
