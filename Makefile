PY ?= .venv/Scripts/python.exe
PORT ?= 8080
DB ?= data/assay.db
DATA ?= data
TOKEN_FILE ?= data/assay.token

.PHONY: venv install test lint scenarios bench seed serve compose-config compose-up compose-down

venv:
	python -m venv .venv
	$(PY) -m pip install -U pip
	$(PY) -m pip install -e ".[dev]"

install:
	$(PY) -m pip install -e ".[dev]"

test:
	$(PY) -m pytest tests -o addopts='' -q

lint:
	$(PY) -m pyflakes src/assay tests scripts

scenarios:
	$(PY) scripts/scenarios.py

seed:
	$(PY) -m assay.cli --db $(DB) --data $(DATA) seed

serve:
	ASSAY_DB=$(DB) ASSAY_DATA=$(DATA) $(PY) -m assay.cli --db $(DB) --data $(DATA) serve --host 127.0.0.1 --port $(PORT)

bench:
	$(PY) scripts/bench.py --base-url http://127.0.0.1:$(PORT) --token-file $(TOKEN_FILE) --concurrency 1,4,8

compose-config:
	docker compose config

compose-up:
	docker compose up --build -d

compose-down:
	docker compose down
