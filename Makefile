.PHONY: install typecheck build test python-test benchmark compose-up compose-down clean

install:
	npm ci
	UV_CACHE_DIR=$$(pwd)/.uv-cache uv sync --project python --all-packages --locked

typecheck:
	npm run typecheck

build:
	npm run build

test:
	npm test
	UV_CACHE_DIR=$$(pwd)/.uv-cache uv run --project python pytest -q

python-test:
	UV_CACHE_DIR=$$(pwd)/.uv-cache uv run --project python ruff check python/ostrakol_sdk/ostrakol_sdk python/ostrakol_sdk/tests python/ostrakol_inspector/ostrakol_inspector python/ostrakol_inspector/tests python/demo_agent
	UV_CACHE_DIR=$$(pwd)/.uv-cache uv run --project python mypy --strict python/ostrakol_sdk/ostrakol_sdk python/ostrakol_inspector/ostrakol_inspector
	UV_CACHE_DIR=$$(pwd)/.uv-cache uv run --project python bandit -r python/ostrakol_sdk/ostrakol_sdk python/ostrakol_inspector/ostrakol_inspector python/demo_agent
	UV_CACHE_DIR=$$(pwd)/.uv-cache uv run --project python pytest -q

benchmark:
	npm run benchmark:policy

compose-up:
	docker compose up --build

compose-down:
	docker compose down

clean:
	find python -type f -name '*.pyc' -delete
	find python -type d -name '__pycache__' -empty -delete
