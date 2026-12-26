.PHONY: up down test e2e local clean
up:    ; docker compose up --build
down:  ; docker compose down -v
test:  ; bash scripts/run_tests.sh
local: ; bash scripts/run_local.sh
e2e:   ; python3 scripts/e2e.py
clean: ; find . -name __pycache__ -type d -prune -exec rm -rf {} + ; rm -rf .run
