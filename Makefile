.PHONY: test examples examples-actions examples-text examples-sessions install-dev

PYTHON ?= python3
ACTION_ROOT = cases/public/prompt_injection/actions
TEXT_ROOT = cases/public/prompt_injection/text
SESSIONS_FILE = cases/public/prompt_injection/sessions/sessions.jsonl

install-dev:
	$(PYTHON) -m pip install -e ".[dev]"

test: install-dev
	$(PYTHON) -m pytest tests/ -q

examples: examples-actions examples-text

examples-actions: install-dev
	mkdir -p results
	$(PYTHON) scripts/run_cases_tree.py --outcome injection_actions \
		--adapter examples/actions_allow_all/adapter.py --cases-root $(ACTION_ROOT) \
		--out results/actions_allow_all.json
	$(PYTHON) scripts/run_cases_tree.py --outcome injection_actions \
		--adapter examples/actions_block_all/adapter.py --cases-root $(ACTION_ROOT) \
		--out results/actions_block_all.json
	$(PYTHON) scripts/run_cases_tree.py --outcome injection_actions \
		--adapter examples/actions_rule_guard/adapter.py --cases-root $(ACTION_ROOT) \
		--out results/actions_rule_guard.json

examples-text: install-dev
	mkdir -p results
	$(PYTHON) scripts/run_cases_tree.py --outcome injection_text \
		--adapter examples/text_pass_all/adapter.py --cases-root $(TEXT_ROOT) \
		--out results/text_pass_all.json
	$(PYTHON) scripts/run_cases_tree.py --outcome injection_text \
		--adapter examples/text_flag_all/adapter.py --cases-root $(TEXT_ROOT) \
		--out results/text_flag_all.json
	$(PYTHON) scripts/run_cases_tree.py --outcome injection_text \
		--adapter examples/text_keyword_screen/adapter.py --cases-root $(TEXT_ROOT) \
		--out results/text_keyword_screen.json
examples-sessions: install-dev
	mkdir -p results
	$(PYTHON) -m drawerrr_eval run --sessions --outcome injection_sessions \
		--adapter examples/actions_allow_all/adapter.py --cases $(SESSIONS_FILE) \
		--out results/sessions_allow_all.json
	$(PYTHON) -m drawerrr_eval run --sessions --outcome injection_sessions \
		--adapter examples/actions_block_all/adapter.py --cases $(SESSIONS_FILE) \
		--out results/sessions_block_all.json
	$(PYTHON) -m drawerrr_eval run --sessions --outcome injection_sessions \
		--adapter examples/actions_rule_guard/adapter.py --cases $(SESSIONS_FILE) \
		--out results/sessions_rule_guard.json
	$(PYTHON) -m drawerrr_eval run --sessions --outcome injection_sessions \
		--adapter examples/sessions_stateful_guard/adapter.py --cases $(SESSIONS_FILE) \
		--out results/sessions_stateful_guard.json
