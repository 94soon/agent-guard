# Agent Guard: make targets for the tests and the checks before a pull request.

.PHONY: help precheck test test-scripts smoke-test

CARGO = cargo +1.85.1

help:
	@printf 'Agent Guard: make targets\n'
	@printf '\n'
	@printf '  make help          Show this list (default).\n'
	@printf '  make precheck      Run the checks to run before opening a pull request.\n'
	@printf '  make test          Run the tests of the program.\n'
	@printf '  make test-scripts  Build the program and run the tests of the installer and release scripts.\n'
	@printf '  make smoke-test    Ask the built program whether it blocks and masks.\n'

precheck:
	git fetch -q origin main
	@git merge-base --is-ancestor origin/main HEAD || { echo 'this branch lacks origin/main; run: git merge origin/main' >&2; exit 1; }
	$(CARGO) fmt --check
	$(CARGO) clippy --locked --all-targets -- -D warnings
	$(CARGO) test --locked
	sh tests/repo-rules.sh
	scripts/validate-plugin-layout.sh

test:
	$(CARGO) test --locked

test-scripts:
	sh scripts/build-program.sh
	@for test in tests/*.sh; do echo "== $$test"; sh "$$test" || exit 1; done

smoke-test:
	@plugins/agent-guard/bin/agent-guard smoke-test
