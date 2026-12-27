# Agent Guard — make targets for the test suite, CI and marketplace submission.
# Each target is a thin pass-through to an existing script or the CLI.

.PHONY: help precheck test test-unit test-pleno-integration smoke-test submission-check submission-artifact

help:
	@printf 'Agent Guard — make targets\n'
	@printf '\n'
	@printf '  make help          Show this list (default).\n'
	@printf '  make precheck      Run the checks to run before opening a pull request.\n'
	@printf '  make test          Run the test suite (needs scripts/build-hook-core.sh first).\n'
	@printf '  make test-unit     Run fast direct contracts (the unit suites in tests/levels.tsv).\n'
	@printf '  make test-pleno-integration  Run opt-in tests against a real pleno endpoint.\n'
	@printf '  make smoke-test    Run the end-to-end checks of the CLI.\n'
	@printf '  make submission-check  Validate plugin disclosures and marketplace metadata.\n'
	@printf '  make submission-artifact SHA=<merged-main-sha>  Render an optional SHA-pinned marketplace entry.\n'

precheck:
	@scripts/precheck.sh $(BASE)

test:
	@tests/run.sh

test-unit:
	@for suite in $$(awk -F'\t' '$$2 == "unit" { print "tests/" $$1 }' tests/levels.tsv); do sh "$$suite" || exit 1; done

test-pleno-integration:
	@tests/run-pleno-integration.sh

smoke-test:
	@plugins/agent-guard/bin/agent-guard smoke-test

submission-check:
	@scripts/validate-submission-readiness.sh

submission-artifact:
	@AGENT_GUARD_SUBMISSION_SHA="$(SHA)" scripts/render-submission-entry.sh
