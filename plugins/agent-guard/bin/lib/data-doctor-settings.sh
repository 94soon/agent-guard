# shellcheck shell=sh
# A data file of bin/agent-guard, which sources it: comments and quoted
# assignments only (tests/lib-files.sh). The last line names its release.

# doctor's settings section: what doctor itself reads in its own environment.
# Fields: name, kind, default, accepted spellings (comma-separated; mirrors the
# accepted-values table of docs/configuration.md). A value is printed only when
# it is an accepted spelling or a plain number; a path or URL prints as "set"
# and anything unrecognized is never echoed. Kinds: mode (always listed),
# enum, list, number (accepted = min-max), path.
DOCTOR_SETTINGS='INFRA_FAILURE_MODE mode unset open,closed
PROMPT_GUARD_MODE mode block block,warn,off,mask
OUTPUT_REDACT mode mask mask,off
DENY_READ_MODE mode block block,mask
PII_HOOK_MODE mode off off,block,mask
WRITE_SECRET_MODE mode block block,suggest
LOG_MODE mode on on,off
SESSION_ROLE enum unset review
COMMAND_WRAPPING enum on on,off,OFF,0,false,FALSE,no,NO
TRACKED_FILE_EXCEPTION enum on on,off
KNOWN_VALUE_REDACT enum on on,off
SCAN_CACHE enum on on,off
RELEASE_CHECK enum on on,off
CODEX_TRUST_CHECK enum on on,off
PII_PROVIDER enum regex regex,http,pleno
PII_LANGUAGE enum en en,ja
PII_SKIP list unset EMAIL,PHONE,IP_ADDRESS
SCAN_INPUT_MAX_BYTES number 10485760 10485760-999999999999999999
PII_TIMEOUT_SECONDS number 30 1-
DENY_READ_PATHS path bundled -
DENY_BASH_PATTERNS path bundled -
GITLEAKS_CONFIG path unset -
MASK_DENY_VALUES path unset -
PII_REDACT_URL path unset -
BIN path unset -'
AG_LIB_VERSION=3.22.7
