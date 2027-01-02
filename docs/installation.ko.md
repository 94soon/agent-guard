<!-- translated-from: docs/installation.md; source-blob: b60f7e9964c45784958fe6bc495d3d6724ee5afa -->

<a id="installing-agent-guard"></a>

# Agent Guard 설치

[English](installation.md) · 한국어 · [日本語](installation.ja.md)

이 문서는 [영어 정본](installation.md)의 한국어 번역입니다.

Agent Guard는 프로그램 하나입니다. 어떻게 쓸지 고르세요.

| 쓰는 곳 | 설치 | 업데이트 |
| --- | --- | --- |
| Claude Code | [플러그인](#plugins) | `claude plugin update agent-guard@agent-guard` |
| Codex | [플러그인](#plugins) | `codex plugin marketplace upgrade agent-guard` |
| 터미널과 Git hook | [독립 설치](#standalone-installation)나 [Homebrew](#homebrew) | `agent-guard update`나 `brew upgrade JeongJaeSoon/tap/agent-guard` |
| GitHub Actions | [Action](integrations.md#github-actions)(영어) | 워크플로의 버전을 올린다 |

플러그인과 독립 설치는 서로 필요하지 않습니다. 설치한 뒤에는 [검증](verification.ko.md)의 시험 명령을 실행하세요.

<a id="requirements"></a>

## 필요한 것

- arm64나 x86_64의 macOS, 또는 x86_64나 arm64의 Linux
- `git`

다른 프로그램은 필요 없습니다. `gitleaks`, `jq`, `awk`는 더 쓰지 않습니다. Windows는 지원하지 않습니다. FreeBSD 같은 다른 시스템에서는 체크아웃한 소스에서 Rust와 `scripts/build-program.sh`로 프로그램을 만드세요.

<a id="plugins"></a>

## 플러그인

`vX.Y.Z`를 직접 확인한 릴리스로 바꾸세요.

```sh
claude plugin marketplace add 94soon/agent-guard@vX.Y.Z --scope user
claude plugin install agent-guard@agent-guard --scope user

codex plugin marketplace add 94soon/agent-guard@vX.Y.Z
codex plugin add agent-guard@agent-guard
```

`@vX.Y.Z`를 빼면 최신 릴리스를 받습니다. 고정한 태그를 다른 태그로 바꾸려면 marketplace를 지우고 새 태그로 다시 더하세요. marketplace를 지우면 플러그인도 지워집니다.

프로그램은 릴리스 태그에만 있습니다. `main` 브랜치에는 없으므로, `main`을 체크아웃해서 쓰는 플러그인은 호출을 막고 프로그램이 없다고 알립니다.

설치하거나 업데이트한 뒤에는 새 세션을 시작하세요. Codex에서는 **Review hooks**도 열어 `agent-guard@agent-guard`의 훅을 하나씩 보고 신뢰하세요. Codex는 신뢰하지 않은 훅을 실행하지 않으며, 업데이트하면 다시 신뢰해야 합니다. 신뢰를 기다리는 훅이 있으면 `agent-guard doctor`가 알려 줍니다. 이 확인을 빼려면 `AGENT_GUARD_CODEX_TRUST_CHECK=off`로 두세요.

`codex exec`는 신뢰를 기다리는 훅이 있어도 알리지 않습니다. 업데이트한 뒤에도 마찬가지로 모든 명령을 훅 없이 실행합니다. 쓰기 전에 `agent-guard doctor`를 실행해 `Codex trusts the hooks` 줄이 나오는지 보세요.

플러그인은 `agent-guard`를 `PATH`에 넣지 않습니다. 플러그인의 프로그램은 `~/.claude/plugins/cache/agent-guard/agent-guard/current/bin/agent-guard`입니다.

<a id="standalone-installation"></a>

## 독립 설치

```sh
curl -fsSL https://github.com/94soon/agent-guard/releases/latest/download/bootstrap.sh | sh
```

설치 스크립트는 무엇을 바꾸기 전에 릴리스의 SHA-256을 맞춰 봅니다. 그다음 `~/.agent-guard`에 설치하고, `~/.local/bin`에 `agent-guard` 링크를 만들고, [셸 연동](operations.md#claude-shell-integration)(영어)을 설정합니다. 업데이트가 실패하면 옛 버전이 남습니다. `~/.local/bin`이 `PATH`에 있는지 확인하고 실행하세요.

```sh
agent-guard version
agent-guard doctor
agent-guard smoke-test
```

정한 릴리스 하나를 설치하거나 다른 폴더에 설치하려면 이렇게 합니다.

```sh
printf 'Reviewed release version (X.Y.Z): '
IFS= read -r guard_version
curl -fsSL "https://github.com/94soon/agent-guard/releases/download/v${guard_version}/bootstrap.sh" | \
  AGENT_GUARD_VERSION="$guard_version" \
  AGENT_GUARD_HOME="$HOME/.agent-guard" \
  AGENT_GUARD_BIN_DIR="$HOME/.local/bin" sh
```

Claude Code에서 `cat`, `head`, `printenv`를 원래대로 두려면 설치할 때 `AGENT_GUARD_COMMAND_WRAPPING=off`를 주세요. 업데이트해도 이 선택은 남습니다.

<a id="homebrew"></a>

## Homebrew

```sh
brew tap JeongJaeSoon/tap
brew install JeongJaeSoon/tap/agent-guard
agent-guard version
```

이 설치는 Homebrew가 관리합니다. `agent-guard update`가 아니라 `brew upgrade`로 업데이트하세요.

<a id="before-the-next-major-version"></a>
<a id="moving-to-version-40"></a>

## 버전 4.0으로 옮기기

버전 4.0은 셸 스크립트를 대신하는 새 프로그램입니다. 대부분은 새 세션을 시작하고, Codex에서는 훅을 다시 신뢰하면 끝입니다. 아직 남아 있는 옛 설정은 `agent-guard doctor`가 하나씩 알려 줍니다.

되돌아가려면 먼저 [옛 릴리스로 되돌아가기](#going-back-to-an-older-release)를 읽으세요. 버전 4.0에서 새로 생긴 설정이 남아 있으면 옛 릴리스가 모든 호출을 막습니다.

| 이전 | 버전 4.0 | 할 일 |
| --- | --- | --- |
| 정책 묶음(policy pack) | [규칙 파일 두 개](configuration.md#added-rules)(영어), `rules.toml`과 `secrets.toml` | 묶음이 남아 있으면 호출이 막힙니다. `agent-guard rules check`를 실행하고 규칙을 옮기세요 |
| 개인정보 검사 `AGENT_GUARD_PII_*` | [`class = "personal"`인 규칙](configuration.md#personal-data)(영어) | `AGENT_GUARD_PII_HOOK_MODE`가 켜져 있으면 호출이 막힙니다. 규칙을 쓰고 설정을 지우세요 |
| `gitleaks`, `jq`와 그 설정, `setup --install`, `checksum` | 필요 없습니다. 규칙이 프로그램 안에 있습니다 | 설정과 Action의 입력을 지우세요. 다른 곳에서 쓰지 않으면 `gitleaks`도 지워도 됩니다 |
| `AGENT_GUARD_INFRA_FAILURE_MODE` | 끝나지 않은 검사는 언제나 막습니다 | 설정을 지우세요 |
| 컨테이너 보호, `AGENT_GUARD_SESSION_ROLE` | 없어졌습니다 | [`command` 규칙](configuration.md#rules-for-calls)(영어)이나 호스트의 권한 설정을 쓰세요 |
| `AGENT_GUARD_KEY_NAME_REDACT`, `AGENT_GUARD_WRITE_SECRET_MODE` | 없어졌습니다 | 설정을 지우세요 |
| `agent-guard plugin install`, `update`, `uninstall` | 없어졌습니다 | 호스트의 플러그인 명령을 쓰세요 |
| `/agent-guard:setup-agent-guard` 스킬(Codex에서는 `$agent-guard:setup-agent-guard`) | `/agent-guard:doctor`(Codex에서는 `$agent-guard:doctor`) | 새 이름을 쓰세요. `/doctor`만 입력하면 Claude Code가 자기 자신을 점검합니다 |
| `AGENT_GUARD_DENY_BASH_PATTERNS`의 파일이 내장 패턴을 대신했습니다 | 내장 검사에 더해집니다 | 직접 쓴 패턴만 남기세요 |
| 가린 보기의 `[MASKED]` | `[REDACTED]` | 옛 표시를 찾는 스크립트를 고치세요 |
| 셸 연동 | 그대로 작동하며 새 버전이 있습니다 | `doctor`가 알리면 `agent-guard setup-shell`을 한 번 실행하세요 |

<a id="going-back-to-an-older-release"></a>

### 옛 릴리스로 되돌아가기

이 순서를 지키세요. 옛 릴리스는 설정 파일에 모르는 이름이 있는 동안 모든 호출을 막고, `gitleaks`와 `jq`가 다시 필요합니다.

1. `~/.config/agent-guard/settings`에서 아래 이름이 있는 줄을 지우세요. 버전 3.23.0은 이 파일에서 이 이름들을 모릅니다.

   - `AGENT_GUARD_CODEX_TRUST_CHECK`
   - `AGENT_GUARD_DENY_ANY_CASE`
   - `AGENT_GUARD_DENY_GLOB_READS`
   - `AGENT_GUARD_LOG_MODE`
   - `AGENT_GUARD_MASK_DENY_VALUES`
   - `AGENT_GUARD_SCAN_INPUT_MAX_BYTES`

   `AGENT_GUARD_DENY_BASH_PATTERNS`를 설정했다면 옛 릴리스의 내장 패턴을 그 파일에 다시 넣거나 설정을 지우세요. 옛 릴리스에서는 이 파일이 내장 패턴을 대신합니다.
2. 옛 릴리스를 그 태그로 설치하세요.

   - 플러그인: `claude plugin marketplace remove agent-guard`나 `codex plugin marketplace remove agent-guard`로 marketplace를 지운 뒤, [플러그인](#plugins)에 적힌 대로 옛 태그로 다시 더하고 플러그인을 설치하세요.
   - 독립 설치: [정한 릴리스 하나](#standalone-installation)를 설치하는 명령을 쓰세요. 이 명령은 설치 스크립트도 그 릴리스의 것을 받습니다. 버전 4.0의 설치 스크립트는 옛 릴리스를 설치하지 않습니다. 옛 릴리스의 셸 연동도 함께 설정됩니다.
   - Homebrew에는 최신 릴리스만 있습니다. Homebrew에서 지우고 독립 설치를 쓰세요.
3. `gitleaks` 8.30.1과 `jq`를 설치하세요. 옛 릴리스의 `agent-guard checksum`이 `gitleaks`를 설치하는 명령을 출력합니다. 버전 3.23.0의 [Runtime dependencies](https://github.com/94soon/agent-guard/blob/v3.23.0/docs/installation.md#runtime-dependencies)(영어)를 보세요. 플러그인만 있다면 프로그램은 `~/.claude/plugins/cache/agent-guard/agent-guard/`나 `~/.codex/plugins/cache/agent-guard/agent-guard/` 아래 옛 버전 폴더의 `bin/agent-guard`입니다.
4. 새 세션을 시작하세요. Codex에서는 **Review hooks**에서 훅을 다시 신뢰하세요. 그 전까지 Codex는 모든 명령을 훅 없이 실행합니다.

버전 4.0의 셸 연동은 버전 3.23.0에서도 작동합니다. 다만 그 릴리스는 Claude Code 세션을 시작할 때 셸 연동을 더는 불러올 수 없다고 경고할 수 있으므로, 그 릴리스의 `agent-guard setup-shell`을 한 번 실행하세요. 명령 감싸기를 빼고 쓰고 있었다면 `--no-command-wrapping`을 붙이세요.

옛 릴리스는 버전 4.0의 로그를 읽습니다. `rules.toml`과 `secrets.toml`은 읽지 않으므로, 거기에 적은 규칙은 적용되지 않습니다.

<a id="removing-an-installation"></a>

## 지우기

먼저 저장소마다 Git hook을 지우세요. 프로그램이 없으면 이 hook이 모든 커밋을 막습니다.

```sh
cd <each-repository-with-the-hook>
git config --get core.hooksPath   # prints githooks while the hook is active
git config --unset core.hooksPath
rm githooks/pre-commit
```

그러면 Git은 다시 `.git/hooks`를 씁니다. `githooks/`에 쓰는 다른 hook이 있으면 `core.hooksPath`는 두고 `githooks/pre-commit`만 지우세요.

그다음 설치한 방법 그대로 지웁니다. Claude Code나 Codex의 플러그인 명령, 또는 `brew uninstall JeongJaeSoon/tap/agent-guard`를 쓰세요. 독립 설치라면 `~/.zshrc`나 `~/.bashrc`에서 `# >>> agent-guard`와 `# <<< agent-guard` 사이의 세 줄을 지우고, 링크와 `~/.agent-guard`를 지우기 전에 경로를 확인하세요.

```sh
command -v agent-guard
readlink "$(command -v agent-guard)"
```

`~/.config/agent-guard`의 설정은 직접 지울 때까지 남습니다.
