<!-- translated-from: README.md; source-blob: 8fbdca3e8422a5199ba94f042bd170075a739617 -->

<p align="center">
  <a href="https://github.com/94soon/agent-guard/releases"><img src="docs/assets/icon.png" alt="Agent Guard icon" width="128" height="128"></a>
</p>

<h1 align="center">Agent Guard</h1>

<p align="center">
  <a href="https://github.com/94soon/agent-guard/actions/workflows/ci.yml"><img src="https://github.com/94soon/agent-guard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/94soon/agent-guard/releases/latest"><img src="https://img.shields.io/github/v/release/94soon/agent-guard" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/94soon/agent-guard" alt="MIT license"></a>
  <a href="https://pickaplugin.com/p/agent-guard"><img src="https://pickaplugin.com/badge/agent-guard.svg" alt="PickAPlugin 에디터 추천"></a>
</p>

[English](README.md) · 한국어 · [日本語](README.ja.md)

**AI 코딩 에이전트가 비밀 정보를 흘리지 않게 막는 로컬 보호 도구입니다.**

> 위험한 `.env` 읽기를 막고, 출력에 든 비밀 값을 가리고, 변경 내용이 Git에 들어가기 전에 검사합니다. 계정도 원격 수집도 없습니다.

이 문서는 [영어 정본](README.md)의 한국어 번역입니다. 설치와 검증 안내는 한국어로 있고, 나머지 안내는 영어입니다.

---

Agent Guard는 Claude Code, Codex, Git hook, GitHub Actions, 터미널에서 쓸 수 있습니다. 뒤에 다른 서비스가 없는 프로그램 하나이며, 아무것도 컴퓨터 밖으로 보내지 않습니다.

- **도구를 실행하기 전에**, 보호 파일을 열거나 비밀 값을 출력하거나 보내거나 파일에 쓰는 호출을 막습니다.
- **도구를 실행한 뒤에**, 모델이 읽기 전에 출력에 든 비밀 값을 가립니다. `API_TOKEN` 같은 변수의 값은 홀로 있어도 가리지만, [몇 가지 예외](docs/configuration.md#values-of-secret-variables)(영어)가 있습니다.
- **커밋이나 push 전에**, Git에 들어갈 내용에서 비밀 값을 찾습니다.

여러 보호 방법 가운데 하나로 쓰세요. GitHub Secret Scanning, Push Protection, 리뷰, 올바른 자격 증명 관리는 계속 필요합니다. Agent Guard는 비밀 저장소, DLP, EDR이 아닙니다.

**실수로 새는 것을 줄이는 도구이고, 모두 막지는 못합니다.** 호스트가 훅에 맡기지 않아 가릴 수 없는 곳이 있습니다.

| 호스트 | 모델이 그대로 보는 것 |
| --- | --- |
| Claude Code | 실패한 호출의 출력. 이때 Agent Guard는 변수나 규칙의 이름을 알리고 키를 바꾸라고 말합니다 |
| Codex | 명령이 아직 실행되는 동안 찍은 출력과, 실패한 MCP 호출의 결과 |

찾지 못하는 값까지 포함한 전체 목록은 [출력 가리기의 범위](docs/integrations.md#output-masking-coverage)(영어)에 있습니다.

![Claude Code의 Agent Guard: 에이전트가 Bash의 `cat`과 Read로 비밀 키가 든 .env를 읽으려 하면 차단되며, shell integration을 활성화한 상태에서 사용자가 직접 실행한 `! cat .env`는 키를 [REDACTED]로 표시합니다](docs/demo.gif)

<a id="quick-start"></a>

## 빠른 시작

Claude Code나 Codex에서 `vX.Y.Z` 자리에 원하는 릴리스를 넣어 실행하세요.

```sh
claude plugin marketplace add 94soon/agent-guard@vX.Y.Z --scope user
claude plugin install agent-guard@agent-guard --scope user

codex plugin marketplace add 94soon/agent-guard@vX.Y.Z
codex plugin add agent-guard@agent-guard
```

새 세션을 시작하고, `doctor` 스킬로 훅이 도는지 확인합니다.

```text
# Claude Code
/agent-guard:doctor

# Codex
$agent-guard:doctor
```

이름을 모두 입력하세요. `/doctor`만 입력하면 Claude Code가 자기 자신을 점검합니다. `agent-guard doctor` 명령은 설정과 규칙을 확인하고, 스킬은 여기에 더해 smoke test와 시험 명령 두 개를 지금 세션에서 실행합니다.

터미널에서 저장소를 검사하려면 [독립 설치](docs/installation.ko.md#standalone-installation)를 쓰세요.

```sh
agent-guard scan-working-tree
agent-guard scan-staged
agent-guard scan-path .
```

<a id="protected-files-in-shell-commands"></a>

## 셸 명령에 든 보호 파일

Agent Guard는 명령을 읽고 각 부분이 하는 일로 판정합니다. `.env` 같은 보호 파일의 이름이 든 명령은 이렇게 됩니다.

| 명령 | 결과 |
| --- | --- |
| 파일을 열거나 밖으로 보낸다 | 막음 |
| 검색어나 커밋 메시지처럼 이름이 글로만 있다 | 통과 |
| `grep -r`처럼 보호 파일이 있는 폴더를 검색한다 | 보호 파일을 빼고 실행 |
| 판정할 만큼 읽을 수 없다 | 막음 |
| 검사가 답하지 않는다 | 막음 |

보호 파일의 목록과 바꾸는 방법은 [설정](docs/configuration.md#protected-files)(영어)에 있습니다.

<a id="keep-secrets-out-of-git"></a>

## 비밀 값이 Git에 들어가지 않게

커밋에 들어간 키는 파일을 지운 뒤에도 기록에 오래 남습니다. 그 전에 검사가 세 번 있습니다.

| 누가 커밋하나 | 무엇이 막나 |
| --- | --- |
| Claude Code나 Codex의 에이전트 | 플러그인이 `git commit`이나 `git push`가 더할 내용을 검사하고, 비밀 값이 있으면 명령을 막습니다. Git hook이나 서명을 건너뛰는 옵션도 막습니다 |
| 이 컴퓨터의 누구나 | [Git hook](docs/integrations.md#native-git-hook)(영어)이 모든 커밋의 스테이징된 변경을 검사합니다 |
| push한 뒤의 누구나 | [GitHub Action](docs/integrations.md#github-actions)(영어)이 저장소의 파일을 검사합니다 |

끝나지 않은 검사는 깨끗하다고 보지 않습니다. 그때 도구 호출, 프롬프트, 커밋은 막히고, 출력은 통째로 가려집니다.

<a id="documentation"></a>

## 문서

| 하고 싶은 일 | 안내 |
| --- | --- |
| Agent Guard를 설치하거나 업데이트하거나 지우기 | [설치](docs/installation.ko.md) |
| 버전 3에서 옮겨 오기 | [버전 4.0으로 옮기기](docs/installation.ko.md#moving-to-version-40) |
| 호스트마다 무엇을 검사하고 무엇을 못 하는지 알기 | [연동](docs/integrations.md)(영어) |
| 내 설치가 작동하는지 보기 | [검증](docs/verification.ko.md) |
| 설정을 바꾸거나 회사의 규칙을 더하기 | [설정](docs/configuration.md)(영어) |
| 팀에 배포하거나 문제를 풀기 | [운영](docs/operations.md)(영어) |

Agent Guard는 arm64와 x86_64의 macOS와 Linux에서 돌고, `git`만 있으면 됩니다. Windows는 지원하지 않습니다.

- [개인정보와 데이터 처리](PRIVACY.md)
- [보안 정책](SECURITY.md)
- [지원](SUPPORT.md)
- [서드파티 고지](THIRD_PARTY_NOTICES.md)
- [변경 이력](CHANGELOG.md)
- [알려진 한계](docs/integrations.md#limits-and-backstops)

Agent Guard가 대화 기록에 비밀 정보가 남는 일을 막아 주었다면 [개발을 후원](https://github.com/sponsors/JeongJaeSoon)할 수 있습니다.
