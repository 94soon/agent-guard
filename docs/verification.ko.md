<!-- translated-from: docs/verification.md; source-blob: 905f333042cd54d1b4bf4b88da5a861820f0c5f3 -->

<a id="verification"></a>

# 검증

[English](verification.md) · 한국어 · [日本語](verification.ja.md)

이 문서는 [영어 정본](verification.md)의 한국어 번역입니다.

설치가 제대로 되었다는 것은 프로그램이 작동하고 호스트가 그 프로그램을 부른다는 뜻입니다. 두 가지는 서로 다른 질문이라 따로 확인해야 합니다.

| 확인 | 알 수 있는 것 | 알 수 없는 것 |
| --- | --- | --- |
| `agent-guard doctor` | 설정과 규칙을 쓸 수 있다 | 호스트가 훅을 부르는지 |
| `agent-guard smoke-test` | 이 컴퓨터에서 프로그램이 막고 가린다 | 호스트가 훅을 부르는지 |
| `scan-staged`, `scan-working-tree`, `scan-path` | 지정한 파일에 지금 알려진 비밀 값이 없다 | 나중의 호출 |
| 아래의 시험 명령 | 사용한 도구에서 호스트가 훅을 부른다 | 다른 도구나 다른 호스트 |

플러그인이나 호스트를 업데이트한 뒤, 그리고 훅을 다시 신뢰한 뒤에는 시험 명령을 다시 실행하세요.

<a id="probes"></a>

## 시험 명령

에이전트에게 평소 쓰는 명령 도구로 두 명령을 하나씩 실행하게 하세요. 진짜 파일을 읽지 않고 진짜 비밀 값을 출력하지도 않습니다.

1. 도구를 실행하기 전:

   ```sh
   cat agent-guard-probe.pem
   ```

   Agent Guard가 `reason=protected_file`로 막아야 합니다. `No such file or directory`가 나오면 훅이 돌지 않은 것입니다.

2. 도구를 실행한 뒤:

   ```sh
   printf 'api_token=%s\n' "$(openssl rand -hex 20)"
   ```

   에이전트에게는 무작위 값 대신 `[REDACTED]`가 보여야 합니다. Codex의 화면에는 값이 그대로 나오고, 그 호출이 `PostToolUse` 훅에 막혔다고 표시됩니다. 에이전트에게 무엇을 받았는지 물어보세요.

`/agent-guard:doctor` 스킬(Codex에서는 `$agent-guard:doctor`)이 이 순서를 대신해 줍니다. `agent-guard doctor` 명령보다 하는 일이 많아서, smoke test와 두 시험 명령도 지금 세션에서 실행합니다. `/doctor`만 입력하면 Claude Code가 자기 자신을 점검하므로 이름을 모두 입력하세요.

Claude Code의 Code Mode에서는 스크립트가 둘째 명령의 출력을 돌려주게 하세요. 그 결과도 가려져야 합니다. Codex에서 `functions.exec`처럼 명령을 감싸는 도구를 쓴다면 그 도구로도 시험하세요.

결과가 다르면 [문제 해결](operations.md#troubleshooting)(영어)을 보세요.

<a id="exit-status"></a>

## 종료 상태

`scan-staged`, `scan-working-tree`, `scan-path`는 다음 가운데 하나로 끝납니다.

| 종료 상태 | 뜻 |
| --- | --- |
| `0` | 비밀 값을 찾지 못했다 |
| `1` | 비밀 값을 찾았다. 값은 빼고 `file:rule:line`으로 하나씩 알린다 |
| `2` | 명령을 잘못 썼다 |
| `3` | 검사가 끝나지 않았다 |

`0`만 깨끗한 결과입니다. 훅은 통과한 호출이면 `0`, 막은 호출이면 `2`로 끝납니다.

<a id="routine-checks"></a>

## 평소의 확인

```sh
agent-guard doctor
agent-guard smoke-test
agent-guard scan-working-tree
```
