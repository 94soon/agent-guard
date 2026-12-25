# Releasing Agent Guard

`scripts/release.sh` runs a release from the first check to the Homebrew tap
merge. It stops with a non-zero exit and a one-line reason as soon as anything
differs from what is described here. A person or an agent can run it. When it
prints a `HALT` line, do not work around it: report the line and the run or
pull request URL, then stop.

```sh
scripts/release.sh patch --preflight   # checks only, changes nothing
scripts/release.sh patch               # a full release, or the rest of one
```

The argument is `patch` or `minor`. A major release is not done with this
script. Run it from a checkout of the current `main`, with `gh` signed in to an
account that can approve workflow runs and merge pull requests in this
repository and in `JeongJaeSoon/homebrew-tap`. It also needs `jq` and `shasum`.

Write notes for the next release under a `## Unreleased` heading at the top of
`CHANGELOG.md`: the release moves them into its version entry, above the list
of commits, and into the release notes.

## How long it takes, and how to continue

The candidate checks alone take up to 105 minutes when macOS runners are free.
When they are not, a job that gets no runner is cancelled and queued again:
v3.22.4 took six hours. The script spends that time waiting, so start it where
it may run for hours. If your tool limits a background command, set the longest
limit it allows.

If the script is stopped, or halts because a wait timed out, run the same
command again. It reads the state of the release from GitHub and goes on from
there, without a new candidate:

| State | What the script does |
| --- | --- |
| A release run is in progress, or a release pull request is open | Goes on at step 3 |
| The version on `main` has no GitHub release, its publish run is in progress, or its tap pull request is open | Goes on at step 5 |
| Neither | Starts a new release, unless a stable one was already published today |

After the release pull request is merged, `main` has a new commit, so update
the checkout first. `--preflight` says which release would be continued.

## What the script does

1. **Preflight.** It checks that this checkout is at the current `main` and
   looks for an unfinished release. For a new one it also checks that the
   `ci.yml` run on that commit succeeded, that `shasum -a 256 -c
   native/hook-core/reviewed-cli.sha256` reports OK for every line, and that no
   stable release was published today (UTC).
2. **Dispatch.** It starts `release.yml` on `main` with the bump.
3. **Wait.** The `verify` job of the release run waits for the check runs that
   `release.yml` dispatched on the release branch, and fails as soon as one of
   their jobs is cancelled. The script then reruns the failed jobs of each
   candidate run that failed only because a job never got a runner, up to 10
   attempts of a run. When every candidate run has passed, it reruns `verify`,
   up to 3 attempts. GitHub counts the attempts, so a restart does not reset
   them. A run failed for lack of a runner when a job was cancelled with no
   steps and every other failed job stopped only in a step that reads the
   results of other jobs. The script finds those steps in the workflows:

   - Require all Linux test shards to pass
   - Require all three native executions
   - Require every test shard to pass
   - Require the build and every part
   - Require the jobs the scope selected
   - Require the jobs the selection chose

   `tests/repo-rules.sh` fails when this list and the workflows differ, when
   the text of one of these steps changes, or when another step takes its name.
   Before you add or change a step here, check that it can fail only because of
   another job's result: the script does not halt for a failure in it when a
   runner was missing. Move anything else the step does into a step of its own.

   A complete performance measurement over its threshold is a warning here, as
   it is in `release.yml`: the script prints the numbers and goes on. A
   measurement that is missing, unfinished or invalid halts it. If the
   threshold also fails a required check of the release pull request (the shell
   instruction count), the script halts in step 4, because `main` does not
   accept the merge.
4. **Release pull request.** The workflow runs of the bot's pull request wait in
   `action_required`. The script approves those that hold a required check of
   `main` (CI, HOL Plugin Scanner, Plugin Validation, PR ticket and Performance
   evidence) and leaves the others, which would take macOS runners. It waits
   until every required check of `main` passes. Just before the merge it reads
   `main` again and goes on only if the release commit still sits directly on
   it. It squash merges with `--match-head-commit` set to the head it first saw.
5. **Publish.** Merging starts a second `release.yml` run that builds the
   release, makes the tag and opens a pull request on the Homebrew tap. The
   script waits for it and for every check of the tap pull request to pass,
   then squash merges that pull request with `--match-head-commit`.
6. **Result.** It prints the tag, the release URL and the publish conclusion,
   then stops. Updating this machine (`brew upgrade`, plugin update) is a
   separate step.

GitHub's hourly API limit is shared by everything that uses the account. The
script asks every two minutes (`RELEASE_POLL_SECONDS`), and when GitHub answers
that the limit is used up, it waits and asks again.

The script never pushes a branch, never creates or moves a tag, and never reads
a secret. The workflow makes the tag and holds the secrets. Do not merge
anything else to `main` from the dispatch until the publish run ends. If `main`
moves before the release pull request is merged, the script halts and does not
merge it. If `main` moves after that merge, the workflow refuses to publish.

## When the script halts

It halts when:

- the bump is not `patch` or `minor`, does not fit the version of the
  unfinished release, or an option is unknown;
- the checkout is not the current `main`, the `main` CI run is not a success,
  or a pinned hash does not match;
- a stable release was already published today;
- a candidate run failed for any reason other than a missing runner or a
  performance threshold. The message names the job;
- a run still fails after its last attempt, or the release run fails anywhere
  but in the wait of its `verify` job;
- there is not exactly one open release pull request, it was not opened by the
  workflow bot, has an unexpected branch, has required checks that are not
  passing, or its head changed after the script first saw it;
- `main` moved after the release pull request was made. Close the pull request,
  delete its branch, update the checkout and run the same command: it makes a
  new candidate;
- `main` has no required checks;
- GitHub does not answer a lookup, for any reason but the API limit. The
  script never takes a failed lookup for an answer, and `--preflight` fails
  too. A release counts as missing only when `gh` says "release not found".
  Run the same command again;
- the publish run does not start or does not succeed, there is not exactly one
  open tap pull request for the version, or a check of the tap pull request
  is not passing;
- a pull request has nothing pending but still lacks a required check, or has
  no checks at all, after 10 polls;
- `gh` fails to merge either pull request;
- a run is in a state the script does not know, or a wait exceeds
  `RELEASE_TIMEOUT_SECONDS` (6 hours). After a timeout, run the same command
  again.

After any other halt, look at the run or pull request the message names. Once
its cause is fixed, the same command continues the release.

## What to check afterwards

- The tag `vX.Y.Z` exists and the GitHub release is published, not a draft.
- The release notes match the version entry in `CHANGELOG.md`.
- The publish run is green, and the tap pull request is merged.
- The release has the archive, its `.sha256`, `agent-guard.rb` and the native
  assets.
