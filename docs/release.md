# Releasing Agent Guard

`scripts/release.sh` runs a release from the first check to the Homebrew tap
merge. It stops with a non-zero exit and a one-line reason as soon as anything
differs from what is described here. A person or an agent can run it. When it
stops, do not work around it: report the `HALT` line and the run or pull
request URL, then stop.

```sh
scripts/release.sh patch --preflight   # checks only, changes nothing
scripts/release.sh patch               # a full release
```

The argument is `patch` or `minor`. A major release is not done with this
script. Run it from a checkout of the current `main`, with `gh` signed in to an
account that can approve workflow runs and merge pull requests in this
repository and in `JeongJaeSoon/homebrew-tap`. It also needs `jq` and `shasum`.

## What the script does

1. **Preflight.** It checks that no `release.yml` run is active (a release or a
   publish), that this checkout is at the current `main`, that the `ci.yml` run
   on that commit succeeded, that `shasum -a 256 -c
   native/hook-core/reviewed-cli.sha256` reports OK for every line, and that no
   release pull request is open. It also checks that the previous release
   finished: no stable release was published today (UTC), the version in
   `plugins/agent-guard/.claude-plugin/plugin.json` has a GitHub release, and
   its Homebrew tap pull request is not open.
2. **Dispatch.** It starts `release.yml` on `main` with the bump and prints the
   run URL.
3. **Wait.** If the run fails, the script waits until every check run that
   `release.yml` dispatched on the release branch has finished. It treats a
   failure as a runner shortage only when a job was cancelled with no steps
   (it never got a runner) and every other failed job is an aggregate `Test`
   job that failed or was cancelled with only its "Require every test shard to
   pass" step failing. It checks
   every failed run first, then reruns them with `gh run rerun --failed`. Once
   they pass, it reruns the failed jobs of the release run. It does this at
   most twice.
4. **Release pull request.** It approves the workflow runs of the bot's pull
   request that wait in `action_required`, waits for the required checks, and
   squash merges with `--match-head-commit` set to the head it first saw.
5. **Publish.** Merging starts a second `release.yml` run that builds the
   release, makes the tag and opens a pull request on the Homebrew tap. The
   script waits for it and for every check of the tap pull request to pass,
   then squash merges that pull request with `--match-head-commit`.
6. **Result.** It prints the tag, the release URL and the publish conclusion,
   then stops. Updating this machine (`brew upgrade`, plugin update) is a
   separate step.

The script never pushes a branch, never creates or moves a tag, and never reads
a secret. The workflow makes the tag and holds the secrets. Do not merge
anything else to `main` while the publish run is active. The workflow refuses
to publish if `main` moved.

## When the script halts

It halts when:

- the bump is not `patch` or `minor`, or an option is unknown;
- a `release.yml` run is already active, or a release pull request is already
  open;
- the checkout is not the current `main`, the `main` CI run is not a success,
  or a pinned hash does not match;
- the previous release is not finished: a stable release was already published
  today, the current plugin version has no GitHub release, or its tap pull
  request is still open;
- a job failed for a reason other than a missing runner, or a failed candidate
  run has no job that was cancelled for lack of a runner. The message names
  the job;
- the release run still fails after two reruns, or fails without opening
  exactly one release pull request;
- the release pull request was not opened by the workflow bot, has an
  unexpected branch, has required checks that are not passing, or its head
  changed after the script first saw it;
- the publish run does not start or does not succeed, there is not exactly one
  open tap pull request for the version, or a check of the tap pull request
  is not passing;
- a pull request still has no checks after 10 polls (checks appear a few
  seconds after a pull request or an approval, so an empty list is pending
  until then);
- `gh` fails to merge either pull request;
- a run is in a state the script does not know, or a wait exceeds
  `RELEASE_TIMEOUT_SECONDS` (6 hours).

After a halt, look at the run or pull request the message names. Restarting the
script is safe only when no release run is active, no release pull request is
open, and the preflight passes. The preflight halts on a release that stopped
after its release pull request merged, so a restart cannot start a second
release. Finish that release by hand: check the publish run in the Actions tab,
then merge the tap pull request.

## What to check afterwards

- The tag `vX.Y.Z` exists and the GitHub release is published, not a draft.
- The release notes match the version entry in `CHANGELOG.md`.
- The publish run is green, and the tap pull request is merged.
- The release has the archive, its `.sha256`, `agent-guard.rb` and the native
  assets.
