# Changelog

## Unreleased

## 0.2.11 - 2026-12-12

Mortis Action now installs Mortis Engine 0.1.21 and Trivy 0.77.0, which that Engine requires. Keep your `MORTIS_STATE_KEY`. Add `contents: write` to the review job if you use `auto_resolve`. The Engine version is part of the incremental reuse check, so the first incremental PR review after upgrading checks the full diff and carries forward open findings from saved history.

- `auto_resolve` needs `contents: write` on the review job. GitHub denies thread resolution for a token with `contents: read`. The bundled workflow now grants it, and also `checks: write` and `issues: read`. It turns on `publish-check`. `fail-on-severity` and `check-linked-issues` stay off.
- A finding is dismissed when a user with write access resolves its Mortis thread. It leaves the summary and the `fail-on-severity` count. A thread resolved by another user, such as an external PR author, does not dismiss the finding. Unresolve the thread to list it again.
- A partial review that reviewed every selected file, with no failed file or stage, now resolves verified fixes. Before, one uncertain verdict stopped all thread resolution.
- With `fail-on-severity: none`, that kind of partial review passes with a warning and a neutral check. Before, uncertain verdicts failed the job.
- The summary of a partial review states the uncertain assessments and fix verifications.
- A PR review stops within about a minute when the PR head changes. Before, it ran to the end and then discarded its result, and the review of the new head waited in the queue.
- New optional `provider-options` input. It passes a JSON object of Engine provider options to the connection, for example `'{"prompt_caching":false}'` or `'{"timeout_sec":600}'`.
- The encrypted review history now uses the Engine export and import, and the merge-policy count, the earlier open findings, full coverage and verified fixes come from the Engine report. The Action no longer writes to the Engine database or repeats these rules. The results do not change. Review history saved by earlier versions is still restored.

### Engine 0.1.19 to 0.1.21

- Fix verification explanations use the configured `language`.
- A provider HTTP 402 response is reported as a quota error and is not retried.
- When Trivy fails, the scan report is redacted like a completed report. A scan with a time limit above five minutes can use all of it.
- A path that cannot be used as evidence, or an earlier scan finding that fails its own checks, makes a scan partial instead of stopping it.

### Engine 0.1.18

- Reviews run a second discovery pass by default on units where the first pass nominated a candidate. It roughly doubles token use and review time. Set `second_pass = false` in `mortis.toml` to disable it. With `incremental` or `skip_unchanged`, it runs only when you set `second_pass = true`, or when a manual full review disables both and you did not set `second_pass = false`. A second pass that fails makes the review partial, so a severity policy reports `unevaluated`.
- Anthropic and Amazon Bedrock connections request prompt caching. If your endpoint or model rejects it, set `provider-options: '{"prompt_caching":false}'`.
- `review_sensitivity = "low_noise"` no longer reports low-severity issues.
- Scans work again for Go repositories. Trivy's notice about severities from another vendor no longer makes a scan partial. A scan is partial when two paths differ only in letter case or Unicode normalization.
- Reviews exclude more credential files, such as `.npmrc`, `.netrc`, `id_rsa` and `*.env`. An earlier open finding in one of these files can no longer be verified.
- A resolved finding that recurs is reported as open again.
- The provider connection fails if `MORTIS_API_KEY` has fewer than 8 characters.

## 0.2.10 - 2026-12-09

Mortis Action now installs Mortis Engine 0.1.17. When upgrading from v0.2.9, keep your workflow permissions and `MORTIS_STATE_KEY`. The Engine version is part of the incremental reuse check, so the first incremental PR review after upgrading checks the full diff and carries forward open findings from saved history. Inputs, outputs, permissions and the Trivy 0.76.2 installer are unchanged.

### Engine 0.1.17

- Reviews now also report low-severity issues in the changed code: style, formatting, naming, readability, maintainability, test, documentation and accessibility problems. Reviews publish more findings and use more tokens. In a small Engine benchmark, token use was about 2.1 times that of 0.1.16 and grounded precision fell from 83.3% to 73.5%. Check `token_budget` and `assessment_token_budget` in `mortis.toml`. Set `inline-min-severity: medium` to keep low-severity findings out of inline comments. With `fail-on-severity: low`, these findings can block a PR.
- A discovery result that is invalid after the model used every source round now gets its one repair request. Before, the file failed with `invalid_result` or `malformed_response`, and its findings were lost.
- Code graph context reads more valid syntax in JSX, TypeScript, JavaScript, Python, C, C++, Rust and Java. One unparsable file no longer stops graph extraction for the whole repository. Graph context now requires the parser image `mortis-engine-parser:0.1.5`. Without it, the review continues without graph context.

## 0.2.9 - 2026-12-07

Mortis Action now installs Mortis Engine 0.1.16. When upgrading from v0.2.8, keep your workflow permissions and `MORTIS_STATE_KEY`. The Engine version and the new test target policy are part of the incremental reuse check, so the first incremental PR review after upgrading checks the full diff and carries forward open findings from saved history. Inputs, outputs, permissions and the Trivy 0.76.2 installer are unchanged.

### Fixed

- v0.2.3 through v0.2.8 fail before any step runs on current GitHub-hosted runners with `Unrecognized function: 'cancelled'` in `action.yml`. The final step now reads the cancellation state from `job.status`. Upgrade to v0.2.9 to run reviews, comparisons and scans again.

### Engine 0.1.16

- Reviews now include test files as review targets by default, for example `test_*.py`, `*.test.ts` and files under `__tests__/`. A PR that changes tests therefore uses more tokens. Fixtures, snapshots, `testdata` and generated files stay excluded. To exclude tests again, add their globs to `[review].exclusions` in `mortis.toml` on the base branch, for example `exclusions = "tests/**, **/test_*.py, **/*.test.ts"`. `/mortis ask` and `/mortis preview` also see test files now.
- Code graph context now also reads test files. A repository with many tests can exceed the default graph limits. The review then continues without graph context. Raise `[review.code_graph_limits]` or exclude tests to keep it.
- `[review].second_pass = "candidates"` in `mortis.toml` limits the optional second discovery pass to units whose first pass nominated a candidate. `second_pass = true` still revisits every unit.
- When a discovery request for several units fails validation after its repair, the Engine retries each unit separately instead of failing all of them as `invalid_result`.
- Anthropic and Bedrock Claude connections no longer fail with HTTP 400 on review schemas. Schemas that Anthropic rejects as too large are sent once more without the constraint, and the answer is still checked against the full schema. These rejections now report `schema_too_large` or `schema_unsupported` instead of `provider_error`.

## 0.2.8 - 2026-12-06

Mortis Action now installs Mortis Engine 0.1.13. When upgrading from v0.2.7, keep your workflow permissions and `MORTIS_STATE_KEY`. The Engine version is part of the incremental reuse check, so the first incremental PR review after upgrading checks the full diff and carries forward open findings from saved history. Inputs, outputs, permissions and the Trivy 0.76.2 installer are unchanged.

- New reviews send the same review and assessment requests as v0.2.7.
- Saved reviews and pinned assessment inputs record their assessment policy. A resumed review or a retried assessment keeps the policy it started with. A run saved by Engine 0.1.12 resumes with the current policy, and a run saved by an earlier Engine resumes with the evidence bar from before 0.1.12.

## 0.2.7 - 2026-12-06

Mortis Action now installs Mortis Engine 0.1.12. When upgrading from v0.2.6, keep your workflow permissions and `MORTIS_STATE_KEY`. The Engine review prompt changes, so the first incremental PR review checks the full diff and carries forward open findings from saved history. Inputs, outputs, permissions and the Trivy 0.76.2 installer are unchanged.

- Reviews report likely defects, including failures on unchanged lines that a changed caller, lock, contract or control flow makes reachable. Assessment still checks the trigger, consequence and source evidence of every candidate. It confirms a defect when normal operation can trigger it and the supplied source does not rule it out.
- With `review_sensitivity = "low_noise"` in `mortis.toml`, each confirmed candidate gets a second assessment that tries to refute it. Only findings that survive are reported. This uses more assessment requests, so a tight `assessment_token_budget` may need to be raised.
- A discovery result that cannot be parsed gets one repair request when its token usage is known.

## 0.2.6 - 2026-12-03

Mortis Action now installs Mortis Engine 0.1.11. When upgrading from v0.2.5, keep your workflow permissions and `MORTIS_STATE_KEY`. The Engine file policy version changes from 2 to 3, so the first incremental PR review checks the full diff and carries forward open findings from saved history. Inputs, outputs, permissions and the Trivy 0.76.2 installer are unchanged.

- Reviews and security scans include files that earlier releases excluded. Review tool folder exclusions match only a folder whose own name starts with a dot and ends with `review`, such as `.codereview/`. Files such as `.github/actions/code-review/action.yml` are eligible again.
- Private key exclusions no longer exclude program source with a key suffix in its name, such as `src/api.key.ts`. Any other name with a `.pem`, `.key`, `.p12` or `.pfx` part stays excluded, such as `server.key.bak` and `cert.pem.in`.

## 0.2.5 - 2026-11-28

Mortis Action now installs Mortis Engine 0.1.9. When upgrading from v0.2.4, keep your workflow permissions and `MORTIS_STATE_KEY`. The first incremental PR review checks the full diff and carries forward open findings from saved history.

- Security scans now check each supported manifest against dependency inventory from the same directory and package ecosystem. If inventory is missing, the Action returns exit code 2 and lists the affected manifest in the JSON report's `problems` field. Scans recognize PEP 751 Python lockfiles and can verify an empty npm project from its manifest and lockfile.
- If a scan response reaches the provider's output limit and the provider reports token usage, Mortis can request a shorter response once for that task within the same token budget. If a later source request fails, findings already validated during recovery still go to assessment.
- Reviews and scans redact GitHub App installation tokens from diffs and saved findings, even when the token belongs to another connection.

## 0.2.4 - 2026-11-27

Mortis Action now installs Mortis Engine 0.1.8. When upgrading from v0.2.3, keep your existing workflow permissions and `MORTIS_STATE_KEY`. The first incremental PR review checks the full diff to establish a fresh baseline and carries forward open findings from saved history.

- Subsequent reviews recheck previously reviewed Python importers when a module-level function is removed, switches between sync and async, or changes how existing calls bind arguments. Adding a compatible optional parameter still allows reuse.
- Reviews of deleted or renamed files find more callers in unchanged files, including package-relative and multiline Python imports, calls through aliases, and shell paths with escaped spaces.

## 0.2.3 - 2026-11-26

Upgrading from v0.2.2 keeps Mortis Engine 0.1.7, Trivy 0.76.2, and the Linux runner requirement. Keep your existing provider, model, and `MORTIS_STATE_KEY`. To pick up the new event filters, update your copy of the bundled review workflow as well as the Action pin.

- Use `/mortis review --full` for a full review, or `/mortis preview` to see scope and exclusions before making a provider call. Ask about a review thread by posting a question and its comment permalink in the PR conversation. Maintainers can also request reviews on Dependabot PRs there.
- Review PR retargets and filter unrelated comments before allocating a runner. Public GitHub.com repositories using automatic reviews must explicitly allow their workflow's `pull_request_target` event beginning December 2, 2026. Maintainers can also request reviews through a PR conversation.
- Enable `auto-describe` to fill the Mortis description block from the opening review. Enable `check-linked-issues` and grant `issues: read` to check linked acceptance criteria with the configured provider.
- Receive inline findings in groups of up to 25. Set `inline-min-severity` to route lower severities to the summary. Mortis protects discussions with replies and makes overflow findings available in the job summary or a seven-day Markdown index. Delivery counts are available as Action outputs.
- Enable `publish-check` for an advisory check on the reviewed head, or set `fail-on-severity` to enforce a threshold across current and carried-forward open findings. Blocking check names include the threshold and target branch, such as **Mortis Review (high) / main**. Both options require `checks: write`. PR workflows can read `policy-result` separately from the analysis status.
- When the latest saved review history cannot be read, Mortis reviews the diff and preserves the history for retry. An enforced severity policy reports `unevaluated`. The review message tells you when to set `MORTIS_STATE_KEY` and when to check the existing key and `actions: read` permission.
- Scan summaries show severity counts. Set `retain-scan-findings: true` to retain a sanitized seven-day index of titles and locations.

## 0.2.2 - 2026-11-26

Mortis Action now installs Mortis Engine 0.1.7. The first incremental PR review after upgrading reviews the full diff to establish a new baseline. Keep your existing `MORTIS_STATE_KEY` and workflow permissions.

- Incremental reviews recheck previously reviewed Python importers when a module-level function’s required parameters change or it gains or loses `*args` or `**kwargs`. Fully reverting a previously reviewed file change triggers a fresh review of the remaining diff when prior coverage would otherwise be reused.
- When a Python module under `src/` is deleted or renamed, reviews can find absolute imports of that module in unchanged files.
- GitHub release drafts now use the tagged version’s changelog entry as their description.

## 0.2.1 - 2026-11-26

- Upgrade to Mortis Engine 0.1.6 and retain caller coverage in encrypted review history. Deleting or renaming an eligible file triggers a full comparison so the review includes surviving callers.
- Restore security scans on Linux x64 and ARM64 by installing the Engine’s required Trivy version, 0.76.2.

## 0.2.0 - 2026-11-24

- Add opt-in incremental pull request reviews. Set `incremental = true` and configure the `MORTIS_STATE_KEY` secret to reuse coverage and carry open findings forward in encrypted per-PR history.
- Security scans in this version fail because it installs Trivy 0.76.0 and the Engine requires 0.76.2.

## 0.1.0 - 2026-11-24

- Run Mortis Engine on GitHub Actions for pull request reviews and branch comparisons.
- Publish PR summaries and inline findings, answer `/mortis ask` questions, and update PR descriptions with `/mortis describe`.
- Introduce the `scan` command. Its Trivy version mismatch is fixed in 0.2.1.
