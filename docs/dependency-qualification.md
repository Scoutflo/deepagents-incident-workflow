# Dependency qualification

The optional Deep Agents runtimes are reproducible for Python 3.11/3.12 and
TypeScript on Node 22.23.2 without vendoring third-party code. The repository
records resolver policy, exact dependency locks and integrity, package
provenance, license conclusions, source tags/commits, and reviewed official
documentation snapshots.

## Trusted records

- `security/dependency-policy.json` is the single source of truth for the exact
  `uv` version, official package index, resolution cutoff, universal resolution,
  and hash requirement.
- `requirements/deepagents-py311-universal.lock` and
  `requirements/deepagents-py312-universal.lock` contain exact transitive
  versions and PyPI artifact hashes.
- `security/dependency-qualification.json` binds both lock digests to the
  corresponding official PyPI release artifacts, license evidence, locked
  package versions, release uploads, Git tags, source-path commits, and all 40
  Deep Agents Python plus 17 Deep Agents Code documentation pages.
- `typescript-runtime/package-lock.json` is a lockfile v3 containing exact
  versions, official npm registry URLs, and SHA-512 integrity for all 82
  TypeScript runtime/build packages. Lifecycle scripts are forbidden.
- `security/typescript-dependency-qualification.json` binds that lock to Node
  22.23.2, npm 10.9.8, `deepagents@1.13.2`, its official npm tarball,
  `langchain-ai/deepagentsjs` tag and commit, license totals, audit result, and
  the official JavaScript and Code overview pages.

The installer separately compares every applicable installed distribution and
version with the selected lock before declaring the runtime valid.

The lock parser rejects unpinned requirements, malformed or duplicate hashes,
indexes, VCS references, local paths, and editable sources. Qualification also
rejects an artifact hash not present in official PyPI metadata, an upload newer
than the resolution cutoff, an unreviewed license, a license conclusion that
does not follow from its evidence, or a source tag that does not match the
locked Deep Agents or LangGraph version.

## Routine checks

The offline check is authoritative for installation and CI:

```bash
python3 -I scripts/dependency_qualification.py
./scripts/install-deepagents-runtime.sh
python3 -I scripts/typescript_dependency_qualification.py
./scripts/install-deepagents-typescript-runtime.sh
```

The online check compares the trusted record with the current official PyPI,
GitHub, and LangChain documentation surfaces:

```bash
python3 -I scripts/dependency_qualification.py --online
python3 -I scripts/typescript_dependency_qualification.py --online
```

Set `GITHUB_TOKEN` from a secret manager when GitHub's unauthenticated API
quota is insufficient. The qualification clients send it only to
`api.github.com`; package registries, documentation hosts, redirects, and
candidate runtimes never receive it.

Only HTTPS requests to the explicit PyPI, LangChain documentation, and tracked
LangChain GitHub repository paths are permitted. Redirect targets are checked
before they are followed. Online drift is a review signal, never permission to
change a pin automatically.

The scheduled `Upstream drift` workflow runs that comparison and rebuilds the
Python and TypeScript SDK smoke images. It has read-only repository permissions
and cannot create a branch, pull request, release, or deployment. The
TypeScript online check also reruns the production-only npm advisory query with
the qualified Node and npm versions before checking ordinary release drift; a
new advisory therefore cannot be masked by a newer package or documentation
release.

## Current blocked state

The 2026-11-16 review found these blockers in the exact installable locks:

- the Python locks contain `langgraph==1.2.11` and
  `langgraph-sdk==0.4.4`; [GHSA-3fx2-cqw9-xr3c](https://github.com/advisories/GHSA-3fx2-cqw9-xr3c)
  affects those versions and fixes them in 1.2.14 and 0.4.6 respectively;
- the TypeScript lock contains `zod@4.4.3`; the production-only npm audit now
  reports [GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5),
  fixed in 4.6.6; and
- `deepagents==0.7.11` and `deepagents@1.13.2` predate upstream fixes that bind
  permission decisions to symlink-resolved targets and constrain filesystem
  search results to their approved scope.

The affected LangGraph authenticated streaming path is not used by the default
local, no-checkpointer worker, and the default SDK smokes have no provider
transport. Those reachability limits reduce exposure but do not turn an
affected lock into a qualified live runtime. Do not use either SDK lane for
customer, live, or untrusted-repository work until new direct and transitive
pins pass the complete controlled-upgrade procedure below.

## Controlled upgrade

1. Start from a clean branch and run the current deterministic, SDK, public
   surface, and Docker smoke gates.
2. Install exactly the `uv` version named in `security/dependency-policy.json`
   into a disposable environment.
3. Change direct pins only when the new versions and upstream behavior have
   been deliberately selected. Change the resolution cutoff only to a reviewed
   UTC timestamp.
4. Run `UV_BIN=/path/to/exact/uv ./scripts/refresh-dependency-locks.sh`. The
   script launches `uv` under an environment allowlist with `--no-config`, an
   explicit official index, resolver strategy, prerelease policy, fork policy,
   cutoff, universal mode, binary metadata resolution, and hashes.
5. Review both lock diffs. Confirm that each new package is necessary, its
   license is acceptable, and supported targets still have binary wheels.
6. Run `python3 -I scripts/dependency_qualification.py --capture`. This writes
   only the ignored `security/dependency-qualification.candidate.json`; it does
   not alter the last-known-good record.
7. Diff the candidate against `security/dependency-qualification.json`. Review
   every package, artifact, license, tag, source-path, and documentation change.
8. Run `python3 -I scripts/dependency_qualification.py --promote`. Promotion
   rechecks current official evidence and atomically replaces the trusted record
   only after all checks pass.
9. Rebuild the Python 3.11 and 3.12 runtimes in clean environments, run
   `./scripts/run-network-isolated-sdk-smoke.sh`, and complete every command in
   `docs/verification.md`.

No dependency-update automation is authorized. A maintainer must own every
review and promotion.

For TypeScript upgrades, update exact versions in `package.json`, regenerate
the npm lock using the selected npm version, and review every resolved URL,
integrity, license, lifecycle-script flag, source tag, and provider adapter.
Then update the qualification record, compile the worker, record its new digest
in both workflow policies, rebuild the isolated runtime, and run the direct,
end-to-end, and network-none TypeScript smokes. Never use a floating semver
range or accept a local, Git, workspace, or alternate-registry dependency.

This qualification is not a signed supply-chain attestation. Python evidence
does not include an automated vulnerability scan; TypeScript records the
reviewed production `npm audit` result but does not treat it as a substitute for
lock integrity or runtime isolation. The separate manual advisory review above
must remain a release gate until a deliberately designed Python advisory source
and policy are approved.

## Rollback criteria

Keep the previous direct pins, both lockfiles, resolver policy, and qualification
record as one atomic review unit. Revert that unit if any of these occur:

- lock resolution, hash verification, provenance, or license validation fails;
- Python 3.11, Python 3.12, Node 22.23.2, npm 10.9.8, or locked package
  installation fails;
- the six-tool worker surface, path isolation, or no-transport behavior changes;
- deterministic tests, trusted verification, clean reapply, or draft delivery
  linkage changes;
- the OS network-disabled smoke, cleanup checks, or public-surface scan fails;
- upstream source/default changes cannot be explained and accepted explicitly.

Do not fix an upgrade by weakening hashes, widening hosts, allowing source
builds, accepting an unknown license, changing the verifier boundary, or
enabling a new tool. Those are separate design decisions with separate review.
