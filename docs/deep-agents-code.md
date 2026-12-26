# Why this project does not use Deep Agents Code

Deep Agents Code is LangChain's interactive coding-agent CLI, exposed as
`dcode`. It is useful for a human-operated coding session, but this repository
has a narrower requirement: an unattended candidate author must not gain
authority over verification, delivery, persistent state, or unrelated host
capabilities.

## Current compatibility status

The latest upstream CLI reviewed on 2026-12-26 is
`deepagents-code==0.2.30` at source commit
`354e3742e2f79c988dd9c790bd2154f15e661ee7`. It requires Python 3.14,
pins `deepagents==0.7.56`, and still advertises persistent memory, skills,
subagents, web access, shell/tool approvals, durable SQLite sessions, MCP,
hooks, extensions, and local or remote sandbox integrations. Its own threat
model states that non-interactive mode can mutate files and make permitted
network requests without human approval, and that the local backend is not
confined to the project by default. Those are product features, but they do not
satisfy this workflow's exact six-tool, ephemeral-state, and network boundary.
The CLI lane therefore remains disabled.

The reviewed `deepagents-code==0.2.30` CLI is not used by the workflow. Its
normal runtime includes durable sessions, memory and instruction discovery,
skills, subagents, shell and network-capable features, hooks, extensions, and
local or remote sandbox integrations. Managed configuration and approval modes
can narrow several surfaces, but do not provide one supported mode that proves
this project's exact ephemeral six-tool contract. The stock CLI therefore
remains review-only.

The promoted dependency snapshot records the complete current 17-page Code
documentation inventory, including the upstream changelog. That evidence is
used only to review compatibility; it does not add a CLI execution lane.

Wrapping the whole CLI with Docker network mode `none` also blocks the ordinary
remote-model connection. Allowing broad egress would restore model access but
would weaken the required network boundary. A shell-command allowlist is not a
substitute for process isolation or an exact tool allowlist.

## Why the SDK is safer here

The Python and TypeScript SDKs allow each worker to construct the exact
middleware, backend, permission rules, and tool set in code. That makes the
effective surface testable: both SDK smokes fail unless they observe precisely
the six approved filesystem tools and no network attempt.

This is not a claim that the SDK is universally better than `dcode`. The CLI is
the richer interactive product; the SDK is the better fit for this specific
controller-owned, fail-closed workflow.

## Reconsidering a CLI lane

A future optional `dcode` adapter would require both:

1. a supported way to disable memory loading and writes, skills, subagents,
   goals, hooks, plugins, MCP, fetch/network tools, update activity, shell, and
   session reuse so the effective tools exactly match controller policy; and
2. a request-bounded model broker or qualified local model transport that works
   while every other network path remains denied.

It would also need an exact package lock, pinned outer image, process-group
timeouts, ownership-checked cleanup, adversarial failure fixtures, and the same
controller-owned patch and verifier path. Until all of those conditions hold,
the SDK remains the supported integration and the CLI lane remains disabled.

## Upstream references

- [Deep Agents Code overview](https://docs.langchain.com/oss/deepagents/code/overview)
- [`deepagents-code` 0.2.30 source](https://github.com/langchain-ai/deepagents/tree/354e3742e2f79c988dd9c790bd2154f15e661ee7/libs/code)
- [Upstream threat model](https://github.com/langchain-ai/deepagents/blob/354e3742e2f79c988dd9c790bd2154f15e661ee7/libs/code/THREAT_MODEL.md)
