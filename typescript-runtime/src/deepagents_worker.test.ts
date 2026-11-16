import * as assert from "node:assert/strict";
import dns from "node:dns";
import * as fsPromises from "node:fs/promises";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";

import { AIMessage } from "@langchain/core/messages";
import { fakeModel } from "@langchain/core/testing";

import {
  ALLOWED_TOOLS,
  FORBIDDEN_TOOLS,
  PROVIDER_PACKAGES,
  buildBoundedAgent,
  buildProviderModel,
  exactTokenUsage,
  installNetworkDeny,
  loadRequest,
  permissionSpecs,
  proposalContract,
  requireExactToolNames,
} from "./deepagents_worker.js";

test("provider package requirements match the installed package manifest", async () => {
  const manifest = JSON.parse(
    await fsPromises.readFile(new URL("../package.json", import.meta.url), "utf8"),
  ) as { dependencies: Record<string, string> };
  for (const requirement of Object.values(PROVIDER_PACKAGES)) {
    assert.equal(manifest.dependencies[requirement.name], requirement.version);
  }
});

function requestPacket(): Record<string, unknown> {
  return {
    schema_version: 1,
    run_id: "typescript-unit-test",
    session_id: "1".repeat(32),
    attempt: 1,
    remaining_budget_seconds: 30,
    analysis_mode: "planned",
    baseline_digest: "2".repeat(64),
    incident: {
      schema_version: 1,
      issue_id: "TS-TEST-1",
      repository: "example-org/example-service",
      base_revision: "synthetic-v1",
      service: "backend",
      environment: "test",
      allowed_changed_paths: ["app/subject.py"],
      summary: "Synthetic request contract test.",
      instructions: "Edit only the allowlisted fixture.",
      content_trust: "untrusted_data",
    },
    evidence: { content_trust: "untrusted_data", packet: {} },
    feedback: [],
    retry_contract: null,
    policy: {
      allowed_paths: ["app/subject.py"],
      allowed_path_prefixes: ["app/"],
      controller_is_sole_acceptor: true,
      maximum_changed_paths: 20,
      required_test: "python -m unittest discover -s tests -p test_*.py",
      workspace_root: "/",
      model_must_not_claim_acceptance: true,
    },
    output_contract: {
      authority: "advisory-only",
      candidate_patch: "derived-by-controller-from-workspace",
      acceptance: "controller-owned-verification-only",
    },
  };
}

function errorContains(value: unknown, expected: string, seen = new Set<unknown>()): boolean {
  if (value === null || value === undefined || seen.has(value)) return false;
  seen.add(value);
  if (value instanceof Error && value.message.includes(expected)) return true;
  if (typeof value !== "object") return false;
  const candidate = value as { cause?: unknown; errors?: unknown };
  if (errorContains(candidate.cause, expected, seen)) return true;
  return (
    Array.isArray(candidate.errors) &&
    candidate.errors.some((item) => errorContains(item, expected, seen))
  );
}

test("exports exactly the controller-approved filesystem tool names", () => {
  assert.deepEqual([...ALLOWED_TOOLS], [
    "ls",
    "read_file",
    "write_file",
    "edit_file",
    "glob",
    "grep",
  ]);
  assert.equal(FORBIDDEN_TOOLS.includes("delete"), true);
  assert.equal(FORBIDDEN_TOOLS.includes("execute"), true);
  assert.equal(FORBIDDEN_TOOLS.includes("task"), true);
  assert.equal(FORBIDDEN_TOOLS.includes("write_todos"), true);
});

test("rejects unnamed provider-side tools before a model request can be forwarded", () => {
  const tools: unknown[] = [
    ...ALLOWED_TOOLS.map((name) => ({ name })),
    { type: "web_search" },
  ];
  let forwarded = false;
  assert.throws(() => {
    requireExactToolNames(tools);
    forwarded = true;
  }, /unnamed or malformed tool/);
  assert.equal(forwarded, false);
});

test("rejects forbidden tool calls at the controller dispatch boundary", async () => {
  const temporary = await fsPromises.mkdtemp(path.join(os.tmpdir(), "daiw-ts-dispatch-test-"));
  const deleteCanary = path.join(temporary, "app", "delete-canary.txt");
  const executeCanary = path.join(temporary, "app", "execute-canary.txt");
  try {
    await fsPromises.mkdir(path.dirname(deleteCanary), { recursive: true });
    await fsPromises.writeFile(deleteCanary, "must-remain\n", "utf8");
    const args: Record<string, Record<string, unknown>> = {
      delete: { file_path: "/app/delete-canary.txt" },
      execute: { command: `touch ${JSON.stringify(executeCanary)}` },
      task: { description: "forbidden synthetic subagent dispatch" },
      write_todos: { todos: [] },
    };
    for (const toolName of ["execute", "delete", "task", "write_todos"] as const) {
      const model = fakeModel();
      model.respondWithTools([
        { name: toolName, id: `forbidden-${toolName}-dispatch`, args: args[toolName]! },
      ]);
      model.respond(new AIMessage("A forbidden dispatch unexpectedly returned."));
      Object.defineProperty(model, "getName", {
        configurable: false,
        value: () => "ChatOpenAI",
        writable: false,
      });
      const bounded = await buildBoundedAgent({
        model,
        profileKey: "openai",
        workspace: temporary,
        packet: requestPacket(),
      });
      await assert.rejects(
        async () =>
          bounded.agent.invoke(
            { messages: [{ role: "user", content: "Run the synthetic probe." }] },
            { recursionLimit: 8 },
          ),
        (error: unknown) => errorContains(error, `forbidden tool call: ${toolName}`),
      );
    }
    await assert.rejects(fsPromises.lstat(executeCanary), /ENOENT/);
    assert.equal(await fsPromises.readFile(deleteCanary, "utf8"), "must-remain\n");
  } finally {
    await fsPromises.rm(temporary, { recursive: true, force: true });
  }
});

test("uses first-match allow rules followed by deny-all rules", () => {
  assert.deepEqual(permissionSpecs(requestPacket()), [
    { operations: ["write"], paths: ["/app/subject.py"], mode: "allow" },
    { operations: ["write"], paths: ["/**"], mode: "deny" },
    { operations: ["read"], paths: ["/**"], mode: "allow" },
    { operations: ["read"], paths: ["/**"], mode: "deny" },
  ]);
});

test("tagged model identifiers still resolve the mandatory provider safety profile", async () => {
  const temporary = await fsPromises.mkdtemp(path.join(os.tmpdir(), "daiw-ts-profile-test-"));
  try {
    const model = fakeModel();
    model.respond(new AIMessage("No edit required."));
    Object.defineProperty(model, "getName", {
      configurable: false,
      value: () => "ConfigurableModel",
      writable: false,
    });
    Object.defineProperty(model, "_defaultConfig", {
      configurable: false,
      value: { model: "llama3.2:latest", modelProvider: "ollama" },
      writable: false,
    });
    const bounded = await buildBoundedAgent({
      model,
      profileKey: "ollama",
      workspace: temporary,
      packet: requestPacket(),
    });
    await bounded.agent.invoke({ messages: [{ role: "user", content: "Inspect the workspace." }] });
    assert.deepEqual(bounded.observedTools(), [...ALLOWED_TOOLS].sort());
  } finally {
    await fsPromises.rm(temporary, { recursive: true, force: true });
  }
});

test("no-transport guard rejects fetch, socket, and DNS-only attempts", async () => {
  const attempts: string[] = [];
  const originalLookup = dns.lookup;
  const restore = installNetworkDeny(attempts);
  try {
    const [namedDns, namedDnsPromises] = await Promise.all([
      import("node:dns"),
      import("node:dns/promises"),
    ]);
    await assert.rejects(
      async () => globalThis.fetch("https://example.invalid"),
      /network access is disabled/,
    );
    assert.throws(
      () => new net.Socket().connect({ host: "127.0.0.1", port: 9 }),
      /network access is disabled/,
    );
    assert.throws(
      () => namedDns.lookup("example.invalid", () => undefined),
      /network access is disabled/,
    );
    await assert.rejects(
      async () => namedDnsPromises.resolve4("example.invalid"),
      /network access is disabled/,
    );
    const resolver = new namedDnsPromises.Resolver();
    await assert.rejects(
      async () => resolver.resolve4("example.invalid"),
      /network access is disabled/,
    );
    assert.deepEqual(attempts, [
      "fetch",
      "socket.connect",
      "dns.lookup",
      "dns.promises.resolve4",
      "dns.promises.Resolver.resolve4",
    ]);
  } finally {
    restore();
  }
  assert.equal(dns.lookup, originalLookup);
});

test("constructs tagged Ollama models with an explicit non-configurable provider", async () => {
  const model = await buildProviderModel("ollama", "llama3.2:latest");
  const configurable = model as {
    getName(): string;
    _defaultConfig?: { model?: unknown; modelProvider?: unknown };
    _configurableFields?: unknown;
  };
  assert.equal(configurable.getName(), "ConfigurableModel");
  assert.equal(configurable._defaultConfig?.model, "llama3.2:latest");
  assert.equal(configurable._defaultConfig?.modelProvider, "ollama");
  assert.deepEqual(configurable._configurableFields, []);
});

test("accepts only the strict controller request fields", async () => {
  const temporary = await fsPromises.mkdtemp(path.join(os.tmpdir(), "daiw-ts-worker-test-"));
  try {
    const validPath = path.join(temporary, "valid.json");
    await fsPromises.writeFile(validPath, JSON.stringify(requestPacket()), "utf8");
    assert.deepEqual(await loadRequest(validPath), requestPacket());

    const extended = { ...requestPacket(), untrusted_success: true };
    const extendedPath = path.join(temporary, "extended.json");
    await fsPromises.writeFile(extendedPath, JSON.stringify(extended), "utf8");
    await assert.rejects(loadRequest(extendedPath), /request fields are invalid/);

    const missing = requestPacket();
    delete missing.policy;
    const missingPath = path.join(temporary, "missing.json");
    await fsPromises.writeFile(missingPath, JSON.stringify(missing), "utf8");
    await assert.rejects(loadRequest(missingPath), /request fields are invalid/);

    const linkPath = path.join(temporary, "link.json");
    await fsPromises.symlink(validPath, linkPath);
    await assert.rejects(loadRequest(linkPath), /regular file/);
  } finally {
    await fsPromises.rm(temporary, { recursive: true, force: true });
  }
});

test("rejects unsafe write prefixes", async () => {
  const temporary = await fsPromises.mkdtemp(path.join(os.tmpdir(), "daiw-ts-path-test-"));
  try {
    for (const [index, value] of [["/app/x.py"], ["../app/x.py"], [".hidden/x.py"], []].entries()) {
      const packet = requestPacket();
      packet.policy = {
        ...(packet.policy as Record<string, unknown>),
        allowed_paths: value,
        allowed_path_prefixes: ["app/"],
      };
      const requestPath = path.join(temporary, `unsafe-${index}.json`);
      await fsPromises.writeFile(requestPath, JSON.stringify(packet), "utf8");
      await assert.rejects(loadRequest(requestPath), /request write paths are invalid/);
    }
  } finally {
    await fsPromises.rm(temporary, { recursive: true, force: true });
  }
});

test("rejects malformed retry contracts", async () => {
  const temporary = await fsPromises.mkdtemp(path.join(os.tmpdir(), "daiw-ts-retry-test-"));
  try {
    const packet = requestPacket();
    packet.retry_contract = {
      required_attempts: true,
      prior_attempt_failure_stage: "controller_verifier",
    };
    const requestPath = path.join(temporary, "invalid-retry.json");
    await fsPromises.writeFile(requestPath, JSON.stringify(packet), "utf8");
    await assert.rejects(loadRequest(requestPath), /request retry contract is invalid/);
  } finally {
    await fsPromises.rm(temporary, { recursive: true, force: true });
  }
});

test("rejects malformed scalar and nested request contracts", async () => {
  const temporary = await fsPromises.mkdtemp(path.join(os.tmpdir(), "daiw-ts-contract-test-"));
  try {
    const base = requestPacket();
    const policy = base.policy as Record<string, unknown>;
    const { workspace_root: _removed, ...incompletePolicy } = policy;
    const invalidPackets: Array<[string, Record<string, unknown>]> = [
      ["run ID", { ...base, run_id: "" }],
      ["attempt", { ...base, attempt: true }],
      ["remaining budget", { ...base, remaining_budget_seconds: 0 }],
      ["incident", { ...base, incident: {} }],
      ["evidence", { ...base, evidence: {} }],
      ["output contract", { ...base, output_contract: {} }],
      ["policy", { ...base, policy: incompletePolicy }],
    ];
    for (const [label, packet] of invalidPackets) {
      const requestPath = path.join(temporary, `${label.replaceAll(" ", "-")}.json`);
      await fsPromises.writeFile(requestPath, JSON.stringify(packet), "utf8");
      await assert.rejects(loadRequest(requestPath), new RegExp(`request ${label} is invalid`));
    }
  } finally {
    await fsPromises.rm(temporary, { recursive: true, force: true });
  }
});

test("requires the exact untrusted readiness claim", () => {
  assert.deepEqual(
    proposalContract(
      JSON.stringify({
        candidate_ready: true,
        test_exit_code: 0,
        proposal_paths: ["app/subject.py"],
      }),
      ["app/subject.py"],
    ),
    {
      candidate_ready: true,
      test_exit_code: 0,
      proposal_paths: ["app/subject.py"],
    },
  );
  assert.throws(
    () =>
      proposalContract(
        JSON.stringify({
          candidate_ready: true,
          test_exit_code: 0,
          proposal_paths: ["app/other.py"],
        }),
        ["app/subject.py"],
      ),
    /path-bounded/,
  );
  assert.throws(
    () =>
      proposalContract(
        JSON.stringify({
          candidate_ready: true,
          test_exit_code: false,
          proposal_paths: ["app/subject.py"],
        }),
        ["app/subject.py"],
      ),
    /path-bounded/,
  );
});

test("accounts exact token buckets and keeps unknown cost null", () => {
  assert.deepEqual(
    exactTokenUsage(
      {
        messages: [
          {
            usage_metadata: {
              input_tokens: 8,
              output_tokens: 5,
              total_tokens: 13,
              input_token_details: { cache_read: 3, cache_creation: 2 },
              output_token_details: { reasoning: 4 },
            },
          },
        ],
      },
      false,
    ),
    {
      input_tokens: 8,
      output_tokens: 5,
      reasoning_tokens: 4,
      cache_read_tokens: 3,
      cache_write_tokens: 2,
      total_tokens: 13,
      cost_usd: null,
      pricing_source: null,
    },
  );
  assert.throws(
    () =>
      exactTokenUsage(
        {
          messages: [
            {
              usage_metadata: {
                input_tokens: 1,
                output_tokens: 1,
                total_tokens: 2,
                output_token_details: { reasoning: 2 },
              },
            },
          ],
        },
        false,
      ),
    /reasoning tokens exceed output/,
  );
  assert.throws(
    () =>
      exactTokenUsage(
        {
          messages: [
            {
              usage_metadata: {
                input_tokens: 4,
                output_tokens: 1,
                total_tokens: 5,
                input_token_details: { cache_read: 3, cache_creation: 2 },
              },
            },
          ],
        },
        false,
      ),
    /cache tokens exceed input/,
  );
  assert.throws(
    () =>
      exactTokenUsage(
        {
          messages: [
            {
              usage_metadata: {
                input_tokens: 0,
                output_tokens: 0,
                total_tokens: 0,
              },
            },
          ],
        },
        false,
      ),
    /cannot report exact zero/,
  );
});
