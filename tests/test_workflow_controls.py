import importlib.util
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

RUNNER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "runner.py"
RUNNER_SPEC = importlib.util.spec_from_file_location("daiw_controls_runner", RUNNER_PATH)
assert RUNNER_SPEC and RUNNER_SPEC.loader
runner = importlib.util.module_from_spec(RUNNER_SPEC)
RUNNER_SPEC.loader.exec_module(runner)

WORKER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "deepagents_worker.py"
WORKER_SPEC = importlib.util.spec_from_file_location("daiw_controls_worker", WORKER_PATH)
assert WORKER_SPEC and WORKER_SPEC.loader
worker = importlib.util.module_from_spec(WORKER_SPEC)
WORKER_SPEC.loader.exec_module(worker)

E2E_SMOKE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "deepagents_e2e_smoke.py"
E2E_SMOKE_SPEC = importlib.util.spec_from_file_location("daiw_controls_e2e_smoke", E2E_SMOKE_PATH)
assert E2E_SMOKE_SPEC and E2E_SMOKE_SPEC.loader
e2e_smoke = importlib.util.module_from_spec(E2E_SMOKE_SPEC)
E2E_SMOKE_SPEC.loader.exec_module(e2e_smoke)


class WorkflowControlTests(unittest.TestCase):
    def test_incident_schema_and_runtime_accept_only_declared_synthetic_fields(self) -> None:
        incident = runner.read_json(runner.FIXTURES / "incidents" / "event-indexing-collision.json")
        runner.validate_incident(incident)
        schema = runner.read_json(runner.PACKAGE_ROOT / "schemas" / "incident.schema.json")
        self.assertEqual(
            schema["properties"]["data_classification"],
            {"const": "synthetic-only"},
        )
        with self.assertRaisesRegex(runner.PolicyDenied, "unsupported fields"):
            runner.validate_incident({**incident, "undeclared": "value"})

    def test_e2e_smoke_scenario_allows_its_single_success_attempt(self) -> None:
        scenario = runner.read_json(runner.FIXTURES / "scenarios.json")[e2e_smoke.SMOKE_SCENARIO]
        self.assertEqual(e2e_smoke.SMOKE_MAX_ATTEMPTS, 1)
        self.assertIsNone(runner.scenario_retry_contract(scenario))
        plan = runner.scenario_execution_plan(scenario)
        self.assertIsNotNone(plan)
        self.assertEqual(
            sorted(edit["path"] for edit in plan["edits"]),
            e2e_smoke.SMOKE_PROPOSAL_PATHS,
        )

    def test_independent_diagnosis_rejects_supplied_analysis_before_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            artifact_root = Path(temporary)
            with self.assertRaisesRegex(runner.PolicyDenied, "forbids supplied"):
                runner.run_flow(
                    "retry-success",
                    independent_diagnosis=True,
                    artifact_root=artifact_root,
                )
            self.assertEqual(list(artifact_root.iterdir()), [])

    def test_independent_request_is_strict_and_contains_exact_paths(self) -> None:
        incident = runner.read_json(runner.FIXTURES / "incidents" / "exhausted.json")
        packet = runner.build_deepagents_request(
            run_id="independent-request",
            session_id="1" * 32,
            attempt=1,
            analysis_mode="independent-diagnosis",
            baseline_digest=runner.tree_digest(runner.FIXTURES / "repository"),
            exact_allowed_paths=["app/subject.py"],
            incident=incident,
            evidence=runner.collect_evidence(incident),
            feedback=[],
            deadline=time.monotonic() + 30,
        )
        self.assertEqual(packet["analysis_mode"], "independent-diagnosis")
        self.assertEqual(packet["policy"]["allowed_paths"], ["app/subject.py"])
        self.assertNotIn("diagnosis", packet)
        self.assertNotIn("controller_approved_execution_plan", packet)
        with tempfile.TemporaryDirectory() as temporary:
            request_path = Path(temporary) / "request.json"
            runner.write_json(request_path, packet)
            self.assertEqual(worker._load_request(request_path), packet)

    def test_usage_keeps_unknown_cost_null_and_rejects_invalid_reasoning(self) -> None:
        empty = runner.aggregate_token_usage([])
        self.assertIsNone(empty["cost_usd"])
        self.assertIsNone(empty["pricing_source"])
        self.assertEqual(
            runner.aggregate_token_usage([runner.zero_token_usage("fixture-no-transport")]),
            runner.zero_token_usage("fixture-no-transport"),
        )
        invalid = {
            **runner.zero_token_usage("scripted-no-transport"),
            "output_tokens": 1,
            "reasoning_tokens": 2,
            "total_tokens": 1,
        }
        with self.assertRaisesRegex(runner.PolicyDenied, "subset of output"):
            runner.validate_token_usage(invalid)
        with self.assertRaisesRegex(runner.PolicyDenied, "test exit code"):
            runner.validate_candidate_readiness(
                {
                    "candidate_ready": True,
                    "test_exit_code": False,
                    "proposal_paths": ["app/subject.py"],
                    "candidate_digest": "1" * 64,
                    "controller_is_authoritative": True,
                },
                {
                    "changed_paths": ["app/subject.py"],
                    "candidate_digest": "1" * 64,
                },
                require_ready=True,
            )
        invalid_cache = {
            **runner.zero_token_usage("scripted-no-transport"),
            "input_tokens": 4,
            "output_tokens": 1,
            "cache_read_tokens": 3,
            "cache_write_tokens": 2,
            "total_tokens": 5,
            "cost_usd": None,
            "pricing_source": None,
        }
        with self.assertRaisesRegex(runner.PolicyDenied, "cache token details"):
            runner.validate_token_usage(invalid_cache)

    def test_python_worker_readiness_and_usage_claims_are_strict(self) -> None:
        claim = worker._proposal_contract(
            json.dumps(
                {
                    "candidate_ready": True,
                    "test_exit_code": 0,
                    "proposal_paths": ["app/subject.py"],
                }
            ),
            ["app/subject.py"],
        )
        self.assertTrue(claim["candidate_ready"])
        with self.assertRaisesRegex(ValueError, "path-bounded"):
            worker._proposal_contract(
                json.dumps(
                    {
                        "candidate_ready": True,
                        "test_exit_code": 0,
                        "proposal_paths": ["app/other.py"],
                    }
                ),
                ["app/subject.py"],
            )
        usage = worker._exact_token_usage(
            {
                "messages": [
                    {
                        "usage_metadata": {
                            "input_tokens": 8,
                            "output_tokens": 5,
                            "total_tokens": 13,
                            "input_token_details": {"cache_read": 3, "cache_creation": 2},
                            "output_token_details": {"reasoning": 4},
                        }
                    }
                ]
            },
            scripted_smoke=False,
        )
        self.assertEqual(usage["reasoning_tokens"], 4)
        self.assertIsNone(usage["cost_usd"])
        with self.assertRaisesRegex(ValueError, "cannot report exact zero"):
            worker._exact_token_usage(
                {
                    "messages": [
                        {
                            "usage_metadata": {
                                "input_tokens": 0,
                                "output_tokens": 0,
                                "total_tokens": 0,
                            }
                        }
                    ]
                },
                scripted_smoke=False,
            )
        with self.assertRaisesRegex(ValueError, "cache tokens exceed input"):
            worker._exact_token_usage(
                {
                    "messages": [
                        {
                            "usage_metadata": {
                                "input_tokens": 4,
                                "output_tokens": 1,
                                "total_tokens": 5,
                                "input_token_details": {
                                    "cache_read": 3,
                                    "cache_creation": 2,
                                },
                            }
                        }
                    ]
                },
                scripted_smoke=False,
            )

    def test_with_docker_rejects_scenario_without_stack_before_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            artifact_root = Path(temporary)
            with self.assertRaisesRegex(runner.PolicyDenied, "does not define a Compose"):
                runner.run_flow(
                    "retry-success",
                    with_docker=True,
                    artifact_root=artifact_root,
                )
            self.assertEqual(list(artifact_root.iterdir()), [])

    def test_preflight_with_docker_requires_selected_service_contract(self) -> None:
        def execute(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["docker", "info"]:
                return subprocess.CompletedProcess(args, 0, "29.0.0|arm64\n", "")
            if args[:3] == ["docker", "image", "inspect"]:
                return subprocess.CompletedProcess(args, 0, "sha256:test|arm64\n", "")
            return subprocess.CompletedProcess(args, 1, "", "unavailable")

        with (
            mock.patch.object(runner.shutil, "which", return_value="/usr/bin/tool"),
            mock.patch.object(runner, "command", side_effect=execute),
        ):
            result = runner.preflight(with_docker=True)

        self.assertFalse(result["ok"])
        self.assertIn(
            "--with-docker requires --scenario with a service-stack contract",
            result["problems"],
        )

    def test_service_preflight_rejects_missing_pinned_image(self) -> None:
        scenario = runner.read_json(runner.FIXTURES / "scenarios.json")["event-indexing-collision"]
        compose = {
            "services": {
                "postgres": {
                    "image": (
                        "postgres:14.25-alpine@sha256:"
                        "e7d9e6aac7fe3232f7661da103aebc0ce38b04105b46af5e9edd5ef6bc343f20"
                    )
                },
                "kafka": {
                    "image": (
                        "apache/kafka:4.3.2@sha256:"
                        "852a0d49fc4e656b022e7f23785411802c9a088c78a7c5e39f33969de9c227a7"
                    )
                },
                "opensearch": {
                    "image": (
                        "opensearchproject/opensearch:3.10.1@sha256:"
                        "e4376b22e50c281676aba06a35eefcb28c6481d956ac751c71f2a4551eb4a108"
                    )
                },
                "verifier": {
                    "build": {
                        "context": str((runner.PACKAGE_ROOT / "docker/incident-poc").resolve()),
                        "dockerfile": "Dockerfile",
                    }
                },
            }
        }

        def execute(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["docker", "compose"]:
                return subprocess.CompletedProcess(args, 0, json.dumps(compose), "")
            if args[:3] == ["docker", "image", "inspect"]:
                return subprocess.CompletedProcess(
                    args,
                    1 if args[-1].startswith("apache/kafka:") else 0,
                    "",
                    "missing",
                )
            return subprocess.CompletedProcess(args, 1, "", "unexpected")

        with mock.patch.object(runner, "command", side_effect=execute):
            problems = runner.service_stack_environment_problems(
                scenario,
                runner.scenario_repository(scenario),
                "daiw-test",
            )

        self.assertEqual(len(problems), 1)
        self.assertIn("pinned service-stack image is unavailable: apache/kafka", problems[0])

    def test_source_drift_is_rejected_before_candidate_acceptance(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / "repository"
            runner.shutil.copytree(runner.FIXTURES / "repository", repository)
            artifacts = root / "artifacts"
            provider = runner.FixtureCandidateProvider(
                [runner.FIXTURES / "patches" / "correct.patch"],
                repeat_last_patch=True,
            )
            create_candidate = provider.create_candidate

            def mutate_source(**kwargs: object) -> object:
                candidate = create_candidate(**kwargs)
                subject = repository / "app" / "subject.py"
                subject.write_text(
                    subject.read_text(encoding="utf-8") + "\n# concurrent mutation\n",
                    encoding="utf-8",
                )
                return candidate

            with (
                mock.patch.object(runner, "scenario_repository", return_value=repository),
                mock.patch.object(provider, "create_candidate", side_effect=mutate_source),
                self.assertRaisesRegex(runner.FlowError, "expected SUCCEEDED, got REJECTED"),
            ):
                runner.run_flow(
                    "retry-success",
                    artifact_root=artifacts,
                    candidate_provider=provider,
                )

            run_dir = next(path for path in artifacts.iterdir() if path.is_dir())
            control = runner.read_json(run_dir / "control.json")
            self.assertIn("original baseline changed", control["failure_reason"])
            self.assertFalse((run_dir / "mock-github.json").exists())

    def test_absolute_provider_source_is_rejected_before_retention(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            artifact_root = Path(temporary)
            provider = runner.FixtureCandidateProvider([], repeat_last_patch=False)
            provider.source = str(runner.PACKAGE_ROOT / "provider-private")
            with self.assertRaisesRegex(ValueError, "not allowlisted"):
                runner.run_flow(
                    "exhausted",
                    artifact_root=artifact_root,
                    candidate_provider=provider,
                )
            self.assertEqual(list(artifact_root.iterdir()), [])

    def test_normal_preflight_requires_the_pinned_candidate_image(self) -> None:
        def execute(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["docker", "info"]:
                return subprocess.CompletedProcess(args, 0, "29.0.0|arm64\n", "")
            if args[:3] == ["docker", "image", "inspect"]:
                return subprocess.CompletedProcess(args, 1, "", "missing")
            return subprocess.CompletedProcess(args, 0, "0.7.56\n", "")

        with (
            mock.patch.object(runner.Path, "cwd", return_value=runner.PACKAGE_ROOT),
            mock.patch.object(runner.shutil, "which", return_value="/usr/bin/tool"),
            mock.patch.object(runner, "command", side_effect=execute),
        ):
            result = runner.preflight(with_docker=False)
        self.assertFalse(result["ok"])
        self.assertIn(
            "pinned candidate test image is unavailable; run "
            "./scripts/bootstrap-pinned-images.sh sandbox",
            result["problems"],
        )

    def test_retained_feedback_manifest_and_usage_mutations_are_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run_dir, _control = runner.run_flow(
                "retry-success",
                artifact_root=Path(temporary),
            )
            self.assertEqual(runner.verify_run(run_dir), [])
            request = runner.read_json(run_dir / "attempt-2-request.json")
            feedback = runner.read_json(run_dir / "attempt-1-feedback.json")
            self.assertEqual(request["feedback"], [feedback])

            feedback["command"] = "tampered retained command"
            feedback["unbounded_extra"] = "x" * 10_000
            feedback["feedback_sha256"] = runner.hashlib.sha256(
                json.dumps(
                    {key: value for key, value in feedback.items() if key != "feedback_sha256"},
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode()
            ).hexdigest()
            runner.write_json(run_dir / "attempt-1-feedback.json", feedback)
            request["feedback"] = [feedback]
            runner.write_json(run_dir / "attempt-2-request.json", request)
            runner.finalize_artifact_manifest(run_dir)
            issues = runner.verify_run(run_dir)
            self.assertIn("retained attempt 2 feedback fields are invalid", issues)
            self.assertIn("retained attempt 1 feedback is not canonical", issues)

            first_result_path = run_dir / "attempt-1-result.json"
            first_result = runner.read_json(first_result_path)
            first_result["usage"] = runner.zero_token_usage("scripted-no-transport")
            runner.write_json(first_result_path, first_result)
            second_usage = runner.read_json(run_dir / "attempt-2-result.json")["usage"]
            control_path = run_dir / "control.json"
            control = runner.read_json(control_path)
            control["usage"] = runner.aggregate_token_usage([first_result["usage"], second_usage])
            runner.write_json(control_path, control)
            runner.finalize_artifact_manifest(run_dir)
            issues = runner.verify_run(run_dir)
            self.assertIn("retained attempt 1 token usage is invalid", issues)

            (run_dir / "unexpected.txt").write_text("unexpected\n", encoding="utf-8")
            issues = runner.verify_run(run_dir)
            self.assertIn("final artifact manifest has missing or extra files", issues)
            self.assertIn("retained artifact is outside the allowlist: unexpected.txt", issues)

    def test_manifest_attempt_inventory_and_sanitized_list_are_exact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run_dir, _control = runner.run_flow(
                "retry-success",
                artifact_root=Path(temporary),
            )
            runner.write_json(
                run_dir / "attempt-5-feedback.json",
                {"forged": True},
            )
            runner.finalize_artifact_manifest(run_dir)
            self.assertIn(
                "retained artifact attempt exceeds control state: attempt-5-feedback.json",
                runner.verify_run(run_dir),
            )
            (run_dir / "attempt-5-feedback.json").unlink()
            manifest = runner.finalize_artifact_manifest(run_dir)
            manifest["sanitized_artifacts"] = ["control.json"]
            runner.write_json(run_dir / runner.ARTIFACT_MANIFEST_NAME, manifest)
            self.assertIn(
                "final artifact manifest sanitized artifacts are invalid",
                runner.verify_artifact_manifest(run_dir),
            )

    def test_cleanup_requires_all_nested_postconditions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run_dir, control = runner.run_flow(
                "event-indexing-collision",
                artifact_root=Path(temporary),
            )
            cleanup_path = run_dir / "pre-delivery-cleanup.json"
            cleanup = runner.read_json(cleanup_path)
            cleanup["candidate_container_cleanup"]["results"][0]["complete"] = False
            cleanup["candidate_container_cleanup"]["results"][0]["remaining_id"] = "deadbeef"
            runner.write_json(cleanup_path, cleanup)
            runner.finalize_artifact_manifest(run_dir)
            candidate = runner.read_json(run_dir / "attempt-1-candidate.json")
            result = runner.read_json(run_dir / "attempt-1-result.json")
            verification = runner.read_json(run_dir / "verification.json")
            scenario = runner.read_json(runner.FIXTURES / "scenarios.json")[
                "event-indexing-collision"
            ]
            delivery_issues, _ = runner.delivery_eligibility_issues(
                run_dir,
                control,
                candidate,
                result["test"],
                verification,
                scenario,
            )
            self.assertIn(
                "pre-delivery candidate-container cleanup result is invalid",
                delivery_issues,
            )
            self.assertIn(
                "pre-delivery aggregate cleanup postcondition is incomplete",
                runner.verify_run(run_dir),
            )

    def test_cleanup_accepts_idempotent_compose_absence_but_not_observation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run_dir = Path(temporary)
            runner.write_json(run_dir / "attempt-1-compose-intent.json", {"intent": True})
            empty_inventory = {
                "verified": True,
                "failures": [],
                "resources": {"containers": [], "networks": [], "volumes": []},
                "resource_count": 0,
            }
            cleanup = {
                "cleanup_complete": True,
                "workspace_cleanup": {"complete": True, "removed": [], "failures": []},
                "compose_cleanup": [
                    {
                        "project": "daiw-idempotent",
                        "compose_file": "compose.yaml",
                        "exit_code": 0,
                        "complete": True,
                        "ownership_verified": True,
                        "removed": False,
                        "resources_before": empty_inventory,
                        "resources_after": empty_inventory,
                        "output": "No owned Compose resources were present",
                    }
                ],
                "candidate_container_cleanup": {"complete": True, "results": []},
                "deepagents_cleanup_complete": True,
            }
            self.assertEqual(
                runner.cleanup_evidence_issues(
                    run_dir,
                    cleanup,
                    label="pre-delivery",
                ),
                [],
            )
            cleanup["compose_cleanup"][0]["resources_after"] = {
                **empty_inventory,
                "verified": False,
                "failures": ["container inventory command failed"],
            }
            self.assertIn(
                "pre-delivery Compose cleanup result is invalid",
                runner.cleanup_evidence_issues(
                    run_dir,
                    cleanup,
                    label="pre-delivery",
                ),
            )

    def test_scenario_relabel_cannot_disable_retained_retry_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run_dir, _control = runner.run_flow(
                "retry-success",
                artifact_root=Path(temporary),
            )
            control_path = run_dir / "control.json"
            control = runner.read_json(control_path)
            control["scenario"] = "timeout"
            control["retry_contract"] = None
            runner.write_json(control_path, control)
            runner.finalize_artifact_manifest(run_dir)
            issues = runner.verify_run(run_dir)
            self.assertIn("retained outcome does not match trusted scenario", issues)
            self.assertIn("retained attempt 1 retry contract is invalid", issues)

    def test_retry_verification_reruns_prior_patch_from_trusted_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run_dir, _control = runner.run_flow(
                "retry-success",
                artifact_root=Path(temporary),
            )
            patch_path = run_dir / "attempt-1-fixture.patch"
            patch_path.write_text(
                "diff --git a/app/subject.py b/app/subject.py\n"
                "--- a/app/subject.py\n"
                "+++ b/app/subject.py\n"
                "@@ -3 +3 @@ def normalize_subject(value: str) -> str:\n"
                "-    return value.strip()\n"
                "+    return 'broken'\n",
                encoding="utf-8",
            )
            patch_sha256 = runner.hashlib.sha256(patch_path.read_bytes()).hexdigest()
            with tempfile.TemporaryDirectory() as digest_temporary:
                workspace = runner.create_workspace(Path(digest_temporary), "candidate")
                applied = runner.apply_candidate(
                    workspace,
                    patch_path,
                    time.monotonic() + 30,
                )
            candidate_path = run_dir / "attempt-1-candidate.json"
            candidate = runner.read_json(candidate_path)
            candidate["patch_sha256"] = patch_sha256
            candidate["candidate_digest"] = applied["candidate_digest"]
            runner.write_json(candidate_path, candidate)
            result_path = run_dir / "attempt-1-result.json"
            result = runner.read_json(result_path)
            result["candidate_digest"] = applied["candidate_digest"]
            result["readiness"]["candidate_digest"] = applied["candidate_digest"]
            runner.write_json(result_path, result)
            feedback = runner.controller_feedback_record(
                attempt=1,
                candidate_digest=applied["candidate_digest"],
                test_result=result["test"],
                retained_root=run_dir,
            )
            runner.write_json(run_dir / "attempt-1-feedback.json", feedback)
            request = runner.read_json(run_dir / "attempt-2-request.json")
            request["feedback"] = [feedback]
            runner.write_json(run_dir / "attempt-2-request.json", request)
            runner.finalize_artifact_manifest(run_dir)
            self.assertIn(
                "retry contract attempt 1 retained repository_tests differs from re-run",
                runner.verify_run(run_dir),
            )

    def test_retention_redacts_local_paths_before_hashing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "record.json"
            runner.write_json(target, {"workspace": str(root / "attempt-1" / "workspace")})
            text = target.read_text(encoding="utf-8")
            self.assertNotIn(str(root), text)
            self.assertIn("[REDACTED_LOCAL_PATH]", text)

            feedback = runner.bounded_controller_feedback(
                [
                    {
                        "attempt": 1,
                        "stage": "controller_test",
                        "candidate_digest": "1" * 64,
                        "command": "test",
                        "exit_code": 1,
                        "passed": False,
                        "reason": f"failure in {root / 'attempt-1' / 'workspace'}",
                        "output": "failed",
                    }
                ],
                retained_root=root,
            )[0]
            runner.write_json(root / "attempt-1-feedback.json", feedback)
            retained = runner.read_json(root / "attempt-1-feedback.json")
            unhashed = {key: value for key, value in retained.items() if key != "feedback_sha256"}
            self.assertEqual(
                retained["feedback_sha256"],
                runner.hashlib.sha256(
                    json.dumps(unhashed, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest(),
            )

            patch = root / "attempt-1-fixture.patch"
            patch.write_text(f"synthetic path leak: {root}\n", encoding="utf-8")
            with self.assertRaisesRegex(runner.PolicyDenied, "local absolute path"):
                runner.sanitize_retained_artifacts(root)

    def test_retained_candidate_digest_is_recomputed_from_the_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run_dir, control = runner.run_flow(
                "retry-success",
                artifact_root=Path(temporary),
            )
            attempt = control["attempts"]
            forged_digest = "f" * 64

            candidate_path = run_dir / f"attempt-{attempt}-candidate.json"
            candidate = runner.read_json(candidate_path)
            candidate["candidate_digest"] = forged_digest
            runner.write_json(candidate_path, candidate)

            result_path = run_dir / f"attempt-{attempt}-result.json"
            result = runner.read_json(result_path)
            result["candidate_digest"] = forged_digest
            result["readiness"]["candidate_digest"] = forged_digest
            for check in result["test"]["checks"]:
                if isinstance(check.get("receipt"), dict):
                    check["receipt"]["candidate_digest"] = forged_digest
            runner.write_json(result_path, result)

            verification_path = run_dir / "verification.json"
            verification = runner.read_json(verification_path)
            verification["candidate_digest"] = forged_digest
            verification["tested_digest"] = forged_digest
            for check in verification["test"]["checks"]:
                if isinstance(check.get("receipt"), dict):
                    check["receipt"]["candidate_digest"] = forged_digest
            runner.write_json(verification_path, verification)

            control_path = run_dir / "control.json"
            retained_control = runner.read_json(control_path)
            retained_control["candidate_digest"] = forged_digest
            runner.write_json(control_path, retained_control)

            delivery_path = run_dir / "mock-github.json"
            delivery = runner.read_json(delivery_path)
            delivery["candidate_digest"] = forged_digest
            receipts = [
                next(
                    check["receipt"]
                    for check in packet["test"]["checks"]
                    if check.get("trusted_verifier_completed") is True
                )
                for packet in (result, verification)
            ]
            delivery["verifier_receipt_sha256"] = [
                runner.hashlib.sha256(
                    json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
                for receipt in receipts
            ]
            runner.write_json(delivery_path, delivery)
            runner.finalize_artifact_manifest(run_dir)

            self.assertIn(
                f"retained attempt {attempt} candidate digest does not match patch",
                runner.verify_run(run_dir),
            )


if __name__ == "__main__":
    unittest.main()
