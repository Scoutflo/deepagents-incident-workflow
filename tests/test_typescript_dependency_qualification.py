import copy
import importlib.util
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

SCRIPT_PATH = (
    Path(__file__).resolve().parents[1] / "scripts" / "typescript_dependency_qualification.py"
)
SPEC = importlib.util.spec_from_file_location("typescript_dependency_qualification", SCRIPT_PATH)
assert SPEC and SPEC.loader
qualification = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(qualification)


class TypeScriptDependencyQualificationTests(unittest.TestCase):
    def test_committed_lock_and_evidence_are_qualified(self) -> None:
        result = qualification.validate()
        self.assertTrue(result["ok"])
        self.assertEqual(result["node_version"], "22.23.2")
        self.assertEqual(result["deepagents_version"], "1.16.5")
        self.assertEqual(result["package_count"], 82)

    def test_lock_rejects_non_registry_source(self) -> None:
        lock = qualification.read_json(qualification.PACKAGE_LOCK)
        tampered = copy.deepcopy(lock)
        name = sorted(key for key in tampered["packages"] if key)[0]
        tampered["packages"][name]["resolved"] = "https://example.invalid/package.tgz"
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "package-lock.json"
            path.write_text(json.dumps(tampered), encoding="utf-8")
            with (
                mock.patch.object(qualification, "PACKAGE_LOCK", path),
                self.assertRaisesRegex(
                    qualification.QualificationError, "non-registry package source"
                ),
            ):
                qualification.validate()

    def test_lock_rejects_install_scripts(self) -> None:
        lock = qualification.read_json(qualification.PACKAGE_LOCK)
        tampered = copy.deepcopy(lock)
        name = sorted(key for key in tampered["packages"] if key)[0]
        tampered["packages"][name]["hasInstallScript"] = True
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "package-lock.json"
            path.write_text(json.dumps(tampered), encoding="utf-8")
            with (
                mock.patch.object(qualification, "PACKAGE_LOCK", path),
                self.assertRaisesRegex(
                    qualification.QualificationError, "lock evidence does not match"
                ),
            ):
                qualification.validate()

    def test_installer_checks_versions_and_symlink_before_replacement(self) -> None:
        installer = (
            qualification.ROOT / "scripts" / "install-deepagents-typescript-runtime.sh"
        ).read_text(encoding="utf-8")
        self.assertIn('node_version}" != "22.23.2"', installer)
        self.assertIn('npm_version}" != "10.9.8"', installer)
        symlink_guard = installer.index('if [[ -L "${runtime_dir}" ]]')
        replacement = installer.index('rm -rf -- "${runtime_dir}"')
        self.assertLess(symlink_guard, replacement)
        self.assertIn(
            '"${npm_bin}" ci --ignore-scripts --engine-strict --no-audit --no-fund',
            installer,
        )
        self.assertIn(
            '"${npm_bin}" prune --omit=dev --ignore-scripts --no-audit --no-fund',
            installer,
        )
        self.assertIn('"${npm_bin}" ls --omit=dev --all --json', installer)

    def test_online_sources_are_restricted_to_official_hosts(self) -> None:
        qualification.validated_upstream_url("https://registry.npmjs.org/deepagents/latest")
        qualification.validated_upstream_url(
            "https://api.github.com/repos/langchain-ai/deepagentsjs/git/tags/" + "a" * 40
        )
        qualification.validated_upstream_url(
            "https://docs.langchain.com/oss/javascript/deepagents/overview.md"
        )
        for url in (
            "http://registry.npmjs.org/deepagents/latest",
            "https://example.invalid/deepagents/latest",
            "https://api.github.com/repos/unrelated/project/git/tags/" + "a" * 40,
        ):
            with self.subTest(url=url), self.assertRaises(qualification.QualificationError):
                qualification.validated_upstream_url(url)

    def test_github_token_is_sent_only_to_the_github_api(self) -> None:
        with mock.patch.dict(qualification.os.environ, {"GITHUB_TOKEN": "synthetic-token"}):
            api_headers = qualification.upstream_headers(
                "https://api.github.com/repos/langchain-ai/deepagentsjs/git/tags/" + "a" * 40
            )
            registry_headers = qualification.upstream_headers(
                "https://registry.npmjs.org/deepagents/latest"
            )
            docs_headers = qualification.upstream_headers(
                "https://docs.langchain.com/oss/javascript/deepagents/overview.md"
            )
        self.assertEqual(api_headers["Authorization"], "Bearer synthetic-token")
        self.assertNotIn("Authorization", registry_headers)
        self.assertNotIn("Authorization", docs_headers)

    def test_redirect_rejects_an_unapproved_host(self) -> None:
        handler = qualification.ValidatingRedirectHandler()
        request = urllib.request.Request(
            "https://docs.langchain.com/oss/deepagents/code/overview.md"
        )
        with self.assertRaises(qualification.QualificationError):
            handler.redirect_request(
                request,
                None,
                302,
                "Found",
                {},
                "https://example.invalid/untrusted",
            )

    def test_redirect_strips_github_authorization_before_docs_host(self) -> None:
        handler = qualification.ValidatingRedirectHandler()
        request = urllib.request.Request(
            "https://api.github.com/repos/langchain-ai/deepagentsjs/git/tags/" + "a" * 40,
            headers={"Authorization": "Bearer synthetic-token"},
        )
        redirected = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://docs.langchain.com/oss/javascript/deepagents/overview.md",
        )
        self.assertIsNotNone(redirected)
        self.assertIsNone(redirected.get_header("Authorization"))

    def test_upstream_requests_disable_environment_proxies(self) -> None:
        response = mock.MagicMock()
        response.__enter__.return_value.geturl.return_value = (
            "https://docs.langchain.com/oss/javascript/deepagents/overview.md"
        )
        response.__enter__.return_value.read.return_value = b"official documentation"
        opener = mock.Mock()
        opener.open.return_value = response
        proxy_handler = object()
        with (
            mock.patch.object(
                qualification.urllib.request,
                "ProxyHandler",
                return_value=proxy_handler,
            ) as proxy_factory,
            mock.patch.object(
                qualification.urllib.request,
                "build_opener",
                return_value=opener,
            ) as build_opener,
        ):
            payload = qualification.upstream_bytes(
                "https://docs.langchain.com/oss/javascript/deepagents/overview.md"
            )
        self.assertEqual(payload, b"official documentation")
        proxy_factory.assert_called_once_with({})
        self.assertIs(build_opener.call_args.args[0], proxy_handler)
        self.assertIsInstance(
            build_opener.call_args.args[1], qualification.ValidatingRedirectHandler
        )

    def test_http_error_identifies_the_failed_upstream_url(self) -> None:
        url = "https://docs.langchain.com/oss/javascript/deepagents/overview.md"
        opener = mock.Mock()
        http_error = urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        self.addCleanup(http_error.close)
        opener.open.side_effect = http_error
        with (
            mock.patch.object(
                qualification.urllib.request,
                "build_opener",
                return_value=opener,
            ),
            self.assertRaises(qualification.QualificationError) as raised,
        ):
            qualification.upstream_bytes(url)
        self.assertEqual(
            str(raised.exception),
            f"upstream request failed with HTTP 404: {url}",
        )

    def test_online_advisory_gate_precedes_release_drift(self) -> None:
        with (
            mock.patch.object(
                qualification,
                "validate_online_npm_audit",
                side_effect=qualification.QualificationError(
                    "npm production advisory result changed: expected 0, found 1"
                ),
            ) as audit,
            mock.patch.object(qualification, "upstream_json") as upstream,
            self.assertRaisesRegex(
                qualification.QualificationError,
                "npm production advisory result changed",
            ),
        ):
            qualification.validate_online()
        audit.assert_called_once()
        upstream.assert_not_called()

    def test_lightweight_source_tag_is_bound_to_reviewed_commit(self) -> None:
        with mock.patch.object(
            qualification,
            "upstream_json",
            return_value={
                "object": {
                    "type": "commit",
                    "sha": qualification.EXPECTED_SOURCE["commit"],
                }
            },
        ) as upstream:
            qualification.validate_source_tag()
        upstream.assert_called_once()

    def test_source_tag_rejects_unexpected_git_object_type(self) -> None:
        with (
            mock.patch.object(
                qualification,
                "upstream_json",
                return_value={
                    "object": {
                        "type": "tree",
                        "sha": qualification.EXPECTED_SOURCE["tag_target"],
                    }
                },
            ),
            self.assertRaisesRegex(
                qualification.QualificationError,
                "source tag object drifted",
            ),
        ):
            qualification.validate_source_tag()


if __name__ == "__main__":
    unittest.main()
