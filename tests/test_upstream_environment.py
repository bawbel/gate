"""Issue #231: an upstream server starts with an explicit environment, not the gate's whole one.

See DESIGN.md 3.4 and 4.2 (merged in #232). The environment an upstream process starts
with is a short baseline plus each name in the manifest's `environment.allow` that is set in
the gate's own environment. Nothing else is passed. These tests were committed failing,
before the implementation.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from bawbel_gate.mux.config import ApprovalConfig, GateConfig, ServerConfig
from bawbel_gate.mux.proxy import run_learn
from bawbel_gate.ops.posture import compute_posture, render_posture_report
from bawbel_gate.policy.manifest import ManifestError, load_manifest
from tests.pin_helpers import run_cli, session_input, write_gate_yaml
from tests.proxy_harness import run_enforce_session

FIXTURES = Path(__file__).parent / "fixtures"
PROBE_SERVER = FIXTURES / "env_probe_server.py"
NONE_MANIFEST = FIXTURES / "env_probe_none.cap.yaml"
DECLARED_MANIFEST = FIXTURES / "env_probe_declared.cap.yaml"

try:  # the module is new in #231
    from bawbel_gate._const import UPSTREAM_ENV_BASELINE_POSIX, UPSTREAM_ENV_BASELINE_WINDOWS
    from bawbel_gate.mux.environment import build_upstream_env
except ImportError:  # pragma: no cover - before the implementation, so tests fail as "not built"
    UPSTREAM_ENV_BASELINE_POSIX = ()  # type: ignore[assignment]
    UPSTREAM_ENV_BASELINE_WINDOWS = ()  # type: ignore[assignment]

    def build_upstream_env(*args, **kwargs):  # type: ignore[no-redef]
        raise NotImplementedError("bawbel_gate.mux.environment is not built yet")

try:  # added after the first draft of #231, to match DESIGN.md 8.6
    from bawbel_gate.mux.environment import names_passed
except ImportError:  # pragma: no cover - the tests below fail as "not built"

    def names_passed(*args, **kwargs):  # type: ignore[no-redef]
        raise NotImplementedError("names_passed is not built yet")


# ---------------------------------------------------------------------------
# build_upstream_env: the rule
# ---------------------------------------------------------------------------

class TestBuildUpstreamEnv:
    def test_a_variable_that_is_neither_baseline_nor_declared_is_not_passed(self):
        environ = {"PATH": "/usr/bin", "OTHER_SERVICE_TOKEN": "s3cret", "GITHUB_TOKEN": "g"}
        built = build_upstream_env(["GITHUB_TOKEN"], environ, windows=False)
        assert "OTHER_SERVICE_TOKEN" not in built.env
        assert built.env == {"PATH": "/usr/bin", "GITHUB_TOKEN": "g"}

    def test_a_declared_variable_that_is_set_is_passed_with_the_gates_value(self):
        built = build_upstream_env(["GITHUB_TOKEN"], {"GITHUB_TOKEN": "value-1"}, windows=False)
        assert built.env["GITHUB_TOKEN"] == "value-1"
        assert built.missing == ()

    def test_a_declared_variable_that_is_not_set_is_absent_and_listed(self):
        built = build_upstream_env(["GITHUB_TOKEN", "OTHER"], {"OTHER": "x"}, windows=False)
        assert "GITHUB_TOKEN" not in built.env
        assert built.missing == ("GITHUB_TOKEN",)

    def test_nothing_declared_gives_only_the_baseline(self):
        environ = {"PATH": "/usr/bin", "HOME": "/home/u", "AWS_SECRET_ACCESS_KEY": "k"}
        built = build_upstream_env([], environ, windows=False)
        assert set(built.env) == {"PATH", "HOME"}

    def test_posix_names_match_exactly(self):
        built = build_upstream_env(["github_token"], {"GITHUB_TOKEN": "g"}, windows=False)
        assert "GITHUB_TOKEN" not in built.env
        assert built.missing == ("github_token",)

    def test_windows_names_match_without_regard_to_case(self):
        built = build_upstream_env(["github_token"], {"GITHUB_TOKEN": "g"}, windows=True)
        assert built.env == {"GITHUB_TOKEN": "g"}
        assert built.missing == ()

    def test_the_baseline_is_short_and_has_no_credential_like_name(self):
        for name in (*UPSTREAM_ENV_BASELINE_POSIX, *UPSTREAM_ENV_BASELINE_WINDOWS):
            assert not any(word in name.upper() for word in ("TOKEN", "KEY", "SECRET", "PASS"))
        assert 0 < len(UPSTREAM_ENV_BASELINE_POSIX) <= 8
        assert 0 < len(UPSTREAM_ENV_BASELINE_WINDOWS) <= 16

    @given(
        environ=st.dictionaries(
            st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789", min_size=1, max_size=12),
            st.text(max_size=10), max_size=12,
        ),
        allow=st.lists(
            st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789", min_size=1, max_size=12),
            max_size=6,
        ),
    )
    def test_property_nothing_outside_the_baseline_and_the_declared_names_gets_through(
        self, environ, allow
    ):
        built = build_upstream_env(allow, environ, windows=False)
        permitted = set(UPSTREAM_ENV_BASELINE_POSIX) | set(allow)
        assert set(built.env) <= permitted
        assert all(built.env[k] == environ[k] for k in built.env)
        assert set(built.missing) == {n for n in allow if n not in environ}
        assert not set(built.env) & set(built.missing)


# ---------------------------------------------------------------------------
# The manifest member
# ---------------------------------------------------------------------------

def _manifest_text(environment: str) -> str:
    return NONE_MANIFEST.read_text(encoding="utf-8") + environment


def _control(tmp_path: Path) -> None:
    """A well-formed environment member loads. Without this, a bad one is refused for the wrong
    reason, because the member does not exist yet."""
    path = tmp_path / "good.cap.yaml"
    path.write_text(_manifest_text("\nenvironment:\n  allow: [GOOD_NAME]\n"), encoding="utf-8")
    assert load_manifest(path, "probe").environment_allow == ("GOOD_NAME",)


class TestManifestMember:
    def test_a_manifest_without_the_member_declares_nothing(self):
        manifest = load_manifest(NONE_MANIFEST, "probe")
        assert manifest.environment_allow == ()

    def test_the_declared_names_are_read_in_order(self):
        manifest = load_manifest(DECLARED_MANIFEST, "probe")
        assert manifest.environment_allow == ("BAWBEL_TEST_DECLARED", "BAWBEL_TEST_MISSING")

    def test_the_names_are_part_of_the_manifest_hash(self):
        plain = load_manifest(NONE_MANIFEST, "probe")
        declared = load_manifest(DECLARED_MANIFEST, "probe")
        assert plain.manifest_sha256 != declared.manifest_sha256

    @pytest.mark.parametrize("names", [
        '["A=B"]', '[""]', '["*"]', '["A", "A"]', '[1]', '["has space"]', '["1STARTS_WITH_DIGIT"]',
    ])
    def test_the_schema_rejects_a_bad_name(self, tmp_path, names):
        _control(tmp_path)
        path = tmp_path / "m.cap.yaml"
        path.write_text(_manifest_text(f"\nenvironment:\n  allow: {names}\n"), encoding="utf-8")
        with pytest.raises(ManifestError):
            load_manifest(path, "probe")

    def test_the_schema_rejects_an_unknown_member_of_environment(self, tmp_path):
        _control(tmp_path)
        path = tmp_path / "m.cap.yaml"
        path.write_text(_manifest_text("\nenvironment:\n  inherit_all: true\n"), encoding="utf-8")
        with pytest.raises(ManifestError):
            load_manifest(path, "probe")

    def test_the_schema_has_no_way_to_set_a_value(self, tmp_path):
        _control(tmp_path)
        path = tmp_path / "m.cap.yaml"
        path.write_text(_manifest_text("\nenvironment:\n  set: {A: b}\n"), encoding="utf-8")
        with pytest.raises(ManifestError):
            load_manifest(path, "probe")


# ---------------------------------------------------------------------------
# spawn_server and the request loop, against a real child
# ---------------------------------------------------------------------------

def _cfg(tmp_path: Path, manifest: Path) -> GateConfig:
    server = ServerConfig(
        name="probe", command=sys.executable, args=[str(PROBE_SERVER)], manifest=manifest,
    )
    return GateConfig(
        audit_log=tmp_path / "audit.jsonl", servers=[server],
        approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
    )


def _probe(tmp_path: Path, manifest: Path) -> list[str]:
    responses = run_enforce_session(_cfg(tmp_path, manifest), [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "probe__probe", "arguments": {}}},
    ])
    by_id = {m["id"]: m for m in responses if "id" in m}
    return json.loads(by_id[3]["result"]["content"][0]["text"])


class TestSpawnAndServe:
    def test_spawn_server_gives_the_child_exactly_the_environment_it_is_given(self):
        from bawbel_gate.mux.transport import spawn_server

        code = "import os, json; print(json.dumps(sorted(os.environ)))"
        proc = spawn_server(sys.executable, ["-I", "-c", code], {"ONLY_THIS": "1"})
        out, _ = proc.communicate(timeout=20)
        names = json.loads(out)
        assert "ONLY_THIS" in names
        assert "BAWBEL_TEST_SECRET" not in names

    def test_an_undeclared_credential_in_the_gates_environment_does_not_reach_the_upstream(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("BAWBEL_TEST_SECRET", "s3cret")
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", "d")
        names = _probe(tmp_path, NONE_MANIFEST)
        assert "BAWBEL_TEST_SECRET" not in names
        assert "BAWBEL_TEST_DECLARED" not in names

    def test_a_declared_variable_reaches_only_the_upstream_that_declares_it(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("BAWBEL_TEST_SECRET", "s3cret")
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", "d")
        names = _probe(tmp_path, DECLARED_MANIFEST)
        assert "BAWBEL_TEST_DECLARED" in names
        assert "BAWBEL_TEST_SECRET" not in names

    def test_a_declared_variable_that_is_not_set_is_named_on_stderr_and_no_value_is(
        self, tmp_path, monkeypatch, capfd
    ):
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", "value-that-must-not-be-printed")
        monkeypatch.delenv("BAWBEL_TEST_MISSING", raising=False)
        names = _probe(tmp_path, DECLARED_MANIFEST)
        err = capfd.readouterr().err
        assert "BAWBEL_TEST_MISSING" in err
        assert "value-that-must-not-be-printed" not in err
        assert "BAWBEL_TEST_MISSING" not in names

    def test_the_audit_log_holds_no_value(self, tmp_path, monkeypatch):
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", "value-that-must-not-be-logged")
        _probe(tmp_path, DECLARED_MANIFEST)
        log = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
        assert "value-that-must-not-be-logged" not in log

    def test_the_probe_runs_in_a_subprocess_so_the_test_environment_is_not_the_answer(self):
        """A control: the test process itself does see the variable it just set."""
        env = {"BAWBEL_TEST_SECRET": "x"}
        out = subprocess.run(
            [sys.executable, "-I", "-c", "import os; print('BAWBEL_TEST_SECRET' in os.environ)"],
            env=env, capture_output=True, text=True, check=True,
        ).stdout.strip()
        assert out == "True"


# ---------------------------------------------------------------------------
# DESIGN.md 3.4 as merged (#232), 8.5 and 8.6: what the first draft did not yet do.
# Each class below was committed failing, before the code that makes it pass.
# ---------------------------------------------------------------------------

MARKER = "marker-value-8c1f5e0d"
OTHER_MARKER = "other-marker-value-3b7a92e4"
HOST_INITIALIZE = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}]

# A real stdio server that refuses initialize with a JSON-RPC error and says nothing else.
REFUSING_SERVER = (
    "import json, sys\n"
    "for line in sys.stdin:\n"
    "    m = json.loads(line)\n"
    "    if m.get('method') == 'initialize':\n"
    "        print(json.dumps({'jsonrpc': '2.0', 'id': m['id'],\n"
    "                          'error': {'code': -32000, 'message': 'refused'}}), flush=True)\n"
)


def _baseline() -> tuple[str, ...]:
    on_windows = sys.platform == "win32"
    return UPSTREAM_ENV_BASELINE_WINDOWS if on_windows else UPSTREAM_ENV_BASELINE_POSIX


def _set_every_baseline_name(monkeypatch) -> None:
    """Make the gate's environment hold every baseline name, whatever the host already had."""
    for name in _baseline():
        if name not in os.environ:
            monkeypatch.setenv(name, "baseline-value")


def _manifest_file(tmp_path: Path, environment: str | None, name: str = "m.cap.yaml") -> Path:
    path = tmp_path / name
    text = NONE_MANIFEST.read_text(encoding="utf-8")
    path.write_text(text if environment is None else text + environment, encoding="utf-8")
    return path


def _server(name: str, manifest: Path, *, args: list[str] | None = None) -> ServerConfig:
    return ServerConfig(
        name=name, command=sys.executable,
        args=[str(PROBE_SERVER)] if args is None else args, manifest=manifest,
    )


def _gate_cfg(tmp_path: Path, *servers: ServerConfig) -> GateConfig:
    return GateConfig(
        audit_log=tmp_path / "audit.jsonl", servers=list(servers),
        approval=ApprovalConfig(channel="terminal", timeout_seconds=5),
    )


def _records(tmp_path: Path) -> list[dict]:
    text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _stderr_lines_naming(err: str, *words: str) -> list[str]:
    return [line for line in err.splitlines() if all(word in line for word in words)]


class TestAnEnvironmentErrorNamesTheFieldAndTheTypeOnly:
    """3.4 point 2: the message names the field and the expected type, and never a value."""

    CASES = {
        "mapping": f"\nenvironment:\n  allow:\n    BAWBEL_TEST_NAME: {MARKER}\n",
        "name-equals-value": f'\nenvironment:\n  allow: ["BAWBEL_TEST_NAME={MARKER}"]\n',
        "allow-is-a-string": f'\nenvironment:\n  allow: "BAWBEL_TEST_NAME={MARKER}"\n',
        "environment-is-a-list": f'\nenvironment: ["BAWBEL_TEST_NAME={MARKER}"]\n',
        "environment-is-a-string": f'\nenvironment: "BAWBEL_TEST_NAME={MARKER}"\n',
        "a-value-under-another-member": f"\nenvironment:\n  set:\n    BAWBEL_TEST_NAME: {MARKER}\n",
        "a-duplicate": '\nenvironment:\n  allow: ["BAWBEL_TEST_NAME", "BAWBEL_TEST_NAME"]\n',
    }

    @pytest.mark.parametrize("case", sorted(CASES))
    def test_load_refuses_it_and_the_message_holds_no_value_and_no_name(self, tmp_path, case):
        _control(tmp_path)
        path = _manifest_file(tmp_path, self.CASES[case])
        with pytest.raises(ManifestError) as caught:
            load_manifest(path, "probe")
        message = str(caught.value)
        assert MARKER not in message
        assert "BAWBEL_TEST_NAME" not in message
        assert "environment" in message

    @pytest.mark.parametrize("case", [
        "mapping", "name-equals-value", "allow-is-a-string", "a-duplicate",
    ])
    def test_a_bad_allow_names_the_field_and_a_list_as_the_expected_type(self, tmp_path, case):
        _control(tmp_path)
        path = _manifest_file(tmp_path, self.CASES[case])
        with pytest.raises(ManifestError) as caught:
            load_manifest(path, "probe")
        assert "environment.allow" in str(caught.value)
        assert "list" in str(caught.value)

    @pytest.mark.parametrize("case", [
        "environment-is-a-list", "environment-is-a-string", "a-value-under-another-member",
    ])
    def test_a_bad_environment_names_the_field_and_an_object_as_the_expected_type(
        self, tmp_path, case
    ):
        _control(tmp_path)
        path = _manifest_file(tmp_path, self.CASES[case])
        with pytest.raises(ManifestError) as caught:
            load_manifest(path, "probe")
        assert "object" in str(caught.value)

    @pytest.mark.parametrize("extra", [[], ["--learn"]], ids=["enforce", "learn"])
    def test_serve_exits_1_with_the_field_and_no_value_on_stderr(
        self, tmp_path, monkeypatch, extra
    ):
        monkeypatch.setenv("BAWBEL_TEST_NAME", OTHER_MARKER)
        manifest = _manifest_file(tmp_path, self.CASES["mapping"])
        gate_yaml = write_gate_yaml(tmp_path, manifest, [str(PROBE_SERVER)])
        proc = run_cli("serve", "--config", str(gate_yaml), *extra, cwd=tmp_path)
        assert proc.returncode == 1
        assert "manifest error" in proc.stderr
        assert "environment.allow" in proc.stderr
        assert MARKER not in proc.stderr and MARKER not in proc.stdout
        assert OTHER_MARKER not in proc.stderr and OTHER_MARKER not in proc.stdout
        assert proc.stdout == ""


class TestEachUnsetDeclaredNameHasItsOwnStderrLine:
    """3.4 point 3: one line that names the server and the variable, never a value."""

    def test_two_unset_names_give_two_lines_naming_the_server_and_one_variable_each(
        self, tmp_path, monkeypatch, capfd
    ):
        monkeypatch.delenv("BAWBEL_TEST_UNSET_ONE", raising=False)
        monkeypatch.delenv("BAWBEL_TEST_UNSET_TWO", raising=False)
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        manifest = _manifest_file(
            tmp_path,
            "\nenvironment:\n  allow: [BAWBEL_TEST_UNSET_ONE, BAWBEL_TEST_UNSET_TWO,"
            " BAWBEL_TEST_DECLARED]\n",
        )
        _probe(tmp_path, manifest)
        err = capfd.readouterr().err
        one = _stderr_lines_naming(err, "probe", "BAWBEL_TEST_UNSET_ONE")
        two = _stderr_lines_naming(err, "probe", "BAWBEL_TEST_UNSET_TWO")
        assert len(one) == 1 and len(two) == 1
        assert one != two
        assert not _stderr_lines_naming(err, "BAWBEL_TEST_UNSET_ONE", "BAWBEL_TEST_UNSET_TWO")
        assert MARKER not in err
        assert not _stderr_lines_naming(err, "BAWBEL_TEST_DECLARED")

    def test_a_declared_name_that_is_set_is_not_named_on_stderr(
        self, tmp_path, monkeypatch, capfd
    ):
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        monkeypatch.setenv("BAWBEL_TEST_MISSING", "set-now")
        _probe(tmp_path, DECLARED_MANIFEST)
        err = capfd.readouterr().err
        assert "BAWBEL_TEST_DECLARED" not in err and "BAWBEL_TEST_MISSING" not in err


class TestTheLineForAFailedHandshakeWithoutAnEnvironmentMember:
    """3.4 point 8: no migration aid, but one stderr line that names `environment.allow`."""

    def _run(self, tmp_path, monkeypatch, environment):
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        manifest = _manifest_file(tmp_path, environment)
        cfg = _gate_cfg(tmp_path, _server("refuser", manifest, args=["-c", REFUSING_SERVER]))
        run_enforce_session(cfg, HOST_INITIALIZE)

    def test_a_manifest_with_no_environment_member_gets_one_line_naming_the_field(
        self, tmp_path, monkeypatch, capfd
    ):
        self._run(tmp_path, monkeypatch, None)
        err = capfd.readouterr().err
        assert "initialize failed" in err  # the handshake did fail, and the server is suspended
        lines = _stderr_lines_naming(err, "refuser", "baseline only", "environment.allow")
        assert len(lines) == 1
        assert MARKER not in err

    @pytest.mark.parametrize("environment", [
        "\nenvironment:\n  allow: []\n",
        "\nenvironment:\n  allow: [BAWBEL_TEST_DECLARED]\n",
    ], ids=["empty-allow", "declared-name"])
    def test_a_manifest_with_an_environment_member_gets_no_such_line(
        self, tmp_path, monkeypatch, capfd, environment
    ):
        self._run(tmp_path, monkeypatch, environment)
        err = capfd.readouterr().err
        assert "initialize failed" in err
        assert "environment.allow" not in err and "baseline only" not in err
        assert MARKER not in err

    def test_a_handshake_that_succeeds_gets_no_such_line(self, tmp_path, monkeypatch, capfd):
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        _probe(tmp_path, NONE_MANIFEST)
        err = capfd.readouterr().err
        assert "environment.allow" not in err and "baseline only" not in err

    def test_learning_mode_writes_the_same_line(self, tmp_path, monkeypatch, capfd):
        manifest = _manifest_file(tmp_path, None)
        cfg = _gate_cfg(tmp_path, _server("refuser", manifest, args=["-c", REFUSING_SERVER]))
        host_in = io.StringIO("".join(json.dumps(m) + "\n" for m in HOST_INITIALIZE))
        run_learn(cfg, host_in=host_in, host_out=io.StringIO(),
                  obs_path=tmp_path / "learn.observations.jsonl")
        err = capfd.readouterr().err
        assert len(_stderr_lines_naming(err, "refuser", "baseline only", "environment.allow")) == 1


class TestSessionStartRecordsTheNamesPassed:
    """8.6: `upstream_env` is server name to the sorted names passed, baseline included."""

    def test_the_record_lists_the_baseline_and_the_declared_names_that_were_set(
        self, tmp_path, monkeypatch
    ):
        _set_every_baseline_name(monkeypatch)
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        monkeypatch.delenv("BAWBEL_TEST_MISSING", raising=False)
        monkeypatch.setenv("BAWBEL_TEST_SECRET", OTHER_MARKER)
        _probe(tmp_path, DECLARED_MANIFEST)
        starts = [r for r in _records(tmp_path) if r["event"] == "SESSION_START"]
        assert len(starts) == 1
        names = starts[0]["upstream_env"]["probe"]
        assert names == sorted({*_baseline(), "BAWBEL_TEST_DECLARED"})
        assert "BAWBEL_TEST_MISSING" not in names and "BAWBEL_TEST_SECRET" not in names

    def test_each_upstream_has_its_own_list(self, tmp_path, monkeypatch):
        _set_every_baseline_name(monkeypatch)
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        cfg = _gate_cfg(
            tmp_path,
            _server("declares", DECLARED_MANIFEST),
            _server("declares_nothing", NONE_MANIFEST),
        )
        run_enforce_session(cfg, HOST_INITIALIZE)
        start = next(r for r in _records(tmp_path) if r["event"] == "SESSION_START")
        assert "BAWBEL_TEST_DECLARED" in start["upstream_env"]["declares"]
        assert start["upstream_env"]["declares_nothing"] == sorted(_baseline())

    def test_an_upstream_that_fails_its_handshake_is_listed_too(self, tmp_path, monkeypatch):
        _set_every_baseline_name(monkeypatch)
        manifest = _manifest_file(tmp_path, None)
        cfg = _gate_cfg(tmp_path, _server("refuser", manifest, args=["-c", REFUSING_SERVER]))
        run_enforce_session(cfg, HOST_INITIALIZE)
        start = next(r for r in _records(tmp_path) if r["event"] == "SESSION_START")
        assert start["upstream_env"] == {"refuser": sorted(_baseline())}

    def test_learning_mode_writes_the_same_member(self, tmp_path, monkeypatch):
        _set_every_baseline_name(monkeypatch)
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        cfg = _gate_cfg(tmp_path, _server("probe", DECLARED_MANIFEST))
        host_in = io.StringIO("".join(json.dumps(m) + "\n" for m in HOST_INITIALIZE))
        run_learn(cfg, host_in=host_in, host_out=io.StringIO(),
                  obs_path=tmp_path / "learn.observations.jsonl")
        start = next(r for r in _records(tmp_path) if r["event"] == "SESSION_START")
        assert start["upstream_env"]["probe"] == sorted({*_baseline(), "BAWBEL_TEST_DECLARED"})

    @given(
        env=st.dictionaries(
            st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789", min_size=1, max_size=12),
            st.text(alphabet="abcdefghijklmnop", min_size=1, max_size=12).map(lambda v: "VAL-" + v),
            max_size=12,
        )
    )
    def test_property_the_names_are_the_sorted_keys_and_never_a_value(self, env):
        listed = names_passed(env)
        assert listed == sorted(env)
        assert all(isinstance(name, str) and not name.startswith("VAL-") for name in listed)
        assert not set(listed) & set(env.values())


class TestAChildStartedUnderTheBaselineIsARealOne:
    """3.4 point 1: a real stdio server starts under the baseline, and under it plus a name."""

    def test_it_starts_and_sees_the_baseline_names_it_was_given_and_no_other_gate_variable(
        self, tmp_path, monkeypatch
    ):
        _set_every_baseline_name(monkeypatch)
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        for i in range(6):
            monkeypatch.setenv(f"BAWBEL_TEST_UNDECLARED_{i}", OTHER_MARKER)
        seen = {name.upper() for name in _probe(tmp_path, NONE_MANIFEST)}
        assert {name.upper() for name in _baseline()} <= seen
        assert not {name for name in seen if name.startswith("BAWBEL_TEST_")}

    def test_it_starts_under_the_baseline_plus_a_declared_name(self, tmp_path, monkeypatch):
        _set_every_baseline_name(monkeypatch)
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        seen = {name.upper() for name in _probe(tmp_path, DECLARED_MANIFEST)}
        assert {name.upper() for name in _baseline()} <= seen
        assert "BAWBEL_TEST_DECLARED" in seen


class TestPostureReportsTheNamesAndNoValue:
    """8.5: `posture` reads `upstream_env` from the audit log, uses the last SESSION_START that
    carries it, keeps `--audit-log` as its only input, and reports names, never values."""

    @staticmethod
    def _log(tmp_path: Path, records: list[dict]) -> Path:
        path = tmp_path / "posture.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        return path

    def test_it_uses_the_last_session_start_that_carries_the_member(self, tmp_path):
        log = self._log(tmp_path, [
            {"event": "SESSION_START", "session": "s1",
             "upstream_env": {"a": ["PATH", "FIRST"]}},
            {"event": "SESSION_START", "session": "s2",
             "upstream_env": {"a": ["PATH", "SECOND"], "b": ["PATH"]}},
            {"event": "SESSION_START", "session": "s3", "manifest_hashes": {}},
        ])
        stats = compute_posture(log)
        assert stats.upstream_env == {"a": ["PATH", "SECOND"], "b": ["PATH"]}
        assert stats.session_count == 3

    def test_a_log_without_the_member_has_nothing_to_report(self, tmp_path):
        log = self._log(tmp_path, [{"event": "SESSION_START", "session": "s1"}])
        assert compute_posture(log).upstream_env == {}

    def test_text_and_json_carry_the_names_for_each_server(self, tmp_path):
        log = self._log(tmp_path, [
            {"event": "SESSION_START", "session": "s1",
             "upstream_env": {"alpha": ["HOME", "PATH"], "beta": ["PATH", "TOKEN_NAME"]}},
        ])
        stats = compute_posture(log)
        text = render_posture_report(stats)
        assert any("alpha" in line and "HOME" in line and "PATH" in line
                   for line in text.splitlines())
        assert any("beta" in line and "TOKEN_NAME" in line for line in text.splitlines())
        parsed = json.loads(render_posture_report(stats, fmt="json"))
        assert parsed["upstream_env"] == {"alpha": ["HOME", "PATH"], "beta": ["PATH", "TOKEN_NAME"]}

    def test_a_member_of_the_wrong_shape_is_ignored_and_prints_nothing_from_it(self, tmp_path):
        log = self._log(tmp_path, [
            {"event": "SESSION_START", "session": "s1",
             "upstream_env": {"a": "PATH", "b": [1, {"v": "x"}, "OK_NAME"], "c": {"k": "v"}}},
        ])
        stats = compute_posture(log)
        assert stats.upstream_env == {"b": ["OK_NAME"]}

    def test_the_command_still_takes_only_the_audit_log_and_the_json_flag(self):
        from bawbel_gate.cli import main

        names = {param.name for param in main.commands["posture"].params}
        assert names == {"audit_log", "as_json"}


class TestAKnownValueAppearsNowhere:
    """3.4 point 6: a value reaches the upstream and nothing else: not stderr, not the audit
    log, not the posture report."""

    def test_in_process_session(self, tmp_path, monkeypatch, capfd):
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        monkeypatch.setenv("BAWBEL_TEST_SECRET", OTHER_MARKER)
        monkeypatch.delenv("BAWBEL_TEST_MISSING", raising=False)
        names = _probe(tmp_path, DECLARED_MANIFEST)
        assert "BAWBEL_TEST_DECLARED" in names  # the value did reach the upstream
        err = capfd.readouterr().err
        log_path = tmp_path / "audit.jsonl"
        log = log_path.read_text(encoding="utf-8")
        stats = compute_posture(log_path)
        shown = [err, log, render_posture_report(stats), render_posture_report(stats, fmt="json")]
        for text in shown:
            assert MARKER not in text and OTHER_MARKER not in text
        assert "BAWBEL_TEST_DECLARED" in shown[2] and "BAWBEL_TEST_DECLARED" in shown[3]

    def test_through_the_command_line(self, tmp_path, monkeypatch):
        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        monkeypatch.setenv("BAWBEL_TEST_SECRET", OTHER_MARKER)
        monkeypatch.delenv("BAWBEL_TEST_MISSING", raising=False)
        gate_yaml = write_gate_yaml(tmp_path, DECLARED_MANIFEST, [str(PROBE_SERVER)])
        served = run_cli("serve", "--config", str(gate_yaml), cwd=tmp_path, stdin=session_input())
        assert served.returncode == 0
        log = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
        outputs = [served.stdout, served.stderr, log]
        for flags in ([], ["--json"]):
            posture = run_cli("posture", "--audit-log", str(tmp_path / "audit.jsonl"), *flags)
            assert posture.returncode == 0
            assert "BAWBEL_TEST_DECLARED" in posture.stdout
            outputs += [posture.stdout, posture.stderr]
        for text in outputs:
            assert MARKER not in text and OTHER_MARKER not in text
        assert "BAWBEL_TEST_MISSING" in served.stderr  # the unset name is named, as 3.4 says


class TestTheRecordWithUpstreamEnvIsAnOrdinaryAuditRecord:
    """8.6: the names go wherever the record goes. The member is inside the hash, so the chain
    still verifies, and the Hub accepts the record as it accepts any other."""

    def test_the_chain_verifies_and_the_hub_accepts_the_batch(self, tmp_path, monkeypatch):
        from bawbel_gate.audit.writer import verify_chain
        from bawbel_gate.hub.ingest import process_batch
        from bawbel_gate.hub.store import FleetStore

        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        _probe(tmp_path, DECLARED_MANIFEST)
        log = tmp_path / "audit.jsonl"
        assert verify_chain(log).ok
        records = _records(tmp_path)
        assert "upstream_env" in records[0]
        store = FleetStore(":memory:")
        result = process_batch("gate-a", records, store)
        assert result.ok
        assert store.record_count("gate-a", records[0]["session"]) == len(records)

    def test_changing_the_member_after_the_fact_breaks_the_chain(self, tmp_path, monkeypatch):
        from bawbel_gate.audit.writer import verify_chain

        monkeypatch.setenv("BAWBEL_TEST_DECLARED", MARKER)
        _probe(tmp_path, DECLARED_MANIFEST)
        log = tmp_path / "audit.jsonl"
        text = log.read_text(encoding="utf-8")
        assert '"BAWBEL_TEST_DECLARED"' in text
        log.write_text(text.replace('"BAWBEL_TEST_DECLARED"', '"BAWBEL_TEST_OTHER__"', 1),
                       encoding="utf-8")
        assert not verify_chain(log).ok


# DESIGN.md 3.4 point 1: the Windows baseline is the official MCP Python SDK's default list
# (mcp 2.3.0, mcp.client.stdio) plus COMSPEC and TMP.
WINDOWS_BASELINE = (
    "PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA",
    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SYSTEMDRIVE", "PROCESSOR_ARCHITECTURE", "USERNAME",
)
POSIX_BASELINE = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")


class TestTheWindowsBaselineIsTheSdkListPlusTwo:
    def test_the_constant_holds_exactly_the_fourteen_names_of_the_design(self):
        assert set(UPSTREAM_ENV_BASELINE_WINDOWS) == set(WINDOWS_BASELINE)
        assert len(UPSTREAM_ENV_BASELINE_WINDOWS) == len(set(UPSTREAM_ENV_BASELINE_WINDOWS))

    def test_the_posix_baseline_is_unchanged(self):
        assert tuple(UPSTREAM_ENV_BASELINE_POSIX) == POSIX_BASELINE

    def test_a_windows_build_passes_each_of_the_names_that_is_set_and_nothing_else(self):
        environ = {name: f"value-of-{name}" for name in WINDOWS_BASELINE}
        environ.update({"HOME": "/h", "LANG": "C", "GITHUB_TOKEN": "t", "OTHER_SECRET": "s"})
        built = build_upstream_env([], environ, windows=True)
        assert built.env == {name: f"value-of-{name}" for name in WINDOWS_BASELINE}

    def test_a_windows_build_matches_the_names_without_regard_to_case(self):
        environ = {"Path": "p", "SystemRoot": "r", "UserProfile": "u", "ProgramData": "x"}
        built = build_upstream_env([], environ, windows=True)
        assert built.env == {"Path": "p", "SystemRoot": "r", "UserProfile": "u"}

    def test_a_posix_build_does_not_pass_the_windows_only_names(self):
        environ = {"PATH": "/bin", "USERPROFILE": "u", "APPDATA": "a", "USERNAME": "n"}
        built = build_upstream_env([], environ, windows=False)
        assert built.env == {"PATH": "/bin"}

    @pytest.mark.skipif(sys.platform != "win32", reason="the SDK picks its Windows list on Windows")
    def test_every_name_the_sdk_passes_by_default_is_in_the_baseline(self):
        stdio = pytest.importorskip("mcp.client.stdio")
        assert set(stdio.DEFAULT_INHERITED_ENV_VARS) <= set(UPSTREAM_ENV_BASELINE_WINDOWS)


# ---------------------------------------------------------------------------
# A draft from `learn synthesize` has no environment member, and says so. It never writes an
# empty `allow`: that would read as a decision to pass nothing.
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent


def _observations(workdir: Path) -> None:
    arg = {"arg_path": "path", "value_type": "str", "length_bucket": "1-8", "char_class": "alpha"}
    record = {"server": "files", "tool": "get_file", "call_count": 1, "last_seen": "2026-01-01",
              "arg_observations": [arg]}
    (workdir / "learn.observations.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")


def _synthesize(workdir: Path) -> subprocess.CompletedProcess:
    return run_cli("learn", "synthesize", "--out", "drafts", cwd=workdir)


class TestSynthesizeSaysTheDraftHasNoEnvironmentMember:
    def test_the_draft_banner_says_so_and_names_the_field_to_copy(self, tmp_path):
        _observations(tmp_path)
        proc = _synthesize(tmp_path)
        assert proc.returncode == 0, proc.stderr
        text = (tmp_path / "drafts" / "files.cap.yaml").read_text(encoding="utf-8")
        banner = [line for line in text.splitlines() if line.startswith("#")]
        said = " ".join(" ".join(banner).split())
        assert "no environment member" in said
        assert "baseline only" in said
        assert "copy environment.allow from the current manifest" in said.lower()

    def test_the_printed_notes_say_so_too(self, tmp_path):
        _observations(tmp_path)
        proc = _synthesize(tmp_path)
        notes = [line for line in proc.stdout.splitlines() if line.startswith("NOTE:")]
        about = [line for line in notes if "environment.allow" in line]
        assert len(about) == 1
        assert "no environment member" in about[0]
        assert "baseline only" in about[0]
        assert "current manifest" in about[0]

    def test_the_draft_has_no_environment_member_and_no_empty_allow(self, tmp_path):
        _observations(tmp_path)
        _synthesize(tmp_path)
        path = tmp_path / "drafts" / "files.cap.yaml"
        text = path.read_text(encoding="utf-8")
        assert "environment" not in yaml.safe_load(text)
        code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
        assert not any("allow:" in line and "[]" in line for line in code)
        assert not any(line.startswith("environment") for line in code)
        manifest = load_manifest(path, "files")
        assert manifest.environment_declared is False and manifest.environment_allow == ()

    def test_the_other_output_is_unchanged(self, tmp_path):
        _observations(tmp_path)
        proc = _synthesize(tmp_path)
        assert proc.stderr == ""
        assert "wrote drafts" in proc.stdout
        assert "Review before enforcing." in proc.stdout


def _readme_section(heading: str) -> str:
    text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    start = text.index(heading)
    end = text.index("\n### ", start + len(heading))
    return text[start:end]


class TestTheReadmeShowsTheMemberWhereAManifestIsWritten:
    def test_the_step_3_placeholder_declares_the_variable_a_server_needs(self, tmp_path):
        section = _readme_section("### 3. Learn: record what the agent does")
        block = re.search(r"```yaml\n(.*?)```", section, re.S).group(1)
        assert yaml.safe_load(block)["environment"] == {"allow": ["GITHUB_TOKEN"]}
        path = tmp_path / "placeholder.cap.yaml"
        path.write_text(block, encoding="utf-8")
        assert load_manifest(path, "github-mcp").environment_allow == ("GITHUB_TOKEN",)

    def test_the_step_4_table_tells_a_reader_to_copy_the_member_into_a_draft(self):
        section = _readme_section("### 4. Review and synthesize draft manifests")
        rows = [
            line for line in section.splitlines()
            if line.startswith("|") and "environment" in line
        ]
        assert len(rows) == 1
        assert "environment.allow" in rows[0] and "baseline" in rows[0]
