"""Synthetic tests for the gateway configuration check (attestation_audit.py config).

The chain under test: the verified SNP report's HOST_DATA is the first 32 bytes
of SHA-384 over initdata.toml; the agent policy in it pins the litellm
container's KUBETEE_CONFIG_SHA256 and a startup argv that refuses any other
config.yaml. Every document here is synthetic; nothing contacts a live service.
"""

import hashlib
import json
import os
import re
import sys
from pathlib import Path

import pytest
import yaml

SCRIPT_DIR = (
    Path(__file__).resolve().parents[1] / "skills" / "kubetee-attestation-verification" / "scripts"
)
sys.path.insert(0, str(SCRIPT_DIR))

from attestation_audit import (
    CONFIG_STARTUP_LINES,
    PRIVACY_PINS,
    UNREADABLE,
    AuditError,
    config_audit,
    main,
    parse_gateway_initdata,
    privacy_report,
    read_config_value,
)
from test_attestation_verification import (
    FRESH,
    NOW,
    accept_paths,
    bound_evidence,
    capture_request,
    cli_inputs,
    healthy_report,
    leaf,  # noqa: F401  (pytest fixture)
    release_pass,
    signed_reference,
    write_capture_manifest,
)


@pytest.fixture(autouse=True)
def _pinned_wall_clock(monkeypatch):
    """The CRL staleness check also reads the system clock: pin it to NOW."""

    import attestation_audit

    monkeypatch.setattr(attestation_audit, "_wall_clock", lambda: NOW)


pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="secure descriptors/owner modes require POSIX"
)

IMAGE = "ghcr.io/kubetee-ai/litellm-database:1.112.2-kubetee.30@sha256:" + "ab" * 32
OTHER_IMAGE = "ghcr.io/kubetee-ai/litellm-database:1.112.2-kubetee.31@sha256:" + "cd" * 32
OLD_IMAGE = "ghcr.io/kubetee-ai/litellm-database:1.112.2-kubetee.26@sha256:" + "ab" * 32
CONFIG = b"""general_settings:
  disable_requester_ip_address_logging: true
  master_key: os.environ/PROXY_MASTER_KEY
  store_prompts_in_spend_logs: false
litellm_settings:
  cache: false
  callbacks:
  - prometheus
  - synthetic_module.synthetic_logger
  failure_callback: []
  json_logs_include_request: false
  log_raw_request_response: false
  set_verbose: false
  success_callback: []
  turn_off_message_logging: true
mcp_servers:
  example:
    description: A synthetic server whose description is long enough to fold
      onto a second line, as Helm renders it.
    url: https://mcp.synthetic.invalid/mcp
model_list: []
"""
SCRIPT = "\n".join(
    [
        "import hashlib, os",
        "env = dict(os.environ)",
        "# The config file comes from a ConfigMap the host can rewrite at any time.",
        *CONFIG_STARTUP_LINES[:2],
        '    raise SystemExit("startup: config does not match its measured digest")',
        CONFIG_STARTUP_LINES[2],
        'os.execve("/entry", ["/entry"], env)',
    ]
)


DEFAULT_ARGS = [
    "/app/.venv/bin/python",
    "-I",
    "-S",
    "-c",
    SCRIPT,
    "--config",
    "/run/kubetee-confidential/config.yaml",
    "--port",
    "4000",
]


def argv_digest(args):
    return hashlib.sha256(json.dumps(args, separators=(",", ":")).encode()).hexdigest()


def gateway_container(*, image=IMAGE, digest=None, env=None, args=None):
    digest = hashlib.sha256(CONFIG).hexdigest() if digest is None else digest
    return {
        "OCI": {
            "Annotations": {
                "io.kubernetes.cri.container-name": "litellm",
                "io.kubernetes.cri.image-name": image,
            },
            "Process": {
                "Env": env if env is not None else ["PATH=/bin", f"KUBETEE_CONFIG_SHA256={digest}"],
                "Args": list(DEFAULT_ARGS) if args is None else args,
            },
        }
    }


RULES = (
    "package agent_policy\n"
    "\n"
    "default CopyFileRequest := false\n"
    "default CreateContainerRequest := false\n"
    "default ExecProcessRequest := false\n"
    "default StartContainerRequest := true\n"
    "default WriteStreamRequest := false\n"
    "\n"
    "CreateContainerRequest if {\n"
    "\tp_oci.Process.Args == i_oci.Process.Args\n"
    "}"
)
POD_PATTERNS = {
    "hostname_regex": "^HOSTNAME=litellm-[a-z0-9]{5}$",
    "pod_name_regex": "^POD_NAME=litellm-[a-z0-9]{5}$",
    "initdata_env_regex": "^KUBETEE_INITDATA_B64=[A-Za-z0-9+/]+={0,2}$",
}


def make_initdata(*, role="litellm", containers=None, policy_tail="", rules=RULES, patterns=None):
    containers = [gateway_container()] if containers is None else containers
    data = {**POD_PATTERNS, **(patterns or {}), "containers": containers}
    policy = rules + "\npolicy_data := " + json.dumps(data) + policy_tail
    aa = '[token_configs]\n[token_configs.kbs]\nurl = "https://kbs.synthetic.invalid"'
    cdh = '[kbc]\nname = "cc_kbc"\nurl = "https://kbs.synthetic.invalid"'
    return (
        'algorithm = "sha384"\nversion = "0.1.0"\n\n[data]\n'
        f'role = "{role}"\n'
        f"\"aa.toml\" = '''\n{aa}\n'''\n"
        f"\"cdh.toml\" = '''\n{cdh}\n'''\n"
        f"\"policy.rego\" = '''\n{policy}\n'''\n"
    ).encode()


@pytest.fixture(autouse=True)
def reviewed_synthetic_startup_and_rules(monkeypatch):
    """Review the synthetic script and rules as this version reviewed the live ones."""

    monkeypatch.setattr(
        "attestation_audit.REVIEWED_STARTUP_SHA256",
        frozenset({argv_digest(DEFAULT_ARGS)}),
    )
    monkeypatch.setattr(
        "attestation_audit.REVIEWED_POLICY_RULES_SHA256",
        frozenset({hashlib.sha256(RULES.encode()).hexdigest()}),
    )


def host_data_of(initdata):
    return hashlib.sha384(initdata).hexdigest()[:64]


def url(host_data, name):
    return f"https://kubetee.ai/.well-known/tee-gateway-configs/{host_data}/{name}"


class ConfigFetcher:
    """Serve the published documents; a missing one is an HTTP failure."""

    def __init__(self, bodies):
        self.bodies = bodies
        self.calls = []

    def fetch(self, target, *, max_bytes, timeout=None, deadline=None):
        self.calls.append((target, max_bytes))
        if target not in self.bodies:
            raise AuditError("public HTTPS response status is not 200")
        return self.bodies[target]


def write_config_capture(
    root,
    leaf,  # noqa: F811
    initdata,
    *,
    report_host_data=None,
    served=True,
    reference_change=None,
    report=None,
):
    """A bound capture whose verified report carries HOST_DATA for initdata."""

    root.mkdir(exist_ok=True)
    host_data = report_host_data or host_data_of(initdata)
    evidence = bound_evidence(leaf)
    evidence["evidence"]["snp"]["attestation_report"]["host_data"] = list(bytes.fromhex(host_data))
    if served:
        evidence["evidence"]["vm_config"] = {
            "host_data": host_data,
            "initdata_toml": initdata.decode("utf-8"),
        }
    reference = signed_reference()
    reference["provenance"] = {"image_ref": IMAGE}
    reference["snp"]["host_data"] = {"sha384_uncompressed_initdata_toml_prefix32": host_data}
    reference["release_measurements"] = []
    if reference_change is not None:
        reference_change(reference)
    documents = {
        "request.json": capture_request(FRESH),
        "evidence.json": evidence,
        "reference.json": reference,
        "registry.json": {"version": 7, "synthetic": "signed-by-verifier"},
    }
    for name, document in documents.items():
        (root / name).write_text(json.dumps(document), encoding="utf-8")
    (root / "tls_leaf.der").write_bytes(leaf.der)
    write_capture_manifest(root)
    (root / "verdict.txt").write_text(report or healthy_report(), encoding="utf-8")
    return host_data


def published(host_data, initdata, config=CONFIG):
    return ConfigFetcher(
        {url(host_data, "initdata.toml"): initdata, url(host_data, "config.yaml"): config}
    )


def audit(root, fetcher):
    return config_audit(fetcher=fetcher, now=NOW, **accept_paths(root))


def test_a_published_config_bound_to_the_verified_report_is_verified(tmp_path, leaf):  # noqa: F811
    initdata = make_initdata()
    host_data = write_config_capture(tmp_path, leaf, initdata)
    fetcher = published(host_data, initdata)
    result = audit(tmp_path, fetcher)
    assert result["host_data"] == host_data
    assert result["image_ref"] == IMAGE
    assert result["config_sha256"] == hashlib.sha256(CONFIG).hexdigest()
    assert result["served_initdata_compared"] is True
    assert result["privacy_differs"] == 0
    assert [call[0] for call in fetcher.calls] == [
        url(host_data, "initdata.toml"),
        url(host_data, "config.yaml"),
    ]
    assert all(limit == 1024 * 1024 for _, limit in fetcher.calls)


def test_cli_prints_the_chain_and_each_privacy_setting_in_plain_words(
    tmp_path,
    capsys,
    leaf,  # noqa: F811
):
    initdata = make_initdata()
    write_config_capture(tmp_path / "capture", leaf, initdata)
    documents = tmp_path / "documents"
    documents.mkdir()
    (documents / "initdata.toml").write_bytes(initdata)
    (documents / "config.yaml").write_bytes(CONFIG)
    code = main(["config", *cli_inputs(tmp_path / "capture"), "--documents", str(documents)])
    out = capsys.readouterr().out
    assert code == 0
    assert out.count("CONFIG-CHAIN PASS") == 4
    assert "are ones this version reviewed" in out
    host_data = host_data_of(initdata)
    digest = hashlib.sha256(CONFIG).hexdigest()
    digest_lines = [line for line in out.splitlines() if line.startswith("CONFIG-DIGEST")]
    assert digest_lines == [
        (
            f"CONFIG-DIGEST attested HOST_DATA {host_data} "
            "(from the AMD-signed SNP report the verifier passed)"
        ),
        (
            f"CONFIG-DIGEST recomputed sha384(initdata.toml) {hashlib.sha384(initdata).hexdigest()} "
            "(first 32 bytes match the attested HOST_DATA)"
        ),
        (
            f"CONFIG-DIGEST pinned KUBETEE_CONFIG_SHA256 {digest} "
            "(from the litellm container's environment in the InitData agent policy)"
        ),
        f"CONFIG-DIGEST recomputed sha256(config.yaml) {digest} (matches the pinned digest)",
    ]
    # The digests come before every privacy line.
    assert out.index("CONFIG-DIGEST") < out.index("PRIVACY")
    assert "PRIVACY as-documented general_settings.store_prompts_in_spend_logs = false" in out
    assert "prompts and responses are not written to the spend logs" in out
    assert out.count("PRIVACY as-documented") == len(PRIVACY_PINS)
    assert "PRIVACY listed litellm_settings.callbacks" in out
    # The image-side protection is stated as such, after the settings, and never counted.
    assert out.count("PRIVACY not-in-config ") == 1
    assert "does not show it" in out
    assert "spend_logs_metadata_fields" not in out
    assert out.rstrip().endswith(f"all {len(PRIVACY_PINS)} privacy settings as documented")


def cli_failure(tmp_path, capsys, leaf, initdata, config=CONFIG, **capture):  # noqa: F811
    write_config_capture(tmp_path / "capture", leaf, initdata, **capture)
    documents = tmp_path / "documents"
    documents.mkdir()
    (documents / "initdata.toml").write_bytes(initdata)
    (documents / "config.yaml").write_bytes(config)
    code = main(["config", *cli_inputs(tmp_path / "capture"), "--documents", str(documents)])
    captured = capsys.readouterr()
    assert code == 2
    assert "CONFIG VERIFIED" not in captured.out
    assert "PRIVACY" not in captured.out
    assert "CONFIG-DIGEST" not in captured.out
    assert captured.out == ""
    assert "CONFIG NOT VERIFIED" in captured.err
    return captured.err


def test_a_changed_config_byte_is_not_verified(tmp_path, capsys, leaf):  # noqa: F811
    error = cli_failure(
        tmp_path, capsys, leaf, make_initdata(), config=CONFIG.replace(b"false", b"true", 1)
    )
    assert "KUBETEE_CONFIG_SHA256" in error


def test_host_data_comes_from_the_verified_report_not_the_served_summary(
    tmp_path,
    capsys,
    leaf,  # noqa: F811
):
    # The gateway's own vm_config names the published InitData, but the signed
    # report carries another HOST_DATA: the published documents are not this guest's.
    error = cli_failure(tmp_path, capsys, leaf, make_initdata(), report_host_data="ee" * 32)
    assert "verified report HOST_DATA" in error


def test_a_missing_published_document_is_not_verified(tmp_path, leaf):  # noqa: F811
    initdata = make_initdata()
    host_data = write_config_capture(tmp_path, leaf, initdata)
    fetcher = ConfigFetcher({url(host_data, "initdata.toml"): initdata})
    with pytest.raises(AuditError):
        audit(tmp_path, fetcher)


def test_cli_reports_a_missing_document_as_not_verified(
    tmp_path,
    capsys,
    leaf,  # noqa: F811
    monkeypatch,
):
    initdata = make_initdata()
    write_config_capture(tmp_path, leaf, initdata)
    monkeypatch.setattr("attestation_audit.HttpFetcher", lambda: ConfigFetcher({}))
    assert main(["config", *cli_inputs(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert "CONFIG NOT VERIFIED" in captured.err
    assert "PRIVACY" not in captured.out


def test_nothing_is_fetched_unless_the_report_covers_the_capture(tmp_path, leaf):  # noqa: F811
    initdata = make_initdata()
    report = healthy_report().replace("VERDICT PASS", "VERDICT FAIL")
    host_data = write_config_capture(tmp_path, leaf, initdata, report=report)
    fetcher = published(host_data, initdata)
    with pytest.raises(AuditError):
        audit(tmp_path, fetcher)
    assert fetcher.calls == []


@pytest.mark.parametrize(
    "damage",
    [
        lambda report: report.replace("VERDICT PASS", "VERDICT FAIL"),
        lambda report: report.replace(
            "PASS amd-chain ark->ask->vcek + report-signature",
            "FAIL amd-chain report-signature",
        ),
        lambda report: (
            "\n".join(line for line in report.splitlines() if "deployment-config" not in line)
            + "\n"
        ),
    ],
)
def test_no_digest_or_setting_is_shown_from_an_unverified_report(
    tmp_path,
    capsys,
    leaf,  # noqa: F811
    damage,
):
    initdata = make_initdata()
    capture = tmp_path / "capture"
    host_data = write_config_capture(capture, leaf, initdata, report=damage(healthy_report()))
    documents = tmp_path / "documents"
    documents.mkdir()
    (documents / "initdata.toml").write_bytes(initdata)
    (documents / "config.yaml").write_bytes(CONFIG)
    code = main(["config", *cli_inputs(capture), "--documents", str(documents)])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "CONFIG NOT VERIFIED" in captured.err
    for value in (
        host_data,
        hashlib.sha256(CONFIG).hexdigest(),
        hashlib.sha384(initdata).hexdigest(),
    ):
        assert value not in captured.err


@pytest.mark.parametrize(
    "value",
    [
        [0] * 31,
        [0] * 33,
        [256] + [0] * 31,
        [True] + [0] * 31,
        [1.0] + [0] * 31,
        "00" * 32,
    ],
)
def test_report_host_data_must_be_exactly_32_bytes(tmp_path, leaf, value):  # noqa: F811
    initdata = make_initdata()
    host_data = write_config_capture(tmp_path, leaf, initdata)
    evidence = json.loads((tmp_path / "evidence.json").read_text())
    evidence["evidence"]["snp"]["attestation_report"]["host_data"] = value
    (tmp_path / "evidence.json").write_text(json.dumps(evidence))
    write_capture_manifest(tmp_path)
    with pytest.raises(AuditError, match="host_data must be an array of 32 bytes"):
        audit(tmp_path, published(host_data, initdata))


def test_the_pinned_image_must_be_the_one_the_signed_reference_names(tmp_path, leaf):  # noqa: F811
    initdata = make_initdata(containers=[gateway_container(image=OTHER_IMAGE)])
    host_data = write_config_capture(tmp_path, leaf, initdata)
    with pytest.raises(AuditError, match="another image"):
        audit(tmp_path, published(host_data, initdata))


def test_a_host_data_the_signed_reference_does_not_name_is_not_verified(
    tmp_path,
    leaf,  # noqa: F811
):
    initdata = make_initdata()

    def unrelated(reference):
        reference["snp"]["host_data"] = {"sha384_uncompressed_initdata_toml_prefix32": "11" * 32}

    host_data = write_config_capture(tmp_path, leaf, initdata, reference_change=unrelated)
    with pytest.raises(AuditError, match="exactly one image"):
        audit(tmp_path, published(host_data, initdata))


def test_a_signed_release_entry_names_the_image_for_its_host_data(tmp_path, leaf):  # noqa: F811
    initdata = make_initdata(containers=[gateway_container(image=OTHER_IMAGE)])
    host_data = host_data_of(initdata)

    def release(reference):
        reference["snp"]["host_data"] = {"sha384_uncompressed_initdata_toml_prefix32": "11" * 32}
        reference["release_measurements"] = [{"image_ref": OTHER_IMAGE, "host_data": host_data}]

    report = healthy_report().replace(
        "PASS reference-measurement launch_measurement+host_data+report_version",
        release_pass(OTHER_IMAGE),
    )
    write_config_capture(tmp_path, leaf, initdata, reference_change=release, report=report)
    assert audit(tmp_path, published(host_data, initdata))["image_ref"] == OTHER_IMAGE


def test_the_staging_role_is_not_the_production_gateway(tmp_path, leaf):  # noqa: F811
    initdata = make_initdata(role="staging-litellm")
    host_data = write_config_capture(tmp_path, leaf, initdata)
    with pytest.raises(AuditError, match="production gateway"):
        audit(tmp_path, published(host_data, initdata))


DIGEST = hashlib.sha256(CONFIG).hexdigest()


@pytest.mark.parametrize(
    "container",
    [
        gateway_container(env=["PATH=/bin"]),
        gateway_container(env=[f"KUBETEE_CONFIG_SHA256={DIGEST}"] * 2),
        gateway_container(env=[f"KUBETEE_CONFIG_SHA256={DIGEST.upper()}"]),
        gateway_container(image="ghcr.io/kubetee-ai/litellm-database:latest"),
    ],
)
def test_the_environment_must_pin_one_digest_and_a_full_image(tmp_path, leaf, container):  # noqa: F811
    initdata = make_initdata(containers=[container])
    host_data = write_config_capture(tmp_path, leaf, initdata)
    with pytest.raises(AuditError):
        audit(tmp_path, published(host_data, initdata))


def test_exactly_one_litellm_container_is_pinned(tmp_path, leaf):  # noqa: F811
    initdata = make_initdata(containers=[gateway_container(), gateway_container()])
    host_data = write_config_capture(tmp_path, leaf, initdata)
    with pytest.raises(AuditError, match="exactly one litellm container"):
        audit(tmp_path, published(host_data, initdata))


def argv(script=SCRIPT, config_path="/run/kubetee-confidential/config.yaml", extra=()):
    return ["/app/.venv/bin/python", "-I", "-S", "-c", script, "--config", config_path, *extra]


@pytest.mark.parametrize(
    "args",
    [
        argv(script=SCRIPT.replace(CONFIG_STARTUP_LINES[1], "if False:")),
        argv(script=SCRIPT.replace(CONFIG_STARTUP_LINES[2], "pass")),
        argv(config_path="/etc/litellm/config.yaml"),
        argv(extra=("--config", "/etc/litellm/config.yaml")),
        argv(extra=("--config=/etc/litellm/config.yaml",)),
        argv(extra=("-c", "/etc/litellm/config.yaml")),
        argv(extra=("-c/etc/litellm/config.yaml",)),
        ["/bin/sh", "-c", SCRIPT, "x", "y", "--config", "/run/kubetee-confidential/config.yaml"],
    ],
)
def test_the_pinned_startup_must_check_the_digest_and_serve_only_that_file(
    tmp_path,
    leaf,  # noqa: F811
    args,
    monkeypatch,
):
    # Count this argv as reviewed: the structural guard alone must refuse it.
    monkeypatch.setattr("attestation_audit.REVIEWED_STARTUP_SHA256", frozenset({argv_digest(args)}))
    initdata = make_initdata(containers=[gateway_container(args=args)])
    host_data = write_config_capture(tmp_path, leaf, initdata)
    with pytest.raises(AuditError, match="does not check the config digest"):
        audit(tmp_path, published(host_data, initdata))


def test_the_served_initdata_must_be_the_published_one(tmp_path, leaf):  # noqa: F811
    initdata = make_initdata()
    host_data = write_config_capture(tmp_path, leaf, initdata)
    evidence = json.loads((tmp_path / "evidence.json").read_text())
    evidence["evidence"]["vm_config"]["initdata_toml"] = make_initdata(policy_tail="\n").decode()
    (tmp_path / "evidence.json").write_text(json.dumps(evidence))
    write_capture_manifest(tmp_path)
    with pytest.raises(AuditError, match="vm_config.initdata_toml"):
        audit(tmp_path, published(host_data, initdata))


def test_evidence_without_a_served_initdata_still_binds_to_the_report(
    tmp_path,
    capsys,
    leaf,  # noqa: F811
    monkeypatch,
):
    initdata = make_initdata()
    host_data = write_config_capture(tmp_path, leaf, initdata, served=False)
    monkeypatch.setattr("attestation_audit.HttpFetcher", lambda: published(host_data, initdata))
    assert main(["config", *cli_inputs(tmp_path)]) == 0
    assert "CONFIG-CHAIN SKIP the evidence carries no vm_config.initdata_toml" in (
        capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda text: text.replace('version = "0.1.0"', 'version = "0.2.0"'),
        lambda text: text.replace('algorithm = "sha384"', 'algorithm = "sha256"'),
        lambda text: text + 'extra = "x"\n',
        lambda text: "# comment\n" + text,
        lambda text: text.replace("policy_data := ", "policy_data := {}\npolicy_data := ", 1),
        lambda text: text.replace("[data]", "[data]\n\n"),
    ],
)
def test_initdata_outside_the_generated_layout_is_rejected(change):
    with pytest.raises(AuditError):
        parse_gateway_initdata(change(make_initdata().decode()).encode())


def test_the_layout_reader_and_tomllib_agree_on_the_generated_layout():
    tomllib = pytest.importorskip("tomllib")
    initdata = make_initdata()
    role, policy_data, _ = parse_gateway_initdata(initdata)
    data = tomllib.loads(initdata.decode())["data"]
    assert role == data["role"] == "litellm"
    assert policy_data == json.loads(data["policy.rego"].split("\npolicy_data := ", 1)[1])


def test_the_config_reader_agrees_with_a_yaml_parser_on_the_rendered_layout():
    document = yaml.safe_load(CONFIG)
    for path, _, _ in PRIVACY_PINS:
        value = document
        for key in path:
            value = value[key]
        assert read_config_value(CONFIG.decode(), path) == value
    assert (
        read_config_value(CONFIG.decode(), ("litellm_settings", "callbacks"))
        == (document["litellm_settings"]["callbacks"])
    )


def test_a_documented_value_that_differs_is_reported_and_exits_3(
    tmp_path,
    capsys,
    leaf,  # noqa: F811
):
    config = CONFIG.replace(
        b"store_prompts_in_spend_logs: false", b"store_prompts_in_spend_logs: true"
    )
    digest = hashlib.sha256(config).hexdigest()
    initdata = make_initdata(containers=[gateway_container(digest=digest)])
    write_config_capture(tmp_path / "capture", leaf, initdata)
    documents = tmp_path / "documents"
    documents.mkdir()
    (documents / "initdata.toml").write_bytes(initdata)
    (documents / "config.yaml").write_bytes(config)
    code = main(["config", *cli_inputs(tmp_path / "capture"), "--documents", str(documents)])
    out = capsys.readouterr().out
    assert code == 3
    assert "PRIVACY DIFFERS general_settings.store_prompts_in_spend_logs = true" in out
    assert "1 privacy setting(s) differ from the documented values" in out


HIDING = [
    # PyYAML keeps the last of two equal keys; a reader that stopped at the
    # first would report the documented value.
    "litellm_settings:\n  cache: false\n# note\n  cache: true\n",
    'litellm_settings:\n  cache: false\n  "cache": true\n',
    "litellm_settings:\n  cache: false\n  cache: true\n",
    "litellm_settings: {cache: false}\n",
    "base: &b\n  cache: true\nlitellm_settings:\n  <<: *b\n  cache: false\n",
    "litellm_settings:\n  cache: false # really\n",
    "litellm_settings:\n\tcache: false\n",
    "litellm_settings:\n  cache: !!bool false\n",
    "litellm_settings:\n  cache: 'false'\n",
    "litellm_settings:\n  cache: false\nlitellm_settings:\n  cache: true\n",
    "litellm_settings:\n- cache: false\n",
    "---\nlitellm_settings:\n  cache: false\n",
]


@pytest.mark.parametrize("text", HIDING)
def test_forms_the_reader_does_not_understand_are_never_reported_as_documented(text):
    assert read_config_value(text, ("litellm_settings", "cache")) is not False
    lines, differs = privacy_report(text, IMAGE)
    assert any(line.startswith("PRIVACY DIFFERS litellm_settings.cache") for line in lines)
    assert differs == len(PRIVACY_PINS)


MCP_EXCLUDED = CONFIG.replace(
    b"  store_prompts_in_spend_logs: false\n",
    b"  spend_logs_metadata_fields:\n    exclude:\n    - mcp_tool_call_metadata\n"
    b"  store_prompts_in_spend_logs: false\n",
)


@pytest.mark.parametrize(
    "image",
    [
        OLD_IMAGE,
        *(
            f"ghcr.io/kubetee-ai/litellm-database:{tag}@sha256:" + "ab" * 32
            for tag in (
                # Older than 1.112.2-kubetee.27, whatever the overlay number is.
                "1.111.0-kubetee.40",
                "1.9.9-kubetee.99",
                "0.115.1-kubetee.99",
                # No plain LiteLLM version and overlay number to compare.
                "1.115.1",
                "1.115.1-kubetee.x27",
                "1.115.1-kubetee.27-rc",
                "1.115.1-kubetee.",
                "1.115.1rc1-kubetee.1",
                "1.115.1.dev2-kubetee.1",
                "1.115.1-rc.1-kubetee.1",
                "1.115-kubetee.1",
                "01.115.1-kubetee.1",
                "v1.115.1-kubetee.1",
                "latest",
            )
        ),
        "ghcr.io/kubetee-ai/litellm-database:1.115.1-kubetee.1",
        "unreadable",
        "",
    ],
)
def test_an_image_that_does_not_scrub_mcp_arguments_needs_the_config_exclusion(image):
    lines, differs = privacy_report(CONFIG.decode(), image)
    text = "\n".join(lines)
    assert differs == 1
    assert "PRIVACY DIFFERS general_settings.spend_logs_metadata_fields.exclude = <absent>" in text
    assert "not-in-config" not in text
    lines, differs = privacy_report(MCP_EXCLUDED.decode(), image)
    assert differs == 0
    assert len(lines) == len(PRIVACY_PINS) + 2
    assert "PRIVACY as-documented general_settings.spend_logs_metadata_fields.exclude" in (
        "\n".join(lines)
    )


@pytest.mark.parametrize(
    "release",
    [
        "1.112.2-kubetee.27",
        "1.112.2-kubetee.100",
        # The overlay number starts again with a new LiteLLM version.
        "1.112.9-kubetee.2",
        "1.115.1-kubetee.1",
        "1.115.1-kubetee.0",
        "2.0.0-kubetee.1",
    ],
)
def test_an_image_that_scrubs_mcp_arguments_is_stated_and_not_counted(release):
    image = f"ghcr.io/kubetee-ai/litellm-database:{release}@sha256:" + "ab" * 32
    lines, differs = privacy_report(CONFIG.decode(), image)
    assert differs == 0
    assert sum(line.startswith("PRIVACY as-documented") for line in lines) == len(PRIVACY_PINS)
    assert lines[-1].startswith(
        f"PRIVACY not-in-config MCP tool-call arguments and results: the attested image "
        f"(gateway release {release}) removes them from usage rows in its privacy module, "
        "not through a config setting"
    )
    assert lines[-1].endswith("this check reads the config only and does not show it")


def test_an_absent_setting_is_reported_as_absent_not_as_documented():
    text = "litellm_settings:\n  set_verbose: false\n"
    assert read_config_value(text, ("litellm_settings", "cache")) is None
    assert (
        read_config_value(text, ("general_settings", "spend_logs_metadata_fields", "exclude"))
        is None
    )
    lines, _ = privacy_report(text, IMAGE)
    assert "PRIVACY DIFFERS litellm_settings.cache = <absent>" in "\n".join(lines)


def test_list_values_must_be_plain_names():
    text = "litellm_settings:\n  success_callback:\n  - name: x\n"
    assert read_config_value(text, ("litellm_settings", "success_callback")) is UNREADABLE


def test_the_shipped_reviewed_digests_are_sha256_hex():
    import attestation_audit

    shipped = [
        *attestation_audit.__dict__["REVIEWED_STARTUP_SHA256"],
        *attestation_audit.__dict__["REVIEWED_POLICY_RULES_SHA256"],
    ]
    # The autouse fixture replaced the module values; read the source instead.
    source = (SCRIPT_DIR / "attestation_audit.py").read_text()
    for name in ("REVIEWED_STARTUP_SHA256", "REVIEWED_POLICY_RULES_SHA256"):
        block = source.split(name + " = frozenset(", 1)[1].split(")", 1)[0]
        digests = re.findall(r'"([^"]*)"', block)
        assert digests and all(re.fullmatch(r"[0-9a-f]{64}", d) for d in digests)
    assert shipped


def test_the_reviewed_startup_is_the_one_of_the_release_that_runs_now():
    # The autouse fixture replaced the module value; read the source instead.
    source = (SCRIPT_DIR / "attestation_audit.py").read_text()
    block = source.split("REVIEWED_STARTUP_SHA256 = frozenset(", 1)[1].split(")", 1)[0]
    # Gateway release 1.115.1-kubetee.1. The argv of a release that is no longer served is dropped.
    assert re.findall(r'"([^"]*)"', block) == [
        "c37cecfe63c9fa997d35106a76d79b240943ccb0c5525912d04589f35d88c320"
    ]


@pytest.mark.parametrize(
    "args",
    [
        [*DEFAULT_ARGS[:4], SCRIPT + "\n# unreviewed change", *DEFAULT_ARGS[5:]],
        [*DEFAULT_ARGS, "--debug"],
        [*DEFAULT_ARGS[:-1], "4001"],
    ],
)
def test_a_startup_argv_this_version_did_not_review_is_not_verified(
    tmp_path,
    leaf,  # noqa: F811
    args,
):
    initdata = make_initdata(containers=[gateway_container(args=args)])
    host_data = write_config_capture(tmp_path, leaf, initdata)
    with pytest.raises(AuditError, match="startup argv is not one this version reviewed"):
        audit(tmp_path, published(host_data, initdata))


def test_policy_rules_this_version_did_not_review_are_not_verified(tmp_path, leaf):  # noqa: F811
    initdata = make_initdata(rules=RULES + "\n# unreviewed change")
    host_data = write_config_capture(tmp_path, leaf, initdata)
    with pytest.raises(AuditError, match="rules are not ones this version reviewed"):
        audit(tmp_path, published(host_data, initdata))


@pytest.mark.parametrize(
    "rules",
    [
        RULES.replace("default ExecProcessRequest := false", "default ExecProcessRequest := true"),
        RULES.replace("default CopyFileRequest := false\n", ""),
        RULES.replace(
            "default CreateContainerRequest := false", "default CreateContainerRequest := true"
        ),
        RULES + "\ndefault WriteStreamRequest := true",
        RULES + "\ndefault AllowRequestsFailingPolicy := true",
        RULES + "\ndefault SetPolicyRequest := true",
    ],
)
def test_rules_that_do_not_deny_by_default_are_rejected(rules):
    with pytest.raises(AuditError, match="by default"):
        parse_gateway_initdata(make_initdata(rules=rules))


@pytest.mark.parametrize(
    "patterns",
    [
        {"hostname_regex": ".*"},
        {"pod_name_regex": "^POD_NAME=.*|^KUBETEE_CONFIG_SHA256=.*$"},
        {"initdata_env_regex": "^KUBETEE_INITDATA_B64=.*"},
        {"hostname_regex": 7},
    ],
)
def test_per_pod_variable_patterns_must_be_anchored_to_their_own_names(patterns):
    with pytest.raises(AuditError, match="anchored"):
        parse_gateway_initdata(make_initdata(patterns=patterns))


MULTILINE_HIDING = [
    # PyYAML reads the indented key line as part of the quoted or flow node,
    # so the setting is really absent (LiteLLM's default applies).
    'litellm_settings:\n  foo: "x\n  turn_off_message_logging: true\n  "\n',
    "litellm_settings:\n  foo: 'x\n  turn_off_message_logging: true\n  '\n",
    "litellm_settings:\n  foo: [x,\n  turn_off_message_logging: true]\n",
    'litellm_settings:\n  foo:\n    "x\n  turn_off_message_logging: true\n  "\n',
    # The closing quote or bracket sits deeper, so every line at the key
    # indent still looks like a key line: only the multi-line guard sees it.
    'litellm_settings:\n  foo: "x\n  turn_off_message_logging: true\n  bar: z\n    y"\n',
    "litellm_settings:\n  foo: [x,\n  turn_off_message_logging: true,\n  bar,\n    y]\n",
    "litellm_settings:\n  foo: {a: x,\n  turn_off_message_logging: true,\n  bar: z,\n    b: y}\n",
    # A key with characters beyond [A-Za-z0-9_] deeper in another section
    # opens a quoted node that swallows the whole litellm_settings block.
    'mcp_servers:\n  x:\n    foo-bar: "a\nlitellm_settings:\n  turn_off_message_logging: true\n  zz: b"\n',
    "mcp_servers:\n  x:\n    foo.bar: 'a\nlitellm_settings:\n  turn_off_message_logging: true\n  zz: b'\n",
    # PyYAML also breaks lines at U+2028 and CR, and keeps the last of two
    # equal keys: the second, hidden key line wins.
    "litellm_settings:\n  turn_off_message_logging: true\n  foo: x\u2028  turn_off_message_logging: false\n",
    "litellm_settings:\n  turn_off_message_logging: true\n  foo: x\r  turn_off_message_logging: false\n",
]


@pytest.mark.parametrize("text", MULTILINE_HIDING)
def test_a_key_line_inside_a_multiline_node_is_never_reported_as_documented(text):
    path = ("litellm_settings", "turn_off_message_logging")
    try:
        section = yaml.safe_load(text).get("litellm_settings") or {}
        parsed = section.get("turn_off_message_logging")
    except yaml.YAMLError:
        parsed = "<yaml error>"
    assert parsed is not True
    assert read_config_value(text, path) is UNREADABLE
    lines, _ = privacy_report(text, IMAGE)
    assert any(
        line.startswith("PRIVACY DIFFERS litellm_settings.turn_off_message_logging")
        for line in lines
    )


def test_the_config_step_is_optional_and_never_fails_a_passed_audit():
    package = SCRIPT_DIR.parent
    skill = " ".join((package / "SKILL.md").read_text(encoding="utf-8").split())
    runbook = " ".join(
        (package / "references" / "verification-runbook.md").read_text(encoding="utf-8").split()
    )
    assert "The required result is the hardware audit, steps 1-6" in skill
    assert "a passed audit with `CONFIG NOT VERIFIED` is still a passed audit" in skill
    assert "7. **Optional: read the verified gateway configuration.**" in skill
    assert "it is not, by itself, evidence of a problem" in skill
    assert "## 9b. Optional: read the verified gateway configuration" in runbook
    assert "It does not turn a passed audit into a failed one" in runbook


def test_documents_name_the_release_this_version_reviewed():
    package = SCRIPT_DIR.parent
    skill = " ".join((package / "SKILL.md").read_text(encoding="utf-8").split())
    runbook = " ".join(
        (package / "references" / "verification-runbook.md").read_text(encoding="utf-8").split()
    )
    assert (
        "Version 0.5.1 reviewed the startup arguments that the gateway has since release" in skill
    )
    assert "1.115.1-kubetee.1, so `config` can check that release and every later one" in skill
    # A sentence about the release that runs today is out of date after the next one.
    assert "which runs now" not in skill
    # SkillSpector reads a code-marked name with a dot in SKILL.md as a file the package should hold.
    assert "`1.115.1-kubetee.1`" not in skill
    assert "from gateway release `1.112.2-kubetee.27`" in runbook
    assert "It compares the LiteLLM version first" in runbook
    for text in (skill, runbook):
        assert "Known on" not in text
    assert "the script contains the lines that read `/etc/litellm/config.yaml`" in runbook
    assert "the script and contains" not in runbook
