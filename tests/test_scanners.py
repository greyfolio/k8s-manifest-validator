import json
import subprocess
import pytest
import yaml
from pathlib import Path
from k8s_manifest_validator.config import Config, Target
from k8s_manifest_validator.inventory import load_manifests
from k8s_manifest_validator.models import Finding, merge_findings
from k8s_manifest_validator.schemas import SchemaCache
from k8s_manifest_validator.scanners import kubeconform_findings, trivy_findings, is_failure


@pytest.mark.parametrize("validation_errors", [[], [
    {"path": "/spec/rules/0", "msg": "additionalProperties 'matches' not allowed"},
    {"path": "/metadata", "msg": "validation failed"},
]])
def test_kubeconform_deduplicates_version_runs(
    manifest_file, gateway_bundle, config, monkeypatch, tmp_path, validation_errors
):
    config.gateway_bundles = {"1.2.1": gateway_bundle, "1.3.0": gateway_bundle}
    manifests, _ = load_manifests(str(manifest_file), set())
    cache = SchemaCache(config.cache_dir, gateway_bundles=config.gateway_bundles)
    from k8s_manifest_validator import schemas, scanners
    monkeypatch.setattr(schemas, "_download", lambda url: b'{"type":"object"}')
    calls = []
    def fake_run(args, timeout):
        calls.append(args)
        src_dir = Path(args[-1])
        resources = []
        for file in src_dir.glob("*.yaml"):
            if src_dir.name == "gateway-1.2.1":
                resources.append({"filename": str(file), "kind": "HTTPRoute", "version": "gateway.networking.k8s.io/v1",
                                  "status": "INVALID", "msg": "Additional property invalid is not allowed",
                                  "validationErrors": validation_errors})
            else:
                resources.append({"filename": str(file), "status": "VALID"})
        return subprocess.CompletedProcess(args, 1 if src_dir.name == "gateway-1.2.1" else 0,
                                           json.dumps({"resources": resources, "summary": {}}), "")
    monkeypatch.setattr(scanners, "_run", fake_run)
    result = kubeconform_findings(manifests, config, cache, tmp_path / "work")
    assert len(calls) == 4  # 2 distinct K8s + 2 distinct Gateway API versions
    resource_message = "Additional property invalid is not allowed"
    if validation_errors:
        assert [finding.message for finding in result] == [
            f"{resource_message}\nadditionalProperties 'matches' not allowed",
            f"{resource_message}\nvalidation failed",
        ]
        assert [finding.field for finding in result] == ["/spec/rules/0/matches", "/metadata"]
        assert result[0].source["line"] == 18
    else:
        assert [finding.message for finding in result] == [resource_message]
        assert result[0].field is None
    for finding in result:
        assert finding.gateway_api_versions == ["1.2.1"]
        assert finding.affected_targets == ["ocp-a"]


def test_kubeconform_omits_only_null_crd_creation_timestamp(config, monkeypatch, tmp_path):
    from k8s_manifest_validator import schemas, scanners

    config.targets = [Target("cluster", "1.31.0", ())]
    source = tmp_path / "manifests.yaml"
    source.write_text("""apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: null-timestamp
  creationTimestamp: null
spec:
  example:
    metadata:
      creationTimestamp: null
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: non-null-timestamp
  creationTimestamp: invalid
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: config
  creationTimestamp: null
""", encoding="utf-8")
    manifests, _ = load_manifests(str(source), set())
    monkeypatch.setattr(schemas, "_download", lambda url: b'{"type":"object"}')
    scanned = {}

    def fake_run(args, timeout):
        resources = []
        for path in Path(args[-1]).glob("*.yaml"):
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            scanned[document["metadata"]["name"]] = document
            resources.append({"filename": str(path), "status": "VALID"})
        return subprocess.CompletedProcess(args, 0, json.dumps({"resources": resources}), "")

    monkeypatch.setattr(scanners, "_run", fake_run)
    findings = kubeconform_findings(manifests, config, SchemaCache(config.cache_dir), tmp_path / "work")
    assert findings == []
    assert "creationTimestamp" not in scanned["null-timestamp"]["metadata"]
    assert scanned["null-timestamp"]["spec"]["example"]["metadata"] == {"creationTimestamp": None}
    assert scanned["non-null-timestamp"]["metadata"]["creationTimestamp"] == "invalid"
    assert scanned["config"]["metadata"]["creationTimestamp"] is None
    assert manifests[0].data["metadata"]["creationTimestamp"] is None


def test_unsupported_gateway_kind(manifest_file, gateway_bundle, config, monkeypatch, tmp_path):
    from k8s_manifest_validator import schemas, scanners
    manifests, _ = load_manifests(str(manifest_file), set())
    manifests[1].data["kind"] = "UDPRoute"
    config.gateway_bundles = {"1.2.1": gateway_bundle, "1.3.0": gateway_bundle}
    monkeypatch.setattr(schemas, "_download", lambda url: b'{"type":"object"}')
    monkeypatch.setattr(scanners, "_run", lambda a, t: subprocess.CompletedProcess(
        a, 0, json.dumps({"resources": [{"filename": str(x), "status": "VALID"}
                for x in Path(a[-1]).glob("*.yaml")]}), ""))
    findings = kubeconform_findings(manifests, config, SchemaCache(config.cache_dir,
        gateway_bundles=config.gateway_bundles), tmp_path / "work")
    assert len([f for f in findings if f.rule == "GATEWAY_GVK_UNAVAILABLE"]) == 2


@pytest.mark.parametrize("compliance", [None, "k8s-pss-restricted-0.1"])
def test_trivy_line_mapping(manifest_file, config, monkeypatch, tmp_path, compliance):
    from k8s_manifest_validator import scanners
    config.trivy_enabled = True
    config.trivy_compliance = compliance
    manifests, _ = load_manifests(str(manifest_file), set())
    def fake_run(args, timeout):
        assert args[1] == "config"
        assert "--scanners" not in args  # `config` already scans misconfigurations.
        if compliance:
            assert args[args.index("--compliance") + 1] == compliance
        else:
            assert "--compliance" not in args
        src = next(Path(args[-1]).glob("*.yaml"))
        payload = {"Results": [{"Target": str(src), "Misconfigurations": [
            {"ID": "AVD-KSV-0001", "Severity": "HIGH", "Message": "Bad securityContext",
             "CauseMetadata": {"StartLine": 11}, "Resolution": "Fix it"}]}]}
        if compliance:
            payload = {"ID": compliance, "Results": [{"ID": "empty", "Results": None}, {"ID": "1", "Results": payload["Results"]}]}
        return subprocess.CompletedProcess(args, 0, json.dumps(payload), "")
    monkeypatch.setattr(scanners, "_run", fake_run)
    findings = trivy_findings(manifests, config, tmp_path / "work")
    assert findings[0].source["file"] == str(manifest_file)
    assert findings[0].source["line"] > 0
    assert is_failure(findings[0], "HIGH")
    assert not is_failure(findings[0], "CRITICAL")


def test_tool_failures_are_incomplete(config, manifest_file, monkeypatch, tmp_path):
    from k8s_manifest_validator import scanners
    config.trivy_enabled = True
    manifests, _ = load_manifests(str(manifest_file), set())
    monkeypatch.setattr(scanners, "_run", lambda a, t: subprocess.CompletedProcess(a, 2, "", "test fail"))
    result = trivy_findings(manifests, config, tmp_path)
    assert result[0].category == "scanner_error"


def test_report_exit_code():
    from k8s_manifest_validator.cli import report
    f = Finding("x", "trivy", "LOW", "low", category="violation")
    report_obj, code = report([f], manifests=1, targets=[], fail_on="HIGH", tool_versions={})
    assert report_obj["status"] == "passed" and code == 0
    s = Finding("x", "schema-cache", "ERROR", "missing", category="scanner_error")
    report_obj, code = report([f, s], manifests=1, targets=[], fail_on="HIGH", tool_versions={})
    assert code == 2 and report_obj["status"] == "incomplete"


def test_no_gateway_objects_avoids_gateway_download(tmp_path, config, monkeypatch):
    from k8s_manifest_validator import scanners, schemas
    p = tmp_path / "pod.yaml"
    p.write_text('apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\n')
    manifests, _ = load_manifests(str(p), set())
    monkeypatch.setattr(schemas, "_download", lambda url: b'{"type":"object"}')
    monkeypatch.setattr(scanners, "_run", lambda a, t: subprocess.CompletedProcess(
        a, 0, json.dumps({"resources": [{"filename": str(x), "status": "VALID"}
                for x in Path(a[-1]).glob("*.yaml")]}), ""))
    findings = kubeconform_findings(manifests, config, SchemaCache(config.cache_dir, offline=False), tmp_path / "work")
    assert not findings
    assert not (config.cache_dir / "gateway-api").exists()


def test_gateway_without_bundle_in_one_target(tmp_path, gateway_bundle, config, monkeypatch):
    from k8s_manifest_validator import scanners
    config.targets.append(Target("no-gateway", "1.32.0", ()))
    config.gateway_bundles = {"1.2.1": gateway_bundle, "1.3.0": gateway_bundle}
    p = tmp_path / "route.yaml"
    p.write_text('apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: demo}\n')
    manifests, _ = load_manifests(str(p), set())
    monkeypatch.setattr(scanners, "_run", lambda a, t: subprocess.CompletedProcess(
        a, 0, json.dumps({"resources": [{"filename": str(x), "status": "VALID"}
                for x in Path(a[-1]).glob("*.yaml")]}), ""))
    findings = kubeconform_findings(manifests, config, SchemaCache(config.cache_dir, offline=True,
                  gateway_bundles=config.gateway_bundles), tmp_path / "work")
    assert len(findings) == 1
    assert findings[0].rule == "GATEWAY_NOT_CONFIGURED"
    assert findings[0].affected_targets == ["no-gateway"]


@pytest.mark.parametrize("severity", ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
def test_any_and_none_trivy_policies(severity):
    finding = Finding("test", "trivy", severity, "test")
    assert is_failure(finding, "ANY")
    assert not is_failure(finding, "NONE")
    assert is_failure(finding, "HIGH") == (severity in ("HIGH", "CRITICAL"))


def test_any_policy_preserves_scanner_error_and_schema_behavior():
    assert not is_failure(Finding("test", "trivy", "ERROR", "test", category="scanner_error"), "ANY")
    assert is_failure(Finding("test", "kubeconform", "ERROR", "test"), "NONE")
