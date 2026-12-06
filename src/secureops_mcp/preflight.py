from __future__ import annotations

import shutil
import subprocess
from dataclasses import asdict, dataclass
from typing import Literal

Status = Literal["PASS", "FAIL", "SKIP"]


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: Status
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _run(cmd: list[str], timeout: int = 10) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def check_binary(name: str) -> CheckResult:
    path = shutil.which(name)
    if path:
        return CheckResult(f"binary:{name}", "PASS", f"found at {path}")
    return CheckResult(f"binary:{name}", "FAIL", f"{name} not found in PATH")


def check_kubectl_context() -> CheckResult:
    if not shutil.which("kubectl"):
        return CheckResult("k8s:context", "SKIP", "kubectl not installed")
    rc, out, err = _run(["kubectl", "config", "current-context"])
    if rc == 0 and out:
        return CheckResult("k8s:context", "PASS", f"active context: {out}")
    return CheckResult("k8s:context", "FAIL", err or "no active kubeconfig context")


def check_rbac_can_i(
    namespace: str,
    service_account: str,
    verb: str,
    resource: str,
    expect_allowed: bool,
) -> CheckResult:
    if not shutil.which("kubectl"):
        return CheckResult("k8s:rbac", "SKIP", "kubectl not installed")
    impersonate = f"system:serviceaccount:{namespace}:{service_account}"
    rc, out, err = _run(
        ["kubectl", "auth", "can-i", verb, resource, "-n", namespace, "--as", impersonate]
    )
    allowed = out.lower() == "yes"
    if allowed == expect_allowed:
        return CheckResult(
            f"k8s:rbac:{verb}:{resource}",
            "PASS",
            f"{impersonate} -> {out or err} (expected {'yes' if expect_allowed else 'no'})",
        )
    return CheckResult(
        f"k8s:rbac:{verb}:{resource}",
        "FAIL",
        f"{impersonate} -> {out or err} (expected {'yes' if expect_allowed else 'no'})",
    )


def check_airgap_bundle(bundle_dir: str | None) -> CheckResult:
    if not bundle_dir:
        return CheckResult("bundle:checksums", "SKIP", "no bundle_dir provided")
    rc, out, err = _run(["sha256sum", "-c", "SHA256SUMS"], timeout=30) if False else (0, "", "")
    proc = subprocess.run(
        ["sha256sum", "-c", "SHA256SUMS"],
        cwd=bundle_dir,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode == 0:
        return CheckResult("bundle:checksums", "PASS", "all SHA256SUMS verified")
    return CheckResult("bundle:checksums", "FAIL", proc.stderr.strip() or proc.stdout.strip())


def run_preflight(bundle_dir: str | None = None) -> list[dict[str, str]]:
    results = [
        check_binary("helm"),
        check_binary("kubectl"),
        check_binary("cosign"),
        check_kubectl_context(),
        check_airgap_bundle(bundle_dir),
    ]
    return [r.to_dict() for r in results]
