from __future__ import annotations

import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

Status = Literal["PASS", "FAIL", "SKIP"]


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: Status
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _run(
    cmd: list[str], timeout: int = 10, cwd: str | None = None
) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s"
    except OSError as exc:
        return 127, "", str(exc)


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
    answer = out.strip().lower()
    if answer not in {"yes", "no"}:
        return CheckResult(
            f"k8s:rbac:{verb}:{resource}",
            "FAIL",
            f"kubectl error (rc={rc}): {err or out or 'empty output'}",
        )
    allowed = answer == "yes"
    if allowed == expect_allowed:
        return CheckResult(
            f"k8s:rbac:{verb}:{resource}",
            "PASS",
            f"{impersonate} -> {answer} (expected {'yes' if expect_allowed else 'no'})",
        )
    return CheckResult(
        f"k8s:rbac:{verb}:{resource}",
        "FAIL",
        f"{impersonate} -> {answer} (expected {'yes' if expect_allowed else 'no'})",
    )


def check_airgap_bundle(
    bundle_dir: str | None, pub_key: str | None = None
) -> CheckResult:
    if not bundle_dir:
        return CheckResult("bundle:integrity", "SKIP", "no bundle_dir provided")

    bdir = Path(bundle_dir)
    if not bdir.is_dir():
        return CheckResult("bundle:integrity", "FAIL", f"bundle_dir not found: {bundle_dir}")

    sums_file = bdir / "SHA256SUMS"
    if not sums_file.is_file():
        return CheckResult("bundle:integrity", "FAIL", f"missing {sums_file}")

    if pub_key:
        if not shutil.which("cosign"):
            return CheckResult("bundle:integrity", "FAIL", "cosign not installed to verify signature")
        bundle_sig = bdir / "SHA256SUMS.cosign.bundle"
        if not bundle_sig.is_file():
            return CheckResult("bundle:integrity", "FAIL", f"missing {bundle_sig}")
        rc, out, err = _run(
            [
                "cosign",
                "verify-blob",
                "--key",
                pub_key,
                "--bundle",
                str(bundle_sig),
                "--offline",
                str(sums_file),
            ],
            timeout=30,
        )
        if rc != 0:
            return CheckResult(
                "bundle:integrity", "FAIL", f"cosign verify failed: {err or out}"
            )

    rc, out, err = _run(["sha256sum", "-c", "SHA256SUMS"], timeout=30, cwd=str(bdir))
    if rc == 0:
        detail = "cosign signature and SHA256SUMS verified" if pub_key else "SHA256SUMS verified (signature check skipped; no pub_key)"
        return CheckResult("bundle:integrity", "PASS", detail)
    return CheckResult("bundle:integrity", "FAIL", err or out or "checksum verification failed")


def run_preflight(
    bundle_dir: str | None = None, pub_key: str | None = None
) -> list[dict[str, str]]:
    results = [
        check_binary("helm"),
        check_binary("kubectl"),
        check_binary("cosign"),
        check_kubectl_context(),
        check_airgap_bundle(bundle_dir, pub_key=pub_key),
    ]
    return [r.to_dict() for r in results]
