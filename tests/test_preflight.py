import subprocess
from unittest.mock import patch

from secureops_mcp.preflight import (
    _run,
    check_airgap_bundle,
    check_binary,
    check_kubectl_context,
    check_rbac_can_i,
    run_preflight,
)


def test_check_binary_pass_and_fail():
    with patch("shutil.which", return_value="/usr/local/bin/helm"):
        assert check_binary("helm").status == "PASS"
    with patch("shutil.which", return_value=None):
        assert check_binary("helm").status == "FAIL"


def test_check_kubectl_context_skip_when_missing():
    with patch("shutil.which", return_value=None):
        assert check_kubectl_context().status == "SKIP"


def test_check_bundle_skip_when_none():
    assert check_airgap_bundle(None).status == "SKIP"


def test_check_bundle_fail_when_dir_missing(tmp_path):
    res = check_airgap_bundle(str(tmp_path / "does-not-exist"))
    assert res.status == "FAIL"


def test_check_bundle_verifies_cosign_when_pub_key_given(tmp_path):
    (tmp_path / "SHA256SUMS").write_text("dummy\n")
    (tmp_path / "SHA256SUMS.cosign.bundle").write_text("{}\n")
    with patch("shutil.which", return_value="/usr/local/bin/cosign"), patch(
        "secureops_mcp.preflight._run", side_effect=[(0, "Verified OK", ""), (0, "OK", "")]
    ):
        res = check_airgap_bundle(str(tmp_path), pub_key="cosign.pub")
        assert res.status == "PASS"


def test_check_rbac_can_i_denied_as_expected():
    with patch("shutil.which", return_value="/usr/bin/kubectl"), patch(
        "secureops_mcp.preflight._run", return_value=(1, "no", "")
    ):
        res = check_rbac_can_i("payment-api-helm", "payment-api", "list", "secrets", False)
        assert res.status == "PASS"


def test_check_rbac_can_i_fails_closed_on_kubectl_error():
    with patch("shutil.which", return_value="/usr/bin/kubectl"), patch(
        "secureops_mcp.preflight._run", return_value=(1, "", "Error from server (Forbidden)")
    ):
        res = check_rbac_can_i("payment-api-helm", "payment-api", "list", "secrets", False)
        assert res.status == "FAIL"


def test_run_handles_timeout():
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["sleep"], timeout=1)):
        rc, out, err = _run(["sleep", "5"], timeout=1)
        assert rc == 124
        assert "timed out" in err


def test_run_preflight_returns_valid_statuses():
    results = run_preflight(bundle_dir=None)
    assert all(r["status"] in {"PASS", "FAIL", "SKIP"} for r in results)
