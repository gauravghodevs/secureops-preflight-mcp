from unittest.mock import patch
from secureops_mcp.preflight import (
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


def test_check_rbac_can_i_denied_as_expected():
    with patch("shutil.which", return_value="/usr/bin/kubectl"), patch(
        "secureops_mcp.preflight._run", return_value=(1, "no", "")
    ):
        res = check_rbac_can_i("payment-api-helm", "payment-api", "list", "secrets", False)
        assert res.status == "PASS"


def test_run_preflight_returns_valid_statuses():
    results = run_preflight(bundle_dir=None)
    assert all(r["status"] in {"PASS", "FAIL", "SKIP"} for r in results)
