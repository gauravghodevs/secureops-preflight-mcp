from __future__ import annotations

from mcp.server.fastmcp import FastMCP
from secureops_mcp.preflight import check_rbac_can_i, run_preflight

mcp = FastMCP("secureops-preflight")


@mcp.tool()
def preflight_check(
    bundle_dir: str | None = None, pub_key: str | None = None
) -> list[dict[str, str]]:
    """Run air-gap and Kubernetes pre-flight checks returning PASS, FAIL, or SKIP."""
    return run_preflight(bundle_dir=bundle_dir, pub_key=pub_key)


@mcp.tool()
def verify_sa_rbac(
    namespace: str,
    service_account: str,
    verb: str,
    resource: str,
    expect_allowed: bool = False,
) -> dict[str, str]:
    """Verify RBAC permission for a ServiceAccount via kubectl auth can-i."""
    return check_rbac_can_i(
        namespace=namespace,
        service_account=service_account,
        verb=verb,
        resource=resource,
        expect_allowed=expect_allowed,
    ).to_dict()


if __name__ == "__main__":
    mcp.run()
