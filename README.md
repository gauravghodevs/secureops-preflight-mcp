# secureops-preflight-mcp

Standalone MCP server and shared pre-flight module (`PASS` / `FAIL` / `SKIP`) for verifying air-gapped Kubernetes releases.

## MCP Tools
| Tool | Purpose |
| :--- | :--- |
| `preflight_check(bundle_dir?)` | Checks required CLIs (`helm`, `kubectl`, `cosign`), active kubeconfig context, and optional bundle `SHA256SUMS`. |
| `verify_sa_rbac(namespace, service_account, verb, resource, expect_allowed)` | Runs `kubectl auth can-i` impersonating a ServiceAccount to verify least-privilege RBAC. |

## Quickstart & Tests
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
