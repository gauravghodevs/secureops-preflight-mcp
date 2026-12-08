# secureops-preflight-mcp

Standalone read-only MCP server and shared pre-flight module (`PASS` / `FAIL` / `SKIP`) for air-gapped Kubernetes deployments.

## MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `preflight_check(bundle_dir?, pub_key?)` | Checks required CLIs (`helm`, `kubectl`, `cosign`), active kubeconfig context, optional Cosign offline signature verification, and `SHA256SUMS`. |
| `verify_sa_rbac(namespace, service_account, verb, resource, expect_allowed)` | Runs `kubectl auth can-i` impersonating a ServiceAccount and fails closed on `kubectl` errors or missing permissions. |

## Quickstart & Tests

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

## Sample Install Log

See [`samples/install-log.sanitized.txt`](samples/install-log.sanitized.txt).
