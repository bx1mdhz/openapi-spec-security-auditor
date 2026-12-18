"""Markdown report export."""


def to_markdown(audit):
    cfg = audit.get("config") or {}
    lines = [f"# OpenAPI Spec Security Audit — {audit.get('name', '')}", "",
             f"**Score:** {audit.get('score')}/100  **Grade:** {audit.get('grade')}",
             "",
             "> Offline audit of your own OpenAPI 3.x JSON spec only. "
             "Only audit APIs you own or have written permission to test. "
             "This tool never calls the API.", "",
             "## Summary", ""]
    for k in ("openapi_version", "title", "api_version", "path_count",
              "operation_count", "secured_count", "unsecured_count",
              "schema_count", "method_counts", "global_security", "servers"):
        if k in cfg:
            lines.append(f"- **{k}:** `{cfg[k]}`")
    lines += ["", "## Security schemes", ""]
    schemes = cfg.get("security_schemes") or []
    if schemes:
        lines += ["| Scheme | Type | Detail |", "|---|---|---|"]
        for s in schemes:
            lines.append(f"| `{s.get('name', '')}` | {s.get('type', '')} | "
                         f"{s.get('detail', '')} |")
    else:
        lines.append("No security schemes defined.")
    lines += ["", "## Operations", ""]
    ops = cfg.get("operations") or []
    if ops:
        lines += ["| Method | Path | operationId | Secured | Responses |",
                  "|---|---|---|---|---|"]
        for o in ops:
            lines.append(f"| {o.get('method', '')} | `{o.get('path', '')}` | "
                         f"{o.get('operation_id', '')} | {o.get('secured', '')} | "
                         f"{o.get('responses', '')} |")
    else:
        lines.append("No operations defined.")
    lines += ["", "## Findings", ""]
    if not audit.get("findings"):
        lines.append("No findings. This spec looks good.")
    for f in audit.get("findings", []):
        lines += [f"### [{f['severity'].upper()}] {f['title']}", "",
                  f["detail"], "",
                  f"**Evidence:** `{f.get('evidence', '')}`", "",
                  f"**Fix:** {f['fix']}", ""]
    lines += ["---", "", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)
