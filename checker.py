"""Offline OpenAPI 3.x security auditor for your OWN API specification.

Input is the JSON text of your own OpenAPI document. Analysis is purely
local, on the text you provide: this tool never calls the API, never
fetches a URL from the spec, and must only be used on APIs you own or
are authorised to audit. YAML specs should be converted to JSON first
(e.g. with your usual OpenAPI tooling); no YAML dependency is bundled.

Checks (25+): missing/empty ``securitySchemes``, operations without
security (worse for mutating methods and admin paths), security
explicitly disabled with ``security: []``, plain-HTTP servers, API keys
in the query string, HTTP Basic auth, deprecated OAuth2 implicit /
password flows, undefined security schemes, missing 401/403 responses,
missing 429 / rate-limit headers, sensitive fields (password, token,
secret, ...) in response schemas and in examples, hard-coded-looking
secrets in examples/defaults, unbounded strings/arrays/numbers (no
``maxLength``/``maxItems``/``maximum``), objects without
``additionalProperties: false``, mass-assignment fields (``isAdmin``,
``role`` ...), unrestricted file uploads, CORS wildcard hints, verbose
error schemas (stack traces), sensitive query parameters, collection
endpoints without bounded pagination, missing ``operationId`` /
``summary``, TRACE operations, insecure ``externalDocs`` and more.
Score is 0-100, grade A-F.
"""
import json
import re

SEVERITY_POINTS = {"critical": 25, "high": 12, "medium": 6, "low": 3, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MUTATING = {"post", "put", "patch", "delete"}
ADMIN_RE = re.compile(r"(^|/)(admin|internal|management|superuser|root)(/|$)", re.I)
SENSITIVE_RE = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|"
    r"access[_-]?key|ssn|social[_-]?security|credit[_-]?card|card[_-]?number|"
    r"cvv|cvc|pin$|otp|session[_-]?id|auth[_-]?key)", re.I)
MASS_ASSIGN_RE = re.compile(
    r"^(is_?admin|admin|is_?superuser|superuser|role|roles|permissions|"
    r"is_?verified|verified|account_?balance|balance|is_?staff|staff)$", re.I)
VERBOSE_RE = re.compile(
    r"(stack[_-]?trace|stacktrace|traceback|exception|sql|query|debug|"
    r"internal[_-]?error|error[_-]?detail|file[_-]?path|line[_-]?number)", re.I)
SECRET_VALUE_RES = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"),
     "looks like a JWT"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "looks like an AWS access key id"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     "looks like a private key"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{16,}"), "looks like a bearer token"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "looks like a GitHub token"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "looks like an API secret key"),
]
RATE_HEADER_RE = re.compile(r"(x-)?rate-?limit|retry-after", re.I)
PLACEHOLDER_RE = re.compile(
    r"(example|placeholder|changeme|your[-_ ]|xxx+|\*{3,}|<[^>]+>|\$\{|"
    r"redacted|dummy|sample|test|fake|none|null)", re.I)


def grade_for(score):
    for limit, grade in ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (50, "E")):
        if score >= limit:
            return grade
    return "F"


class _Audit:
    def __init__(self, name):
        self.name = name or "My API"
        self.findings = []
        self.config = {}

    def add(self, severity, title, detail, evidence, fix):
        self.findings.append({"severity": severity, "title": title,
                              "detail": detail, "evidence": str(evidence),
                              "fix": fix})

    def finish(self):
        self.findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]],
                                          f["title"]))
        score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]]
                                 for f in self.findings))
        counts = {}
        for f in self.findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return {"name": self.name, "score": score, "grade": grade_for(score),
                "findings": self.findings, "config": self.config,
                "counts": counts}


def _is_dict(v):
    return isinstance(v, dict)


def _join(items, limit=8):
    items = list(items)
    shown = ", ".join(items[:limit])
    if len(items) > limit:
        shown += f" (+{len(items) - limit} more)"
    return shown


def _security_names(security):
    """Scheme names referenced by a security requirement list."""
    names = []
    if isinstance(security, list):
        for req in security:
            if _is_dict(req):
                names.extend(req.keys())
    return names


def _walk_schema(schema, path, ctx, audit, buckets, depth=0):
    """Recursively check an inline schema. ctx: 'request'|'response'|'parameter'."""
    if not _is_dict(schema) or depth > 12:
        return
    if "$ref" in schema:
        return  # component schemas are checked once, where defined
    stype = schema.get("type")
    fmt = str(schema.get("format", "")).lower()
    props = schema.get("properties") if _is_dict(schema.get("properties")) else {}

    if stype == "object" or props:
        if schema.get("additionalProperties") is not False:
            buckets["additional"].append(path)
        if props and not schema.get("required"):
            buckets["no_required"].append(path)
    if stype == "string":
        if fmt in ("binary", "byte"):
            if "maxLength" not in schema and "maxItems" not in schema:
                buckets["upload"].append(path)
        elif "maxLength" not in schema and "enum" not in schema \
                and "const" not in schema:
            buckets["unbounded_string"].append(path)
        if fmt == "password" and ctx == "request":
            min_len = schema.get("minLength")
            if not isinstance(min_len, (int, float)) or min_len < 8:
                audit.add("medium", f"Password field without a strong minLength: {path}",
                          "A password property should declare minLength (8+) so clients and validators enforce a minimum password length.",
                          path, "Set minLength to at least 8 (12+ is better) and maxLength on the password property.")
    if stype == "array":
        if "maxItems" not in schema:
            buckets["unbounded_array"].append(path)
        _walk_schema(schema.get("items"), path + "[]", ctx, audit, buckets, depth + 1)
    if stype in ("integer", "number"):
        if "maximum" not in schema and "exclusiveMaximum" not in schema \
                and "enum" not in schema:
            buckets["unbounded_number"].append(path)
    for key in ("allOf", "anyOf", "oneOf"):
        for i, sub in enumerate(schema.get(key) or []):
            _walk_schema(sub, f"{path}.{key}[{i}]", ctx, audit, buckets, depth + 1)
    if _is_dict(schema.get("items")) and stype != "array":
        _walk_schema(schema["items"], path + "[]", ctx, audit, buckets, depth + 1)
    addl = schema.get("additionalProperties")
    if _is_dict(addl):
        _walk_schema(addl, path + ".*", ctx, audit, buckets, depth + 1)
    for pname, pschema in props.items():
        ppath = f"{path}.{pname}"
        if ctx == "response" and SENSITIVE_RE.search(str(pname)):
            buckets["sensitive_response"].append(ppath)
        if ctx == "request" and MASS_ASSIGN_RE.match(str(pname)):
            buckets["mass_assign"].append(ppath)
        if VERBOSE_RE.search(str(pname)) and ctx == "response":
            buckets["verbose"].append(ppath)
        _walk_schema(pschema, ppath, ctx, audit, buckets, depth + 1)


def _scan_examples(node, path, audit, seen, depth=0):
    """Flag hard-coded-looking secrets in example/default values."""
    if depth > 14 or len(seen) > 40:
        return
    if _is_dict(node):
        for key, value in node.items():
            kpath = f"{path}.{key}" if path else str(key)
            if key in ("example", "default") and isinstance(value, str):
                parent = path.split(".")[-1] if path else ""
                _check_secret_value(value, kpath, audit, seen,
                                    sensitive_key=bool(
                                        SENSITIVE_RE.search(parent)))
            elif key == "examples" and _is_dict(value):
                for ename, eobj in value.items():
                    if _is_dict(eobj) and isinstance(eobj.get("value"), str):
                        _check_secret_value(eobj["value"],
                                            f"{kpath}.{ename}.value", audit, seen)
                    _scan_examples(eobj, f"{kpath}.{ename}", audit, seen, depth + 1)
            elif SENSITIVE_RE.search(str(key)) and isinstance(value, str) \
                    and path.split(".")[-1] in ("example", "default", "value"):
                _check_secret_value(value, kpath, audit, seen, sensitive_key=True)
            else:
                _scan_examples(value, kpath, audit, seen, depth + 1)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _scan_examples(item, f"{path}[{i}]", audit, seen, depth + 1)


def _check_secret_value(value, path, audit, seen, sensitive_key=False):
    if path in seen or not value.strip():
        return
    for regex, why in SECRET_VALUE_RES:
        if regex.search(value):
            seen.add(path)
            audit.add("critical", f"Hard-coded secret in example/default: {path}",
                      f"The value {why}. Examples in a published spec must never contain real credentials; anyone with the spec gets the secret.",
                      path, "Replace it with an obvious placeholder (e.g. \"<your-token>\") and rotate the real credential if it was ever live.")
            return
    if sensitive_key and len(value) >= 6 and not PLACEHOLDER_RE.search(value):
        seen.add(path)
        audit.add("high", f"Sensitive example value looks real: {path}",
                  "An example/default for a password/token/secret field contains a plausible real value instead of a placeholder.",
                  path, "Use an obvious placeholder such as \"<password>\" in examples; never publish real credentials.")


def _cors_hints(spec):
    """Find CORS wildcard hints anywhere in descriptions/headers/examples."""
    hits = []

    def walk(node, path, depth=0):
        if depth > 14 or len(hits) > 10:
            return
        if _is_dict(node):
            for key, value in node.items():
                kpath = f"{path}.{key}" if path else str(key)
                if isinstance(value, str):
                    low = value.lower()
                    if "access-control-allow-origin" in low and "*" in value:
                        hits.append(kpath)
                    elif key.lower() in ("access-control-allow-origin",) \
                            and value.strip() == "*":
                        hits.append(kpath)
                    elif ("cors" in low or "allow-origin" in low) \
                            and ("*" in value or "wildcard" in low
                                 or "any origin" in low):
                        hits.append(kpath)
                if str(key).lower() == "access-control-allow-origin" \
                        and _is_dict(value):
                    schema = value.get("schema") or {}
                    if schema.get("example") == "*" or schema.get("default") == "*":
                        hits.append(kpath)
                walk(value, kpath, depth + 1)
        elif isinstance(node, list):
            for i, item in enumerate(node):
                walk(item, f"{path}[{i}]", depth + 1)

    walk(spec, "")
    # x-cors style extensions set to "*"/true
    for key, value in spec.items():
        if "cors" in str(key).lower() and value in ("*", True):
            hits.append(str(key))
    return sorted(set(hits))


def audit_spec(spec, name="My API"):
    """Audit a parsed OpenAPI document (dict). Never raises for bad input."""
    audit = _Audit(name)
    if not _is_dict(spec):
        audit.config.update({"openapi_version": None, "title": None,
                             "api_version": None, "path_count": 0,
                             "operation_count": 0, "secured_count": 0,
                             "unsecured_count": 0, "servers": [],
                             "security_schemes": [], "operations": []})
        audit.add("critical", "Spec is not a JSON object",
                  "An OpenAPI document must be a JSON object with openapi, info and paths.",
                  type(spec).__name__, "Paste the JSON of your OpenAPI 3.x document.")
        return audit.finish()

    info = spec.get("info") if _is_dict(spec.get("info")) else {}
    paths = spec.get("paths") if _is_dict(spec.get("paths")) else {}
    components = spec.get("components") if _is_dict(spec.get("components")) else {}
    schemes = components.get("securitySchemes") \
        if _is_dict(components.get("securitySchemes")) else {}
    servers = spec.get("servers") if isinstance(spec.get("servers"), list) else []
    global_security = spec.get("security")

    # ---- document level -------------------------------------------------
    version = spec.get("openapi")
    if "swagger" in spec and not version:
        audit.add("high", "Swagger/OpenAPI 2.0 document (swagger field)",
                  "OpenAPI 2.0 is old: it cannot express modern auth well and tooling/validators have moved on. Its security definitions are also easier to get wrong.",
                  f"swagger={spec.get('swagger')}",
                  "Convert the spec to OpenAPI 3.1 and re-check the security schemes after conversion.")
        version = f"swagger {spec.get('swagger')}"
    elif not version:
        audit.add("high", "Missing openapi version field",
                  "Without the openapi field, tools cannot tell which spec version this is and may skip security validation.",
                  "openapi (missing)", "Add \"openapi\": \"3.1.0\" (or your 3.x version).")
    elif not str(version).startswith("3."):
        audit.add("medium", f"Unexpected OpenAPI version: {version}",
                  "This auditor targets OpenAPI 3.x; other versions may model security differently.",
                  f"openapi={version}", "Use a current OpenAPI 3.1 document.")
    if not info.get("title") or not info.get("version"):
        audit.add("low", "Missing info.title or info.version",
                  "Consumers and gateways use title/version to identify the API; missing values suggest an unfinished or generated-and-forgotten spec.",
                  "info", "Set info.title and info.version.")
    if not paths:
        audit.add("high", "No paths defined",
                  "The spec declares no endpoints, so there is nothing protecting (or describing) the real API surface.",
                  "paths (missing/empty)", "Document every endpoint in paths, including admin/internal ones.")
    ext_docs = spec.get("externalDocs")
    if _is_dict(ext_docs) and str(ext_docs.get("url", "")).startswith("http://"):
        audit.add("low", "externalDocs uses plain HTTP",
                  "Documentation links over HTTP can be tampered with in transit.",
                  ext_docs.get("url", ""), "Use an https:// externalDocs URL.")

    # ---- servers ---------------------------------------------------------
    server_urls = []
    if not servers:
        audit.add("medium", "No servers defined",
                  "Without servers, clients guess the base URL — and may guess plain HTTP or the wrong environment.",
                  "servers (missing)", "Declare servers with https:// URLs.")
    for srv in servers:
        if not _is_dict(srv):
            continue
        url = str(srv.get("url", ""))
        server_urls.append(url)
        if url.startswith("http://"):
            audit.add("high", f"Server uses plain HTTP: {url}",
                      "Credentials and data sent to an http:// server are readable and modifiable by anyone on the network.",
                      url, "Serve the API over HTTPS only and list only https:// server URLs.")
        if re.search(r"://[^/]*:[^/@]*@", url):
            audit.add("critical", f"Credentials embedded in server URL: {url.split('@')[0]}@…",
                      "A username/password in the server URL publishes a credential to everyone who can read the spec.",
                      "servers[].url", "Remove credentials from the URL; use a security scheme instead.")
        if "localhost" in url or "127.0.0.1" in url:
            audit.add("low", f"Localhost server in spec: {url}",
                      "A localhost server in a published spec can trick clients/tools into calling a local service and leaks dev setup details.",
                      url, "Remove localhost servers from the published spec (keep them in a local copy).")
        variables = srv.get("variables") if _is_dict(srv.get("variables")) else {}
        for vname, var in variables.items():
            if _is_dict(var):
                values = [str(var.get("default", ""))] + \
                    [str(v) for v in (var.get("enum") or [])]
                if any(v.startswith("http://") for v in values):
                    audit.add("medium", f"Server variable allows HTTP: {vname}",
                              "A server URL template variable whose default/enum includes http:// lets clients downgrade to cleartext.",
                              f"servers variable {vname}",
                              "Only allow https values in server variables.")

    # ---- security schemes -------------------------------------------------
    if not schemes:
        audit.add("critical", "No securitySchemes defined",
                  "components.securitySchemes is missing or empty, so the spec defines no authentication at all — every operation reads as public.",
                  "components.securitySchemes (missing/empty)",
                  "Define a scheme (e.g. http bearer JWT or oauth2 authorizationCode) and apply it globally and per operation.")
    scheme_rows = []
    for sname, scheme in schemes.items():
        if not _is_dict(scheme):
            continue
        stype = str(scheme.get("type", "")).lower()
        scheme_rows.append({"name": sname, "type": stype or "—",
                            "detail": str(scheme.get("scheme") or
                                          scheme.get("in") or
                                          scheme.get("openIdConnectUrl") or "")})
        if stype == "apikey":
            where = str(scheme.get("in", "")).lower()
            if where == "query":
                audit.add("high", f"API key in query string: {sname}",
                          "Query strings are logged by servers, proxies and browsers and leak via Referer headers — an API key there will end up in logs.",
                          f"{sname} in=query",
                          "Send the API key in a header (in: header) instead.")
            elif where == "cookie":
                audit.add("medium", f"API key in cookie: {sname}",
                          "Cookie-carried keys need CSRF protection and strict cookie flags (HttpOnly, Secure, SameSite), which the spec cannot guarantee.",
                          f"{sname} in=cookie",
                          "Prefer an Authorization header; if cookies are required, document CSRF + cookie flags.")
            elif where != "header":
                audit.add("medium", f"API key scheme without in=header: {sname}",
                          "An apiKey scheme should state in: header; anything else risks keys travelling in URLs.",
                          f"{sname} in={where or '(missing)'}",
                          "Set in: header and a clear header name.")
        elif stype == "http":
            hscheme = str(scheme.get("scheme", "")).lower()
            if hscheme == "basic":
                audit.add("high", f"HTTP Basic authentication: {sname}",
                          "Basic auth sends a reusable password (base64, not encrypted) on every request and has no expiry or scopes.",
                          f"{sname} scheme=basic",
                          "Use bearer tokens (short-lived JWT/opaque) or OAuth2 instead of Basic.")
            elif hscheme == "bearer" and not scheme.get("bearerFormat"):
                audit.add("low", f"Bearer scheme without bearerFormat: {sname}",
                          "Without bearerFormat (e.g. JWT) consumers cannot tell what token to send or validate.",
                          sname, "Add bearerFormat: JWT (or your token format).")
            elif hscheme not in ("bearer", "basic"):
                audit.add("low", f"Unusual HTTP auth scheme: {sname} ({hscheme or 'missing'})",
                          "Non-standard HTTP auth schemes are often implemented inconsistently by clients and gateways.",
                          f"{sname} scheme={hscheme or '(missing)'}",
                          "Use bearer (or document the scheme very clearly).")
        elif stype == "oauth2":
            flows = scheme.get("flows") if _is_dict(scheme.get("flows")) else {}
            if not flows:
                audit.add("medium", f"OAuth2 scheme without flows: {sname}",
                          "An oauth2 scheme with no flows tells clients nothing about how to obtain a token.",
                          sname, "Define the authorizationCode flow (with PKCE) and scopes.")
            for flow_name, flow in flows.items():
                if flow_name == "implicit":
                    audit.add("high", f"OAuth2 implicit flow: {sname}",
                              "The implicit flow returns tokens in the URL fragment and is deprecated by OAuth 2.1; tokens leak via history/logs.",
                              f"{sname} flows.implicit",
                              "Use authorizationCode with PKCE instead.")
                if flow_name == "password":
                    audit.add("high", f"OAuth2 password flow: {sname}",
                              "The resource-owner password flow makes clients collect the user's real password and is deprecated by OAuth 2.1.",
                              f"{sname} flows.password",
                              "Use authorizationCode with PKCE instead.")
                if _is_dict(flow):
                    for url_key in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                        if str(flow.get(url_key, "")).startswith("http://"):
                            audit.add("high", f"OAuth2 {url_key} uses plain HTTP: {sname}",
                                      "OAuth endpoints over HTTP expose codes, tokens and passwords in transit.",
                                      f"{sname} {flow_name}.{url_key}",
                                      "Use https:// for every OAuth URL.")
                    if flow_name in ("authorizationCode", "clientCredentials") \
                            and not flow.get("scopes"):
                        audit.add("low", f"OAuth2 flow without scopes: {sname} ({flow_name})",
                                  "Scopes are how least-privilege is expressed; without them every token can do everything.",
                                  f"{sname} flows.{flow_name}",
                                  "Define narrow scopes (e.g. read:users, write:users) and require them per operation.")
        elif stype == "openidconnect":
            if str(scheme.get("openIdConnectUrl", "")).startswith("http://"):
                audit.add("high", f"OpenID Connect discovery URL uses plain HTTP: {sname}",
                          "Discovery over HTTP lets a network attacker substitute endpoints and keys.",
                          sname, "Use an https:// openIdConnectUrl.")
        elif stype == "mutualtls":
            audit.add("info", f"Mutual TLS scheme: {sname}",
                      "mTLS is strong client authentication; make sure certificate issuance/rotation is documented for consumers.",
                      sname, "Document how clients obtain and rotate certificates.")
        elif stype:
            audit.add("low", f"Unknown security scheme type: {sname} ({stype})",
                      "Unknown scheme types are ignored by many gateways, which can silently drop authentication.",
                      f"{sname} type={stype}",
                      "Use apiKey, http, oauth2, openIdConnect or mutualTLS.")

    referenced = set(_security_names(global_security))
    buckets = {k: [] for k in ("additional", "no_required", "unbounded_string",
                               "unbounded_array", "unbounded_number",
                               "sensitive_response", "mass_assign", "verbose",
                               "upload")}
    missing_401, missing_403, missing_429, no_op_id, no_summary = [], [], [], [], []
    operations, secured, unsecured = [], 0, 0
    method_counts = {}

    # ---- operations -------------------------------------------------------
    for path, item in paths.items():
        if not _is_dict(item):
            continue
        path_params = item.get("parameters") if isinstance(
            item.get("parameters"), list) else []
        for method in METHODS:
            op = item.get(method)
            if not _is_dict(op):
                continue
            label = f"{method.upper()} {path}"
            method_counts[method.upper()] = method_counts.get(method.upper(), 0) + 1
            op_security = op.get("security", global_security)
            names = _security_names(op_security)
            referenced.update(names)
            is_secured = bool(names)
            # security: [{}] means optional/anonymous auth
            optional = isinstance(op_security, list) and any(
                _is_dict(r) and not r for r in op_security)
            if is_secured and not optional:
                secured += 1
            else:
                unsecured += 1
            responses = op.get("responses") if _is_dict(op.get("responses")) else {}
            operations.append({"method": method.upper(), "path": path,
                               "operation_id": op.get("operationId") or "—",
                               "secured": "yes" if is_secured and not optional else "no",
                               "responses": ", ".join(sorted(responses)) or "—"})

            if method == "trace":
                audit.add("medium", f"TRACE operation defined: {label}",
                          "TRACE can be abused for cross-site tracing (XST) to steal headers; almost no API needs it.",
                          label, "Remove the TRACE operation and disable TRACE on the server.")
            if "security" in op and op.get("security") == []:
                sev = "critical" if (ADMIN_RE.search(path)
                                     or method in MUTATING) else "high"
                audit.add(sev, f"Security explicitly disabled: {label}",
                          "security: [] deliberately turns authentication off for this operation, overriding any global security.",
                          label, "Remove security: [] and require a scheme (unless this is a truly public endpoint, documented as such).")
            elif not is_secured:
                if ADMIN_RE.search(path):
                    sev = "critical" if method in MUTATING else "high"
                    audit.add(sev, f"Admin/internal path without authentication: {label}",
                              "Admin or internal endpoints without authentication are the first thing attackers look for in a leaked spec.",
                              label, "Require authentication plus an admin scope/role on this operation.")
                elif method in MUTATING:
                    audit.add("high", f"Mutating operation without authentication: {label}",
                              f"A {method.upper()} that changes data with no security requirement lets anyone create, modify or delete resources.",
                              label, "Add a security requirement (and authorization checks) to this operation.")
                else:
                    audit.add("medium", f"Operation without authentication: {label}",
                              "No global or per-operation security applies, so this endpoint reads as public.",
                              label, "Add a security requirement, or document why it is intentionally public.")
            elif optional:
                audit.add("medium", f"Authentication is optional: {label}",
                          "security contains an empty requirement ({}), so anonymous access is allowed alongside authenticated access.",
                          label, "Remove the empty {} requirement unless anonymous access is intentional and safe.")
            for sname in names:
                if schemes and sname not in schemes:
                    audit.add("high", f"Undefined security scheme referenced: {sname} ({label})",
                              "The operation requires a scheme that components.securitySchemes does not define; gateways may ignore it and allow anonymous access.",
                              f"{label} -> {sname}",
                              "Define the scheme in components.securitySchemes or fix the name.")
            # OAuth scopes present but empty
            if isinstance(op_security, list):
                for req in op_security:
                    if _is_dict(req):
                        for sname, scopes in req.items():
                            scheme = schemes.get(sname)
                            if _is_dict(scheme) and str(
                                    scheme.get("type", "")).lower() == "oauth2" \
                                    and not scopes:
                                audit.add("low", f"OAuth2 operation without scopes: {label}",
                                          "Requiring OAuth2 with no scopes means any valid token, however weak, can call this operation.",
                                          label, "Require the narrowest scope(s) for this operation.")

            if not op.get("operationId"):
                no_op_id.append(label)
            if not op.get("summary") and not op.get("description"):
                no_summary.append(label)
            if op.get("deprecated"):
                audit.add("low", f"Deprecated operation still in spec: {label}",
                          "Deprecated endpoints are often unmaintained and unmonitored; keeping them documented invites use.",
                          label, "Remove deprecated operations once clients have migrated.")

            # responses
            if not responses:
                audit.add("medium", f"Operation without responses: {label}",
                          "No documented responses means error behaviour (401/403/429) is undefined for clients and gateways.",
                          label, "Document success and error responses, including 401/403/429 where relevant.")
            else:
                codes = {str(c) for c in responses}
                if is_secured and "401" not in codes and "default" not in codes:
                    missing_401.append(label)
                if is_secured and "403" not in codes and "default" not in codes:
                    missing_403.append(label)
                headers_seen = []
                for resp in responses.values():
                    if _is_dict(resp) and _is_dict(resp.get("headers")):
                        headers_seen.extend(resp["headers"].keys())
                if "429" not in codes and not any(
                        RATE_HEADER_RE.search(h) for h in headers_seen):
                    missing_429.append(label)
                if method in MUTATING and not (codes & {"400", "422", "default"}):
                    audit.add("low", f"Mutating operation without a 400/422 response: {label}",
                              "Without a documented validation-error response, clients cannot handle rejected input and servers often fall back to verbose 500s.",
                              label, "Document a 400 or 422 response with a safe error schema.")
                for code, resp in responses.items():
                    if not _is_dict(resp):
                        continue
                    content = resp.get("content") if _is_dict(
                        resp.get("content")) else {}
                    for ctype, media in content.items():
                        if ctype.startswith("text/html"):
                            audit.add("low", f"HTML response from API operation: {label} ({code})",
                                      "Returning text/html from an API raises XSS risk if user data is reflected unescaped.",
                                      f"{label} {code} {ctype}",
                                      "Return application/json, or escape all reflected data.")
                        if "xml" in ctype:
                            audit.add("low", f"XML content type: {label} ({code} {ctype})",
                                      "XML parsers must disable external entities (XXE) — a classic API vulnerability when forgotten.",
                                      f"{label} {code} {ctype}",
                                      "Prefer JSON; if XML is required, disable DTDs/external entities in the parser.")
                        if _is_dict(media):
                            _walk_schema(media.get("schema"),
                                         f"{label} {code} response",
                                         "response", audit, buckets)

            # parameters (path-level + operation-level)
            params = list(path_params) + (op.get("parameters")
                                          if isinstance(op.get("parameters"), list)
                                          else [])
            param_names = []
            for param in params:
                if not _is_dict(param) or "$ref" in param:
                    continue
                pname = str(param.get("name", ""))
                where = str(param.get("in", "")).lower()
                param_names.append(pname.lower())
                plabel = f"{label} ?{pname}" if where == "query" else \
                    f"{label} parameter {pname}"
                if where == "query" and SENSITIVE_RE.search(pname):
                    audit.add("high", f"Sensitive data in query parameter: {plabel}",
                              "Passwords/tokens/keys in the query string are written to server, proxy and browser logs.",
                              plabel, "Move credentials to an Authorization header or request body over HTTPS.")
                if "schema" not in param and "content" not in param:
                    audit.add("low", f"Parameter without schema: {plabel}",
                                  "A parameter with no schema has no type or bounds, so validators cannot reject malformed input.",
                                  plabel, "Give every parameter a typed, bounded schema.")
                else:
                    _walk_schema(param.get("schema"), plabel, "parameter",
                                 audit, buckets)
                if pname.lower() in ("limit", "page_size", "pagesize", "per_page",
                                     "count", "size"):
                    pschema = param.get("schema") if _is_dict(
                        param.get("schema")) else {}
                    if "maximum" not in pschema:
                        audit.add("medium", f"Pagination limit without maximum: {plabel}",
                                  "An unbounded limit lets one request ask for the whole dataset (data scraping / DoS).",
                                  plabel, "Set maximum (e.g. 100) and a sane default on the limit parameter.")
            # collection GET without pagination
            if method == "get" and "{" not in path:
                has_array = False
                for resp in responses.values():
                    if _is_dict(resp) and _is_dict(resp.get("content")):
                        for media in resp["content"].values():
                            if _is_dict(media) and _is_dict(media.get("schema")) \
                                    and media["schema"].get("type") == "array":
                                has_array = True
                if has_array and not ({"limit", "offset", "cursor", "page",
                                       "page_size", "per_page"} & set(param_names)):
                    audit.add("low", f"Collection endpoint without pagination: {label}",
                              "Returning an unbounded collection enables scraping and expensive responses; add limit/offset or cursor pagination with a maximum page size.",
                              label, "Add a bounded limit parameter (with maximum) and document pagination.")

            # request body
            body = op.get("requestBody")
            if method in ("post", "put", "patch") and body is None:
                audit.add("info", f"{method.upper()} without requestBody: {label}",
                          "Some POST/PUT/PATCH operations legitimately have no body (actions); confirm this one is intentional.",
                          label, "Document a requestBody if the operation accepts input.")
            if _is_dict(body):
                if method in ("post", "put", "patch") and not body.get("required"):
                    audit.add("low", f"requestBody not marked required: {label}",
                              "An optional body on a mutating operation invites empty/malformed requests reaching business logic.",
                              label, "Set requestBody.required: true.")
                content = body.get("content") if _is_dict(body.get("content")) else {}
                if not content:
                    audit.add("medium", f"requestBody without content/schema: {label}",
                                  "A body with no documented content type or schema cannot be validated.",
                                  label, "Document the content type and a strict schema for the body.")
                for ctype, media in content.items():
                    if ctype in ("*/*", "application/octet-stream"):
                        audit.add("medium", f"Unrestricted upload content type: {label} ({ctype})",
                                  "Accepting */* or raw octet-stream means any file type/size may be uploaded unless the server restricts it elsewhere.",
                                  f"{label} {ctype}",
                                  "Restrict to the exact content types you accept and enforce a maximum size.")
                    if ctype.startswith("multipart/"):
                        schema = media.get("schema") if _is_dict(media) else None
                        props = schema.get("properties") if _is_dict(schema) \
                            and _is_dict(schema.get("properties")) else {}
                        has_binary = any(_is_dict(p) and str(
                            p.get("format", "")).lower() in ("binary", "byte")
                            for p in props.values())
                        if has_binary and not any(
                                k in str(media).lower() for k in
                                ("maxLength", "maxItems", "maximum")):
                            buckets["upload"].append(f"{label} multipart upload")
                    if _is_dict(media):
                        _walk_schema(media.get("schema"), f"{label} request",
                                     "request", audit, buckets)

    # webhooks without security
    webhooks = spec.get("webhooks") if _is_dict(spec.get("webhooks")) else {}
    for wname, witem in webhooks.items():
        if _is_dict(witem):
            for method in METHODS:
                if _is_dict(witem.get(method)) and not _security_names(
                        witem[method].get("security", global_security)):
                    audit.add("medium", f"Webhook without security: {wname} ({method.upper()})",
                              "Incoming webhooks without a signature/auth scheme can be forged by anyone who finds the URL.",
                              f"webhooks.{wname}",
                              "Require a signing secret / authentication scheme for webhooks.")

    # component schemas (checked once, where defined)
    comp_schemas = components.get("schemas") if _is_dict(
        components.get("schemas")) else {}
    for sname, schema in comp_schemas.items():
        # A component schema may be used for requests or responses; check it
        # as a response for sensitive/verbose fields only if its name hints
        # at output, otherwise as a request (mass-assignment, bounds).
        ctx = "response" if re.search(r"(response|output|error|result)",
                                      sname, re.I) else "request"
        _walk_schema(schema, f"components.schemas.{sname}", ctx, audit, buckets)
    comp_params = components.get("parameters") if _is_dict(
        components.get("parameters")) else {}
    for pname, param in comp_params.items():
        if _is_dict(param):
            if str(param.get("in", "")).lower() == "query" and SENSITIVE_RE.search(
                    str(param.get("name", pname))):
                audit.add("high", f"Sensitive data in query parameter: components.parameters.{pname}",
                          "Passwords/tokens/keys in the query string are written to server, proxy and browser logs.",
                          f"components.parameters.{pname}",
                          "Move credentials to an Authorization header.")
            _walk_schema(param.get("schema"), f"components.parameters.{pname}",
                         "parameter", audit, buckets)

    # unused schemes
    for sname in schemes:
        if sname not in referenced:
            audit.add("low", f"Security scheme defined but never used: {sname}",
                      "A defined-but-unused scheme gives a false sense of security; operations may actually be public.",
                      sname, "Apply the scheme globally/per operation, or remove it.")

    # ---- aggregated buckets ----------------------------------------------
    def bucket(key, severity, title, detail, fix):
        if buckets[key]:
            audit.add(severity, f"{title} ({len(buckets[key])})", detail,
                      _join(sorted(set(buckets[key]))), fix)

    bucket("sensitive_response", "high", "Sensitive fields in response schemas",
           "Password/token/secret-style properties in a response schema mean the API returns credentials or secrets to clients.",
           "Remove sensitive fields from response schemas; never return passwords, hashes or secrets.")
    bucket("mass_assign", "high", "Mass-assignment fields in request schemas",
           "Request fields like isAdmin/role/permissions let a caller promote themselves if the server binds the body directly to a model.",
           "Remove privileged fields from client-writable schemas; set them server-side only.")
    bucket("verbose", "high", "Verbose error/internal fields in response schemas",
           "Stack traces, exception/SQL/debug fields in responses leak internals that help attackers craft exploits.",
           "Return a generic error code + safe message; log details server-side only.")
    bucket("upload", "medium", "File upload without size/type restrictions",
           "Binary/upload fields without maxLength/maximum or type restrictions allow oversized or dangerous files (DoS, malware, path traversal).",
           "Enforce maximum size, an allow-list of file types, virus scanning and random stored filenames.")
    bucket("additional", "medium", "Object schemas without additionalProperties: false",
           "Objects that accept arbitrary extra properties enable mass assignment and smuggled fields that validators never see.",
           "Set additionalProperties: false on request (and response) object schemas.")
    bucket("unbounded_string", "low", "Unbounded string fields (no maxLength)",
           "Strings without maxLength accept arbitrarily large input (storage/DoS and parser abuse).",
           "Add maxLength (and pattern/format where useful) to every string field.")
    bucket("unbounded_array", "low", "Unbounded array fields (no maxItems)",
           "Arrays without maxItems accept arbitrarily many items in one request/response.",
           "Add maxItems to every array field.")
    bucket("unbounded_number", "low", "Unbounded numeric fields (no maximum)",
           "Numbers without maximum/minimum accept extreme values that break business logic and pagination.",
           "Add minimum/maximum to numeric fields and parameters.")
    bucket("no_required", "low", "Object schemas without required fields",
           "With no required list, an empty object passes validation and missing-field handling is left to chance.",
           "List the truly required properties in required.")
    if missing_401:
        audit.add("medium", f"Secured operations missing a 401 response ({len(missing_401)})",
                  "Authenticated operations should document 401 so clients know how missing/expired credentials are reported.",
                  _join(missing_401), "Add a 401 response (with a safe error schema) to secured operations.")
    if missing_403:
        audit.add("low", f"Secured operations missing a 403 response ({len(missing_403)})",
                  "Without a documented 403, authorization failures are often reported inconsistently (or as 200/500).",
                  _join(missing_403), "Add a 403 response for authenticated-but-not-allowed callers.")
    if missing_429:
        audit.add("low", f"Operations without 429 / rate-limit headers ({len(missing_429)})",
                  "No 429 response and no RateLimit/Retry-After headers suggests rate limiting is absent or undocumented — credential stuffing and scraping get easier.",
                  _join(missing_429),
                  "Rate-limit the API, document 429, and return RateLimit/Retry-After headers.")
    if no_op_id:
        audit.add("low", f"Operations without operationId ({len(no_op_id)})",
                  "Missing operationIds make generated clients, logs and gateway policies harder to map back to endpoints.",
                  _join(no_op_id), "Give every operation a unique operationId.")
    if no_summary:
        audit.add("low", f"Operations without summary/description ({len(no_summary)})",
                  "Undocumented operations are where forgotten/debug endpoints hide.",
                  _join(no_summary), "Add a summary (and note the required role/scope) to every operation.")

    cors = _cors_hints(spec)
    if cors:
        audit.add("high", "CORS wildcard hint in spec",
                  "Access-Control-Allow-Origin: * (or 'any origin') lets any website call the API from a victim's browser; with credentials it is critical.",
                  _join(cors),
                  "Allow only your own origins explicitly; never combine * with credentials.")

    _scan_examples(spec, "", audit, set())

    audit.config.update({
        "openapi_version": version, "title": info.get("title"),
        "api_version": info.get("version"), "path_count": len(paths),
        "operation_count": len(operations), "secured_count": secured,
        "unsecured_count": unsecured, "servers": server_urls,
        "security_schemes": scheme_rows, "operations": operations,
        "method_counts": method_counts,
        "schema_count": len(comp_schemas),
        "global_security": _security_names(global_security),
    })
    return audit.finish()


def audit_text(text, name="My API"):
    """Audit OpenAPI JSON text. Never raises for bad input."""
    text = text or ""
    if not text.strip():
        audit = _Audit(name)
        audit.config.update({"openapi_version": None, "title": None,
                             "api_version": None, "path_count": 0,
                             "operation_count": 0, "secured_count": 0,
                             "unsecured_count": 0, "servers": [],
                             "security_schemes": [], "operations": []})
        audit.add("critical", "Input is empty", "Nothing was pasted to audit.",
                  "(empty)", "Paste the JSON of your OpenAPI 3.x document.")
        return audit.finish()
    try:
        spec = json.loads(text)
    except (ValueError, TypeError) as exc:
        audit = _Audit(name)
        audit.config.update({"openapi_version": None, "title": None,
                             "api_version": None, "path_count": 0,
                             "operation_count": 0, "secured_count": 0,
                             "unsecured_count": 0, "servers": [],
                             "security_schemes": [], "operations": []})
        hint = (" This looks like YAML — convert it to JSON first "
                "(no YAML dependency is bundled).") if ":" in text and \
            "{" not in text[:200] else ""
        audit.add("critical", "Input is not valid JSON",
                  f"The spec could not be parsed as JSON: {exc}.{hint}",
                  text.strip()[:80],
                  "Paste valid OpenAPI JSON (convert YAML to JSON first).")
        return audit.finish()
    return audit_spec(spec, name)


# Alias matching the naming used by sibling daily projects.
validate_text = audit_text
