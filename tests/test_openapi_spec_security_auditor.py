"""Tests for the OpenAPI Spec Security Auditor (offline, fictional specs)."""
import copy
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from checker import audit_spec, audit_text, grade_for, validate_text  # noqa: E402
from demo_data import DEMO_FILES, run_demo  # noqa: E402
from report import to_markdown  # noqa: E402
import db as dbmod  # noqa: E402


def base_spec():
    """A minimal clean spec: no findings expected."""
    return {
        "openapi": "3.1.0",
        "info": {"title": "Test API", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.com"}],
        "security": [{"bearerAuth": []}],
        "components": {"securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer",
                           "bearerFormat": "JWT"}}},
        "paths": {"/things/{id}": {"get": {
            "operationId": "getThing", "summary": "Get a thing",
            "parameters": [{"name": "id", "in": "path", "required": True,
                            "schema": {"type": "integer", "minimum": 1,
                                       "maximum": 999999}}],
            "responses": {
                "200": {"description": "OK", "content": {
                    "application/json": {"schema": {
                        "type": "object", "additionalProperties": False,
                        "required": ["name"],
                        "properties": {"name": {"type": "string",
                                                "maxLength": 50}}}}}},
                "401": {"description": "Unauthenticated"},
                "403": {"description": "Forbidden"},
                "429": {"description": "Too many requests"}}}}}}


def titles(result):
    return [f["title"] for f in result["findings"]]


def has(result, needle):
    return any(needle.lower() in t.lower() for t in titles(result))


def op(spec, path="/things/{id}", method="get"):
    return spec["paths"][path][method]


# --- demos / scoring -------------------------------------------------------

def test_demo_good_is_perfect():
    r = run_demo("good")
    assert (r["score"], r["grade"], r["findings"]) == (100, "A", [])


def test_demo_mixed_score():
    r = run_demo("mixed")
    assert (r["score"], r["grade"]) == (61, "D")


def test_demo_bad_is_zero():
    r = run_demo("bad")
    assert (r["score"], r["grade"]) == (0, "F")
    assert len(r["findings"]) >= 25


def test_demo_unknown_returns_none():
    assert run_demo("nope") is None


def test_demo_files_are_json():
    for text in DEMO_FILES.values():
        assert json.loads(text)["openapi"].startswith("3.")


@pytest.mark.parametrize("score,grade", [(100, "A"), (90, "A"), (89, "B"),
                                         (80, "B"), (79, "C"), (70, "C"),
                                         (69, "D"), (60, "D"), (59, "E"),
                                         (50, "E"), (49, "F"), (0, "F")])
def test_grade_boundaries(score, grade):
    assert grade_for(score) == grade


def test_base_spec_is_clean():
    r = audit_spec(base_spec())
    assert r["score"] == 100 and r["findings"] == []


def test_audit_text_roundtrip_and_alias():
    text = json.dumps(base_spec())
    assert audit_text(text)["score"] == 100
    assert validate_text(text)["score"] == 100


def test_config_summary():
    cfg = audit_spec(base_spec())["config"]
    assert cfg["path_count"] == 1 and cfg["operation_count"] == 1
    assert cfg["secured_count"] == 1 and cfg["unsecured_count"] == 0
    assert cfg["operations"][0]["secured"] == "yes"
    assert cfg["security_schemes"][0]["name"] == "bearerAuth"


def test_findings_sorted_by_severity():
    r = run_demo("bad")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sev = [order[f["severity"]] for f in r["findings"]]
    assert sev == sorted(sev)


def test_every_finding_has_fix_and_evidence():
    for f in run_demo("bad")["findings"]:
        assert f["fix"] and f["detail"] and f["evidence"]


# --- bad input -------------------------------------------------------------

@pytest.mark.parametrize("text", ["", "   ", None])
def test_empty_input(text):
    r = audit_text(text)
    assert r["score"] == 75 and has(r, "empty")


def test_invalid_json():
    r = audit_text("{not json")
    assert has(r, "not valid JSON")


def test_yaml_input_hints_conversion():
    r = audit_text("openapi: 3.1.0\ninfo:\n  title: X\n")
    assert has(r, "not valid JSON")
    assert "YAML" in r["findings"][0]["detail"]


@pytest.mark.parametrize("spec", [[], "x", 42, None])
def test_non_object_spec(spec):
    assert has(audit_spec(spec), "not a JSON object")


def test_missing_openapi_field():
    s = base_spec(); del s["openapi"]
    assert has(audit_spec(s), "Missing openapi")


def test_swagger2_flagged():
    s = base_spec(); del s["openapi"]; s["swagger"] = "2.0"
    assert has(audit_spec(s), "2.0")


def test_missing_info_and_paths():
    s = base_spec(); s["info"] = {}; s["paths"] = {}
    r = audit_spec(s)
    assert has(r, "info.title") and has(r, "No paths")


# --- servers ---------------------------------------------------------------

def test_http_server_high():
    s = base_spec(); s["servers"] = [{"url": "http://api.example.com"}]
    r = audit_spec(s)
    f = [x for x in r["findings"] if "plain HTTP" in x["title"]][0]
    assert f["severity"] == "high"


def test_no_servers():
    s = base_spec(); del s["servers"]
    assert has(audit_spec(s), "No servers")


def test_credentials_in_server_url_critical():
    s = base_spec(); s["servers"] = [{"url": "https://user:pass@api.example.com"}]
    r = audit_spec(s)
    assert any(f["severity"] == "critical" for f in r["findings"])


def test_localhost_server_low():
    s = base_spec(); s["servers"].append({"url": "https://localhost:8443"})
    assert has(audit_spec(s), "Localhost")


def test_server_variable_allows_http():
    s = base_spec()
    s["servers"] = [{"url": "{protocol}://api.example.com",
                     "variables": {"protocol": {"default": "https",
                                                "enum": ["https", "http://x"]}}}]
    # enum value must start with http:// to trigger
    s["servers"][0]["variables"]["protocol"]["enum"] = ["https", "http://"]
    assert has(audit_spec(s), "Server variable allows HTTP")


def test_external_docs_http():
    s = base_spec(); s["externalDocs"] = {"url": "http://docs.example.com"}
    assert has(audit_spec(s), "externalDocs")


# --- security schemes ------------------------------------------------------

def test_no_security_schemes_critical():
    s = base_spec(); s["components"] = {}; del s["security"]
    r = audit_spec(s)
    assert has(r, "No securitySchemes")
    assert any(f["severity"] == "critical" for f in r["findings"])


def test_apikey_in_query_high():
    s = base_spec()
    s["components"]["securitySchemes"] = {
        "k": {"type": "apiKey", "in": "query", "name": "api_key"}}
    s["security"] = [{"k": []}]
    assert has(audit_spec(s), "API key in query")


def test_apikey_in_cookie_medium():
    s = base_spec()
    s["components"]["securitySchemes"] = {
        "k": {"type": "apiKey", "in": "cookie", "name": "session"}}
    s["security"] = [{"k": []}]
    assert has(audit_spec(s), "API key in cookie")


def test_apikey_in_header_ok():
    s = base_spec()
    s["components"]["securitySchemes"] = {
        "k": {"type": "apiKey", "in": "header", "name": "X-Api-Key"}}
    s["security"] = [{"k": []}]
    assert audit_spec(s)["findings"] == []


def test_basic_auth_high():
    s = base_spec()
    s["components"]["securitySchemes"]["bearerAuth"] = {
        "type": "http", "scheme": "basic"}
    assert has(audit_spec(s), "Basic")


def test_bearer_without_format_low():
    s = base_spec()
    del s["components"]["securitySchemes"]["bearerAuth"]["bearerFormat"]
    assert has(audit_spec(s), "bearerFormat")


@pytest.mark.parametrize("flow", ["implicit", "password"])
def test_oauth_deprecated_flows(flow):
    s = base_spec()
    s["components"]["securitySchemes"] = {"o": {"type": "oauth2", "flows": {
        flow: {"authorizationUrl": "https://auth.example.com/a",
               "tokenUrl": "https://auth.example.com/t", "scopes": {}}}}}
    s["security"] = [{"o": []}]
    assert has(audit_spec(s), flow)


def test_oauth_http_token_url():
    s = base_spec()
    s["components"]["securitySchemes"] = {"o": {"type": "oauth2", "flows": {
        "authorizationCode": {
            "authorizationUrl": "https://auth.example.com/a",
            "tokenUrl": "http://auth.example.com/t",
            "scopes": {"read": "r"}}}}}
    s["security"] = [{"o": ["read"]}]
    assert has(audit_spec(s), "tokenUrl uses plain HTTP")


def test_oauth_no_scopes_low():
    s = base_spec()
    s["components"]["securitySchemes"] = {"o": {"type": "oauth2", "flows": {
        "clientCredentials": {"tokenUrl": "https://auth.example.com/t",
                              "scopes": {}}}}}
    s["security"] = [{"o": []}]
    assert has(audit_spec(s), "without scopes")


def test_oauth_operation_without_scopes():
    s = base_spec()
    s["components"]["securitySchemes"] = {"o": {"type": "oauth2", "flows": {
        "authorizationCode": {
            "authorizationUrl": "https://auth.example.com/a",
            "tokenUrl": "https://auth.example.com/t",
            "scopes": {"read": "r"}}}}}
    s["security"] = [{"o": []}]
    assert has(audit_spec(s), "operation without scopes")


def test_openid_http_url():
    s = base_spec()
    s["components"]["securitySchemes"] = {
        "oidc": {"type": "openIdConnect",
                 "openIdConnectUrl": "http://auth.example.com/.well-known"}}
    s["security"] = [{"oidc": []}]
    assert has(audit_spec(s), "OpenID Connect")


def test_unused_scheme_low():
    s = base_spec()
    s["components"]["securitySchemes"]["extra"] = {
        "type": "apiKey", "in": "header", "name": "X-Extra"}
    assert has(audit_spec(s), "never used")


def test_undefined_scheme_referenced():
    s = base_spec(); s["security"] = [{"ghost": []}]
    assert has(audit_spec(s), "Undefined security scheme")


def test_unknown_scheme_type():
    s = base_spec()
    s["components"]["securitySchemes"] = {"x": {"type": "magic"}}
    s["security"] = [{"x": []}]
    assert has(audit_spec(s), "Unknown security scheme")


# --- operation auth --------------------------------------------------------

def test_unsecured_get_medium():
    s = base_spec(); del s["security"]
    # scheme now unused too, but the auth finding must be medium
    r = audit_spec(s)
    f = [x for x in r["findings"] if "without authentication" in x["title"]][0]
    assert f["severity"] == "medium"


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_unsecured_mutating_high(method):
    s = base_spec(); del s["security"]
    s["paths"] = {"/things": {method: {
        "operationId": "x", "summary": "x",
        "responses": {"200": {"description": "OK"},
                      "400": {"description": "Bad"},
                      "429": {"description": "Slow down"}}}}}
    r = audit_spec(s)
    f = [x for x in r["findings"] if "Mutating" in x["title"]][0]
    assert f["severity"] == "high"


def test_admin_delete_unsecured_critical():
    s = base_spec(); del s["security"]
    s["paths"] = {"/admin/users": {"delete": {
        "operationId": "x", "summary": "x",
        "responses": {"200": {"description": "OK"},
                      "400": {"description": "Bad"},
                      "429": {"description": "Slow"}}}}}
    r = audit_spec(s)
    assert any(f["severity"] == "critical" and "Admin" in f["title"]
               for f in r["findings"])


def test_admin_get_unsecured_high():
    s = base_spec(); del s["security"]
    s["paths"] = {"/internal/metrics": {"get": {
        "operationId": "x", "summary": "x",
        "responses": {"200": {"description": "OK"},
                      "429": {"description": "Slow"}}}}}
    assert has(audit_spec(s), "Admin/internal")


def test_security_empty_list_disables_auth():
    s = base_spec(); op(s)["security"] = []
    r = audit_spec(s)
    assert has(r, "explicitly disabled")
    assert r["config"]["unsecured_count"] == 1


def test_optional_auth_flagged():
    s = base_spec(); op(s)["security"] = [{"bearerAuth": []}, {}]
    assert has(audit_spec(s), "optional")


def test_trace_flagged():
    s = base_spec()
    s["paths"]["/things/{id}"]["trace"] = {
        "operationId": "t", "summary": "t",
        "responses": {"200": {"description": "OK"},
                      "401": {"description": "x"}, "403": {"description": "x"},
                      "429": {"description": "x"}}}
    assert has(audit_spec(s), "TRACE")


def test_deprecated_operation():
    s = base_spec(); op(s)["deprecated"] = True
    assert has(audit_spec(s), "Deprecated")


def test_missing_operation_id_and_summary():
    s = base_spec(); del op(s)["operationId"]; del op(s)["summary"]
    r = audit_spec(s)
    assert has(r, "operationId") and has(r, "summary")


def test_webhook_without_security():
    s = base_spec(); del s["security"]
    s["webhooks"] = {"newThing": {"post": {
        "responses": {"200": {"description": "OK"}}}}}
    assert has(audit_spec(s), "Webhook without security")


# --- responses -------------------------------------------------------------

def test_missing_401():
    s = base_spec(); del op(s)["responses"]["401"]
    assert has(audit_spec(s), "missing a 401")


def test_missing_403():
    s = base_spec(); del op(s)["responses"]["403"]
    assert has(audit_spec(s), "missing a 403")


def test_missing_429_and_rate_headers():
    s = base_spec(); del op(s)["responses"]["429"]
    assert has(audit_spec(s), "429")


def test_rate_limit_header_satisfies_429_check():
    s = base_spec(); del op(s)["responses"]["429"]
    op(s)["responses"]["200"]["headers"] = {
        "X-RateLimit-Remaining": {"schema": {"type": "integer",
                                             "minimum": 0, "maximum": 1000}}}
    assert not has(audit_spec(s), "429")


def test_no_responses():
    s = base_spec(); op(s)["responses"] = {}
    assert has(audit_spec(s), "without responses")


def test_mutating_without_400():
    s = base_spec()
    s["paths"] = {"/things": {"post": {
        "operationId": "c", "summary": "c",
        "requestBody": {"required": True, "content": {
            "application/json": {"schema": {
                "type": "object", "additionalProperties": False,
                "required": ["name"],
                "properties": {"name": {"type": "string", "maxLength": 5}}}}}},
        "responses": {"201": {"description": "Created"},
                      "401": {"description": "x"}, "403": {"description": "x"},
                      "429": {"description": "x"}}}}}
    assert has(audit_spec(s), "400/422")


def test_html_response_flagged():
    s = base_spec()
    op(s)["responses"]["200"]["content"] = {
        "text/html": {"schema": {"type": "string", "maxLength": 100}}}
    assert has(audit_spec(s), "HTML response")


def test_xml_content_flagged():
    s = base_spec()
    op(s)["responses"]["200"]["content"] = {
        "application/xml": {"schema": {"type": "string", "maxLength": 100}}}
    assert has(audit_spec(s), "XML")


def test_verbose_error_schema():
    s = base_spec()
    props = op(s)["responses"]["200"]["content"]["application/json"][
        "schema"]["properties"]
    props["stackTrace"] = {"type": "string", "maxLength": 500}
    assert has(audit_spec(s), "Verbose")


@pytest.mark.parametrize("field", ["password", "token", "apiKey", "secret",
                                   "ssn", "creditCard"])
def test_sensitive_response_fields(field):
    s = base_spec()
    props = op(s)["responses"]["200"]["content"]["application/json"][
        "schema"]["properties"]
    props[field] = {"type": "string", "maxLength": 100}
    assert has(audit_spec(s), "Sensitive fields in response")


# --- examples / secrets ----------------------------------------------------

@pytest.mark.parametrize("value", [
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart",
    "AKIAIOSFODNN7EXAMPLE1",
    "Bearer abcdefghijklmnopqrstuvwxyz012345",
    "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    "-----BEGIN PRIVATE KEY-----",
])
def test_hardcoded_secret_examples(value):
    s = base_spec()
    props = op(s)["responses"]["200"]["content"]["application/json"][
        "schema"]["properties"]
    props["name"]["example"] = value
    r = audit_spec(s)
    assert has(r, "Hard-coded secret")


def test_real_looking_password_example():
    s = base_spec()
    s["paths"] = {"/login": {"post": {
        "operationId": "login", "summary": "login",
        "requestBody": {"required": True, "content": {
            "application/json": {"schema": {
                "type": "object", "additionalProperties": False,
                "required": ["password"],
                "properties": {"password": {
                    "type": "string", "format": "password", "minLength": 12,
                    "maxLength": 128, "example": "hunter2secret"}}}}}},
        "responses": {"200": {"description": "OK"},
                      "400": {"description": "x"}, "401": {"description": "x"},
                      "403": {"description": "x"}, "429": {"description": "x"}}}}}
    assert has(audit_spec(s), "looks real")


def test_placeholder_password_example_ok():
    s = base_spec()
    props = op(s)["responses"]["200"]["content"]["application/json"][
        "schema"]["properties"]
    props["name"]["example"] = "<your-name>"
    assert audit_spec(s)["findings"] == []


# --- input validation ------------------------------------------------------

def _post_spec(schema):
    s = base_spec()
    s["paths"] = {"/things": {"post": {
        "operationId": "c", "summary": "c",
        "requestBody": {"required": True, "content": {
            "application/json": {"schema": schema}}},
        "responses": {"201": {"description": "Created"},
                      "400": {"description": "x"}, "401": {"description": "x"},
                      "403": {"description": "x"}, "429": {"description": "x"}}}}}
    return s


def test_additional_properties_missing():
    s = _post_spec({"type": "object", "required": ["name"],
                    "properties": {"name": {"type": "string", "maxLength": 5}}})
    assert has(audit_spec(s), "additionalProperties")


def test_no_required_fields():
    s = _post_spec({"type": "object", "additionalProperties": False,
                    "properties": {"name": {"type": "string", "maxLength": 5}}})
    assert has(audit_spec(s), "without required")


def test_unbounded_string_array_number():
    s = _post_spec({"type": "object", "additionalProperties": False,
                    "required": ["a"],
                    "properties": {
                        "a": {"type": "string"},
                        "b": {"type": "array",
                              "items": {"type": "string", "maxLength": 3}},
                        "c": {"type": "integer"}}})
    r = audit_spec(s)
    assert has(r, "Unbounded string") and has(r, "Unbounded array") \
        and has(r, "Unbounded numeric")


def test_enum_string_not_unbounded():
    s = _post_spec({"type": "object", "additionalProperties": False,
                    "required": ["a"],
                    "properties": {"a": {"type": "string",
                                         "enum": ["x", "y"]}}})
    assert not has(audit_spec(s), "Unbounded string")


@pytest.mark.parametrize("field", ["isAdmin", "role", "permissions", "is_admin"])
def test_mass_assignment_fields(field):
    s = _post_spec({"type": "object", "additionalProperties": False,
                    "required": ["name"],
                    "properties": {"name": {"type": "string", "maxLength": 5},
                                   field: {"type": "boolean"}}})
    assert has(audit_spec(s), "Mass-assignment")


def test_weak_password_min_length():
    s = _post_spec({"type": "object", "additionalProperties": False,
                    "required": ["password"],
                    "properties": {"password": {
                        "type": "string", "format": "password",
                        "maxLength": 128}}})
    assert has(audit_spec(s), "minLength")


def test_sensitive_query_parameter():
    s = base_spec()
    op(s)["parameters"].append({"name": "api_key", "in": "query",
                                "schema": {"type": "string", "maxLength": 64}})
    assert has(audit_spec(s), "query parameter")


def test_parameter_without_schema():
    s = base_spec()
    op(s)["parameters"].append({"name": "q", "in": "query"})
    assert has(audit_spec(s), "without schema")


def test_limit_without_maximum():
    s = base_spec()
    op(s)["parameters"].append({"name": "limit", "in": "query",
                                "schema": {"type": "integer", "minimum": 1}})
    r = audit_spec(s)
    assert has(r, "Pagination limit without maximum")


def test_collection_without_pagination():
    s = base_spec()
    s["paths"] = {"/things": {"get": {
        "operationId": "list", "summary": "list",
        "responses": {"200": {"description": "OK", "content": {
            "application/json": {"schema": {
                "type": "array", "maxItems": 10,
                "items": {"type": "string", "maxLength": 5}}}}},
            "401": {"description": "x"}, "403": {"description": "x"},
            "429": {"description": "x"}}}}}
    assert has(audit_spec(s), "without pagination")


def test_request_body_not_required():
    s = _post_spec({"type": "object", "additionalProperties": False,
                    "required": ["name"],
                    "properties": {"name": {"type": "string", "maxLength": 5}}})
    s["paths"]["/things"]["post"]["requestBody"]["required"] = False
    assert has(audit_spec(s), "not marked required")


def test_component_schema_checked_once():
    s = base_spec()
    s["components"]["schemas"] = {"Widget": {
        "type": "object", "properties": {"name": {"type": "string"}}}}
    r = audit_spec(s)
    assert has(r, "additionalProperties") and has(r, "Unbounded string")
    assert r["config"]["schema_count"] == 1


def test_ref_schema_not_double_counted():
    s = base_spec()
    op(s)["responses"]["200"]["content"]["application/json"]["schema"] = {
        "$ref": "#/components/schemas/Widget"}
    s["components"]["schemas"] = {"Widget": {
        "type": "object", "additionalProperties": False, "required": ["name"],
        "properties": {"name": {"type": "string", "maxLength": 5}}}}
    assert audit_spec(s)["findings"] == []


# --- uploads / CORS --------------------------------------------------------

def test_multipart_upload_unrestricted():
    s = base_spec()
    s["paths"] = {"/upload": {"post": {
        "operationId": "up", "summary": "up",
        "requestBody": {"required": True, "content": {
            "multipart/form-data": {"schema": {
                "type": "object", "additionalProperties": False,
                "required": ["file"],
                "properties": {"file": {"type": "string",
                                        "format": "binary"}}}}}},
        "responses": {"200": {"description": "OK"},
                      "400": {"description": "x"}, "401": {"description": "x"},
                      "403": {"description": "x"}, "429": {"description": "x"}}}}}
    assert has(audit_spec(s), "File upload")


def test_wildcard_upload_content_type():
    s = _post_spec({"type": "string", "format": "binary", "maxLength": 1000})
    body = s["paths"]["/things"]["post"]["requestBody"]
    body["content"] = {"*/*": body["content"]["application/json"]}
    assert has(audit_spec(s), "Unrestricted upload")


def test_cors_wildcard_hint():
    s = base_spec()
    s["info"]["description"] = "CORS: Access-Control-Allow-Origin: *"
    assert has(audit_spec(s), "CORS wildcard")


def test_cors_specific_origin_ok():
    s = base_spec()
    s["info"]["description"] = "CORS allows https://app.example.com only."
    assert not has(audit_spec(s), "CORS")


# --- report / db / app / cli ----------------------------------------------

def test_markdown_report():
    md = to_markdown(run_demo("mixed"))
    assert "61/100" in md and "BY: KADIM Mohamed" in md
    assert "DELETE" in md and "## Findings" in md


def test_markdown_good_no_findings():
    assert "No findings" in to_markdown(run_demo("good"))


def test_db_roundtrip(tmp_path):
    path = str(tmp_path / "t.db")
    with dbmod.init_db(path) as c:
        aid = dbmod.save_audit(c, run_demo("mixed"))
        rows = dbmod.list_audits(c)
        got = dbmod.get_audit(c, aid)
    assert rows[0]["score"] == 61
    assert got["grade"] == "D" and got["findings"]
    assert got["counts"]


def test_db_missing_audit(tmp_path):
    with dbmod.init_db(str(tmp_path / "t.db")) as c:
        assert dbmod.get_audit(c, 999) is None


def test_flask_app_flow(tmp_path):
    from app import create_app
    client = create_app(str(tmp_path / "t.db")).test_client()
    home = client.get("/")
    assert home.status_code == 200
    assert b"OpenAPI Spec Security Auditor" in home.data
    assert b"KADIM Mohamed" in home.data
    resp = client.post("/audit", data={"demo": "good"})
    assert resp.status_code == 302
    page = client.get(resp.headers["Location"])
    assert b"100/100" in page.data and b"KADIM Mohamed" in page.data
    md = client.get(resp.headers["Location"] + ".md")
    assert md.status_code == 200 and b"BY: KADIM Mohamed" in md.data


def test_flask_custom_input_and_404(tmp_path):
    from app import create_app
    client = create_app(str(tmp_path / "t.db")).test_client()
    resp = client.post("/audit", data={"name": "Mine",
                                       "input": json.dumps(base_spec())})
    assert resp.status_code == 302
    assert client.get("/audit/9999").status_code == 404
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404


def test_cli_demo_and_list_demos(capsys):
    import cli
    assert cli.main(["--list-demos"]) == 0
    assert "good" in capsys.readouterr().out
    assert cli.main(["--demo", "good", "--no-save"]) == 0
    assert "100/100" in capsys.readouterr().out


def test_cli_file_and_out(tmp_path, capsys):
    import cli
    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(json.dumps(base_spec()))
    out = tmp_path / "report.md"
    assert cli.main(["--file", str(spec_file), "--out", str(out),
                     "--no-save"]) == 0
    assert "BY: KADIM Mohamed" in out.read_text()


def test_cli_no_args_returns_2(capsys):
    import cli
    assert cli.main([]) == 2


def test_signature_and_license_present():
    root = os.path.join(os.path.dirname(__file__), "..")
    assert os.path.getsize(os.path.join(root, "static", "signature.svg")) > 0
    assert "KADIM Mohamed" in open(os.path.join(root, "LICENSE")).read()
    assert "3131" in open(os.path.join(root, "app.py")).read()


def test_deepcopy_mutation_isolation():
    s = base_spec()
    s2 = copy.deepcopy(s)
    s2["servers"] = [{"url": "http://x.example.com"}]
    assert audit_spec(s)["score"] == 100
    assert audit_spec(s2)["score"] < 100
