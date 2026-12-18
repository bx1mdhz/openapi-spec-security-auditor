"""Built-in demo OpenAPI specs (fictional example APIs only)."""
import json

from checker import audit_text

_ERROR = {"type": "object", "additionalProperties": False,
          "required": ["code", "message"],
          "properties": {"code": {"type": "string", "maxLength": 64},
                         "message": {"type": "string", "maxLength": 256}}}
_RATE_HEADERS = {
    "RateLimit-Limit": {"schema": {"type": "integer", "minimum": 0, "maximum": 100000}},
    "Retry-After": {"schema": {"type": "integer", "minimum": 0, "maximum": 3600}}}


def _errors(*codes):
    out = {}
    for code in codes:
        resp = {"description": {400: "Bad request", 401: "Unauthenticated",
                                403: "Forbidden", 404: "Not found",
                                429: "Too many requests"}[code],
                "content": {"application/json": {"schema": _ERROR}}}
        if code == 429:
            resp["headers"] = _RATE_HEADERS
        out[str(code)] = resp
    return out


_USER = {"type": "object", "additionalProperties": False,
         "required": ["id", "name", "email"],
         "properties": {
             "id": {"type": "integer", "minimum": 1, "maximum": 999999999},
             "name": {"type": "string", "maxLength": 100},
             "email": {"type": "string", "format": "email", "maxLength": 254}}}

GOOD_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "Example Users API", "version": "1.0.0"},
    "servers": [{"url": "https://api.example.com/v1"}],
    "security": [{"bearerAuth": []}],
    "components": {"securitySchemes": {
        "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
        "oauth": {"type": "oauth2", "flows": {"authorizationCode": {
            "authorizationUrl": "https://auth.example.com/authorize",
            "tokenUrl": "https://auth.example.com/token",
            "scopes": {"read:users": "Read users", "admin:users": "Admin users"}}}}}},
    "paths": {
        "/users": {
            "get": {"operationId": "listUsers", "summary": "List users",
                    "parameters": [{"name": "limit", "in": "query",
                                    "schema": {"type": "integer", "minimum": 1,
                                               "maximum": 100, "default": 20}}],
                    "responses": {"200": {"description": "OK", "content": {
                        "application/json": {"schema": {
                            "type": "array", "maxItems": 100, "items": _USER}}}},
                        **_errors(401, 403, 429)}},
            "post": {"operationId": "createUser", "summary": "Create a user",
                     "requestBody": {"required": True, "content": {
                         "application/json": {"schema": {
                             "type": "object", "additionalProperties": False,
                             "required": ["name", "email", "password"],
                             "properties": {
                                 "name": {"type": "string", "maxLength": 100},
                                 "email": {"type": "string", "format": "email",
                                           "maxLength": 254},
                                 "password": {"type": "string", "format": "password",
                                              "minLength": 12, "maxLength": 128,
                                              "example": "<password>"}}}}}},
                     "responses": {"201": {"description": "Created", "content": {
                         "application/json": {"schema": _USER}}},
                         **_errors(400, 401, 403, 429)}}},
        "/users/{id}": {
            "get": {"operationId": "getUser", "summary": "Get one user",
                    "parameters": [{"name": "id", "in": "path", "required": True,
                                    "schema": {"type": "integer", "minimum": 1,
                                               "maximum": 999999999}}],
                    "responses": {"200": {"description": "OK", "content": {
                        "application/json": {"schema": _USER}}},
                        **_errors(401, 403, 404, 429)}}},
        "/admin/users/{id}": {
            "delete": {"operationId": "adminDeleteUser",
                       "summary": "Admin: delete a user",
                       "security": [{"oauth": ["admin:users"]}],
                       "parameters": [{"name": "id", "in": "path", "required": True,
                                       "schema": {"type": "integer", "minimum": 1,
                                                  "maximum": 999999999}}],
                       "responses": {"204": {"description": "Deleted"},
                                     **_errors(400, 401, 403, 404, 429)}}}}}

MIXED_SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Mixed Shop API", "version": "0.9.0"},
    "servers": [{"url": "https://shop.example.com"},
                {"url": "http://staging.shop.example.com"}],
    "components": {"securitySchemes": {
        "apiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-Api-Key"}}},
    "paths": {
        "/products": {
            "get": {"operationId": "listProducts", "summary": "List products",
                    "parameters": [{"name": "limit", "in": "query",
                                    "schema": {"type": "integer", "minimum": 1,
                                               "maximum": 100}}],
                    "responses": {"200": {"description": "OK", "content": {
                        "application/json": {"schema": {
                            "type": "array", "maxItems": 100, "items": {
                                "type": "object", "additionalProperties": False,
                                "required": ["name", "price"],
                                "properties": {
                                    "name": {"type": "string", "maxLength": 100},
                                    "price": {"type": "number", "minimum": 0,
                                              "maximum": 1000000}}}}}}}}}},
        "/orders": {
            "post": {"operationId": "createOrder", "summary": "Create an order",
                     "security": [{"apiKeyAuth": []}],
                     "requestBody": {"required": True, "content": {
                         "application/json": {"schema": {
                             "type": "object", "additionalProperties": False,
                             "required": ["item", "quantity"],
                             "properties": {
                                 "item": {"type": "string"},
                                 "quantity": {"type": "integer", "minimum": 1,
                                              "maximum": 1000}}}}}},
                     "responses": {"201": {"description": "Created"},
                                   **_errors(400, 401, 403, 429)}}},
        "/orders/{id}": {
            "delete": {"operationId": "deleteOrder", "summary": "Delete an order",
                       "parameters": [{"name": "id", "in": "path", "required": True,
                                       "schema": {"type": "integer", "minimum": 1,
                                                  "maximum": 999999999}}],
                       "responses": {"204": {"description": "Deleted"}}}}}}

BAD_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Bad Legacy API", "version": "0.1"},
    "servers": [{"url": "http://api.bad.example.com"}],
    "externalDocs": {"url": "http://docs.bad.example.com",
                     "description": "CORS: Access-Control-Allow-Origin: * for any origin"},
    "components": {"securitySchemes": {
        "basicAuth": {"type": "http", "scheme": "basic"},
        "keyInQuery": {"type": "apiKey", "in": "query", "name": "api_key"},
        "oldOauth": {"type": "oauth2", "flows": {
            "implicit": {"authorizationUrl": "http://auth.bad.example.com/authorize",
                         "scopes": {}},
            "password": {"tokenUrl": "http://auth.bad.example.com/token",
                         "scopes": {}}}}}},
    "paths": {
        "/admin/users": {
            "delete": {"responses": {"200": {"description": "Deleted everything"}}},
            "post": {"requestBody": {"content": {"application/json": {"schema": {
                "type": "object",
                "properties": {"name": {"type": "string"},
                               "isAdmin": {"type": "boolean"},
                               "role": {"type": "string"}}}}}},
                "responses": {"200": {"description": "OK", "content": {
                    "application/json": {"schema": {
                        "type": "object",
                        "properties": {
                            "password": {"type": "string"},
                            "token": {"type": "string",
                                      "example": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"},
                            "stackTrace": {"type": "string"}}}}}}}}},
        "/upload": {
            "post": {"parameters": [{"name": "api_key", "in": "query",
                                     "schema": {"type": "string"}}],
                     "requestBody": {"content": {
                         "multipart/form-data": {"schema": {
                             "type": "object",
                             "properties": {"file": {"type": "string",
                                                     "format": "binary"}}}}}},
                     "responses": {"200": {"description": "Uploaded"}}}},
        "/debug": {
            "trace": {"responses": {"200": {"description": "trace"}}},
            "get": {"security": [],
                    "responses": {"200": {"description": "OK", "content": {
                        "text/html": {"schema": {"type": "string"}}}}}}}}}

GOOD = json.dumps(GOOD_SPEC, indent=2)
MIXED = json.dumps(MIXED_SPEC, indent=2)
BAD = json.dumps(BAD_SPEC, indent=2)

DEMO_FILES = {"good": GOOD, "mixed": MIXED, "bad": BAD}
DEMO_NAMES = {"good": "Demo: good API spec", "mixed": "Demo: mixed API spec",
              "bad": "Demo: bad API spec"}


def run_demo(key):
    if key not in DEMO_FILES:
        return None
    result = audit_text(DEMO_FILES[key], DEMO_NAMES[key])
    result["demo_key"] = key
    return result
