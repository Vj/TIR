"""Backend API Security Assessment Engine (Section 11): OpenAPI/Swagger, JWT, GraphQL, CORS, BOLA/BFLA."""
import base64
import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

from core.models import AnalysisType, AutomationLevel, CheckStatus, Confidence, Finding, Severity
from core.security import redact_sensitive_text


class APISecurityEngine:
    """Assess OpenAPI specs, JWTs, GraphQL endpoints, and authorized multi-account BOLA/BFLA."""

    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    @staticmethod
    def load_openapi_spec(spec_path: str) -> Dict[str, Any]:
        """Load an OpenAPI 3.x or Swagger 2.0 specification (JSON or YAML)."""
        path = Path(spec_path).resolve()
        raw = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            spec = json.loads(raw)
        else:
            spec = yaml.safe_load(raw)
        if not isinstance(spec, dict) or ("paths" not in spec and "openapi" not in spec and "swagger" not in spec):
            raise ValueError("File is not a valid OpenAPI/Swagger specification")
        return spec

    def audit_openapi_spec(self, spec_path: str) -> List[Finding]:
        """Audit an OpenAPI/Swagger specification for auth gaps, cleartext servers, debug routes, and query tokens."""
        spec = self.load_openapi_spec(spec_path)
        findings: List[Finding] = []
        servers = [s.get("url", "") for s in spec.get("servers", []) if isinstance(s, dict)]
        if spec.get("host") and "http" in (spec.get("schemes") or []):
            servers.append(f"http://{spec['host']}")

        cleartext_servers = [u for u in servers if u.lower().startswith("http://")]
        if cleartext_servers:
            findings.append(Finding(
                check_id="API-SPEC-01",
                title="OpenAPI Specification Declares Cleartext HTTP Server",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                analysis_type=AnalysisType.STATIC,
                source_file=str(Path(spec_path).name),
                cwe_id="CWE-319",
                description="API specification lists an unencrypted HTTP base URL.",
                evidence="\n".join(cleartext_servers),
                remediation="Enforce HTTPS-only server endpoints in API specifications and gateways.",
            ))

        global_sec = bool(spec.get("security"))
        paths = spec.get("paths") or {}
        unauth_ops: List[str] = []
        debug_routes: List[str] = []
        query_auth_params: List[str] = []

        # Check securitySchemes for apiKey in query and OAuth2 flow weaknesses
        sec_defs = (spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {}
        oauth_issues: List[str] = []
        for scheme_name, scheme_cfg in sec_defs.items():
            if not isinstance(scheme_cfg, dict):
                continue
            if scheme_cfg.get("type") == "apiKey" and scheme_cfg.get("in") == "query":
                query_auth_params.append(f"{scheme_name} (param={scheme_cfg.get('name')})")
            if scheme_cfg.get("type") == "oauth2":
                flows = scheme_cfg.get("flows") or {}
                if "implicit" in flows or scheme_cfg.get("flow") == "implicit":
                    oauth_issues.append(f"{scheme_name}: deprecated OAuth2 implicit flow")
                for flow_name, flow_cfg in flows.items():
                    if isinstance(flow_cfg, dict):
                        for url_key in ("authorizationUrl", "tokenUrl"):
                            u = str(flow_cfg.get(url_key, ""))
                            if u.lower().startswith("http://"):
                                oauth_issues.append(f"{scheme_name}.{flow_name}: cleartext {url_key} ({u})")

        mass_assign_routes: List[str] = []
        upload_routes: List[str] = []
        sensitive_fields = {"role", "roles", "isadmin", "is_admin", "admin", "balance", "credit", "status", "verified"}

        for route, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            if any(k in route.lower() for k in ("/debug", "/internal", "/swagger", "/api-docs", "/graphql", "/test")):
                debug_routes.append(route)
            for method, op in methods.items():
                if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head"):
                    continue
                if isinstance(op, dict):
                    op_sec = op.get("security")
                    if op_sec == [] or (op_sec is None and not global_sec):
                        unauth_ops.append(f"{method.upper()} {route}")
                    req_body = (op.get("requestBody") or {}).get("content") or {}
                    if "multipart/form-data" in req_body:
                        upload_routes.append(f"{method.upper()} {route}")
                    for media_cfg in req_body.values():
                        schema = (media_cfg or {}).get("schema") or {}
                        props = schema.get("properties") or {}
                        flagged_props = [
                            p for p, pcfg in props.items()
                            if p.lower() in sensitive_fields and not (isinstance(pcfg, dict) and pcfg.get("readOnly") is True)
                        ]
                        if flagged_props:
                            mass_assign_routes.append(f"{method.upper()} {route}: {', '.join(flagged_props)}")

        if query_auth_params:
            findings.append(Finding(
                check_id="AND-API-01",
                title="OpenAPI Declares API Key Authentication in Query String",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                source_file=str(Path(spec_path).name),
                cwe_id="CWE-598",
                description="Passing API credentials in query strings leaks tokens in proxy, server, and browser logs.",
                evidence="\n".join(query_auth_params),
                remediation="Transmit tokens via Authorization headers rather than URL query parameters.",
            ))

        if unauth_ops:
            findings.append(Finding(
                check_id="API-AUTH-01",
                title=f"OpenAPI Operations Without Declared Security ({len(unauth_ops)})",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.MEDIUM,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                source_file=str(Path(spec_path).name),
                description="Operations lack explicit OpenAPI security requirements; verify whether public access is intended.",
                evidence="\n".join(unauth_ops[:20]),
                remediation="Apply explicit authentication/authorization schemes to all non-public operations.",
            ))

        if debug_routes:
            findings.append(Finding(
                check_id="AND-API-05",
                title="Debug, Docs, or GraphQL Routes Listed in API Spec",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.LOW,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                source_file=str(Path(spec_path).name),
                description="Sensitive administrative, documentation, or GraphQL routes were found in the API specification.",
                evidence="\n".join(debug_routes[:20]),
                remediation="Disable Swagger/API docs and introspection in production environments.",
            ))

        if oauth_issues:
            findings.append(Finding(
                check_id="API-OAUTH-01",
                title="OAuth2 Configuration Weaknesses in API Specification",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                source_file=str(Path(spec_path).name),
                cwe_id="CWE-345",
                description="OAuth2 specification relies on deprecated implicit flow or cleartext authorization/token endpoints.",
                evidence="\n".join(oauth_issues),
                remediation="Use Authorization Code Flow with PKCE over HTTPS.",
            ))

        if mass_assign_routes:
            findings.append(Finding(
                check_id="API-MASS-01",
                title="Potential Mass Assignment Fields in Request Schemas",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.MEDIUM,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                source_file=str(Path(spec_path).name),
                cwe_id="CWE-915",
                description="Privileged or state-sensitive fields appear writable in API request schemas.",
                evidence="\n".join(mass_assign_routes[:20]),
                remediation="Use strict DTO allow-lists server-side and mark privileged fields readOnly in OpenAPI.",
            ))

        if upload_routes:
            findings.append(Finding(
                check_id="API-UPLOAD-01",
                title="File Upload Endpoints Identified for Validation",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.LOW,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                source_file=str(Path(spec_path).name),
                cwe_id="CWE-434",
                description="Multipart file upload endpoints require verification of MIME, magic bytes, file size caps, and isolated storage.",
                evidence="\n".join(upload_routes[:20]),
                remediation="Validate uploaded file signatures, size limits, and store files outside webroots with randomized names.",
            ))

        return findings

    @staticmethod
    def _b64url_decode(segment: str) -> bytes:
        padded = segment + "=" * (-len(segment) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii"))

    def analyze_jwt(self, token: str) -> List[Finding]:
        """Inspect JWT header and claims offline for structural weaknesses without persisting raw token."""
        findings: List[Finding] = []
        parts = token.strip().split(".")
        if len(parts) != 3:
            return [Finding(
                check_id="API-JWT-01",
                title="Malformed JWT Supplied for Inspection",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.INFO,
                status=CheckStatus.NEEDS_REVIEW,
                description="Provided string is not a 3-part JWS JWT.",
                evidence="Token parts count != 3",
            )]

        try:
            header = json.loads(self._b64url_decode(parts[0]).decode("utf-8"))
            claims = json.loads(self._b64url_decode(parts[1]).decode("utf-8"))
        except Exception as exc:
            return [Finding(
                check_id="API-JWT-01",
                title="JWT Decoding Failed",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.INFO,
                status=CheckStatus.NEEDS_REVIEW,
                description="Could not decode JWT header/payload.",
                evidence=str(exc),
            )]

        alg = str(header.get("alg", "")).lower()
        issues: List[str] = []
        sev = Severity.MEDIUM
        if alg in ("none", ""):
            issues.append(f"Unsafe JWT algorithm '{header.get('alg')}'")
            sev = Severity.CRITICAL
        if "exp" not in claims:
            issues.append("Missing 'exp' (expiration) claim")
        if "aud" not in claims:
            issues.append("Missing 'aud' (audience) claim")
        if not parts[2]:
            issues.append("Empty JWT signature segment")
            sev = Severity.CRITICAL

        sensitive_claims = [k for k in claims if any(s in k.lower() for s in ("password", "secret", "ssn", "pin", "otp"))]
        if sensitive_claims:
            issues.append(f"Sensitive claims present in base64 payload: {', '.join(sensitive_claims)}")

        if issues:
            findings.append(Finding(
                check_id="API-JWT-01",
                title="JWT Security Configuration Weaknesses",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=sev,
                status=CheckStatus.FAIL if sev == Severity.CRITICAL else CheckStatus.NEEDS_REVIEW,
                cwe_id="CWE-347",
                description="JWT token inspection identified algorithm or claim hygiene weaknesses.",
                evidence=f"Header alg={header.get('alg')}\nIssues:\n" + "\n".join(f"- {i}" for i in issues),
                remediation="Enforce explicit asymmetric/strong HMAC verification, reject alg=none, require short exp/aud claims, and exclude secrets from JWT payloads.",
            ))
        else:
            findings.append(Finding(
                check_id="API-JWT-01",
                title="JWT Header & Claim Baseline Checks Passed",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                description="Inspected JWT includes signature, non-none algorithm, exp, and aud claims.",
                evidence=f"alg={header.get('alg')}, claims={sorted(claims.keys())}",
            ))
        return findings

    def _http_request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        req = urllib.request.Request(url=url, data=body, method=method.upper())
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read(65536).decode("utf-8", errors="replace")
                return {
                    "status": resp.status,
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "body": raw,
                }
        except urllib.error.HTTPError as err:
            try:
                raw = err.read(65536).decode("utf-8", errors="replace") if err.fp else ""
                hdrs = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
                code = err.code
            finally:
                err.close()
            return {
                "status": code,
                "headers": hdrs,
                "body": raw,
            }
        except Exception as exc:
            return {"status": 0, "headers": {}, "body": "", "error": str(exc)}

    def audit_authorized_endpoints(self, config: Dict[str, Any]) -> List[Finding]:
        """Run controlled, authorized API security tests against explicit test accounts & endpoints."""
        findings: List[Finding] = []
        base_url = str(config.get("base_url", "")).rstrip("/")
        if not base_url:
            raise ValueError("API test config must define 'base_url'")

        accounts = config.get("test_accounts") or {}
        acct_a_headers = dict((accounts.get("account_a") or {}).get("headers") or {})
        acct_b_headers = dict((accounts.get("account_b") or {}).get("headers") or {})

        # 1. BOLA / IDOR differential checks (authorized test object owned by A queried by B)
        for check in config.get("bola_checks", []) or []:
            path = str(check.get("path", ""))
            method = str(check.get("method", "GET"))
            url = f"{base_url}/{path.lstrip('/')}"
            resp_a = self._http_request(url, method=method, headers=acct_a_headers)
            resp_b = self._http_request(url, method=method, headers=acct_b_headers)
            resp_anon = self._http_request(url, method=method, headers={})

            if resp_anon["status"] in (200, 201):
                findings.append(Finding(
                    check_id="API-AUTH-01",
                    title=f"Unauthenticated Access to Protected Test Resource: {path}",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=url,
                    cwe_id="CWE-306",
                    description="Endpoint returned HTTP 2xx without authentication credentials.",
                    evidence=redact_sensitive_text(f"URL: {url}\nUnauthenticated HTTP Status: {resp_anon['status']}"),
                    remediation="Enforce authentication middleware on the endpoint.",
                ))
            elif acct_b_headers and resp_a["status"] in (200, 201) and resp_b["status"] in (200, 201):
                findings.append(Finding(
                    check_id="API-BOLA-01",
                    title=f"Potential Broken Object Level Authorization (BOLA/IDOR): {path}",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=url,
                    cwe_id="CWE-639",
                    description="Test account B successfully retrieved test account A's object identifier.",
                    evidence=redact_sensitive_text(
                        f"URL: {url}\nAccount A status={resp_a['status']} | Account B status={resp_b['status']}\n"
                        f"Account B response snippet: {resp_b['body'][:240]}"
                    ),
                    remediation="Verify object ownership against the authenticated caller principal on every request.",
                ))
            else:
                findings.append(Finding(
                    check_id="API-BOLA-01",
                    title=f"BOLA Object Ownership Enforced: {path}",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=url,
                    description="Cross-account test request was denied.",
                    evidence=f"Account A status={resp_a['status']} | Account B status={resp_b['status']} | Anon status={resp_anon['status']}",
                ))

        # 2. BFLA differential checks (privileged endpoint accessed by low-privilege account_b)
        for check in config.get("bfla_checks", []) or []:
            path = str(check.get("path", ""))
            method = str(check.get("method", "GET"))
            url = f"{base_url}/{path.lstrip('/')}"
            resp_b = self._http_request(url, method=method, headers=acct_b_headers)
            if resp_b["status"] in (200, 201, 204):
                findings.append(Finding(
                    check_id="API-BFLA-01",
                    title=f"Broken Function Level Authorization (BFLA): {method} {path}",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=url,
                    cwe_id="CWE-285",
                    description="Low-privilege test account accessed a privileged API function.",
                    evidence=f"URL: {url}\nAccount B status={resp_b['status']}",
                    remediation="Enforce role and function-level authorization checks server-side.",
                ))

        # 3. CORS & Error Disclosure & Security Header checks
        for ep in config.get("endpoints", []) or []:
            url = f"{base_url}/{str(ep).lstrip('/')}"
            resp = self._http_request(
                url,
                method="GET",
                headers={**acct_a_headers, "Origin": "https://untrusted.example"},
            )
            acao = resp["headers"].get("access-control-allow-origin", "")
            acac = resp["headers"].get("access-control-allow-credentials", "").lower()
            if acao == "https://untrusted.example" or (acao == "*" and acac == "true"):
                findings.append(Finding(
                    check_id="API-CORS-01",
                    title=f"Permissive CORS Policy on {ep}",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.HIGH if acac == "true" else Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=url,
                    cwe_id="CWE-942",
                    description="Endpoint reflects arbitrary Origin or combines wildcard Access-Control-Allow-Origin with credentials.",
                    evidence=f"ACAO={acao!r}, ACAC={acac!r}",
                    remediation="Restrict Access-Control-Allow-Origin to an explicit allow-list of trusted origins.",
                ))

            body_lower = resp["body"].lower()
            if any(marker in body_lower for marker in ("traceback (most recent", "sqlstate", "at java.lang.", "exception in thread")):
                findings.append(Finding(
                    check_id="API-ERROR-01",
                    title=f"Verbose Server Error / Stack Trace Disclosure on {ep}",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=url,
                    cwe_id="CWE-209",
                    description="API response contains verbose stack trace or database error signatures.",
                    evidence=redact_sensitive_text(resp["body"][:300]),
                    remediation="Return generic error codes to clients and log full diagnostics server-side.",
                ))

        # 4. GraphQL Introspection check if explicitly configured
        graphql_path = config.get("graphql_endpoint")
        if graphql_path:
            gql_url = f"{base_url}/{str(graphql_path).lstrip('/')}"
            payload = json.dumps({"query": "{ __schema { types { name } } }"}).encode("utf-8")
            gql_resp = self._http_request(
                gql_url,
                method="POST",
                headers={**acct_a_headers, "Content-Type": "application/json"},
                body=payload,
            )
            if gql_resp["status"] == 200 and "__schema" in gql_resp["body"]:
                findings.append(Finding(
                    check_id="API-GRAPHQL-01",
                    title="GraphQL Introspection Enabled on Endpoint",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=gql_url,
                    cwe_id="CWE-200",
                    description="GraphQL endpoint returned full __schema introspection metadata.",
                    evidence=f"Endpoint: {gql_url}\nHTTP {gql_resp['status']} returned __schema",
                    remediation="Disable GraphQL introspection in production environments.",
                ))

        # 5. Optional bounded rate-limit check
        rate_ep = config.get("rate_limit_endpoint")
        if rate_ep:
            rate_url = f"{base_url}/{str(rate_ep).lstrip('/')}"
            statuses = [self._http_request(rate_url, method="GET", headers=acct_a_headers)["status"] for _ in range(6)]
            if 429 not in statuses:
                findings.append(Finding(
                    check_id="API-RATE-01",
                    title=f"No HTTP 429 Rate Limiting Observed in 6-Request Burst: {rate_ep}",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.LOW,
                    status=CheckStatus.NEEDS_REVIEW,
                    analysis_type=AnalysisType.DYNAMIC,
                    automation_level=AutomationLevel.ASSISTED,
                    affected_component=rate_url,
                    description="Bounded 6-request burst did not trigger HTTP 429; confirm rate limiting thresholds with backend owners.",
                    evidence=f"Observed status codes: {statuses}",
                    remediation="Enforce per-user and per-IP rate limiting on authentication and sensitive API routes.",
                ))
            time.sleep(0.01)

        return findings
