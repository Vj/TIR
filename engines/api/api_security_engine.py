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

            # 1b. Optional HTTP Method Tampering check (e.g., POST -> GET)
            for alt_method in (check.get("alternate_methods") or ([] if method.upper() != "POST" else ["GET"])):
                alt_resp = self._http_request(url, method=str(alt_method), headers=acct_b_headers or acct_a_headers)
                if alt_resp["status"] in (200, 201) and alt_resp["body"]:
                    findings.append(Finding(
                        check_id="API-METHOD-01",
                        title=f"HTTP Method Tampering Bypass ({method.upper()} -> {str(alt_method).upper()}): {path}",
                        category="Backend API and Server-side Testing",
                        tab_index=11,
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        analysis_type=AnalysisType.DYNAMIC,
                        affected_component=url,
                        cwe_id="CWE-650",
                        description=f"Changing HTTP method from {method.upper()} to {str(alt_method).upper()} returned HTTP {alt_resp['status']} with object payload.",
                        evidence=redact_sensitive_text(f"URL: {url}\nAlternate Method: {alt_method}\nStatus: {alt_resp['status']}\nBody: {alt_resp['body'][:200]}"),
                        remediation="Enforce strict per-method routing and apply identical authorization checks across all allowed HTTP verbs.",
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

        # 3. CORS (Origin + Methods + Headers), Cookies, Server Fingerprinting & Error Disclosure checks
        seen_server_fp = set()
        for ep in config.get("endpoints", []) or []:
            url = f"{base_url}/{str(ep).lstrip('/')}"
            resp = self._http_request(
                url,
                method="GET",
                headers={**acct_a_headers, "Origin": "https://untrusted.example"},
            )
            acao = resp["headers"].get("access-control-allow-origin", "")
            acac = resp["headers"].get("access-control-allow-credentials", "").lower()
            acam = resp["headers"].get("access-control-allow-methods", "")
            acah = resp["headers"].get("access-control-allow-headers", "")
            risky_cors_methods = [m for m in ("DELETE", "PUT", "PATCH") if m in acam.upper()]
            risky_cors_headers = [h for h in ("authorization", "token", "kiosk-token", "store-code", "member-id", "x-api-key") if h in acah.lower()]
            if acao == "https://untrusted.example" or (acao == "*" and acac == "true"):
                findings.append(Finding(
                    check_id="API-CORS-01",
                    title=f"Permissive CORS Policy on {ep}",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.HIGH if acac == "true" or risky_cors_headers else Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=url,
                    cwe_id="CWE-942",
                    description="Endpoint reflects arbitrary Origin or combines wildcard Access-Control-Allow-Origin with credentials/sensitive headers.",
                    evidence=f"ACAO={acao!r}, ACAC={acac!r}, ACAM={acam!r}, ACAH={acah!r}, RiskyMethods={risky_cors_methods}, RiskyHeaders={risky_cors_headers}",
                    remediation="Restrict Access-Control-Allow-Origin to an explicit allow-list and limit allowed methods/headers.",
                ))

            set_cookie = resp["headers"].get("set-cookie", "")
            if set_cookie:
                missing_flags = [
                    flag for flag in ("httponly", "secure", "samesite")
                    if flag not in set_cookie.lower()
                ]
                if missing_flags:
                    findings.append(Finding(
                        check_id="API-COOKIE-01",
                        title=f"Session Cookie Missing Security Attributes on {ep}",
                        category="Backend API and Server-side Testing",
                        tab_index=4,
                        severity=Severity.MEDIUM,
                        status=CheckStatus.FAIL,
                        analysis_type=AnalysisType.DYNAMIC,
                        affected_component=url,
                        cwe_id="CWE-614",
                        description="Set-Cookie header omits recommended HttpOnly, Secure, or SameSite attributes.",
                        evidence=f"Missing flags: {', '.join(missing_flags)}",
                        remediation="Set HttpOnly, Secure, and SameSite=Strict/Lax on all session cookies.",
                    ))

            for hdr_name in ("server", "x-powered-by"):
                hdr_val = resp["headers"].get(hdr_name, "")
                if hdr_val and any(ch.isdigit() for ch in hdr_val) and (hdr_name, hdr_val) not in seen_server_fp:
                    seen_server_fp.add((hdr_name, hdr_val))
                    findings.append(Finding(
                        check_id="API-FINGERPRINT-01",
                        title=f"Server / Framework Version Disclosed ({hdr_name}: {hdr_val})",
                        category="Backend API and Server-side Testing",
                        tab_index=11,
                        severity=Severity.LOW,
                        status=CheckStatus.NEEDS_REVIEW,
                        analysis_type=AnalysisType.DYNAMIC,
                        automation_level=AutomationLevel.ASSISTED,
                        affected_component=url,
                        cwe_id="CWE-200",
                        description="Response header exposes backend framework or server version string; verify patch level against known CVEs.",
                        evidence=f"{hdr_name}: {hdr_val}",
                        remediation="Suppress detailed version banners and keep server frameworks updated to patched versions.",
                    ))

            body_lower = resp["body"].lower()
            if any(marker in body_lower for marker in ("traceback (most recent", "sqlstate", "at java.lang.", "exception in thread", "using the urlconf defined in", "debug = true")):
                findings.append(Finding(
                    check_id="API-ERROR-01",
                    title=f"Verbose Server Error / Debug Mode Disclosure on {ep}",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.HIGH if "using the urlconf" in body_lower or "debug = true" in body_lower else Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=url,
                    cwe_id="CWE-209",
                    description="API response contains verbose stack trace, Django DEBUG route dump, or database error signatures.",
                    evidence=redact_sensitive_text(resp["body"][:300]),
                    remediation="Disable DEBUG mode in production, return generic error responses, and log diagnostics server-side.",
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

        # 6. Debug Mode 404 route-leak probe & Unauthenticated Admin/Docs check
        if config.get("check_debug_mode"):
            dbg_url = f"{base_url}/_tir_nonexistent_404_check/"
            dbg_resp = self._http_request(dbg_url, method="GET", headers={})
            dbg_lower = dbg_resp["body"].lower()
            if any(m in dbg_lower for m in ("using the urlconf defined in", "debug = true", "werkzeug debugger", "traceback")):
                findings.append(Finding(
                    check_id="API-DEBUG-01",
                    title="Production Server Running With Debug Mode Enabled",
                    category="Backend API and Server-side Testing",
                    tab_index=11,
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=dbg_url,
                    cwe_id="CWE-489",
                    description="Non-existent route response exposed framework debug diagnostics and internal URL routes.",
                    evidence=redact_sensitive_text(dbg_resp["body"][:300]),
                    remediation="Set DEBUG=False in production settings and configure custom 404/500 handlers.",
                ))

        if config.get("check_admin_paths"):
            for adm_path in ("/admin/", "/swagger/", "/openapi.json", "/api-docs/"):
                adm_url = f"{base_url}{adm_path}"
                adm_resp = self._http_request(adm_url, method="GET", headers={})
                if adm_resp["status"] == 200 and any(k in adm_resp["body"].lower() for k in ("admin", "dashboard", "swagger", "openapi", "users")):
                    findings.append(Finding(
                        check_id="API-AUTH-01",
                        title=f"Unauthenticated Admin or API Documentation Endpoint Accessible: {adm_path}",
                        category="Backend API and Server-side Testing",
                        tab_index=11,
                        severity=Severity.CRITICAL if "admin" in adm_path else Severity.MEDIUM,
                        status=CheckStatus.FAIL,
                        analysis_type=AnalysisType.DYNAMIC,
                        affected_component=adm_url,
                        cwe_id="CWE-306",
                        description=f"Path {adm_path} returned HTTP 200 without authentication credentials.",
                        evidence=f"URL: {adm_url}\nHTTP {adm_resp['status']}",
                        remediation="Restrict administrative and documentation endpoints behind authentication and internal network controls.",
                    ))

        # 7. Authorized Business Logic Differential Tampering (non-production test accounts/objects only)
        for lcheck in config.get("logic_tamper_checks", []) or []:
            path = str(lcheck.get("path", ""))
            method = str(lcheck.get("method", "POST"))
            tampered_body = json.dumps(lcheck.get("tampered_payload", {})).encode("utf-8")
            url = f"{base_url}/{path.lstrip('/')}"
            t_resp = self._http_request(
                url,
                method=method,
                headers={**acct_a_headers, "Content-Type": "application/json"},
                body=tampered_body,
            )
            if t_resp["status"] in (200, 201):
                findings.append(Finding(
                    check_id="BL-API-01",
                    title=f"Business Logic Tampering Accepted on Test Endpoint: {lcheck.get('name', path)}",
                    category="Business Logic Testing",
                    tab_index=10,
                    severity=Severity.CRITICAL if "price" in str(lcheck.get("name", "")).lower() or "variant" in str(lcheck.get("name", "")).lower() else Severity.HIGH,
                    status=CheckStatus.NEEDS_REVIEW,
                    analysis_type=AnalysisType.DYNAMIC,
                    automation_level=AutomationLevel.ASSISTED,
                    affected_component=url,
                    cwe_id="CWE-840",
                    description="Authorized test request with modified business/price/variant fields returned HTTP 2xx; verify server-side invariant validation.",
                    evidence=redact_sensitive_text(f"Endpoint: {url}\nStatus: {t_resp['status']}\nResponse: {t_resp['body'][:240]}"),
                    remediation="Recompute prices, discounts, and object state server-side and reject tampered client inputs.",
                ))

        # 8. Optional DNSSEC verification for target domain
        dnssec_domain = config.get("check_dnssec_domain")
        if dnssec_domain:
            findings.append(self.check_dnssec(str(dnssec_domain)))

        return findings

    def check_dnssec(self, domain: str) -> Finding:
        """Read-only DNSSEC check via DoH; reports Needs Review if offline."""
        url = f"https://dns.google/resolve?name={domain}&type=DS&do=1"
        try:
            resp = self._http_request(url, method="GET", headers={"Accept": "application/json"})
            data = json.loads(resp["body"]) if resp["body"] else {}
            has_dnssec = bool(data.get("AD") or data.get("Answer"))
            return Finding(
                check_id="API-DNSSEC-01",
                title=f"DNSSEC Configuration Check ({domain})",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.INFO if has_dnssec else Severity.LOW,
                status=CheckStatus.PASS if has_dnssec else CheckStatus.FAIL,
                analysis_type=AnalysisType.DYNAMIC,
                affected_component=domain,
                description="Checked DNSSEC DS record / AD flag via DNS-over-HTTPS.",
                evidence=f"Domain={domain}, AD={data.get('AD')}, Answers={len(data.get('Answer') or [])}",
                remediation=None if has_dnssec else "Enable DNSSEC signing at your DNS registrar/provider.",
            )
        except Exception as exc:
            return Finding(
                check_id="API-DNSSEC-01",
                title=f"DNSSEC Check Unavailable ({domain})",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.INFO,
                status=CheckStatus.NEEDS_REVIEW,
                affected_component=domain,
                description="Could not query DNSSEC status (offline or network restricted).",
                evidence=str(exc)[:200],
            )
