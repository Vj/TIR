"""Generate an OpenAPI 3.0.3 skeleton and draft api_test_config.json from static & proxy endpoints."""
import json
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit


_ANNOTATION_RE = re.compile(r"@(?:GET|POST|PUT|PATCH|DELETE)\(\"([^\"]+)\"\)")
_URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?")


class OpenAPISkeletonGenerator:
    """Close the loop between APK/proxy discovery and Workspace 11 API security testing."""

    @staticmethod
    def extract_from_apk(apk_path: str) -> List[Dict[str, str]]:
        endpoints: List[Dict[str, str]] = []
        seen: set[tuple] = set()
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for name in zf.namelist():
                    if not (name.startswith("classes") and name.endswith(".dex")):
                        continue
                    text = zf.read(name).decode("latin-1", errors="ignore")
                    for url in _URL_RE.findall(text):
                        try:
                            parsed = urlsplit(url)
                        except ValueError:
                            continue
                        if not parsed.hostname or "." not in parsed.hostname:
                            continue
                        key = (parsed.scheme.lower(), parsed.hostname.lower(), parsed.path or "/")
                        if key not in seen:
                            seen.add(key)
                            endpoints.append({
                                "scheme": key[0],
                                "host": key[1],
                                "path": key[2],
                                "method": "GET",
                                "source": name,
                            })
                    for path_hit in _ANNOTATION_RE.findall(text):
                        clean_path = "/" + path_hit.lstrip("/")
                        key = ("https", "api.discovered.local", clean_path)
                        if key not in seen:
                            seen.add(key)
                            endpoints.append({
                                "scheme": "https",
                                "host": "api.discovered.local",
                                "path": clean_path,
                                "method": "GET",
                                "source": name,
                            })
        except (OSError, zipfile.BadZipFile):
            pass
        return endpoints

    @staticmethod
    def extract_from_mitm_jsonl(flow_path: str) -> List[Dict[str, str]]:
        endpoints: List[Dict[str, str]] = []
        seen: set[tuple] = set()
        for line in Path(flow_path).read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            scheme = str(row.get("scheme", "")).lower()
            host = str(row.get("host", "")).lower()
            method = str(row.get("method", "GET")).upper()
            path = str(row.get("path", "/")) or "/"
            if scheme in ("http", "https") and host:
                key = (scheme, host, path, method)
                if key not in seen:
                    seen.add(key)
                    endpoints.append({
                        "scheme": scheme,
                        "host": host,
                        "path": path,
                        "method": method,
                        "source": "mitmproxy",
                    })
        return endpoints

    @classmethod
    def build_artifacts(
        cls,
        package_name: str,
        endpoints: Iterable[Dict[str, str]],
    ) -> Dict[str, Any]:
        ep_list = list(endpoints)
        servers = sorted({f"{e['scheme']}://{e['host']}" for e in ep_list if e.get("host") and e["host"] != "api.discovered.local"})
        if not servers:
            servers = ["https://staging-api.example.invalid"]

        paths: Dict[str, Any] = {}
        unique_paths: List[str] = []
        for ep in ep_list:
            p = ep.get("path") or "/"
            if not p.startswith("/"):
                p = "/" + p
            method = str(ep.get("method", "GET")).lower()
            if method not in ("get", "post", "put", "patch", "delete", "options", "head"):
                method = "get"
            if p not in paths:
                paths[p] = {}
                unique_paths.append(p)
            paths[p][method] = {
                "summary": f"Discovered from {ep.get('source', 'static/dynamic')}",
                "security": [{"BearerAuth": []}],
                "responses": {"200": {"description": "OK"}},
            }

        openapi_spec = {
            "openapi": "3.0.3",
            "info": {
                "title": f"{package_name or 'Mobile App'} Discovered API Skeleton",
                "version": "1.0.0",
                "description": "Auto-generated from TIR static & proxy endpoint discovery. Populate schemas and authorized test values before testing.",
            },
            "servers": [{"url": s} for s in servers[:10]],
            "components": {
                "securitySchemes": {
                    "BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
                }
            },
            "paths": paths,
        }

        draft_config = {
            "base_url": servers[0],
            "safety_notice": "Replace tokens and IDs strictly with authorized non-production test accounts and test objects.",
            "test_accounts": {
                "account_a": {"headers": {"Authorization": "Bearer REPLACE_WITH_TEST_ACCOUNT_A_TOKEN"}},
                "account_b": {"headers": {"Authorization": "Bearer REPLACE_WITH_TEST_ACCOUNT_B_TOKEN"}},
            },
            "bola_checks": [{"path": p, "method": "GET"} for p in unique_paths[:10]],
            "bfla_checks": [{"path": p, "method": "GET"} for p in unique_paths if any(k in p.lower() for k in ("admin", "manage", "config", "internal"))][:5],
            "endpoints": unique_paths[:20],
            "graphql_endpoint": next((p for p in unique_paths if "graphql" in p.lower()), None),
            "rate_limit_endpoint": unique_paths[0] if unique_paths else None,
        }
        return {"openapi": openapi_spec, "api_test_config": draft_config}

    @classmethod
    def write_artifacts(
        cls,
        package_name: str,
        endpoints: Iterable[Dict[str, str]],
        openapi_path: str,
        config_path: Optional[str] = None,
    ) -> Dict[str, str]:
        artifacts = cls.build_artifacts(package_name, endpoints)
        oa_out = Path(openapi_path).resolve()
        oa_out.parent.mkdir(parents=True, exist_ok=True)
        oa_out.write_text(json.dumps(artifacts["openapi"], indent=2) + "\n", encoding="utf-8")
        result = {"openapi_path": str(oa_out)}
        if config_path:
            cfg_out = Path(config_path).resolve()
            cfg_out.parent.mkdir(parents=True, exist_ok=True)
            cfg_out.write_text(json.dumps(artifacts["api_test_config"], indent=2) + "\n", encoding="utf-8")
            result["api_test_config_path"] = str(cfg_out)
        return result
