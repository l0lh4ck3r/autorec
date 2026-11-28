"""
Finds API surface on live hosts:
  - exposed OpenAPI / Swagger definitions: their paths become URLs the rest of
    the pipeline tests, and the exposure itself is a finding;
  - GraphQL endpoints, and whether introspection (the full schema) is open.
A handful of requests per host, within the program's scope, headers and rate
limit; responses are size-capped.
"""
import json

import httpx
import yaml

from app.core.module import ReconModule
from app.modules.common import get_capped, read_lines

SPEC_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs",
              "/swagger/v1/swagger.json", "/api/swagger.json", "/openapi.yaml"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql"]
INTROSPECTION = {"query": "query{__schema{queryType{name}}}"}
MAX_SPEC_BYTES = 5 * 1024 * 1024


def parse_spec(content: bytes) -> list[str] | None:
    """Paths of an OpenAPI/Swagger document, or None if it isn't one."""
    try:
        doc = yaml.safe_load(content)  # also parses JSON
    except yaml.YAMLError:
        return None
    if not isinstance(doc, dict) or not ({"openapi", "swagger"} & doc.keys()) or not isinstance(doc.get("paths"), dict):
        return None
    base = (doc.get("basePath") or "").rstrip("/")  # Swagger 2
    return sorted(base + p for p in doc["paths"] if isinstance(p, str) and p.startswith("/"))


class ApiDiscoveryModule(ReconModule):
    name = "api_discovery"
    dependencies = ["httpx"]
    timeout = 300
    active = True
    max_hosts = 50

    async def run(self, context):
        alive = context.program.filter(read_lines(context.workspace / "http" / "alive_urls.txt"))[: self.max_hosts]
        if not alive:
            return {"specs": 0, "graphql": 0, "skipped": True}
        specs = graphql = 0
        async with httpx.AsyncClient(verify=False, timeout=15, follow_redirects=False,
                                     headers=context.program.http_headers()) as client:
            async def fetch(url, **kw):
                await context.program.throttle()
                try:
                    return await get_capped(client, url, MAX_SPEC_BYTES, total_timeout=30, **kw)
                except Exception:  # noqa: BLE001 - unreachable path: just try the next one
                    return None

            for base in alive:
                base = base.rstrip("/")
                for path in SPEC_PATHS:
                    resp = await fetch(base + path)
                    paths = parse_spec(resp.content) if resp and resp.status_code == 200 else None
                    if paths:
                        specs += 1
                        await context.repository.add_urls(context.scan_id, [base + p for p in paths], source="openapi")
                        await context.repository.add_finding(
                            context.scan_id, "Medium", 50, f"Exposed API definition ({len(paths)} paths)",
                            base + path, source="api_discovery")
                        break
                for path in GRAPHQL_PATHS:
                    resp = await fetch(base + path, method="POST", json=INTROSPECTION)
                    try:
                        data = json.loads(resp.content) if resp else None
                    except ValueError:
                        continue
                    if not isinstance(data, dict) or not ({"data", "errors"} & data.keys()):
                        continue
                    graphql += 1
                    await context.repository.add_url(context.scan_id, base + path, source="graphql")
                    if (data.get("data") or {}).get("__schema"):
                        await context.repository.add_finding(
                            context.scan_id, "Low", 40, "GraphQL introspection enabled",
                            base + path, source="graphql")
                    break
        return {"specs": specs, "graphql": graphql, "hosts": len(alive)}
