"""
GraphQL security checks with graphql-cop on every live host: introspection
left on, GraphiQL/Playground exposed, field suggestions, trace mode, queries
and mutations over GET (CSRF), POST CSRF, and unhandled errors. Each check is
one small request; the "mutation" check sends `mutation cop {__typename}`,
which changes nothing.

graphql-cop's five denial-of-service checks (alias/directive overloading, field duplication, batch
queries, circular introspection) are excluded with -e, so this runs as a normal
active module. With no path in the URL, graphql-cop tries the paths in a
wordlist and skips the ones that don't answer GraphQL. -o json prints one JSON
list (after any "not GraphQL" notes): {result, title, description, impact,
severity, curl_verify}.

graphql-cop always follows redirects, taking custom headers (which may be API
keys) to whatever host they point at, so it is skipped when any are set.
"""
import asyncio
import json

from app.core.module import ReconModule
from app.core.toolrunner import ToolNotFound, ToolRunner
from app.modules.common import check_run
from app.modules.common import read_lines

DOS_TESTS = "alias_overloading,batch_query,directive_overloading,circular_query_introspection,field_duplication"
PATHS = ["/", "/graphql", "/graphiql", "/playground", "/console", "/api/graphql", "/v1/graphql",
         "/graphql/v1", "/api/v1/graphql", "/query", "/gql"]
SEV = {"high": ("High", 70), "medium": ("Medium", 45), "low": ("Low", 25), "info": ("Info", 10)}


def parse_output(stdout: str) -> list[dict]:
    for line in reversed((stdout or "").splitlines()):
        if line.startswith("["):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                return []
    return []


class GraphqlCopModule(ReconModule):
    name = "graphql_cop"
    dependencies = ["httpx"]
    timeout = 900
    active = True
    max_hosts = 30
    concurrency = 5
    per_host = 90  # 11 paths; an unreachable host otherwise holds a slot for minutes

    async def run(self, context):
        alive = context.workspace / "http" / "alive_urls.txt"
        hosts = context.program.filter(read_lines(alive))[: self.max_hosts]
        if not hosts:
            return {"checked": 0, "issues": 0}
        if context.program.headers:
            await context.eventbus.publish("module_warning", {
                "module": self.name, "message": "skipped: graphql-cop would follow a redirect to any host "
                                                "with the custom headers"})
            return {"checked": 0, "issues": 0, "skipped": True}
        out_dir = context.workdir_for("graphql")
        wordlist = out_dir / "paths.txt"
        wordlist.write_text("\n".join(PATHS))

        # Several hosts at once (one at a time under a program rate limit): checked one by
        # one, 18 unreachable hosts took 18 x 2 min and blew the module's time limit.
        semaphore = asyncio.Semaphore(1 if context.program.rate_limit else self.concurrency)
        missing = False

        async def check(base: str) -> list[dict]:
            nonlocal missing
            argv = ["graphql-cop", "-t", base.rstrip("/"), "-o", "json", "-e", DOS_TESTS, "-w", str(wordlist)]
            async with semaphore:
                if missing:
                    return []
                await context.program.throttle()
                try:
                    result = await ToolRunner.run(argv, timeout=self.per_host)
                except ToolNotFound as exc:
                    missing = True
                    await context.degrade(self.name, str(exc))
                    return []
            await check_run(context, self.name, result, self.per_host)  # first one is reported
            return [(base, item) for item in parse_output(result.stdout) if item.get("result")]

        issues = 0
        for found in await asyncio.gather(*(check(b) for b in hosts)):
            for base, item in found:
                sev, score = SEV.get(str(item.get("severity", "")).lower(), ("Low", 25))
                await context.repository.add_finding(
                    context.scan_id, sev, score, f"GraphQL: {item.get('title', 'issue')}",
                    f"{base} · {item.get('description', '')} · verify: {item.get('curl_verify', '')}",
                    source="graphql_cop")
                issues += 1
        if missing:
            return {"checked": 0, "issues": 0, "skipped": True}
        return {"checked": len(hosts), "issues": issues}
