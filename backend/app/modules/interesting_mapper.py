import json

from app.core.module import ReconModule
from app.modules.common import read_lines

INTERESTING_PATTERNS = [
    "admin", "graphql", "swagger", "api-docs", "openapi", "debug",
    "actuator", "metrics", "health", "console", "phpinfo", "jenkins",
    "kibana", "prometheus", "dashboard",
]


class InterestingMapperModule(ReconModule):
    name = "interesting_mapper"
    dependencies = ["auth_mapper"]
    timeout = 60

    async def run(self, context):
        urls_dir = context.workspace / "urls"
        auth_dir = context.workspace / "auth"
        js_dir = context.workspace / "js"

        lines = (
            read_lines(urls_dir / "gau.txt")
            + read_lines(urls_dir / "waybackurls.txt")
            + read_lines(auth_dir / "auth_findings.jsonl")
            + read_lines(js_dir / "endpoints.jsonl")
        )

        out_dir = context.workdir_for("interesting")
        output_file = out_dir / "findings.jsonl"

        findings, seen = [], set()
        for line in lines:
            lower = line.lower()
            for pattern in INTERESTING_PATTERNS:
                if pattern in lower:
                    if (pattern, line) in seen:
                        break
                    seen.add((pattern, line))
                    findings.append({"type": pattern, "value": line})
                    break

        with open(output_file, "w") as out:
            for finding in findings:
                out.write(json.dumps(finding) + "\n")

        return {"found": len(findings)}
