import json

from app.core.module import ReconModule
from app.modules.common import read_lines

AUTH_KEYWORDS = [
    "login", "signin", "signup", "register", "auth", "oauth",
    "forgot-password", "forgotpassword", "reset-password", "resetpassword",
    "sso", "token", "jwt", "account",
]


class AuthMapperModule(ReconModule):
    name = "auth_mapper"
    dependencies = ["gau"]
    timeout = 60

    async def run(self, context):
        urls_dir = context.workspace / "urls"
        lines = read_lines(urls_dir / "gau.txt") + read_lines(urls_dir / "waybackurls.txt")

        out_dir = context.workdir_for("auth")
        output_file = out_dir / "auth_findings.jsonl"

        findings, seen = [], set()
        for url in lines:
            url_lower = url.lower()
            for keyword in AUTH_KEYWORDS:
                if keyword in url_lower:
                    if (keyword, url) in seen:
                        break
                    seen.add((keyword, url))
                    findings.append({"type": keyword, "url": url})
                    break

        with open(output_file, "w") as out:
            for finding in findings:
                out.write(json.dumps(finding) + "\n")

        return {"found": len(findings)}
