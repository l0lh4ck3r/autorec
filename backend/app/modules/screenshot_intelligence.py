import json

from app.core.module import ReconModule

PATTERNS = {
    "cpanel": "hosting_panel", "webmail": "webmail", "mail": "mail_server",
    "admin": "admin_panel", "dashboard": "dashboard", "grafana": "grafana",
    "jenkins": "jenkins", "kibana": "kibana", "prometheus": "prometheus",
    "phpmyadmin": "phpmyadmin",
}
IMAGE_SUFFIXES = {".jpeg", ".jpg", ".png"}


class ScreenshotIntelligenceModule(ReconModule):
    name = "screenshot_intelligence"
    dependencies = ["gowitness"]
    timeout = 30

    async def run(self, context):
        screenshots_dir = context.workspace / "screenshots"
        out_dir = context.workdir_for("intelligence")
        output_file = out_dir / "screenshots.jsonl"

        findings, seen = [], set()
        if screenshots_dir.exists():
            # v1 only globbed *.jpeg, silently missing any .jpg/.png output
            for image in screenshots_dir.iterdir():
                if not (image.is_file() and image.suffix.lower() in IMAGE_SUFFIXES):
                    continue
                name = image.name.lower()
                for keyword, finding_type in PATTERNS.items():
                    if keyword in name and image.name not in seen:
                        seen.add(image.name)
                        findings.append({"type": finding_type, "screenshot": image.name})
                        break

        with open(output_file, "w") as out:
            for finding in findings:
                out.write(json.dumps(finding) + "\n")

        return {"found": len(findings)}
