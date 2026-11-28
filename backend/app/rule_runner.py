"""
Runs custom secret rules in a separate process, so the caller can kill it.

A user-written regex like (a|aa)+$ can backtrack for minutes on hostile input,
and Python's re module can't be interrupted from another thread. Started by
ToolRunner with a timeout, this process is killed (whole process group) when
it runs too long; the scan or the API keeps going.

Standalone on purpose (stdlib only, no app imports): it runs by file path.
stdin:  {"rules": [[name, pattern], ...], "files": [[label, path], ...]}
     or {"rules": [[name, pattern]], "sample": "text"}   (rule test: raw matches)
stdout: one JSON object per match: {"rule", "label", "match"}
"""
import json
import re
import sys

MAX_PER_RULE_PER_FILE = 50


def redact(secret: str) -> str:
    secret = secret.strip()
    return f"{secret[:4]}…{secret[-4:]}" if len(secret) > 12 else "****"


def main() -> int:
    job = json.load(sys.stdin)
    rules = []
    for name, pattern in job["rules"]:
        try:
            rules.append((name, re.compile(pattern)))
        except re.error:
            continue  # validated when saved; skip anything that no longer compiles

    if "sample" in job:
        for name, pattern in rules:
            for n, m in enumerate(pattern.finditer(job["sample"])):
                if n >= 20:
                    break
                print(json.dumps({"rule": name, "label": "sample", "match": m.group(0)[:200]}), flush=True)
        return 0

    for label, path in job["files"]:
        try:
            with open(path, errors="ignore") as f:
                text = f.read()
        except OSError:
            continue
        for name, pattern in rules:
            for n, m in enumerate(pattern.finditer(text)):
                if n >= MAX_PER_RULE_PER_FILE:
                    break
                # redacted here, so full secret values never leave this process
                print(json.dumps({"rule": name, "label": label, "match": redact(m.group(0))}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
