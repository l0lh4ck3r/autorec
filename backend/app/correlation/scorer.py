import re
from urllib.parse import urlsplit

from app.core.program import drop_default_port
from app.correlation.rules import RULES


def _pattern(keyword: str) -> re.Pattern:
    """'.env' must be a real extension/file (not '.environment'); words like
    'admin' must not sit inside another word ('badminton', 'administrator')."""
    kw = re.escape(keyword.lower())
    if keyword.startswith("."):
        return re.compile(kw + r"(?![a-z0-9])")
    return re.compile(r"(?<![a-z])" + kw + r"(?![a-z])")


_COMPILED = [(_pattern(k), data) for k, data in RULES.items()]


class Scorer:
    def match(self, text: str) -> dict | None:
        """Highest-scoring rule that matches, so '/admin/backup.sql' is a backup
        exposure rather than whichever keyword happened to be listed first."""
        text = text.lower()
        hits = [data for pattern, data in _COMPILED if pattern.search(text)]
        return max(hits, key=lambda d: d["score"], default=None)

    def lead(self, url: str) -> dict | None:
        """A keyword in a URL is a guess that nothing has requested or checked, so it
        scores half the rule and stays below the alert and issue threshold (70).
        One lead per path: the query is kept only when it holds the only match."""
        url = drop_default_port(url)
        try:
            path_only = urlsplit(url)._replace(query="", fragment="").geturl()
        except ValueError:
            path_only = url
        evidence, hit = path_only, self.match(path_only)
        if not hit:
            evidence, hit = url, self.match(url)
        if not hit:
            return None
        severity = "Medium" if hit["score"] >= 95 else "Low"
        return {"title": hit["title"], "severity": severity, "score": hit["score"] // 2, "evidence": evidence}
