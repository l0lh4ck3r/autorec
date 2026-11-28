# ---------------------------------------------------------------------------
# Stage 1 — download pre-built release binaries (no Go compilation)
# Every download is checked against a pinned SHA-256: a swapped or tampered
# release file fails the build instead of ending up running in the container.
# To upgrade a tool, change its version AND its hash (sha256sum the new asset).
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS binaries

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates unzip && rm -rf /var/lib/apt/lists/*

WORKDIR /bin-staging
ENV GH=https://github.com

RUN set -eu; \
  fetch() { curl -fsSL "$GH/$1" -o "$3"; echo "$2  $3" | sha256sum -c -; }; \
  for entry in \
      "subfinder:v2.14.0:6529294788f56a20ed96a9b70e71f8f3c247f1d6104ba1e2c2e9e58d8a32c6cb" \
      "dnsx:v1.2.3:f58d93f511c1e1f653eac2ae1d44be8ea1ee8eba0d95825ab54ca2be6b9d703d" \
      "httpx:v1.9.0:54c6c91d61d3b82ba79f93633df04bb547f0c954d9d9b0fb8bcedf158f85ff2f" \
      "nuclei:v3.11.1:ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6" \
      "naabu:v2.6.1:018c4c9884dea971eda860435ede3021d1150732f34cfd245498c6726d8cab90" \
      "tlsx:v1.2.2:6c4a0dff8473e954d3aa9b6c0cc9c68047cc7e2fb607fa94359f4ec55ef3f98c" \
      "katana:v1.6.1:503754f1bd370c3ef287df6998e317baed2dd75bdd13ea64034f09b80ca393f3" \
      "alterx:v0.1.0:ffae5b25138cb27b58900b9b5849e02d0390385fce404252d32e469f2a0e97ac" \
      "vulnx:v2.1.0:91a49099d69d18362b6ee3be66776af33a827bad8cbe49e19076fc4536d815b8" ; do \
    tool="${entry%%:*}"; rest="${entry#*:}"; ver="${rest%%:*}"; sha="${rest#*:}"; \
    file="${tool}_${ver#v}_linux_amd64.zip"; \
    fetch "projectdiscovery/$tool/releases/download/$ver/$file" "$sha" "$file"; \
    unzip -q "$file" "$tool"; rm "$file"; \
  done; \
  fetch lc/gau/releases/download/v2.2.4/gau_2.2.4_linux_amd64.tar.gz \
        10e2e248c37cafb0be3f6d2931125296b95cd4186066d596d47fa417237529a9 gau.tgz; \
  fetch ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz \
        fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5 ffuf.tgz; \
  fetch trufflesecurity/trufflehog/releases/download/v3.95.6/trufflehog_3.95.6_linux_amd64.tar.gz \
        1b62ea3cbc672ed5fd36e0eebb00b1fb50bbb7ee35090f42437a5852a299e16b trufflehog.tgz; \
  fetch sensepost/gowitness/releases/download/3.1.1/gowitness-3.1.1-linux-amd64 \
        57b3188e24782c27fdf72493ce599537efd3187d03b80f8afe733c72d68c5517 gowitness; \
  fetch praetorian-inc/nerva/releases/download/v1.84.6/nerva_1.84.6_linux_amd64.tar.gz \
        0fe784be8856ab3f9ca1eca4b2781966d7bac46476e3d57949c6b844f911232f nerva.tgz; \
  fetch hahwul/dalfox/releases/download/v3.3.0/dalfox-v3.3.0-linux-x86_64.tar.gz \
        7b6deb400cda5a100b7a8978e46ef974133df61e9ad1df5ed014c37093037a1c dalfox.tgz; \
  tar -xzf gau.tgz gau; tar -xzf ffuf.tgz ffuf; tar -xzf trufflehog.tgz trufflehog; \
  tar -xzf nerva.tgz nerva; \
  tar -xzf dalfox.tgz --strip-components=1 dalfox-v3.3.0-linux-x86_64/dalfox; \
  rm gau.tgz ffuf.tgz trufflehog.tgz nerva.tgz dalfox.tgz; \
  chmod +x ./*

# ---------------------------------------------------------------------------
# Stage 2 — build subzy and jsluice (no binary releases), at exact versions
# ---------------------------------------------------------------------------
FROM golang:1-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea AS subzy-build

RUN go install github.com/PentestPad/subzy@v1.2.1
# jsluice has no tagged releases: pinned to a commit. Needs cgo (tree-sitter);
# bookworm here matches the runtime's glibc.
RUN go install github.com/BishopFox/jsluice/cmd/jsluice@v0.0.0-20240110145140-0ddfab153e06

# ---------------------------------------------------------------------------
# Stage 3 — Python runtime
# ---------------------------------------------------------------------------
FROM python:3.11-slim-bookworm@sha256:a83ba18aef0f865b1a4a611c2cf460fe446f2795673bbb9fe43be570439e3b39

# gowitness needs chromium for screenshots; iptables for the entrypoint's outbound firewall;
# git for git-dumper; nodejs+npm for retire.js (vulnerable-library scan).
RUN apt-get update && apt-get install -y --no-install-recommends \
    chromium ca-certificates iptables git nodejs npm && rm -rf /var/lib/apt/lists/*
# retire.js is distributed on npm only; an exact version, so a rebuild installs the same one.
RUN npm install -g --no-fund --no-audit retire@5.7.0 && npm cache clean --force
# graphql-cop has no PyPI release and pins old requests/urllib3, so it gets its own
# virtualenv (no clash with the app's packages), at the commit of tag 1.15.
RUN git clone -q https://github.com/dolevf/graphql-cop /opt/graphql-cop \
    && git -C /opt/graphql-cop checkout -q dc27b3db333307bbf7023269a863cb9ec7cb7fe4 \
    && python -m venv /opt/graphql-cop/venv \
    && /opt/graphql-cop/venv/bin/pip install --no-cache-dir -q -r /opt/graphql-cop/requirements.txt \
    && printf '#!/bin/sh\ncd /opt/graphql-cop && exec /opt/graphql-cop/venv/bin/python graphql-cop.py "$@"\n' > /usr/local/bin/graphql-cop \
    && chmod +x /usr/local/bin/graphql-cop

# Everything runs as this user; docker-entrypoint.sh drops to it after the firewall setup.
RUN useradd --create-home --uid 10001 --user-group autorec
ENV HOME=/home/autorec

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Tools go in AFTER pip: the Python httpx package installs its own `httpx`
# command into /usr/local/bin, which used to overwrite ProjectDiscovery's httpx
# (so the httpx module silently ran the wrong program in Docker).
COPY --from=binaries /bin-staging/ /usr/local/bin/
COPY --from=subzy-build /go/bin/subzy /usr/local/bin/subzy
COPY --from=subzy-build /go/bin/jsluice /usr/local/bin/jsluice

COPY . .

RUN mkdir -p /app/data /app/output
ENV AUTOREC_DB_PATH=/app/data/autorec.db
ENV AUTOREC_OUTPUT_DIR=/app/output

EXPOSE 8000
ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
