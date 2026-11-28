// What each JS intel category means, why it matters and what to try next.
// Shown in Guide mode; Pro mode keeps just the labels.

export const GROUPS = [
  { key: "attack", label: "Attack surface" },
  { key: "takeover", label: "Leaks & takeovers" },
  { key: "infra", label: "Infrastructure" },
  { key: "other", label: "Other" },
];

export const CATEGORIES = {
  endpoints: {
    label: "API paths", group: "attack",
    why: "Routes the frontend calls. Hidden or admin routes here are often missing from docs and less tested.",
    next: "Try each with your own session and with none. Look for IDs you can change (IDOR) and admin paths.",
  },
  gql_queries: {
    label: "GraphQL queries", group: "attack",
    why: "Named operations the app sends. They reveal the schema even when introspection is off.",
    next: "Replay them against the GraphQL endpoint with other users' IDs; look for fields you shouldn't see.",
  },
  gql_mutations: {
    label: "GraphQL mutations", group: "attack",
    why: "Operations that change data. Admin or internal mutations shipped to every user are a classic bug.",
    next: "Check whether a normal account can call each one. Start with delete/update/role mutations.",
  },
  gql_subscriptions: { label: "GraphQL subscriptions", group: "attack",
    why: "Live data feeds over websockets.", next: "Check whether you can subscribe to other users' events." },
  gql_fragments: { label: "GraphQL fragments", group: "attack",
    why: "Reusable field sets: a quick map of each type's fields.", next: "Use them to build richer queries." },
  client_side: {
    label: "Client-side risks", group: "attack",
    why: "User-controlled input (location.hash, document.referrer...) reaching innerHTML, eval or document.write, and message listeners that never check event.origin.",
    next: "Open the file at the snippet and trace whether you control the value. These are leads: confirm in a browser before reporting DOM XSS.",
  },
  params: {
    label: "Parameters", group: "attack",
    why: "Query parameter names seen in URLs inside the code.",
    next: "Try them on other endpoints too (hidden parameters), and test each for injection and open redirects.",
  },
  npm_packages: {
    label: "npm packages", group: "takeover",
    why: "Libraries bundled into the app. Names that don't exist on npm can be registered by anyone (dependency confusion).",
    next: "Check the Findings tab for unclaimed names. Report, don't publish: most programs forbid uploading packages.",
  },
  cloud_assets: {
    label: "Cloud assets", group: "takeover",
    why: "S3/GCS/Azure buckets and cloud hosts the code talks to. Missing buckets can be claimed; open ones can leak files.",
    next: "Findings shows buckets that don't exist or list publicly. For the rest, check read/write access with the AWS CLI.",
  },
  domains: {
    label: "Referenced domains", group: "takeover",
    why: "Every host the code loads from or links to. Unregistered or expired ones can be bought to serve code to users.",
    next: "In-scope hosts become assets for the next scan. Third-party ones are checked for registration in Findings.",
  },
  env_vars: {
    label: "Frontend env vars", group: "takeover",
    why: "Build-time variables (NEXT_PUBLIC_*, VITE_*, REACT_APP_*...) baked into the bundle. Public by design, yet they often hold API keys and internal URLs.",
    next: "Values whose name says secret, token or key are shortened here and listed in Findings. Check what each key can access.",
  },
  pii: {
    label: "PII", group: "takeover",
    why: "Phone numbers and payment-card-shaped numbers in shipped code.",
    next: "Confirm it's real data, not test data, before reporting.",
  },
  custom: {
    label: "Custom rule hits", group: "takeover",
    why: "Matches for your own patterns (Rules page). Values are shortened so secrets aren't stored in full.",
    next: "Open the file and confirm the full value.",
  },
  internal: {
    label: "Internal addresses", group: "infra",
    why: "localhost, private IPs and internal hostnames left in production code.",
    next: "Useful for SSRF payloads and to map internal services; low severity on its own.",
  },
  headers: {
    label: "Response headers", group: "infra",
    why: "Headers from pages you URL-scanned: server software, security headers, CSP.",
    next: "Missing CSP/HSTS is rarely a bug alone, but versions in Server/X-Powered-By point to CVEs.",
  },
  port_urls: { label: "Non-standard ports", group: "infra",
    why: "URLs on ports other than 80/443: often staging or admin services.", next: "Check whether they're reachable and in scope." },
  file_urls: { label: "Interesting files", group: "infra",
    why: "URLs to backups, configs, dumps and maps (.sql, .zip, .env, .map...).", next: "Request them; a 200 is often a finding." },
  emails: { label: "Emails", group: "other",
    why: "Addresses in the code: staff, support, service accounts.", next: "Useful for password-reset and account-takeover tests." },
  guids: { label: "GUIDs", group: "other",
    why: "IDs hardcoded in the code: tenant, org or object IDs.", next: "Try them where the API takes an ID." },
  social_urls: { label: "Social links", group: "other",
    why: "Social profiles the site links to.", next: "Broken links to unclaimed handles can be taken over." },
  keywords: { label: "Keyword hits", group: "other",
    why: "Places your scan keywords appear, with surrounding code.", next: "Read the context; set keywords in scan options." },
};

// Shown as exposure tiles at the top of JS Intel: only categories that point at action.
export const HEADLINE = ["endpoints", "gql_mutations", "client_side", "npm_packages", "cloud_assets", "env_vars", "internal", "pii"];

export const label = (key) => CATEGORIES[key]?.label || key;
