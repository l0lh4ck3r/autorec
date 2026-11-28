import { useEffect, useMemo, useRef, useState } from "react";
import { api, connectScanSocket } from "./api.js";
import { profileLabel, targetLabel, relTime } from "./format.js";
import { ScanActions } from "./components/ScanActions.jsx";
import { deriveModuleStates, applyEvent, settled, warnedModules, ScanProgress, jsModuleInfo, Pipeline } from "./components/Pipeline.jsx";
import { SeverityBar, ScanProblem, SinceLastScan } from "./components/ScanSummary.jsx";
import { Console } from "./components/Console.jsx";
import { AssetsTable, UrlsTable, TechTable, Screenshots, ParamsTable } from "./components/Tables.jsx";
import { FindingsTable } from "./components/FindingsTable.jsx";
import ErrorBoundary from "./components/ErrorBoundary.jsx";
import IntelView from "./components/IntelView.jsx";
import AllFindingsPage from "./components/AllFindingsPage.jsx";
import MonitorsPage from "./components/MonitorsPage.jsx";
import OverviewPage from "./components/OverviewPage.jsx";
import RulesPage from "./components/RulesPage.jsx";
import ScanOverview from "./components/ScanOverview.jsx";
import ScansPage, { ScanDrawer } from "./components/ScansPage.jsx";
import SearchPage from "./components/SearchPage.jsx";
import SecretsView from "./components/SecretsView.jsx";

const TABS = [
  { key: "overview", label: "Overview" },
  { key: "console", label: "Console" },
  { key: "assets", label: "Assets" },
  { key: "urls", label: "URLs" },
  { key: "technologies", label: "Tech" },
  { key: "findings", label: "Findings" },
  { key: "intel", label: "JS Intel" },
  { key: "secrets", label: "Secrets" },
  { key: "parameters", label: "Params" },
  { key: "screenshots", label: "Screenshots" },
];

const PAGES = [
  { key: "overview", label: "Overview" },
  { key: "findings", label: "Findings" },
  { key: "scans", label: "Scans" },
  { key: "search", label: "Search" },
  { key: "rules", label: "Rules" },
  { key: "monitors", label: "Monitoring" },
];

function storedMode() {
  try {
    return localStorage.getItem("autorec.mode") || "guide";
  } catch {
    return "guide";  // storage blocked (private window): fall back to the beginner view
  }
}

export default function App() {
  const [profiles, setProfiles] = useState({});
  const [scans, setScans] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [scan, setScan] = useState(null);
  const [activeTab, setActiveTab] = useState("console");

  const [view, setView] = useState("overview");
  const [findingsFilter, setFindingsFilter] = useState({});
  const [launcherOpen, setLauncherOpen] = useState(false);
  const [mode, setMode] = useState(storedMode);
  const guide = mode === "guide";
  const [searchValue, setSearchValue] = useState("");
  const [intelRefresh, setIntelRefresh] = useState(0);

  const [events, setEvents] = useState([]);
  const [moduleStates, setModuleStates] = useState({});
  const [tabData, setTabData] = useState({});
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [scanFilter, setScanFilter] = useState({ q: "", status: "", type: "" });
  // one row per target (scans arrive newest first, so list[0] is the latest)
  const byTarget = useMemo(() => {
    const m = new Map();
    for (const s of scans) (m.get(s.target) || m.set(s.target, []).get(s.target)).push(s);
    return [...m.entries()];
  }, [scans]);
  const wsRef = useRef(null);
  const consoleEndRef = useRef(null);

  // ---------------- initial load ----------------

  useEffect(() => {
    api.profiles().then(setProfiles).catch(() => {});
    refreshScans();
  }, []);

  // Read through a ref: socket handlers keep the refreshScans of the render that
  // opened them, whose selectedId may be stale and would jump to another scan.
  const selectedIdRef = useRef(null);
  const queuedPoll = useRef(null);

  async function refreshScans() {
    setScans(await api.listScans().catch(() => []));
  }

  // ---------------- scan selection ----------------

  function switchMode(next) {
    setMode(next);
    try {
      localStorage.setItem("autorec.mode", next);
    } catch {
      /* not persisted; the toggle still works for this visit */
    }
  }

  function openFindings(filter) {
    setFindingsFilter({ status: "", severity: "", category: "", target: "", ...filter });
    setView("findings");
  }

  function openSearch(value) {
    setSearchValue(value);
    setView("search");
  }

  async function openScan(id) {
    setView("scans");
    setDrawerOpen(true);
    await selectScan(id);
  }

  async function selectScan(id) {
    setSelectedId(id);
    selectedIdRef.current = id;
    clearInterval(queuedPoll.current);
    setEvents([]);
    setModuleStates({});
    setTabData({});

    const detail = await api.getScan(id).catch(() => null);
    setScan(detail);
    // A running scan leads with its live console; a finished one with its overview.
    setActiveTab(detail && (detail.status === "running" || detail.status === "queued") ? "console" : "overview");
    if (detail) loadTabData(id, "findings", true);

    const history = await api.events(id).catch(() => []);
    const parsed = history.map((e) => ({
      event: e.event,
      payload: typeof e.payload === "string" ? JSON.parse(e.payload) : e.payload,
      timestamp: e.timestamp,
    }));
    setEvents(parsed);
    setModuleStates(deriveModuleStates(parsed));

    if (wsRef.current) wsRef.current.close();
    if (detail && detail.status === "running") {
      const ws = connectScanSocket(id, (msg) => handleLiveEvent(id, msg));
      wsRef.current = ws;
    }
    if (detail && detail.status === "queued") {
      // The scheduler starts queued scans when a slot frees; reselect then so the live view connects.
      queuedPoll.current = setInterval(async () => {
        const now = await api.getScan(id).catch(() => null);
        if (selectedIdRef.current !== id) return clearInterval(queuedPoll.current);
        if (now && now.status !== "queued") {
          clearInterval(queuedPoll.current);
          refreshScans();
          selectScan(id);
        }
      }, 5000);
    }
  }

  useEffect(() => () => clearInterval(queuedPoll.current), []);

  function handleLiveEvent(id, msg) {
    setEvents((prev) => [...prev, msg]);
    setModuleStates((prev) => applyEvent(prev, msg));

    if (["scan_complete", "scan_error", "scan_stalled", "scan_stopped"].includes(msg.event)) {
      api.getScan(id).then(setScan).catch(() => {});
      refreshScans();
    }
    if (msg.event === "module_done") {
      setIntelRefresh((n) => n + 1);
      // Results changed - refetch the open tab, and findings too so the
      // severity bar stays live even when another tab is open.
      loadTabData(id, activeTabRef.current, true);
      if (activeTabRef.current !== "findings") loadTabData(id, "findings", true);
    }
  }

  const activeTabRef = useRef(activeTab);
  useEffect(() => {
    activeTabRef.current = activeTab;
  }, [activeTab]);

  useEffect(() => {
    if (selectedId) loadTabData(selectedId, activeTab, false);
  }, [activeTab, selectedId]);

  async function loadTabData(id, tab, silent) {
    if (tab === "console" || tab === "intel") return;
    if (tab === "overview") tab = "findings";  // the overview reads the findings
    if (tab === "secrets") tab = "findings";  // secrets are the findings from TruffleHog and custom rules
    const fetchers = {
      assets: api.assets,
      urls: api.urls,
      technologies: api.technologies,
      findings: api.findings,
      screenshots: api.screenshots,
      parameters: api.parameters,
    };
    const fn = fetchers[tab];
    if (!fn) return;
    try {
      const data = await fn(id);
      setTabData((prev) => ({ ...prev, [tab]: data }));
    } catch {
      if (!silent) setTabData((prev) => ({ ...prev, [tab]: [] }));
    }
  }

  useEffect(() => {
    consoleEndRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [events]);

  // Opening the Console lands on the newest line, not the start of the log.
  useEffect(() => {
    if (activeTab === "console") consoleEndRef.current?.scrollIntoView({ block: "nearest" });
    document.querySelector(".tab.active")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [activeTab, scan?.id]);

  // ---------------- launching a scan ----------------

  async function handleLaunched(scanId) {
    setView("scans");
    setDrawerOpen(true);
    await refreshScans();
    await selectScan(scanId);
  }

  async function handleDeleted() {
    wsRef.current?.close();
    clearInterval(queuedPoll.current);
    selectedIdRef.current = null;
    setSelectedId(null);
    setScan(null);
    setDrawerOpen(false);
    await refreshScans();
  }

  const pipelineModules = useMemo(() => {
    if (!scan || !profiles[scan.profile]) return [];
    return profiles[scan.profile].modules;
  }, [scan, profiles]);

  const running = scans.some((sc) => sc.status === "running" || sc.status === "queued");
  function newScan() {
    setView("scans");
    setLauncherOpen(true);
  }

  return (
    <div className="app">
      <nav className="rail" aria-label="Pages">
        <div className="brand">
          <div className="brand-mark">
            <span className="brand-dot" />
            AUTOREC
          </div>
          <div className="brand-sub">Recon Console · v2</div>
        </div>
        <ul className="rail-nav">
          {PAGES.map((p) => (
            <li key={p.key}>
              <button type="button" className={view === p.key ? "active" : ""}
                      aria-current={view === p.key ? "page" : undefined} onClick={() => setView(p.key)}>
                <Icon name={p.key} />
                <span>{p.label}</span>
                {p.key === "scans" && running && <span className="rail-live" title="A scan is running" aria-label="a scan is running" />}
              </button>
            </li>
          ))}
        </ul>
        <div className="rail-foot">
          <div className="mode-switch" role="group" aria-label="Interface level">
            {[["guide", "Guide"], ["pro", "Pro"]].map(([k, l]) => (
              <button key={k} type="button" className={mode === k ? "active" : ""} aria-pressed={mode === k}
                      onClick={() => switchMode(k)}>
                {l}
              </button>
            ))}
          </div>
        </div>
      </nav>

      <main className="main">
        <ErrorBoundary resetKey={`${view}-${activeTab}-${scan?.id}`}>
        {view === "overview" && <OverviewPage guide={guide} onFindings={openFindings} onOpenScan={openScan} onNewScan={newScan} />}
        {view === "findings" && <AllFindingsPage key={JSON.stringify(findingsFilter)} initial={findingsFilter} guide={guide} onOpenScan={openScan} />}
        {view === "search" && <SearchPage initial={searchValue} guide={guide} onOpenScan={openScan} />}
        {view === "rules" && <RulesPage guide={guide} />}
        {view === "monitors" && <MonitorsPage guide={guide} onOpenScan={openScan} />}
        {view === "scans" && (
          <ScansPage profiles={profiles} guide={guide} byTarget={byTarget} filter={scanFilter} setFilter={setScanFilter}
                     launcherOpen={launcherOpen || scans.length === 0} setLauncherOpen={setLauncherOpen}
                     onLaunched={(id) => { setLauncherOpen(false); return handleLaunched(id); }}
                     selectedTarget={drawerOpen ? scan?.target : null} onOpen={openScan} />
        )}
        {view === "scans" && drawerOpen && (
          <ScanDrawer onClose={() => setDrawerOpen(false)} label={scan ? targetLabel(scan.target) : "Scan"}>

        {!scan ? (
          <div className="state" aria-busy="true">Loading…</div>
        ) : (
          <>
            <div className="topbar">
              <div className="topbar-head">
                <div>
                  <span className="topbar-target">{targetLabel(scan.target)}</span>
                  <span className={`topbar-status ${scan.status}`}>{scan.status}</span>
                  <select className="field-select compact" value={scan.id} aria-label="Scan version"
                          onChange={(e) => selectScan(Number(e.target.value))}>
                    {(byTarget.find(([t]) => t === scan.target)?.[1] || [scan]).map((v) => (
                      <option key={v.id} value={v.id}>#{v.id} {profileLabel(v.profile)} · {new Date(v.started_at).toLocaleString()} · {v.status}</option>
                    ))}
                  </select>
                </div>
                <ScanActions key={scan.id} scan={scan} onStarted={handleLaunched} onDeleted={handleDeleted}
                             onStopped={() => { refreshScans(); selectScan(scan.id); }} />
              </div>
              <ScanProblem key={scan.id} scan={scan} onResumed={() => { refreshScans(); selectScan(scan.id); }} />
              <Pipeline modules={pipelineModules} warned={warnedModules(events)}
                        states={scan.status === "running" ? moduleStates : settled(moduleStates)} />
              {(scan.status === "running" || scan.status === "queued") && (
                <ScanProgress modules={pipelineModules} states={moduleStates} events={events}
                              onConsole={() => setActiveTab("console")} />
              )}
            </div>

            <SeverityBar rows={tabData.findings} onJump={() => setActiveTab("findings")} />
            <SinceLastScan scan={scan} scans={scans} findings={tabData.findings} />

            <div className="tabs">
              {TABS.map((t) => (
                <button
                  type="button"
                  key={t.key}
                  className={`tab ${activeTab === t.key ? "active" : ""}`}
                  onClick={() => setActiveTab(t.key)}
                  aria-pressed={activeTab === t.key}
                >
                  {t.label}
                  {t.key !== "console" && scan.summary && scan.summary[t.key] !== undefined && (
                    <span className="tab-count">{scan.summary[t.key] ?? 0}</span>
                  )}
                </button>
              ))}
            </div>

            <div className="content">
              {activeTab === "overview" && <ScanOverview scan={scan} findings={tabData.findings} onTab={setActiveTab} />}
              {activeTab === "console" && <Console events={events} endRef={consoleEndRef} />}
              {activeTab === "assets" && <AssetsTable rows={tabData.assets} scanId={scan.id} />}
              {activeTab === "urls" && <UrlsTable rows={tabData.urls} />}
              {activeTab === "technologies" && <TechTable rows={tabData.technologies} />}
              {activeTab === "findings" && (
                <FindingsTable rows={tabData.findings} onChanged={() => loadTabData(scan.id, "findings", true)} />
              )}
              {activeTab === "screenshots" && <Screenshots rows={tabData.screenshots} />}
              {activeTab === "parameters" && <ParamsTable rows={tabData.parameters} />}
              {activeTab === "intel" && (
                <IntelView scanId={scan.id} guide={guide} refreshKey={intelRefresh} onSearch={openSearch}
                           jsInfo={jsModuleInfo(events, pipelineModules, scan.status)} />
              )}
              {activeTab === "secrets" && <SecretsView findings={tabData.findings} scanId={scan.id} guide={guide} />}
            </div>
          </>
        )}
          </ScanDrawer>
        )}
        </ErrorBoundary>
      </main>
    </div>
  );
}

// ==================== navigation icons ====================

// 16px stroke icons; the label beside each one carries the meaning.
const ICON_PATHS = {
  overview: "M3 3h7v7H3zM14 3h7v4h-7zM14 11h7v10h-7zM3 14h7v7H3z",
  findings: "M12 3l9 16H3zM12 10v4M12 17h.01",
  scans: "M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M12 7v5l3 2",
  search: "M11 4a7 7 0 1 0 0 14a7 7 0 1 0 0-14M20 20l-4-4",
  rules: "M4 6h16M4 12h10M4 18h6",
  monitors: "M2 12h4l3-7 4 14 3-7h6",
};

function Icon({ name }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" fill="none"
         stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d={ICON_PATHS[name]} />
    </svg>
  );
}

// ==================== scan actions (rescan, monitoring, export) ====================
