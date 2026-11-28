"""Maps profile module names -> ReconModule classes, and loads profiles.yaml."""
from __future__ import annotations

from pathlib import Path

import yaml

from app.modules.subfinder import SubfinderModule
from app.modules.crtsh import CrtshModule
from app.modules.dnsx import DnsxModule
from app.modules.naabu import NaabuModule, PassivePortsModule
from app.modules.tls_audit import TlsAuditModule
from app.modules.asn_discovery import AsnDiscoveryModule
from app.modules.subdomain_takeover import SubdomainTakeoverModule
from app.modules.cloud_bucket_enum import CloudBucketEnumModule
from app.modules.github_dorker import GithubDorkerModule
from app.modules.apk_discovery import ApkDiscoveryModule
from app.modules.httpx_module import HttpxModule
from app.modules.katana_module import KatanaModule
from app.modules.gau_module import GauModule
from app.modules.waybackurls_module import WaybackUrlsModule
from app.modules.wayback_diff import WaybackDiffModule
from app.modules.js_analysis_module import JavascriptAnalysisModule
from app.modules.ffuf_bruteforce import FfufBruteforceModule
from app.modules.auth_mapper import AuthMapperModule
from app.modules.interesting_mapper import InterestingMapperModule
from app.modules.cors_checker import CorsCheckerModule
from app.modules.param_discovery import ParamDiscoveryModule
from app.modules.gowitness_module import GowitnessModule
from app.modules.screenshot_intelligence import ScreenshotIntelligenceModule
from app.modules.prioritization import CvePrioritizationModule, PrioritizationModule
from app.modules.nuclei_module import CveWatchModule, NucleiDastModule, NucleiModule
from app.modules.api_discovery import ApiDiscoveryModule
from app.modules.js_exposure import JsExposureModule
from app.modules.scan_inputs import CodeInputModule, InputUrlsModule
from app.modules.nerva import NervaModule
from app.modules.retire_js import RetireJsModule
from app.modules.alterx import AlterxModule
from app.modules.wafw00f import Wafw00fModule
from app.modules.dalfox import DalfoxModule
from app.modules.git_dumper import GitDumperModule
from app.modules.vulnx import VulnxModule
from app.modules.eol_check import EolCheckModule
from app.modules.waymore import WaymoreModule
from app.modules.graphql_cop import GraphqlCopModule

MODULE_REGISTRY = {
    "subfinder":            SubfinderModule,
    "crtsh":                CrtshModule,
    "dnsx":                 DnsxModule,
    "naabu":                NaabuModule,
    "passive_ports":        PassivePortsModule,
    "tls_audit":            TlsAuditModule,
    "asn_discovery":        AsnDiscoveryModule,
    "subdomain_takeover":   SubdomainTakeoverModule,
    "cloud_bucket_enum":    CloudBucketEnumModule,
    "github_dorker":        GithubDorkerModule,
    "apk_discovery":        ApkDiscoveryModule,
    "httpx":                HttpxModule,
    "katana":               KatanaModule,
    "gau":                  GauModule,
    "waybackurls":          WaybackUrlsModule,
    "wayback_diff":         WaybackDiffModule,
    "javascript":           JavascriptAnalysisModule,
    "ffuf_bruteforce":      FfufBruteforceModule,
    "auth_mapper":          AuthMapperModule,
    "interesting_mapper":   InterestingMapperModule,
    "cors_checker":         CorsCheckerModule,
    "param_discovery":      ParamDiscoveryModule,
    "gowitness":            GowitnessModule,
    "screenshot_intelligence": ScreenshotIntelligenceModule,
    "prioritization":       PrioritizationModule,
    "nuclei":               NucleiModule,
    "nuclei_dast":          NucleiDastModule,
    "nerva":                NervaModule,
    "retire_js":            RetireJsModule,
    "alterx":               AlterxModule,
    "wafw00f":              Wafw00fModule,
    "dalfox":               DalfoxModule,
    "git_dumper":           GitDumperModule,
    "vulnx":                VulnxModule,
    "eol_check":            EolCheckModule,
    "waymore":              WaymoreModule,
    "graphql_cop":          GraphqlCopModule,
    "cve_watch":            CveWatchModule,
    "cve_prioritization":   CvePrioritizationModule,
    "api_discovery":        ApiDiscoveryModule,
    "js_exposure":          JsExposureModule,
    "input_urls":           InputUrlsModule,
    "code_input":           CodeInputModule,
}

PROFILES_PATH = Path(__file__).parent / "config" / "profiles.yaml"
MIN_TIMEOUT, MAX_TIMEOUT = 30, 24 * 3600


def apply_timeouts(modules: list, timeouts, where: str) -> None:
    """Per-module time limits (seconds) from a profile or a program file.
    The value replaces the module's default for this scan only."""
    if not timeouts:
        return
    if not isinstance(timeouts, dict):
        raise ValueError(f"{where}: 'timeouts' must map module names to seconds, e.g. {{nuclei: 3600}}")
    by_name = {m.name: m for m in modules}
    for name, seconds in timeouts.items():
        if name not in MODULE_REGISTRY:
            raise ValueError(f"{where}: 'timeouts' names unknown module '{name}'")
        if isinstance(seconds, bool) or not isinstance(seconds, int) or not MIN_TIMEOUT <= seconds <= MAX_TIMEOUT:
            raise ValueError(f"{where}: timeouts.{name} must be whole seconds from {MIN_TIMEOUT} to {MAX_TIMEOUT}")
        if name in by_name:
            by_name[name].timeout = seconds  # instance attribute: the class default is untouched


def load_profiles() -> dict:
    return yaml.safe_load(PROFILES_PATH.read_text())["profiles"]


def load_modules(profile: str) -> list:
    profiles = load_profiles()
    if profile not in profiles:
        available = ", ".join(profiles.keys())
        raise ValueError(f"unknown profile '{profile}'. Available: {available}")

    names = profiles[profile]["modules"]
    unknown = [n for n in names if n not in MODULE_REGISTRY]
    if unknown:
        raise ValueError(f"profile '{profile}' references unknown module(s): {unknown}")

    modules = [MODULE_REGISTRY[name]() for name in names]
    apply_timeouts(modules, profiles[profile].get("timeouts"), f"profile '{profile}'")
    if profiles[profile].get("passive"):
        active = [m.name for m in modules if m.active]
        if active:
            raise ValueError(f"passive profile '{profile}' includes active module(s): {active}")
    return modules
