#!/usr/bin/env python3
"""Offline safety/order gate & optional online URL/false-positive auditor for Shadowrocket config."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

EXPECTED_GROUPS = ("⚡ 冲浪影音", "📺 哔哩哔哩", "🧋 港澳台节点")
BUILTIN_POLICIES = {"DIRECT", "PROXY", "REJECT", "REJECT-DROP"}

LAYER1_BEFORE_AWAVENUE = (
    "alipay.com",
    "alipayhk.com",
    "tenpay.com",
    "icbc.com.cn",
    "ccb.com",
    "cmbchina.com",
    "boc.cn",
    "abchina.com",
    "95516.com",
    "12306.cn",
    "wcp.taobao.com",
    "amdcopen.m.taobao.com",
    "guide-acs.meituan.com",
)

LAYER3A_BEFORE_SURF = (
    r"^DOMAIN-SUFFIX,grok\.com,PROXY$",
    r"^DOMAIN-SUFFIX,x\.ai,PROXY$",
    r"^DOMAIN,accounts\.google\.com,PROXY$",
    r"non_ip/ai\.conf,PROXY$",
    r"OpenAI\.list,PROXY$",
    r"Claude\.list,PROXY$",
    r"Gemini\.list,PROXY$",
)

LAYER3D_BETWEEN_SURF_AND_GEOIP = (
    r"Google\.list,PROXY$",
    r"GitHub\.list,PROXY$",
    r"Steam\.list,PROXY$",
    r"non_ip/global\.conf,PROXY$",
)

FORBIDDEN_ACTIVE_PATTERNS = (
    (r"\b(ca-p12|ca-passphrase|update-url)\s*=", "forbidden directive (ca-p12 / ca-passphrase / update-url)"),
    (r"BEGIN\s+[A-Z0-9\s]*PRIVATE KEY", "embedded private key"),
)

HYGIENE_FORBIDDEN_RULES = (
    r"us-west-2\.amazonaws\.com",
    r"digicert\.com",
    r"onetrust\.com",
    r"cookielaw\.org",
    r"googlevideo\.com.*UDP",
    r"^DOMAIN-SUFFIX,qq\.com,DIRECT$",
)

SENSITIVE_KEYWORDS = (
    "openai",
    "chatgpt",
    "anthropic",
    "claude",
    "accounts.google",
    "gemini.google",
    "alipay",
    "icbc",
    "ccb.",
    "cmbchina",
    "boc.cn",
    "abchina",
    "95516",
    "tenpay",
    "weixin",
    "12306",
    "chinatax",
    "taobao",
    "meituan",
)

# Known intended ad/telemetry subdomains inside AWAvenue-Ads-Rule (logged as INFO, not FAIL)
EXPECTED_AD_TELEMETRY_DOMAINS = {
    "adashbc.ut.taobao.com",
    "adashx.m.taobao.com",
    "adashxgc.ut.taobao.com",
    "h-adashx.ut.taobao.com",
    "audid-api.taobao.com",
    "umengacs.m.taobao.com",
    "umengjmacs.m.taobao.com",
    "data-sdk-uuid-log.d.meituan.net",
}


class Checker:
    def __init__(self) -> None:
        self.errors = 0

    def ok(self, msg: str) -> None:
        print(f"[PASS] {msg}")

    def info(self, msg: str) -> None:
        print(f"[INFO] {msg}")

    def fail(self, msg: str) -> None:
        print(f"[FAIL] {msg}")
        self.errors += 1

    def check(self, cond: bool, msg: str) -> None:
        if cond:
            self.ok(msg)
        else:
            self.fail(msg)


def parse_policy(rule: str) -> str | None:
    m = re.match(r"^AND,\(.+\),([^,]+)$", rule)
    if m:
        return m.group(1).strip()
    parts = [p.strip() for p in rule.split(",")]
    if not parts:
        return None
    if parts[0] == "FINAL" and len(parts) >= 2:
        return parts[1]
    if len(parts) >= 3:
        return parts[2]
    return None


def find_rule_index(rules: list[str], pattern: str) -> int:
    rx = re.compile(pattern)
    for idx, line in enumerate(rules):
        if rx.search(line):
            return idx
    return -1


def extract_layer1_direct_domains(rules: list[str], end_idx: int) -> tuple[set[str], set[str]]:
    exact: set[str] = set()
    suffix: set[str] = set()
    for line in rules[:end_idx]:
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 3 or parts[2] != "DIRECT":
            continue
        if parts[0] == "DOMAIN":
            exact.add(parts[1].lower())
        elif parts[0] == "DOMAIN-SUFFIX":
            suffix.add(parts[1].lower())
    return exact, suffix


def is_covered_by_layer1(domain: str, exact: set[str], suffix: set[str]) -> bool:
    d = domain.lower()
    if d in exact:
        return True
    for s in suffix:
        if d == s or d.endswith("." + s):
            return True
    return False


def _map_to_github_endpoint(url: str) -> tuple[str, str] | None:
    m_raw = re.match(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$", url)
    if m_raw:
        owner, repo, ref, path = m_raw.groups()
        return f"repos/{owner}/{repo}/contents/{path}?ref={ref}", "gh-api"
    m_skk = re.match(r"^https://ruleset\.skk\.moe/(.+)$", url)
    if m_skk:
        path = m_skk.group(1)
        return (
            f"repos/SukkaLab/ruleset.skk.moe/contents/{path}?ref=master",
            "gh-api-mirror:SukkaLab/ruleset.skk.moe",
        )
    return None


def _fetch_via_gh_api(endpoint: str, timeout: int = 15) -> str:
    gh_bin = shutil.which("gh")
    if not gh_bin:
        raise RuntimeError("gh CLI not found")
    proc = subprocess.run(
        [gh_bin, "api", "-H", "Accept: application/vnd.github.raw+json", endpoint],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"gh api exited {proc.returncode}")
    return proc.stdout


def _fetch_via_github_http(endpoint: str, timeout: int = 15) -> str:
    api_url = f"https://api.github.com/{endpoint}"
    api_req = urllib.request.Request(
        api_url,
        headers={
            "User-Agent": "verify_conf.py/1.0",
            "Accept": "application/vnd.github.raw+json",
        },
    )
    with urllib.request.urlopen(api_req, timeout=timeout) as api_resp:
        if api_resp.status != 200:
            raise RuntimeError(f"GitHub API HTTP {api_resp.status}")
        return api_resp.read().decode("utf-8", errors="replace")


def fetch_url(url: str, timeout: int = 15, prefer_gh: bool = False) -> tuple[str, str]:
    mapped = _map_to_github_endpoint(url)
    if prefer_gh and mapped and shutil.which("gh"):
        try:
            return _fetch_via_gh_api(mapped[0], timeout), mapped[1]
        except (RuntimeError, subprocess.TimeoutExpired):
            pass

    req = urllib.request.Request(url, headers={"User-Agent": "verify_conf.py/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            return resp.read().decode("utf-8", errors="replace"), "direct"
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as direct_exc:
        if mapped:
            try:
                return _fetch_via_gh_api(mapped[0], timeout), mapped[1]
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
            try:
                http_label = (
                    "github-api-http"
                    if mapped[1] == "gh-api"
                    else "github-api-mirror:SukkaLab/ruleset.skk.moe"
                )
                return _fetch_via_github_http(mapped[0], timeout), http_label
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError, RuntimeError):
                pass
        raise RuntimeError(str(direct_exc)) from direct_exc


def run_offline_checks(conf_path: Path, checker: Checker) -> tuple[list[str], list[tuple[str, str]]]:
    print(f"=== Offline checks: {conf_path} ===")
    raw_bytes = conf_path.read_bytes()
    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    checker.check(not has_bom, f"UTF-8 without BOM ({len(raw_bytes)} bytes)")

    text = raw_bytes.decode("utf-8")
    lines = text.splitlines()

    # Check active directives for secrets/update-url
    for pat, label in FORBIDDEN_ACTIVE_PATTERNS:
        rx = re.compile(pat, re.IGNORECASE)
        hits = [
            f"L{i + 1}: {ln}"
            for i, ln in enumerate(lines)
            if not ln.lstrip().startswith("#") and rx.search(ln)
        ]
        checker.check(len(hits) == 0, f"0 active matches for {label} (found: {len(hits)})")

    # Zero Taiwan flag emoji
    tw_flag = "\U0001f1f9\U0001f1fc"
    checker.check(tw_flag not in text, "0 occurrences of Taiwan flag emoji")

    section = ""
    defined_groups: dict[str, str] = {}
    rule_entries: list[str] = []
    rule_sets: list[tuple[str, str]] = []
    referenced_policies: set[str] = set()

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        sec_m = re.match(r"^\[(.+)\]$", line)
        if sec_m:
            section = sec_m.group(1).strip()
            continue

        if section == "Proxy Group":
            if "=" in line:
                name, body = line.split("=", 1)
                name = name.strip()
                body = body.strip()
                defined_groups[name] = body
                rf = re.search(r"policy-regex-filter=([^,]+)(.*)$", body)
                if rf:
                    checker.check(
                        rf.group(2) == "",
                        f"No extra comma after policy-regex-filter for group '{name}'",
                    )
        elif section == "Rule":
            rule_entries.append(line)
            pol = parse_policy(line)
            if pol:
                referenced_policies.add(pol)
            if line.startswith("RULE-SET,"):
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 3:
                    rule_sets.append((parts[1], parts[2]))

    checker.check(
        tuple(defined_groups.keys()) == EXPECTED_GROUPS,
        f"Exactly 3 policy groups match {EXPECTED_GROUPS} (actual: {tuple(defined_groups.keys())})",
    )

    bili_body = defined_groups.get("📺 哔哩哔哩", "")
    bili_items = [p.strip() for p in bili_body.split(",")]
    checker.check(
        "DIRECT" in bili_items and "policy-regex-filter=" not in bili_body,
        f"Bilibili group keeps DIRECT without policy-regex-filter (actual: '{bili_body}')",
    )

    allowed = BUILTIN_POLICIES | set(defined_groups.keys())
    invalid = sorted(p for p in referenced_policies if p not in allowed)
    checker.check(len(invalid) == 0, f"All referenced policies are valid (invalid: {invalid})")

    # IP-CIDR / IP-CIDR6 must carry no-resolve
    ip_lines = [r for r in rule_entries if re.match(r"^IP-CIDR6?,", r)]
    ip_missing = [r for r in ip_lines if not re.search(r",no-resolve\s*$", r)]
    checker.check(
        len(ip_missing) == 0,
        f"All {len(ip_lines)} IP-CIDR/IP-CIDR6 rules carry no-resolve (missing: {len(ip_missing)})",
    )

    # Layer ordering assertions
    awa_idx = find_rule_index(rule_entries, r"AWAvenue-Ads-Rule")
    checker.check(awa_idx > 0, f"Found AWAvenue-Ads-Rule at rule index {awa_idx}")

    for dom in LAYER1_BEFORE_AWAVENUE:
        idx = find_rule_index(rule_entries, rf"^DOMAIN(?:-SUFFIX)?,{re.escape(dom)},DIRECT$")
        checker.check(
            0 <= idx < awa_idx,
            f"Layer 1 '{dom}' DIRECT appears before AWAvenue ({idx} < {awa_idx})",
        )

    yt_idx = find_rule_index(rule_entries, r"YouTube\.list")
    tw_idx = find_rule_index(rule_entries, r"Twitter\.list")
    first_surf = min(i for i in (yt_idx, tw_idx) if i >= 0) if (yt_idx >= 0 or tw_idx >= 0) else -1
    checker.check(first_surf > 0, f"Found surf lists (YouTube={yt_idx}, Twitter={tw_idx})")

    for pat in LAYER3A_BEFORE_SURF:
        idx = find_rule_index(rule_entries, pat)
        checker.check(
            0 <= idx < first_surf,
            f"Layer 3A '{pat}' appears before surf lists ({idx} < {first_surf})",
        )

    last_surf = -1
    for i, r in enumerate(rule_entries):
        if r.endswith("⚡ 冲浪影音"):
            last_surf = i
    geoip_idx = find_rule_index(rule_entries, r"^GEOIP,CN,DIRECT$")
    checker.check(
        0 <= last_surf < geoip_idx,
        f"GEOIP,CN,DIRECT ({geoip_idx}) appears after last surf rule ({last_surf})",
    )

    for pat in LAYER3D_BETWEEN_SURF_AND_GEOIP:
        idx = find_rule_index(rule_entries, pat)
        checker.check(
            last_surf < idx < geoip_idx,
            f"Layer 3D '{pat}' between surf ({last_surf}) and GEOIP ({geoip_idx}): {idx}",
        )

    last_rule = rule_entries[-1] if rule_entries else ""
    checker.check(last_rule == "FINAL,PROXY", f"Final rule is FINAL,PROXY (actual: '{last_rule}')")

    # Hygiene checks
    for pat in HYGIENE_FORBIDDEN_RULES:
        rx = re.compile(pat, re.IGNORECASE)
        hits = [r for r in rule_entries if rx.search(r)]
        checker.check(len(hits) == 0, f"Hygiene: 0 rules match '{pat}' (found: {len(hits)})")

    return rule_entries, rule_sets


def run_online_checks(
    rule_entries: list[str],
    rule_sets: list[tuple[str, str]],
    checker: Checker,
    prefer_gh: bool = False,
) -> None:
    print(f"\n=== Online URL & false-positive checks ({len(rule_sets)} RULE-SETs) ===")
    awa_idx = find_rule_index(rule_entries, r"AWAvenue-Ads-Rule")
    exact_l1, suffix_l1 = extract_layer1_direct_domains(rule_entries, max(awa_idx, 0))
    source_counts: dict[str, int] = {}

    for url, policy in rule_sets:
        try:
            body, source = fetch_url(url, prefer_gh=prefer_gh)
        except Exception as exc:
            checker.fail(f"Fetch failed for {url}: {exc}")
            continue

        source_counts[source] = source_counts.get(source, 0) + 1
        stripped = body.lstrip().lower()
        is_html = stripped.startswith("<!doctype html") or stripped.startswith("<html")
        valid_lines = [
            ln.strip()
            for ln in body.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        checker.check(
            bool(valid_lines) and not is_html,
            f"URL OK [{source}] ({len(valid_lines)} rules, not HTML): {url}",
        )

        # Check no-resolve inside remote IP-CIDR / IP-CIDR6 rules
        ip_lines = [ln for ln in valid_lines if re.match(r"^IP-CIDR6?,", ln)]
        ip_missing = [ln for ln in ip_lines if "no-resolve" not in ln]
        if ip_lines:
            checker.check(
                len(ip_missing) == 0,
                f"Remote IP-CIDR/IP-CIDR6 no-resolve check ({len(ip_lines)} rules): {url}",
            )

        # False-positive scan for REJECT / REJECT-DROP lists
        if policy in ("REJECT", "REJECT-DROP"):
            uncovered: list[str] = []
            for ln in valid_lines:
                parts = [p.strip() for p in ln.split(",")]
                if len(parts) < 2 or parts[0] not in ("DOMAIN", "DOMAIN-SUFFIX"):
                    continue
                dom = parts[1].lower()
                if not any(kw in dom for kw in SENSITIVE_KEYWORDS):
                    continue
                if is_covered_by_layer1(dom, exact_l1, suffix_l1):
                    checker.info(f"Sensitive domain protected by Layer 1 DIRECT: {dom}")
                elif dom in EXPECTED_AD_TELEMETRY_DOMAINS:
                    checker.info(f"Expected ad-telemetry block in {url.rsplit('/', 1)[-1]}: {dom}")
                else:
                    uncovered.append(ln)
            checker.check(
                len(uncovered) == 0,
                f"No uncovered sensitive hits in {url} (uncovered: {uncovered})",
            )

    if source_counts:
        summary = ", ".join(f"{src}={cnt}" for src, cnt in sorted(source_counts.items()))
        checker.info(f"Fetch source summary: {summary}")
    mirror_hits = sum(cnt for src, cnt in source_counts.items() if "mirror:SukkaLab" in src)
    if mirror_hits:
        checker.info(
            f"{mirror_hits} ruleset.skk.moe URL(s) verified via official mirror SukkaLab/ruleset.skk.moe@master "
            "(direct Cloudflare HTTP reachability not confirmed in this fetch)."
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Shadowrocket configuration safety and ordering.")
    default_conf = Path(__file__).resolve().parent.parent / "Shadowrocket_安全分流去广告.conf"
    parser.add_argument("--conf", type=Path, default=default_conf, help="Path to Shadowrocket .conf file")
    parser.add_argument(
        "--check-urls",
        action="store_true",
        help="Also fetch every RULE-SET URL to verify health, no-resolve, and sensitive false positives",
    )
    parser.add_argument(
        "--prefer-gh",
        action="store_true",
        help="Prefer authenticated `gh api` (and SukkaLab mirror) before direct HTTP when using --check-urls",
    )
    args = parser.parse_args()

    checker = Checker()
    rule_entries, rule_sets = run_offline_checks(args.conf, checker)
    if args.check_urls:
        run_online_checks(rule_entries, rule_sets, checker, prefer_gh=args.prefer_gh)

    print(f"\nTOTAL ERRORS: {checker.errors}")
    if checker.errors == 0:
        print("ALL CHECKS PASSED" if args.check_urls else "ALL OFFLINE CHECKS PASSED")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
