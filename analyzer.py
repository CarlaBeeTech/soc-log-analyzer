#!/usr/bin/env python3
"""
SOC Log Analyzer & Threat Detection Tool
------------------------------------------
Parses Linux syslog (auth.log style) and Windows Event Log CSV exports,
runs a library of MITRE ATT&CK-mapped detection rules, and generates a
dark-themed standalone HTML report.

Zero external dependencies - pure Python 3 standard library.

Author: Carla Butler | CMB Enterprise Group LLC
"""

import argparse
import csv
import html
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

# --------------------------------------------------------------------------
# MITRE ATT&CK reference (v14) for the techniques this tool detects
# --------------------------------------------------------------------------
MITRE = {
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1078":     ("Valid Accounts", "Defense Evasion / Persistence"),
    "T1548.003": ("Abuse Elevation Control: Sudo and Sudo Caching", "Privilege Escalation"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1098":     ("Account Manipulation", "Persistence"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1027":     ("Obfuscated Files or Information", "Defense Evasion"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "Execution / Persistence"),
    "T1218":     ("System Binary Proxy Execution (LOLBin)", "Defense Evasion"),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
    "T1071.001": ("Application Layer Protocol: Web Protocols (C2)", "Command and Control"),
}

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


class Finding:
    def __init__(self, timestamp, severity, technique_id, title, source, account,
                 evidence, source_file):
        self.timestamp = timestamp
        self.severity = severity
        self.technique_id = technique_id
        self.technique_name, self.tactic = MITRE.get(technique_id, ("Unknown", "Unknown"))
        self.title = title
        self.source = source        # IP / host
        self.account = account
        self.evidence = evidence
        self.source_file = source_file

    def sort_key(self):
        return (SEVERITY_ORDER.get(self.severity, 9), self.timestamp or "")


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------

LINUX_LINE_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:]+):\s*(?P<msg>.*)$"
)

def parse_linux_syslog(path):
    """Yields dicts: {timestamp, host, process, message, raw}"""
    year = datetime.now().year
    rows = []
    with open(path, "r", errors="replace") as f:
        for raw in f:
            raw = raw.rstrip("\n")
            if not raw.strip():
                continue
            m = LINUX_LINE_RE.match(raw)
            if not m:
                continue
            ts_str = f"{m.group('month')} {m.group('day')} {year} {m.group('time')}"
            try:
                ts = datetime.strptime(ts_str, "%b %d %Y %H:%M:%S")
            except ValueError:
                ts = None
            rows.append({
                "timestamp": ts,
                "host": m.group("host"),
                "process": m.group("proc").strip(),
                "message": m.group("msg").strip(),
                "raw": raw,
            })
    return rows


def parse_windows_csv(path):
    rows = []
    with open(path, "r", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for r in reader:
            ts = None
            for fmt in ("%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
                try:
                    ts = datetime.strptime(r.get("TimeCreated", "").strip(), fmt)
                    break
                except ValueError:
                    continue
            r["_timestamp"] = ts
            rows.append(r)
    return rows


# --------------------------------------------------------------------------
# Linux detections
# --------------------------------------------------------------------------

def detect_linux(rows, source_file):
    findings = []

    # --- Failed SSH logins, grouped by source IP + target user ---
    failed_by_ip = defaultdict(list)      # ip -> list of (ts, user)
    failed_users_by_ip = defaultdict(set) # ip -> set of usernames attempted
    success_after_fail_ips = set()

    fail_re = re.compile(r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port")
    accept_re = re.compile(r"Accepted (password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+) port")

    for r in rows:
        msg = r["message"]
        fm = fail_re.search(msg)
        if fm:
            ip = fm.group("ip")
            user = fm.group("user")
            failed_by_ip[ip].append((r["timestamp"], user))
            failed_users_by_ip[ip].add(user)
            continue

        am = accept_re.search(msg)
        if am and failed_by_ip.get(am.group("ip")):
            success_after_fail_ips.add((am.group("ip"), am.group("user"), r["timestamp"]))

        if "useradd" in r["process"] and "new user" in msg:
            m2 = re.search(r"name=(?P<user>\S+?),", msg)
            findings.append(Finding(
                fmt_ts(r["timestamp"]), "High", "T1136.001",
                "New local user account created",
                r["host"], m2.group("user") if m2 else "unknown",
                r["raw"], source_file))

        if "usermod" in r["process"] and re.search(r"add '.*' to group '(sudo|wheel|admin)'", msg):
            m2 = re.search(r"add '(?P<user>.*)' to group", msg)
            findings.append(Finding(
                fmt_ts(r["timestamp"]), "Critical", "T1098",
                "Account added to privileged group",
                r["host"], m2.group("user") if m2 else "unknown",
                r["raw"], source_file))

        if r["process"].strip() == "sudo":
            m2 = re.search(r"^(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.*)$", msg)
            if m2:
                findings.append(Finding(
                    fmt_ts(r["timestamp"]), "Low", "T1548.003",
                    "Sudo command execution",
                    r["host"], m2.group("user"),
                    r["raw"], source_file))

        if re.search(r"curl .* \| bash|wget .* \| bash", msg):
            findings.append(Finding(
                fmt_ts(r["timestamp"]), "Critical", "T1071.001",
                "Possible C2 payload retrieval via pipe-to-shell",
                r["host"], "root/cron",
                r["raw"], source_file))

        if "auditd" in r["process"] and "exiting" in msg.lower():
            findings.append(Finding(
                fmt_ts(r["timestamp"]), "High", "T1562.001",
                "Audit daemon stopped",
                r["host"], "unknown",
                r["raw"], source_file))

        if "cleared /var/log" in msg or ("rsyslogd" in r["process"] and "cleared" in msg):
            findings.append(Finding(
                fmt_ts(r["timestamp"]), "Critical", "T1070.001",
                "Log file cleared",
                r["host"], "unknown",
                r["raw"], source_file))

    # Brute force: >=5 failed attempts from one IP
    for ip, attempts in failed_by_ip.items():
        if len(attempts) >= 5:
            first_ts, last_ts = attempts[0][0], attempts[-1][0]
            distinct_users = failed_users_by_ip[ip]
            technique = "T1110.003" if len(distinct_users) >= 4 else "T1110.001"
            title = ("Password spray detected (multiple usernames)"
                      if len(distinct_users) >= 4 else
                      "SSH brute-force attempt detected")
            findings.append(Finding(
                fmt_ts(last_ts), "Critical" if len(distinct_users) >= 4 else "High",
                technique, title, ip, ", ".join(sorted(distinct_users)),
                f"{len(attempts)} failed attempts between {fmt_ts(first_ts)} and {fmt_ts(last_ts)}",
                source_file))

    # Successful login following failed attempts from same IP
    for ip, user, ts in success_after_fail_ips:
        findings.append(Finding(
            fmt_ts(ts), "Critical", "T1078",
            "Successful login after failed attempts (possible compromised credentials)",
            ip, user,
            f"Authenticated as '{user}' from {ip} after {len(failed_by_ip[ip])} prior failures",
            source_file))

    return findings


# --------------------------------------------------------------------------
# Windows detections
# --------------------------------------------------------------------------

def detect_windows(rows, source_file):
    findings = []
    failed_4625 = defaultdict(list)  # ip -> list of (ts, account)

    for r in rows:
        eid = r.get("EventID", "").strip()
        ts = r.get("_timestamp")
        account = r.get("AccountName", "unknown")
        src_ip = r.get("SourceIP", "-")
        msg = r.get("Message", "")
        computer = r.get("ComputerName", "unknown")

        if eid == "4625":
            failed_4625[src_ip].append((ts, account))

        elif eid == "4720":
            findings.append(Finding(
                fmt_ts(ts), "High", "T1136.001",
                "New Windows user account created",
                computer, account, msg, source_file))

        elif eid == "4732":
            findings.append(Finding(
                fmt_ts(ts), "Critical", "T1098",
                "Account added to privileged local group",
                computer, account, msg, source_file))

        elif eid == "4104":
            if re.search(r"-enc(odedcommand)?\s+\S+", msg, re.IGNORECASE):
                findings.append(Finding(
                    fmt_ts(ts), "Critical", "T1059.001",
                    "Encoded/obfuscated PowerShell command executed",
                    computer, account, msg, source_file))

        elif eid == "4698":
            findings.append(Finding(
                fmt_ts(ts), "Medium", "T1053.005",
                "Scheduled task created",
                computer, account, msg, source_file))

        elif eid == "1102":
            findings.append(Finding(
                fmt_ts(ts), "Critical", "T1070.001",
                "Windows security audit log cleared",
                computer, account, msg, source_file))

        elif eid == "7036" and re.search(r"(defender|antivirus|firewall).*stopped", msg, re.IGNORECASE):
            findings.append(Finding(
                fmt_ts(ts), "High", "T1562.001",
                "Security service disabled/stopped",
                computer, account, msg, source_file))

        elif eid == "4688":
            if re.search(r"certutil\.exe.*-urlcache|mshta\.exe|regsvr32\.exe.*scrobj", msg, re.IGNORECASE):
                findings.append(Finding(
                    fmt_ts(ts), "Critical", "T1218",
                    "Suspicious LOLBin execution (living-off-the-land binary)",
                    computer, account, msg, source_file))

    for ip, attempts in failed_4625.items():
        if len(attempts) >= 4:
            distinct_accounts = {a for _, a in attempts}
            technique = "T1110.003" if len(distinct_accounts) >= 3 else "T1110.001"
            title = ("Password spray detected across multiple Windows accounts"
                      if len(distinct_accounts) >= 3 else
                      "Repeated failed Windows logon attempts (brute force)")
            first_ts, last_ts = attempts[0][0], attempts[-1][0]
            findings.append(Finding(
                fmt_ts(last_ts), "Critical" if len(distinct_accounts) >= 3 else "High",
                technique, title, ip, ", ".join(sorted(distinct_accounts)),
                f"{len(attempts)} failed logons (Event ID 4625) between {fmt_ts(first_ts)} and {fmt_ts(last_ts)}",
                source_file))

    return findings


def fmt_ts(ts):
    if not ts:
        return "unknown"
    return ts.strftime("%Y-%m-%d %H:%M:%S")


# --------------------------------------------------------------------------
# HTML report
# --------------------------------------------------------------------------

REPORT_CSS = """
:root {
  --bg: #0d1117; --panel: #161b22; --border: #30363d;
  --text: #e6edf3; --muted: #8b949e;
  --critical: #f85149; --high: #f0883e; --medium: #d4a017; --low: #58a6ff;
  --accent: #9E2B1A; --gold: #d4a017;
}
* { box-sizing: border-box; }
body { background: var(--bg); color: var(--text); font-family: -apple-system, Segoe UI, Roboto, sans-serif;
       margin: 0; padding: 0 0 60px 0; }
.header { background: linear-gradient(135deg, #1a1008, #0d1117); border-bottom: 2px solid var(--accent);
          padding: 32px 40px; }
.header h1 { margin: 0 0 6px 0; font-size: 26px; color: #fff; }
.header .sub { color: var(--muted); font-size: 14px; }
.container { max-width: 1100px; margin: 0 auto; padding: 30px 40px; }
.summary-grid { display: flex; gap: 16px; margin-bottom: 30px; flex-wrap: wrap; }
.summary-card { flex: 1; min-width: 140px; background: var(--panel); border: 1px solid var(--border);
                border-radius: 10px; padding: 18px; text-align: center; }
.summary-card .num { font-size: 32px; font-weight: 700; }
.summary-card .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; margin-top: 4px; }
.crit { color: var(--critical); } .highc { color: var(--high); } .medc { color: var(--medium); } .lowc { color: var(--low); }
.meta-bar { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px 18px;
            margin-bottom: 26px; color: var(--muted); font-size: 13px; display: flex; gap: 24px; flex-wrap: wrap; }
.meta-bar b { color: var(--text); }
h2.section-title { font-size: 16px; color: var(--gold); border-bottom: 1px solid var(--border);
                    padding-bottom: 8px; margin-top: 36px; letter-spacing: 0.03em; text-transform: uppercase; }
.finding { background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--muted);
           border-radius: 8px; padding: 16px 18px; margin-bottom: 14px; }
.finding.Critical { border-left-color: var(--critical); }
.finding.High { border-left-color: var(--high); }
.finding.Medium { border-left-color: var(--medium); }
.finding.Low { border-left-color: var(--low); }
.finding-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; flex-wrap: wrap; gap: 8px;}
.finding-title { font-weight: 600; font-size: 15px; }
.badge { font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
.badge.Critical { background: rgba(248,81,73,0.15); color: var(--critical); border: 1px solid var(--critical); }
.badge.High { background: rgba(240,136,62,0.15); color: var(--high); border: 1px solid var(--high); }
.badge.Medium { background: rgba(212,160,23,0.15); color: var(--medium); border: 1px solid var(--medium); }
.badge.Low { background: rgba(88,166,255,0.15); color: var(--low); border: 1px solid var(--low); }
.finding-meta { display: flex; gap: 18px; flex-wrap: wrap; font-size: 12.5px; color: var(--muted); margin-bottom: 10px; }
.finding-meta span b { color: var(--text); font-weight: 500; }
.mitre-tag { display: inline-block; background: rgba(158,43,26,0.18); color: #ff8a70; border: 1px solid var(--accent);
             border-radius: 6px; padding: 2px 8px; font-size: 11.5px; font-family: monospace; margin-right: 6px; }
.evidence { background: #010409; border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px;
            font-family: 'SF Mono', Menlo, monospace; font-size: 12px; color: #9cdcfe; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
footer { text-align: center; color: var(--muted); font-size: 12px; margin-top: 50px; }
"""

def build_html_report(findings, meta):
    sev_counts = defaultdict(int)
    for f in findings:
        sev_counts[f.severity] += 1

    findings_sorted = sorted(findings, key=lambda f: f.sort_key())

    rows_html = []
    for f in findings_sorted:
        rows_html.append(f"""
<div class="finding {f.severity}">
  <div class="finding-top">
    <div class="finding-title">{html.escape(f.title)}</div>
    <div class="badge {f.severity}">{f.severity}</div>
  </div>
  <div class="finding-meta">
    <span><b>Time:</b> {html.escape(f.timestamp)}</span>
    <span><b>Source:</b> {html.escape(str(f.source))}</span>
    <span><b>Account:</b> {html.escape(str(f.account))}</span>
    <span><b>Log:</b> {html.escape(f.source_file)}</span>
  </div>
  <div style="margin-bottom:10px;">
    <span class="mitre-tag">{f.technique_id}</span>
    <span style="color:var(--muted); font-size:12.5px;">{html.escape(f.technique_name)} &middot; {html.escape(f.tactic)}</span>
  </div>
  <div class="evidence">{html.escape(f.evidence)}</div>
</div>""")

    summary_cards = "".join(f"""
<div class="summary-card">
  <div class="num {'crit' if sev=='Critical' else 'highc' if sev=='High' else 'medc' if sev=='Medium' else 'lowc'}">{sev_counts.get(sev,0)}</div>
  <div class="label">{sev}</div>
</div>""" for sev in ["Critical", "High", "Medium", "Low"])

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SOC Log Analyzer Report</title>
<style>{REPORT_CSS}</style>
</head>
<body>
  <div class="header">
    <h1>&#128737;&#65039; SOC Log Analyzer &mdash; Threat Detection Report</h1>
    <div class="sub">CMB Enterprise Group LLC &middot; Generated {meta['generated']}</div>
  </div>
  <div class="container">
    <div class="meta-bar">
      <span>Files scanned: <b>{meta['files']}</b></span>
      <span>Log lines/events parsed: <b>{meta['lines']}</b></span>
      <span>Total findings: <b>{len(findings)}</b></span>
      <span>Detection rules: <b>{len(MITRE)}</b></span>
    </div>
    <div class="summary-grid">{summary_cards}</div>
    <h2 class="section-title">Findings (sorted by severity)</h2>
    {''.join(rows_html) if rows_html else '<p style="color:var(--muted)">No findings detected.</p>'}
    <footer>Generated by SOC Log Analyzer &amp; Threat Detection Tool &middot; MITRE ATT&amp;CK v14 &middot; github.com/CarlaBeeTech</footer>
  </div>
</body>
</html>"""
    return html_doc


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="SOC Log Analyzer & Threat Detection Tool")
    parser.add_argument("logs", nargs="*", help="Path(s) to log file(s). Auto-detects Linux syslog vs Windows CSV.")
    parser.add_argument("-o", "--output", default="report.html", help="Output HTML report path")
    parser.add_argument("--sample", action="store_true", help="Run against bundled sample logs")
    args = parser.parse_args()

    if args.sample or not args.logs:
        base = Path(__file__).parent / "sample_logs"
        log_paths = [base / "linux_auth.log", base / "windows_events.csv"]
    else:
        log_paths = [Path(p) for p in args.logs]

    all_findings = []
    total_lines = 0
    files_scanned = []

    for p in log_paths:
        if not p.exists():
            print(f"[!] Skipping missing file: {p}", file=sys.stderr)
            continue
        files_scanned.append(p.name)
        if p.suffix.lower() == ".csv":
            rows = parse_windows_csv(p)
            total_lines += len(rows)
            all_findings.extend(detect_windows(rows, p.name))
        else:
            rows = parse_linux_syslog(p)
            total_lines += len(rows)
            all_findings.extend(detect_linux(rows, p.name))

    meta = {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "files": ", ".join(files_scanned) if files_scanned else "none",
        "lines": total_lines,
    }

    report = build_html_report(all_findings, meta)
    Path(args.output).write_text(report, encoding="utf-8")

    sev_counts = defaultdict(int)
    for f in all_findings:
        sev_counts[f.severity] += 1

    print(f"[+] Parsed {total_lines} log lines/events from {len(files_scanned)} file(s)")
    print(f"[+] {len(all_findings)} findings: "
          f"{sev_counts.get('Critical',0)} Critical, {sev_counts.get('High',0)} High, "
          f"{sev_counts.get('Medium',0)} Medium, {sev_counts.get('Low',0)} Low")
    print(f"[+] Report written to {args.output}")


if __name__ == "__main__":
    main()
