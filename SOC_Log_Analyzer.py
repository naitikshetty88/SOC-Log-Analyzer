"""
IDT2 Pro SOC Auth Log Analyzer GUI

Modern CustomTkinter GUI with:
- Professional dark/light UI
- Ollama AI toggle controls
- Adjustable app screen size, full-screen mode, and UI scaling
- Threat scoring
- Username enumeration detection
- Optional GeoIP impossible-travel detection
- Combined dashboard showing bar graph, line graph, pie chart, and Top 10 table for the same analysis
- CSV, blacklist, alerts, AI incident summary, investigation timeline, remediation playbooks, and critical-alert exports

Install dependencies:
    pip install customtkinter matplotlib pillow geoip2 requests

Ollama setup:
    ollama pull llama3.2:3b
    ollama serve

Tip:
    If the first AI summary is slow, run this once before opening the GUI:
    ollama run llama3.2:3b

Run:
    python IDT2_Pro_GUI_Ollama_AI_Summary.py
"""

import os
import re
import csv
import threading
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import math
import ipaddress
import json

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import customtkinter as ctk
except ImportError:
    raise SystemExit("Missing dependency: customtkinter. Install with: pip install customtkinter")

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:
    raise SystemExit("Tkinter is required. It is included with most Python installations.")

try:
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    from matplotlib.animation import FuncAnimation
    from matplotlib.backends.backend_pdf import PdfPages
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False

try:
    import geoip2.database
    GEOIP_AVAILABLE = True
except ImportError:
    GEOIP_AVAILABLE = False


# ----------------------------- Detection Engine -----------------------------

def analyze_auth_log(log_file, output_dir, geoip_db_file=None, use_ollama=True, ollama_model='llama3.2:3b', ollama_url='http://localhost:11434/api/generate'):
    os.makedirs(output_dir, exist_ok=True)

    blacklist_file = os.path.join(output_dir, "blacklist.txt")
    csv_file = os.path.join(output_dir, "report.csv")
    alerts_file = os.path.join(output_dir, "alerts.txt")
    ai_summary_file = os.path.join(output_dir, "ai_incident_summary.txt")
    critical_alerts_file = os.path.join(output_dir, "critical_alerts.csv")

    failed_attempts = defaultdict(int)
    failed_timestamps = defaultdict(list)
    successful_logins = defaultdict(list)
    usernames_by_ip = defaultdict(set)
    invalid_usernames_by_ip = defaultdict(set)
    ips_by_username = defaultdict(set)
    line_events = []
    alerts = set()
    critical_events = []
    special_detections_by_ip = defaultdict(set)
    special_detection_counter = Counter()
    ip_event_counter = Counter()
    file_write_events = defaultdict(list)

    timestamp_pattern = re.compile(r'^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})')
    ip_pattern = re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}\b')
    failed_invalid_user_pattern = re.compile(r'Failed password for invalid user\s+(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})')
    failed_valid_user_pattern = re.compile(r'Failed password for\s+(?!invalid user)(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})')
    accepted_user_pattern = re.compile(r'Accepted (?:password|publickey) for\s+(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})')
    firewall_drop_pattern = re.compile(r'Firewall dropped packet SRC=(\d{1,3}(?:\.\d{1,3}){3}).*DPT=(\d+)')
    sudo_fail_pattern = re.compile(r'sudo:.*authentication failure|command not allowed|/etc/shadow|COMMAND=/bin/bash')

    # Generic SOC detection patterns. These support Linux, Windows/Sysmon/EDR-style, firewall, proxy, and AV log snippets.
    sha256_pattern = re.compile(r'\b[a-fA-F0-9]{64}\b')
    md5_pattern = re.compile(r'\b[a-fA-F0-9]{32}\b')
    file_path_pattern = re.compile(r'((?:[A-Za-z]:\\|/)[^\s;\"\']+|[\w.-]+\.(?:exe|dll|ps1|bat|cmd|sh|py|jar|scr|vbs|js|hta|zip|rar|7z|iso|docm|xlsm|pdf))', re.IGNORECASE)
    suspicious_download_pattern = re.compile(r'(download(ed)?|wget|curl|Invoke-WebRequest|iwr\s|certutil\s+-urlcache|bitsadmin|Start-BitsTransfer|browser download|URLDownloadToFile|http[s]?://)', re.IGNORECASE)
    suspicious_file_ext_pattern = re.compile(r'\.(exe|dll|ps1|bat|cmd|sh|scr|vbs|js|hta|jar|iso|docm|xlsm)(\b|$)', re.IGNORECASE)
    malicious_hash_pattern = re.compile(r'(malware|trojan|ransomware|virus|worm|backdoor|eicar|hash match|known bad hash|sha256.*detected|ioc match|quarantined|blocked)', re.IGNORECASE)
    bad_reputation_pattern = re.compile(r'(bad reputation|malicious ip|known malicious|threat intel|ioc hit|blacklisted ip|reputation.*high|reputation.*bad|c2|command and control)', re.IGNORECASE)
    file_deletion_pattern = re.compile(r'(deleted file|file deleted|rm\s+-rf|rm\s+-f|del\s+|erase\s+|Remove-Item|unlink|shred\s+|sdelete|wevtutil\s+cl|Clear-EventLog)', re.IGNORECASE)
    file_write_pattern = re.compile(r'(created file|file created|wrote file|file written|modified file|overwrote|rewrite|replaced file|echo\s+.*>|Out-File|Set-Content|Add-Content)', re.IGNORECASE)
    execution_pattern = re.compile(r'(executed|process created|cmdline=|command line|COMMAND=|chmod\s+\+x|bash\s+|sh\s+|python\s+|powershell|pwsh|cmd\.exe|wscript|cscript|rundll32|regsvr32)', re.IGNORECASE)
    ip_scan_pattern = re.compile(r'(nmap|masscan|zmap|port scan|syn scan|scan detected|network scan|horizontal scan|vertical scan|multiple ports|SYN flood|connection attempts to multiple ports)', re.IGNORECASE)
    privileged_group_pattern = re.compile(r'(added.*(?:admin|administrator|administrators|sudo|wheel|root|domain admins|enterprise admins|privileged|local admins)|member added|group membership changed|usermod\s+-aG\s+(?:sudo|wheel|admin)|net\s+localgroup\s+administrators.*\/add|Add-LocalGroupMember|Add-ADGroupMember)', re.IGNORECASE)

    current_year = datetime.now().year

    def parse_timestamp(line):
        match = timestamp_pattern.search(line)
        if not match:
            return None
        try:
            return datetime.strptime(f"{current_year} {match.group(1)}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None

    def classify_risk(score):
        if score >= 80:
            return "CRITICAL"
        if score >= 60:
            return "HIGH"
        if score >= 30:
            return "MEDIUM"
        return "LOW"

    geoip_reader = None
    if geoip_db_file and GEOIP_AVAILABLE and os.path.exists(geoip_db_file):
        geoip_reader = geoip2.database.Reader(geoip_db_file)
    elif geoip_db_file:
        alerts.add("[INFO] GeoIP requested, but geoip2 is missing or DB path is invalid.")
    else:
        alerts.add("[INFO] GeoIP database not loaded. Impossible travel country detection is limited.")

    def get_geo(ip):
        """Return country and coordinates when a GeoLite2-City database is available.
        Private/internal IPs are marked separately so the GUI can avoid false GeoIP assumptions.
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                return {"country": "Private/Internal", "lat": None, "lon": None}
        except ValueError:
            return {"country": "Unknown", "lat": None, "lon": None}

        if not geoip_reader:
            return {"country": "Unknown", "lat": None, "lon": None}

        try:
            response = geoip_reader.city(ip)
            return {
                "country": response.country.name or "Unknown",
                "lat": response.location.latitude,
                "lon": response.location.longitude,
            }
        except Exception:
            return {"country": "Unknown", "lat": None, "lon": None}

    geo_by_ip = {}
    username_counter = Counter()

    def add_critical_event(timestamp, detection_type, severity, ip, details, raw_line):
        """Record non-SSH critical detections in alerts, timeline, report scoring, and CSV export."""
        clean_details = details[:300]
        event = {
            "time": timestamp.strftime("%Y-%m-%d %H:%M:%S") if timestamp else "Unknown",
            "type": detection_type,
            "severity": severity,
            "ip": ip or "-",
            "details": clean_details,
            "raw": raw_line[:500],
        }
        critical_events.append(event)
        special_detection_counter[detection_type] += 1
        alerts.add(f"[{severity}] {detection_type}: {clean_details}")
        if ip:
            geo_by_ip.setdefault(ip, get_geo(ip))
            ip_event_counter[ip] += 1
            special_detections_by_ip[ip].add(detection_type)
        return event

    def extract_file_candidate(line):
        match = file_path_pattern.search(line)
        return match.group(1) if match else None

    with open(log_file, "r", encoding="utf-8", errors="ignore") as file:
        for raw_line in file:
            line = raw_line.strip()
            if not line:
                continue

            timestamp = parse_timestamp(line)
            event_type = "other"
            ip_for_event = None

            failed_invalid_match = failed_invalid_user_pattern.search(line)
            failed_valid_match = failed_valid_user_pattern.search(line)
            accepted_match = accepted_user_pattern.search(line)
            firewall_match = firewall_drop_pattern.search(line)

            if failed_invalid_match:
                username, ip = failed_invalid_match.groups()
                username_counter[username] += 1
                geo_by_ip.setdefault(ip, get_geo(ip))
                failed_attempts[ip] += 1
                usernames_by_ip[ip].add(username)
                invalid_usernames_by_ip[ip].add(username)
                ips_by_username[username].add(ip)
                if timestamp:
                    failed_timestamps[ip].append(timestamp)
                alerts.add(f"[MEDIUM] Invalid user attempt: username={username}, ip={ip}")
                event_type = "failed"
                ip_for_event = ip

            elif failed_valid_match:
                username, ip = failed_valid_match.groups()
                username_counter[username] += 1
                geo_by_ip.setdefault(ip, get_geo(ip))
                failed_attempts[ip] += 1
                usernames_by_ip[ip].add(username)
                ips_by_username[username].add(ip)
                if timestamp:
                    failed_timestamps[ip].append(timestamp)
                event_type = "failed"
                ip_for_event = ip

            elif accepted_match:
                username, ip = accepted_match.groups()
                username_counter[username] += 1
                geo = geo_by_ip.setdefault(ip, get_geo(ip))
                country = geo["country"]
                successful_logins[ip].append((timestamp, username, country))
                usernames_by_ip[ip].add(username)
                ips_by_username[username].add(ip)
                event_type = "success"
                ip_for_event = ip

            elif firewall_match:
                ip, port = firewall_match.groups()
                geo_by_ip.setdefault(ip, get_geo(ip))
                alerts.add(f"[MEDIUM] Firewall dropped packet: src={ip}, dpt={port}")
                event_type = "firewall_drop"
                ip_for_event = ip

            elif sudo_fail_pattern.search(line):
                alerts.add(f"[HIGH] Suspicious sudo/root activity: {line[:120]}")
                event_type = "sudo_suspicious"

            else:
                ip_match = ip_pattern.search(line)
                if ip_match:
                    ip = ip_match.group()
                    geo_by_ip.setdefault(ip, get_geo(ip))
                    ip_for_event = ip
                    if "Failed password" in line or "authentication failures" in line:
                        failed_attempts[ip] += 1
                        if timestamp:
                            failed_timestamps[ip].append(timestamp)
                        event_type = "failed"
                    elif "Accepted" in line or "Successful login" in line:
                        geo = geo_by_ip.setdefault(ip, get_geo(ip))
                        successful_logins[ip].append((timestamp, "Unknown", geo["country"]))
                        event_type = "success"

            # Additional critical detections across endpoint, proxy, EDR, AV, firewall, and Windows/Linux admin logs.
            lowered = line.lower()
            ip_candidates = ip_pattern.findall(line)
            primary_ip = ip_for_event or (ip_candidates[0] if ip_candidates else None)

            # Suspicious downloads: command-line download tools, suspicious extensions, or explicit download log entries.
            if suspicious_download_pattern.search(line) and (suspicious_file_ext_pattern.search(line) or "http" in lowered or "download" in lowered):
                file_name = extract_file_candidate(line) or "unknown file"
                add_critical_event(timestamp, "Suspicious File Download", "HIGH", primary_ip, f"Suspicious download activity involving {file_name}", line)
                event_type = "suspicious_file_download"
                ip_for_event = primary_ip

            # Known/suspicious file hash detection. Looks for SHA256/MD5 plus AV/EDR/malware language.
            sha_match = sha256_pattern.search(line) or md5_pattern.search(line)
            if sha_match and malicious_hash_pattern.search(line):
                add_critical_event(timestamp, "Suspicious Hash/File Detected", "CRITICAL", primary_ip, f"Suspicious hash detected: {sha_match.group(0)}", line)
                event_type = "suspicious_hash_detected"
                ip_for_event = primary_ip

            # Bad reputation IP access from proxy/firewall/threat-intel logs.
            if bad_reputation_pattern.search(line) and primary_ip:
                add_critical_event(timestamp, "Bad Reputation IP Accessed", "CRITICAL", primary_ip, f"Connection or access involving bad-reputation IP {primary_ip}", line)
                event_type = "bad_reputation_ip"
                ip_for_event = primary_ip

            # File deletion / log clearing / destructive commands.
            if file_deletion_pattern.search(line):
                file_name = extract_file_candidate(line) or "unknown target"
                add_critical_event(timestamp, "Suspicious File Deletion", "HIGH", primary_ip, f"Deletion or log-clearing activity involving {file_name}", line)
                event_type = "file_deletion"
                ip_for_event = primary_ip

            # File write/rewrite followed by execution patterns.
            file_candidate = extract_file_candidate(line)
            if file_candidate and file_write_pattern.search(line):
                file_write_events[file_candidate].append((timestamp, primary_ip, line))
                add_critical_event(timestamp, "File Rewrite/Modification", "MEDIUM", primary_ip, f"File write or rewrite observed: {file_candidate}", line)
                event_type = "file_rewrite"
                ip_for_event = primary_ip

            if file_candidate and execution_pattern.search(line):
                recent_writes = [e for e in file_write_events.get(file_candidate, []) if e[0] and timestamp and timedelta(0) <= timestamp - e[0] <= timedelta(minutes=10)]
                if recent_writes or suspicious_file_ext_pattern.search(file_candidate):
                    add_critical_event(timestamp, "File Rewrite and Execution", "CRITICAL", primary_ip, f"File executed after write/rewrite or suspicious executable launch: {file_candidate}", line)
                    event_type = "file_rewrite_execution"
                    ip_for_event = primary_ip

            # Explicit scan indicators.
            if ip_scan_pattern.search(line) and primary_ip:
                add_critical_event(timestamp, "IP Scan Detected", "HIGH", primary_ip, f"Port/network scanning indicator from {primary_ip}", line)
                event_type = "ip_scan"
                ip_for_event = primary_ip

            # Privileged group membership changes.
            if privileged_group_pattern.search(line):
                add_critical_event(timestamp, "Privileged Group Membership Change", "CRITICAL", primary_ip, "Member added or changed in admin/privileged group", line)
                event_type = "privileged_group_change"
                ip_for_event = primary_ip

            if timestamp:
                line_events.append({"time": timestamp, "type": event_type, "ip": ip_for_event, "raw": line})

    # Impossible travel by same username from different countries within 2 hours.
    impossible_travel_users = set()
    user_success_events = defaultdict(list)
    for ip, events in successful_logins.items():
        for timestamp, username, country in events:
            if timestamp and username != "Unknown":
                user_success_events[username].append((timestamp, ip, country))

    for username, events in user_success_events.items():
        events = sorted(events, key=lambda x: x[0])
        for i in range(len(events) - 1):
            t1, ip1, country1 = events[i]
            t2, ip2, country2 = events[i + 1]
            if country1 != "Unknown" and country2 != "Unknown" and country1 != country2 and t2 - t1 <= timedelta(hours=2):
                impossible_travel_users.add(username)
                alerts.add(f"[CRITICAL] Impossible travel: user={username}, {country1}({ip1}) -> {country2}({ip2}) within 2 hours")

    # Detect scan behavior from repeated firewall drops in a short window.
    firewall_by_ip = defaultdict(list)
    for event in line_events:
        if event.get("type") == "firewall_drop" and event.get("ip") and event.get("time"):
            firewall_by_ip[event["ip"]].append(event["time"])
    for ip, times in firewall_by_ip.items():
        times = sorted(times)
        for i in range(max(0, len(times) - 4)):
            if times[i + 4] - times[i] <= timedelta(minutes=2):
                add_critical_event(times[i + 4], "IP Scan Detected", "HIGH", ip, f"Repeated firewall drops suggest scanning: 5+ drops within 2 minutes from {ip}", "Derived from firewall_drop events")
                break

    blacklisted_ips = []
    report_rows = []
    all_ips = set(failed_attempts.keys()) | set(successful_logins.keys()) | set(usernames_by_ip.keys()) | set(special_detections_by_ip.keys()) | set(ip_event_counter.keys())

    for ip in sorted(all_ips):
        count = failed_attempts.get(ip, 0)
        attempted_user_count = len(usernames_by_ip[ip])
        invalid_user_count = len(invalid_usernames_by_ip[ip])
        brute_force = "NO"
        irregular_pattern = "NO"
        username_enumeration = "NO"
        suspicious_success = "NO"
        impossible_travel = "NO"
        critical_alerts = sorted(special_detections_by_ip.get(ip, set()))
        critical_alert_count = len(critical_alerts)
        risk_score = 0
        notes = []

        if count >= 3:
            brute_force = "YES"
            risk_score += 40
            blacklisted_ips.append(ip)
            notes.append("Repeated failed logins")
            alerts.add(f"[HIGH] Brute force detected from {ip} ({count} attempts)")

        if len(failed_timestamps[ip]) >= 3:
            times = sorted(failed_timestamps[ip])
            for i in range(len(times) - 2):
                if times[i + 2] - times[i] <= timedelta(minutes=2):
                    irregular_pattern = "YES"
                    risk_score += 30
                    blacklisted_ips.append(ip)
                    notes.append("Rapid failures in short time window")
                    alerts.add(f"[HIGH] Rapid failed logins from {ip} (3+ attempts within 2 minutes)")
                    break

        if attempted_user_count >= 5 or invalid_user_count >= 3:
            username_enumeration = "YES"
            risk_score += 30
            blacklisted_ips.append(ip)
            notes.append("Username enumeration")
            alerts.add(f"[HIGH] Username enumeration from {ip}: {attempted_user_count} usernames, {invalid_user_count} invalid usernames")

        if ip in successful_logins and ip in failed_timestamps:
            fail_times = sorted(failed_timestamps[ip])
            success_times = sorted([event[0] for event in successful_logins[ip] if event[0]])
            for success_time in success_times:
                recent_failures = sum(1 for fail_time in fail_times if fail_time <= success_time and success_time - fail_time <= timedelta(minutes=5))
                if recent_failures >= 3:
                    suspicious_success = "YES"
                    irregular_pattern = "YES"
                    risk_score += 25
                    notes.append("Successful login after repeated failures")
                    alerts.add(f"[HIGH] Suspicious login success from {ip} after multiple failures")
                    break

        ip_success_users = {username for _, username, _ in successful_logins.get(ip, [])}
        if ip_success_users & impossible_travel_users:
            impossible_travel = "YES"
            risk_score += 40
            blacklisted_ips.append(ip)
            notes.append("Impossible travel detected for user")

        if critical_alert_count:
            # Critical endpoint/network detections strongly raise priority for the source.
            if any(name in critical_alerts for name in ["Suspicious Hash/File Detected", "Bad Reputation IP Accessed", "File Rewrite and Execution", "Privileged Group Membership Change"]):
                risk_score += 60
            else:
                risk_score += min(50, 20 + (10 * critical_alert_count))
            notes.append("Critical detections: " + ", ".join(critical_alerts))
            blacklisted_ips.append(ip)

        if invalid_user_count > 0:
            risk_score += 10
        if count >= 10:
            risk_score += 20

        risk_score = min(risk_score, 100)
        report_rows.append({
            "IP": ip,
            "Failed_Attempts": count,
            "Unique_Usernames": attempted_user_count,
            "Invalid_Usernames": invalid_user_count,
            "Targeted_Usernames": ", ".join(sorted(usernames_by_ip[ip])) if usernames_by_ip[ip] else "None",
            "Brute_Force": brute_force,
            "Irregular_Pattern": irregular_pattern,
            "Username_Enumeration": username_enumeration,
            "Suspicious_Success": suspicious_success,
            "Impossible_Travel": impossible_travel,
            "Critical_Alert_Count": critical_alert_count,
            "Critical_Alert_Types": ", ".join(critical_alerts) if critical_alerts else "None",
            "Successful_Logins": len(successful_logins.get(ip, [])),
            "Country": geo_by_ip.get(ip, {}).get("country", "Unknown"),
            "Latitude": geo_by_ip.get(ip, {}).get("lat"),
            "Longitude": geo_by_ip.get(ip, {}).get("lon"),
            "Risk_Score": risk_score,
            "Risk_Level": classify_risk(risk_score),
            "Notes": "; ".join(notes) if notes else "None"
        })

    fieldnames = ["IP", "Failed_Attempts", "Successful_Logins", "Unique_Usernames", "Invalid_Usernames", "Targeted_Usernames", "Country", "Latitude", "Longitude", "Brute_Force", "Irregular_Pattern", "Username_Enumeration", "Suspicious_Success", "Impossible_Travel", "Critical_Alert_Count", "Critical_Alert_Types", "Risk_Score", "Risk_Level", "Notes"]

    def generate_rule_based_incident_summaries(rows, alerts):
        """Fallback deterministic incident summaries from detection results."""
        summaries = []
        sorted_rows = sorted(rows, key=lambda x: x.get("Risk_Score", 0), reverse=True)

        for row in sorted_rows:
            ip = row.get("IP", "Unknown")
            failed = row.get("Failed_Attempts", 0)
            targeted = row.get("Targeted_Usernames", "None")
            risk = row.get("Risk_Score", 0)
            level = row.get("Risk_Level", "LOW")
            country = row.get("Country", "Unknown")
            notes = row.get("Notes", "None")

            actions = []
            if row.get("Brute_Force") == "YES":
                actions.append("block or rate-limit the source IP")
                actions.append("review targeted accounts")
                actions.append("rotate affected credentials")
            if row.get("Username_Enumeration") == "YES":
                actions.append("investigate username enumeration and disable exposed default/test accounts")
            if row.get("Suspicious_Success") == "YES":
                actions.append("review successful login sessions immediately")
                actions.append("force password reset and check for persistence")
            if row.get("Impossible_Travel") == "YES":
                actions.append("validate user activity and revoke suspicious sessions")
            if not actions:
                actions.append("monitor the source and correlate with firewall/VPN/SIEM logs")

            action_text = ", ".join(dict.fromkeys(actions))

            if row.get("Brute_Force") == "YES":
                summaries.append(
                    f"Multiple failed SSH logins from {ip} indicate brute-force activity against {targeted} accounts. "
                    f"Risk is {level} ({risk}/100), source location: {country}. Recommended action: {action_text}."
                )
            elif row.get("Username_Enumeration") == "YES":
                summaries.append(
                    f"Source {ip} attempted several usernames ({targeted}), indicating possible username enumeration or password spraying. "
                    f"Risk is {level} ({risk}/100), source location: {country}. Recommended action: {action_text}."
                )
            elif row.get("Suspicious_Success") == "YES":
                summaries.append(
                    f"Source {ip} had a successful login after repeated failures, which may indicate credential compromise. "
                    f"Risk is {level} ({risk}/100), source location: {country}. Recommended action: {action_text}."
                )
            elif row.get("Impossible_Travel") == "YES":
                summaries.append(
                    f"Successful login activity from {ip} is associated with impossible-travel behavior for the same user. "
                    f"Risk is {level} ({risk}/100), source location: {country}. Recommended action: {action_text}."
                )
            elif risk >= 30:
                summaries.append(
                    f"Source {ip} generated suspicious authentication activity with {failed} failed login attempts. "
                    f"Risk is {level} ({risk}/100), notes: {notes}. Recommended action: {action_text}."
                )

        if not summaries:
            summaries.append(
                "No high-confidence brute-force, username-enumeration, suspicious-success, or impossible-travel pattern was detected. "
                "Recommended action: continue monitoring and validate that trusted/internal IP allowlists are correctly configured."
            )

        total_failed = sum(r.get("Failed_Attempts", 0) for r in rows)
        critical_high = sum(1 for r in rows if r.get("Risk_Level") in {"CRITICAL", "HIGH"})
        blacklist_count = sum(1 for r in rows if r.get("Brute_Force") == "YES" or r.get("Username_Enumeration") == "YES" or r.get("Impossible_Travel") == "YES")
        lead = (
            f"Rule-Based Incident Overview: analyzed {len(rows)} source IPs with {total_failed} total failed logins. "
            f"{critical_high} source IPs are HIGH/CRITICAL risk and {blacklist_count} IPs meet blacklist criteria."
        )
        return [lead, ""] + summaries[:25]

    def build_ai_payload(rows, alerts):
        """Build a compact payload for the local AI model.

        This avoids sending the raw log. The model only receives summarized detection results.
        """
        sorted_rows = sorted(rows, key=lambda x: x.get("Risk_Score", 0), reverse=True)
        top_rows = []
        for row in sorted_rows[:15]:
            top_rows.append({
                "ip": row.get("IP"),
                "failed_attempts": row.get("Failed_Attempts"),
                "successful_logins": row.get("Successful_Logins"),
                "targeted_usernames": row.get("Targeted_Usernames"),
                "country": row.get("Country"),
                "brute_force": row.get("Brute_Force"),
                "username_enumeration": row.get("Username_Enumeration"),
                "suspicious_success_after_failures": row.get("Suspicious_Success"),
                "impossible_travel": row.get("Impossible_Travel"),
                "risk_score": row.get("Risk_Score"),
                "risk_level": row.get("Risk_Level"),
                "notes": row.get("Notes"),
            })

        return {
            "total_source_ips": len(rows),
            "total_failed_logins": sum(r.get("Failed_Attempts", 0) for r in rows),
            "high_or_critical_ips": sum(1 for r in rows if r.get("Risk_Level") in {"HIGH", "CRITICAL"}),
            "blacklist_candidate_ips": [
                r.get("IP") for r in sorted_rows
                if r.get("Brute_Force") == "YES" or r.get("Username_Enumeration") == "YES" or r.get("Impossible_Travel") == "YES"
            ],
            "top_risk_sources": top_rows,
            "alerts": list(alerts)[:50],
        }

    def generate_ollama_incident_summary(rows, alerts):
        """Use the locally installed Ollama model as the AI SOC analyst.

        Requires:
            pip install requests
            ollama pull llama3.2:3b
            ollama serve
        """
        if not use_ollama:
            return None
        if not REQUESTS_AVAILABLE:
            return None

        payload = build_ai_payload(rows, alerts)
        prompt = f"""
You are an L2 SOC analyst. Generate a concise but useful incident analysis from the summarized authentication-log detections below.

Do not invent evidence. Use only the provided data.

Return the report in this exact structure:
1. Executive Summary
2. Key Findings
3. Highest Risk Sources
4. Recommended Actions
5. Analyst Notes

Keep it practical and suitable for a SOC PDF report.

Detection Data:
{json.dumps(payload, indent=2)}
"""

        try:
            response = requests.post(
                ollama_url,
                json={
                    "model": ollama_model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": 0.2,
                        "num_predict": 450
                    },
                    "keep_alive": "10m"
                },
                timeout=180
            )
            response.raise_for_status()
            data = response.json()
            ai_text = data.get("response", "").strip()
            if not ai_text:
                return None
            return [
                f"Ollama AI SOC Analyst Summary - model: {ollama_model}",
                "",
                ai_text
            ]
        except Exception as exc:
            alerts.add(f"[INFO] Ollama AI summary unavailable. Falling back to rule-based summary. Reason: {exc}")
            return None

    def generate_ai_incident_summaries(rows, alerts):
        """Generate AI summary with Ollama first, then fall back to rule-based summaries."""
        ollama_summary = generate_ollama_incident_summary(rows, alerts)
        if ollama_summary:
            return ollama_summary

        fallback = generate_rule_based_incident_summaries(rows, alerts)
        return [
            "Local rule-based fallback summary used. Start Ollama or check the model name to enable the AI agent.",
            ""
        ] + fallback

    ai_summaries = generate_ai_incident_summaries(report_rows, sorted(alerts))

    with open(blacklist_file, "w", encoding="utf-8") as f:
        for ip in sorted(set(blacklisted_ips)):
            f.write(ip + "\n")

    with open(csv_file, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(report_rows)

    with open(alerts_file, "w", encoding="utf-8") as f:
        for alert in sorted(alerts):
            f.write(alert + "\n")

    with open(critical_alerts_file, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["time", "type", "severity", "ip", "details", "raw"])
        writer.writeheader()
        writer.writerows(critical_events)

    with open(ai_summary_file, "w", encoding="utf-8") as f:
        f.write("\n".join(ai_summaries))

    return {
        "alerts": sorted(alerts),
        "rows": report_rows,
        "events": sorted(line_events, key=lambda x: x["time"]),
        "blacklist_file": blacklist_file,
        "csv_file": csv_file,
        "alerts_file": alerts_file,
        "critical_alerts_file": critical_alerts_file,
        "critical_events": critical_events,
        "special_detection_counter": special_detection_counter,
        "ai_summary_file": ai_summary_file,
        "ai_summaries": ai_summaries,
        "output_dir": output_dir,
        "username_counter": username_counter,
        "geo_by_ip": geo_by_ip,
    }


# ----------------------------- Modern GUI -----------------------------

class ProSOCGUI(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("IDT2 Pro SOC Auth Log Analyzer")
        self.geometry("1320x820")
        self.minsize(1120, 720)

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.log_path = tk.StringVar()
        self.output_dir = tk.StringVar(value=os.path.join(os.path.expanduser("~"), "Downloads"))
        self.geoip_path = tk.StringVar()
        self.use_ollama_ai = tk.BooleanVar(value=True)
        self.ollama_model = tk.StringVar(value='llama3.2:3b')
        self.ollama_url = tk.StringVar(value='http://localhost:11434/api/generate')
        self.window_size_choice = tk.StringVar(value='Standard')
        self.ui_scale = tk.DoubleVar(value=1.0)
        self.fullscreen_enabled = tk.BooleanVar(value=False)
        self.status = tk.StringVar(value="Ready. Select a log file and run analysis.")
        self.result = None
        self.animation = None

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.bind('<Escape>', lambda _event: self.exit_fullscreen())

        self.build_sidebar()
        self.build_main_panel()

    def build_sidebar(self):
        sidebar = ctk.CTkScrollableFrame(self, width=300, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_rowconfigure(28, weight=1)

        ctk.CTkLabel(sidebar, text="IDT2 Pro", font=ctk.CTkFont(size=26, weight="bold")).grid(row=0, column=0, padx=20, pady=(25, 5), sticky="w")
        ctk.CTkLabel(sidebar, text="SOC Auth Log Analyzer", font=ctk.CTkFont(size=14)).grid(row=1, column=0, padx=20, pady=(0, 20), sticky="w")

        ctk.CTkLabel(sidebar, text="Auth Log", anchor="w").grid(row=2, column=0, padx=20, pady=(8, 0), sticky="ew")
        ctk.CTkEntry(sidebar, textvariable=self.log_path, width=250).grid(row=3, column=0, padx=20, pady=(4, 6), sticky="ew")
        ctk.CTkButton(sidebar, text="Browse Log", command=self.browse_log).grid(row=4, column=0, padx=20, pady=4, sticky="ew")

        ctk.CTkLabel(sidebar, text="Output Folder", anchor="w").grid(row=5, column=0, padx=20, pady=(14, 0), sticky="ew")
        ctk.CTkEntry(sidebar, textvariable=self.output_dir, width=250).grid(row=6, column=0, padx=20, pady=(4, 6), sticky="ew")
        ctk.CTkButton(sidebar, text="Browse Output", command=self.browse_output).grid(row=7, column=0, padx=20, pady=4, sticky="ew")

        ctk.CTkLabel(sidebar, text="GeoIP DB Optional", anchor="w").grid(row=8, column=0, padx=20, pady=(14, 0), sticky="ew")
        ctk.CTkEntry(sidebar, textvariable=self.geoip_path, width=250).grid(row=9, column=0, padx=20, pady=(4, 6), sticky="ew")
        ctk.CTkButton(sidebar, text="Browse GeoIP", command=self.browse_geoip).grid(row=10, column=0, padx=20, pady=4, sticky="ew")

        ctk.CTkLabel(sidebar, text="Ollama AI Agent", anchor="w").grid(row=11, column=0, padx=20, pady=(14, 0), sticky="ew")
        self.ollama_switch = ctk.CTkSwitch(
            sidebar,
            text="Use Ollama AI Summary",
            variable=self.use_ollama_ai,
            command=self.toggle_ollama_settings,
        )
        self.ollama_switch.grid(row=12, column=0, padx=20, pady=(4, 4), sticky="w")

        self.ollama_model_label = ctk.CTkLabel(sidebar, text="Model", anchor="w")
        self.ollama_model_label.grid(row=13, column=0, padx=20, pady=(6, 0), sticky="ew")
        self.ollama_model_entry = ctk.CTkEntry(sidebar, textvariable=self.ollama_model, width=250)
        self.ollama_model_entry.grid(row=14, column=0, padx=20, pady=(4, 4), sticky="ew")
        self.ollama_url_label = ctk.CTkLabel(sidebar, text="Ollama API URL", anchor="w")
        self.ollama_url_label.grid(row=15, column=0, padx=20, pady=(6, 0), sticky="ew")
        self.ollama_url_entry = ctk.CTkEntry(sidebar, textvariable=self.ollama_url, width=250)
        self.ollama_url_entry.grid(row=16, column=0, padx=20, pady=(4, 6), sticky="ew")
        self.test_ollama_button = ctk.CTkButton(sidebar, text="Test Ollama", command=self.test_ollama_thread)
        self.test_ollama_button.grid(row=17, column=0, padx=20, pady=4, sticky="ew")
        self.ollama_option_widgets = [
            self.ollama_model_label,
            self.ollama_model_entry,
            self.ollama_url_label,
            self.ollama_url_entry,
            self.test_ollama_button,
        ]

        ctk.CTkLabel(sidebar, text="Display / Screen", anchor="w").grid(row=18, column=0, padx=20, pady=(16, 0), sticky="ew")
        self.screen_size_menu = ctk.CTkOptionMenu(
            sidebar,
            values=["Compact", "Standard", "Wide", "Fit Screen"],
            variable=self.window_size_choice,
            command=self.apply_screen_preset,
        )
        self.screen_size_menu.grid(row=19, column=0, padx=20, pady=(4, 6), sticky="ew")
        self.scale_label = ctk.CTkLabel(sidebar, text="UI Scale: 100%", anchor="w")
        self.scale_label.grid(row=20, column=0, padx=20, pady=(6, 0), sticky="ew")
        self.scale_slider = ctk.CTkSlider(
            sidebar,
            from_=0.80,
            to=1.25,
            number_of_steps=9,
            variable=self.ui_scale,
            command=self.apply_ui_scale,
        )
        self.scale_slider.grid(row=21, column=0, padx=20, pady=(4, 6), sticky="ew")
        self.fullscreen_switch = ctk.CTkSwitch(
            sidebar,
            text="Full Screen",
            variable=self.fullscreen_enabled,
            command=self.toggle_fullscreen,
        )
        self.fullscreen_switch.grid(row=22, column=0, padx=20, pady=(4, 8), sticky="w")

        ctk.CTkButton(sidebar, text="Run Analysis", height=42, command=self.run_analysis_thread).grid(row=23, column=0, padx=20, pady=(18, 8), sticky="ew")
        ctk.CTkButton(sidebar, text="Open Output Folder", command=self.open_output_folder).grid(row=24, column=0, padx=20, pady=4, sticky="ew")
        ctk.CTkButton(sidebar, text="Export SOC PDF Report", command=self.export_pdf_report).grid(row=25, column=0, padx=20, pady=4, sticky="ew")

        self.theme_switch = ctk.CTkSwitch(sidebar, text="Dark Mode", command=self.toggle_theme)
        self.theme_switch.select()
        self.theme_switch.grid(row=26, column=0, padx=20, pady=(20, 4), sticky="w")

        ctk.CTkLabel(sidebar, text="Tip: Use Esc to exit full screen.", wraplength=250, justify="left").grid(row=27, column=0, padx=20, pady=(6, 0), sticky="w")
        ctk.CTkLabel(sidebar, textvariable=self.status, wraplength=250, justify="left").grid(row=28, column=0, padx=20, pady=20, sticky="sw")

    def build_main_panel(self):
        main = ctk.CTkFrame(self, corner_radius=0)
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(1, weight=1)

        self.cards = ctk.CTkFrame(main)
        self.cards.grid(row=0, column=0, padx=18, pady=(18, 8), sticky="ew")
        card_names = [
            "Total Failed Logins",
            "Unique Attacker IPs",
            "Top Targeted Username",
            "Highest Risk IP",
            "Blacklisted IPs",
            "Suspicious Successful Logins",
        ]
        for i in range(len(card_names)):
            self.cards.grid_columnconfigure(i, weight=1)
        self.metric_labels = {}
        for i, name in enumerate(card_names):
            card = ctk.CTkFrame(self.cards)
            card.grid(row=0, column=i, padx=8, pady=8, sticky="ew")
            ctk.CTkLabel(card, text=name, font=ctk.CTkFont(size=12)).pack(pady=(12, 0))
            label = ctk.CTkLabel(card, text="0", font=ctk.CTkFont(size=20, weight="bold"), wraplength=150)
            label.pack(pady=(0, 12))
            self.metric_labels[name] = label

        self.tabs = ctk.CTkTabview(main)
        self.tabs.grid(row=1, column=0, padx=18, pady=(8, 18), sticky="nsew")
        self.tabs.add("Dashboard")
        self.tabs.add("Summary")
        self.tabs.add("Alerts")
        self.tabs.add("AI Summary")
        self.tabs.add("Investigation Timeline")
        self.tabs.add("Remediation Playbooks")
        self.tabs.add("Blacklist")
        self.tabs.add("GeoIP Map")

        self.build_dashboard_tab()
        self.build_summary_tab()
        self.build_text_tabs()
        self.build_timeline_tab()
        self.build_playbooks_tab()
        self.build_geoip_map_tab()

    def build_dashboard_tab(self):
        tab = self.tabs.tab("Dashboard")
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_columnconfigure(1, weight=1)
        tab.grid_rowconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)

        self.dashboard_frames = {}

        # Top-left: animated bar graph
        bar_frame = ctk.CTkFrame(tab)
        bar_frame.grid(row=0, column=0, padx=(10, 5), pady=(10, 5), sticky="nsew")
        bar_frame.grid_columnconfigure(0, weight=1)
        bar_frame.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(bar_frame, text="Top 10 Risk Scores - Bar Graph", font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, padx=10, pady=(8, 0), sticky="w")
        self.dashboard_frames["bar"] = bar_frame

        # Top-right: line graph
        line_frame = ctk.CTkFrame(tab)
        line_frame.grid(row=0, column=1, padx=(5, 10), pady=(10, 5), sticky="nsew")
        line_frame.grid_columnconfigure(0, weight=1)
        line_frame.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(line_frame, text="Events Over Time - Line Graph", font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, padx=10, pady=(8, 0), sticky="w")
        self.dashboard_frames["line"] = line_frame

        # Bottom-left: pie chart
        pie_frame = ctk.CTkFrame(tab)
        pie_frame.grid(row=1, column=0, padx=(10, 5), pady=(5, 10), sticky="nsew")
        pie_frame.grid_columnconfigure(0, weight=1)
        pie_frame.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(pie_frame, text="Risk Level Distribution - Pie Chart", font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, padx=10, pady=(8, 0), sticky="w")
        self.dashboard_frames["pie"] = pie_frame

        # Bottom-right: Top 10 table
        table_frame = ctk.CTkFrame(tab)
        table_frame.grid(row=1, column=1, padx=(5, 10), pady=(5, 10), sticky="nsew")
        table_frame.grid_columnconfigure(0, weight=1)
        table_frame.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(table_frame, text="Top 10 Highest Risk IPs - Table", font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, padx=10, pady=(8, 0), sticky="w")
        self.dashboard_frames["table"] = table_frame

        self.animations = []

        if MATPLOTLIB_AVAILABLE:
            self.bar_fig = Figure(figsize=(5.8, 3.2), dpi=100)
            self.bar_ax = self.bar_fig.add_subplot(111)
            self.bar_canvas = FigureCanvasTkAgg(self.bar_fig, master=bar_frame)
            self.bar_canvas.get_tk_widget().grid(row=1, column=0, sticky="nsew", padx=10, pady=10)

            self.line_fig = Figure(figsize=(5.8, 3.2), dpi=100)
            self.line_ax = self.line_fig.add_subplot(111)
            self.line_canvas = FigureCanvasTkAgg(self.line_fig, master=line_frame)
            self.line_canvas.get_tk_widget().grid(row=1, column=0, sticky="nsew", padx=10, pady=10)

            self.pie_fig = Figure(figsize=(5.8, 3.2), dpi=100)
            self.pie_ax = self.pie_fig.add_subplot(111)
            self.pie_canvas = FigureCanvasTkAgg(self.pie_fig, master=pie_frame)
            self.pie_canvas.get_tk_widget().grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        else:
            self.bar_canvas = self.line_canvas = self.pie_canvas = None
            for frame in (bar_frame, line_frame, pie_frame):
                ctk.CTkLabel(frame, text="Install matplotlib for charts: pip install matplotlib").grid(row=1, column=0, pady=40)

        columns = ("Rank", "IP", "Risk", "Level", "Failed", "Users", "Invalid")
        self.dashboard_top10_table = ttk.Treeview(table_frame, columns=columns, show="headings", height=9)
        for col in columns:
            self.dashboard_top10_table.heading(col, text=col)
            self.dashboard_top10_table.column(col, width=78, anchor="center")
        self.dashboard_top10_table.column("IP", width=120, anchor="center")
        self.dashboard_top10_table.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)

        self.dashboard_top10_scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.dashboard_top10_table.yview)
        self.dashboard_top10_scrollbar.grid(row=1, column=1, sticky="ns", pady=10)
        self.dashboard_top10_table.configure(yscrollcommand=self.dashboard_top10_scrollbar.set)

    def build_geoip_map_tab(self):
        tab = self.tabs.tab("GeoIP Map")
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(0, weight=1)

        if MATPLOTLIB_AVAILABLE:
            self.map_fig = Figure(figsize=(8, 4.6), dpi=100)
            self.map_ax = self.map_fig.add_subplot(111)
            self.map_canvas = FigureCanvasTkAgg(self.map_fig, master=tab)
            self.map_canvas.get_tk_widget().grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        else:
            self.map_canvas = None
            ctk.CTkLabel(tab, text="Install matplotlib for GeoIP map: pip install matplotlib").grid(row=0, column=0, pady=40)

    def build_summary_tab(self):
        tab = self.tabs.tab("Summary")
        tab.grid_rowconfigure(0, weight=1)
        tab.grid_columnconfigure(0, weight=1)

        columns = ("IP", "Failed", "Success", "Users", "Invalid", "Country", "Brute", "Enum", "SuccessAfterFail", "ImpossibleTravel", "Risk", "Level", "Notes")
        self.tree = ttk.Treeview(tab, columns=columns, show="headings")
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=105, anchor="center")
        self.tree.column("Notes", width=300, anchor="w")
        self.tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)

        scrollbar = ttk.Scrollbar(tab, orient="vertical", command=self.tree.yview)
        scrollbar.grid(row=0, column=1, sticky="ns", pady=10)
        self.tree.configure(yscrollcommand=scrollbar.set)


    def build_timeline_tab(self):
        """Create a chronological investigation timeline table."""
        tab = self.tabs.tab("Investigation Timeline")
        tab.grid_rowconfigure(0, weight=1)
        tab.grid_columnconfigure(0, weight=1)

        columns = ("Time", "Event Type", "Source IP", "Details")
        self.timeline_tree = ttk.Treeview(tab, columns=columns, show="headings")
        for col in columns:
            self.timeline_tree.heading(col, text=col)
            self.timeline_tree.column(col, anchor="w")
        self.timeline_tree.column("Time", width=165, anchor="center")
        self.timeline_tree.column("Event Type", width=150, anchor="center")
        self.timeline_tree.column("Source IP", width=140, anchor="center")
        self.timeline_tree.column("Details", width=780, anchor="w")
        self.timeline_tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)

        scrollbar = ttk.Scrollbar(tab, orient="vertical", command=self.timeline_tree.yview)
        scrollbar.grid(row=0, column=1, sticky="ns", pady=10)
        self.timeline_tree.configure(yscrollcommand=scrollbar.set)

    def build_playbooks_tab(self):
        """Create a remediation playbooks text panel."""
        self.playbooks_text = ctk.CTkTextbox(self.tabs.tab("Remediation Playbooks"), wrap="word")
        self.playbooks_text.pack(fill="both", expand=True, padx=10, pady=10)

    def generate_investigation_timeline(self, result):
        """Build analyst-friendly timeline entries from parsed log events and detection rows."""
        events = sorted(result.get("events", []), key=lambda x: x.get("time"))
        rows_by_ip = {row.get("IP"): row for row in result.get("rows", [])}
        timeline = []

        type_labels = {
            "failed": "Failed Login",
            "success": "Successful Login",
            "firewall_drop": "Firewall Drop",
            "sudo_suspicious": "Suspicious Sudo/Root",
            "suspicious_file_download": "Suspicious File Download",
            "suspicious_hash_detected": "Suspicious Hash/File Detected",
            "bad_reputation_ip": "Bad Reputation IP Accessed",
            "file_deletion": "Suspicious File Deletion",
            "file_rewrite": "File Rewrite/Modification",
            "file_rewrite_execution": "File Rewrite and Execution",
            "ip_scan": "IP Scan Detected",
            "privileged_group_change": "Privileged Group Membership Change",
            "other": "Other Event",
        }

        for event in events:
            event_time = event.get("time")
            ip = event.get("ip") or "-"
            raw = event.get("raw", "")
            event_type = event.get("type", "other")
            label = type_labels.get(event_type, event_type.replace("_", " ").title())

            risk_note = ""
            row = rows_by_ip.get(ip)
            if row:
                risk_note = f" | Risk: {row.get('Risk_Level')} ({row.get('Risk_Score')}/100)"

            timeline.append({
                "time": event_time.strftime("%Y-%m-%d %H:%M:%S") if event_time else "Unknown",
                "type": label,
                "ip": ip,
                "details": f"{raw[:260]}{risk_note}",
            })

        # Add derived detection milestones so the timeline shows conclusions, not only raw events.
        for row in sorted(result.get("rows", []), key=lambda x: x.get("Risk_Score", 0), reverse=True):
            ip = row.get("IP", "Unknown")
            derived = []
            if row.get("Brute_Force") == "YES":
                derived.append(f"Brute-force threshold met: {row.get('Failed_Attempts')} failed attempts")
            if row.get("Username_Enumeration") == "YES":
                derived.append(f"Username enumeration: {row.get('Unique_Usernames')} usernames, {row.get('Invalid_Usernames')} invalid")
            if row.get("Suspicious_Success") == "YES":
                derived.append("Successful login occurred after repeated failures")
            if row.get("Impossible_Travel") == "YES":
                derived.append("Impossible-travel behavior detected")
            if row.get("Critical_Alert_Count", 0):
                derived.append(f"Critical SOC detections: {row.get('Critical_Alert_Types')}")

            for item in derived:
                timeline.append({
                    "time": "Derived Finding",
                    "type": "Detection Finding",
                    "ip": ip,
                    "details": f"{item} | Risk: {row.get('Risk_Level')} ({row.get('Risk_Score')}/100)",
                })

        return timeline

    def generate_remediation_playbooks(self, result):
        """Generate SOC response playbooks based on detections found in the analysis."""
        rows = sorted(result.get("rows", []), key=lambda x: x.get("Risk_Score", 0), reverse=True)
        brute_ips = [r for r in rows if r.get("Brute_Force") == "YES"]
        enum_ips = [r for r in rows if r.get("Username_Enumeration") == "YES"]
        success_ips = [r for r in rows if r.get("Suspicious_Success") == "YES"]
        travel_ips = [r for r in rows if r.get("Impossible_Travel") == "YES"]
        high_ips = [r for r in rows if r.get("Risk_Level") in {"HIGH", "CRITICAL"}]
        critical_events = result.get("critical_events", [])
        critical_types = result.get("special_detection_counter", Counter())

        def ip_list(items):
            if not items:
                return "None detected"
            return ", ".join(f"{r.get('IP')} ({r.get('Risk_Level')} {r.get('Risk_Score')})" for r in items[:10])

        lines = []
        lines.append("REMEDIATION PLAYBOOKS")
        lines.append("Generated from the current authentication-log analysis. Validate business context before blocking internal or trusted IPs.\n")

        lines.append("1. Brute Force / Password Guessing")
        lines.append(f"Affected sources: {ip_list(brute_ips)}")
        lines.extend([
            "- Confirm whether the source IP is trusted, internal, VPN, scanner, or external.",
            "- Block or rate-limit confirmed malicious source IPs at firewall/WAF/VPN/SSH controls.",
            "- Review targeted accounts and force password reset for exposed users.",
            "- Check for successful logins from the same IP within 5-15 minutes after failures.",
            "- Enforce MFA and prefer SSH key-based authentication for privileged users.",
            "- Tune SSH settings: disable root login, reduce MaxAuthTries, and review allowed users.\n",
        ])

        lines.append("2. Username Enumeration / Password Spraying")
        lines.append(f"Affected sources: {ip_list(enum_ips)}")
        lines.extend([
            "- Identify whether default, test, admin, guest, service, or old accounts were targeted.",
            "- Disable unused/default accounts and remove stale service accounts.",
            "- Review authentication logs for the same username across multiple source IPs.",
            "- Add detection for many usernames from one IP and one username from many IPs.",
            "- Consider account lockout/rate-limit controls that do not create denial-of-service risk.\n",
        ])

        lines.append("3. Suspicious Successful Login After Failures")
        lines.append(f"Affected sources: {ip_list(success_ips)}")
        lines.extend([
            "- Treat as possible credential compromise until verified.",
            "- Review session commands, sudo activity, file access, persistence, and lateral movement.",
            "- Revoke active sessions/tokens and rotate credentials for the affected user.",
            "- Check endpoint telemetry and SIEM events around the success timestamp.",
            "- Preserve logs and document the full investigation timeline.\n",
        ])

        lines.append("4. Impossible Travel / GeoIP Anomaly")
        lines.append(f"Affected sources: {ip_list(travel_ips)}")
        lines.extend([
            "- Validate GeoIP accuracy, VPN usage, proxies, and corporate travel context.",
            "- If not expected, revoke sessions and force MFA/password reset.",
            "- Compare login countries, timestamps, device IDs, and user-agent/client details.",
            "- Escalate to incident response if the user confirms the activity was not legitimate.\n",
        ])

        lines.append("5. Suspicious File Download / Malware Hash / File Rewrite Execution")
        lines.append(f"Detected critical events: {sum(critical_types.values()) if critical_types else 0}")
        lines.extend([
            "- Isolate the affected endpoint if malware hash, suspicious execution, or unauthorized download is confirmed.",
            "- Collect file path, SHA256/MD5, parent process, command line, user, hostname, and network connections.",
            "- Search the hash across EDR, SIEM, file shares, email gateway, and proxy logs.",
            "- Quarantine/delete confirmed malicious files using EDR controls, not manual deletion only.",
            "- Review persistence locations, scheduled tasks, startup folders, registry run keys, cron jobs, and services.\n",
        ])

        lines.append("6. Bad Reputation IP Accessed / C2 Indicator")
        lines.extend([
            "- Validate the reputation source and determine whether the connection was inbound or outbound.",
            "- Block confirmed malicious IP/domain/URL at firewall, proxy, DNS, and EDR network controls.",
            "- Identify the internal host/user/process that initiated the connection.",
            "- Hunt for related IOCs: domains, URLs, hashes, JA3/TLS fingerprints, and user agents.\n",
        ])

        lines.append("7. IP Scan Detected")
        lines.extend([
            "- Confirm whether the source is an approved vulnerability scanner or asset-discovery tool.",
            "- If unauthorized, block/rate-limit the source and review targeted hosts/ports.",
            "- Check for follow-on successful logins, exploit attempts, or service banners collected after scanning.",
            "- Create a SIEM correlation rule for repeated denied connections across multiple destination ports.\n",
        ])

        lines.append("8. Privileged Group Membership Change")
        lines.extend([
            "- Treat unexpected admin/sudo/domain-admin additions as CRITICAL until verified.",
            "- Confirm change requester, ticket/change ID, source host, actor account, and timestamp.",
            "- Remove unauthorized membership immediately and reset/revoke sessions for affected accounts.",
            "- Review surrounding login, PowerShell, sudo, and directory-service logs for privilege escalation.\n",
        ])

        lines.append("9. High/Critical Risk Sources")
        lines.append(f"Priority sources: {ip_list(high_ips)}")
        lines.extend([
            "- Prioritize containment for CRITICAL and HIGH risk sources first.",
            "- Add confirmed malicious IPs to blacklist.txt and firewall controls.",
            "- Export report.csv, critical_alerts.csv, and alerts.txt to Splunk/QRadar/Sentinel for correlation.",
            "- Create a ticket with evidence, timeline, affected accounts, action owner, and closure notes.",
        ])

        return lines

    def update_timeline_and_playbooks(self, result):
        """Populate timeline/playbook tabs and export their text artifacts."""
        timeline = self.generate_investigation_timeline(result)
        playbook_lines = self.generate_remediation_playbooks(result)
        result["timeline"] = timeline
        result["playbooks"] = playbook_lines

        if hasattr(self, "timeline_tree"):
            for item in self.timeline_tree.get_children():
                self.timeline_tree.delete(item)
            for entry in timeline[:1000]:
                self.timeline_tree.insert("", "end", values=(
                    entry.get("time", ""),
                    entry.get("type", ""),
                    entry.get("ip", ""),
                    entry.get("details", ""),
                ))

        if hasattr(self, "playbooks_text"):
            self.playbooks_text.delete("1.0", "end")
            self.playbooks_text.insert("end", "\n".join(playbook_lines))

        # Export artifacts alongside the existing CSV/alerts/summary outputs.
        try:
            timeline_file = os.path.join(result.get("output_dir", self.output_dir.get()), "investigation_timeline.csv")
            with open(timeline_file, "w", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=["time", "type", "ip", "details"])
                writer.writeheader()
                writer.writerows(timeline)
            result["timeline_file"] = timeline_file

            playbook_file = os.path.join(result.get("output_dir", self.output_dir.get()), "remediation_playbooks.txt")
            with open(playbook_file, "w", encoding="utf-8") as f:
                f.write("\n".join(playbook_lines))
            result["playbook_file"] = playbook_file
        except Exception:
            pass

    def build_text_tabs(self):
        self.alert_text = ctk.CTkTextbox(self.tabs.tab("Alerts"), wrap="word")
        self.alert_text.pack(fill="both", expand=True, padx=10, pady=10)

        # AI Summary tab is split vertically:
        # left = deterministic rule-based summary used as the Ollama prompt input,
        # right = Ollama-generated SOC analyst summary.
        ai_tab = self.tabs.tab("AI Summary")
        ai_tab.grid_columnconfigure(0, weight=1)
        ai_tab.grid_columnconfigure(1, weight=1)
        ai_tab.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            ai_tab,
            text="Rule-Based Summary / Prompt Input",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, padx=(10, 5), pady=(10, 0), sticky="w")

        ctk.CTkLabel(
            ai_tab,
            text="Ollama AI-Generated Summary",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=1, padx=(5, 10), pady=(10, 0), sticky="w")

        self.ai_prompt_text = ctk.CTkTextbox(ai_tab, wrap="word")
        self.ai_prompt_text.grid(row=1, column=0, sticky="nsew", padx=(10, 5), pady=10)

        self.ai_generated_text = ctk.CTkTextbox(ai_tab, wrap="word")
        self.ai_generated_text.grid(row=1, column=1, sticky="nsew", padx=(5, 10), pady=10)

        # Backward-compatible alias for older code paths. New code writes to
        # ai_prompt_text and ai_generated_text explicitly.
        self.ai_summary_text = self.ai_generated_text

        self.blacklist_text = ctk.CTkTextbox(self.tabs.tab("Blacklist"), wrap="word")
        self.blacklist_text.pack(fill="both", expand=True, padx=10, pady=10)

    def browse_log(self):
        path = filedialog.askopenfilename(title="Select auth.log", filetypes=[("Log files", "*.log *.txt"), ("All files", "*.*")])
        if path:
            self.log_path.set(path)

    def browse_output(self):
        path = filedialog.askdirectory(title="Select output folder")
        if path:
            self.output_dir.set(path)

    def browse_geoip(self):
        path = filedialog.askopenfilename(title="Select GeoLite2-City.mmdb", filetypes=[("MaxMind DB", "*.mmdb"), ("All files", "*.*")])
        if path:
            self.geoip_path.set(path)

    def toggle_theme(self):
        ctk.set_appearance_mode("dark" if self.theme_switch.get() else "light")

    def toggle_ollama_settings(self):
        """Show/hide Ollama settings and switch between local-only and AI-polished summaries."""
        enabled = bool(self.use_ollama_ai.get())
        widgets = getattr(self, "ollama_option_widgets", [])
        for widget in widgets:
            if enabled:
                widget.grid()
            else:
                widget.grid_remove()

        if enabled:
            self.status.set("Ollama AI summary enabled. Rule-based summary will be polished after analysis.")
        else:
            self.status.set("Ollama disabled. The app will use the local rule-based summary only.")

    def apply_screen_preset(self, preset):
        """Resize the application for different screen sizes."""
        self.attributes("-fullscreen", False)
        self.fullscreen_enabled.set(False)

        preset = preset or "Standard"
        if preset == "Compact":
            self.geometry("1120x720")
            self.apply_ui_scale(0.90)
            self.ui_scale.set(0.90)
        elif preset == "Wide":
            self.geometry("1600x900")
            self.apply_ui_scale(1.05)
            self.ui_scale.set(1.05)
        elif preset == "Fit Screen":
            screen_w = self.winfo_screenwidth()
            screen_h = self.winfo_screenheight()
            width = max(1024, screen_w - 80)
            height = max(680, screen_h - 100)
            self.geometry(f"{width}x{height}+20+20")
            self.apply_ui_scale(1.0)
            self.ui_scale.set(1.0)
        else:
            self.geometry("1320x820")
            self.apply_ui_scale(1.0)
            self.ui_scale.set(1.0)

        self.status.set(f"Screen preset applied: {preset}")

    def apply_ui_scale(self, value):
        """Adjust CustomTkinter widget scaling without restarting the app."""
        scale = float(value)
        ctk.set_widget_scaling(scale)
        if hasattr(self, "scale_label"):
            self.scale_label.configure(text=f"UI Scale: {int(scale * 100)}%")

    def toggle_fullscreen(self):
        enabled = bool(self.fullscreen_enabled.get())
        self.attributes("-fullscreen", enabled)
        self.status.set("Full screen enabled. Press Esc to exit." if enabled else "Full screen disabled.")

    def exit_fullscreen(self):
        self.attributes("-fullscreen", False)
        self.fullscreen_enabled.set(False)
        self.status.set("Full screen disabled.")

    def open_output_folder(self):
        path = self.output_dir.get()
        if os.path.isdir(path):
            os.startfile(path) if os.name == "nt" else os.system(f'xdg-open "{path}"')
        else:
            messagebox.showerror("Missing folder", "Output folder does not exist.")

    def run_analysis_thread(self):
        if not self.log_path.get() or not os.path.exists(self.log_path.get()):
            messagebox.showerror("Missing file", "Please select a valid auth.log file.")
            return
        self.status.set("Running analysis...")
        threading.Thread(target=self.run_analysis, daemon=True).start()

    def run_analysis(self):
        """Run the rule-based detection first so the dashboard always updates quickly.

        Ollama can take a while to respond. In the earlier version, the UI waited for
        Ollama inside analyze_auth_log(), so it could look like nothing happened after
        clicking Run Analysis. This version displays the detection results first, then
        generates the Ollama summary in a second background thread.
        """
        try:
            geoip = self.geoip_path.get() if self.geoip_path.get() else None
            result = analyze_auth_log(
                self.log_path.get(),
                self.output_dir.get(),
                geoip,
                use_ollama=False,
                ollama_model=self.ollama_model.get().strip() or "llama3.2:3b",
                ollama_url=self.ollama_url.get().strip() or "http://localhost:11434/api/generate"
            )
            self.after(0, lambda: self.display_results(result))

            if bool(self.use_ollama_ai.get()):
                self.after(0, lambda: self.status.set("Detection complete. Sending rule-based summary to Ollama..."))
                threading.Thread(target=self.generate_ollama_summary_for_result, args=(result,), daemon=True).start()
        except Exception as exc:
            error_message = str(exc)
            self.after(0, lambda msg=error_message: messagebox.showerror("Analysis failed", msg))
            self.after(0, lambda: self.status.set("Analysis failed."))

    def test_ollama_thread(self):
        self.status.set("Testing Ollama connection...")
        threading.Thread(target=self.test_ollama, daemon=True).start()

    def test_ollama(self):
        """Fast health check for Ollama.

        Earlier versions used /api/generate for the test. That can timeout when the
        model is cold-loading. This version checks /api/tags, which confirms that
        the Ollama server is reachable and whether the selected model is installed.
        """
        try:
            if not REQUESTS_AVAILABLE:
                raise RuntimeError("Missing requests package. Install it with: pip install requests")

            generate_url = self.ollama_url.get().strip() or "http://localhost:11434/api/generate"
            base_url = generate_url.replace("/api/generate", "").rstrip("/")
            tags_url = f"{base_url}/api/tags"
            model = self.ollama_model.get().strip() or "llama3.2:3b"

            response = requests.get(tags_url, timeout=8)
            response.raise_for_status()
            data = response.json()
            installed = [m.get("name", "") for m in data.get("models", [])]

            if model in installed:
                msg = f"Ollama is running and model '{model}' is installed."
            else:
                msg = (
                    f"Ollama is running, but model '{model}' was not found.\n\n"
                    f"Installed models: {', '.join(installed) if installed else 'None'}\n\n"
                    f"Run this in CMD/PowerShell:\nollama pull {model}"
                )

            self.after(0, lambda: self.status.set("Ollama test complete."))
            self.after(0, lambda msg=msg: messagebox.showinfo("Ollama test", msg))
        except Exception as exc:
            error_message = str(exc)
            self.after(0, lambda: self.status.set("Ollama test failed."))
            self.after(0, lambda msg=error_message: messagebox.showerror("Ollama test failed", f"{msg}\n\nCheck that Ollama is running. If needed, run: ollama serve"))

    def build_ollama_payload_from_result(self, result):
        """Build a compact Ollama input from the already-generated rule-based summary.

        This avoids sending the full detection dataset to Ollama. The app now:
        1. runs deterministic Python detections,
        2. generates the local rule-based SOC summary,
        3. sends only that short summary + a few metrics to Ollama for polishing.

        This is much faster and prevents long read-timeouts on smaller local models.
        """
        rows = sorted(result.get("rows", []), key=lambda x: x.get("Risk_Score", 0), reverse=True)
        local_summary_lines = [line for line in result.get("ai_summaries", []) if line.strip()]

        # Remove the local/fallback header lines so Ollama receives just the useful analyst content.
        cleaned_summary = []
        skip_phrases = (
            "Local rule-based fallback summary used",
            "Start Ollama",
        )
        for line in local_summary_lines:
            if any(phrase in line for phrase in skip_phrases):
                continue
            cleaned_summary.append(line)

        # Keep the prompt small. Smaller local models can time out on large prompts.
        rule_based_summary = "\n".join(cleaned_summary[:10])

        top_sources = []
        for row in rows[:5]:
            top_sources.append(
                f"{row.get('IP')} | risk={row.get('Risk_Score')} {row.get('Risk_Level')} | "
                f"failed={row.get('Failed_Attempts')} | users={row.get('Targeted_Usernames')} | "
                f"notes={row.get('Notes')}"
            )

        return {
            "rule_based_summary": rule_based_summary,
            "metrics": {
                "total_source_ips": len(rows),
                "total_failed_logins": sum(r.get("Failed_Attempts", 0) for r in rows),
                "high_or_critical_ips": sum(1 for r in rows if r.get("Risk_Level") in {"HIGH", "CRITICAL"}),
                "blacklist_candidate_ips": sum(
                    1 for r in rows
                    if r.get("Brute_Force") == "YES"
                    or r.get("Username_Enumeration") == "YES"
                    or r.get("Impossible_Travel") == "YES"
                ),
                "suspicious_successful_login_ips": sum(1 for r in rows if r.get("Suspicious_Success") == "YES"),
            },
            "top_5_sources": top_sources,
        }

    def generate_ollama_summary_for_result(self, result):
        """Generate the right-panel Ollama summary from the short rule-based prompt.

        v8 hardening:
        - Sends only the rule-based summary/prompt payload.
        - Uses a higher generation budget so the response is not cut off.
        - Requires END_OF_SUMMARY as the final line after the AI-generated output.
        - Validates required sections and final marker placement.
        - Retries once with a more compact prompt if the first answer looks incomplete.
        """
        try:
            if not REQUESTS_AVAILABLE:
                raise RuntimeError("Missing requests package. Install it with: pip install requests")

            model = self.ollama_model.get().strip() or "llama3.2:3b"
            url = self.ollama_url.get().strip() or "http://localhost:11434/api/generate"
            payload = self.build_ollama_payload_from_result(result)

            def normalize_final_marker(text):
                """Keep END_OF_SUMMARY only once, as the final non-empty line."""
                if not text:
                    return ""
                lines = [line.rstrip() for line in text.strip().splitlines()]
                lines_without_marker = [line for line in lines if line.strip() != "END_OF_SUMMARY"]
                cleaned = "\n".join(lines_without_marker).strip()
                if "END_OF_SUMMARY" in text:
                    return f"{cleaned}\n\nEND_OF_SUMMARY".strip()
                return cleaned

            def is_complete_summary(text):
                if not text:
                    return False
                normalized = normalize_final_marker(text)
                required_markers = [
                    "1. Executive Summary",
                    "2. Key Findings",
                    "3. Recommended Actions",
                ]
                has_sections = all(marker in normalized for marker in required_markers)
                last_non_empty_line = ""
                for line in normalized.splitlines():
                    if line.strip():
                        last_non_empty_line = line.strip()
                return has_sections and last_non_empty_line == "END_OF_SUMMARY"

            def call_ollama(prompt_text, num_predict=700, timeout_seconds=300):
                response = requests.post(
                    url,
                    json={
                        "model": model,
                        "prompt": prompt_text,
                        "stream": False,
                        "keep_alive": "10m",
                        "options": {
                            "temperature": 0.1,
                            "top_p": 0.9,
                            "repeat_penalty": 1.1,
                            "num_predict": num_predict,
                            "num_ctx": 4096
                        }
                    },
                    timeout=timeout_seconds
                )
                response.raise_for_status()
                data = response.json()
                return data.get("response", "").strip()

            prompt = f"""
You are an L2 SOC analyst. Rewrite the rule-based incident summary below into a complete, clean SOC analyst summary.

Use only the provided data. Do not invent IPs, usernames, countries, counts, tools, or evidence.
Do not stop halfway. Finish every section. Keep the report concise but complete.

Return EXACTLY this structure. Write the SOC summary first. Then put END_OF_SUMMARY as the final line only, after all AI-generated content. Do not place END_OF_SUMMARY before the summary sections.

1. Executive Summary
- 2 to 3 sentences.

2. Key Findings
- 3 to 5 bullets using the actual IPs/counts/evidence from the input.

3. Recommended Actions
- 4 to 6 practical SOC actions.

END_OF_SUMMARY

Rule-Based Summary and Metrics:
{json.dumps(payload, indent=2)}
"""

            ai_text = normalize_final_marker(call_ollama(prompt, num_predict=700, timeout_seconds=300))

            # If the local model stops early, retry once with a smaller and stricter prompt.
            if not is_complete_summary(ai_text):
                compact_prompt = f"""
Complete the SOC analyst summary using ONLY this rule-based evidence.
You must include all three sections. Put END_OF_SUMMARY only once as the final line after the completed AI summary.
Be concise.

Required structure:
1. Executive Summary
2. Key Findings
3. Recommended Actions
END_OF_SUMMARY

Evidence:
{json.dumps(payload, indent=2)}
"""
                retry_text = normalize_final_marker(call_ollama(compact_prompt, num_predict=800, timeout_seconds=300))
                if retry_text:
                    ai_text = retry_text

            if not ai_text:
                raise RuntimeError("Ollama returned an empty response.")

            completion_note = ""
            if not is_complete_summary(ai_text):
                completion_note = (
                    "\n\n[Note] The local model response may still be incomplete. "
                    "Try warming up Ollama first, using a shorter log sample, or using a stronger model such as llama3.1:8b."
                )

            ai_summaries = [f"Ollama AI SOC Analyst Summary - model: {model}", "", ai_text + completion_note]
            result["ai_summaries"] = ai_summaries
            with open(result["ai_summary_file"], "w", encoding="utf-8") as f:
                f.write("\n".join(ai_summaries))

            self.after(0, lambda: self.update_ai_summary_tab(ai_summaries))
            self.after(0, lambda: self.status.set("Done. Detection results and Ollama AI summary are ready."))
        except Exception as exc:
            fallback_note = f"\n\n[Ollama unavailable] Keeping local rule-based summary. Reason: {exc}"
            try:
                with open(result["ai_summary_file"], "a", encoding="utf-8") as f:
                    f.write(fallback_note)
            except Exception:
                pass
            self.after(0, lambda note=fallback_note: self.append_ai_generated_text(note))
            self.after(0, lambda: self.status.set("Detection complete. Ollama summary unavailable; fallback summary shown."))

    def update_ai_summary_tab(self, ai_summaries):
        """Update only the right-side Ollama output panel."""
        self.ai_generated_text.delete("1.0", "end")
        self.ai_generated_text.insert("end", "\n".join(ai_summaries))

    def update_ai_prompt_panel(self, result):
        """Show the rule-based summary/prompt input on the left side."""
        rule_summary = "\n".join(result.get("ai_summaries", []))
        try:
            prompt_payload = self.build_ollama_payload_from_result(result)
            prompt_preview = (
                "The text below is the deterministic rule-based summary and compact metrics "
                "sent to Ollama for rewriting.\n\n"
                "===== RULE-BASED SUMMARY =====\n"
                f"{rule_summary}\n\n"
                "===== COMPACT OLLAMA PAYLOAD =====\n"
                f"{json.dumps(prompt_payload, indent=2)}"
            )
        except Exception:
            prompt_preview = rule_summary

        self.ai_prompt_text.delete("1.0", "end")
        self.ai_prompt_text.insert("end", prompt_preview)

    def append_ai_generated_text(self, text):
        self.ai_generated_text.insert("end", text)

    def display_results(self, result):
        self.result = result
        rows = sorted(result["rows"], key=lambda x: x["Risk_Score"], reverse=True)
        alerts = result["alerts"]
        blacklist_count = 0
        if os.path.exists(result["blacklist_file"]):
            with open(result["blacklist_file"], "r", encoding="utf-8") as f:
                blacklist_count = len([line for line in f if line.strip()])

        total_failed = sum(r.get("Failed_Attempts", 0) for r in rows)
        top_user = "None"
        username_counter = result.get("username_counter", Counter())
        if username_counter:
            top_user, top_count = username_counter.most_common(1)[0]
            top_user = f"{top_user} ({top_count})"
        highest_ip = "None"
        if rows:
            highest_ip = f"{rows[0]['IP']} ({rows[0]['Risk_Score']})"
        suspicious_success_count = sum(1 for r in rows if r.get("Suspicious_Success") == "YES")

        self.metric_labels["Total Failed Logins"].configure(text=str(total_failed))
        self.metric_labels["Unique Attacker IPs"].configure(text=str(len(rows)))
        self.metric_labels["Top Targeted Username"].configure(text=top_user)
        self.metric_labels["Highest Risk IP"].configure(text=highest_ip)
        self.metric_labels["Blacklisted IPs"].configure(text=str(blacklist_count))
        self.metric_labels["Suspicious Successful Logins"].configure(text=str(suspicious_success_count))

        for item in self.tree.get_children():
            self.tree.delete(item)
        for row in rows:
            self.tree.insert("", "end", values=(
                row["IP"], row["Failed_Attempts"], row.get("Successful_Logins", 0), row["Unique_Usernames"], row["Invalid_Usernames"], row.get("Country", "Unknown"),
                row["Brute_Force"], row["Username_Enumeration"], row["Suspicious_Success"], row["Impossible_Travel"],
                row["Risk_Score"], row["Risk_Level"], row["Notes"]
            ))

        self.alert_text.delete("1.0", "end")
        self.alert_text.insert("end", "\n".join(alerts))

        self.update_ai_prompt_panel(result)
        self.ai_generated_text.delete("1.0", "end")
        if bool(self.use_ollama_ai.get()):
            self.ai_generated_text.insert("end", "Ollama summary is being generated in the background...\n\nThe left panel shows the rule-based summary/prompt input being sent to Ollama.")
        else:
            self.ai_generated_text.insert("end", "Ollama AI is disabled. Enable the Ollama toggle in the sidebar to generate an AI-polished summary.\n\nThe rule-based summary is shown on the left.")

        self.blacklist_text.delete("1.0", "end")
        if os.path.exists(result["blacklist_file"]):
            with open(result["blacklist_file"], "r", encoding="utf-8") as f:
                self.blacklist_text.insert("end", f.read())

        self.update_timeline_and_playbooks(result)

        self.start_animated_chart()
        self.status.set(f"Done. Outputs saved to: {result['output_dir']}")
        messagebox.showinfo("Analysis complete", f"Report: {result['csv_file']}\nAlerts: {result['alerts_file']}\nCritical Alerts: {result.get('critical_alerts_file', 'generated in app')}\nAI Summary: {result['ai_summary_file']}\nTimeline: {result.get('timeline_file', 'generated in app')}\nPlaybooks: {result.get('playbook_file', 'generated in app')}")

    def start_animated_chart(self):
        self.refresh_dashboard_view()

    def refresh_dashboard_view(self):
        """Refresh all dashboard widgets for the same analysis run."""
        if not self.result:
            return

        if hasattr(self, "animation") and self.animation:
            try:
                if getattr(self.animation, "event_source", None):
                    self.animation.event_source.stop()
            except Exception:
                pass
            self.animation = None

        for animation in getattr(self, "animations", []):
            try:
                if getattr(animation, "event_source", None):
                    animation.event_source.stop()
            except Exception:
                pass
        self.animations = []

        self.show_bar_chart()
        self.show_line_graph()
        self.show_pie_chart()
        self.show_top10_table()
        self.show_geoip_map()

    def show_bar_chart(self):
        if not MATPLOTLIB_AVAILABLE or not getattr(self, "bar_canvas", None):
            return

        rows = sorted(self.result["rows"], key=lambda x: x["Risk_Score"], reverse=True)[:10]
        labels = [row["IP"] for row in rows]
        final_values = [row["Risk_Score"] for row in rows]

        self.bar_ax.clear()
        self.bar_ax.set_ylim(0, 105)
        self.bar_ax.set_ylabel("Risk Score")
        self.bar_ax.set_xlabel("IP Address")
        self.bar_ax.tick_params(axis="x", rotation=35, labelsize=8)

        if not rows:
            self.bar_ax.text(0.5, 0.5, "No risk data found", ha="center", va="center", transform=self.bar_ax.transAxes)
            self.bar_fig.tight_layout()
            self.bar_canvas.draw()
            return

        bars = self.bar_ax.bar(labels, [0] * len(labels))
        self.bar_fig.tight_layout()

        def update(frame):
            progress = frame / 30
            for bar, final in zip(bars, final_values):
                bar.set_height(final * progress)
            return bars

        anim = FuncAnimation(self.bar_fig, update, frames=31, interval=35, blit=False, repeat=False)
        self.animations.append(anim)
        self.animation = anim
        self.bar_canvas.draw()

    def show_line_graph(self):
        if not MATPLOTLIB_AVAILABLE or not getattr(self, "line_canvas", None):
            return

        events = self.result.get("events", [])
        bucket_counts = Counter()

        for event in events:
            event_time = event.get("time")
            event_type = event.get("type")
            if event_time and event_type in {"failed", "success", "firewall_drop", "sudo_suspicious"}:
                bucket = event_time.replace(second=0, microsecond=0)
                bucket_counts[bucket] += 1

        self.line_ax.clear()
        self.line_ax.set_ylabel("Events per Minute")
        self.line_ax.set_xlabel("Time")

        if bucket_counts:
            times = sorted(bucket_counts)
            values = [bucket_counts[t] for t in times]
            self.line_ax.plot(times, values, marker="o")
            self.line_fig.autofmt_xdate(rotation=35)
        else:
            self.line_ax.text(0.5, 0.5, "No timestamped events found", ha="center", va="center", transform=self.line_ax.transAxes)

        self.line_fig.tight_layout()
        self.line_canvas.draw()

    def show_pie_chart(self):
        if not MATPLOTLIB_AVAILABLE or not getattr(self, "pie_canvas", None):
            return

        rows = self.result.get("rows", [])
        level_counts = Counter(row.get("Risk_Level", "UNKNOWN") for row in rows)

        self.pie_ax.clear()

        if level_counts:
            preferred_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
            labels = [level for level in preferred_order if level_counts.get(level, 0)]
            values = [level_counts[label] for label in labels]
            self.pie_ax.pie(values, labels=labels, autopct="%1.0f%%", startangle=90)
            self.pie_ax.axis("equal")
        else:
            self.pie_ax.text(0.5, 0.5, "No risk data found", ha="center", va="center", transform=self.pie_ax.transAxes)

        self.pie_fig.tight_layout()
        self.pie_canvas.draw()

    def show_top10_table(self):
        if not hasattr(self, "dashboard_top10_table"):
            return

        for item in self.dashboard_top10_table.get_children():
            self.dashboard_top10_table.delete(item)

        rows = sorted(self.result["rows"], key=lambda x: x["Risk_Score"], reverse=True)[:10]
        for rank, row in enumerate(rows, start=1):
            self.dashboard_top10_table.insert("", "end", values=(
                rank,
                row["IP"],
                row["Risk_Score"],
                row["Risk_Level"],
                row["Failed_Attempts"],
                row["Unique_Usernames"],
                row["Invalid_Usernames"]
            ))

    def show_geoip_map(self):
        if not MATPLOTLIB_AVAILABLE or not getattr(self, "map_canvas", None):
            return

        self.map_ax.clear()
        self.map_ax.set_title("Attacker IP GeoIP Map")
        self.map_ax.set_xlim(-180, 180)
        self.map_ax.set_ylim(-90, 90)
        self.map_ax.set_xlabel("Longitude")
        self.map_ax.set_ylabel("Latitude")
        self.map_ax.grid(True, alpha=0.3)

        rows = self.result.get("rows", []) if self.result else []
        mapped = []
        for row in rows:
            lat = row.get("Latitude")
            lon = row.get("Longitude")
            try:
                if lat is not None and lon is not None and not (math.isnan(float(lat)) or math.isnan(float(lon))):
                    mapped.append((float(lon), float(lat), row.get("IP"), row.get("Risk_Score", 0)))
            except Exception:
                pass

        if mapped:
            lons = [m[0] for m in mapped]
            lats = [m[1] for m in mapped]
            sizes = [max(40, m[3] * 4) for m in mapped]
            self.map_ax.scatter(lons, lats, s=sizes, alpha=0.7)
            for lon, lat, ip, risk in mapped[:15]:
                self.map_ax.annotate(ip, (lon, lat), fontsize=7, xytext=(4, 4), textcoords="offset points")
        else:
            self.map_ax.text(
                0.5, 0.5,
                "No public GeoIP coordinates found.\nLoad a GeoLite2-City.mmdb file to plot attacker locations.",
                ha="center", va="center", transform=self.map_ax.transAxes
            )

        self.map_fig.tight_layout()
        self.map_canvas.draw()

    def export_pdf_report(self):
        if not self.result:
            messagebox.showwarning("No analysis", "Run analysis first, then export the PDF report.")
            return
        if not MATPLOTLIB_AVAILABLE:
            messagebox.showerror("Missing dependency", "PDF export needs matplotlib. Install with: pip install matplotlib")
            return

        path = filedialog.asksaveasfilename(
            title="Save SOC PDF Report",
            initialfile="IDT2_SOC_Report.pdf",
            initialdir=self.output_dir.get(),
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")],
        )
        if not path:
            return

        try:
            self.create_pdf_report(path)
            self.status.set(f"PDF report saved: {path}")
            messagebox.showinfo("PDF exported", f"SOC report saved:\n{path}")
        except Exception as exc:
            messagebox.showerror("PDF export failed", str(exc))

    def create_pdf_report(self, path):
        rows = sorted(self.result.get("rows", []), key=lambda x: x.get("Risk_Score", 0), reverse=True)
        alerts = self.result.get("alerts", [])
        ai_summaries = self.result.get("ai_summaries", [])
        timeline_entries = self.result.get("timeline") or self.generate_investigation_timeline(self.result)
        playbook_lines = self.result.get("playbooks") or self.generate_remediation_playbooks(self.result)
        events = self.result.get("events", [])
        username_counter = self.result.get("username_counter", Counter())
        total_failed = sum(r.get("Failed_Attempts", 0) for r in rows)
        blacklisted = [r for r in rows if r.get("Brute_Force") == "YES" or r.get("Username_Enumeration") == "YES" or r.get("Impossible_Travel") == "YES"]
        suspicious_success = [r for r in rows if r.get("Suspicious_Success") == "YES"]
        top_user = username_counter.most_common(1)[0] if username_counter else ("None", 0)
        highest = rows[0] if rows else None

        def add_text_page(pdf, title, lines):
            fig = Figure(figsize=(8.27, 11.69), dpi=100)
            ax = fig.add_subplot(111)
            ax.axis("off")
            ax.text(0.05, 0.96, title, fontsize=18, fontweight="bold", va="top")
            y = 0.91
            for line in lines:
                ax.text(0.05, y, line, fontsize=10, va="top", wrap=True)
                y -= 0.035
                if y < 0.05:
                    break
            pdf.savefig(fig, bbox_inches="tight")

        with PdfPages(path) as pdf:
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            highest_text = "None"
            if highest:
                highest_text = f"{highest['IP']} ({highest['Risk_Score']})"
            summary_lines = [
                f"Generated: {now}",
                f"Analyzed log: {self.log_path.get()}",
                "",
                "Executive Summary",
                f"- Total failed logins: {total_failed}",
                f"- Unique attacker IPs: {len(rows)}",
                f"- Top targeted username: {top_user[0]} ({top_user[1]} attempts/events)",
                f"- Highest risk IP: {highest_text}",
                f"- Blacklisted IPs: {len(blacklisted)}",
                f"- Suspicious successful logins: {len(suspicious_success)}",
                f"- Total alerts: {len(alerts)}",
                f"- Timeline entries: {len(timeline_entries)}",
                f"- Remediation playbook sections: 5",
                "",
                "AI-Style Incident Summary",
            ] + [f"- {line}" for line in ai_summaries[:8] if line] + [
                "",
                "Recommended Actions",
                "- Block or investigate blacklisted IPs after confirming they are not trusted scanners or admin hosts.",
                "- Review successful logins that happened shortly after repeated failures.",
                "- Reset passwords for accounts targeted by brute force or password spraying.",
                "- Add MFA and SSH key-based authentication for privileged accounts.",
                "- Ingest report.csv and alerts.txt into Splunk/QRadar/Sentinel for correlation.",
                "- Tune allowlists for internal IPs to reduce false positives.",
            ]
            add_text_page(pdf, "IDT2 SOC Authentication Analysis Report", summary_lines)

            table_rows = [["Rank", "IP", "Risk", "Level", "Failed", "Users", "Country"]]
            for i, r in enumerate(rows[:10], start=1):
                table_rows.append([
                    str(i), r.get("IP", ""), str(r.get("Risk_Score", "")), r.get("Risk_Level", ""),
                    str(r.get("Failed_Attempts", "")), str(r.get("Unique_Usernames", "")), r.get("Country", "Unknown")
                ])
            fig = Figure(figsize=(11.69, 8.27), dpi=100)
            ax = fig.add_subplot(111)
            ax.axis("off")
            ax.set_title("Top 10 Attacker IPs", fontsize=16, fontweight="bold", pad=20)
            table = ax.table(cellText=table_rows, loc="center", cellLoc="center")
            table.auto_set_font_size(False)
            table.set_fontsize(9)
            table.scale(1, 1.4)
            pdf.savefig(fig, bbox_inches="tight")

            fig = Figure(figsize=(11.69, 8.27), dpi=100)
            ax = fig.add_subplot(111)
            top = rows[:10]
            if top:
                ax.bar([r["IP"] for r in top], [r["Risk_Score"] for r in top])
                ax.set_title("Top 10 Risk Scores")
                ax.set_ylabel("Risk Score")
                ax.tick_params(axis="x", rotation=35, labelsize=8)
            else:
                ax.text(0.5, 0.5, "No risk data found", ha="center", va="center")
            fig.tight_layout()
            pdf.savefig(fig, bbox_inches="tight")

            fig = Figure(figsize=(11.69, 8.27), dpi=100)
            ax = fig.add_subplot(111)
            bucket_counts = Counter()
            for event in events:
                event_time = event.get("time")
                if event_time:
                    bucket_counts[event_time.replace(second=0, microsecond=0)] += 1
            if bucket_counts:
                times = sorted(bucket_counts)
                ax.plot(times, [bucket_counts[t] for t in times], marker="o")
                ax.set_title("Security Events Over Time")
                ax.set_ylabel("Events per Minute")
                ax.set_xlabel("Time")
                fig.autofmt_xdate(rotation=35)
            else:
                ax.text(0.5, 0.5, "No timestamped events found", ha="center", va="center")
            fig.tight_layout()
            pdf.savefig(fig, bbox_inches="tight")

            fig = Figure(figsize=(11.69, 8.27), dpi=100)
            ax = fig.add_subplot(111)
            level_counts = Counter(r.get("Risk_Level", "UNKNOWN") for r in rows)
            labels = [level for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] if level_counts.get(level)]
            if labels:
                ax.pie([level_counts[l] for l in labels], labels=labels, autopct="%1.0f%%", startangle=90)
                ax.set_title("Risk Level Distribution")
            else:
                ax.text(0.5, 0.5, "No risk data found", ha="center", va="center")
            fig.tight_layout()
            pdf.savefig(fig, bbox_inches="tight")

            fig = Figure(figsize=(11.69, 8.27), dpi=100)
            ax = fig.add_subplot(111)
            ax.set_title("GeoIP Attacker Map")
            ax.set_xlim(-180, 180)
            ax.set_ylim(-90, 90)
            ax.set_xlabel("Longitude")
            ax.set_ylabel("Latitude")
            ax.grid(True, alpha=0.3)
            mapped = []
            for r in rows:
                lat, lon = r.get("Latitude"), r.get("Longitude")
                try:
                    if lat is not None and lon is not None:
                        mapped.append((float(lon), float(lat), r.get("IP"), r.get("Risk_Score", 0)))
                except Exception:
                    pass
            if mapped:
                ax.scatter([m[0] for m in mapped], [m[1] for m in mapped], s=[max(40, m[3] * 4) for m in mapped], alpha=0.7)
                for lon, lat, ip, risk in mapped[:15]:
                    ax.annotate(ip, (lon, lat), fontsize=7, xytext=(4, 4), textcoords="offset points")
            else:
                ax.text(0.5, 0.5, "No public GeoIP coordinates found. Load GeoLite2-City.mmdb to populate this map.", ha="center", va="center", transform=ax.transAxes)
            fig.tight_layout()
            pdf.savefig(fig, bbox_inches="tight")

            ai_lines = ["AI Incident Summaries"] + [f"- {line}" for line in ai_summaries[:80] if line]
            add_text_page(pdf, "AI Incident Summary", ai_lines)

            timeline_lines = ["Investigation Timeline"]
            for entry in timeline_entries[:90]:
                timeline_lines.append(f"- {entry.get('time')} | {entry.get('type')} | {entry.get('ip')} | {entry.get('details')}")
            if len(timeline_entries) > 90:
                timeline_lines.append(f"... {len(timeline_entries) - 90} more entries truncated in PDF. See investigation_timeline.csv for full details.")
            add_text_page(pdf, "Investigation Timeline", timeline_lines)

            add_text_page(pdf, "Remediation Playbooks", playbook_lines[:120])

            alert_lines = ["Alerts"] + [f"- {alert}" for alert in alerts[:120]]
            if len(alerts) > 120:
                alert_lines.append(f"... {len(alerts) - 120} more alerts truncated in PDF. See alerts.txt for full details.")
            add_text_page(pdf, "Alert Details", alert_lines)


if __name__ == "__main__":
    app = ProSOCGUI()
    app.mainloop()
