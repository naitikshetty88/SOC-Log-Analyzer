# Detection Coverage

## Authentication

| Detection | Description |
|---|---|
| Brute Force | Multiple failed SSH attempts from one source |
| Rapid Failures | Several failures in a short window |
| Username Enumeration | Many usernames or invalid users from one source |
| Suspicious Success | Successful login after repeated failures |
| Impossible Travel | Same user logs in from different countries within a short window |

## Critical SOC Alerts

| Detection | Examples |
|---|---|
| Suspicious File Download | wget, curl, Invoke-WebRequest, certutil |
| Suspicious Hash/File | SHA256/MD5 with malware, IOC, quarantined, blocked |
| Bad Reputation IP | C2, blacklisted IP, malicious reputation |
| File Deletion | rm -rf, Remove-Item, del, wevtutil cl |
| Rewrite and Execution | File created/modified and executed shortly after |
| IP Scan | nmap, port scan, SYN scan, repeated firewall drops |
| Privileged Group Change | Administrators, sudo, wheel, Domain Admins |

## Risk Levels

| Score | Level |
|---:|---|
| 80-100 | CRITICAL |
| 60-79 | HIGH |
| 30-59 | MEDIUM |
| 0-29 | LOW |
