#!/usr/bin/env python3
"""Seed the design-lab fixtures with realistic demo beacons.

Deterministic (fixed seed). Idempotent: rewrites beacons.json, stats.json,
demo task entries and per-beacon fixture files each run.

Run:  python3 seed_demo.py
"""
import json
import os
import random
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
API = os.path.join(ROOT, "site", "api")
random.seed(42)

NOW = datetime.now(timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


DEMO = [
    # hostname, username, os, arch, ip, beacon_name, last_seen_age_min, first_seen_days
    ("WKS-FIN-014", "CORP\\a.nguyen", "windows", "amd64", "10.10.20.14", "kestrel", 0.3, 12),
    ("WKS-HR-002", "CORP\\m.oliveira", "windows", "amd64", "10.10.21.2", "heron", 0.8, 9),
    ("SRV-FILE-01", "CORP\\svc.backup", "linux", "amd64", "10.10.30.11", "lark", 1.5, 21),
    ("SRV-DC-02", "CORP\\adm.jdoe", "windows", "amd64", "10.10.10.12", "osprey", 3.0, 18),
    ("DEV-MBP-07", "CORP\\l.patel", "darwin", "arm64", "10.10.50.7", "finch", 5.0, 4),
    ("WKS-ENG-021", "CORP\\r.silva", "windows", "amd64", "10.10.22.21", "swift", 7.5, 7),
    ("SRV-SQL-03", "CORP\\svc.sql", "linux", "amd64", "10.10.30.13", "plover", 25, 30),
    ("WKS-IT-005", "CORP\\t.kim", "windows", "amd64", "10.10.23.5", "merlin", 42, 15),
    ("MKT-LT-118", "CORP\\s.williams", "windows", "amd64", "10.10.24.118", "siskin", 185, 6),
    ("SRV-WEB-02", "CORP\\svc.web", "linux", "amd64", "10.10.30.12", "dunlin", 300, 26),
    ("WKS-OPS-009", "CORP\\j.brown", "windows", "amd64", "10.10.25.9", "kite", 900, 11),
    ("EXEC-MBP-01", "CORP\\e.chen", "darwin", "arm64", "10.10.50.1", "wren", 1500, 3),
    ("WKS-SALES-033", "CORP\\k.davis", "windows", "amd64", "10.10.26.33", "pipit", 4300, 20),
    ("SRV-BACKUP-01", "CORP\\svc.backup", "linux", "amd64", "10.10.30.15", "gull", 9000, 35),
]

# Demo tasks: (beacon hostname, command, status, age_min, duration_s, result)
DEMO_TASKS = [
    ("WKS-FIN-014", "whoami", "completed", 22, 3, "corp\\a.nguyen\n\nHOSTNAME: WKS-FIN-014\nOS: Windows 11 Enterprise 23H2 (22631.4169)"),
    ("WKS-FIN-014", "ipconfig", "completed", 20, 4, "Windows IP Configuration\n\nEthernet adapter Ethernet0:\n   IPv4 Address. . . . . . . . . . . : 10.10.20.14\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n   Default Gateway . . . . . . . . . : 10.10.20.1"),
    ("WKS-FIN-014", "bof:list", "completed", 18, 5, "Modules (47):\n  azure_ad_enum - Enumerate Entra ID join status\n  portscan - TCP connect port scanner\n  whoami - Current user context"),
    ("WKS-FIN-014", "netstat -ano", "completed", 9, 6, "Active Connections\n\n  Proto  Local Address          Foreign Address        State           PID\n  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\n  TCP    10.10.20.14:49712      10.10.10.12:389        ESTABLISHED     4488\n  TCP    10.10.20.14:49720      10.10.10.12:445        ESTABLISHED     4488"),
    ("WKS-FIN-014", "bof:portscan 10.10.10.12 88,135,139,389,445,3389", "completed", 5, 12, "10.10.10.12:88 open\n10.10.10.12:135 open\n10.10.10.12:139 open\n10.10.10.12:389 open\n10.10.10.12:445 open\n10.10.10.12:3389 open"),
    ("WKS-FIN-014", "bof:certify find /vulnerable", "completed", 1, 8, "Action: Find\n  CA: CORP-CA-01\n    Template: CORP-UserAuth\n      Enabled: True\n      Client Authentication: True\n      Enrollee Supplies Subject: False\n      Requires Manager Approval: False\n      Vulnerable: ESC1 candidates: 0"),
    ("WKS-HR-002", "whoami /all", "completed", 34, 4, "USER INFORMATION\n----------------\nUser Name   SID\n=========== ==============================================\ncorp\\m.oliveira S-1-5-21-192837465-111222333-444555666-1104\n\nGROUP INFORMATION\n-----------------\nGroup Name                          Type             Attributes\nCORP\\Domain Users                   Group            Mandatory group, Enabled by default"),
    ("WKS-HR-002", "dir C:\\Users\\m.oliveira\\Desktop", "completed", 30, 3, " Volume in drive C is OS\n Directory of C:\\Users\\m.oliveira\\Desktop\n\n11/18/2026  09:14 AM    <DIR>          .\n11/18/2026  09:14 AM    <DIR>          ..\n12/02/2026  04:22 PM            18,432 Q4-hiring-plan.xlsx\n12/15/2026  11:07 AM           204,918 compensation-review-2026.docx\n               2 File(s)        223,350 bytes"),
    ("WKS-HR-002", "bof:sharphound all", "failed", 12, 30, "ERR: output path not writable: C:\\Windows\\Temp\\sh.zip (access denied)"),
    ("SRV-FILE-01", "id", "completed", 41, 2, "uid=1002(svc.backup) gid=1002(svc.backup) groups=1002(svc.backup),100(users)"),
    ("SRV-FILE-01", "ls -la /srv/share/finance", "completed", 38, 3, "total 96\ndrwxrws---+  6 root    finance   4096 Dec 18 09:12 .\ndrwxr-xr-x  12 root    root      4096 Nov 03 08:40 ..\n-rw-r-----+  1 s.nguyen finance  48210 Dec 19 16:44 FY2026-forecast.xlsx\n-rw-r-----+  1 a.nguyen finance  10244 Dec 20 10:02 board-pack-q4.pdf"),
    ("SRV-FILE-01", "cat /etc/hosts", "completed", 36, 2, "127.0.0.1 localhost\n10.10.30.11 srv-file-01.corp.local srv-file-01\n10.10.10.12 srv-dc-02.corp.local srv-dc-02\n10.10.30.13 srv-sql-03.corp.local srv-sql-03"),
    ("SRV-DC-02", "systeminfo | findstr /B /C:\"OS Name\" /C:\"OS Version\" /C:\"Domain\"", "completed", 28, 5, "OS Name:                   Microsoft Windows Server 2022 Standard\nOS Version:                10.0.20348 N/A Build 20348\nDomain:                    corp.local"),
    ("SRV-DC-02", "bof:ldap whoami", "completed", 26, 6, "dn: CN=adm.jdoe,OU=Admins,OU=Corp,DC=corp,DC=local\ngroups: Domain Admins, Enterprise Admins, Schema Admins"),
    ("DEV-MBP-07", "sw_vers", "completed", 16, 2, "ProductName:\tmacOS\nProductVersion:\t15.2\nBuildVersion:\t24C101"),
    ("DEV-MBP-07", "ps aux | head -15", "completed", 14, 3, "USER               PID  %CPU %MEM      VSZ    RSS   TT  STAT STARTED      TIME COMMAND\nl.patel            501  12.4  3.1  42045120 519232   ??  S    9:02AM   0:42.11 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\nl.patel            884   0.2  0.4  41112224  66240   ??  S    9:02AM   0:01.02 /Applications/Slack.app/Contents/MacOS/Slack"),
    ("WKS-ENG-021", "whoami", "completed", 21, 3, "corp\\r.silva"),
    ("WKS-ENG-021", "bof:portscan 10.10.30.0/24 445", "completed", 18, 25, "10.10.30.11:445 open\n10.10.30.12:445 open\n10.10.30.13:445 open\n10.10.30.15:445 open"),
    ("WKS-ENG-021", "ipconfig /all", "pending", 2, None, None),
    ("SRV-SQL-03", "whoami", "failed", 70, 30, "beacon has not checked in since the task was queued; task abandoned"),
]


def main():
    with open(os.path.join(API, "beacons.json")) as f:
        data = json.load(f)
    beacons = data.get("beacons") or data.get("data") or []
    by_host = {b.get("hostname"): b for b in beacons}

    demo_ids = []
    for i, (host, user, os_, arch, ip, bname, age_min, first_days) in enumerate(DEMO):
        b = by_host.get(host)
        if b is None:
            # take the next unused beacon slot so ids stay unique
            b = beacons[i]
        b.update({
            "hostname": host,
            "username": user,
            "os": os_,
            "arch": arch,
            "ip_address": ip,
            "beacon_name": bname,
            "status": "active",
            "last_seen": iso(NOW - timedelta(minutes=age_min)),
            "first_seen": iso(NOW - timedelta(days=first_days)),
            "registration_stage": 3,
            "payload_format": "XXXX-XXXX.XXXX-XXXX" if os_ == "windows" else "XXXX-XXXX.XXXX-XXXX.XXXX-XXXX",
            "encoding": "base32" if os_ == "windows" else "base32",
        })
        demo_ids.append(b["id"])

    data["beacons"] = beacons
    if "data" in data:
        data["data"] = beacons
    data["pagination"] = {"total": len(beacons), "limit": 500, "offset": 0}
    with open(os.path.join(API, "beacons.json"), "w") as f:
        json.dump(data, f)

    # Per-beacon detail fixtures
    for b in beacons:
        if b["id"] not in demo_ids:
            continue
        with open(os.path.join(API, f"beacons-{b['id']}.json"), "w") as f:
            json.dump(b, f)
        host = b["hostname"].lower()
        domains = [
            {"domain": f"{host}.c2.corp.local", "active": True},
            {"domain": f"{host}.cdn-edge.net", "active": True},
            {"domain": f"{host}.backup-relay.org", "active": False},
        ]
        with open(os.path.join(API, f"beacons-{b['id']}-domains.json"), "w") as f:
            json.dump({"success": True, "data": {"domains": domains}}, f)
        last_ts = int((NOW - timedelta(minutes=DEMO[demo_ids.index(b["id"])][6])).timestamp() * 1000)
        first_ts = last_ts - 86400 * 3 * 1000
        dns_contacts = [
            {"dns_domain": domains[0]["domain"], "dns_status": "active", "first_contact": first_ts, "last_contact": last_ts, "contact_count": 412 + demo_ids.index(b["id"]) * 7},
            {"dns_domain": domains[1]["domain"], "dns_status": "active", "first_contact": first_ts, "last_contact": last_ts - 60 * 1000, "contact_count": 128 + demo_ids.index(b["id"]) * 3},
            {"dns_domain": domains[2]["domain"], "dns_status": "inactive", "first_contact": first_ts - 86400 * 5 * 1000, "last_contact": last_ts - 86400 * 2 * 1000, "contact_count": 9},
        ]
        with open(os.path.join(API, f"beacons-{b['id']}-dns-contacts.json"), "w") as f:
            json.dump(dns_contacts, f)
        http_contacts = [
            {"listener_name": "cdn-assets", "listener_address": "https://cdn-edge.net", "status": "active", "first_contact": first_ts, "last_contact": last_ts, "contact_count": 64 + demo_ids.index(b["id"]) * 2},
            {"listener_name": "microsoft-update", "listener_address": "https://update.corp.local", "status": "active", "first_contact": first_ts, "last_contact": last_ts - 120 * 1000, "contact_count": 22},
        ]
        with open(os.path.join(API, f"beacons-{b['id']}-http-contacts.json"), "w") as f:
            json.dump(http_contacts, f)
        listeners = [
            {"name": "cdn-assets", "active": True, "beacon_host": "cdn-edge.net", "scheme": "https", "enabled": True},
            {"name": "microsoft-update", "active": True, "beacon_host": "update.corp.local", "scheme": "https", "enabled": True},
            {"name": "legacy-http", "active": False, "beacon_host": "old-relay.net", "scheme": "http", "enabled": False},
        ]
        with open(os.path.join(API, f"beacons-{b['id']}-http-listeners.json"), "w") as f:
            json.dump({"success": True, "data": {"transport": "dns", "pending": False, "listeners": listeners}}, f)

    # Demo tasks
    with open(os.path.join(API, "tasks.json")) as f:
        tdata = json.load(f)
    tasks = [t for t in tdata.get("tasks", []) if not str(t.get("id", "")).startswith("D")]
    id_by_host = {b["hostname"]: b for b in beacons if b["id"] in demo_ids}
    n = 0
    for host, cmd, status, age_min, dur, result in DEMO_TASKS:
        b = id_by_host[host]
        n += 1
        tid = f"D{n:04d}"
        created = NOW - timedelta(minutes=age_min)
        completed = created + timedelta(seconds=dur) if dur is not None and status in ("completed", "failed") else None
        task = {
            "id": tid,
            "beacon_id": b["id"],
            "hostname": host,
            "username": b["username"],
            "os": b["os"],
            "command": cmd,
            "status": status,
            "created_at": iso(created),
            "completed_at": iso(completed) if completed else None,
        }
        if result is not None:
            task["result"] = result
            task["result_size"] = len(result)
        tasks.append(task)
        with open(os.path.join(API, f"tasks-{tid}.json"), "w") as f:
            json.dump(task, f)

    tdata["tasks"] = tasks
    tdata["pagination"] = {"total": 236 + n, "limit": 500, "offset": 0}
    with open(os.path.join(API, "tasks.json"), "w") as f:
        json.dump(tdata, f)

    # Stats
    with open(os.path.join(API, "stats.json")) as f:
        stats = json.load(f)
    active = sum(1 for b in beacons if (NOW - datetime.strptime(b["last_seen"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds() < 600)
    stats["beacons"] = len(beacons)
    stats["active_beacons"] = active
    base = {"completed": 217, "exfiltrating": 2, "failed": 17}
    counts = dict(base)
    for t in tasks:
        if str(t.get("id", "")).startswith("D"):
            counts[t.get("status", "unknown")] = counts.get(t.get("status", "unknown"), 0) + 1
    stats["tasks"] = 236 + n
    stats["tasks_by_status"] = counts
    with open(os.path.join(API, "stats.json"), "w") as f:
        json.dump(stats, f)

    print(f"demo beacons: {len(demo_ids)}  online now: {active}  demo tasks: {n}")


if __name__ == "__main__":
    main()
