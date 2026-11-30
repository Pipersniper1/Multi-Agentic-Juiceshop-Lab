#!/usr/bin/env python3
"""
Security / smoke tests the Remediation Agent runs against a patched COPY of the
Juice Shop source. orchestrator.py writes plan.json entries that call this file.

Run from inside a Juice Shop source checkout (the Remediation Agent sets cwd):
    python3 checks.py <check> security   -> exit 10 if still vulnerable, 0 if fixed
    python3 checks.py <check> smoke      -> exit 0 if normal behaviour still works
    (any other exit code = the test itself could not run)

Checks:
    search_sqli   GET  /rest/products/search?q=   (routes/search.ts)
    login_sqli    POST /rest/user/login           (routes/login.ts)
    upload_type   POST /file-upload               (routes/fileUpload.ts)

Each run recompiles the server (so the patched .ts file takes effect), starts it
on a spare local port, sends its requests, and shuts it down.
"""
import os
import signal
import subprocess
import sys
import time

import requests

PORT = os.getenv("REMEDIATION_PORT", "3010")    # the Docker instance keeps 3000
BASE = f"http://127.0.0.1:{PORT}"
READY = f"{BASE}/rest/admin/application-version"

VULNERABLE, FIXED, ERROR = 10, 0, 1


# --------------------------------------------------------------------------- #
# Server lifecycle
# --------------------------------------------------------------------------- #
def start_server():
    build = subprocess.run(["npm", "run", "build:server"], capture_output=True, text=True)
    if build.returncode != 0:
        print("server build failed:\n" + build.stdout[-3000:] + build.stderr[-3000:])
        sys.exit(ERROR)
    env = dict(os.environ, PORT=PORT)
    proc = subprocess.Popen(["npm", "start"], env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    for _ in range(240):                          # first start seeds the DB; allow ~4 min
        if proc.poll() is not None:
            print(f"server exited early with code {proc.returncode}")
            sys.exit(ERROR)
        try:
            if requests.get(READY, timeout=2).status_code == 200:
                return proc
        except requests.RequestException:
            pass
        time.sleep(1)
    stop_server(proc)
    print("server did not become ready")
    sys.exit(ERROR)


def stop_server(proc):
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=20)
    except Exception:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Checks: each returns an exit code
# --------------------------------------------------------------------------- #
def search_sqli(mode):
    if mode == "security":
        # Boolean injection: if the query is built by string concatenation, the payload
        # closes the LIKE clause and "OR 1=1" returns EVERY product. With bound parameters
        # it is just a literal search term that matches nothing.
        url = f"{BASE}/rest/products/search"
        payload = "xyz')) OR 1=1--"
        r = requests.get(url, params={"q": payload}, timeout=15)
        print(f"search_sqli security: q={payload!r} -> HTTP {r.status_code}")
        if r.status_code >= 500 or "SQLITE" in r.text.upper():
            return VULNERABLE                     # query broke: input reached the SQL text
        if r.status_code != 200:
            return ERROR
        try:
            injected = len(r.json().get("data", []))
            everything = len(requests.get(url, params={"q": ""}, timeout=15).json().get("data", []))
        except ValueError:
            return ERROR
        print(f"search_sqli security: injected query returned {injected}/{everything} products")
        # ">=": OR 1=1 also bypasses the deletedAt filter, so it can return MORE than a normal search
        return VULNERABLE if injected > 0 and injected >= everything else FIXED
    r = requests.get(f"{BASE}/rest/products/search", params={"q": "apple"}, timeout=15)
    print(f"search_sqli smoke: q=apple -> HTTP {r.status_code}")
    try:
        ok = r.status_code == 200 and len(r.json().get("data", [])) > 0
    except ValueError:
        ok = False
    return FIXED if ok else ERROR


def login_sqli(mode):
    url = f"{BASE}/rest/user/login"
    if mode == "security":
        # Classic auth bypass: if this logs in, the query is injectable.
        r = requests.post(url, json={"email": "' OR 1=1--", "password": "x"}, timeout=15)
        print(f"login_sqli security: injection login -> HTTP {r.status_code}")
        if r.status_code == 200 and "token" in r.text:
            return VULNERABLE
        return FIXED if r.status_code in (400, 401) else ERROR
    # Juice Shop's built-in demo admin account must still be able to log in.
    r = requests.post(url, json={"email": "admin@juice-sh.op", "password": "admin123"}, timeout=15)
    print(f"login_sqli smoke: valid login -> HTTP {r.status_code}")
    return FIXED if r.status_code == 200 and "token" in r.text else ERROR


def upload_type(mode):
    url = f"{BASE}/file-upload"
    if mode == "security":
        files = {"file": ("probe.html", b"<html>probe</html>", "text/html")}
        r = requests.post(url, files=files, timeout=15)
        print(f"upload_type security: .html upload -> HTTP {r.status_code}")
        if r.status_code < 300:
            return VULNERABLE
        return FIXED if 400 <= r.status_code < 500 else ERROR
    pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
    r = requests.post(url, files={"file": ("ok.pdf", pdf, "application/pdf")}, timeout=15)
    print(f"upload_type smoke: .pdf upload -> HTTP {r.status_code}")
    return FIXED if r.status_code < 300 else ERROR


CHECKS = {"search_sqli": search_sqli, "login_sqli": login_sqli, "upload_type": upload_type}


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in CHECKS or sys.argv[2] not in ("security", "smoke"):
        sys.exit(f"usage: checks.py {{{'|'.join(CHECKS)}}} security|smoke")
    server = start_server()
    try:
        code = CHECKS[sys.argv[1]](sys.argv[2])
    except requests.RequestException as e:
        print(f"request failed: {e}")
        code = ERROR
    finally:
        stop_server(server)
    sys.exit(code)
