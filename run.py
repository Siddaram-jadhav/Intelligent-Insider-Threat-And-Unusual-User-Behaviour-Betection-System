import atexit
import os
import re
import sys
import time
import shutil
import subprocess
import threading
from pathlib import Path
from app import create_app
from app.utils.helpers import get_lan_ip

app = create_app(os.getenv('FLASK_ENV', 'development'))
PUBLIC_URL_FILE = Path(__file__).resolve().parent / 'instance' / 'public_url.txt'
_active_tunnel_proc = None

def _set_public_url(flask_app, url):
    flask_app.config['PUBLIC_URL'] = url
    try:
        PUBLIC_URL_FILE.parent.mkdir(parents=True, exist_ok=True)
        PUBLIC_URL_FILE.write_text(url or '', encoding='utf-8')
    except Exception:
        pass

def _cleanup_tunnel():
    global _active_tunnel_proc
    if _active_tunnel_proc and _active_tunnel_proc.poll() is None:
        try:
            _active_tunnel_proc.terminate()
        except Exception:
            pass

atexit.register(_cleanup_tunnel)

def _cleanup_stale_ssh_tunnels():
    """Terminate leftover localhost.run ssh.exe tunnels from earlier runs so free-tier isn't throttled."""
    if os.name != 'nt':
        return
    try:
        subprocess.run(
            [
                'powershell', '-NoProfile', '-Command',
                "Get-CimInstance Win32_Process -Filter \"Name='ssh.exe'\" | "
                "Where-Object { $_.CommandLine -like '*localhost.run*' } | "
                "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
            timeout=4
        )
    except Exception:
        pass

def _find_cloudflared():
    found = shutil.which('cloudflared')
    if found:
        return found
    for candidate in (
        r'C:\Program Files (x86)\cloudflared\cloudflared.exe',
        r'C:\Program Files\cloudflared\cloudflared.exe',
    ):
        if os.path.exists(candidate):
            return candidate
    return None

def _start_public_tunnel(flask_app, port, use_cloudflared=False):
    """
    Creates a public HTTPS link via OpenSSH (localhost.run) by default (fast IPv4+IPv6 DNS
    on mobile networks), or Cloudflare Quick Tunnel when --cf is passed.
    """
    cf_bin = _find_cloudflared() if use_cloudflared else None
    ssh_bin = shutil.which('ssh')

    if not cf_bin and not ssh_bin:
        print("[!] Public tunnel unavailable: 'ssh' was not found on PATH.", flush=True)
        return

    if not cf_bin:
        _cleanup_stale_ssh_tunnels()

    def _run_tunnel():
        global _active_tunnel_proc
        creation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)

        while True:
            if cf_bin:
                cmd = [cf_bin, 'tunnel', '--url', f'http://127.0.0.1:{port}', '--no-autoupdate']
                url_pattern = re.compile(r'https://[a-zA-Z0-9-]+\.trycloudflare\.com\b')
            else:
                cmd = [
                    ssh_bin,
                    '-T',
                    '-o', 'StrictHostKeyChecking=no',
                    '-o', f'UserKnownHostsFile={os.devnull}',
                    '-o', 'BatchMode=yes',
                    '-o', 'ConnectTimeout=10',
                    '-o', 'ServerAliveInterval=20',
                    '-o', 'ServerAliveCountMax=3',
                    '-R', f'80:127.0.0.1:{port}',
                    'nokey@localhost.run'
                ]
                url_pattern = re.compile(r'https://[a-zA-Z0-9.-]+\.lhr\.life\b')

            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    creationflags=creation_flags
                )
                _active_tunnel_proc = proc
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    match = url_pattern.search(line)
                    if match:
                        public_url = match.group(0)
                        if cf_bin:
                            time.sleep(8)
                        if flask_app.config.get('PUBLIC_URL') != public_url:
                            _set_public_url(flask_app, public_url)
                            print("\n=================================================================")
                            print(" PUBLIC SHAREABLE LINK (Works on Mobile & ANY Wi-Fi / Network):")
                            print(f"   Employee Portal:   {public_url}")
                            print(f"   Admin Mobile Link: {public_url}/admin/dashboard")
                            print("=================================================================\n", flush=True)
                proc.wait()
            except Exception as exc:
                print(f"[!] Public tunnel error: {exc}", flush=True)
            time.sleep(3)

    t = threading.Thread(target=_run_tunnel, daemon=True)
    t.start()

if __name__ == '__main__':
    port = int(os.getenv('FLASK_PORT', 5000))
    debug = os.getenv('FLASK_DEBUG', '1') == '1'
    lan_ip = get_lan_ip()
    disable_public = '--no-public' in sys.argv
    use_cf = '--cf' in sys.argv
    enable_public = (not disable_public) and (('--public' in sys.argv) or (os.getenv('PUBLIC_SHARE', '1') == '1'))

    _set_public_url(app, None)
    print("=================================================================")
    print(" INTELLIGENT INSIDER THREAT AND UNUSUAL USER BEHAVIOUR DETECTION")
    print("-----------------------------------------------------------------")
    print(f" Local Admin URL (This Laptop):        http://127.0.0.1:{port}/admin/dashboard")
    print(f" Shareable Link (Same Wi-Fi/Hotspot):  http://{lan_ip}:{port}")
    if enable_public:
        print(" Public Link (Any Network/Mobile):     Connecting (takes ~5 seconds)...")
    print("=================================================================", flush=True)
    if enable_public:
        _start_public_tunnel(app, port, use_cloudflared=use_cf)

    app.run(host='0.0.0.0', port=port, debug=debug, use_reloader=False)
