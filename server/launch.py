"""Run one local server, record its PID safely, and open Microsoft Edge after startup."""
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import webbrowser
from pathlib import Path

import uvicorn


def _find_port(preferred: int, explicit: bool) -> int:
    def can_bind(p: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(('127.0.0.1', p))
                return True
            except OSError:
                return False

    if can_bind(preferred):
        return preferred
    if explicit:
        raise SystemExit(f'Port {preferred} is already in use. Choose another TRACELENS_PORT.')
    for candidate in range(preferred + 1, preferred + 40):
        if can_bind(candidate):
            print(f'Port {preferred} is busy; using free local port {candidate} instead.')
            return candidate
    raise SystemExit(f'No free local port found near {preferred}. Set TRACELENS_PORT.')


def _open_browser(url: str) -> None:
    if os.name == 'nt':
        candidates = [
            Path(os.environ.get('ProgramFiles(x86)', '')) / 'Microsoft' / 'Edge' / 'Application' / 'msedge.exe',
            Path(os.environ.get('ProgramFiles', '')) / 'Microsoft' / 'Edge' / 'Application' / 'msedge.exe',
        ]
        for exe in candidates:
            if exe.is_file():
                try:
                    subprocess.Popen([str(exe), url], close_fds=True)
                    return
                except OSError:
                    break
        edge = shutil.which('msedge')
        if edge:
            try:
                subprocess.Popen([edge, url], close_fds=True)
                return
            except OSError:
                pass
    webbrowser.open(url)


def launch():
    from .main import ROOT, app
    if not (ROOT / 'ui' / 'out' / 'index.html').is_file():
        raise SystemExit('Build the interface first. Run Setup-TraceLens.cmd or see README.md.')
    explicit = 'TRACELENS_PORT' in os.environ
    preferred = int(os.environ.get('TRACELENS_PORT', '8765'))
    port = _find_port(preferred, explicit)
    home = Path(os.environ.get('TRACELENS_HOME', Path.home() / '.tracelens'))
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    pid_file = home / 'tracelens.pid'

    url = f'http://127.0.0.1:{port}/'
    print(f'TraceLens starting at {url}')
    print(f'Local encrypted vault directory: {home}')
    print('Press Ctrl+C or run Stop-TraceLens.cmd to stop.')

    config = uvicorn.Config(app, host='127.0.0.1', port=port, access_log=False,
                            proxy_headers=False, workers=1)
    server = uvicorn.Server(config)

    def visit():
        while not server.started and not server.should_exit:
            time.sleep(0.1)
        if server.started:
            try:
                pid_file.write_text(json.dumps({'pid': os.getpid(), 'port': port, 'url': url}), encoding='utf-8')
            except OSError:
                pass
            if not os.environ.get('TRACELENS_NO_BROWSER'):
                _open_browser(url)

    threading.Thread(target=visit, daemon=True).start()
    try:
        server.run()
    finally:
        try:
            if pid_file.is_file():
                meta = json.loads(pid_file.read_text(encoding='utf-8'))
                if meta.get('pid') == os.getpid():
                    pid_file.unlink(missing_ok=True)
        except (OSError, ValueError):
            pass


if __name__ == '__main__':
    launch()
