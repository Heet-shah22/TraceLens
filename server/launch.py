"""Run one local server and open the dashboard only after it has started."""
import os
import threading
import time
import webbrowser

import uvicorn


def launch():
    from .main import ROOT, app
    if not (ROOT/'ui'/'out'/'index.html').is_file():
        raise SystemExit('Build the interface first. See README.md.')
    port = int(os.environ.get('TRACELENS_PORT', '8765'))
    config = uvicorn.Config(app, host='127.0.0.1', port=port, access_log=False,
                            proxy_headers=False, workers=1)
    server = uvicorn.Server(config)

    def visit():
        while not server.started and not server.should_exit:
            time.sleep(0.1)
        if server.started and not os.environ.get('TRACELENS_NO_BROWSER'):
            webbrowser.open(f'http://127.0.0.1:{port}/')

    threading.Thread(target=visit, daemon=True).start()
    server.run()


if __name__ == '__main__':
    launch()
