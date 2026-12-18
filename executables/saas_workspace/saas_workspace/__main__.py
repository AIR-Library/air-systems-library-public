"""Start the team workspace: python -m saas_workspace [--host 127.0.0.1] [--port 8000] [--data DIR].

WHAT: builds Settings from SAAS_* environment variables, opens the Workspace and serves it until Ctrl+C.
TOUCHES: the data folder (default ./data) and the given port. 2026-12-18, Claude Code session 6ba3ce59.
"""
from __future__ import annotations

import argparse

from .config import Settings
from .server import make_server
from .workspace import Workspace


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="saas_workspace", description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--data", default=None, help="data folder (default: SAAS_DATA_DIR or ./data)")
    args = ap.parse_args(argv)
    settings = Settings.from_env(args.data)
    ws = Workspace(settings)
    server = make_server(ws, args.host, args.port)
    host, port = server.server_address[:2]
    print(f"Team workspace running at http://{host}:{port}/  (data: {settings.data_dir})", flush=True)
    if settings.dev_mode:
        print("Dev mode: mail is printed here and payments are simulated (no money moves). "
              "Set SAAS_DEV_MODE=0 to turn the simulator route off.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        ws.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
