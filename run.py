"""HexGuard local web dashboard entry point."""

from __future__ import annotations

from app import create_app
from app.extensions import socketio

app = create_app()


if __name__ == "__main__":
    host = app.config.get("HOST", "127.0.0.1")
    port = int(app.config.get("PORT", 5000))
    debug = bool(app.config.get("DEBUG", False))
    # Disable Werkzeug's file reloader so staging uploaded .py files into data/tmp never restarts the server mid-scan.
    socketio.run(
        app,
        host=host,
        port=port,
        debug=debug,
        use_reloader=False,
        allow_unsafe_werkzeug=True,
    )
