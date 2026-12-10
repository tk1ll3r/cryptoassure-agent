"""`t3 web` command."""
from __future__ import annotations

import typer

from t3agent.cli import app, console


@app.command()
def web(host: str = typer.Option("127.0.0.1", help="bind address (no auth in this build: keep it on localhost)"), port: int = typer.Option(8000)) -> None:
    """Start the web dashboard."""
    import uvicorn

    console.print(f"dashboard on http://{host}:{port}")
    uvicorn.run("t3agent.web.app:app", host=host, port=port, log_level="warning")
