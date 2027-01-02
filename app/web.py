"""Web UI entrypoint for the OMEGA AI HUB control plane."""
from pathlib import Path
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from app.main import app
from app.workspace import router as workspace_router, init_workspace_db

WEB_DIR = Path(__file__).resolve().parent / "web"
app.include_router(workspace_router)


@app.on_event("startup")
def initialize_adaptive_workspace() -> None:
    init_workspace_db()


app.mount("/assets", StaticFiles(directory=WEB_DIR / "assets"), name="omega-assets")


@app.get("/", include_in_schema=False)
def command_center():
    return FileResponse(WEB_DIR / "index.html")
