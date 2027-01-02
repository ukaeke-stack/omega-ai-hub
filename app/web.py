"""Web UI entrypoint for the OMEGA AI HUB control plane."""
from pathlib import Path
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from app.main import app

WEB_DIR = Path(__file__).resolve().parent / "web"
app.mount("/assets", StaticFiles(directory=WEB_DIR / "assets"), name="omega-assets")

@app.get("/", include_in_schema=False)
def command_center():
    return FileResponse(WEB_DIR / "index.html")
