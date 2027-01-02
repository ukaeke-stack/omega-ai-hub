"""Adaptive workspace contracts, live task event protocol and artifact metadata API.

This module records orchestration state only. It does not execute third-party code,
claim that a runtime is live, or accept arbitrary worker output without authentication.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field

from app.main import DB_PATH, db, require_admin

router = APIRouter(prefix="/v1/workspace", tags=["adaptive-workspace"])

RENDERERS: dict[str, dict[str, Any]] = {
    "chat": {"label": "Chat and text", "output_types": ["text", "markdown", "json"], "interactive": True},
    "image": {"label": "Image gallery", "output_types": ["image"], "interactive": True},
    "video": {"label": "Video and timeline", "output_types": ["video"], "interactive": True},
    "audio": {"label": "Audio player", "output_types": ["audio", "transcript"], "interactive": True},
    "model3d": {"label": "Interactive 3D viewer", "output_types": ["model3d", "mesh", "scene"], "interactive": True},
    "design": {"label": "Editable design workspace", "output_types": ["design", "svg", "layers"], "interactive": True},
    "browser": {"label": "Live browser viewport", "output_types": ["browser_session", "screenshot"], "interactive": True},
    "agent": {"label": "Agent activity monitor", "output_types": ["task_trace", "agent_state"], "interactive": True},
    "code": {"label": "Code and app preview", "output_types": ["code", "terminal", "app_preview"], "interactive": True},
    "research": {"label": "Research and evidence", "output_types": ["document", "citation", "dataset"], "interactive": True},
    "avatar": {"label": "Live avatar demonstration", "output_types": ["avatar_stream", "demonstration"], "interactive": True},
    "simulation": {"label": "Interactive simulation", "output_types": ["simulation", "environment"], "interactive": True},
}
TASK_STATES = {"queued", "running", "paused", "succeeded", "failed", "cancelled"}
TERMINAL = {"succeeded", "failed", "cancelled"}
TRANSITIONS = {
    "queued": {"running", "cancelled", "failed"},
    "running": {"paused", "succeeded", "failed", "cancelled"},
    "paused": {"running", "cancelled", "failed"},
    "succeeded": set(), "failed": set(), "cancelled": set(),
}
EVENT_TYPES = {"task.started", "task.progress", "task.paused", "task.resumed", "task.completed", "task.failed", "task.cancelled", "renderer.state", "agent.activity", "browser.activity", "artifact.created", "user.intervention"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_workspace_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS workspace_capabilities (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '', input_schema TEXT NOT NULL DEFAULT '{}',
          output_types TEXT NOT NULL, renderer_ids TEXT NOT NULL, controls TEXT NOT NULL DEFAULT '[]',
          state TEXT NOT NULL DEFAULT 'candidate', created_at TEXT NOT NULL,
          UNIQUE(name, version)
        );
        CREATE TABLE IF NOT EXISTS workspace_tasks (
          id TEXT PRIMARY KEY, capability_id TEXT, title TEXT NOT NULL, prompt TEXT NOT NULL,
          state TEXT NOT NULL, renderer_ids TEXT NOT NULL, progress REAL NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL, error TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_workspace_tasks_created ON workspace_tasks(created_at);
        CREATE TABLE IF NOT EXISTS workspace_events (
          id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES workspace_tasks(id),
          sequence INTEGER NOT NULL, event_type TEXT NOT NULL, payload TEXT NOT NULL,
          created_at TEXT NOT NULL, UNIQUE(task_id, sequence)
        );
        CREATE TRIGGER IF NOT EXISTS workspace_events_no_update BEFORE UPDATE ON workspace_events
          BEGIN SELECT RAISE(ABORT, 'workspace events are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS workspace_events_no_delete BEFORE DELETE ON workspace_events
          BEGIN SELECT RAISE(ABORT, 'workspace events are append-only'); END;
        CREATE TABLE IF NOT EXISTS workspace_artifacts (
          id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES workspace_tasks(id),
          artifact_type TEXT NOT NULL, renderer_id TEXT NOT NULL, title TEXT NOT NULL,
          uri TEXT NOT NULL, mime_type TEXT, metadata TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_workspace_artifacts_task ON workspace_artifacts(task_id, created_at);
        """)


class CapabilityCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=2, max_length=120)
    version: str = Field(min_length=1, max_length=40)
    description: str = Field(default="", max_length=2000)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_types: list[str] = Field(min_length=1, max_length=20)
    renderer_ids: list[str] = Field(min_length=1, max_length=12)
    controls: list[str] = Field(default_factory=list, max_length=30)


class TaskCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    title: str = Field(min_length=2, max_length=180)
    prompt: str = Field(min_length=1, max_length=12000)
    capability_id: str | None = None
    renderer_ids: list[str] = Field(default_factory=list, max_length=12)


class TaskEventCreate(BaseModel):
    event_type: str
    payload: dict[str, Any] = Field(default_factory=dict)
    state: str | None = None
    progress: float | None = Field(default=None, ge=0, le=100)
    error: str | None = Field(default=None, max_length=2000)


class ArtifactCreate(BaseModel):
    artifact_type: str = Field(min_length=1, max_length=60)
    renderer_id: str
    title: str = Field(min_length=1, max_length=240)
    uri: str = Field(min_length=1, max_length=2048)
    mime_type: str | None = Field(default=None, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)


def append_event(conn: sqlite3.Connection, task_id: str, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    seq = conn.execute("SELECT COALESCE(MAX(sequence), 0) + 1 FROM workspace_events WHERE task_id=?", (task_id,)).fetchone()[0]
    item = {"id": str(uuid.uuid4()), "task_id": task_id, "sequence": seq, "event_type": event_type,
            "payload": payload, "created_at": now()}
    conn.execute("INSERT INTO workspace_events VALUES (?,?,?,?,?,?)",
                 (item["id"], task_id, seq, event_type, json.dumps(payload, sort_keys=True), item["created_at"]))
    return item


def task_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {**dict(row), "renderer_ids": json.loads(row["renderer_ids"])}


@router.get("/renderers")
def list_renderers() -> dict[str, Any]:
    return {"renderers": [{"id": key, **value} for key, value in RENDERERS.items()]}


@router.post("/capabilities", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
def register_workspace_capability(payload: CapabilityCreate) -> dict[str, Any]:
    unknown_outputs = set(payload.output_types) - {v for r in RENDERERS.values() for v in r["output_types"]}
    unknown_renderers = set(payload.renderer_ids) - set(RENDERERS)
    if unknown_outputs or unknown_renderers:
        raise HTTPException(422, detail={"unknown_output_types": sorted(unknown_outputs), "unknown_renderers": sorted(unknown_renderers)})
    compatible = {rid for rid in payload.renderer_ids if set(payload.output_types) & set(RENDERERS[rid]["output_types"])}
    if not compatible:
        raise HTTPException(422, detail="At least one renderer must support a declared output type")
    item_id, created = str(uuid.uuid4()), now()
    with db() as conn:
        try:
            conn.execute("INSERT INTO workspace_capabilities VALUES (?,?,?,?,?,?,?,?,?,?)",
                (item_id, payload.name, payload.version, payload.description, json.dumps(payload.input_schema),
                 json.dumps(payload.output_types), json.dumps(sorted(compatible)), json.dumps(payload.controls),
                 "candidate", created))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, detail="Capability name and version already registered") from exc
    return {"id": item_id, "name": payload.name, "version": payload.version, "state": "candidate",
            "output_types": payload.output_types, "renderer_ids": sorted(compatible), "created_at": created}


@router.get("/capabilities")
def list_workspace_capabilities() -> list[dict[str, Any]]:
    with db() as conn:
        rows = conn.execute("SELECT * FROM workspace_capabilities ORDER BY created_at DESC").fetchall()
    return [{**dict(r), "input_schema": json.loads(r["input_schema"]), "output_types": json.loads(r["output_types"]),
             "renderer_ids": json.loads(r["renderer_ids"]), "controls": json.loads(r["controls"])} for r in rows]


@router.post("/tasks", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
def create_workspace_task(payload: TaskCreate) -> dict[str, Any]:
    renderer_ids = payload.renderer_ids
    capability = None
    with db() as conn:
        if payload.capability_id:
            capability = conn.execute("SELECT * FROM workspace_capabilities WHERE id=?", (payload.capability_id,)).fetchone()
            if not capability:
                raise HTTPException(404, detail="Capability not found")
            if capability["state"] != "validated":
                raise HTTPException(409, detail="Capability is not validated; task was not dispatched")
            renderer_ids = json.loads(capability["renderer_ids"])
        if not renderer_ids or set(renderer_ids) - set(RENDERERS):
            raise HTTPException(422, detail="Choose one or more registered renderer IDs")
        task_id, created = str(uuid.uuid4()), now()
        conn.execute("INSERT INTO workspace_tasks VALUES (?,?,?,?,?,?,?,?,?,?)",
            (task_id, payload.capability_id, payload.title, payload.prompt, "queued",
             json.dumps(renderer_ids), 0, created, created, None))
        append_event(conn, task_id, "task.queued", {"message": "Task recorded; no runtime dispatch is implied."})
        row = conn.execute("SELECT * FROM workspace_tasks WHERE id=?", (task_id,)).fetchone()
    return task_dict(row)


@router.get("/tasks")
def list_workspace_tasks(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
    with db() as conn:
        rows = conn.execute("SELECT * FROM workspace_tasks ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [task_dict(r) for r in rows]


@router.get("/tasks/{task_id}")
def get_workspace_task(task_id: str) -> dict[str, Any]:
    with db() as conn:
        row = conn.execute("SELECT * FROM workspace_tasks WHERE id=?", (task_id,)).fetchone()
        if not row:
            raise HTTPException(404, detail="Task not found")
        events = conn.execute("SELECT * FROM workspace_events WHERE task_id=? ORDER BY sequence", (task_id,)).fetchall()
        artifacts = conn.execute("SELECT * FROM workspace_artifacts WHERE task_id=? ORDER BY created_at", (task_id,)).fetchall()
    result = task_dict(row)
    result["events"] = [{**dict(e), "payload": json.loads(e["payload"])} for e in events]
    result["artifacts"] = [{**dict(a), "metadata": json.loads(a["metadata"])} for a in artifacts]
    return result


@router.post("/tasks/{task_id}/events", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
def append_workspace_event(task_id: str, payload: TaskEventCreate) -> dict[str, Any]:
    if payload.event_type not in EVENT_TYPES:
        raise HTTPException(422, detail="Unsupported event type")
    with db() as conn:
        row = conn.execute("SELECT * FROM workspace_tasks WHERE id=?", (task_id,)).fetchone()
        if not row:
            raise HTTPException(404, detail="Task not found")
        state = payload.state or row["state"]
        if state not in TASK_STATES:
            raise HTTPException(422, detail="Invalid task state")
        if state != row["state"] and state not in TRANSITIONS[row["state"]]:
            raise HTTPException(409, detail=f"Invalid task transition: {row['state']} -> {state}")
        progress = payload.progress if payload.progress is not None else row["progress"]
        if progress < row["progress"]:
            raise HTTPException(409, detail="Task progress cannot move backwards")
        if state == "succeeded" and progress != 100:
            raise HTTPException(422, detail="Successful tasks must report 100 percent progress")
        terminal_event = {"succeeded": "task.completed", "failed": "task.failed", "cancelled": "task.cancelled"}
        if state in TERMINAL and payload.event_type != terminal_event[state]:
            raise HTTPException(422, detail=f"{state} state requires {terminal_event[state]}")
        if payload.event_type in terminal_event.values() and state not in TERMINAL:
            raise HTTPException(422, detail="Terminal event requires a terminal task state")
        if payload.event_type == "task.started" and state != "running":
            raise HTTPException(422, detail="task.started requires running state")
        if payload.event_type == "task.paused" and state != "paused":
            raise HTTPException(422, detail="task.paused requires paused state")
        if payload.event_type == "task.resumed" and state != "running":
            raise HTTPException(422, detail="task.resumed requires running state")
        conn.execute("UPDATE workspace_tasks SET state=?,progress=?,updated_at=?,error=? WHERE id=?",
                     (state, progress, now(), payload.error, task_id))
        return append_event(conn, task_id, payload.event_type, payload.payload)


@router.post("/tasks/{task_id}/artifacts", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
def create_workspace_artifact(task_id: str, payload: ArtifactCreate) -> dict[str, Any]:
    if payload.renderer_id not in RENDERERS:
        raise HTTPException(422, detail="Unknown renderer")
    from urllib.parse import urlsplit
    parsed = urlsplit(payload.uri)
    if parsed.scheme not in {"https", "s3", "gs"} or not parsed.netloc:
        raise HTTPException(422, detail="Artifact URI must use an approved remote storage scheme and include a host or bucket")
    if parsed.scheme == "https" and not parsed.hostname:
        raise HTTPException(422, detail="HTTPS artifact URI must include a valid hostname")
    with db() as conn:
        task = conn.execute("SELECT id, renderer_ids FROM workspace_tasks WHERE id=?", (task_id,)).fetchone()
        if not task:
            raise HTTPException(404, detail="Task not found")
        if payload.renderer_id not in json.loads(task["renderer_ids"]):
            raise HTTPException(422, detail="Artifact renderer was not selected for this task")
        if payload.artifact_type not in RENDERERS[payload.renderer_id]["output_types"]:
            raise HTTPException(422, detail="Artifact type is not supported by the selected renderer")
        artifact_id, created = str(uuid.uuid4()), now()
        conn.execute("INSERT INTO workspace_artifacts VALUES (?,?,?,?,?,?,?,?,?)",
                     (artifact_id, task_id, payload.artifact_type, payload.renderer_id, payload.title,
                      payload.uri, payload.mime_type, json.dumps(payload.metadata, sort_keys=True), created))
        append_event(conn, task_id, "artifact.created", {"artifact_id": artifact_id, "renderer_id": payload.renderer_id})
    return {"id": artifact_id, "task_id": task_id, "artifact_type": payload.artifact_type,
            "renderer_id": payload.renderer_id, "title": payload.title, "uri": payload.uri,
            "mime_type": payload.mime_type, "metadata": payload.metadata, "created_at": created}
