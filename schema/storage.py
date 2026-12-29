from __future__ import annotations

import sqlite3
import uuid
from pathlib import Path
from typing import Optional

from schema.models import Finding

_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    cwe_id TEXT NOT NULL,
    triage_status TEXT NOT NULL,
    feasibility_status TEXT NOT NULL,
    project_path TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_run_id ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_project_path ON findings(project_path);
"""

def _connect(db_path: str) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.executescript(_SCHEMA)
    return conn

def save_findings(db_path: str, findings: list[Finding]) -> None:
    conn = _connect(db_path)
    try:
        with conn:
            for f in findings:
                conn.execute(
                    """
                    INSERT INTO findings (id, run_id, cwe_id, triage_status, feasibility_status, project_path, data)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        triage_status=excluded.triage_status,
                        feasibility_status=excluded.feasibility_status,
                        data=excluded.data
                    """,
                    (
                        str(f.id),
                        str(f.run_id),
                        f.cwe_id,
                        f.triage_status.value,
                        f.feasibility_status.value,
                        f.project_path,
                        f.model_dump_json(),
                    ),
                )
    finally:
        conn.close()

def load_findings(
    db_path: str,
    run_id: Optional[uuid.UUID] = None,
    project_path: Optional[str] = None,
) -> list[Finding]:
    conn = _connect(db_path)
    try:
        query = "SELECT data FROM findings WHERE 1=1"
        params: list[str] = []
        if run_id is not None:
            query += " AND run_id = ?"
            params.append(str(run_id))
        if project_path is not None:
            query += " AND project_path = ?"
            params.append(project_path)
        query += " ORDER BY rowid DESC"
        rows = conn.execute(query, params).fetchall()
        return [Finding.model_validate_json(row[0]) for row in rows]
    finally:
        conn.close()
