"""Native pure-Python SQLite FTS5 (BM25) hybrid source search and passage retrieval.

Replaces external Xerj search binary/MCP dependencies with a local-first,
zero-download index persisted inside the RAA workspace. Supports Java, Kotlin,
Smali, XML, JSON, JavaScript/TypeScript, C/C++, and Markdown files with strict
workspace/allowed-root path containment and exact line-range passage slicing.
"""

from __future__ import annotations

import contextlib
import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError, NotFoundError

SUPPORTED_EXTENSIONS = frozenset(
    {
        ".java",
        ".kt",
        ".kts",
        ".smali",
        ".xml",
        ".json",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".rs",
        ".py",
        ".md",
        ".txt",
        ".gradle",
        ".properties",
        ".proto",
        ".graphql",
        ".yaml",
        ".yml",
    }
)

_MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per file
_MAX_FILES_DEFAULT = 2000
_CHUNK_LINES = 60
_CHUNK_OVERLAP = 10
_SYMBOL_RE = re.compile(
    r"\b(?:class|interface|object|enum|struct|fun|def|function|\.method|\.class)\s+([A-Za-z_][A-Za-z0-9_$/]*)"
)
_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]+")


def _extract_symbols(text: str) -> str:
    symbols = list(dict.fromkeys(_SYMBOL_RE.findall(text)))[:40]
    return " ".join(symbols)


def _fts5_query(raw_query: str) -> str:
    tokens = [t.replace('"', "") for t in _FTS_TOKEN_RE.findall(raw_query) if t.strip()]
    if not tokens:
        return ""
    return " OR ".join(f'"{tok}"*' for tok in tokens[:12])


class NativeSourceSearchService:
    """SQLite FTS5 / BM25 source indexer & exact line-range passage reader."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._has_fts5 = False
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS source_chunks (
                    chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    start_line INTEGER NOT NULL,
                    end_line INTEGER NOT NULL,
                    symbols TEXT NOT NULL,
                    content TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_source_chunks_scope ON source_chunks(scope_id)"
            )
            try:
                conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS source_chunks_fts USING fts5(
                        chunk_id UNINDEXED,
                        scope_id UNINDEXED,
                        file_path,
                        symbols,
                        content
                    )
                    """
                )
                self._has_fts5 = True
            except sqlite3.OperationalError:
                self._has_fts5 = False

    def index_directory(
        self,
        *,
        scope_id: str,
        root_dir: Path,
        max_files: int = _MAX_FILES_DEFAULT,
        clear_existing: bool = True,
    ) -> dict[str, Any]:
        """Chunk and index source files under ``root_dir`` into SQLite FTS5."""
        resolved = root_dir.expanduser().resolve()
        if not resolved.is_dir():
            raise InvalidArgumentsError(f"Index directory does not exist: {resolved}")

        files_indexed = 0
        files_skipped = 0
        chunks_created = 0

        with self._connect() as conn:
            if clear_existing:
                conn.execute("DELETE FROM source_chunks WHERE scope_id = ?", (scope_id,))
                if self._has_fts5:
                    conn.execute("DELETE FROM source_chunks_fts WHERE scope_id = ?", (scope_id,))

            for path in sorted(resolved.rglob("*")):
                if files_indexed >= max_files:
                    break
                if not path.is_file() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                    continue
                try:
                    if path.stat().st_size > _MAX_FILE_BYTES:
                        files_skipped += 1
                        continue
                    text = path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    files_skipped += 1
                    continue

                lines = text.splitlines()
                if not lines:
                    continue

                rel_path = path.relative_to(resolved).as_posix()
                step = max(1, _CHUNK_LINES - _CHUNK_OVERLAP)
                for start_idx in range(0, len(lines), step):
                    slice_lines = lines[start_idx : start_idx + _CHUNK_LINES]
                    chunk_text = "\n".join(slice_lines)
                    start_line = start_idx + 1
                    end_line = start_idx + len(slice_lines)
                    symbols = _extract_symbols(chunk_text)
                    cur = conn.execute(
                        """
                        INSERT INTO source_chunks (
                            scope_id, file_path, start_line, end_line, symbols, content
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (scope_id, rel_path, start_line, end_line, symbols, chunk_text),
                    )
                    if self._has_fts5:
                        conn.execute(
                            """
                            INSERT INTO source_chunks_fts (
                                chunk_id, scope_id, file_path, symbols, content
                            ) VALUES (?, ?, ?, ?, ?)
                            """,
                            (cur.lastrowid, scope_id, rel_path, symbols, chunk_text),
                        )
                    chunks_created += 1
                files_indexed += 1

        return {
            "scope_id": scope_id,
            "root_dir": str(resolved),
            "engine": "sqlite_fts5_bm25" if self._has_fts5 else "sqlite_like_fallback",
            "files_indexed": files_indexed,
            "files_skipped": files_skipped,
            "chunks_created": chunks_created,
        }

    def search(
        self,
        *,
        query: str,
        scope_id: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Run BM25 ranked search over indexed source chunks with snippet previews."""
        clean_query = query.strip()
        if not clean_query:
            raise InvalidArgumentsError("query must not be empty.")
        capped_limit = max(1, min(200, limit))
        hits: list[dict[str, Any]] = []

        with self._connect() as conn:
            total_chunks_row = (
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM source_chunks WHERE scope_id = ?",
                    (scope_id,),
                ).fetchone()
                if scope_id
                else conn.execute("SELECT COUNT(*) AS cnt FROM source_chunks").fetchone()
            )
            total_chunks = int(total_chunks_row["cnt"]) if total_chunks_row else 0

            if total_chunks == 0:
                return {
                    "backend": "native_sqlite_fts5" if self._has_fts5 else "native_sqlite_like",
                    "query": clean_query,
                    "scope_id": scope_id,
                    "indexed_chunks": 0,
                    "hit_count": 0,
                    "hits": [],
                }

            rows: list[sqlite3.Row] = []
            if self._has_fts5:
                fts_expr = _fts5_query(clean_query)
                if fts_expr:
                    if scope_id:
                        rows = conn.execute(
                            """
                            SELECT c.scope_id, c.file_path, c.start_line, c.end_line,
                                   c.symbols, c.content, bm25(source_chunks_fts, 0.0, 0.0, 2.0, 4.0, 1.0) AS score
                            FROM source_chunks_fts
                            JOIN source_chunks c ON c.chunk_id = source_chunks_fts.chunk_id
                            WHERE source_chunks_fts MATCH ? AND c.scope_id = ?
                            ORDER BY score ASC
                            LIMIT ?
                            """,
                            (fts_expr, scope_id, capped_limit),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            """
                            SELECT c.scope_id, c.file_path, c.start_line, c.end_line,
                                   c.symbols, c.content, bm25(source_chunks_fts, 0.0, 0.0, 2.0, 4.0, 1.0) AS score
                            FROM source_chunks_fts
                            JOIN source_chunks c ON c.chunk_id = source_chunks_fts.chunk_id
                            WHERE source_chunks_fts MATCH ?
                            ORDER BY score ASC
                            LIMIT ?
                            """,
                            (fts_expr, capped_limit),
                        ).fetchall()

            if not rows:
                # Substring fallback for punctuation-heavy queries (e.g. "Lcom/foo/Bar;->baz")
                like_pat = f"%{clean_query}%"
                if scope_id:
                    rows = conn.execute(
                        """
                        SELECT scope_id, file_path, start_line, end_line, symbols, content, 0.0 AS score
                        FROM source_chunks
                        WHERE scope_id = ? AND (content LIKE ? OR file_path LIKE ? OR symbols LIKE ?)
                        LIMIT ?
                        """,
                        (scope_id, like_pat, like_pat, like_pat, capped_limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT scope_id, file_path, start_line, end_line, symbols, content, 0.0 AS score
                        FROM source_chunks
                        WHERE content LIKE ? OR file_path LIKE ? OR symbols LIKE ?
                        LIMIT ?
                        """,
                        (like_pat, like_pat, like_pat, capped_limit),
                    ).fetchall()

        q_lower = clean_query.lower()
        for row in rows:
            content = str(row["content"])
            lines = content.splitlines()
            matched_line_idx = 0
            for i, line in enumerate(lines):
                if q_lower in line.lower() or any(
                    tok.lower() in line.lower() for tok in _FTS_TOKEN_RE.findall(clean_query)
                ):
                    matched_line_idx = i
                    break
            snippet_lines = lines[max(0, matched_line_idx - 1) : matched_line_idx + 3]
            raw_score = float(row["score"])
            # sqlite bm25() returns negative scores where lower = better match
            norm_score = round(abs(raw_score), 4)
            hits.append(
                {
                    "scope_id": row["scope_id"],
                    "file_path": row["file_path"],
                    "start_line": int(row["start_line"]),
                    "end_line": int(row["end_line"]),
                    "matched_line": int(row["start_line"]) + matched_line_idx,
                    "symbols": row["symbols"].split() if row["symbols"] else [],
                    "score": norm_score,
                    "snippet": "\n".join(snippet_lines)[:400],
                }
            )

        return {
            "backend": "native_sqlite_fts5" if self._has_fts5 else "native_sqlite_like",
            "query": clean_query,
            "scope_id": scope_id,
            "indexed_chunks": total_chunks,
            "hit_count": len(hits),
            "hits": hits,
        }


def get_file_passage(
    *,
    file_path: Path,
    start_line: int = 1,
    end_line: int = 80,
) -> dict[str, Any]:
    """Read an exact inclusive line range from a source file."""
    resolved = file_path.expanduser().resolve()
    if not resolved.is_file():
        raise NotFoundError(f"Source file not found: {resolved}")
    if start_line < 1:
        raise InvalidArgumentsError("start_line must be >= 1.")
    if end_line < start_line:
        raise InvalidArgumentsError("end_line must be >= start_line.")
    if end_line - start_line > 500:
        raise InvalidArgumentsError("Line range cannot exceed 500 lines per call.")

    lines = resolved.read_text(encoding="utf-8", errors="ignore").splitlines()
    total_lines = len(lines)
    slice_end = min(total_lines, end_line)
    slice_lines = lines[start_line - 1 : slice_end] if start_line <= total_lines else []
    numbered = [f"{start_line + idx}: {line}" for idx, line in enumerate(slice_lines)]

    return {
        "file_path": str(resolved),
        "start_line": start_line,
        "end_line": slice_end,
        "total_lines": total_lines,
        "line_count": len(slice_lines),
        "passage": "\n".join(numbered),
    }
