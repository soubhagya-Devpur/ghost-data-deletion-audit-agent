import csv
import json
import re
import sqlite3
from pathlib import Path
from datetime import datetime


ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "dataset"
EVIDENCE_DIR = DATASET / "evidence"
MANIFEST = DATASET / "evidence_files.csv"


def parse_time(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except (ValueError, TypeError):
        return None


def load_manifest():
    with MANIFEST.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def extract_text(path):
    """Extract searchable text from supported evidence formats."""
    suffix = path.suffix.lower()

    if suffix in (".txt", ".log", ".sql", ".json", ".csv"):
        return path.read_text(
            encoding="utf-8", errors="replace"
        )

    if suffix == ".pdf":
        try:
            from pypdf import PdfReader
            reader = PdfReader(str(path))
            return "\n".join(
                page.extract_text() or ""
                for page in reader.pages
            )
        except ImportError:
            return ""
        except Exception:
            return ""

    if suffix in (".png", ".jpg", ".jpeg"):
        try:
            import pytesseract
            from PIL import Image
            return pytesseract.image_to_string(
                Image.open(path)
            )
        except ImportError:
            return ""
        except Exception:
            return ""

    return ""


def extract_sqlite_text(path):
    """Read SQLite-compatible SQL evidence without modifying it."""
    try:
        connection = sqlite3.connect(
            f"file:{path.resolve().as_posix()}?mode=ro",
            uri=True
        )
        output = []

        tables = connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table'"
        ).fetchall()

        for (table,) in tables:
            safe_table = table.replace('"', '""')
            output.append(f"\nTABLE: {table}")

            cursor = connection.execute(
                f'SELECT * FROM "{safe_table}"'
            )
            columns = [item[0] for item in cursor.description]

            for row in cursor.fetchall():
                output.append(json.dumps(
                    dict(zip(columns, row)),
                    default=str,
                    ensure_ascii=False
                ))

        connection.close()
        return "\n".join(output)

    except (sqlite3.Error, OSError):
        return ""


def load_evidence(audit_at):
    """
    Load evidence captured no later than audit_at.
    Returns searchable evidence records.
    """
    cutoff = parse_time(audit_at)
    if cutoff is None:
        raise ValueError(f"Invalid audit_at: {audit_at}")

    results = []

    for item in load_manifest():
        captured = parse_time(item.get("captured_at"))

        if captured is None or captured > cutoff:
            continue

        relative_path = Path(item["file_path"])
        path = DATASET / relative_path

        if not path.is_file():
            continue

        content = extract_text(path)

        # SQL text is retained as fallback if the export is not
        # a directly executable SQLite script.
        if path.suffix.lower() == ".sql":
            sqlite_content = extract_sqlite_text(path)
            if sqlite_content:
                content += "\n" + sqlite_content

        results.append({
            "evidence_id": item["file_id"],
            "file_path": item["file_path"],
            "origin": item.get("origin", ""),
            "captured_at": item["captured_at"],
            "content": content
        })

    return results


def search_evidence(evidence, identifiers, resource_ids=None):
    """
    Find evidence containing known identifiers or resource IDs.

    identifiers may be a dictionary of sets or a list of strings.
    Returns matching evidence and matched terms.
    """
    terms = set()

    if isinstance(identifiers, dict):
        for values in identifiers.values():
            if isinstance(values, (set, list, tuple)):
                terms.update(str(v) for v in values if v)
            elif values:
                terms.add(str(values))
    elif identifiers:
        terms.update(str(v) for v in identifiers if v)

    if resource_ids:
        terms.update(str(v) for v in resource_ids if v)

    terms = {
        term.strip()
        for term in terms
        if len(term.strip()) >= 3
    }

    matches = []

    for item in evidence:
        content = item["content"]
        content_lower = content.casefold()

        found = sorted(
            term for term in terms
            if term.casefold() in content_lower
        )

        if found:
            matches.append({
                "evidence_id": item["evidence_id"],
                "file_path": item["file_path"],
                "captured_at": item["captured_at"],
                "matched_terms": found
            })

    return matches


if __name__ == "__main__":
    manifest = load_manifest()
    print(f"Evidence manifest entries: {len(manifest)}")

    sample = load_evidence("2026-10-01T23:59:59Z")
    print(f"Evidence files loaded: {len(sample)}")

    for item in sample:
        print(
            item["evidence_id"],
            item["file_path"],
            f"({len(item['content'])} characters)"
        )
