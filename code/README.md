# Ghost Data Still Exists — Runnable Audit Agent

## Run

From the repository root, with Python 3.10+:

```powershell
python -m pip install -r requirements.txt
python .\code\main.py
python .\code\evaluation\main.py
```

The pipeline reads participant-facing files from `dataset/` and writes `output.csv` at the repository root. It is deterministic and makes no network or external LLM calls.

## Evidence handling

- Resolves the request email against current identity snapshots and historical email, phone, and hash changes available by `audit_at`.
- Filters manifest files and embedded record timestamps to the request's audit cutoff.
- Parses JSON, SQLite-compatible SQL snapshots, text/log exports, PDFs, and screenshots where OCR is available.
- Uses exact identity tokens for text/log matching to avoid prefix collisions such as `user_43` matching `user_437`.
- Treats workflow statuses and activity results as claims, not proof.
- Emits only the challenge's permitted phases, operations, states, and exact step fields.

## OCR

PDF extraction uses `pypdf`. Screenshot OCR uses `Pillow` and `pytesseract`; install the Tesseract OCR executable separately if screenshots need to be processed. The Windows default path checked by the script is `C:\Program Files\Tesseract-OCR\tesseract.exe`. OCR failures are handled without stopping the run.

## Limitations

This is a conservative evidence-matching implementation, not a perfect reconstruction of every resource relationship. Where no participant-visible evidence can be linked to a subject by the audit cutoff, the case remains `INCOMPLETE` rather than inventing a resource or claiming deletion. The public-sample evaluation report records measured status, step, field, and sequence metrics.
