# Self-Hosted Deployment

1. Install backend dependencies and run FastAPI Control Room:
```powershell
.\.venv\Scripts\uvicorn.exe backend.main:app --host 127.0.0.1 --port 8000
```
2. For PostgreSQL persistence, set `DATABASE_URL=postgresql+psycopg://user:pass@host:5432/aisec`.
3. Put a TLS reverse proxy (Nginx / Caddy / ALB) in front of Uvicorn if exposing outside localhost.
4. Build & distribute `ai-sec-connector`:
```powershell
python -m build packages/ai-sec-connector
```
