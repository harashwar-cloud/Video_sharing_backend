# Movbee Backend — Vercel Deployment Mode & Serverless Limitations

## 1. Entrypoint & Vercel Configuration

- **Framework Auto-Detection**: Vercel's Python runtime automatically detects FastAPI in [app/main.py](app/main.py) (`app = FastAPI(...)`) and routes `/health`, `/docs`, `/openapi.json`, and `/api/*` directly to it without requiring legacy `builds` rules.
- **[vercel.json](vercel.json)**: Uses `"functions": { "app/main.py": { "excludeFiles": ... } }` to exclude tests, local `.db` files, markdown docs, and media caches from the serverless bundle.
- **[.vercelignore](.vercelignore)**: Prevents uploading `.env`, local SQLite `.db` files, `.venv`, tests, and local uploads/caches.

---

## 2. Filesystem & Database Compatibility (`VERCEL=1`)

Because `/var/task` on Vercel is mounted **read-only**, startup and runtime paths automatically switch when `VERCEL=1`:

| Path / Component | Local Development | Cloud Run (`K_SERVICE`) | Vercel (`VERCEL=1`) |
| :--- | :--- | :--- | :--- |
| `UPLOAD_DIR` | `app/uploads` | `app/uploads` (or `UPLOAD_DIR` env) | `/tmp/movbee_uploads` (writable `/tmp`, ephemeral) |
| `CACHE_DIR` | `app/cache` | `/tmp/movbee_cache` | `/tmp/movbee_cache` (writable `/tmp`, ephemeral) |
| Default `DATABASE_URL` | `sqlite:///./syncstream.db` | `sqlite:///./syncstream.db` (or Postgres) | `sqlite:////tmp/movbee_syncstream.db` (or external Postgres) |
| MongoDB Pool / Connect | `maxPoolSize=50`, `2` ping attempts | `maxPoolSize=50`, `2` ping attempts | `maxPoolSize=10`, `1` ping attempt (5s timeouts) |
| Startup Index Check | Runs on startup | Runs on startup | Skipped by default (`RUN_STARTUP_INDEX_CHECK=false`) for fast cold starts |

> **Important:** `/tmp` on Vercel is **ephemeral per function instance** and must NOT be treated as permanent video storage. Configure `GCS_BUCKET` (plus `POST /api/videos/upload-url` + `POST /api/videos/upload-complete`) or Google Drive imports for persistent media.

---

## 3. Features That Cannot Run Reliably on Vercel Serverless

All routes remain preserved in code (zero endpoints deleted), but standard serverless invocation limits apply:

1. **Permanent WebSocket Connections & Multi-User Room Sync:**
   - `/ws-sync/websocket`, `/ws-browser/{code}`, `/ws-browser/{code}/video`, and `/ws-browser/{code}/audio` remain defined, and Vercel functions have request/timeout bounds plus **no shared cross-invocation RAM**.
   - `StompRoomManager`, `room_playback_runtime`, `room_locations_db`, `viewer_ready_db`, `SlidingWindowRateLimiter`, and `BrowserControlPlane` in-memory dictionaries are not shared across concurrent serverless invocations.
2. **Continuous Background Worker Bridge Loops:**
   - `_worker_events_loop`, `_worker_video_loop`, and `_worker_audio_loop` in `app/browser_control.py` do **not** run persistently in the background when `VERCEL=1` (`backgroundLoopsSupported: false`).
   - Stateless REST calls to an externally hosted `BROWSER_WORKER_URL` over HTTPS still work cleanly.
   - Keep `browser_worker/` running as a separate continuously running host/container service.
3. **Direct Multipart Uploads > 4.5 MB:**
   - Standard Vercel Serverless request payloads are capped (~4.5 MB). Larger direct video uploads should use `GCS_BUCKET` signed URLs (`POST /api/videos/upload-url` -> `PUT` to GCS -> `POST /api/videos/upload-complete`) or Google Drive.

---

## 4. Environment Variables to Set in Vercel (`movbee-backend`)

> `VERCEL` and `VERCEL_ENV` are injected automatically by Vercel (`ENVIRONMENT=production` is optional; `VERCEL_ENV=production` automatically enforces strong `JWT_SECRET`).

**Required for Production:**
- `JWT_SECRET` — Strong random secret (>= 32 chars)
- `MONGODB_URI` — MongoDB Atlas connection string (ensure Atlas Network Access allows Vercel egress, e.g. `0.0.0.0/0`)
- `MONGODB_DATABASE` — `syncstream`
- `FRONTEND_URL` — Comma-separated frontend origins (e.g. `https://movbee.vercel.app`)

**Recommended / Feature-Specific:**
- `ALLOWED_ORIGINS` — Additional CORS origins if needed
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`, `GOOGLE_TOKEN_ENCRYPTION_KEY`, `GOOGLE_DRIVE_API_KEY`
- `RESEND_API_KEY` / `BREVO_API_KEY` / `EMAIL_WEBHOOK_URL` + `SMTP_FROM_EMAIL`, `SMTP_FROM_NAME=Movbee Team`
- `BROWSER_WORKER_URL`, `BROWSER_WORKER_SECRET` (pointing to your separate `browser_worker` host)
- `GCS_BUCKET`, `GCS_UPLOAD_PREFIX`, `GCS_SIGNED_URL_EXPIRATION_SECONDS`, `GCS_SERVICE_ACCOUNT_EMAIL` (if using Google Cloud Storage for persistent uploads)
- `RUN_STARTUP_INDEX_CHECK=false` (default on Vercel; run `python -m app.init_runtime_indexes` manually after schema/index changes)
