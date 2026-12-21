# Movbee Backend — Render Deployment Guide

## 1. Supported Render Deployment Options

### Option A — Render Blueprint (`render.yaml`, Recommended)
1. Push your repository to GitHub (`main`).
2. In Render Dashboard, choose **New -> Blueprint** and select `harashwar-cloud/Video_sharing_backend`.
3. Render reads [render.yaml](render.yaml):
   - **Runtime:** Python (`PYTHON_VERSION=3.11.9`, matching [runtime.txt](runtime.txt))
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:**
     `uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-10000} --proxy-headers --forwarded-allow-ips=* --timeout-graceful-shutdown 15 --ws-ping-interval 25 --ws-ping-timeout 20`
   - **Health Check:** `/health`
   - **Instances:** `1` (`numInstances: 1`, required while room/WebSocket state is stored in process memory)

### Option B — Render Docker Web Service
1. Create a **New -> Web Service**, select **Docker** runtime pointing to [Dockerfile](Dockerfile).
2. Render automatically injects `PORT=10000` and `RENDER=true`.
3. Configure **Health Check Path:** `/health`.

---

## 2. Environment Variables to Set on Render

`RENDER=true` and `PORT` are injected automatically by Render. Because `RENDER=true` activates production mode, a strong **`JWT_SECRET`** (>= 32 characters) is **mandatory** (Blueprint auto-generates it via `generateValue: true`).

**Required:**
- `JWT_SECRET` — Strong 256-bit secret (`>= 32` chars)
- `MONGODB_URI` — MongoDB Atlas URI (allow Render egress IPs / `0.0.0.0/0` in Atlas Network Access)
- `MONGODB_DATABASE` — `syncstream`
- `FRONTEND_URL` — Comma-separated frontend origins (e.g. `https://your-frontend.vercel.app`)

**Email Verification (Important on Render Free Tier):**
- Render Free Web Services **block outbound SMTP ports `25`, `465`, and `587`**.
- Configure **one HTTPS email provider** over port `443`:
  - `RESEND_API_KEY` (or `BREVO_API_KEY` or `EMAIL_WEBHOOK_URL` + `EMAIL_WEBHOOK_SECRET`)
  - `SMTP_FROM_EMAIL`, `SMTP_FROM_NAME=Movbee Team`

**Google Sign-In & Drive OAuth:**
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_DRIVE_API_KEY`, `GOOGLE_TOKEN_ENCRYPTION_KEY`
- `GOOGLE_REDIRECT_URI=https://<your-render-service>.onrender.com/api/integrations/google-drive/callback`

**Storage & Browser Worker:**
- `GCS_BUCKET`, `GCS_UPLOAD_PREFIX`, `GCS_SIGNED_URL_EXPIRATION_SECONDS` — Optional Google Cloud Storage for persistent uploads across Render restarts/deploys (or attach a Render Persistent Disk on a paid plan and set `UPLOAD_DIR=/var/data/uploads`).
- `BROWSER_WORKER_URL`, `BROWSER_WORKER_SECRET` — URL and shared secret for your separately hosted `browser_worker/` service.
- `BROWSER_BRIDGE_MODE=on_demand`, `BROWSER_BRIDGE_IDLE_TIMEOUT_SECONDS=60` — Starts browser-worker bridge WebSockets only during active Shared Browser sessions so idle instances can sleep cleanly.

---

## 3. Render Operational Notes

- **Single Instance (`numInstances: 1`):** Do not scale `> 1` instance until `StompRoomManager` and `BrowserControlPlane` state are moved to shared Redis.
- **WebSockets:** All 4 endpoints (`/ws-sync/websocket`, `/ws-browser/{code}`, `/ws-browser/{code}/video`, `/ws-browser/{code}/audio`) run natively on Render with `--ws-ping-interval 25 --ws-ping-timeout 20`.
- **Free Plan Limits:** Free instances sleep after ~15 minutes of zero inbound HTTP/WebSocket traffic (`~60s` wake cold start) and have 512 MB RAM plus free-workspace monthly egress quotas. Upgrading to a Starter instance eliminates sleep spin-downs and unblocks SMTP ports `465`/`587`.
