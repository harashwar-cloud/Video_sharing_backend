# Movbee Backend — Google Cloud Run Deployment & Scaling Guide

## 1. Architecture Summary

- **FastAPI Backend (`Video_sharing_backend_git`)**: Runs via [Dockerfile](Dockerfile) (`uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080}`) on Google Cloud Run (`asia-south1`, Mumbai).
- **MongoDB Atlas**: Primary data store (`AsyncMongoClient` + bounded pool defaults `maxPoolSize=50`, `maxIdleTimeMS=60000`, `certifi` TLS). Ensure Atlas Network Access permits Cloud Run egress (either `0.0.0.0/0` or a Cloud NAT static egress IP).
- **PostgreSQL / SQLAlchemy**: Retained via `DATABASE_URL` (`psycopg2-binary` preserved cleanly in `requirements.txt`).
- **Google Cloud Storage (`GCS_BUCKET`)**: Stores permanent uploaded videos (`POST /api/videos/upload` and >32 MiB signed-URL flow `POST /api/videos/upload-url` + `POST /api/videos/upload-complete`) and streams Byte Ranges via `GET /api/videos/{video_id}/stream`. When `GCS_BUCKET` is unset, uploads fall back to local `UPLOAD_DIR`.
- **Browser Worker (`browser_worker/`)**: Remains a **separate continuously running service** (`uvicorn worker_app:app --workers 1`, port `8090` / `${PORT}`). Do not merge Playwright/Chrome into the FastAPI Cloud Run container.

---

## 2. Cloud Run Staging Configuration (`asia-south1`)

- **Region**: `asia-south1` (Mumbai)
- **CPU Allocation Mode**: Request-based CPU (`--cpu-throttling`, default) paired with `BROWSER_BRIDGE_MODE=on_demand` and `BROWSER_BRIDGE_IDLE_TIMEOUT_SECONDS=60`.
  - The 3 browser-worker bridge WebSocket loops (`/internal/events`, `/internal/video`, `/internal/audio`) launch automatically on demand when a room opens Shared Browser or calls `/ws-browser/{code}*`, reconnect with exponential backoff + jitter (`2s` to `30s`), and pause cleanly after 60s of zero active browser sessions so idle CPU can throttle without ping-timeout churn.
  - Note: While any user holds `/ws-sync/websocket` or `/ws-browser/*` open, Cloud Run treats the WebSocket as an active request (max timeout `3600s`).
- **Staging Scaling Guardrail**: **`--min-instances=1 --max-instances=1`** (or `--min-instances=0 --max-instances=1` for zero idle compute charges when rooms do not need to stay warm in memory).
- **Do NOT scale `--max-instances > 1` yet**:
  - `StompRoomManager`, `BrowserControlPlane` (`permissions`, `clients`, `video_clients`, `audio_clients`, `_last_viewer_presence`), `room_playback_runtime`, `room_locations_db`, `viewer_ready_db`, `SlidingWindowRateLimiter`, and Google Drive OAuth states are stored in process memory. Session affinity does **not** guarantee shared room state between two viewers landing on different backend instances.

---

## 3. Future Multi-Instance Scaling Strategy (When `--max-instances > 1` Is Needed)

1. **Pub/Sub Fan-Out (`Redis` / Memorystore or Upstash)**:
   - Publish STOMP room frames (`/topic/room/{code}/*`), kick revocations, and permission updates over Redis Pub/Sub so all backend instances fan out to their locally attached WebSockets.
2. **Distributed Runtime State**:
   - Move `room_playback_runtime`, `room_locations_db`, `viewer_ready_db`, `RoomBrowserPermissions`, rate limiters, and Drive PKCE `oauth_states` into Redis with short TTLs.
3. **Browser Worker Bridge Routing**:
   - Route `/ws-browser/{code}*` streams via a dedicated stateful worker-bridge relay or Redis Streams / single-room consistent hashing so `VIEWER_PRESENCE` and `ADAPT_HINT` counts aggregate globally instead of per backend instance.
4. **WebSocket Reconnections (`3600s` Cloud Run Timeout)**:
   - Cloud Run forcibly closes individual WebSocket connections after 3600s. Clients must reconnect automatically (exponential backoff) and emit `SYNC_REQUEST` on `/ws-sync/websocket` to re-hydrate playback position cleanly.

---

## 4. Google Cloud Storage CORS & IAM Requirements

1. Grant the Cloud Run runtime service account:
   - `roles/storage.objectAdmin` on your `GCS_BUCKET` (upload, metadata inspect, streaming read, delete).
   - `roles/iam.serviceAccountTokenCreator` on itself so V4 Signed URLs work via IAM `signBlob` without shipping private JSON keys inside the container.
2. Configure CORS on `GCS_BUCKET` so the frontend origin (`FRONTEND_URL`) can `PUT` directly to V4 signed upload URLs:
   ```json
   [
     {
       "origin": ["https://your-frontend-domain.vercel.app", "http://localhost:5173"],
       "method": ["PUT", "HEAD", "OPTIONS"],
       "responseHeader": ["Content-Type", "ETag"],
       "maxAgeSeconds": 3600
     }
   ]
   ```

---

## 5. Manual `gcloud` Deployment Commands (Run Only After Approving Billing)

> **Prerequisites**: Install Google Cloud CLI (`gcloud`), run `gcloud auth login`, and ensure billing is linked to your target project.

```powershell
$PROJECT_ID = "<YOUR_GCP_PROJECT_ID>"
$REGION = "asia-south1"
$REPO = "movbee"
$SERVICE = "movbee-backend"
$IMAGE = "$REGION-docker.pkg.dev/$PROJECT_ID/$REPO/$SERVICE`:latest"
$SA_NAME = "movbee-backend-sa"
$SA_EMAIL = "$SA_NAME@$PROJECT_ID.iam.gserviceaccount.com"
$GCS_BUCKET = "<YOUR_UNIQUE_GCS_BUCKET>"

# 1. Select project and enable required APIs
gcloud config set project $PROJECT_ID
gcloud services enable run.googleapis.com artifactregistry.googleapis.com secretmanager.googleapis.com storage.googleapis.com iamcredentials.googleapis.com

# 2. Create Artifact Registry Docker repository & service account
gcloud artifacts repositories create $REPO --repository-format=docker --location=$REGION
gcloud iam service-accounts create $SA_NAME --display-name="Movbee Backend Cloud Run SA"

# 3. Optional GCS bucket + CORS + IAM signBlob permissions
gcloud storage buckets create "gs://$GCS_BUCKET" --location=$REGION --uniform-bucket-level-access
gcloud storage buckets add-iam-policy-binding "gs://$GCS_BUCKET" --member="serviceAccount:$SA_EMAIL" --role="roles/storage.objectAdmin"
gcloud iam service-accounts add-iam-policy-binding $SA_EMAIL --member="serviceAccount:$SA_EMAIL" --role="roles/iam.serviceAccountTokenCreator"

# 4. Build & push backend container image (from Video_sharing_backend_git/)
gcloud builds submit --tag $IMAGE .

# 5. Store sensitive runtime secrets in Google Secret Manager (do NOT hardcode in scripts)
# Create secrets once via: gcloud secrets create MONGODB_URI --replication-policy="automatic"
# Upload secret value via: Set/pipe secret file cleanly without shell history leaks.

# 6. Deploy FastAPI backend to Cloud Run (request-based CPU, 1 instance staging cap, 3600s WS timeout)
gcloud run deploy $SERVICE `
  --image $IMAGE `
  --region $REGION `
  --platform managed `
  --service-account $SA_EMAIL `
  --allow-unauthenticated `
  --port 8080 `
  --cpu 1 `
  --memory 1Gi `
  --min-instances 1 `
  --max-instances 1 `
  --timeout 3600 `
  --cpu-throttling `
  --session-affinity `
  --startup-probe="httpGet.path=/health,initialDelaySeconds=2,periodSeconds=5,failureThreshold=6,timeoutSeconds=3" `
  --set-env-vars="ENVIRONMENT=production,TRUST_PROXY_HEADERS=true,MONGODB_DATABASE=syncstream,BROWSER_BRIDGE_MODE=on_demand,BROWSER_BRIDGE_IDLE_TIMEOUT_SECONDS=60,GCS_BUCKET=$GCS_BUCKET,FRONTEND_URL=https://<your-frontend-domain>,BROWSER_WORKER_URL=https://<your-browser-worker-host>" `
  --set-secrets="MONGODB_URI=MONGODB_URI:latest,JWT_SECRET=JWT_SECRET:latest,BROWSER_WORKER_SECRET=BROWSER_WORKER_SECRET:latest,GOOGLE_CLIENT_ID=GOOGLE_CLIENT_ID:latest,GOOGLE_CLIENT_SECRET=GOOGLE_CLIENT_SECRET:latest,GOOGLE_TOKEN_ENCRYPTION_KEY=GOOGLE_TOKEN_ENCRYPTION_KEY:latest,RESEND_API_KEY=RESEND_API_KEY:latest"
```

## 6. Separate `browser_worker/` Host Instructions

Keep [../browser_worker](../browser_worker) hosted continuously on your separate VM / container host (minimum 1–2 vCPU, >=2 GiB RAM):
- Run `uvicorn worker_app:app --host 0.0.0.0 --port 8090 --workers 1` (`--workers 1` is required because Playwright contexts are in-memory).
- Set identical `BROWSER_WORKER_SECRET` on both the worker host and Cloud Run Secret Manager.
- Expose HTTPS (`https://<your-browser-worker-host>`) with WebSocket upgrade support enabled so FastAPI's on-demand bridge (`wss://.../internal/events`, `/internal/video`, `/internal/audio`) reaches the worker reliably.
