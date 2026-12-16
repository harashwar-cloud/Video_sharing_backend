# Movbee Google Drive Video Integration — Deployment & Operations Guide

## 1. Architecture Summary

- **Method A (Connected Google Account — OAuth 2.0 + PKCE)**:
  - Uses least-privilege `https://www.googleapis.com/auth/drive.readonly` + `openid email`.
  - Refresh tokens are encrypted at rest in MongoDB (`google_drive_connections`) using Fernet symmetric encryption (`GOOGLE_TOKEN_ENCRYPTION_KEY`).
  - Access tokens stay server-side in short-lived memory only and are **never** exposed in URLs, JWT claims, WebSockets, or frontend JavaScript.
- **Method B (Public Folder Links)**:
  - Uses the official Google Drive API v3 (`files.list` / `files.get`) with `GOOGLE_DRIVE_API_KEY`.
  - No HTML scraping or undocumented confirmation bypasses. If a public lookup lacks an API key or folder permission, the API returns an explicit authorization/configuration prompt.
- **Streaming & Seeking**:
  - `POST /api/google-drive/playback/create` inspects Drive metadata and issues a lightweight `bytes=0-1023` Range header probe without downloading the file.
  - Progressive HTML5 playback streams chunk-by-chunk via HTTP `206 Partial Content` (`Accept-Ranges: bytes`, `Content-Range`) authorized by either Bearer JWT or an `HttpOnly` signed playback cookie (`movbee_pb_{sessionId}`).
  - Unsupported containers (such as `.mkv` / `.avi`) recommend the official Google Drive `/preview` iframe fallback instead of forcing broken HTML5 decoding.
  - Genuine adaptive manifests (`.m3u8` / `.mpd`) parse actual quality variants cleanly; single progressive MP4/WebM files display their real original resolution honestly without fake ABR switches.
- **Room Privacy Guarantee**:
  - Every participant inside a Movbee room resolves their own individual playback session (`roomCode` membership verified). A host's private Google Drive OAuth credentials are **never** proxied to viewers who lack permission on Google Drive.

---

## 2. Google Cloud Console Setup

1. Enable the **Google Drive API** in **Google Cloud Console -> APIs & Services -> Library**.
2. Configure **OAuth consent screen** (`Google Auth Platform -> Audience` & `Data Access`):
   - **User Type**: `External` (supports personal Gmail and Google Workspace domains).
   - **Test users**: While Publishing status is **Testing**, add every Gmail/Workspace address you want to connect with (e.g. your own Gmail) under **Audience -> Test users -> + ADD USERS**; otherwise Google blocks Drive sign-in with `Error 403: access_denied ("has not completed the Google verification process")`.
   - **Scopes**: add `.../auth/drive.readonly`, `openid`, `email`.
3. Configure your **OAuth 2.0 Web Client** (`GOOGLE_CLIENT_ID` & `GOOGLE_CLIENT_SECRET`):
   - **Authorized JavaScript origins** (Frontend origins):
     - Local: `http://localhost:5173`, `http://127.0.0.1:5173`
     - Production: your deployed frontend HTTPS origin (e.g., `https://movbee.vercel.app`)
   - **Authorized redirect URIs** (Backend callback endpoints):
     - Local: `http://127.0.0.1:8000/api/integrations/google-drive/callback`
     - Production: `https://<your-backend-domain>/api/integrations/google-drive/callback`
4. Create an **API Key** (`GOOGLE_DRIVE_API_KEY`) restricted to **Google Drive API** (and backend server IP/referrer where appropriate) for browsing publicly shared Drive folders without OAuth sign-in.

---

## 3. Environment Variables

### Backend (`Video_sharing_backend_git/.env`)

```env
GOOGLE_CLIENT_ID=<your-oauth-client-id>.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=<your-oauth-client-secret>
GOOGLE_REDIRECT_URI=http://127.0.0.1:8000/api/integrations/google-drive/callback
GOOGLE_OAUTH_SCOPES=https://www.googleapis.com/auth/drive.readonly openid email
GOOGLE_DRIVE_API_KEY=<your-google-drive-api-key>
# Generate a 32-byte url-safe base64 Fernet key:
# python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
GOOGLE_TOKEN_ENCRYPTION_KEY=<generated-fernet-key>
FRONTEND_URL=http://127.0.0.1:5173
```

### Frontend (`Video_sharing_frontend_git/.env`)

```env
VITE_API_URL=http://127.0.0.1:8000
VITE_GOOGLE_CLIENT_ID=<your-oauth-client-id>.apps.googleusercontent.com
```

---

## 4. Production Deployment Notes (Cookies, HTTPS & Proxy Headers)

1. **HTTPS & `SameSite=None` Cookie Flow**:
   - When the frontend and backend run on different HTTPS origins (e.g., Vercel + Render), ensure the reverse proxy forwards `X-Forwarded-Proto: https` (or terminate TLS directly), so Movbee sets `movbee_pb_{sessionId}` with `Secure; HttpOnly; SameSite=None; Path=/api/google-drive/playback`.
   - Frontend `<video crossOrigin="use-credentials">` and `fetch(..., { credentials: 'include' })` send this cookie automatically on CORS-allowed origins listed in `FRONTEND_URL`.
2. **Streaming & Reverse Proxy Buffering**:
   - Do **not** buffer `StreamingResponse` on Nginx/reverse proxies (`proxy_buffering off` / pass-through streaming) and forward `Range`, `Content-Range`, and `Accept-Ranges` headers unmodified so HTTP 206 seeking starts instantaneously.
3. **MongoDB Atlas Indexes**:
   - Ensure MongoDB startup or index initialization creates indexes for `google_drive_connections`, `google_drive_file_cache`, and `playback_sessions` (TTL index on `expiresAt`).
