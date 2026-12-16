# Movbee Authentication Setup Guide (Email Verification + Google Sign-In)

## 1. Environment Variables

### Backend (`Video_sharing_backend_git/.env`)
```env
# Existing MongoDB & JWT settings
MONGODB_URI=mongodb+srv://<user>:<password>@<cluster>/<db>?retryWrites=true&w=majority
MONGODB_DATABASE=syncstream
JWT_SECRET=<at-least-32-byte-secret>
FRONTEND_URL=http://localhost:5173

# SMTP STARTTLS (Email Verification PINs)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=<smtp-login-email-or-user>
SMTP_PASSWORD=<smtp-app-password-or-api-key>
SMTP_FROM_EMAIL=your_new_application_email@gmail.com
SMTP_FROM_NAME=Movbee Team
SMTP_USE_TLS=true

# Google Sign-In OAuth (must match VITE_GOOGLE_CLIENT_ID on frontend)
GOOGLE_CLIENT_ID=<your-google-oauth-client-id>.apps.googleusercontent.com
```

### Frontend (`Video_sharing_frontend_git/.env` / Vercel / Production)
```env
VITE_API_URL=http://127.0.0.1:8000
VITE_GOOGLE_CLIENT_ID=<your-google-oauth-client-id>.apps.googleusercontent.com
```

> Never commit `.env` files, SMTP passwords, `MONGODB_URI`, or `JWT_SECRET`.

---

## 2. Google Cloud Console Setup (Gmail & Google Workspace)

1. Open **Google Cloud Console -> APIs & Services -> OAuth consent screen**.
2. Set **User Type** to **External** (NOT Internal).
   - **Important**: External allows **both** personal `@gmail.com` accounts and **any** Google Workspace organization domain (`@company.com`, `@university.edu`, etc.). Setting it to *Internal* blocks Gmail and external organizations.
3. Fill in App Name (`Movbee`), Support Email, and Developer Contact Email.
   - No sensitive/restricted scopes are required for Google Identity Services ID-token sign-in (`openid`, `email`, `profile`).
   - While the OAuth app status is **Testing**, add test Gmail/Workspace emails under **Test users**, or publish the app to **In production** once ready.
4. Go to **APIs & Services -> Credentials -> Create Credentials -> OAuth client ID**.
   - Application type: **Web application**.
   - Add **Authorized JavaScript origins**:
     - `http://localhost:5173`
     - `http://127.0.0.1:5173`
     - `https://your-production-frontend.vercel.app` (exact deployment origin)
5. Copy the generated Client ID (`*.apps.googleusercontent.com`) to both:
   - `GOOGLE_CLIENT_ID` in backend `.env`
   - `VITE_GOOGLE_CLIENT_ID` in frontend `.env`

---

## 3. SMTP Setup

1. Recommended transactional providers: Resend SMTP, Brevo, Amazon SES, Mailgun, or Gmail App Password (for dev/low volume only).
2. Configure `SMTP_HOST`, `SMTP_PORT=587`, `SMTP_USE_TLS=true`, `SMTP_USERNAME`, `SMTP_PASSWORD`, and `SMTP_FROM_EMAIL`.
3. Email delivery uses STARTTLS asynchronously in a background thread pool so FastAPI requests remain responsive.

---

## 4. MongoDB Schema & Additive Indexes

All 19 existing Movbee indexes remain untouched. Additive auth fields on `users`:
- `email` (optional lowercase string, indexed uniquely when string)
- `emailVerified` (`bool`)
- `authProvider` (`"local"` | `"google"`)
- `googleSub` (optional immutable Google `sub` string, indexed uniquely when string)
- `displayName` (optional string)
- `emailVerifiedAt`, `googleLinkedAt`, `updatedAt` (UTC datetimes)

New `email_verifications` collection:
- `email`, `userId`, `pinHash` (keyed HMAC-SHA256), `pinSalt`, `attempts`, `maxAttempts` (`5`), `used`, `invalidated`, `deliveryStatus`, `requestIp`, `createdAt`, `expiresAt` (`10m` TTL).

Apply additive indexes safely (without dropping existing indexes or modifying records):
```powershell
cd Video_sharing_backend_git
..\.venv\Scripts\python.exe -m app.init_auth_indexes
```
