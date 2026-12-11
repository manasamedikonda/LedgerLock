# LedgerLock

Secure document-sharing system built with Node.js, Express, EJS, MongoDB Atlas, and GridFS.

## Features
- **Server-side sessions** (`express-session` + `connect-mongo`, `httpOnly`, `sameSite=strict`, `secure` in production)
- **Central authorisation gate** (`authorize(userId, docId, requiredLevel)`) returning `404` on ungranted documents to prevent existence leakage
- **Immediate revocation & optional expiry** (no signed URLs; `Cache-Control: no-store`; grant re-checked at stream time)
- **Strict permission levels** (`view` = inline only; `download` = `Content-Disposition: attachment`)
- **Tamper-evident audit log** (append-only SHA-256 hash chain with `/audit/verify` and per-document Access Report)

## Environment Variables

Copy `.env.example` to `.env` and fill in your values:

| Variable | Required | Description |
| :--- | :--- | :--- |
| `PORT` | No | HTTP port (default `3000`) |
| `NODE_ENV` | No | `development`, `test`, or `production` |
| `MONGODB_URI` | Yes | Primary MongoDB Atlas connection string |
| `AUDIT_MONGODB_URI` | No | Optional dedicated Atlas URI for the insert+find-only audit user |
| `SESSION_SECRET` | Yes | Long random string (at least 32 chars) for signing session cookies |
| `MAX_FILE_SIZE_BYTES` | No | Max upload size in bytes (default `5242880` = 5 MB) |

## Local Setup

```bash
npm install
cp .env.example .env
# Edit .env with your MongoDB Atlas URI and SESSION_SECRET
npm start
```

Run the security test suite (uses `mongodb-memory-server`, no external DB needed):

```bash
npm test
```

## MongoDB Atlas Setup (Including Insert-Only Audit Role)

1. Create a MongoDB Atlas cluster and database (e.g. `ledgerlock`).
2. Create the primary app database user with `readWrite` on `ledgerlock` -> set as `MONGODB_URI`.
3. **(G5 Hardening) Create the dedicated Audit-Only Custom Role:**
   - In Atlas UI: **Database Access** -> **Custom Roles** -> **Add New Custom Role**.
   - Role Name: `auditAppendOnly`
   - Actions:
     - `insert` on database `ledgerlock`, collection `auditlogs`
     - `find` on database `ledgerlock`, collection `auditlogs`
   - Do **not** grant `update`, `remove`, or `dropCollection`.
   - Create a database user (e.g. `ledgerlock_audit`) assigned ONLY the `auditAppendOnly` role.
   - Set its connection string as `AUDIT_MONGODB_URI` in your environment.

## Deploy on Render

1. Push this repository to GitHub (ensure `.env` is gitignored).
2. In Render, create a new **Web Service** connected to your repo.
3. Build Command: `npm install`
4. Start Command: `npm start`
5. Add Environment Variables in Render:
   - `NODE_ENV=production`
   - `MONGODB_URI=<your primary Atlas URI>`
   - `AUDIT_MONGODB_URI=<your audit-only Atlas URI>`
   - `SESSION_SECRET=<64-char random hex>`
6. Deploy. Render terminates TLS at the proxy; `app.set('trust proxy', 1)` ensures `secure` session cookies work properly.

## Short Demo Script

1. **Sign up** User A (`alice@example.com`) and User B (`bob@example.com`).
2. **Upload** a PDF or TXT file as Alice -> verify it appears under *Owned by me*.
3. **IDOR check**: Copy the document ID from Alice's URL and visit `/documents/<id>/view` as Bob -> observe `404 Not Found` and Alice's *Denied attempts* counter increments.
4. **View-only share**: Alice shares the document with Bob at level `view`. Bob can open `/view` (inline) but gets `403 Forbidden` on `/download`.
5. **Upgrade & Immediate Revoke**: Alice upgrades Bob to `download`, Bob downloads the file, then Alice clicks **Revoke Immediately**. Refreshing the exact same `/download` URL as Bob immediately returns `404`.
6. **Audit & Tamper Detection**: Alice opens **Audit** and **Access Report** (shows `Chain Integrity: VALID`). Calling `GET /audit/verify` returns `{"valid":true,...}`. Modifying a row directly in Atlas causes `/audit/verify` and the Access Report badge to report `BROKEN` at the exact tampered `seq`.
