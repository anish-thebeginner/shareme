# ShareMe
Anonymous file sharing: no accounts, files up to 10 GB, optional password, expiry (1-30 days) and download limit.

## Run locally
    npm install && npm test && npm start        # http://localhost:3000

## Docker + HTTPS (any VM)
    cp .env.example .env    # set DOMAIN, BASE_URL, IP_SALT (openssl rand -hex 32)
    docker compose up -d --build

Point your domain's DNS at the VM; Caddy gets the TLS certificate automatically.

## Uploads
The web page uploads in 64 MB chunks and resumes after a dropped connection or page reload (same file, same browser).
API: `POST /api/uploads` (JSON: name, size, days, maxDownloads, password) -> `PATCH /api/uploads/:id` with `Upload-Offset` -> `POST /api/uploads/:id/complete`.
The one-shot `PUT /api/upload` (handy with `curl -T`) is disabled automatically when Turnstile is on.

## Bot check
Create a free Turnstile widget in Cloudflare, put the keys in `.env`, restart. `/metrics` and `/healthz` are hidden from the public by Caddy.

## Design notes
- Bytes are streamed to disk untouched and hashed on the fly; nothing is transcoded or buffered.
- Share and manage tokens: 256-bit CSPRNG, only SHA-256 hashes stored. Link passwords: Argon2id.
- Password attempts limited to 5 per 10 minutes per IP; uploads 20/hour and 20 GB/day per IP.
- Storage keys are random; the original filename is metadata only. IPs are salted-hashed in the audit log (30-day retention).
- No cookies or sessions, so there is nothing for CSRF to target.
- Files are not encrypted by the app. Use an encrypted disk (LUKS) or host-level encryption.
- 10 GB files exceed most free storage tiers; the VM disk is your quota.

## Object storage (R2 / B2 / MinIO)
Set `S3_BUCKET` and the `S3_*` variables in `.env` and restart; finished files then live in the bucket under `uploads/<random key>` and the VM disk only holds uploads in progress (up to 10 GB each while staging). Create the bucket first (private, no public access). Expiry, manage-link deletion and cleanup delete the object; if a delete fails the record is kept and retried hourly.
- Encryption at rest: R2 encrypts every object by default. B2: set `S3_SSE=AES256`. Local MinIO needs its KMS configured, so treat it as test-only.
- Downloads are streamed through the app (Range supported), so the bucket is never exposed and links keep working after expiry checks.
- Free-tier reality: R2 includes 10 GB storage and no egress fees; a single 10 GB file fills it. Past that, R2 and B2 charge per GB-month.

## Big-file check
    SIZE_GB=2 npm run bigtest     # uploads random data in chunks, compares local, server and downloaded SHA-256

## Tests
    npm test                 # unit + API flow (chunked upload, Range, password, deletion)
    npx playwright install chromium && npm run e2e    # real browser: upload page, password gate, download, manage link

Run the same API flow against S3 storage (local MinIO):

    docker compose --profile s3 up -d minio minio-init
    S3_TEST_ENDPOINT=http://localhost:9000 S3_TEST_KEY=shareme S3_TEST_SECRET=change-me-please node --test test/flow.test.js

Metadata uses SQLite, which is plenty for a single server. Postgres is only needed if you run several app servers.

## Free hosting on Render (no card)
Push this folder to a GitHub repo, then on render.com: New > Web Service > pick the repo > Language: Docker > Instance type: Free > Create.
The Dockerfile already sets small limits for the free plan (100 MB per file, 1 to 7 days, 500 MB per IP per day). Free plan caveats: the site sleeps after 15 minutes idle (first visit is slow) and uploaded files live on a temporary disk, so they can vanish on restart. Self-hosting with Docker Compose and your `.env` overrides these defaults.
