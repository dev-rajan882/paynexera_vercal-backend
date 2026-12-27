# PayNexera — Vercel backend v3.1 (request-driven Gmail polling)

This is the backend only. Upload the CONTENTS of this ZIP to a new private GitHub repository or update your existing backend repository. Do not deploy the example/demo project. Keep the existing Netlify frontend.

## Vercel deployment
1. Import the backend repository in Vercel. Framework preset: Other. Root directory: directory containing package.json. Install: npm install. No custom build or output directory. The included vercel.json routes requests to the Node handler. Use Node 22.
2. Copy environment variable names from .env.example into Vercel Project > Settings > Environment Variables, Production (and Preview only if you deliberately use separate credentials/data). Transfer values privately from the existing backend, not from chat screenshots.
3. FIREBASE_SERVICE_ACCOUNT_JSON: paste the full JSON text of the authorized Firebase Admin service-account key as one environment variable. Do not upload the key file to GitHub. Do not copy the Render-only GOOGLE_APPLICATION_CREDENTIALS=/etc/secrets/... path.
4. Keep the SAME Firebase project, FIRESTORE_WORKSPACE, ACCOUNT_MODE and PAYMENT_MODE as the existing database if you want to retain records. Keep the same TOKEN_ENCRYPTION_KEY to decrypt existing Gmail connections; if rotating a compromised encryption key, reconnect Gmail for each mailbox (old encrypted tokens will no longer work). Rotate exposed OAuth, session and mail secrets; a changed session secret requires login again.
5. Use the existing public Netlify hostname in PUBLIC_BASE_URL and both OAuth redirect URLs. Current example: https://paynexeraa.netlify.app. No trailing slash on PUBLIC_BASE_URL. Keep the authorized callback URLs in the matching Google OAuth clients. Do not set them to the Vercel hostname while using the Netlify proxy.
6. If using Brevo: configure MAIL_PROVIDER=brevo, BREVO_API_KEY (send permission), BREVO_SENDER_EMAIL (verified sender), BREVO_SENDER_NAME. No Gmail SMTP credentials are required for Brevo. Only configure one provider. Outbound webhooks must remain explicitly HTTPS-allowlisted via WEBHOOK_ALLOWED_URLS.
7. Deploy, then open https://YOUR-VERCEL-PROJECT.vercel.app/healthz. Expect {"ok":true,"service":"PayNexera"}. This checks HTTP routing only; verify sign-in/database separately. Do not use a protected preview URL as the live proxy target.
8. In the existing Netlify frontend's _redirects file, replace all occurrences of https://paynexera-backend.onrender.com with your actual production Vercel origin. Keep all paths, 200! rules and local login/checkout rewrites unchanged. If building using the old build.mjs, update its .onrender.com-only validation to accept the precise trusted Vercel origin and set its URL variable accordingly, or deploy the existing static frontend contents with the updated _redirects file directly. Redeploy Netlify. Example (replace YOUR-VERCEL-PROJECT):
   /api/* https://YOUR-VERCEL-PROJECT.vercel.app/api/:splat 200!
   /auth/* https://YOUR-VERCEL-PROJECT.vercel.app/auth/:splat 200!
   /oauth2callback https://YOUR-VERCEL-PROJECT.vercel.app/oauth2callback 200!
   /v1/* https://YOUR-VERCEL-PROJECT.vercel.app/v1/:splat 200!
   /order-status https://YOUR-VERCEL-PROJECT.vercel.app/order-status 200!
   /sync https://YOUR-VERCEL-PROJECT.vercel.app/sync 200!
   /healthz https://YOUR-VERCEL-PROJECT.vercel.app/healthz 200!
   /login /login.html 200
   /checkout /checkout.html 200
9. Stop the old Render instance and its scheduled scanning once the new gateway is working. Do not run both as active payment workers against the same state. Keep a backup first.

## Polling
- GET /api/order-status (application API key): 4-second minimum between scan starts per merchant.
- GET /api/checkout/order (valid order + checkout token): same 4-second minimum.
- GET /api/state or /api/dashboard (merchant session): 8-second minimum.
- POST /api/sync (merchant session): manual scan, also throttled.
- No setInterval, no Cron, no Google Pub/Sub. Only a request can trigger scanning.
- The existing checkout frontend calls its status endpoint about every 12 seconds. Existing dashboard polls certain pages every 20 seconds. Integrating apps may poll their own backend at about 4–8 seconds while pending, without embedding secret gateway API keys in Flutter/browser clients. The 4/8-second interval is a lower bound, not a guarantee that a scan executes at that rate.
- Firestore transaction leases avoid simultaneous scans across instances. Each Gmail scan has a bounded HTTP time budget; errors leave stored status unchanged. Existing scanner has a 100-message/one-day search bound and a 10-minute late-match polling window.
- Existing exact amount/order ID, authenticated Paytm receipt checks, duplicate safeguards, per-merchant scope, and signed webhook remain in place. A matching authenticated receipt can be auto-confirmed if PAYTM_EMAIL_AUTO_CONFIRM=true. Email receipt confirmation is not independent bank settlement: settlementVerified remains false; do not use it alone as proof to irreversibly credit real wallet balances. Ambiguous/unverified receipts do not become fake successes.
- Previous Firestore schema is intentionally retained (single workspace document, 740 KB public workspace cap and 50 merchant cap). Not designed for unlimited public production traffic; migrate to per-tenant/order collections and official provider confirmation before scale.

## Verification
Local Node test suite: 41 passed, including actual API/checkout/dashboard routes with mocked Gmail, same-mailbox lock and throttling, signed receipt tests, session protection and tenant isolation. Not tested against live Firebase, Gmail, Brevo, Vercel or real payments. This ZIP does not include local tests or credentials.

If the sender or token settings are incorrect, use Payment Setup to reconnect Gmail and configure the official payment notification sender. Do not reroute callbacks or disable security checks to force payment success.
