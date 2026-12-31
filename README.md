<p align="center">
  <a href="https://paynexera.netlify.app/about">
    <img src="https://paynexera.netlify.app/brand-mark.png" alt="PayNexera logo" width="96">
  </a>
</p>

<h1 align="center">PayNexera — Backend API</h1>
<p align="center">Server-side payment order management, UPI checkout and receipt reconciliation.</p>
<p align="center">
  <a href="https://paynexera.netlify.app/">Website</a> ·
  <a href="https://paynexera.netlify.app/developers.html">API Documentation</a> ·
  <a href="https://github.com/dev-rajan882/paynexera-frontend">Frontend</a>
</p>

## About PayNexera

PayNexera (Pay Nexera) provides software for merchants to create UPI checkout orders, track payment requests and integrate payment status into their applications. This repository is the backend service for the PayNexera frontend and merchant integrations.

PayNexera supports receipt reconciliation based on relevant payment notifications where the merchant has granted separate Gmail read-only access. Receipt matching is not independent bank settlement verification. Funds are transferred through the customer's payment provider to the configured merchant; PayNexera does not custody or settle funds.

## Core capabilities

- Merchant application integration and server-side API authentication.
- Payment order creation and UPI QR checkout.
- Payment request and order status tracking.
- Configurable receipt reconciliation.
- Signed webhook notifications for authorized applications.
- Merchant and application data management.

## Architecture

```mermaid
flowchart LR
    A[Merchant application server] --> B[PayNexera API]
    B --> C[Order and merchant data]
    B --> D[Hosted checkout]
    D --> E[Customer UPI app]
    F[Authorized receipt mailbox] --> G[Receipt reconciliation]
    G --> B
    B --> H[Signed status webhook]
    H --> A
```

The diagram describes the intended integration flow, not a guarantee of payment settlement.

## Technology and services

- Vercel — backend hosting
- Firebase Authentication and Firebase data services
- Google OAuth and Gmail API — optional receipt reconciliation
- Netlify-hosted PayNexera frontend

## Getting started

```bash
git clone https://github.com/dev-rajan882/paynexera_vercal-backend.git
cd paynexera_vercal-backend
```

Follow the dependency manifest and runtime configuration in the repository. Configure the relevant server-only environment variables for Firebase, OAuth, API authentication and webhook signing using your deployment provider's secret configuration.

Do not use placeholder secrets or production merchant credentials in local tests. The exact environment variable names and startup commands depend on the backend implementation.

## API integration

The [official developer guide](https://paynexera.netlify.app/developers.html) is the reference for currently supported endpoints and request formats.

Typical merchant integration:

1. Authenticate your application from a trusted server.
2. Create an order and keep its returned identifier.
3. Open the hosted checkout for the customer.
4. Use server-side status checks and verify signed callbacks.
5. Reconcile the payment with trustworthy records and prevent duplicate fulfillment.

Do not expose merchant API credentials in browser JavaScript or mobile application bundles. Never mark orders as settled solely based on a client-side redirect.

## Deployment

The backend is deployed using Vercel:

- API host: https://paynexera-backend.vercel.app/
- Frontend: https://paynexera.netlify.app/

Connect the backend repository in Vercel and preserve the working project settings and environment variables. Restrict cross-origin access to authorized frontend origins where applicable. Background processing must respect the hosting platform's execution limits.

## Security and responsible integration

- Never commit Firebase service-account JSON files, private keys, OAuth client secrets, access tokens or refresh tokens.
- Apply least-privilege permissions and protect merchant data by account.
- Validate order amounts, identifiers and webhook signatures server-side.
- Use idempotent handling for status updates and repeated callbacks.
- Treat receipt notifications as reconciliation signals, not conclusive proof of settlement.
- Test with non-production accounts before enabling real merchant workflows.

## Official links

- Website: https://paynexera.netlify.app/
- About: https://paynexera.netlify.app/about
- Developer guide: https://paynexera.netlify.app/developers.html
- Frontend repository: https://github.com/dev-rajan882/paynexera-frontend
- Privacy Policy: https://paynexera.netlify.app/privacy
- Terms of Service: https://paynexera.netlify.app/terms
- Contact: [paynexera@gmail.com](mailto:paynexera@gmail.com)

---

Maintained by [dev-rajan882](https://github.com/dev-rajan882) · PayNexera
