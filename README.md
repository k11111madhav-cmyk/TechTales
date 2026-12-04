# TechTales 3.0 — Full-stack starter

TechTales 3.0 upgrades the prototype into a Node.js + SQLite application with:
- Server-side account registration/login (bcrypt password hashing and HTTP-only sessions)
- User-specific saved projects
- Server-side AI generation using the OpenAI API
- Razorpay order creation and checkout-signature verification
- Admin overview and user-plan management
- Responsive dark neon UI

## Requirements
- Node.js 20+
- npm
- Optional OpenAI API key
- Optional Razorpay account and API keys

## Run on your PC
1. Extract this ZIP.
2. Open a terminal inside the `techtales-3` folder.
3. Run `npm install`.
4. Copy `.env.example` to `.env`.
5. Set a long random `SESSION_SECRET` and your `ADMIN_EMAIL`.
6. Optional: add `OPENAI_API_KEY` and `OPENAI_MODEL`.
7. Optional: add Razorpay test credentials.
8. Run `npm start`.
9. Open `http://localhost:3000`.

## Admin account
Set `ADMIN_EMAIL` in `.env` before registering. The first account registered with that exact email receives the admin role. Keep the email private and protect the mailbox. For production, provision the admin account out-of-band and use stronger access controls.

## AI setup
Set `OPENAI_API_KEY` on the server in `.env`. The key is never sent to the browser. Without it, AI generation returns a configuration message. The integration generates text prompts and video outlines; it does not generate image/video media files.

## Payments
The checkout uses Razorpay Checkout. Add Razorpay TEST keys first. Never use live keys until the site is deployed over HTTPS and your account, pricing, tax, refund, privacy and legal setup is ready.
- Creator: ₹299 for 30 days
- Studio: ₹799 for 30 days
These are one-time payments granting 30-day access, not auto-renewing subscriptions.
The backend verifies the Razorpay checkout signature before activating a plan. Configure the webhook endpoint `/api/billing/webhook` and secret for reconciliation. Add event-specific, idempotent webhook handling and refund/chargeback handling before production.

## Security and launch checklist
This is a production-oriented starter, not a security audit or turnkey hosted service. Before public launch:
- Use HTTPS and set `APP_URL` to the exact origin.
- Set a strong random `SESSION_SECRET`; set `NODE_ENV=production`.
- Use a managed database/backups for production rather than a single local SQLite file if you expect meaningful traffic.
- Add CSRF protection appropriate to your deployment and configure trusted proxy settings if behind a reverse proxy.
- Add email verification, password reset, account deletion and privacy/data export.
- Add payment webhook idempotency, refunds, subscription rules if needed, invoices and tax handling.
- Restrict admin creation and add audit logs, MFA and stricter admin permissions.
- Add usage quotas, moderation, monitoring, backups, error tracking and load/security testing.
- Review OpenAI and Razorpay terms, privacy policy, terms of service and applicable Indian legal/tax requirements.
- Do not commit `.env` or expose API keys in frontend code.

## Important
No real AI or payment credentials are included. Payments are not active until you add your own Razorpay keys. Never share API secrets or passwords in chat.
