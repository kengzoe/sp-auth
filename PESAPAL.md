# Pesapal deployment

Synthetic Pulse uses Pesapal API 3.0 hosted checkout from `sp-auth`. A user signs in with their confirmed Synthetic Pulse email, selects a plan, and pays on Pesapal. The server checks the payment with Pesapal and credits the user's account. The browser return and the payment notification both use that verification flow.

| Plan | Default USD price | Access per payment |
| --- | ---: | --- |
| Sanity check | 5 | 7 days |
| Operator | 20 | 30 days with a one-time payment, or a calendar month with card auto-renewal |
| Institution | 100 | Lifetime |

`PESAPAL_RECURRING_MONTHS` controls the number of scheduled Operator renewals after the initial payment. `0` offers one-time checkout only. Set a positive value after the merchant has recurring card payments enabled and has chosen the term. The customer consents on Pesapal and uses the link in Pesapal’s email to pause or cancel. Synthetic Pulse blocks a second auto-renewal checkout through the existing schedule’s end date. [Pesapal recurring payments](https://developer.pesapal.com/api/recurring/)

## Sandbox rollout

1. Run [the migration](migrations/001_pesapal.sql) once in the staging Supabase SQL Editor. It requires the existing `public.sp_profiles` table and PostgreSQL 15 or later. Both services use Supabase's server-side `service_role`. The migration restricts the new billing tables, view, and functions to that role.
2. Deploy `sp-auth` with Pesapal disabled so its public HTTPS notification route is available. Register `https://AUTH_HOST/api/billing/pesapal/ipn` once in the Pesapal sandbox and save the returned UUID as `PESAPAL_IPN_ID`. The route supports GET and POST notifications. [Register an IPN URL](https://developer.pesapal.com/api/register-ipn/)
3. Configure `PESAPAL_ENVIRONMENT=sandbox` on **both** `sp-auth` and `sp-engine`. Set the rest of the Pesapal variables from [.env.pesapal.example](.env.pesapal.example) on `sp-auth`. Use the currency and displayed prices accepted by the sandbox merchant. Set `PESAPAL_RETURN_URL` to the frontend `index.html` HTTPS URL. Keep the existing Supabase, Deriv, and engine settings in each service's environment.
4. Deploy `sp-engine` and the web frontend, then restart `sp-auth` with billing enabled. If the SSH deployment changes the public service URLs, update the frontend's API origins, Vercel CSP or equivalent response headers, `ALLOWED_ORIGIN`, `BOT_URL`, and the engine's `AUTH_BASE` for those hosts.
5. Run a checkout with a sandbox test card and confirm that the payment appears in Account and the admin order list. Check a pending payment, a completed payment, notification redelivery, a failed checkout, and expiry. Test a recurring charge and a reversal with the configured merchant before offering auto-renewal. [Pesapal quickstart](https://developer.pesapal.com/start/quickstart/), [transaction status](https://developer.pesapal.com/api/transaction-status/)

Use the live database migration, the live IPN registration, and the live credentials at deployment. Set `PESAPAL_ENVIRONMENT=live` on both services. Sandbox purchases are scoped to the sandbox environment. [Pesapal go-live guide](https://developer.pesapal.com/start/go-live/)

## VPS preview and cutover

The [VPS configuration](deploy/vps/) serves the public site at `https://syntheticpulse.pro` and keeps an SSH-accessible preview on localhost port `8080`. Auth and the engine bind to localhost ports `18080` and `18081`. The three repositories are cloned under `/srv/syntheticpulse/repos`. The service units read the selected release through `/srv/syntheticpulse/current`.

Nginx uses the same application routes for the preview and HTTPS site. It redirects `www.syntheticpulse.pro` to `syntheticpulse.pro`. Certbot renews the certificate through the public port 80 challenge location rooted at `/var/www/syntheticpulse-acme`. Nginx needs to traverse the challenge directories. [Let’s Encrypt HTTP-01](https://letsencrypt.org/docs/challenge-types/#http-01-challenge)

Use `ssh -N -L 8080:127.0.0.1:8080 sp-vps` to open the preview at `http://127.0.0.1:8080`. The engine starts in preview mode, which serves public market data and leaves orders, positions and legacy payment approval with the current deployment. The auth service needs the Supabase service key and the existing `VAULT_KEY` to use existing Deriv links. Set the same `CONTROL_SECRET` in both backend files.

For cutover, add `https://syntheticpulse.pro/callback.html` to the Deriv OAuth app and the new site URL to Supabase Auth. Confirm the VPS auth routes and payment migration. Stop the previous engine before setting `ENGINE_PREVIEW=false` on the VPS and restarting the engine against the shared database. For Pesapal on this VPS, the public IPN URL is `https://syntheticpulse.pro/sp-auth/api/billing/pesapal/ipn`.

## Credentials on the server

Open a terminal and run the VPS credential prompt over the existing SSH connection.

```sh
ssh -t -a -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes sp-vps sudo -n /usr/local/sbin/syntheticpulse-credentials
```

Enter the Supabase service key, existing Deriv vault key, and Pesapal consumer credentials when prompted. Input is hidden. The command stages both service files together in a root-owned directory with mode `0700` and files with mode `0600`. It generates a shared control secret on first setup. The auth service receives the Pesapal and vault credentials. [Pesapal authentication](https://developer.pesapal.com/api/authentication/)

Use the same SSH command with `--status` after `syntheticpulse-credentials` to check whether the files are staged. Service activation and Pesapal IPN setup are separate steps.

## Payment records

`sp_pesapal_orders` holds the checkout reference and expected amount. `sp_pesapal_payments` holds provider tracking IDs, confirmation codes and renewal or reversal status. The subscription projection is updated in the same transaction as each verified payment. It uses the existing legacy access expiry as a starting point when a Pesapal payment is credited. Expiry and reversals stop automated entries. Members can still close their own open trades and view their history.
