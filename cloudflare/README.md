# Push reminders for Arca

The GitHub Pages app is static, so reminders while the app is closed need a push service. This Worker sends Web Push notifications using Cloudflare Workers, a KV namespace, and VAPID keys. No app progress or task names are sent to Cloudflare; only the browser's push subscription, selected time, timezone, days, and language are stored.

## One-time setup

You need a Cloudflare account and Node.js. Do not commit generated keys or enter them into `wrangler.toml`.

1. In Cloudflare, create a Workers KV namespace named `arca-reminders`. Copy its namespace ID into `cloudflare/wrangler.toml` in place of `REPLACE_WITH_KV_NAMESPACE_ID`.
2. In a terminal, open the `cloudflare` folder and run `node generate-keys.mjs`. Keep the three output values private; do not share or commit them.
3. Install and log in to Wrangler:

   ```sh
   npm exec --yes --package=wrangler -- wrangler login
   ```

4. Set each generated value as a Worker secret. Run each command and paste the matching value when prompted:

   ```sh
   npm exec --yes --package=wrangler -- wrangler secret put VAPID_PUBLIC_KEY
   npm exec --yes --package=wrangler -- wrangler secret put VAPID_PRIVATE_KEY
   npm exec --yes --package=wrangler -- wrangler secret put API_TOKEN
   ```

5. In `wrangler.toml`, replace the example email in `VAPID_SUBJECT` with an email address you control. Keep `ALLOWED_ORIGIN` set to the GitHub Pages origin (no `/Arca/` path).
6. Deploy from the `cloudflare` folder:

   ```sh
   npm exec --yes --package=wrangler -- wrangler deploy
   ```

   Wrangler prints a URL such as `https://arca-reminder-api.<account>.workers.dev`. The cron trigger is configured to run once per minute.

## Enable reminders in the app

Open the published app in a supported browser, go to **Settings → Reminders**, enter the Worker URL and the generated `API_TOKEN`, choose a time and days, and tap **Enable notifications**. Allow notifications when the browser asks. The access token is kept in this browser's local storage; it is not included in the repository or the app's progress export.

On iPhone/iPad, install the site to the Home Screen first; Web Push requires iOS/iPadOS 16.4 or newer. Browser and operating-system notification settings must also allow notifications. Delivery may be delayed by the browser or push provider; the Worker checks the schedule once a minute.

## Local checks

Run the Worker API tests with:

```sh
node --test worker.test.mjs
```
