# TikTok OAuth Demo

This is a minimal TikTok Login Kit web demo for VinUniversity. It supports:

- redirecting a user to TikTok authorization
- receiving the callback on a real HTTPS route
- exchanging the authorization code for user tokens
- reading TikTok user profile and stats
- optionally listing recent videos when `video.list` is granted

## Routes

- `/` homepage with TikTok login button
- `/login` starts the TikTok OAuth flow
- `/callback` receives TikTok's authorization response
- `/logout` clears the local demo session
- `/health` basic health check
- `/api/session` returns the current demo session JSON
- `/business-login` starts the exploratory "TikTok account holder" / Accounts API flow (separate app, see below)
- `/business/callback` receives that flow's authorization response
- `/business/logout` clears that session
- `/business/probe?path=...&method=GET|POST` calls any `open.tiktokapis.com` path with the Business session's access token and shows the raw response

## Business/Accounts API exploration

The TikTok Business Portal app's Basic Information page exposes a second
authorization URL - "TikTok account holder authorization URL" - built from
`client_key` + a much wider `scope` list than the Login Kit app above,
including `video.insights` and `user.insights`. As of this writing we have
**not** confirmed what extra fields or endpoints those two scopes actually
unlock (TikTok's docs portal at business-api.tiktok.com/portal is a
JS-rendered SPA that can't be scraped/read directly).

`Tiktok Business API List.xlsx` (in the project root, next to this repo)
is a real endpoint catalog exported from that portal - Category / Endpoint
/ Description / Scope of permission columns, no params or response
schemas. The "Accounts" category is the relevant one for organic account
data:

| Endpoint | Description | Scope |
| --- | --- | --- |
| `/tt_user/token_info/get/` | Get the authorized account's permission scopes via access token | No permission needed |
| `/business/get/` | Get profile data of a TikTok account | TikTok Accounts > Account User |
| `/business/video/list/` | Get post data of a TikTok account | TikTok Accounts > Get Account Media |
| `/business/benchmark/` | Get benchmarks for a business category | TikTok Accounts > Business Benchmark |
| `/business/comment/list/`, `/business/comment/reply/list/`, etc. | Read/manage comments | TikTok Accounts > Account Comment |
| `/business/video/publish/`, `/business/photo/publish/` | Post content | TikTok Accounts > Account Post Content |
| `/business/post/authorize/*` | Spark Ads authorization on a post | TikTok Accounts > Auth Code Management |

These live under `https://business-api.tiktok.com/open_api/v1.3/...` - a
different host from the confirmed Display API (`open.tiktokapis.com/v2/...`)
- and per TikTok's Marketing API docs use an `Access-Token: <token>` header
instead of `Authorization: Bearer <token>`. Still unconfirmed: whether the
access token from the "TikTok account holder" OAuth flow is even accepted
there, what `business_id` value `/business/get/` and `/business/video/list/`
expect (probably obtained via `/tt_user/token_info/get/` or the token
response itself), and the actual response field names. `/tt_user/token_info/get/`
needs no extra permission, so it's the best first call to try.

This demo adds a second, independent OAuth flow (`/business-login` ->
`/business/callback`) using that app's credentials
(`TIKTOK_BUSINESS_CLIENT_KEY/SECRET/REDIRECT_URI/SCOPE`) so this can be
tested for real:

1. Set the 4 `TIKTOK_BUSINESS_*` env vars (same App ID/Secret as
   `TIKTOK_BUSINESS_APP_ID/SECRET` in the main project's `.env`).
2. Add `https://<your-vercel-app>.vercel.app/business/callback` as a
   registered "TikTok account holder redirect URL" on the Business Portal
   app page (already done for `vinuni-tiktok-oauth-demo.vercel.app` per the
   screenshot used to set this up).
3. Deploy, click "Continue with TikTok (Business/Accounts API)" on the
   homepage, sign in with the account that manages the VinUniversity TikTok
   channel, and approve the scopes.
4. On the success page, use the "Try a raw endpoint" form (calls
   `/business/probe`) to test candidate paths/fields against the real API
   and read the actual response/error TikTok returns - do NOT assume any
   endpoint/field name is correct until you see it work here.
5. Whatever is confirmed working should then be documented and ported into
   `src/connectors/tiktok/` as real, verified code - not before.

## Local run

1. Copy `.env.example` to `.env`
2. Fill in the TikTok values
3. Start the demo:

```bash
npm run tiktok:demo
```

4. Open `http://localhost:3001`

## Environment variables

- `TIKTOK_CLIENT_KEY`
- `TIKTOK_CLIENT_SECRET`
- `TIKTOK_REDIRECT_URI`
- `TIKTOK_SCOPE`
- `SESSION_SECRET`
- `PORT`

## TikTok app setup

For Login Kit for Web, TikTok's docs require the redirect URI to:

- be absolute
- begin with `https`
- match exactly what is used during authorization

Official docs used for this demo:

- Login Kit for Web: https://developers.tiktok.com/doc/login-kit-web/
- OAuth token exchange: https://developers.tiktok.com/doc/oauth-user-access-token-management
- Scopes overview: https://developers.tiktok.com/doc/scopes-overview?enter_method=left_navigation
- User Info API: https://developers.tiktok.com/doc/tiktok-api-v2-get-user-info
- Display API getting started: https://developers.tiktok.com/doc/display-api-get-started/
- Query Videos API: https://developers.tiktok.com/doc/tiktok-api-v2-video-query

## Vercel deployment

Deploy this folder as a separate Vercel project.

Recommended steps:

1. Import the GitHub repo into Vercel
2. Set the project root directory to `tiktok-oauth-demo`
3. Add all environment variables
4. Deploy
5. Copy the deployed callback URL:

```text
https://your-vercel-project.vercel.app/callback
```

6. Add that exact URL to TikTok Login Kit redirect URIs
7. Put that exact same URL into `TIKTOK_REDIRECT_URI`

## Review demo flow

For your TikTok review video, show:

1. open the home page
2. click `Continue with TikTok`
3. sign in to TikTok
4. approve the requested scopes
5. return to the callback-enabled demo
6. show profile and stats data on the success page
