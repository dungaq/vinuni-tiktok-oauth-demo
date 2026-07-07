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
