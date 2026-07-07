const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");

const TOKENS_COOKIE = "tt_demo_session";
const STATIC_ROOT = path.join(__dirname, "static");
const STATE_TTL_MS = 10 * 60 * 1000;

function getEnv(name, fallback = "") {
  return process.env[name] || fallback;
}

function getConfig() {
  return {
    clientKey: getEnv("TIKTOK_CLIENT_KEY"),
    clientSecret: getEnv("TIKTOK_CLIENT_SECRET"),
    redirectUri: getEnv("TIKTOK_REDIRECT_URI"),
    sessionSecret: getEnv("SESSION_SECRET", "replace-me-in-production"),
    scope: getEnv("TIKTOK_SCOPE", "user.info.basic,user.info.profile,user.info.stats"),
    port: Number.parseInt(getEnv("PORT", "3001"), 10)
  };
}

function parseCookies(cookieHeader = "") {
  const cookies = {};
  for (const pair of cookieHeader.split(";")) {
    const [rawKey, ...rawValueParts] = pair.trim().split("=");
    if (!rawKey) {
      continue;
    }
    cookies[rawKey] = decodeURIComponent(rawValueParts.join("="));
  }
  return cookies;
}

function signValue(value, secret) {
  return crypto.createHmac("sha256", secret).update(value).digest("base64url");
}

function encodeSignedPayload(payload, secret) {
  const serialized = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  return `${serialized}.${signValue(serialized, secret)}`;
}

function decodeSignedPayload(raw, secret) {
  if (!raw || !raw.includes(".")) {
    return null;
  }

  const [serialized, signature] = raw.split(".");
  const expected = signValue(serialized, secret);

  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
    return null;
  }

  try {
    return JSON.parse(Buffer.from(serialized, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

function makeCookie(name, value, options = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  if (options.maxAge !== undefined) {
    parts.push(`Max-Age=${options.maxAge}`);
  }
  parts.push(`Path=${options.path || "/"}`);
  parts.push(`SameSite=${options.sameSite || "Lax"}`);
  if (options.httpOnly !== false) {
    parts.push("HttpOnly");
  }
  if (options.secure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

function clearCookie(name) {
  return `${name}=; Max-Age=0; Path=/; SameSite=Lax; HttpOnly`;
}

function send(response, statusCode, body, contentType = "text/html; charset=utf-8", headers = {}) {
  response.writeHead(statusCode, {
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    ...headers
  });
  response.end(body);
}

function redirect(response, location, headers = {}) {
  response.writeHead(302, {
    Location: location,
    "Cache-Control": "no-store",
    ...headers
  });
  response.end();
}

function json(response, statusCode, payload, headers = {}) {
  send(response, statusCode, `${JSON.stringify(payload, null, 2)}\n`, "application/json; charset=utf-8", headers);
}

function maskToken(value) {
  if (!value) {
    return "--";
  }
  if (value.length <= 12) {
    return value;
  }
  return `${value.slice(0, 6)}...${value.slice(-4)}`;
}

function getAbsoluteBase(request) {
  const host = request.headers["x-forwarded-host"] || request.headers.host || "localhost:3001";
  const protocol = request.headers["x-forwarded-proto"] || "http";
  return `${protocol}://${host}`;
}

function buildAuthUrl(config, state) {
  const url = new URL("https://www.tiktok.com/v2/auth/authorize/");
  url.searchParams.set("client_key", config.clientKey);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", config.scope);
  url.searchParams.set("redirect_uri", config.redirectUri);
  url.searchParams.set("state", state);
  url.searchParams.set("disable_auto_auth", "1");
  return url.toString();
}

function isValidStatePayload(payload) {
  if (!payload || typeof payload !== "object") {
    return false;
  }

  if (typeof payload.nonce !== "string" || !payload.nonce) {
    return false;
  }

  if (typeof payload.createdAt !== "number") {
    return false;
  }

  return Date.now() - payload.createdAt <= STATE_TTL_MS;
}

async function exchangeCodeForToken(config, code) {
  const body = new URLSearchParams({
    client_key: config.clientKey,
    client_secret: config.clientSecret,
    code,
    grant_type: "authorization_code",
    redirect_uri: config.redirectUri
  });

  const response = await fetch("https://open.tiktokapis.com/v2/oauth/token/", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      "Cache-Control": "no-cache"
    },
    body
  });

  const payload = await response.json();
  if (!response.ok || payload.error) {
    const message = payload.error_description || payload.message || "TikTok token exchange failed.";
    const error = new Error(message);
    error.payload = payload;
    throw error;
  }

  return payload;
}

async function fetchUserProfile(accessToken) {
  const fields = [
    "open_id",
    "union_id",
    "avatar_url",
    "display_name",
    "bio_description",
    "profile_deep_link",
    "is_verified",
    "username",
    "follower_count",
    "following_count",
    "likes_count",
    "video_count"
  ].join(",");

  const response = await fetch(`https://open.tiktokapis.com/v2/user/info/?fields=${encodeURIComponent(fields)}`, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });

  const payload = await response.json();
  if (!response.ok || payload.error?.code && payload.error.code !== "ok") {
    const message = payload.error?.message || "TikTok user info request failed.";
    const error = new Error(message);
    error.payload = payload;
    throw error;
  }

  return payload;
}

async function fetchRecentVideos(accessToken) {
  const response = await fetch(
    "https://open.tiktokapis.com/v2/video/list/?fields=id,title,video_description,duration,cover_image_url,share_url,embed_link",
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        max_count: 6
      })
    }
  );

  const payload = await response.json();
  if (!response.ok || payload.error?.code && payload.error.code !== "ok") {
    return null;
  }

  return payload;
}

function pageTemplate({ title, content }) {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${title}</title>
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <main class="shell">
      ${content}
    </main>
  </body>
</html>`;
}

function renderHome({ config, baseUrl, session, videos, loginError }) {
  const scopeItems = config.scope
    .split(",")
    .map((scope) => `<span class="chip">${scope}</span>`)
    .join("");

  const loginCard = session
    ? renderSessionCard(session, videos)
    : `
      <section class="card hero">
        <p class="eyebrow">TikTok OAuth Demo</p>
        <h1>VinUniversity TikTok Login Kit Demo</h1>
        <p class="lead">
          This demo app shows the complete TikTok Login Kit flow for authorized VinUniversity
          TikTok account managers.
        </p>
        <div class="chip-row">${scopeItems}</div>
        <div class="button-row">
          <a class="button" href="/login">Continue with TikTok</a>
        </div>
        ${loginError ? `<p class="error-box">${escapeHtml(loginError)}</p>` : ""}
      </section>
    `;

  return pageTemplate({
    title: "VinUniversity TikTok OAuth Demo",
    content: `
      ${loginCard}
      <section class="grid">
        <article class="card">
          <h2>Demo flow</h2>
          <ol class="steps">
            <li>Open this page and click the TikTok login button.</li>
            <li>Sign in with the TikTok account that manages the VinUniversity TikTok channel.</li>
            <li>Approve the requested scopes on TikTok's consent screen.</li>
            <li>Return to this callback-enabled demo and review profile and stats data.</li>
          </ol>
        </article>
        <article class="card">
          <h2>Environment</h2>
          <dl class="meta-list">
            <div><dt>Base URL</dt><dd>${escapeHtml(baseUrl)}</dd></div>
            <div><dt>Redirect URI</dt><dd>${escapeHtml(config.redirectUri || "--")}</dd></div>
            <div><dt>Scopes</dt><dd>${escapeHtml(config.scope)}</dd></div>
          </dl>
        </article>
      </section>
    `
  });
}

function renderSessionCard(session, videoPayload) {
  const user = session.user || {};
  const videos = videoPayload?.data?.videos || [];

  const videoMarkup = videos.length
    ? `
      <div class="video-grid">
        ${videos
          .map(
            (video) => `
              <article class="video-card">
                ${video.cover_image_url ? `<img src="${escapeHtml(video.cover_image_url)}" alt="" />` : ""}
                <div class="video-copy">
                  <strong>${escapeHtml(video.title || "Untitled video")}</strong>
                  <p>${escapeHtml(video.video_description || "No description")}</p>
                </div>
              </article>
            `
          )
          .join("")}
      </div>
    `
    : `<p class="muted">No public videos were returned, or the app does not yet have the video.list scope.</p>`;

  return `
    <section class="card hero">
      <p class="eyebrow">TikTok OAuth Demo</p>
      <h1>Authorization completed</h1>
      <p class="lead">
        The app successfully received a TikTok access token and returned profile data from the
        authorized account.
      </p>
      <div class="button-row">
        <a class="button" href="/logout">Disconnect session</a>
      </div>
    </section>

    <section class="grid">
      <article class="card">
        <h2>Profile</h2>
        <div class="profile-block">
          ${user.avatar_url ? `<img class="avatar" src="${escapeHtml(user.avatar_url)}" alt="" />` : ""}
          <div>
            <p class="profile-name">${escapeHtml(user.display_name || "--")}</p>
            <p class="muted">@${escapeHtml(user.username || "--")}</p>
            <p class="muted">${escapeHtml(user.bio_description || "No bio returned.")}</p>
          </div>
        </div>
        <dl class="meta-list">
          <div><dt>Follower count</dt><dd>${formatNumber(user.follower_count)}</dd></div>
          <div><dt>Following count</dt><dd>${formatNumber(user.following_count)}</dd></div>
          <div><dt>Likes count</dt><dd>${formatNumber(user.likes_count)}</dd></div>
          <div><dt>Video count</dt><dd>${formatNumber(user.video_count)}</dd></div>
          <div><dt>Verified</dt><dd>${user.is_verified ? "Yes" : "No"}</dd></div>
        </dl>
      </article>

      <article class="card">
        <h2>Authorization details</h2>
        <dl class="meta-list">
          <div><dt>Granted scopes</dt><dd>${escapeHtml(session.scope || "--")}</dd></div>
          <div><dt>Access token</dt><dd>${escapeHtml(maskToken(session.access_token))}</dd></div>
          <div><dt>Refresh token</dt><dd>${escapeHtml(maskToken(session.refresh_token))}</dd></div>
          <div><dt>Open ID</dt><dd>${escapeHtml(user.open_id || "--")}</dd></div>
          <div><dt>Profile link</dt><dd>${user.profile_deep_link ? `<a href="${escapeHtml(user.profile_deep_link)}" target="_blank" rel="noreferrer">Open profile</a>` : "--"}</dd></div>
        </dl>
      </article>
    </section>

    <section class="card">
      <h2>Recent videos</h2>
      ${videoMarkup}
    </section>
  `;
}

function renderErrorPage(title, message, details = "") {
  return pageTemplate({
    title,
    content: `
      <section class="card hero">
        <p class="eyebrow">TikTok OAuth Demo</p>
        <h1>${escapeHtml(title)}</h1>
        <p class="lead">${escapeHtml(message)}</p>
        ${details ? `<pre class="code-block">${escapeHtml(details)}</pre>` : ""}
        <div class="button-row">
          <a class="button" href="/">Back to demo</a>
        </div>
      </section>
    `
  });
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatNumber(value) {
  return typeof value === "number" ? new Intl.NumberFormat("en-US").format(value) : "--";
}

function readStaticFile(fileName) {
  return fs.readFileSync(path.join(STATIC_ROOT, fileName));
}

async function handleRequest(request, response) {
  const config = getConfig();
  const url = new URL(request.url, getAbsoluteBase(request));
  const cookies = parseCookies(request.headers.cookie);
  const session = decodeSignedPayload(cookies[TOKENS_COOKIE], config.sessionSecret);
  const isSecure = (request.headers["x-forwarded-proto"] || "").includes("https");

  if (url.pathname === "/styles.css") {
    send(response, 200, readStaticFile("styles.css"), "text/css; charset=utf-8");
    return;
  }

  if (url.pathname === "/health") {
    json(response, 200, {
      ok: true,
      hasClientKey: Boolean(config.clientKey),
      hasClientSecret: Boolean(config.clientSecret),
      redirectUri: config.redirectUri || null,
      scope: config.scope
    });
    return;
  }

  if (url.pathname === "/login") {
    if (!config.clientKey || !config.redirectUri) {
      send(
        response,
        500,
        renderErrorPage(
          "Missing configuration",
          "TIKTOK_CLIENT_KEY and TIKTOK_REDIRECT_URI must be configured before starting the login flow."
        )
      );
      return;
    }

    const signedState = encodeSignedPayload(
      {
        nonce: crypto.randomBytes(24).toString("hex"),
        createdAt: Date.now()
      },
      config.sessionSecret
    );

    redirect(response, buildAuthUrl(config, signedState));
    return;
  }

  if (url.pathname === "/callback") {
    const error = url.searchParams.get("error");
    const errorDescription = url.searchParams.get("error_description");

    if (error) {
      send(
        response,
        400,
        renderErrorPage("TikTok authorization failed", errorDescription || error)
      );
      return;
    }

    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const signedState = decodeSignedPayload(state, config.sessionSecret);

    if (!code || !state || !isValidStatePayload(signedState)) {
      send(
        response,
        400,
        renderErrorPage(
          "Invalid callback state",
          "The TikTok callback could not be verified. Try the login flow again."
        )
      );
      return;
    }

    try {
      const tokenPayload = await exchangeCodeForToken(config, code);
      const userPayload = await fetchUserProfile(tokenPayload.access_token);

      // Note: video list/details are intentionally NOT stored in the session
      // cookie. Cookies are capped at ~4KB by browsers, and a handful of
      // videos (cover_image_url, embed_link, share_url are long CDN URLs)
      // easily blow past that limit. When that happens the browser silently
      // drops the Set-Cookie header - the callback still redirects to "/"
      // with a 302, but the next request has no session, so the app looks
      // like it "bounced back to login" with no visible error.
      // Videos are fetched fresh on each page render instead (see below).
      const sessionPayload = {
        access_token: tokenPayload.access_token,
        refresh_token: tokenPayload.refresh_token,
        scope: tokenPayload.scope,
        open_id: tokenPayload.open_id,
        expires_in: tokenPayload.expires_in,
        refresh_expires_in: tokenPayload.refresh_expires_in,
        user: userPayload.data?.user || {},
        authorized_at: new Date().toISOString()
      };

      const signedSession = encodeSignedPayload(sessionPayload, config.sessionSecret);
      redirect(response, "/", {
        "Set-Cookie": makeCookie(TOKENS_COOKIE, signedSession, {
          maxAge: 60 * 60 * 24,
          secure: isSecure
        })
      });
    } catch (callbackError) {
      send(
        response,
        500,
        renderErrorPage(
          "Callback handling failed",
          callbackError.message,
          JSON.stringify(callbackError.payload || {}, null, 2)
        )
      );
    }
    return;
  }

  if (url.pathname === "/logout") {
    redirect(response, "/", {
      "Set-Cookie": clearCookie(TOKENS_COOKIE)
    });
    return;
  }

  if (url.pathname === "/api/session") {
    json(response, 200, {
      authenticated: Boolean(session),
      session: session || null
    });
    return;
  }

  let videos = null;
  if (session) {
    const grantedScope = session.scope || "";
    const hasVideoScope = grantedScope.split(",").map((s) => s.trim()).includes("video.list");
    if (hasVideoScope) {
      try {
        videos = await fetchRecentVideos(session.access_token);
      } catch {
        videos = null;
      }
    }
  }

  const loginError = url.searchParams.get("error_message");
  send(
    response,
    200,
    renderHome({
      config,
      baseUrl: getAbsoluteBase(request),
      session,
      videos,
      loginError
    })
  );
}

if (require.main === module) {
  const { port } = getConfig();
  const server = http.createServer((request, response) => {
    handleRequest(request, response).catch((error) => {
      send(
        response,
        500,
        renderErrorPage("Unexpected server error", error.message, error.stack || "")
      );
    });
  });

  server.listen(port, () => {
    console.log(`TikTok OAuth demo running at http://localhost:${port}`);
  });
}

module.exports = async (request, response) => {
  try {
    await handleRequest(request, response);
  } catch (error) {
    send(
      response,
      500,
      renderErrorPage("Unexpected server error", error.message, error.stack || "")
    );
  }
};
