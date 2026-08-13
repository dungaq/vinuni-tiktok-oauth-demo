const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");

const TOKENS_COOKIE = "tt_demo_session";
// Separate cookie for the "TikTok account holder" / Accounts API flow (a
// different TikTok app - TIKTOK_BUSINESS_CLIENT_KEY/SECRET below - from the
// Login Kit app above). Kept in its own cookie so testing this flow never
// clobbers a working Login Kit session, and vice versa.
const BUSINESS_TOKENS_COOKIE = "tt_demo_business_session";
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

/**
 * Config for the "TikTok account holder authorization URL" shown on the
 * TikTok Business Portal app's Basic Information page - a DIFFERENT app
 * (client_key = TIKTOK_BUSINESS_APP_ID from the main project's .env) from
 * the Login Kit app above, requesting a much larger scope set including
 * `video.insights`/`user.insights` (not available on the Login Kit app).
 * This is genuinely exploratory: as of this writing we have NOT confirmed
 * what extra fields/endpoints these two scopes actually unlock - that is
 * exactly what this route exists to find out empirically (see
 * /business/probe below), rather than guessing field/endpoint names into
 * the real connector ahead of time.
 */
function getBusinessConfig() {
  return {
    clientKey: getEnv("TIKTOK_BUSINESS_CLIENT_KEY"),
    clientSecret: getEnv("TIKTOK_BUSINESS_CLIENT_SECRET"),
    redirectUri: getEnv("TIKTOK_BUSINESS_REDIRECT_URI"),
    sessionSecret: getEnv("SESSION_SECRET", "replace-me-in-production"),
    scope: getEnv(
      "TIKTOK_BUSINESS_SCOPE",
      "user.info.basic,user.info.username,user.info.stats,user.info.profile,user.account.type,user.insights,video.list,video.insights,comment.list,comment.list.manage,video.publish,video.upload,biz.spark.auth,discovery.search.words"
    )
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

/**
 * Raw, unopinionated probe against any TikTok API path, using the Business
 * session's access token. Deliberately does NOT assume any particular
 * endpoint or field name is correct - it just reports back exactly what
 * TikTok returns (status code + JSON body, or the parse error if the body
 * isn't JSON), so the real shape of an endpoint can be discovered from an
 * actual response instead of guessed. Never throws - always resolves to a
 * plain result object so the caller can render it either way.
 *
 * `authStyle` matters: the Display API (open.tiktokapis.com, what the
 * Login Kit flow above uses) expects `Authorization: Bearer <token>`, but
 * the "Tiktok Business API List.xlsx" endpoint catalog (Accounts category:
 * /business/get/, /business/video/list/, /tt_user/token_info/get/, etc.)
 * lives under business-api.tiktok.com/open_api/v1.3 and - per TikTok's own
 * Marketing API SDK docs - expects a plain `Access-Token: <token>` header
 * instead, no "Bearer" prefix. Whether the SAME access token from the
 * "TikTok account holder" OAuth flow actually works against that other
 * host/header style at all is exactly the open question this tool exists
 * to answer - don't assume either way before seeing a real response.
 */
async function probeEndpoint(accessToken, { pathAndQuery, method, authStyle, appId, appSecret }) {
  let url = pathAndQuery.startsWith("http")
    ? pathAndQuery
    : `https://open.tiktokapis.com${pathAndQuery.startsWith("/") ? "" : "/"}${pathAndQuery}`;

  const authHeaders =
    authStyle === "access-token"
      ? { "Access-Token": accessToken }
      : { Authorization: `Bearer ${accessToken}` };

  const httpMethod = method === "POST" ? "POST" : "GET";
  let body;

  // Discovered empirically (2026-08-12): business-api.tiktok.com/open_api/v1.3
  // endpoints reject requests missing explicit `access_token`/`app_id` fields
  // even when the Access-Token header is present - tt_user/token_info/get/
  // first returned {"code":40002,"message":"access_token: Missing data for
  // required field."} with only the header set, then (after adding
  // access_token) {"code":40002,"message":"app_id: Missing data for
  // required field."}. Mirrors the js_sdk.AuthenticationApi.oauth2AdvertiserGet
  // signature (app_id, secret, Access_Token) found earlier in TikTok's own
  // SDK docs - so also send app_id/secret as real request fields for this
  // auth style, not just the header. appSecret is only ever used server-side
  // here, never sent to the browser.
  if (authStyle === "access-token") {
    try {
      const parsedUrl = new URL(url);
      if (httpMethod === "GET") {
        parsedUrl.searchParams.set("access_token", accessToken);
        if (appId) parsedUrl.searchParams.set("app_id", appId);
        if (appSecret) parsedUrl.searchParams.set("secret", appSecret);
        url = parsedUrl.toString();
      }
    } catch {
      // Malformed URL - let fetch() below surface the real error instead of guessing.
    }
    if (httpMethod === "POST") {
      body = JSON.stringify({
        access_token: accessToken,
        ...(appId ? { app_id: appId } : {}),
        ...(appSecret ? { secret: appSecret } : {})
      });
    }
  }

  if (body === undefined && httpMethod === "POST") {
    body = JSON.stringify({});
  }

  try {
    const response = await fetch(url, {
      method: httpMethod,
      headers: {
        ...authHeaders,
        "Content-Type": "application/json"
      },
      body: httpMethod === "POST" ? body : undefined
    });

    const rawText = await response.text();
    let parsed = null;
    let parseError = null;
    try {
      parsed = JSON.parse(rawText);
    } catch (error) {
      parseError = error.message;
    }

    return {
      requestedUrl: url,
      method: method === "POST" ? "POST" : "GET",
      authStyle: authStyle === "access-token" ? "Access-Token" : "Authorization: Bearer",
      status: response.status,
      ok: response.ok,
      body: parsed ?? rawText,
      parseError
    };
  } catch (error) {
    return {
      requestedUrl: url,
      method: method === "POST" ? "POST" : "GET",
      authStyle: authStyle === "access-token" ? "Access-Token" : "Authorization: Bearer",
      status: null,
      ok: false,
      body: null,
      parseError: error.message
    };
  }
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

function renderHome({ config, businessConfig, baseUrl, session, videos, businessSession, probeResult, loginError }) {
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

  const businessScopeItems = businessConfig.scope
    .split(",")
    .map((scope) => `<span class="chip">${scope}</span>`)
    .join("");

  const businessCard = businessSession
    ? renderBusinessSessionCard(businessSession, probeResult)
    : `
      <section class="card hero">
        <p class="eyebrow">Exploratory - TikTok Business Portal app</p>
        <h1>Accounts API / "TikTok account holder" flow</h1>
        <p class="lead">
          Separate app (TIKTOK_BUSINESS_CLIENT_KEY) with a wider scope set, including
          <code>video.insights</code> / <code>user.insights</code> which the Login Kit app above does
          not have. We have not yet confirmed what data these two scopes actually add - this button
          starts that flow so we can find out from a real response instead of guessing.
        </p>
        <div class="chip-row">${businessScopeItems}</div>
        <div class="button-row">
          <a class="button" href="/business-login">Continue with TikTok (Business/Accounts API)</a>
        </div>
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
      <hr class="divider" />
      ${businessCard}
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

function renderBusinessSessionCard(session, probeResult) {
  const user = session.user || {};

  const probeSection = probeResult
    ? `
      <article class="card">
        <h2>Probe result</h2>
        <dl class="meta-list">
          <div><dt>Requested URL</dt><dd>${escapeHtml(probeResult.requestedUrl)}</dd></div>
          <div><dt>Method</dt><dd>${escapeHtml(probeResult.method)}</dd></div>
          <div><dt>Auth header</dt><dd>${escapeHtml(probeResult.authStyle)}</dd></div>
          <div><dt>HTTP status</dt><dd>${probeResult.status ?? "(request failed)"}</dd></div>
        </dl>
        <pre class="code-block">${escapeHtml(
          probeResult.parseError
            ? `Could not parse response as JSON: ${probeResult.parseError}\n\n${probeResult.body ?? ""}`
            : JSON.stringify(probeResult.body, null, 2)
        )}</pre>
      </article>
    `
    : "";

  return `
    <section class="card hero">
      <p class="eyebrow">Exploratory - TikTok Business Portal app</p>
      <h1>Business/Accounts API authorization completed</h1>
      <p class="lead">
        Granted scope: <code>${escapeHtml(session.scope || "--")}</code>
      </p>
      <div class="button-row">
        <a class="button" href="/business/logout">Disconnect this session</a>
      </div>
    </section>

    <section class="grid">
      <article class="card">
        <h2>Profile (known-good /v2/user/info/ fields)</h2>
        <dl class="meta-list">
          <div><dt>Display name</dt><dd>${escapeHtml(user.display_name || "--")}</dd></div>
          <div><dt>Username</dt><dd>${escapeHtml(user.username || "--")}</dd></div>
          <div><dt>Follower count</dt><dd>${formatNumber(user.follower_count)}</dd></div>
          <div><dt>Video count</dt><dd>${formatNumber(user.video_count)}</dd></div>
        </dl>
      </article>

      <article class="card">
        <h2>Try a raw endpoint</h2>
        <p class="muted">
          Full URL or path + query, any host. This calls TikTok directly with this session's access
          token and shows the raw response - including error messages, which often name the actual
          allowed fields/params. Nothing here is assumed correct ahead of time.
        </p>
        <form method="GET" action="/business/probe" class="probe-form">
          <label>
            URL or path + query
            <input type="text" name="path" value="https://business-api.tiktok.com/open_api/v1.3/tt_user/token_info/get/" />
          </label>
          <label>
            Method
            <select name="method">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
            </select>
          </label>
          <label>
            Auth header
            <select name="auth">
              <option value="access-token">Access-Token: &lt;token&gt; (business-api.tiktok.com style)</option>
              <option value="bearer">Authorization: Bearer &lt;token&gt; (open.tiktokapis.com style)</option>
            </select>
          </label>
          <button type="submit" class="button">Send</button>
        </form>
        <p class="muted">
          Presets from "Tiktok Business API List.xlsx" (Accounts category) - real endpoint paths, but
          params/response shape unverified:
        </p>
        <div class="button-row">
          <a class="button secondary" href="/business/probe?path=${encodeURIComponent("https://business-api.tiktok.com/open_api/v1.3/tt_user/token_info/get/")}&method=POST&auth=access-token">tt_user/token_info/get (no permission needed - try first)</a>
          <a class="button secondary" href="/business/probe?path=${encodeURIComponent("https://business-api.tiktok.com/open_api/v1.3/business/get/")}&method=POST&auth=access-token">business/get (profile - needs business_id)</a>
          <a class="button secondary" href="/business/probe?path=${encodeURIComponent("https://business-api.tiktok.com/open_api/v1.3/business/video/list/")}&method=POST&auth=access-token">business/video/list (needs business_id)</a>
        </div>
        <p class="muted">Presets against the already-confirmed Display API (open.tiktokapis.com), for comparison:</p>
        <div class="button-row">
          <a class="button secondary" href="/business/probe?path=${encodeURIComponent("/v2/video/list/?fields=id,title,create_time,view_count,like_count,comment_count,share_count")}&method=POST&auth=bearer">video/list with stats fields</a>
          <a class="button secondary" href="/business/probe?path=${encodeURIComponent("/v2/user/info/?fields=open_id,display_name,username,follower_count,video_count,market,profile_view")}&method=GET&auth=bearer">user/info + guessed extra fields</a>
        </div>
      </article>

      ${probeSection}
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
  const businessConfig = getBusinessConfig();
  const url = new URL(request.url, getAbsoluteBase(request));
  const cookies = parseCookies(request.headers.cookie);
  const session = decodeSignedPayload(cookies[TOKENS_COOKIE], config.sessionSecret);
  const businessSession = decodeSignedPayload(cookies[BUSINESS_TOKENS_COOKIE], businessConfig.sessionSecret);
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
      // with a 200/302, but the next request has no session, so the app
      // looks like it "bounced back to login" with no visible error.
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

  if (url.pathname === "/business-login") {
    if (!businessConfig.clientKey || !businessConfig.redirectUri) {
      send(
        response,
        500,
        renderErrorPage(
          "Missing configuration",
          "TIKTOK_BUSINESS_CLIENT_KEY and TIKTOK_BUSINESS_REDIRECT_URI must be configured before starting this flow."
        )
      );
      return;
    }

    const signedState = encodeSignedPayload(
      {
        nonce: crypto.randomBytes(24).toString("hex"),
        createdAt: Date.now()
      },
      businessConfig.sessionSecret
    );

    redirect(response, buildAuthUrl(businessConfig, signedState));
    return;
  }

  if (url.pathname === "/business/callback") {
    const error = url.searchParams.get("error");
    const errorDescription = url.searchParams.get("error_description");

    if (error) {
      send(response, 400, renderErrorPage("TikTok authorization failed", errorDescription || error));
      return;
    }

    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const signedState = decodeSignedPayload(state, businessConfig.sessionSecret);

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
      const tokenPayload = await exchangeCodeForToken(businessConfig, code);
      // Same known-good /v2/user/info/ fields as the Login Kit flow - this
      // just confirms the new app/token works at all before anyone tries
      // the exploratory probe form below.
      const userPayload = await fetchUserProfile(tokenPayload.access_token);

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

      const signedSession = encodeSignedPayload(sessionPayload, businessConfig.sessionSecret);
      redirect(response, "/", {
        "Set-Cookie": makeCookie(BUSINESS_TOKENS_COOKIE, signedSession, {
          maxAge: 60 * 60 * 24,
          secure: isSecure
        })
      });
    } catch (callbackError) {
      send(
        response,
        500,
        renderErrorPage(
          "Business/Accounts API callback handling failed",
          callbackError.message,
          JSON.stringify(callbackError.payload || {}, null, 2)
        )
      );
    }
    return;
  }

  if (url.pathname === "/business/logout") {
    redirect(response, "/", {
      "Set-Cookie": clearCookie(BUSINESS_TOKENS_COOKIE)
    });
    return;
  }

  if (url.pathname === "/business/probe") {
    if (!businessSession) {
      redirect(response, "/");
      return;
    }

    const probePath = url.searchParams.get("path") || "/v2/user/info/";
    const probeMethod = (url.searchParams.get("method") || "GET").toUpperCase();
    const probeAuth = url.searchParams.get("auth") === "bearer" ? "bearer" : "access-token";
    const probeResult = await probeEndpoint(businessSession.access_token, {
      pathAndQuery: probePath,
      method: probeMethod,
      authStyle: probeAuth,
      appId: businessConfig.clientKey,
      appSecret: businessConfig.clientSecret
    });

    send(
      response,
      200,
      renderHome({
        config,
        businessConfig,
        baseUrl: getAbsoluteBase(request),
        session,
        videos: null,
        businessSession,
        probeResult,
        loginError: null
      })
    );
    return;
  }

  if (url.pathname === "/api/session") {
    json(response, 200, {
      authenticated: Boolean(session),
      session: session || null
    });
    return;
  }

  // Mirrors /api/session above, but for the Business/Accounts session - the
  // homepage card only ever shows a truncated access/refresh token for
  // display. Added 2026-08-12 so the full untruncated refresh_token (needed
  // for TIKTOK_BUSINESS_REFRESH_TOKEN in the main project's .env) can be
  // copied exactly, without guessing at what the "..." hid.
  if (url.pathname === "/api/business-session") {
    json(response, 200, {
      authenticated: Boolean(businessSession),
      session: businessSession || null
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
      businessConfig,
      baseUrl: getAbsoluteBase(request),
      session,
      videos,
      businessSession,
      probeResult: null,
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
