/**
 * shakster-landing — static site + contact form handler
 *
 * Every request that isn't /api/* is served straight from static assets
 * (the Worker never even runs for those, thanks to run_worker_first).
 *
 * POST /api/contact:
 *   1. Origin check        — only accept posts from our own site
 *   2. Size check          — refuse giant bodies before parsing
 *   3. Rate limit          — per-IP, via the Workers rate-limit binding
 *   4. Honeypot            — bots fill the hidden "website" field; we fake success
 *   5. Validation          — lengths, email format, strip header-injection chars
 *   6. Turnstile           — server-side verification of the CAPTCHA token
 *   7. Send                — plain-text email to Ian via the send_email binding
 *
 * Works with or without JavaScript in the browser:
 *   - fetch() with "Accept: application/json"  → JSON response
 *   - plain HTML form post                      → 303 redirect back to /#contact
 */

const MAX_BODY_BYTES = 20_000;

const LIMITS = {
  name: 100,
  email: 254,
  subject: 150,
  messageMin: 10,
  messageMax: 5_000,
};

// Deliberately simple. Real validation = "did the email arrive?"
const EMAIL_RE = /^[^\s@<>()\[\]\\,;:"]+@[^\s@<>()\[\]\\,;:"]+\.[a-z]{2,}$/i;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/contact") {
      if (request.method !== "POST") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "POST" },
        });
      }
      return handleContact(request, env);
    }

    // Anything else under /api/ that we don't handle
    if (url.pathname.startsWith("/api/")) {
      return new Response("Not Found", { status: 404 });
    }

    // Fallback: hand it to the static assets
    return env.ASSETS.fetch(request);
  },
};

async function handleContact(request, env) {
  const wantsJson = (request.headers.get("Accept") || "").includes("application/json");
  const reply = (status, ok, message) => respond(wantsJson, status, ok, message);

  // 1. Origin check. Browsers always send Origin on cross-site POSTs,
  //    so a mismatch means someone else's page is posting to us.
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (origin && !allowed.includes(origin)) {
    return reply(403, false, "Forbidden.");
  }

  // 2. Size check (Content-Length can lie, so we check again after reading)
  const declared = Number(request.headers.get("Content-Length") || 0);
  if (declared > MAX_BODY_BYTES) {
    return reply(413, false, "That message is way too big.");
  }

  // 3. Rate limit per IP
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (env.CONTACT_RATE_LIMITER) {
    const { success } = await env.CONTACT_RATE_LIMITER.limit({ key: `contact:${ip}` });
    if (!success) {
      return reply(429, false, "Slow down — too many messages. Try again in a minute.");
    }
  }

  // Parse body (handles both urlencoded and multipart, i.e. plain forms and FormData)
  let form;
  try {
    const raw = await request.arrayBuffer();
    if (raw.byteLength > MAX_BODY_BYTES) {
      return reply(413, false, "That message is way too big.");
    }
    form = await new Request(request.url, {
      method: "POST",
      headers: { "Content-Type": request.headers.get("Content-Type") || "" },
      body: raw,
    }).formData();
  } catch {
    return reply(400, false, "Couldn't read the form submission.");
  }

  const field = (key) => {
    const v = form.get(key);
    return typeof v === "string" ? v.trim() : "";
  };

  // 4. Honeypot: real humans never see this field. Pretend it worked so bots don't adapt.
  if (field("website")) {
    return reply(200, true, "Message sent. Thanks!");
  }

  // 5. Validation
  const name = oneLine(field("name"));
  const email = field("email");
  const subject = oneLine(field("subject")) || "(no subject)";
  const message = field("message");

  const errors = [];
  if (!name) errors.push("Name is required.");
  if (name.length > LIMITS.name) errors.push(`Name must be under ${LIMITS.name} characters.`);
  if (!email || email.length > LIMITS.email || !EMAIL_RE.test(email)) {
    errors.push("A valid email address is required.");
  }
  if (subject.length > LIMITS.subject) errors.push(`Subject must be under ${LIMITS.subject} characters.`);
  if (message.length < LIMITS.messageMin) errors.push("Message is too short.");
  if (message.length > LIMITS.messageMax) errors.push(`Message must be under ${LIMITS.messageMax} characters.`);

  if (errors.length) {
    return reply(400, false, errors.join(" "));
  }

  // 6. Turnstile — fail CLOSED: no secret configured = nothing gets sent.
  if (!env.TURNSTILE_SECRET) {
    console.error("TURNSTILE_SECRET is not set — refusing to send");
    return reply(500, false, "Contact form is misconfigured. Try again later.");
  }
  const human = await verifyTurnstile(field("cf-turnstile-response"), ip, env.TURNSTILE_SECRET);
  if (!human) {
    return reply(403, false, "CAPTCHA check failed. Refresh the page and try again.");
  }

  // 7. Send it
  try {
    await env.EMAIL.send({
      to: env.CONTACT_TO,
      from: { email: env.CONTACT_FROM, name: "loveshak.org contact form" },
      replyTo: { email, name },
      subject: `[loveshak.org] ${subject}`,
      text: [
        `From:    ${name} <${email}>`,
        `Subject: ${subject}`,
        `IP:      ${ip}`,
        `Country: ${request.cf?.country || "unknown"}`,
        "",
        "------------------------------------------------------------",
        "",
        message,
      ].join("\n"),
    });
  } catch (err) {
    // Log the code only — never log the visitor's message or email address.
    console.error("Email send failed:", err?.code || err?.name || "unknown");
    if (err?.code === "E_RATE_LIMIT_EXCEEDED" || err?.code === "E_DAILY_LIMIT_EXCEEDED") {
      return reply(503, false, "The mail server is busy. Try again a bit later.");
    }
    return reply(500, false, "Something broke on our side. Try again later.");
  }

  return reply(200, true, "Message sent. Thanks — I'll get back to you.");
}

/** Collapse to a single line and drop control characters (blocks header injection). */
function oneLine(s) {
  return s.replace(/[\u0000-\u001F\u007F]+/g, " ").replace(/\s{2,}/g, " ").trim();
}

async function verifyTurnstile(token, ip, secret) {
  if (!token) return false;
  const body = new FormData();
  body.append("secret", secret);
  body.append("response", token);
  if (ip !== "unknown") body.append("remoteip", ip);

  try {
    const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body,
    });
    const outcome = await res.json();
    if (outcome.success !== true) {
      // Cloudflare's reason codes (no secrets in here), e.g. invalid-input-secret,
      // invalid-input-response, timeout-or-duplicate. Visible via `npx wrangler tail`
      // or the Worker's Logs tab in the dashboard.
      console.error("Turnstile rejected token:", JSON.stringify({
        codes: outcome["error-codes"] || [],
        hostname: outcome.hostname || null,
        tokenLength: token.length,
      }));
    }
    return outcome.success === true;
  } catch (err) {
    console.error("Turnstile verification error:", err?.message || "unknown");
    return false;
  }
}

function respond(wantsJson, status, ok, message) {
  if (wantsJson) {
    return Response.json({ ok, message }, { status });
  }
  // No-JS fallback: bounce back to the contact section with a status flag
  const flag = ok ? "sent" : "error";
  return new Response(null, {
    status: 303,
    headers: { Location: `/?contact=${flag}#contact` },
  });
}
