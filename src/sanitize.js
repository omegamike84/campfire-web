/**
 * Strict XSS defense, safe URL validator, HTML escaper, and safe Markdown AST/DOM renderer.
 * NEVER interpolate untrusted text, usernames, embed fields, or URLs into innerHTML.
 */

const CONTROL_OR_WHITESPACE_RE = /[\u0000-\u001f\u007f\s]/;
const ALLOWED_SCHEMES = new Set(["http:", "https:"]);

export function escapeHtml(input) {
  return String(input ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/**
 * Validate external URL:
 * - Strictly http: or https: only (blocks javascript:, data:, vbscript:, file:, etc.)
 * - Rejects control characters, embedded whitespace, backslashes, and userinfo (user:pass@)
 */
export function sanitizeUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  if (CONTROL_OR_WHITESPACE_RE.test(trimmed)) return null;
  if (trimmed.includes("\\")) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (!ALLOWED_SCHEMES.has(parsed.protocol)) return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (!parsed.hostname) return null;
  return parsed.href;
}

export function isSafeUrl(rawUrl) {
  return sanitizeUrl(rawUrl) !== null;
}

/**
 * Escape BBCode-like brackets or raw markup before displaying as literal text.
 */
export function escapePlainText(input) {
  return escapeHtml(input).replaceAll("[", "&#91;").replaceAll("]", "&#93;");
}

const TOKEN_RE = /(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*|\[([^\[\]\n]+)\]\(([^)\s]+)\)|(https?:\/\/[^\s<>()]+)|(@[a-zA-Z0-9._-]{2,32}))/g;

/**
 * Parse a single line of basic Markdown into safe structured tokens.
 * Output contains ONLY plain objects (never raw HTML strings).
 */
export function parseMarkdownTokens(input) {
  const text = String(input ?? "");
  const tokens = [];
  let lastIndex = 0;
  TOKEN_RE.lastIndex = 0;

  let match;
  while ((match = TOKEN_RE.exec(text)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ type: "text", value: text.slice(lastIndex, match.index) });
    }
    const full = match[0];
    if (full.startsWith("`") && full.endsWith("`")) {
      tokens.push({ type: "code", value: full.slice(1, -1) });
    } else if (full.startsWith("**") && full.endsWith("**")) {
      tokens.push({ type: "bold", value: full.slice(2, -2) });
    } else if (full.startsWith("*") && full.endsWith("*")) {
      tokens.push({ type: "italic", value: full.slice(1, -1) });
    } else if (match[2] && match[3]) {
      const safeHref = sanitizeUrl(match[3]);
      if (safeHref) {
        tokens.push({ type: "link", label: match[2], href: safeHref });
      } else {
        tokens.push({ type: "text", value: full });
      }
    } else if (match[4]) {
      const safeHref = sanitizeUrl(match[4]);
      if (safeHref) {
        tokens.push({ type: "link", label: match[4], href: safeHref });
      } else {
        tokens.push({ type: "text", value: match[4] });
      }
    } else if (match[5]) {
      tokens.push({ type: "mention", value: match[5] });
    } else {
      tokens.push({ type: "text", value: full });
    }
    lastIndex = match.index + full.length;
  }

  if (lastIndex < text.length) {
    tokens.push({ type: "text", value: text.slice(lastIndex) });
  }
  return tokens;
}

/**
 * Render basic Markdown to an HTML string with strict escaping on every text/attribute node.
 */
export function renderMarkdownHtml(input) {
  const lines = String(input ?? "").split("\n");
  return lines
    .map((line) => {
      const tokens = parseMarkdownTokens(line);
      return tokens
        .map((tok) => {
          switch (tok.type) {
            case "code":
              return `<code>${escapeHtml(tok.value)}</code>`;
            case "bold":
              return `<strong>${escapeHtml(tok.value)}</strong>`;
            case "italic":
              return `<em>${escapeHtml(tok.value)}</em>`;
            case "link":
              return `<a href="${escapeHtml(tok.href)}" target="_blank" rel="noopener noreferrer nofollow">${escapeHtml(tok.label)}</a>`;
            case "mention":
              return `<span class="mention">${escapeHtml(tok.value)}</span>`;
            default:
              return escapeHtml(tok.value);
          }
        })
        .join("");
    })
    .join("<br>");
}

/**
 * Safe DOM-node builder for message text (avoids innerHTML completely).
 */
export function renderMarkdownToFragment(input, doc = globalThis.document) {
  const frag = doc.createDocumentFragment();
  const lines = String(input ?? "").split("\n");
  lines.forEach((line, idx) => {
    if (idx > 0) frag.appendChild(doc.createElement("br"));
    for (const tok of parseMarkdownTokens(line)) {
      if (tok.type === "code") {
        const el = doc.createElement("code");
        el.textContent = tok.value;
        frag.appendChild(el);
      } else if (tok.type === "bold") {
        const el = doc.createElement("strong");
        el.textContent = tok.value;
        frag.appendChild(el);
      } else if (tok.type === "italic") {
        const el = doc.createElement("em");
        el.textContent = tok.value;
        frag.appendChild(el);
      } else if (tok.type === "link") {
        const a = doc.createElement("a");
        a.setAttribute("href", tok.href);
        a.setAttribute("target", "_blank");
        a.setAttribute("rel", "noopener noreferrer nofollow");
        a.textContent = tok.label;
        frag.appendChild(a);
      } else if (tok.type === "mention") {
        const span = doc.createElement("span");
        span.className = "mention";
        span.textContent = tok.value;
        frag.appendChild(span);
      } else {
        frag.appendChild(doc.createTextNode(tok.value));
      }
    }
  });
  return frag;
}
