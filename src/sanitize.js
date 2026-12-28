/**
 * Strict XSS defense, safe URL validator, HTML escaper, and safe Markdown AST/DOM renderer.
 * NEVER interpolate untrusted text, usernames, embed fields, or URLs into raw HTML DOM sinks.
 */

export const MAX_MARKDOWN_CACHE_ENTRIES = 512;
export const MAX_MARKDOWN_CACHE_ENTRY_CHARS = 8192;
export const MAX_MARKDOWN_CACHE_TOTAL_CHARS = 512_000;

const CONTROL_OR_WHITESPACE_RE = /[\u0000-\u001f\u007f\s]/;
const ALLOWED_SCHEMES = new Set(["http:", "https:"]);
const markdownLineCache = new Map();
let cacheTotalChars = 0;
let cacheHits = 0;
let cacheMisses = 0;

function freezeMarkdownLines(lines) {
  for (let i = 0; i < lines.length; i += 1) {
    const tokens = lines[i];
    for (let j = 0; j < tokens.length; j += 1) {
      Object.freeze(tokens[j]);
    }
    Object.freeze(tokens);
  }
  return Object.freeze(lines);
}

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

const TOKEN_RE = /(`[^`\n]+`|\*\*[^*\n]+\*\*|(?<![A-Za-z0-9_])__[^_\n]+__(?![A-Za-z0-9_])|\*[^*\n]+\*|\[([^\[\]\n]+)\]\(([^)\s]+)\)|(https?:\/\/[^\s<>()]+)|(@[a-zA-Z0-9._-]{2,32}))/g;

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
    } else if (full.startsWith("__") && full.endsWith("__")) {
      tokens.push({ type: "underline", value: full.slice(2, -2) });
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
            case "underline":
              return `<u>${escapeHtml(tok.value)}</u>`;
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
 * Bounded LRU cache mapping raw message strings to parsed Markdown token lines.
 */
export function parseMarkdownLinesCached(input) {
  const raw = String(input ?? "");
  if (raw.length > MAX_MARKDOWN_CACHE_ENTRY_CHARS) {
    cacheMisses += 1;
    return freezeMarkdownLines(raw.split("\n").map((line) => parseMarkdownTokens(line)));
  }
  const cached = markdownLineCache.get(raw);
  if (cached !== undefined) {
    markdownLineCache.delete(raw);
    markdownLineCache.set(raw, cached);
    cacheHits += 1;
    return cached.lines;
  }
  const parsed = freezeMarkdownLines(raw.split("\n").map((line) => parseMarkdownTokens(line)));
  markdownLineCache.set(raw, { lines: parsed, len: raw.length });
  cacheTotalChars += raw.length;
  while (
    markdownLineCache.size > MAX_MARKDOWN_CACHE_ENTRIES ||
    cacheTotalChars > MAX_MARKDOWN_CACHE_TOTAL_CHARS
  ) {
    const oldestKey = markdownLineCache.keys().next().value;
    const oldest = markdownLineCache.get(oldestKey);
    markdownLineCache.delete(oldestKey);
    if (oldest) {
      cacheTotalChars = Math.max(0, cacheTotalChars - oldest.len);
    }
  }
  cacheMisses += 1;
  return parsed;
}

export function clearMarkdownCache() {
  markdownLineCache.clear();
  cacheTotalChars = 0;
  cacheHits = 0;
  cacheMisses = 0;
}

export function getMarkdownCacheStats() {
  return {
    size: markdownLineCache.size,
    maxEntries: MAX_MARKDOWN_CACHE_ENTRIES,
    totalChars: cacheTotalChars,
    maxEntryChars: MAX_MARKDOWN_CACHE_ENTRY_CHARS,
    maxTotalChars: MAX_MARKDOWN_CACHE_TOTAL_CHARS,
    hits: cacheHits,
    misses: cacheMisses,
  };
}

/**
 * Safe DOM-node builder for message text (uses explicit text/element DOM APIs only).
 */
export function renderMarkdownToFragment(input, doc = globalThis.document) {
  const frag = doc.createDocumentFragment();
  const parsedLines = parseMarkdownLinesCached(input);
  parsedLines.forEach((tokens, idx) => {
    if (idx > 0) frag.appendChild(doc.createElement("br"));
    for (const tok of tokens) {
      if (tok.type === "code") {
        const el = doc.createElement("code");
        el.textContent = tok.value;
        frag.appendChild(el);
      } else if (tok.type === "bold") {
        const el = doc.createElement("strong");
        el.textContent = tok.value;
        frag.appendChild(el);
      } else if (tok.type === "underline") {
        const el = doc.createElement("u");
        el.textContent = tok.value;
        frag.appendChild(el);
      } else if (tok.type === "italic") {
        const el = doc.createElement("em");
        el.textContent = tok.value;
        frag.appendChild(el);
      } else if (tok.type === "link") {
        const safeHref = sanitizeUrl(tok.href);
        if (!safeHref) {
          frag.appendChild(doc.createTextNode(tok.label ?? ""));
        } else {
          const a = doc.createElement("a");
          a.setAttribute("href", safeHref);
          a.setAttribute("target", "_blank");
          a.setAttribute("rel", "noopener noreferrer nofollow");
          a.textContent = tok.label;
          frag.appendChild(a);
        }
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
