import test from "node:test";
import assert from "node:assert/strict";

import {
  escapeHtml,
  escapePlainText,
  isSafeUrl,
  parseMarkdownTokens,
  renderMarkdownHtml,
  renderMarkdownToFragment,
  sanitizeUrl,
} from "../src/sanitize.js";

test("sanitizeUrl allows only clean http/https URLs and rejects unsafe schemes/userinfo/controls", () => {
  assert.equal(sanitizeUrl("https://campfire.example/docs?a=1#b"), "https://campfire.example/docs?a=1#b");
  assert.equal(sanitizeUrl("http://localhost:8000/status"), "http://localhost:8000/status");

  const blocked = [
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "ftp://example.com/file",
    "https://user:pass@example.com/phish",
    "https://admin@example.com/phish",
    "https://example.com/\nheader",
    "https://example.com/with space",
    "https://example.com\\evil",
    "",
    null,
  ];

  for (const url of blocked) {
    assert.equal(isSafeUrl(url), false, `Expected blocked URL: ${String(url)}`);
    assert.equal(sanitizeUrl(url), null);
  }
});

test("escapeHtml and escapePlainText neutralize HTML and BBCode tags", () => {
  assert.equal(
    escapeHtml('<img src=x onerror="alert(1)">\'&'),
    "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&#39;&amp;",
  );
  assert.equal(
    escapePlainText("[url=javascript:alert(1)]click[/url]"),
    "&#91;url=javascript:alert(1)&#93;click&#91;/url&#93;",
  );
});

test("renderMarkdownHtml safely escapes XSS payloads and blocks malicious links", () => {
  const xss = '<script>alert("xss")</script> [click](javascript:alert(1)) **bold** `<code>` @maya';
  const rendered = renderMarkdownHtml(xss);

  assert.equal(rendered.includes("<script>"), false);
  assert.equal(rendered.includes("href="), false);
  assert.ok(rendered.includes("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
  assert.ok(rendered.includes("<strong>bold</strong>"));
  assert.ok(rendered.includes("<code>&lt;code&gt;</code>"));
  assert.ok(rendered.includes('<span class="mention">@maya</span>'));

  const validLink = renderMarkdownHtml("[Docs](https://example.com/docs)");
  assert.ok(
    validLink.includes(
      '<a href="https://example.com/docs" target="_blank" rel="noopener noreferrer nofollow">Docs</a>',
    ),
  );
});

test("underline formatting parses safely, escapes XSS, and ignores code/snake_case", () => {
  const tokens = parseMarkdownTokens("Check __underline__ and __two words__ and a__b__c and `__not__`");
  assert.ok(tokens.some((t) => t.type === "underline" && t.value === "underline"));
  assert.ok(tokens.some((t) => t.type === "underline" && t.value === "two words"));
  assert.ok(tokens.some((t) => t.type === "code" && t.value === "__not__"));
  assert.ok(!tokens.some((t) => t.type === "underline" && t.value === "b"));

  const html = renderMarkdownHtml("__<script>alert(1)</script>__");
  assert.equal(html, "<u>&lt;script&gt;alert(1)&lt;/script&gt;</u>");

  const makeEl = (tag) => ({
    tag,
    textContent: "",
    children: [],
    setAttribute() {},
    appendChild(c) { this.children.push(c); },
  });
  const fakeDoc = {
    createDocumentFragment: () => makeEl("#frag"),
    createElement: (tag) => makeEl(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: t }),
  };
  const frag = renderMarkdownToFragment("hi __world__", fakeDoc);
  assert.ok(frag.children.some((c) => c.tag === "u" && c.textContent === "world"));
});
