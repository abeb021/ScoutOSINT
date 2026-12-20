import test from "node:test";
import assert from "node:assert/strict";

import { renderMarkdown, renderMarkdownInline } from "../../src/scout/web/static/js/markdown.js";

test("renderMarkdown escapes raw HTML", () => {
  const html = renderMarkdown('<img src=x onerror=alert(1)> **bold**');
  assert.equal(html.includes("<img"), false);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html, /<strong>bold<\/strong>/);
});

test("renderMarkdown blocks javascript links", () => {
  const html = renderMarkdown("[click](javascript:alert(1))");
  assert.equal(html.includes('href="javascript:'), false);
  assert.equal(html.includes("<a "), false);
});

test("renderMarkdown allows safe http(s) links with escaped attributes", () => {
  const html = renderMarkdown("[ok](https://example.com/a?b=1&c=2)");
  assert.match(html, /<a href="https:\/\/example\.com\/a\?b=1&amp;c=2" target="_blank" rel="noopener noreferrer">ok<\/a>/);
});

test("renderMarkdownInline handles code, emphasis and strike", () => {
  assert.equal(renderMarkdownInline("`a < b`"), "<code>a &lt; b</code>");
  assert.equal(renderMarkdownInline("**bold** __also__ *em* ~~old~~"), "<strong>bold</strong> <strong>also</strong> <em>em</em> <del>old</del>");
  assert.equal(renderMarkdownInline("plain <b>text</b>"), "plain &lt;b&gt;text&lt;/b&gt;");
});

test("renderMarkdown supports headings, lists, code fences and quotes", () => {
  const source = [
    "## Heading",
    "",
    "- one",
    "- two",
    "",
    "1. first",
    "2. second",
    "",
    "> quoted",
    "",
    "```js",
    "const x = 1 < 2;",
    "```",
    "",
    "---",
  ].join("\n");
  const html = renderMarkdown(source);
  assert.match(html, /<h2>Heading<\/h2>/);
  assert.match(html, /<ul><li>one<\/li><li>two<\/li><\/ul>/);
  assert.match(html, /<ol><li>first<\/li><li>second<\/li><\/ol>/);
  assert.match(html, /<blockquote>quoted<\/blockquote>/);
  assert.match(html, /<pre class="md-code"><code>const x = 1 &lt; 2;<\/code><\/pre>/);
  assert.match(html, /<hr>/);
});

test("renderMarkdown returns empty string for blank input", () => {
  assert.equal(renderMarkdown("   \n\n"), "");
  assert.equal(renderMarkdown(null), "");
  assert.equal(renderMarkdown(undefined), "");
});
