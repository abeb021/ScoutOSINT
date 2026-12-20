import { esc, safeUrl } from "./core.js";

/* Small, safe Markdown renderer for assistant messages.
   Raw HTML is escaped; links are restricted to http(s) via safeUrl(). */

/**
 * Render a single line of inline Markdown with raw HTML escaped.
 * @param {unknown} raw
 * @returns {string}
 */
function renderMarkdownInline(raw) {
  if (!raw) return "";
  /** @type {string[]} */
  const tokens = [];
  const stash = (html) => {
    const key = `\u0000MD${tokens.length}\u0000`;
    tokens.push(html);
    return key;
  };

  let text = esc(String(raw));
  text = text.replace(/`([^`\n]+)`/g, (_, code) => stash(`<code>${code}</code>`));
  text = text.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (_, label, url) => {
    const href = safeUrl(url.replace(/&amp;/g, "&"));
    if (!href) return label;
    return stash(`<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${label}</a>`);
  });
  text = text.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  text = text.replace(/__([^_\n]+)__/g, "<strong>$1</strong>");
  text = text.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?:;]|$)/g, "$1<em>$2</em>");
  text = text.replace(/~~([^~\n]+)~~/g, "<del>$1</del>");
  text = text.replace(/\u0000MD(\d+)\u0000/g, (_, index) => tokens[Number(index)] || "");
  return text;
}

/**
 * Render a safe subset of Markdown to HTML.
 * @param {unknown} source
 * @returns {string}
 */
function renderMarkdown(source) {
  const input = String(source ?? "").replace(/\r\n?/g, "\n").trim();
  if (!input) return "";
  const lines = input.split("\n");
  /** @type {string[]} */
  const out = [];
  /** @type {string[]} */
  let paragraph = [];
  /** @type {"ul" | "ol" | null} */
  let listType = null;
  /** @type {string[]} */
  let listItems = [];
  /** @type {string[]} */
  let quoteLines = [];
  /** @type {string[]} */
  let codeLines = [];
  let inCode = false;

  const flushParagraph = () => {
    if (!paragraph.length) return;
    out.push(`<p>${paragraph.map(renderMarkdownInline).join("<br>")}</p>`);
    paragraph = [];
  };
  const flushList = () => {
    if (!listType || !listItems.length) {
      listType = null;
      listItems = [];
      return;
    }
    const tag = listType;
    out.push(`<${tag}>${listItems.map((item) => `<li>${renderMarkdownInline(item)}</li>`).join("")}</${tag}>`);
    listType = null;
    listItems = [];
  };
  const flushQuote = () => {
    if (!quoteLines.length) return;
    out.push(`<blockquote>${quoteLines.map(renderMarkdownInline).join("<br>")}</blockquote>`);
    quoteLines = [];
  };
  const flushAll = () => {
    flushParagraph();
    flushList();
    flushQuote();
  };

  for (const line of lines) {
    const fence = line.match(/^\s*```(.*)$/);
    if (fence) {
      if (inCode) {
        out.push(`<pre class="md-code"><code>${esc(codeLines.join("\n"))}</code></pre>`);
        codeLines = [];
        inCode = false;
      } else {
        flushAll();
        inCode = true;
      }
      continue;
    }
    if (inCode) {
      codeLines.push(line);
      continue;
    }
    if (!line.trim()) {
      flushAll();
      continue;
    }
    const heading = line.match(/^\s*(#{1,4})\s+(.*)$/);
    if (heading) {
      flushAll();
      const level = heading[1].length;
      out.push(`<h${level}>${renderMarkdownInline(heading[2].trim())}</h${level}>`);
      continue;
    }
    if (/^\s*(?:---+|\*\*\*+|___+)\s*$/.test(line)) {
      flushAll();
      out.push("<hr>");
      continue;
    }
    const quote = line.match(/^\s*>\s?(.*)$/);
    if (quote) {
      flushParagraph();
      flushList();
      quoteLines.push(quote[1]);
      continue;
    }
    flushQuote();
    const unordered = line.match(/^\s*[-*+]\s+(.*)$/);
    if (unordered) {
      flushParagraph();
      if (listType && listType !== "ul") flushList();
      flushQuote();
      listType = "ul";
      listItems.push(unordered[1]);
      continue;
    }
    const ordered = line.match(/^\s*\d+[.)]\s+(.*)$/);
    if (ordered) {
      flushParagraph();
      if (listType && listType !== "ol") flushList();
      flushQuote();
      listType = "ol";
      listItems.push(ordered[1]);
      continue;
    }
    if (listType) flushList();
    paragraph.push(line.trim());
  }
  if (inCode) {
    out.push(`<pre class="md-code"><code>${esc(codeLines.join("\n"))}</code></pre>`);
  }
  flushAll();
  return out.join("");
}

export { renderMarkdownInline, renderMarkdown };
