// Markdown versions of this site's pages: who gets one, and how a page's HTML becomes one.
//
// Every page is rendered to HTML first and converted here, so a new page has a Markdown version
// without any work. Pure functions with no imports: metrics modules also use `prefersMarkdown`.

interface MediaRange {
  type: string;
  q: number;
  index: number;
}

function parseAccept(accept: string): MediaRange[] {
  return accept.split(",").map((part, index) => {
    const [type, ...params] = part.split(";").map((s) => s.trim().toLowerCase());
    const raw = params.find((p) => p.startsWith("q="))?.slice(2);
    const q = raw === undefined ? 1 : Number(raw);
    return { type, q: Number.isFinite(q) ? q : 0, index };
  });
}

/**
 * Whether a client asked for Markdown ahead of HTML. It must name `text/markdown`: a wildcard keeps
 * getting HTML. Equal weights go by order, because agents that want Markdown list it first and
 * feed readers that merely accept it list it last.
 */
export function prefersMarkdown(accept: string | null | undefined): boolean {
  if (!accept || !/text\/markdown/i.test(accept)) return false;
  const ranges = parseAccept(accept);
  const markdown = ranges.find((r) => r.type === "text/markdown");
  if (!markdown || markdown.q <= 0) return false;
  const html = ranges.find((r) => r.type === "text/html");
  if (!html) {
    // A wildcard covers HTML too, but at the same weight the type named outright wins.
    const any = ranges.find((r) => r.type === "text/*") ?? ranges.find((r) => r.type === "*/*");
    return markdown.q >= (any?.q ?? 0);
  }
  return markdown.q > html.q || (markdown.q === html.q && markdown.index < html.index);
}

const PAGE =
  /^\/(?:about|capabilities|changes|compare|dataset|links|realtime|reports|robots-scorecard|security|spoofing|traces|agent\/[^/]+|trace\/[^/]+)$/;
const INDEX = "/index.md";

/** The address that always serves a page's Markdown version, or null for a path without one. */
export function markdownPath(path: string): string | null {
  if (path === "/") return INDEX;
  return PAGE.test(path) && !path.endsWith(".md") ? `${path}.md` : null;
}

/** The page behind a `.md` address; the inverse of `markdownPath`. */
export function pageForMarkdownPath(path: string): string | null {
  if (path === INDEX) return "/";
  const page = path.endsWith(".md") ? path.slice(0, -3) : "";
  return markdownPath(page) === path ? page : null;
}

// ---------------------------------------------------------------------------
// HTML to Markdown
// ---------------------------------------------------------------------------

interface Element {
  tag: string;
  attrs: string;
  children: (Element | string)[];
}

const VOID = new Set("area base br col embed hr img input link meta source track wbr".split(" "));
/** Left out with everything inside: nothing to read, or a control that Markdown cannot offer. */
const SKIPPED = new Set(
  "head script style svg template noscript iframe object video audio canvas form button select textarea input".split(
    " ",
  ),
);
/** Their content is not markup, so it must not be parsed as tags. */
const RAW_TEXT = new Set(["script", "style", "textarea", "title"]);
const BLOCK = new Set(
  "address article aside blockquote body dd details div dl dt fieldset figcaption figure footer h1 h2 h3 h4 h5 h6 header hr html li main nav ol p pre section summary table ul".split(
    " ",
  ),
);
/** A new one of these ends an open one, as in `<li>a<li>b`. */
const SELF_CLOSING_SIBLING = new Set(["li", "p", "td", "th", "tr", "dt", "dd"]);

const TOKEN =
  /<!--[\s\S]*?-->|<![^>]*>|<(\/?)([a-zA-Z][a-zA-Z0-9-]*)((?:"[^"]*"|'[^']*'|[^'">])*)>|[^<]+|</g;

function parseHtml(html: string): Element {
  const root: Element = { tag: "html", attrs: "", children: [] };
  const stack = [root];
  TOKEN.lastIndex = 0;
  for (let m = TOKEN.exec(html); m; m = TOKEN.exec(html)) {
    const top = stack[stack.length - 1];
    const tag = m[2]?.toLowerCase();
    if (!tag) {
      if (!m[0].startsWith("<!")) top.children.push(m[0]);
      continue;
    }
    if (m[1]) {
      const at = stack.map((e) => e.tag).lastIndexOf(tag);
      if (at > 0) stack.length = at;
      continue;
    }
    if (SELF_CLOSING_SIBLING.has(tag) && top.tag === tag && stack.length > 1) stack.pop();
    const element: Element = { tag, attrs: m[3], children: [] };
    stack[stack.length - 1].children.push(element);
    if (RAW_TEXT.has(tag)) {
      const end = html.toLowerCase().indexOf(`</${tag}`, TOKEN.lastIndex);
      TOKEN.lastIndex = end === -1 ? html.length : end;
    } else if (!VOID.has(tag) && !m[3].endsWith("/")) {
      stack.push(element);
    }
  }
  return root;
}

const ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  middot: "·",
  mdash: "—",
  ndash: "–",
  hellip: "…",
  larr: "←",
  rarr: "→",
  uarr: "↑",
  darr: "↓",
  times: "×",
  check: "✓",
  cross: "✗",
  copy: "©",
  ge: "≥",
  le: "≤",
  lsquo: "‘",
  rsquo: "’",
  ldquo: "“",
  rdquo: "”",
  bull: "•",
};

function decode(text: string): string {
  return text.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]+);/gi, (whole, name: string) => {
    if (name[0] !== "#") return ENTITIES[name.toLowerCase()] ?? whole;
    const code = /^#x/i.test(name) ? Number.parseInt(name.slice(2), 16) : Number(name.slice(1));
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
  });
}

function attr(el: Element, name: string): string | null {
  const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, "i").exec(
    el.attrs,
  );
  return m ? decode(m[1] ?? m[2] ?? m[3] ?? "") : null;
}

/** The banner and menus repeated on every page. The footer, which is kept, links to the same pages. */
const SITE_CHROME = /\bsite-branding-(?:line|title)\b|\bsubtitle\b/;
const SITE_MENUS = new Set(["Primary", "Quick links"]);

const isHidden = (el: Element) =>
  /(?:^|\s)hidden(?:[\s=/]|$)/i.test(el.attrs) ||
  attr(el, "aria-hidden") === "true" ||
  SITE_CHROME.test(attr(el, "class") ?? "") ||
  (el.tag === "nav" && SITE_MENUS.has(attr(el, "aria-label") ?? ""));

/** Visitors choose some of the text on these pages, such as user agents, so it must stay text. */
const escapeText = (text: string) =>
  text.replace(/[\\`*[\]<>]/g, "\\$&").replace(/(^|\W)_|_(?=\W|$)/g, (m) => m.replace("_", "\\_"));

/** Text that would read as a heading, quote or list at the start of a block. */
const escapeBlockStart = (text: string) =>
  text
    .replace(/^(#{1,6}(?=\s|$)|[+-](?=\s|$)|={3,}|-{3,}|~{3,})/, "\\$1")
    .replace(/^(\d{1,9})([.)])(?=\s|$)/, "$1\\$2");

/** Code keeps its text as it is, so its fence must be longer than any run of backticks inside. */
function codeSpan(text: string): string {
  const runs = text.match(/`+/g) ?? [];
  const fence = "`".repeat(Math.max(0, ...runs.map((r) => r.length)) + 1);
  const pad = /^`|`$/.test(text) ? " " : "";
  return `${fence}${pad}${text}${pad}${fence}`;
}

function rawText(el: Element): string {
  return el.children.map((c) => (typeof c === "string" ? decode(c) : rawText(c))).join("");
}

function linkTarget(href: string, base: string): string | null {
  try {
    const url = new URL(href, base);
    if (!["http:", "https:", "mailto:"].includes(url.protocol)) return null;
    return url.href.replace(/[()<>\s]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  } catch {
    return null;
  }
}

const collapse = (text: string) => text.replace(/\s+/g, " ");

/** Wrap text in an emphasis mark, with its outer spaces outside where Markdown needs them. */
function wrap(text: string, mark: string): string {
  const inner = text.trim();
  if (!inner) return text;
  const start = text.slice(0, text.length - text.trimStart().length);
  return `${start}${mark}${inner}${mark}${text.slice(text.trimEnd().length)}`;
}

function inline(node: Element | string, base: string): string {
  if (typeof node === "string") return escapeText(collapse(decode(node)));
  if (SKIPPED.has(node.tag) || isHidden(node)) return "";
  const inner = () => node.children.map((c) => inline(c, base)).join("");
  switch (node.tag) {
    case "br":
      return " ";
    case "strong":
    case "b":
      return wrap(inner(), "**");
    case "em":
    case "i":
      return wrap(inner(), "*");
    case "code":
    case "kbd":
    case "samp": {
      const text = collapse(rawText(node)).trim();
      return text && codeSpan(text);
    }
    case "img": {
      const src = linkTarget(attr(node, "src") ?? "", base);
      const alt = attr(node, "alt");
      return src && alt ? `![${escapeText(collapse(alt))}](${src})` : "";
    }
    case "a": {
      const text = collapse(inner()).trim() || escapeText(attr(node, "aria-label") ?? "");
      const href = attr(node, "href");
      const target = href === null ? null : linkTarget(href, base);
      return text && target ? `[${text}](${target})` : text;
    }
    default:
      return BLOCK.has(node.tag) ? ` ${inner()} ` : inner();
  }
}

const inlineAll = (nodes: (Element | string)[], base: string) =>
  collapse(nodes.map((n) => inline(n, base)).join("")).trim();

function descendants(el: Element, tag: string): Element[] {
  return el.children.flatMap((c) =>
    typeof c === "string" ? [] : c.tag === tag ? [c] : descendants(c, tag),
  );
}

function table(el: Element, base: string): string[] {
  const rows = descendants(el, "tr")
    .filter((tr) => !isHidden(tr))
    .map((tr) =>
      tr.children
        .filter((c): c is Element => typeof c !== "string" && (c.tag === "td" || c.tag === "th"))
        .map((cell) => inlineAll(cell.children, base).replaceAll("|", "\\|")),
    )
    .filter((cells) => cells.length > 0);
  if (rows.length === 0) return [];
  const width = Math.max(...rows.map((r) => r.length));
  const line = (cells: string[]) =>
    `| ${Array.from({ length: width }, (_, i) => cells[i] ?? "").join(" | ")} |`;
  const hasHead = descendants(el, "thead").length > 0 || descendants(el, "th").length > 0;
  const [head, body] = hasHead ? [rows[0], rows.slice(1)] : [[], rows];
  const caption = descendants(el, "caption").map((c) => inlineAll(c.children, base));
  return [
    ...caption.filter(Boolean),
    [line(head), line(Array(width).fill("---")), ...body.map(line)].join("\n"),
  ];
}

const indent = (text: string, by: string) => text.replace(/\n(?!\n|$)/g, `\n${by}`);

function blocks(nodes: (Element | string)[], base: string): string[] {
  const out: string[] = [];
  let run: (Element | string)[] = [];
  const flush = () => {
    const text = escapeBlockStart(inlineAll(run, base));
    if (text) out.push(text);
    run = [];
  };
  for (const node of nodes) {
    if (typeof node === "string") {
      run.push(node);
      continue;
    }
    if (SKIPPED.has(node.tag) || isHidden(node)) continue;
    // An inline wrapper around blocks, such as a <span> around a <div>, counts as a block.
    const holdsBlock =
      node.tag !== "a" &&
      node.children.some((c) => typeof c !== "string" && BLOCK.has(c.tag) && !isHidden(c));
    if (!BLOCK.has(node.tag) && !holdsBlock) {
      run.push(node);
      continue;
    }
    flush();
    const heading = /^h([1-6])$/.exec(node.tag);
    if (heading) {
      const text = inlineAll(node.children, base);
      if (text) out.push(`${"#".repeat(Number(heading[1]))} ${text}`);
    } else if (node.tag === "hr") {
      out.push("---");
    } else if (node.tag === "table") {
      out.push(...table(node, base));
    } else if (node.tag === "pre") {
      const text = rawText(node).replace(/^\n|\s+$/g, "");
      const runs = text.match(/`{3,}/g) ?? [];
      const fence = "`".repeat(Math.max(2, ...runs.map((r) => r.length)) + 1);
      if (text) out.push(`${fence}\n${text}\n${fence}`);
    } else if (node.tag === "blockquote") {
      const text = blocks(node.children, base).join("\n\n");
      if (text) out.push(`> ${text.replace(/\n/g, "\n> ")}`);
    } else if (node.tag === "ul" || node.tag === "ol") {
      const items = node.children
        .filter((c): c is Element => typeof c !== "string" && c.tag === "li" && !isHidden(c))
        .map((li) => blocks(li.children, base).join("\n\n"))
        .filter(Boolean)
        .map((text, i) => {
          const mark = node.tag === "ol" ? `${i + 1}. ` : "- ";
          return mark + indent(text, " ".repeat(mark.length));
        });
      if (items.length) out.push(items.join("\n"));
    } else if (node.tag === "dt" || node.tag === "summary") {
      const text = inlineAll(node.children, base);
      if (text) out.push(/^\*\*[^*]*\*\*$/.test(text) ? text : `**${text}**`);
    } else {
      out.push(...blocks(node.children, base));
    }
  }
  flush();
  return out;
}

/** The Markdown version of one of this site's pages. Links become absolute, relative to `url`. */
export function htmlToMarkdown(html: string, url: string): string {
  const root = parseHtml(html);
  const main = descendants(root, "main")[0] ?? descendants(root, "body")[0] ?? root;
  return `${blocks(main.children, url).join("\n\n")}\n`;
}
