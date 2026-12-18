// Shows docs/API.md on the API page, so the page never needs its own copy of the API description.
// A small Markdown reader for what that file uses: headings, paragraphs, lists, tables, code blocks, quotes, and inline
// code, bold and links. Everything is built with DOM calls and textContent, never innerHTML. AI generated.
"use strict";

const doc = document.getElementById("doc");

// "POST", "/api/auth/login" -> "post-api-auth-login", the id of that endpoint's heading
function endpointId(method, path) {
  return `${method} ${path}`.toLowerCase().replace(/[^a-z0-9_]+/g, "-").replace(/^-|-$/g, "");
}

// Links the path in a table row to that endpoint's heading, if there is one
function linkEndpointRow(row, texts, rendered) {
  const path = /^`([^`]+)`$/.exec(texts[1] ?? "");
  if (!path || !/^(GET|POST|PUT|PATCH|DELETE)$/.test(texts[0])) return;
  const id = endpointId(texts[0], path[1]);
  if (!rendered.getElementById(id)) return;
  const a = document.createElement("a");
  a.href = `#${id}`;
  a.append(...row.cells[1].childNodes);
  row.cells[1].append(a);
}

// "POST /api/auth/login" -> a method badge and the path in code font. After a comma another "METHOD path" gets its own
// badge; any other text after the path stays plain.
function addEndpointTitle(element, text) {
  const match = /^(GET|POST|PUT|PATCH|DELETE)\s+([^\s,]+)(.*)$/.exec(text);
  if (!match) return false;
  const badge = document.createElement("span");
  badge.className = `method method-${match[1].toLowerCase()}`;
  badge.textContent = match[1];
  const path = document.createElement("code");
  path.className = "path";
  path.textContent = match[2];
  element.append(badge, path);
  // The heading is the target of its first endpoint; each later one is reached at its own badge
  (element.id ? badge : element).id = endpointId(match[1], match[2]);
  const rest = match[3].replace(/^[\s,]+/, "");
  if (rest && !addEndpointTitle(element, rest)) {
    const span = document.createElement("span");
    addInline(span, rest);
    element.append(span);
  }
  element.classList.add("endpoint");
  return true;
}

// Inline Markdown: `code`, **bold** and [text](link)
function addInline(element, text) {
  const pattern = /`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\(([^)\s]+)\)/g;
  let last = 0;
  for (const match of text.matchAll(pattern)) {
    element.append(text.slice(last, match.index));
    if (match[1] !== undefined) {
      const code = document.createElement("code");
      code.textContent = match[1];
      element.append(code);
    } else if (match[2] !== undefined) {
      const strong = document.createElement("strong");
      addInline(strong, match[2]);
      element.append(strong);
    } else {
      element.append(link(match[3], match[4]));
    }
    last = match.index + match[0].length;
  }
  element.append(text.slice(last));
}

// Only web links and links within the site; anything else (javascript:, //other.site and the like) stays plain text
function link(text, href) {
  if (!/^(https?:\/\/|#|\.{0,2}\/(?![/\\])|[\w.-]+(\.md|\.html)(#.*)?$)/.test(href)) return document.createTextNode(text);
  const a = document.createElement("a");
  a.href = href;
  a.textContent = text;
  if (/^https?:/.test(href)) a.rel = "noopener noreferrer";
  return a;
}

// Splits a table row on "|", except an escaped "\|" and a "|" inside `inline code`
function cells(line) {
  const row = line.trim().replace(/^\|/, "").replace(/(?<!\\)\|$/, "");
  const out = [];
  let cell = "";
  let inCode = false;
  for (let i = 0; i < row.length; i++) {
    const char = row[i];
    if (char === "\\" && row[i + 1] === "|") { cell += "|"; i++; continue; }
    if (char === "`") inCode = !inCode;
    if (char === "|" && !inCode) { out.push(cell.trim()); cell = ""; continue; }
    cell += char;
  }
  out.push(cell.trim());
  return out;
}

function addCell(row, tag, text) {
  const cell = document.createElement(tag);
  if (/^(GET|POST|PUT|PATCH|DELETE)$/.test(text)) {
    const badge = document.createElement("span");
    badge.className = `method method-${text.toLowerCase()}`;
    badge.textContent = text;
    cell.append(badge);
  } else if (/^\d{3}$/.test(text)) {
    const status = document.createElement("span");
    status.className = `status status-${text[0]}xx`;
    status.textContent = text;
    cell.append(status);
  } else if (/^(Planned|Done|Implemented)$/.test(text)) {
    const state = document.createElement("span");
    state.className = `state state-${text.toLowerCase()}`;
    state.textContent = text;
    cell.append(state);
  } else {
    addInline(cell, text);
  }
  row.append(cell);
}

function render(markdown) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const out = document.createDocumentFragment();
  const rows = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }

    const fence = /^```(\w*)/.exec(line);
    if (fence) {
      const code = [];
      for (i++; i < lines.length && !lines[i].startsWith("```"); i++) code.push(lines[i]);
      i++;
      const pre = document.createElement("pre");
      const element = document.createElement("code");
      if (fence[1]) element.dataset.language = fence[1];
      element.textContent = code.join("\n");
      pre.append(element);
      out.append(pre);
      continue;
    }

    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) {
      const element = document.createElement(`h${heading[1].length}`);
      if (heading[1].length < 3 || !addEndpointTitle(element, heading[2])) addInline(element, heading[2]);
      out.append(element);
      i++;
      continue;
    }

    if (line.startsWith("|") && i + 1 < lines.length && /^\|?\s*:?-{3,}/.test(lines[i + 1])) {
      const table = document.createElement("table");
      const head = table.createTHead().insertRow();
      for (const text of cells(line)) addCell(head, "th", text);
      const body = table.createTBody();
      for (i += 2; i < lines.length && lines[i].startsWith("|"); i++) {
        const row = body.insertRow();
        const texts = cells(lines[i]);
        for (const text of texts) addCell(row, "td", text);
        rows.push([row, texts]);
      }
      const wrap = document.createElement("div");
      wrap.className = "table";
      wrap.append(table);
      out.append(wrap);
      continue;
    }

    if (line.startsWith(">")) {
      const quote = document.createElement("blockquote");
      const text = [];
      for (; i < lines.length && lines[i].startsWith(">"); i++) text.push(lines[i].replace(/^>\s?/, ""));
      const p = document.createElement("p");
      addInline(p, text.join(" "));
      quote.append(p);
      out.append(quote);
      continue;
    }

    const item = /^\s*(-|\d+\.)\s+/;
    if (item.test(line)) {
      const list = document.createElement(/^\s*\d/.test(line) ? "ol" : "ul");
      for (; i < lines.length && item.test(lines[i]); i++) {
        const li = document.createElement("li");
        let text = lines[i].replace(item, "");
        // A wrapped item continues on indented lines
        while (i + 1 < lines.length && /^\s{2,}\S/.test(lines[i + 1]) && !item.test(lines[i + 1])) text += " " + lines[++i].trim();
        addInline(li, text);
        list.append(li);
      }
      out.append(list);
      continue;
    }

    // A paragraph always takes its first line, so a line no rule above handles (like "##### x") can't stop the loop
    const text = [lines[i++].trim()];
    for (; i < lines.length && lines[i].trim() && !/^(#|```|\||>|\s*(-|\d+\.)\s)/.test(lines[i]); i++) text.push(lines[i].trim());
    const p = document.createElement("p");
    addInline(p, text.join(" "));
    out.append(p);
  }
  // Last, because a row can come before its endpoint's heading
  for (const [row, texts] of rows) linkEndpointRow(row, texts, out);
  return out;
}

fetch("/docs/API.md", { signal: AbortSignal.timeout(10000) })
  .then(response => {
    if (!response.ok) throw new Error(`${response.status}`);
    return response.text();
  })
  .then(markdown => {
    doc.replaceChildren(render(markdown));
    // The page was opened with "#endpoint" before the text was there
    if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
  })
  .catch(error => {
    // Not busy any more before the alert, so screen readers announce it
    doc.removeAttribute("aria-busy");
    doc.setAttribute("role", "alert");
    doc.textContent = `Could not load docs/API.md (${error.message}). It is served by the frontend container in compose.yaml.`;
    doc.classList.add("result", "error");
  })
  .finally(() => doc.removeAttribute("aria-busy"));
