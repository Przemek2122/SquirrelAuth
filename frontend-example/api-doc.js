// Shows a Markdown file of the project on the Documentation and API pages, so a page never needs its own copy of the
// text. The file is data-file of #doc, or on the Documentation page "?file=" of the address (README.md when not set).
// A small Markdown reader for what those files use: headings, paragraphs, lists, tables, code blocks, quotes, images,
// and inline code, bold and links, and a simple Mermaid flowchart drawn as SVG. Everything is built with DOM calls and
// textContent, never innerHTML. AI generated.
"use strict";

const doc = document.getElementById("doc");
// The files compose.yaml serves under /docs/, by their path in the project
const SERVED = /^(README\.md|AI_USAGE\.md|docs\/[\w-]+\.md)$/;
const IMAGE = /^docs\/images\/[\w-]+\.(png|svg|jpe?g|webp)$/;
const file = doc.dataset.file ?? (new URLSearchParams(location.search).get("file") || "README.md");

// A link or image path of the shown file -> its path in the project, e.g. "../README.md" from docs/OIDC.md -> "README.md"
function projectPath(path) {
  return new URL(path, `https://project/${file}`).pathname.slice(1);
}

// A link to another Markdown file of the project -> the page that shows it; null when that file is not served
function page(href) {
  const [path, hash] = href.split(/(?=#)/);
  const target = projectPath(path);
  if (target === "docs/API.md") return `api.html${hash ?? ""}`;
  return SERVED.test(target) ? `docs.html?file=${target}${hash ?? ""}` : null;
}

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

// Inline Markdown: `code`, **bold**, ![image](path) and [text](link)
function addInline(element, text) {
  const pattern = /`([^`]+)`|\*\*([^*]+)\*\*|!\[([^\]]*)\]\(([^)\s]+)\)|\[([^\]]+)\]\(([^)\s]+)\)/g;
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
    } else if (match[4] !== undefined) {
      element.append(image(match[3], match[4]));
    } else {
      element.append(link(match[5], match[6]));
    }
    last = match.index + match[0].length;
  }
  element.append(text.slice(last));
}

// Only an image of docs/images, which is served; any other path stays its alt text
function image(alt, path) {
  const target = projectPath(path);
  if (/^[a-z]+:/i.test(path) || !IMAGE.test(target)) return document.createTextNode(alt);
  const img = document.createElement("img");
  img.src = `/docs/${target}`;
  img.alt = alt;
  return img;
}

// Only web links and links within the site; anything else (javascript:, //other.site and the like) stays plain text
function link(text, href) {
  // A Markdown file of the project is shown by a page here; one that is not served stays plain text
  if (/^[^#:]+\.md(#.*)?$/.test(href)) href = page(href);
  else if (!/^(https?:\/\/|#|\.{0,2}\/(?![/\\])|[\w.-]+\.html(#.*)?$)/.test(href)) href = null;
  if (href === null) return document.createTextNode(text);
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

const SVG = "http://www.w3.org/2000/svg";

function svg(name, attributes = {}, text) {
  const element = document.createElementNS(SVG, name);
  for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value);
  if (text !== undefined) element.textContent = text;
  return element;
}

// Breaks a text into lines of about `width` characters, at spaces
function wrap(text, width) {
  const lines = [""];
  for (const word of text.split(/\s+/)) {
    const last = lines.length - 1;
    if (lines[last] && lines[last].length + word.length + 1 > width) lines.push(word);
    else lines[last] = lines[last] ? `${lines[last]} ${word}` : word;
  }
  return lines;
}

// Lines of text centred on (x, y)
function label(lines, x, y, className) {
  const text = svg("text", { x, y: y - (lines.length - 1) * 8, class: className, "text-anchor": "middle", "dominant-baseline": "middle" });
  lines.forEach((line, n) => text.append(svg("tspan", { x, dy: n ? 16 : 0 }, line)));
  return text;
}

// Draws a Mermaid "flowchart LR" of lines like "A -->|text| B[Name]" or "B[(Name)]" (a data store) as SVG, from left to
// right. Returns null for anything else, and the caller shows the text. The page loads no outside script, so Mermaid
// itself cannot run here.
function drawFlowchart(source) {
  const lines = source.split("\n").map(line => line.trim()).filter(Boolean);
  if (!/^flowchart\s+LR$/.test(lines.shift() ?? "")) return null;
  const NODE = String.raw`(\w+)(?:\[\((.+?)\)\]|\[(.+?)\])?`;
  const EDGE = new RegExp(String.raw`^${NODE}\s*-->\s*(?:\|([^|]*)\|)?\s*${NODE}$`);
  const nodes = new Map();
  const edges = [];
  const node = (id, store, box) => {
    if (!nodes.has(id)) nodes.set(id, { id, text: id, store: false, layer: 0 });
    if (store ?? box) Object.assign(nodes.get(id), { text: store ?? box, store: Boolean(store) });
    return nodes.get(id);
  };
  for (const line of lines) {
    const match = EDGE.exec(line);
    if (!match) return null;
    edges.push({ from: node(match[1], match[2], match[3]), text: match[4]?.trim() ?? "", to: node(match[5], match[6], match[7]) });
  }

  // A node stands one column right of the furthest node that points at it; more rounds than nodes means a loop
  for (let round = 0, moved = true; moved; round++) {
    if (round > nodes.size) return null;
    moved = false;
    for (const { from, to } of edges) if (to.layer <= from.layer) { to.layer = from.layer + 1; moved = true; }
  }
  const columns = [];
  const place = (item, layer) => { (columns[layer] ??= []).push(item); return item; };
  for (const item of nodes.values()) {
    item.lines = wrap(item.text, 16);
    item.width = Math.max(...item.lines.map(line => line.length)) * 8 + 28;
    item.height = item.lines.length * 16 + 22;
    place(item, item.layer);
  }
  // An arrow that skips columns gets a point of its own in each, so it bends around the nodes there
  for (const edge of edges) {
    edge.lines = edge.text ? wrap(edge.text, 18) : [];
    edge.points = [edge.from];
    for (let layer = edge.from.layer + 1; layer < edge.to.layer; layer++) edge.points.push(place({ width: 0, height: 0 }, layer));
    edge.points.push(edge.to);
  }

  const ROW = 88;
  const rows = Math.max(...columns.map(column => column.length));
  const height = rows * ROW;
  let x = 12;
  columns.forEach((column, layer) => {
    const width = Math.max(...column.map(item => item.width));
    column.forEach((item, row) => {
      item.x = x + width / 2;
      item.y = height / 2 + (row - (column.length - 1) / 2) * ROW;
    });
    // Room for the longest text on an arrow that leaves this column
    const texts = edges.filter(edge => edge.from.layer === layer).flatMap(edge => edge.lines);
    x += width + (layer < columns.length - 1 ? Math.max(70, ...texts.map(line => line.length * 7 + 96)) : 12);
  });
  const width = x;

  const drawing = svg("svg", { viewBox: `0 0 ${width} ${height}`, class: "diagram", role: "img" });
  drawing.append(svg("title", {}, "Diagram: " + edges.map(edge => `${edge.from.text} to ${edge.to.text}${edge.text ? ` (${edge.text})` : ""}`).join("; ")));
  const defs = svg("defs");
  const marker = svg("marker", { id: "arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" });
  marker.append(svg("path", { d: "M0 0 10 5 0 10z", class: "arrow" }));
  defs.append(marker);
  drawing.append(defs);

  const texts = [];
  for (const edge of edges) {
    let d = "";
    let at;
    edge.points.forEach((point, n) => {
      if (!n) return;
      const before = edge.points[n - 1];
      const x1 = before.x + before.width / 2;
      const x2 = point.x - point.width / 2;
      const bend = (x2 - x1) / 2;
      d += `${n === 1 ? `M${x1} ${before.y}` : ""} C${x1 + bend} ${before.y} ${x2 - bend} ${point.y} ${x2} ${point.y}`;
      // The text sits on the line of the first stretch, past its middle, where arrows from one node have spread apart
      const t = 0.64;
      const curve = (a, b, c, e) => (1 - t) ** 3 * a + 3 * (1 - t) ** 2 * t * b + 3 * (1 - t) * t ** 2 * c + t ** 3 * e;
      if (n === 1) at = { x: curve(x1, x1 + bend, x2 - bend, x2), y: curve(before.y, before.y, point.y, point.y) };
    });
    drawing.append(svg("path", { d, class: "edge", "marker-end": "url(#arrow)" }));
    if (edge.lines.length) texts.push(label(edge.lines, at.x, at.y, "edge-text"));
  }
  for (const item of nodes.values()) {
    const left = item.x - item.width / 2;
    const top = item.y - item.height / 2;
    drawing.append(item.store
      // A cylinder: the sign of a data store
      ? svg("path", { class: "node", d: `M${left} ${top + 6} a${item.width / 2} 6 0 0 1 ${item.width} 0 v${item.height - 12} a${item.width / 2} 6 0 0 1 ${-item.width} 0z M${left} ${top + 6} a${item.width / 2} 6 0 0 0 ${item.width} 0` })
      : svg("rect", { class: "node", x: left, y: top, width: item.width, height: item.height, rx: 6 }));
    drawing.append(label(item.lines, item.x, item.y + (item.store ? 4 : 0), "node-text"));
  }
  // Last, so no line is drawn over a text
  drawing.append(...texts);
  return drawing;
}

function copyable(pre, text) {
  const box = document.createElement("div");
  box.className = "code";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "copy";
  button.textContent = "Copy";
  button.addEventListener("click", () => {
    navigator.clipboard.writeText(text)
      .then(() => { button.textContent = "Copied"; }, () => { button.textContent = "Copy failed"; })
      .finally(() => setTimeout(() => { button.textContent = "Copy"; }, 2000));
  });
  box.append(pre, button);
  return box;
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
      const drawing = fence[1] === "mermaid" ? drawFlowchart(code.join("\n")) : null;
      if (drawing) {
        const figure = document.createElement("figure");
        figure.className = "table";
        figure.append(drawing);
        out.append(figure);
        continue;
      }
      const pre = document.createElement("pre");
      const element = document.createElement("code");
      if (fence[1]) element.dataset.language = fence[1];
      element.textContent = code.join("\n");
      pre.append(element);
      out.append(copyable(pre, element.textContent));
      continue;
    }

    // An HTML comment, such as a note where an image still has to go, is not shown
    if (line.trim().startsWith("<!--")) {
      while (i < lines.length && !lines[i].includes("-->")) i++;
      i++;
      continue;
    }

    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) {
      const element = document.createElement(`h${heading[1].length}`);
      if (heading[1].length < 3 || !addEndpointTitle(element, heading[2])) addInline(element, heading[2]);
      // "## Running on a server" -> "running-on-a-server", so a "#..." link of the file finds its heading
      if (!element.id) element.id = heading[2].toLowerCase().replace(/[^a-z0-9 _-]/g, "").trim().replace(/\s+/g, "-");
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
      // GitHub's "> [!WARNING]" line becomes a bold label
      const kind = /^\[!(\w+)\]$/.exec(text[0].trim());
      if (kind) text.shift();
      const p = document.createElement("p");
      if (kind) {
        const label = document.createElement("strong");
        label.textContent = `${kind[1][0]}${kind[1].slice(1).toLowerCase()}: `;
        p.append(label);
      }
      addInline(p, text.join(" "));
      quote.append(p);
      out.append(quote);
      continue;
    }

    const item = /^\s*(-|\d+\.)\s+/;
    if (item.test(line)) {
      const list = document.createElement(/^\s*\d/.test(line) ? "ol" : "ul");
      // A numbered list that goes on after a code block starts at its own number
      if (list.tagName === "OL") list.start = parseInt(line, 10);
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
    for (; i < lines.length && lines[i].trim() && !/^(#|```|\||>|<!--|\s*(-|\d+\.)\s)/.test(lines[i]); i++) text.push(lines[i].trim());
    const p = document.createElement("p");
    addInline(p, text.join(" "));
    out.append(p);
  }
  // Last, because a row can come before its endpoint's heading
  for (const [row, texts] of rows) linkEndpointRow(row, texts, out);
  return out;
}

// Each part of the path encoded too: even in a file name SERVED let through by mistake, ? # and % can't change the
// query or the fragment of the request
const source = `/docs/${file.split("/").map(part => encodeURIComponent(part)).join("/")}`;
document.getElementById("doc-file").textContent = file;
// Only a served file is fetched, so "?file=" can't name anything else of the site
(SERVED.test(file) ? fetch(source, { signal: AbortSignal.timeout(10000) }) : Promise.reject(new Error("not a document")))
  .then(response => {
    if (!response.ok) throw new Error(`${response.status}`);
    return response.text();
  })
  .then(markdown => {
    doc.replaceChildren(render(markdown));
    const title = doc.querySelector("h1");
    if (title) document.title = title.textContent;
    // The page was opened with "#endpoint" before the text was there
    if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
  })
  .catch(error => {
    // Not busy any more before the alert, so screen readers announce it
    doc.removeAttribute("aria-busy");
    doc.setAttribute("role", "alert");
    doc.textContent = `Could not load ${file} (${error.message}). It is served by the frontend container in compose.yaml.`;
    doc.classList.add("result", "error");
  })
  .finally(() => doc.removeAttribute("aria-busy"));
