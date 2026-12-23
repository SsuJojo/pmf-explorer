"""Mobile-friendly zero-dependency Web UI and live file preview server for .pmf images."""

from __future__ import annotations

import io
import json
import mimetypes
import os
import re
import threading
import xml.etree.ElementTree as ET
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from .parser import PMFReader, filetime_to_str, format_size

IMG_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg"}
TEXT_EXTS = {
    ".txt", ".md", ".log", ".bat", ".cmd", ".ps1", ".py", ".js", ".ts", ".json",
    ".xml", ".ini", ".cfg", ".conf", ".reg", ".url", ".csv", ".html", ".htm",
    ".css", ".sh", ".yaml", ".yml", ".sql", ".c", ".cpp", ".h", ".java",
}
MEDIA_EXTS = {".mp4", ".webm", ".mp3", ".wav", ".m4a", ".ogg"}
OFFICE_EXTS = {".docx", ".pptx", ".xlsx"}
PDF_EXTS = {".pdf"}
SKIP_NAMES = {".", "..", "desktop.ini", "thumbs.db"}
SKIP_DIRS = {
    "appdata", "application data", "local settings", "cookies", "recent",
    "sendto", "nethood", "printhood", "templates", "node_modules", ".git",
    "cache", "temp", "windows", "system volume information",
}


def get_preview_kind(name: str) -> str:
    ext = os.path.splitext(name)[1].lower()
    if ext in IMG_EXTS:
        return "image"
    if ext in PDF_EXTS:
        return "pdf"
    if ext in MEDIA_EXTS:
        return "video" if ext in (".mp4", ".webm") else "audio"
    if ext in OFFICE_EXTS:
        return "office"
    if ext in TEXT_EXTS:
        return "text"
    return ""


def decode_text(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "gb18030", "utf-16", "latin1"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace")


def parse_office_preview(name: str, raw: bytes) -> str:
    ext = os.path.splitext(name)[1].lower()
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except Exception as e:
        return f"[Failed to open Office archive: {e}]"
    if ext == ".docx":
        try:
            root = ET.fromstring(zf.read("word/document.xml"))
            paras = []
            for p in root.iter():
                if p.tag.endswith("}p"):
                    texts = [t.text for t in p.iter() if t.tag.endswith("}t") and t.text]
                    if texts:
                        paras.append("".join(texts))
            return "\n\n".join(paras) if paras else "[Empty document]"
        except Exception as e:
            return f"[Failed to parse DOCX: {e}]"
    if ext == ".pptx":
        try:
            slides = sorted(
                [n for n in zf.namelist() if re.match(r"^ppt/slides/slide\d+\.xml$", n)],
                key=lambda s: int(re.search(r"(\d+)", s).group(1)),
            )
            out = []
            for idx, sl in enumerate(slides, 1):
                root = ET.fromstring(zf.read(sl))
                lines = []
                for p in root.iter():
                    if p.tag.endswith("}p"):
                        texts = [t.text for t in p.iter() if t.tag.endswith("}t") and t.text]
                        if texts:
                            lines.append("".join(texts))
                out.append(f"--- Slide {idx} ---\n" + ("\n".join(lines) if lines else "(no text)"))
            return "\n\n".join(out) if out else "[No slides found]"
        except Exception as e:
            return f"[Failed to parse PPTX: {e}]"
    if ext == ".xlsx":
        try:
            sst: List[str] = []
            if "xl/sharedStrings.xml" in zf.namelist():
                for si in ET.fromstring(zf.read("xl/sharedStrings.xml")):
                    sst.append("".join(t.text or "" for t in si.iter() if t.tag.endswith("}t")))
            sheets = sorted([n for n in zf.namelist() if re.match(r"^xl/worksheets/sheet\d+\.xml$", n)])
            out = []
            for sname in sheets[:5]:
                root = ET.fromstring(zf.read(sname))
                rows = []
                for row in root.iter():
                    if row.tag.endswith("}row"):
                        vals = []
                        for c in row:
                            if not c.tag.endswith("}c"):
                                continue
                            ctype = c.attrib.get("t", "")
                            v = None
                            for child in c:
                                if child.tag.endswith("}v") and child.text is not None:
                                    v = child.text
                                elif child.tag.endswith("}is"):
                                    v = "".join(t.text or "" for t in child.iter() if t.tag.endswith("}t"))
                            if v is not None:
                                vals.append(sst[int(v)] if (ctype == "s" and v.isdigit() and int(v) < len(sst)) else v)
                            else:
                                vals.append("")
                        if any(vals):
                            rows.append(" | ".join(vals))
                        if len(rows) >= 120:
                            rows.append("... (truncated at 120 rows)")
                            break
                out.append(f"=== {os.path.basename(sname)} ===\n" + "\n".join(rows))
            return "\n\n".join(out) if out else "[Empty workbook]"
        except Exception as e:
            return f"[Failed to parse XLSX: {e}]"
    return "[Unsupported Office format]"


def _walk_tree(pmf: PMFReader, mft_id: int, max_depth: int = 3, depth: int = 0, max_children: int = 250) -> Tuple[List[Dict[str, Any]], int]:
    nodes: List[Dict[str, Any]] = []
    truncated = 0
    for it in pmf.list_dir(mft_id):
        nm = it["name"]
        if nm in SKIP_NAMES or nm.startswith("$"):
            continue
        if len(nodes) >= max_children:
            truncated += 1
            continue
        node: Dict[str, Any] = {
            "id": it["id"],
            "name": nm,
            "is_dir": it["is_dir"],
            "size": it["size"],
            "date": it["date"],
            "pk": "" if it["is_dir"] else get_preview_kind(nm),
        }
        if it["is_dir"] and depth < max_depth and nm.lower() not in SKIP_DIRS:
            sub, tr = _walk_tree(pmf, it["id"], max_depth, depth + 1, max_children)
            node["children"] = sub
            if tr:
                node["truncated"] = tr
        nodes.append(node)
    return nodes, truncated


def _build_html(pmf: PMFReader, focus_path: Optional[str], max_depth: int) -> bytes:
    sections = []
    if focus_path:
        fid = pmf.resolve_path(focus_path)
        if fid is not None:
            nodes, tr = _walk_tree(pmf, fid, max_depth=max_depth)
            sections.append({"id": "focus", "title": focus_path, "badge": f"{len(nodes)} items", "open": True, "nodes": nodes, "truncated": tr})

    users_id = pmf.resolve_path("Users")
    if users_id is not None and not focus_path:
        nodes, tr = _walk_tree(pmf, users_id, max_depth=max_depth)
        sections.append({"id": "users", "title": "/Users", "badge": f"{len(nodes)} entries", "open": True, "nodes": nodes, "truncated": tr})

    root_nodes, root_tr = _walk_tree(pmf, 5, max_depth=0)
    sections.append({"id": "root", "title": "/ (Partition Root)", "badge": f"{len(root_nodes)} items", "open": not sections, "nodes": root_nodes, "truncated": root_tr})

    non_empty = [e for e in pmf.entries if e[2] != 0]
    total_logical = sum(e[1] for e in non_empty)
    top50 = []
    for r in pmf.top_files(50):
        top50.append({**r, "size_str": format_size(r["size"]), "pk": get_preview_kind(r["path"])})

    data_json = json.dumps(
        {
            "meta": {
                "file": os.path.basename(pmf.path),
                "pmf_size": format_size(pmf.file_size),
                "logical_size": format_size(total_logical),
                "disk": pmf.info["disk_model"] or "Unknown",
                "volume": f"{pmf.info['volume_label']} ({pmf.info['filesystem']})",
                "backup_date": pmf.info["backup_time"],
                "active_entries": f"{len(non_empty):,} / {pmf.count:,}",
            },
            "sections": sections,
            "top50": top50,
        },
        ensure_ascii=False,
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<title>pmf-explorer — {os.path.basename(pmf.path)}</title>
<style>
  :root {{
    --bg: #0b1120; --card: #151f32; --card2: #0f172a; --text: #f1f5f9;
    --muted: #94a3b8; --accent: #38bdf8; --accent-bg: rgba(56,189,248,.14);
    --border: #263449; --dir: #fbbf24;
  }}
  * {{ box-sizing: border-box; -webkit-tap-highlight-color: transparent; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }}
  .topbar {{ position: sticky; top: 0; z-index: 30; background: rgba(11,17,32,.92); backdrop-filter: blur(12px); border-bottom: 1px solid var(--border); padding: 12px 14px 10px; }}
  .topbar-inner {{ max-width: 1080px; margin: 0 auto; }}
  .title-row {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 10px; }}
  h1 {{ margin: 0; font-size: 17px; font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .pill {{ font-size: 11px; color: var(--accent); background: var(--accent-bg); padding: 3px 8px; border-radius: 999px; white-space: nowrap; }}
  .search {{ width: 100%; height: 40px; padding: 0 12px; border-radius: 10px; border: 1px solid var(--border); background: var(--card2); color: var(--text); font-size: 15px; outline: none; }}
  .search:focus {{ border-color: var(--accent); }}
  .chips {{ display: flex; gap: 6px; margin-top: 8px; overflow-x: auto; scrollbar-width: none; }}
  .chips::-webkit-scrollbar {{ display: none; }}
  .chip {{ flex: 0 0 auto; height: 30px; padding: 0 11px; border-radius: 999px; border: 1px solid var(--border); background: var(--card); color: var(--muted); font-size: 12px; cursor: pointer; }}
  .chip.active {{ background: var(--accent-bg); border-color: var(--accent); color: var(--accent); font-weight: 600; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; padding: 12px 12px 80px; }}
  details.meta-box, details.sec {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; margin-bottom: 12px; overflow: hidden; }}
  details.meta-box > summary, details.sec > summary {{ padding: 12px 14px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; list-style: none; min-height: 46px; }}
  details.sec > summary {{ font-weight: 600; font-size: 15px; }}
  details > summary::-webkit-details-marker {{ display: none; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px; padding: 0 12px 12px; }}
  .stat {{ background: var(--card2); border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; }}
  .stat .k {{ font-size: 11px; color: var(--muted); }}
  .stat .v {{ font-size: 13px; font-weight: 600; margin-top: 2px; word-break: break-all; }}
  .sec-body {{ padding: 6px 8px 12px; border-top: 1px solid var(--border); background: var(--card2); }}
  ul.tree {{ list-style: none; margin: 0; padding-left: 14px; border-left: 1px solid #1e293b; }}
  ul.tree.root {{ padding-left: 0; border-left: none; }}
  .row {{ display: flex; align-items: center; gap: 8px; padding: 8px; border-radius: 9px; min-height: 44px; cursor: pointer; }}
  .row:hover, .row:active {{ background: rgba(148,163,184,.12); }}
  .ico {{ font-size: 16px; flex: 0 0 20px; text-align: center; }}
  .info {{ flex: 1; min-width: 0; }}
  .nm {{ font-size: 14px; word-break: break-all; display: block; }}
  .row.dir .nm {{ color: var(--dir); font-weight: 600; }}
  .subline {{ font-size: 11px; color: var(--muted); margin-top: 2px; display: flex; gap: 8px; flex-wrap: wrap; }}
  .act-tag {{ flex: 0 0 auto; font-size: 11px; padding: 4px 9px; border-radius: 7px; border: 1px solid var(--border); color: var(--muted); background: var(--card); }}
  .act-tag.prev {{ color: var(--accent); border-color: rgba(56,189,248,.45); background: var(--accent-bg); font-weight: 600; }}
  details.dir-node > summary {{ list-style: none; }}
  .caret {{ font-size: 11px; color: var(--muted); width: 12px; flex: 0 0 12px; transition: transform .12s; }}
  details.dir-node[open] > summary .caret {{ transform: rotate(90deg); }}
  .top-card {{ padding: 10px; border-bottom: 1px solid #1e293b; display: flex; gap: 10px; align-items: center; cursor: pointer; }}
  .top-rank {{ font-size: 12px; color: var(--muted); width: 24px; text-align: center; flex: 0 0 24px; }}
  .top-path {{ font-size: 12px; font-family: ui-monospace, Consolas, monospace; word-break: break-all; }}
  .hidden {{ display: none !important; }}
  .modal {{ position: fixed; inset: 0; z-index: 100; background: rgba(2,6,23,.88); backdrop-filter: blur(6px); display: flex; flex-direction: column; }}
  .modal-hdr {{ display: flex; align-items: center; gap: 8px; padding: 10px 12px; background: var(--card); border-bottom: 1px solid var(--border); padding-top: max(10px, env(safe-area-inset-top)); }}
  .modal-title {{ flex: 1; min-width: 0; font-size: 14px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .mbtn {{ height: 34px; padding: 0 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--card2); color: var(--text); font-size: 13px; text-decoration: none; display: inline-flex; align-items: center; cursor: pointer; }}
  .mbtn.primary {{ background: var(--accent); color: #0b1120; border-color: var(--accent); font-weight: 600; }}
  .modal-body {{ flex: 1; overflow: auto; display: flex; align-items: flex-start; justify-content: center; padding: 12px; }}
  .modal-body img {{ max-width: 100%; height: auto; border-radius: 8px; }}
  .modal-body video {{ max-width: 100%; max-height: 82vh; border-radius: 8px; background: #000; }}
  .modal-body audio {{ width: 100%; max-width: 500px; margin-top: 40px; }}
  .modal-body iframe {{ width: 100%; height: 82vh; border: none; border-radius: 8px; background: #fff; }}
  .text-box {{ width: 100%; max-width: 900px; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; white-space: pre-wrap; word-break: break-word; font-size: 13px; line-height: 1.6; font-family: ui-monospace, Consolas, sans-serif; margin: 0; }}
  .loading {{ color: var(--muted); padding: 40px 16px; text-align: center; }}
</style>
</head>
<body>
<div class="topbar"><div class="topbar-inner">
  <div class="title-row"><h1>pmf-explorer</h1><span class="pill" id="top-pill"></span></div>
  <input class="search" id="q" type="search" placeholder="Filter files by name or path..." />
  <div class="chips">
    <button class="chip" id="chip-prev">Previewable only</button>
    <button class="chip" id="chip-expand">Expand all</button>
    <button class="chip" id="chip-collapse">Collapse all</button>
  </div>
</div></div>
<div class="wrap">
  <details class="meta-box"><summary><span id="meta-sum">Image Metadata</span><span>▾</span></summary><div class="meta-grid" id="meta-grid"></div></details>
  <div id="sections"></div>
  <details class="sec"><summary><span>Top 50 Largest Files</span><span class="pill">50</span></summary><div class="sec-body" id="top50-list"></div></details>
</div>
<div class="modal hidden" id="modal">
  <div class="modal-hdr"><span class="modal-title" id="m-title">Preview</span><a class="mbtn primary" id="m-dl" href="#" download>Download</a><button class="mbtn" id="m-close">Close</button></div>
  <div class="modal-body" id="m-body"></div>
</div>
<script>
const DATA = {data_json};
const fmtSize = b => b >= 1073741824 ? (b/1073741824).toFixed(2)+' GB' : b >= 1048576 ? (b/1048576).toFixed(2)+' MB' : b >= 1024 ? (b/1024).toFixed(1)+' KB' : b+' B';
const esc = s => String(s).replace(/[&<>"]/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}}[c]));
const ICONS = {{ image:'🖼️', pdf:'📕', video:'🎬', audio:'🎵', office:'📊', text:'📝' }};
document.getElementById('top-pill').textContent = DATA.meta.file + ' · ' + DATA.meta.pmf_size;
document.getElementById('meta-sum').textContent = DATA.meta.volume + ' · ' + DATA.meta.backup_date;
document.getElementById('meta-grid').innerHTML = [
  ['Image', DATA.meta.file], ['Image / Logical', DATA.meta.pmf_size + ' / ' + DATA.meta.logical_size],
  ['Source Disk', DATA.meta.disk], ['Volume', DATA.meta.volume],
  ['Backup Time', DATA.meta.backup_date], ['Active Entries', DATA.meta.active_entries],
].map(([k,v]) => `<div class="stat"><div class="k">${{esc(k)}}</div><div class="v">${{esc(v)}}</div></div>`).join('');

function renderTree(nodes, isRoot=false, depth=0) {{
  if (!nodes || !nodes.length) return '';
  let h = `<ul class="tree${{isRoot?' root':''}}">`;
  for (const n of nodes) {{
    const nm = esc(n.name);
    if (n.is_dir) {{
      const hasKids = n.children && n.children.length > 0;
      const openAttr = (depth < 1 && hasKids) ? ' open' : '';
      h += hasKids
        ? `<li class="node is-dir" data-name="${{nm.toLowerCase()}}"><details class="dir-node"${{openAttr}}><summary class="row dir"><span class="caret">▸</span><span class="ico">📁</span><div class="info"><span class="nm">${{nm}}</span><span class="subline"><span>${{n.children.length}} items</span><span>${{n.date}}</span></span></div></summary>${{renderTree(n.children, false, depth+1)}}</details></li>`
        : `<li class="node is-dir" data-name="${{nm.toLowerCase()}}"><div class="row dir"><span class="caret"></span><span class="ico">📁</span><div class="info"><span class="nm">${{nm}}</span><span class="subline"><span>${{n.date}}</span><span>#${{n.id}}</span></span></div></div></li>`;
    }} else {{
      const ico = ICONS[n.pk] || '📄';
      h += `<li class="node is-file" data-name="${{nm.toLowerCase()}}" data-pk="${{n.pk}}"><div class="row file" onclick="openFile(${{n.id}}, '${{esc(n.name).replace(/'/g, "\\\\'")}}', '${{n.pk}}', ${{n.size}})"><span class="caret"></span><span class="ico">${{ico}}</span><div class="info"><span class="nm">${{nm}}</span><span class="subline"><span>${{fmtSize(n.size)}}</span><span>${{n.date}}</span><span>#${{n.id}}</span></span></div><span class="act-tag ${{n.pk?'prev':''}}">${{n.pk?'Preview':'Download'}}</span></div></li>`;
    }}
  }}
  return h + '</ul>';
}}
document.getElementById('sections').innerHTML = DATA.sections.map(s => `<details class="sec"${{s.open?' open':''}}><summary><span>${{esc(s.title)}}</span><span class="pill">${{esc(s.badge)}}</span></summary><div class="sec-body">${{renderTree(s.nodes, true, 0)}}</div></details>`).join('');
document.getElementById('top50-list').innerHTML = DATA.top50.map((r, i) => {{
  const base = r.path.split('/').pop();
  return `<div class="top-card" data-name="${{esc(r.path).toLowerCase()}}" onclick="openFile(${{r.id}}, '${{esc(base).replace(/'/g, "\\\\'")}}', '${{r.pk}}', ${{r.size}})"><div class="top-rank">${{i+1}}</div><div class="info"><div class="top-path">${{esc(r.path)}}</div><div class="subline"><span>${{esc(r.size_str)}}</span><span>${{r.date}}</span><span>#${{r.id}}</span></div></div><span class="act-tag ${{r.pk?'prev':''}}">${{r.pk?'Preview':'Download'}}</span></div>`;
}}).join('');

let onlyPrev = false;
function applyFilter() {{
  const q = document.getElementById('q').value.trim().toLowerCase();
  document.querySelectorAll('li.node.is-file').forEach(li => li.classList.toggle('hidden', !((!q || li.dataset.name.includes(q)) && (!onlyPrev || !!li.dataset.pk))));
  for (const d of Array.from(document.querySelectorAll('li.node.is-dir')).reverse()) {{
    if (!q && !onlyPrev) {{ d.classList.remove('hidden'); continue; }}
    const selfHit = !onlyPrev && q && d.dataset.name.includes(q);
    const hasVis = Array.from(d.querySelectorAll(':scope > details > ul > li.node')).some(c => !c.classList.contains('hidden'));
    d.classList.toggle('hidden', !(selfHit || hasVis));
    if (hasVis) {{ const det = d.querySelector(':scope > details'); if (det) det.open = true; }}
  }}
  document.querySelectorAll('.top-card').forEach(c => c.classList.toggle('hidden', q && !c.dataset.name.includes(q)));
  if (q || onlyPrev) document.querySelectorAll('details.sec').forEach(d => d.open = true);
}}
document.getElementById('q').addEventListener('input', applyFilter);
document.getElementById('chip-prev').onclick = function() {{ onlyPrev = !onlyPrev; this.classList.toggle('active', onlyPrev); applyFilter(); }};
document.getElementById('chip-expand').onclick = () => document.querySelectorAll('details.sec, details.dir-node').forEach(d => d.open = true);
document.getElementById('chip-collapse').onclick = () => document.querySelectorAll('details.sec, details.dir-node').forEach(d => d.open = false);

const modal = document.getElementById('modal'), mTitle = document.getElementById('m-title'), mBody = document.getElementById('m-body'), mDl = document.getElementById('m-dl');
const closeModal = () => {{ modal.classList.add('hidden'); mBody.innerHTML = ''; }};
document.getElementById('m-close').onclick = closeModal;
modal.addEventListener('click', e => {{ if (e.target === modal || e.target === mBody) closeModal(); }});
document.addEventListener('keydown', e => {{ if (e.key === 'Escape') closeModal(); }});

async function openFile(id, name, pk, size) {{
  const dlUrl = `/api/download/${{id}}`, rawUrl = `/api/file/${{id}}`;
  if (!pk) {{ window.location.href = dlUrl; return; }}
  mTitle.textContent = name + ' (' + fmtSize(size) + ')';
  mDl.href = dlUrl;
  mBody.innerHTML = '<div class="loading">Decompressing from .pmf image...</div>';
  modal.classList.remove('hidden');
  if (pk === 'image') {{
    const img = new Image(); img.src = rawUrl; img.alt = name;
    img.onload = () => {{ mBody.innerHTML = ''; mBody.appendChild(img); }};
    img.onerror = () => {{ mBody.innerHTML = '<div class="loading">Image failed to load. Try Download.</div>'; }};
  }} else if (pk === 'video') {{
    mBody.innerHTML = `<video controls playsinline autoplay src="${{rawUrl}}"></video>`;
  }} else if (pk === 'audio') {{
    mBody.innerHTML = `<audio controls autoplay src="${{rawUrl}}"></audio>`;
  }} else if (pk === 'pdf') {{
    mBody.innerHTML = `<iframe src="${{rawUrl}}"></iframe>`;
  }} else {{
    try {{
      const d = await (await fetch(`/api/preview/${{id}}`)).json();
      const pre = document.createElement('pre'); pre.className = 'text-box'; pre.textContent = d.error || d.text;
      mBody.innerHTML = ''; mBody.appendChild(pre);
    }} catch (err) {{ mBody.innerHTML = `<div class="loading">Error: ${{esc(err)}}</div>`; }}
  }}
}}
</script>
</body>
</html>""".encode("utf-8")


def serve_pmf(pmf_path: str, host: str = "127.0.0.1", port: int = 8765, focus_path: Optional[str] = None, max_depth: int = 3) -> None:
    pmf = PMFReader(pmf_path)
    lock = threading.Lock()
    html_bytes = _build_html(pmf, focus_path=focus_path, max_depth=max_depth)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send(self, code: int, ctype: str, data: bytes, headers: Optional[Dict[str, str]] = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(200, "text/html; charset=utf-8", html_bytes)
                return
            m = re.match(r"^/api/(file|download|preview)/(\d+)$", path)
            if not m:
                self._send(404, "text/plain; charset=utf-8", b"Not Found")
                return
            action, mid = m.group(1), int(m.group(2))
            with lock:
                meta = pmf.read_meta(mid)
                if not meta:
                    self._send(404, "application/json; charset=utf-8", b'{"error":"File not found"}')
                    return
                if meta["is_cloud_placeholder"]:
                    self._send(400, "application/json; charset=utf-8", b'{"error":"Cloud-only OneDrive placeholder (no local data in image)"}')
                    return
                max_cap = 200 * 1024 * 1024 if action == "download" else (2 * 1024 * 1024 if action == "preview" and get_preview_kind(meta["name"]) == "text" else 80 * 1024 * 1024)
                if meta["size"] > max_cap and action != "preview":
                    self._send(413, "text/plain; charset=utf-8", f"File too large ({format_size(meta['size'])}) for inline transfer".encode("utf-8"))
                    return
                raw = pmf.read_data(mid, max_bytes=max_cap)

            name = meta["name"]
            if action == "preview":
                pk = get_preview_kind(name)
                txt = parse_office_preview(name, raw) if pk == "office" else decode_text(raw[: 512 * 1024])
                if pk != "office" and meta["size"] > 512 * 1024:
                    txt += f"\n\n... [Truncated to 512 KB of {format_size(meta['size'])}]"
                self._send(200, "application/json; charset=utf-8", json.dumps({"name": name, "text": txt}, ensure_ascii=False).encode("utf-8"))
                return

            ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
            disp = "attachment" if action == "download" else "inline"
            self._send(200, ctype, raw, {"Content-Disposition": f"{disp}; filename*=UTF-8''{quote(name)}"})

    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"Serving {pmf_path} on http://{host}:{port}/ (Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        pmf.close()
