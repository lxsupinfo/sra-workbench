import re
from html import escape
from urllib.parse import urlsplit
from .automation import ACTIVE, LABELS

SHIELD = '<svg width="27" height="30" viewBox="0 0 24 26" aria-hidden="true"><path d="M12 2 22 6v8c0 4-4.6 7.5-10 10C6.6 21.5 2 18 2 14V6l10-4Z" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>'


def esc(value):
    return escape(str(value), quote=True)


def link(text, target, css=""):
    return f'<a class="{esc(css)}" href="{esc(target)}">{esc(text)}</a>'


def hidden(name, value):
    return f'<input type="hidden" name="{esc(name)}" value="{esc(value)}">'


def label(text, name, *, hint="", kind="text", required=True):
    attr = "required" if required else ""
    note = f"<small>{esc(hint)}</small>" if hint else ""
    return f'<label class="field"><span>{esc(text)}</span><input name="{name}" type="{kind}" {attr}>{note}</label>'


def button(text, style="primary"):
    return f'<button type="submit" class="button {style}">{esc(text)}</button>'


def layout(title, body, *, csrf="", refresh=False, message="", error=False):
    meta = '<meta http-equiv="refresh" content="4">' if refresh else ""
    status = f'<div class="notice {"error" if error else ""}" role="{"alert" if error else "status"}">{esc(message)}</div>' if message else ""
    logout = (f'<form method="post" action="/logout">{hidden("csrf",csrf)}{button("Lock workspace","outline")}</form>') if csrf else ""
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">{meta}
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} · SRA Workbench</title><link rel="stylesheet" href="/static/app.css"></head>
<body><div class="shell simple"><aside class="sidebar"><a class="brand" href="/">{SHIELD}<span>SRA Workbench</span></a>
<div class="sidebar-footer">NIST 800-53 Rev. 5</div></aside>
<main><div class="topline">{link("Projects", "/")}{logout}</div>{status}{body}</main></div></body></html>'''


def login(csrf, error=False):
    form = ('<section class="panel intake"><h2>Unlock workbench</h2><form method="post" action="/login" class="fields">'
            + hidden("csrf", csrf) + label("Local access code", "access_code", kind="password") + button("Unlock") + "</form></section>")
    return layout("Unlock", "<h1>Local SRA Workbench</h1>" + form, message="Access code not recognised." if error else "", error=error)


def overview(cases, csrf, pipeline, nonce, message="", error=False):
    out = ['<h1>Projects</h1><p class="subline">Assess project evidence, generate the SRA, and follow its status.</p>',
           '<section class="panel"><h2>Assessments</h2>']
    if cases:
        out += ['<div class="table-wrap"><table><thead><tr><th>Project</th><th>Status</th><th>Report</th></tr></thead><tbody>']
        for case in cases:
            job = case.get("job", {})
            if not job:
                continue
            target = f"/case/{case['id']}"
            report = link("View report", target + "/report") if job.get("report") else "—"
            out.append(f'<tr><td>{link(case["title"],target)}</td><td>{esc(LABELS[job["stage"]])}</td><td>{report}</td></tr>')
        out.append("</tbody></table></div>")
    else:
        out.append("<p>No assessments yet.</p>")
    out.append('</section><section class="panel intake"><h2>Start an SRA</h2>')
    if not pipeline.enabled:
        out.append('<p class="muted">Private connectors are not configured. You can save a project for later.</p>')
    out += ['<form class="fields" method="post" action="/new">' + hidden("csrf", csrf) + hidden("nonce", nonce),
            label("Project name", "name"),
            label("Confluence project page", "root", hint="Canonical page link or numeric page ID."),
            '<label class="field"><span>Assessment type</span><select name="type">'
            '<option value="new">New project</option><option value="change">Architecture change</option></select></label>',
            label("Prior architecture page", "prior", hint="Required for an architecture change.", required=False),
            button("Start assessment" if pipeline.enabled else "Save project"), "</form></section>"]
    return layout("Projects", "".join(out), csrf=csrf, message=message, error=error,
                  refresh=any(case.get("job", {}).get("stage") in ACTIVE for case in cases))


def project(case, csrf, pipeline, message="", error=False):
    job = case["job"]
    status = job["stage"]
    out = [f'<h1>{esc(case["title"])}</h1><p class="subline">{esc(case["id"])} · {esc(LABELS[status])}</p>',
           '<section class="panel"><h2>Assessment run</h2>']
    if job["source_count"]:
        out.append(f'<p>{job["source_count"]} source pages · {job["gap_count"]} candidate gaps · '
                   f'{job["unknown_count"]} controls awaiting evidence</p>')
    recorded = job.get("checkpoints", {})
    if recorded.get("reused"):
        out.append(f'<p>{esc(recorded["reused"])} completed checkpoints reused during this run.</p>')
    if job["error"]:
        out.append(f'<p class="notice error">{esc(job["error"])}</p>')
    integrity = job.get("report_integrity", {})
    if job["report"] and integrity.get("state") == "passed":
        out.append("<p>Report completeness check passed.</p>")
    elif integrity.get("state") == "failed":
        out.append('<ul class="clean-list">')
        out.extend(f'<li>{esc(issue)}</li>' for issue in integrity["issues"])
        out.append("</ul>")
    style = job.get("report_style")
    if style and style.get("state") != "not-configured":
        description = {"clean": "Checked. No configured wording rules were triggered.",
                       "flagged": f'{style.get("alert_count", 0)} wording alerts to review.',
                       "unavailable": "The configured checker did not complete."}
        out.append(f'<p>Vale wording check · {esc(description.get(style.get("state"), "Pending"))}</p>')
    if job["report"]:
        label_text = "View held draft" if integrity.get("state") == "failed" else "View report"
        out.append(link(label_text, f'/case/{case["id"]}/report', "button primary"))
    if job.get("evidence_report"):
        out.append(link("View evidence appendix", f'/case/{case["id"]}/evidence', "button outline"))
    if job["url"] and urlsplit(job["url"]).scheme == "https":
        out.append(link("Open report in Confluence", job["url"], "button outline"))
    if status in {"new", "failed", "uncertain", "review-needed", "ready"} and pipeline.enabled:
        text = {"new": "Run SRA", "failed": "Run again", "review-needed": "Resume assessment",
                "uncertain": "Check for the existing Confluence page", "ready": "Refresh with latest evidence"}[status]
        out += [f'<form class="fields" method="post" action="/case/{case["id"]}/run">',
                hidden("csrf",csrf), button(text), "</form>"]
    if job.get("tools"):
        out.append('<h3>Assessment tools</h3><div class="table-wrap"><table><thead><tr><th>Tool</th><th>Result</th><th>Records</th></tr></thead><tbody>')
        for tool in job["tools"]:
            timing = f' · {tool["elapsed_ms"]} ms' if type(tool.get("elapsed_ms")) is int else ""
            attempt = f' · Attempt {tool["attempt"]}' if tool.get("attempt", 0) > 1 else ""
            out.append(f'<tr><td>{esc(tool["name"])}</td><td>{esc(tool["state"])}{timing}{attempt}<br>'
                       f'<small>{esc(tool["detail"])}</small></td><td>{tool["count"]}</td></tr>')
        out.append('</tbody></table></div>')
    if job["events"]:
        out.append('<h3>Activity</h3><ol class="clean-list">')
        for item in reversed(job["events"]):
            out.append(f'<li>{esc(item["text"])} <small>{esc(item["at"])}</small></li>')
        out.append("</ol>")
    out.append("</section>")
    return layout(case["title"], "".join(out), csrf=csrf, refresh=status in ACTIVE, message=message, error=error)


def report(case, csrf, *, evidence=False):
    target = f'/case/{case["id"]}'
    out = [link("Back to assessment", target, "button outline")]
    if case["job"].get("evidence_report"):
        out.append(link("View report" if evidence else "View evidence appendix", target + ("/report" if evidence else "/evidence"), "button outline"))
    out.append('<section class="panel report">')
    rows = []
    def flush():
        if not rows:
            return
        headers = "".join(f'<th scope="col">{inline(cell)}</th>' for cell in rows[0])
        out.append(f'<div class="table-wrap"><table><thead><tr>{headers}</tr></thead><tbody>')
        for cells in rows[1:]:
            if all(text.replace("-", "").replace(":", "").strip() == "" for text in cells):
                continue
            out.append("<tr>" + "".join(f"<td>{inline(cell)}</td>" for cell in cells) + "</tr>")
        out.append("</tbody></table></div>")
        rows.clear()
    for line in case["job"]["evidence_report" if evidence else "report"].splitlines():
        if line.startswith("|"):
            # Cells are generated by the workbench. Escaped separators are preserved.
            rows.append([v.strip() for v in re.split(r"(?<!\\)\|", line.strip("|"))])
            continue
        flush()
        if line.startswith("# "):
            out.append(f"<h1>{esc(unescape_md(line[2:]))}</h1>")
        elif line.startswith("## "):
            out.append(f"<h2>{esc(unescape_md(line[3:]))}</h2>")
        elif line.startswith("### "):
            out.append(f"<h3>{esc(unescape_md(line[4:]))}</h3>")
        elif line.startswith("#### "):
            out.append(f"<h4>{esc(unescape_md(line[5:]))}</h4>")
        elif line:
            out.append(f"<p>{inline(line)}</p>")
    flush()
    return layout("Assessment report", "".join(out) + "</section>", csrf=csrf)


def inline(value):
    tokens = re.split(r"(\[[^\[\]\r\n]+\]\(https://[A-Za-z0-9.:-]+/[A-Za-z0-9_./?=\-%]+\))", value)
    out = []
    for item in tokens:
        link_parts = re.fullmatch(r"\[([^\[\]]+)\]\((https://[A-Za-z0-9.:-]+/[A-Za-z0-9_./?=\-%]+)\)", item)
        out.append(link(unescape_md(link_parts[1]), link_parts[2]) if link_parts else esc(unescape_md(item)))
    return "".join(out)


def unescape_md(value):
    from html import unescape
    return unescape(re.sub(r"\\([^A-Za-z0-9 ])", r"\1", value.replace("**", "")))
