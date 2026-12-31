"""Explain the nine examples and write one page that needs no network."""
import html
import json
from datetime import datetime, timezone
from pathlib import Path

from . import openssl
from .cert import PURPOSE
from .names import Suffixes
from .path import Options, explain_files

HERE = Path(__file__).parent
FOLDERS = [HERE / "examples", HERE.parent.parent / "examples"]
FIELD = {"subjectAltName": "names", "nameConstraints": "names", "subject": "names", "validity": "valid", "issuer": "issuer",
         "signature": "issuer", "basicConstraints": "role", "keyUsage": "role", "extKeyUsage": "role", "crl": "serial",
         "serialNumber": "serial"}


def date(when):
    return f"{when.day} {when:%b %Y}"


def role(c):
    basic = c.get("basicConstraints") or {}
    if basic.get("ca"):
        limit = basic["limit"]
        return "issue certificates" + (f", with {limit} more issuers below" if limit is not None else "")
    return ", ".join({"serverAuth": "be a server", "clientAuth": "be a client"}.get(PURPOSE.get(p), "other") for p in c.get("extKeyUsage") or []) or "not stated"


def card(c, i, last, answer):
    listed = [str(v) for f, v in c.names if f in ("dns", "ip")] if not c.is_ca else []
    bad = {}
    for n, f in enumerate(answer.reasons):
        if f.cert == i and f.field in FIELD:
            bad.setdefault(FIELD[f.field], n)
    limits = c.get("nameConstraints") or {}
    only = [str(r[1]) for r in limits.get("permitted") or []]
    return {"name": str(c.subject), "kind": "trusted root" if last and answer.complete else "issuer" if i else "website",
            "rows": [["names", "Names" if not c.is_ca else "Issues only for" if only else "Name",
                      ", ".join(listed) or ", ".join(only) or ("none listed" if not c.is_ca else str(c.subject))],
                     ["issuer", "Issued by", "itself" if c.self_issued else str(c.issuer)],
                     ["valid", "Valid", f"{date(c.start)} to {date(c.end)}"], ["role", "May", role(c)],
                     ["serial", "Number", f"{c.serial:x}"[:20]]], "bad": bad}


def view(folder, about):
    def text(name):
        path = folder / about["folder"] / name
        return path.read_text() if path.is_file() else None
    server, chain, roots, crl = (text(n) for n in ("server.pem", "chain.pem", "roots.pem", "list.pem"))
    # the test cases that name no moment last from 1970 to 2969
    now = datetime.fromisoformat(about["at"]) if about["at"] else datetime(2026, 1, 1, tzinfo=timezone.utc)
    options = Options(now=now, names=[("dns", about["site"])], suffixes=Suffixes())
    answer = explain_files(server, [chain] if chain else [], [roots], options, [crl] if crl else [])
    theirs = openssl.ask(server, [chain] if chain else [], [roots], options, [crl] if crl else [], strict=True)
    cards = [card(c, i, i == len(answer.path) - 1, answer) for i, c in enumerate(answer.path)]
    if not answer.complete:
        cards.append({"name": str(answer.path[-1].issuer), "kind": "missing", "rows": [], "bad": {}})
    return answer, theirs, {
        "title": about["title"], "site": about["site"], "at": date(now), "cards": cards, "accepted": answer.accepted,
        "reasons": [{**f.to_dict(), "cert": f.cert} for f in answer.reasons],
        "openssl": theirs and {"version": theirs["version"], "says": "OK" if theirs["accepted"] else theirs["message"]}}


def run(out):
    folder = next(f for f in FOLDERS if (f / "examples.json").is_file())
    views, refused = [], 0
    for about in json.loads((folder / "examples.json").read_text()):
        answer, theirs, seen = view(folder, about)
        views.append(seen)
        refused += not answer.accepted
        first = answer.reasons[0] if answer.reasons else None
        print(f"{'refused ' if first else 'accepted'}  {about['site']:22} {first.info.title if first else 'no broken rule was found'}")
        if first:
            print(f"{'':10}{first.detail}")
    data = json.dumps(views).replace("<", "\\u003c")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(PAGE.replace("__TITLE__", html.escape("Why was this website turned down?")).replace("__DATA__", data), encoding="utf-8")
    print(f"\n{refused} of {len(views)} refused, each with the rule and a fix\nwrote {out}")
    return 0


PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<style>
:root{--ink:#10312b;--soft:#48655e;--paper:#dcebe4;--card:#f6fbf8;--line:#a9c7bb;--red:#b3202c;--pink:#fbe3e3;--ok:#1d6b45}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:var(--paper);font:16px/1.5 "Avenir Next","Segoe UI",Ubuntu,Roboto,sans-serif}
main{max-width:1120px;margin:auto;padding:36px 24px 56px}
h1{font-size:clamp(28px,4.4vw,44px);line-height:1.1;margin:0 0 10px;font-weight:700;letter-spacing:-.02em}
.lead{margin:0 0 26px;max-width:60ch;color:var(--soft)}
nav{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:30px}
nav button{font:inherit;font-size:15px;color:var(--ink);background:none;border:1.5px solid var(--line);border-radius:99px;padding:6px 14px;cursor:pointer}
nav button:hover{border-color:var(--ink)}
nav button[aria-pressed=true]{background:var(--ink);border-color:var(--ink);color:#fff}
button:focus-visible,a:focus-visible{outline:3px solid #e0a100;outline-offset:2px}
.ask{font-size:18px;margin:0 0 14px}
.chain{display:flex;align-items:stretch;gap:0;margin-bottom:26px}
.card{position:relative;flex:1 1 0;min-width:0;background:var(--card);border:1.5px solid var(--line);border-radius:14px;padding:16px 18px 14px;overflow:hidden}
.card svg.wave{position:absolute;inset:0;width:100%;height:100%;opacity:.5;pointer-events:none}
.card>*:not(.wave){position:relative}
.kind{font-size:13px;color:var(--soft);margin:0}
.name{font-size:19px;font-weight:700;margin:0 0 10px;overflow-wrap:anywhere;line-height:1.25}
dl{margin:0}
dl div{padding:5px 8px;margin:0 -8px;border-radius:6px}
dt{font-size:12.5px;color:var(--soft)}
dd{margin:0;font-size:15px;overflow-wrap:anywhere}
.bad{background:var(--pink);box-shadow:inset 0 0 0 1.5px var(--red)}
.bad dt,.bad dd{color:var(--red)}.bad dd{font-weight:650}
.link{flex:0 0 46px;display:grid;place-items:center;color:var(--soft);font-size:12.5px;text-align:center;line-height:1.2}
.link b{display:block;font-size:24px;font-weight:400}
.missing{border-style:dashed;border-color:var(--red);background:none;display:grid;align-content:center;text-align:center}
.missing .kind,.missing .name{color:var(--red)}
.out{display:grid;grid-template-columns:auto 1fr;gap:26px;align-items:start;border-top:2px solid var(--ink);padding-top:24px}
.stamp{border:4px double var(--red);color:var(--red);border-radius:8px;font-weight:800;font-size:24px;padding:8px 16px;transform:rotate(-7deg);margin:10px 4px}
.stamp.ok{border-color:var(--ok);color:var(--ok)}
h2{font-size:24px;line-height:1.2;margin:0 0 8px}
.out p{margin:0 0 10px;max-width:68ch}
a{color:#0b5a86}
.more{margin:14px 0 0;padding:0;list-style:none}
.more li{padding:9px 0;border-top:1px solid var(--line);max-width:68ch}
.theirs{margin-top:16px;background:#0f2a25;color:#d9efe6;border-radius:10px;padding:12px 16px;font-size:15px}
.theirs code{display:block;font:14.5px/1.5 ui-monospace,Menlo,Consolas,monospace;color:#fff;overflow-wrap:anywhere}
footer{margin-top:36px;font-size:14px;color:var(--soft);max-width:75ch}
@media(max-width:800px){main{padding:24px 16px 40px}.chain{flex-direction:column}.card{flex:none}.missing{min-height:120px}.link{flex-basis:44px}.link b{transform:rotate(90deg)}.out{grid-template-columns:1fr;gap:12px}.stamp{justify-self:start}}
</style></head><body><main>
<h1>__TITLE__</h1>
<p class="lead">A website shows your browser an ID card, called a certificate. Another card vouches for it, up to one that your browser already trusts. Pick a case to see what went wrong.</p>
<nav id="tabs" aria-label="Cases"></nav>
<section id="case" aria-live="polite"></section>
<footer>The cards come from x509-limbo, a public set of test certificates, and most were made up for testing. cryptography.io is a real site. This page explains a refusal. It does not replace the check that your browser makes.</footer>
</main>
<script>
const DATA=__DATA__;
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function wave(n){let p='';for(let i=0;i<9;i++){let d='';for(let x=0;x<=400;x+=10)d+=(x?'L':'M')+x+' '+(30+i*34+Math.sin(x/(26+n*5)+i*.7)*14).toFixed(1);p+='<path d="'+d+'"/>'}
return '<svg class="wave" viewBox="0 0 400 330" preserveAspectRatio="none" aria-hidden="true" fill="none" stroke="#cfe3da" stroke-width="1">'+p+'</svg>'}
function card(c,n){if(c.kind==='missing')return '<article class="card missing"><p class="kind">nobody sent this card</p><p class="name">'+esc(c.name)+'</p></article>';
return '<article class="card">'+wave(n)+'<p class="kind">'+c.kind+'</p><p class="name">'+esc(c.name)+'</p><dl>'+c.rows.map(r=>'<div class="'+(r[0] in c.bad?'bad':'')+'"><dt>'+r[1]+'</dt><dd>'+esc(r[2])+'</dd></div>').join('')+'</dl></article>'}
function show(k){const v=DATA[k];document.querySelectorAll('#tabs button').forEach((b,i)=>b.setAttribute('aria-pressed',i===k));
const f=v.reasons[0],rest=v.reasons.slice(1);
let h='<p class="ask">You visit <b>'+esc(v.site)+'</b> on '+v.at+'.</p><div class="chain">'+v.cards.map((c,i)=>(i?'<div class="link"><span><b aria-hidden="true">&#8592;</b>vouches</span></div>':'')+card(c,i)).join('')+'</div><div class="out">';
h+=f?'<div class="stamp">REFUSED</div><div><h2>'+esc(f.title)+'</h2><p>'+esc(f.detail)+'</p><p><b>What to do:</b> '+esc(f.fix)+'</p><p><a href="'+f.link+'">The rule: '+esc(f.source)+'</a></p>':'<div class="stamp ok">ACCEPTED</div><div><h2>Every rule checked here is kept</h2><p>The site sent its own card and the one in the middle. The last one is on the trusted list.</p>';
if(rest.length)h+='<ul class="more">'+rest.map(r=>'<li><b>Also: '+esc(r.title)+'</b><br>'+esc(r.detail)+(r.kind==='form'?' Many programs let this pass.':'')+'</li>').join('')+'</ul>';
if(v.openssl)h+='<div class="theirs">'+esc(v.openssl.version)+', a common checking tool, only says:<code>'+esc(v.openssl.says)+'</code></div>';
document.getElementById('case').innerHTML=h+'</div></div>'}
DATA.forEach((v,i)=>{const b=document.createElement('button');b.type='button';b.textContent=v.title;b.onclick=()=>show(i);document.getElementById('tabs').append(b)});
show(Math.max(0,Math.min(DATA.length-1,parseInt(location.hash.slice(1))||0)));
</script></body></html>
"""
