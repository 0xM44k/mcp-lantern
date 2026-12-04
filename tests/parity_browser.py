"""Optional: checks the report's browser flow logic against Python for every on/off combination.
Needs playwright (pip install playwright && playwright install chromium). Run from the repo root."""
import sys, os, json, itertools, random, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))
from mcp_lantern.htmlreport import to_html
from mcp_lantern.parse import load_file
from mcp_lantern.analyze import analyze
from mcp_lantern.flows import compute_flows, smallest_fix
from playwright.sync_api import sync_playwright
EX = os.path.join(ROOT, "examples", "risky.mcp.json")
r=analyze(load_file(EX))
REPORT = os.path.join(tempfile.mkdtemp(), "report.html")
open(REPORT, "w", encoding="utf-8").write(to_html(r))
ids=[s["id"] for s in r["servers"]]; fi=[{"id":s["id"],"caps":s["caps"]} for s in r["servers"]]
bad=0
with sync_playwright() as p:
    b=p.chromium.launch();pg=b.new_page();pg.goto("file://" + REPORT)
    for mask in itertools.product([0,1],repeat=len(ids)):
        en=[i for i,m in zip(ids,mask) if m]
        py=[(f["rule"],f["roles"]) for f in compute_flows(fi,set(en))]
        js=pg.evaluate("en=>{const e={};en.forEach(i=>e[i]=true);return window.__lantern.flowsFor(e).map(f=>[f.rule,f.roles])}",en)
        if py!=[(a,b2) for a,b2 in js]: bad+=1
    # The "smallest change" logic, on random server sets, against Python.
    rnd=random.Random(7); caps=["untrusted_input","private_data","egress","exec","write"]; sets=300
    for _ in range(sets):
        srv=[{"id":"s%02d"%i,"caps":rnd.sample(caps,rnd.randint(0,3))} for i in range(rnd.randint(1,24))]
        js=pg.evaluate("""s=>{const L=window.__lantern;L.data.servers.splice(0,L.data.servers.length,...s);
            Object.keys(L.enabled).forEach(k=>delete L.enabled[k]);s.forEach(x=>L.enabled[x.id]=true);return L.smallest().ids}""",srv)
        if js!=smallest_fix(srv,("high",))[0]: bad+=1
# Per-client reports: flows and the smallest change stay inside one client.
with sync_playwright() as p:
    b=p.chromium.launch();pg=b.new_page()
    rows=load_file(EX); half=len(rows)//2
    for i,s in enumerate(rows): s.source=os.path.join("/x",".cursor","mcp.json") if i<half else "/x/claude_desktop_config.json"
    split=analyze(rows,per_client=True)
    path=os.path.join(tempfile.mkdtemp(),"split.html")
    open(path,"w",encoding="utf-8").write(to_html(split));pg.goto("file://"+path)
    ids=[s["id"] for s in split["servers"]]
    for mask in itertools.product([0,1],repeat=len(ids)):
        en={i for i,m in zip(ids,mask) if m}
        py=[]
        for c in split["clients"]:
            fi=[{"id":s["id"],"caps":s["caps"]} for s in split["servers"] if s["client"]==c["name"]]
            py+=[[f["rule"],f["roles"],c["name"]] for f in compute_flows(fi,en & {x["id"] for x in fi})]
        order={"high":0,"medium":1};sev={r["id"]:r["severity"] for r in split["rules"]}
        py.sort(key=lambda f:order[sev[f[0]]])
        js=pg.evaluate("en=>{const e={};en.forEach(i=>e[i]=true);return window.__lantern.flowsFor(e).map(f=>[f.rule,f.roles,f.client])}",sorted(en))
        if py!=js: bad+=1
    if pg.evaluate("()=>window.__lantern.smallest().ids")!=split["smallest_fix_high"]["remove"]: bad+=1
    split_states=2**len(ids)
print("states checked:",2**len(ids),"per-client states:",split_states,"fix sets checked:",sets,"mismatches:",bad)
sys.exit(1 if bad else 0)
