"""AgentGuard dashboard: Smart / static-only / static + dynamic scans, batch scanning, history and reports.

Standard library only. Scans run as durable subprocess jobs (see :mod:`agentguard.jobs`).
Written to parse on Python 3.11 as well as 3.12+ (no nested same-quote f-strings).
"""
from __future__ import annotations

import csv
import html
import io
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import samples as sample_library
from . import scanners
from .jobs import ID_PATTERN, REPO_ROOT, JobStore, validate_public_git_url
from .report_html import render_report

_LOGGER = logging.getLogger(__name__)
MAX_BODY = 64 * 1024

_STYLE = """
:root{--ink:#182328;--muted:#69777a;--paper:#f4f1eb;--panel:#fffefa;--line:#ded8ce;--teal:#126b68;--red:#b52d42;--orange:#c86635;--gold:#b3831f;--green:#287b5f}
*{box-sizing:border-box}body{margin:0;color:var(--ink);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif;background:radial-gradient(circle at 85% 0,#dbe9e4 0,transparent 35%),var(--paper)}
.shell{max-width:1240px;margin:auto;padding:30px 24px 70px}.mast{display:flex;justify-content:space-between;gap:20px;align-items:end;border-bottom:1px solid var(--line);padding-bottom:20px}.eyebrow{color:var(--teal);font-weight:800;letter-spacing:.12em;text-transform:uppercase;font-size:11px}.mast h1{font:800 clamp(30px,5vw,54px)/.95 Georgia,serif;margin:8px 0 0;letter-spacing:-.03em}.muted{color:var(--muted)}.trust{font-size:12px;color:var(--teal);border:1px solid #a9ccc4;background:#eaf5f1;border-radius:999px;padding:7px 11px;white-space:nowrap}
nav{display:flex;gap:6px;margin:16px 0 0}nav a{padding:7px 14px;border-radius:8px;color:var(--ink);text-decoration:none;font-weight:700;font-size:14px;border:1px solid transparent}nav a.active{background:var(--teal);color:#fff}nav a:hover:not(.active){border-color:var(--line);background:var(--panel)}
input[type=text],textarea,select{min-width:0;border:1px solid var(--line);background:#fff;padding:11px;font:inherit;outline:0;border-radius:8px}textarea{width:100%;font:13px ui-monospace,Consolas,monospace}
button,a.btn{border:0;border-radius:8px;background:var(--teal);color:white;font-weight:800;padding:10px 18px;cursor:pointer;text-decoration:none;display:inline-block;font-size:14px}button:hover,a.btn:hover{background:#0d504e}button:disabled{opacity:.5;cursor:default}button.ghost,a.ghost{background:#fff;color:var(--teal);border:1px solid var(--teal)}button.danger{background:var(--red)}
.overview{display:grid;grid-template-columns:2fr repeat(5,1fr);gap:12px;margin-top:22px}.hero,.stat,.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px}.hero{padding:22px;border-left:8px solid var(--accent,#728186)}.hero h2{font:800 28px/1.05 Georgia,serif;margin:7px 0}.hero p{margin:5px 0}.stat{padding:17px}.stat .value{display:block;font:800 30px Georgia,serif;margin-top:6px}.label{font-size:11px;font-weight:800;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.panel{padding:21px}.panel h3{margin:0 0 15px;font:800 21px Georgia,serif}
.critical{--accent:var(--red)}.high{--accent:var(--orange)}.medium{--accent:var(--gold)}.low{--accent:var(--green)}.info{--accent:#728186}
.findings{display:grid;gap:8px}.meta{font:12px ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--muted)}.code{white-space:pre-wrap;background:#f5f2ec;border-radius:6px;padding:10px;margin-top:8px;font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;overflow:auto;max-height:420px}.fingerprint{word-break:break-all}
.toollist{display:flex;flex-wrap:wrap;gap:8px}.tool{background:#edf1ef;border:1px solid #d5dfda;border-radius:999px;padding:6px 10px;font-size:12px;font-weight:800}.tool.on{background:#e3f3ec;border-color:#9ccfb9;color:#1d6a4c}.tool.off{background:#f3efe8;color:var(--muted)}.cov{margin:10px 0 0;padding-left:20px;font-size:13px}.gaps{color:#8a5a00}.evlist{max-height:340px;overflow:auto;background:#f5f2ec;border-radius:6px;padding:8px;margin-top:6px}.evline{font:12px/1.5 ui-monospace,Consolas,monospace;border-bottom:1px solid #e7e1d6;padding:3px 0;word-break:break-word}
.error{background:#fff0f1;border:1px solid #e5aab2;color:#8e1e31;padding:14px;border-radius:9px;margin-top:20px;white-space:pre-wrap}.warn{background:#fff7e6;border:1px solid #e8cf91;color:#7a5200;padding:12px;border-radius:9px;margin:12px 0;font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden;font-size:13px}th,td{text-align:left;padding:9px 11px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);background:#faf8f3}td a{color:var(--teal);font-weight:700}
.pill{display:inline-block;border-radius:999px;padding:2px 9px;font-size:11px;font-weight:800;background:#edf1ef}.pill.malicious,.pill.detected{background:#f9dde1;color:var(--red)}.pill.high_risk,.pill.false_positive,.pill.missed{background:#fde6d8;color:var(--orange)}.pill.suspicious,.pill.partial,.pill.interrupted{background:#fbf0d2;color:#80600f}.pill.no_findings,.pill.low_risk,.pill.clean,.pill.complete{background:#dff1e9;color:#1d6a4c}.pill.failed,.pill.cancelled{background:#eee;color:#555}.pill.running,.pill.queued,.pill.expanding{background:#dce9f6;color:#1d4f80}
.timeline{margin:10px 0;padding:0;list-style:none;font-size:13px}.timeline li{padding:3px 0 3px 18px;position:relative}.timeline li:before{content:"";position:absolute;left:3px;top:11px;width:8px;height:8px;border-radius:50%;background:var(--teal)}.timeline li.last:before{background:var(--orange)}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0}.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:10px 0}

.panel.step{margin-top:18px}.panel.step h3{display:flex;align-items:center;gap:10px}.step-n{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:50%;background:var(--teal);color:#fff;font:800 14px ui-sans-serif,sans-serif}
.urlrow{display:flex;gap:10px}.urlrow input{flex:1;font-size:16px;padding:13px}.small{font-size:12.5px}.panel.step select{max-width:100%;flex:1 1 320px}
.actions{display:grid;grid-template-columns:1.4fr 1fr 1fr;gap:12px}.agentrow{margin-top:12px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}.agentrow select{padding:6px 8px;border:1px solid var(--line);border-radius:8px;font:inherit}.agentrow select.bad{border-color:#c0392b}.linkbtn{background:none;border:0;color:var(--teal);text-decoration:underline;cursor:pointer;font:inherit;padding:0}.act{display:flex;flex-direction:column;align-items:flex-start;gap:5px;text-align:left;padding:16px 18px;border-radius:12px;font-size:18px;line-height:1.2}
.act small{font-weight:500;font-size:12.5px;line-height:1.35}.act.primary small{color:#d8efe9}.act.ghost small{color:var(--muted)}.act.ghost:hover:not(:disabled){background:#eaf5f1}
details.adv{margin-top:14px;font-size:13px}details.adv summary{color:var(--muted);font-weight:700}details.adv label{display:block;margin-top:8px}
details.sys{margin:14px 0 0;font-size:13px}details.sys summary{color:var(--ink);font-weight:700}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}.dot.ok{background:var(--green)}.dot.bad{background:var(--orange)}
.stat.critical .value{color:var(--red)}.stat.high .value{color:var(--orange)}.stat.medium .value{color:var(--gold)}.stat.low .value{color:var(--green)}
.how{margin-top:18px}.how h3{margin-bottom:10px}table.engines{border:0;border-radius:0}table.engines th{background:none;padding-left:0}table.engines td{padding-left:0}table.engines tr:last-child td{border-bottom:0}
h2.details-title{font:800 22px Georgia,serif;margin:28px 0 8px}
details.section{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:10px 0;padding:0 18px 4px}details.section>summary{display:flex;justify-content:space-between;align-items:center;padding:14px 0;font:800 17px Georgia,serif;color:var(--ink);list-style:none}details.section>summary::-webkit-details-marker{display:none}details.section>summary:before{content:"+";color:var(--teal);margin-right:10px}details.section[open]>summary:before{content:"-"}details.section>summary span:first-child{flex:1}
.count{font:800 12px ui-sans-serif,sans-serif;background:#edf1ef;border-radius:999px;padding:3px 10px;color:var(--muted)}
details.finding{border:1px solid var(--line);border-left:6px solid var(--accent);border-radius:8px;background:#fff;padding:0 14px}details.finding>summary{display:grid;grid-template-columns:70px 240px minmax(0,1fr) auto;gap:12px;align-items:baseline;padding:10px 0;list-style:none;color:var(--ink);font-weight:600}details.finding>summary::-webkit-details-marker{display:none}
.hit{margin-left:8px;font:11px ui-monospace,Consolas,monospace;background:#eef2f0;padding:1px 6px;border-radius:4px;color:var(--muted);font-weight:500}.sev{color:var(--accent);font-weight:900;font-size:12px;letter-spacing:.06em}.rule{font:12px ui-monospace,Consolas,monospace;color:var(--muted);overflow-wrap:anywhere;min-width:0}.finding-body{border-top:1px dashed var(--line);padding:6px 0 12px}.finding-body p{margin:7px 0}
@media(max-width:900px){.actions{grid-template-columns:1fr}details.finding>summary{grid-template-columns:60px 1fr}details.finding>summary .rule,details.finding>summary .meta{grid-column:2}}
@media(max-width:900px){.overview{grid-template-columns:repeat(2,1fr)}.hero{grid-column:span 2}.mast{align-items:start;flex-direction:column}}
"""

_COMMON_JS = r"""
const $=s=>document.querySelector(s);
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function api(path,opts){const r=await fetch(path,opts);const t=await r.text();let j;try{j=JSON.parse(t)}catch(e){throw new Error("HTTP "+r.status+" instead of JSON: "+t.slice(0,200))}if(!r.ok)throw new Error(j.error||("HTTP "+r.status));return j}
const JSON_POST=(body)=>({method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body||{})});
function pill(v){return v?'<span class="pill '+esc(v)+'">'+esc(String(v).replace("_"," "))+'</span>':'<span class="muted">-</span>'}
const MODE_NAMES={quick:"Static only",smart:"Smart scan",sandbox:"Static + dynamic",deep:"Static + dynamic + AI agent"};
function modeName(m){return MODE_NAMES[m]||m}
function modeOf(btn){return btn.dataset.mode}
function agentChoice(){const s=$("#agent-model");if(!s||s.value=="off"||s.value=="none")return{agent:"off",agent_model:""};return{agent:"auto",agent_model:s.value=="auto"?"":s.value}}
async function agentStatus(){const s=$("#agent-model");if(!s)return;const keep=s.value;
 try{const a=await api("/api/agent");let o="";
  if(a.ready||(a.models||[]).length){(a.models||[]).forEach(m=>{o+='<option value="'+esc(m)+'">'+esc(m)+(m==a.model?"  (default)":"")+"</option>"});o+='<option value="off">Off - scripted run only</option>'}
  else{o='<option value="off">Not available - scripted run only</option>'}
  s.innerHTML=o;const want=[...s.options].find(x=>x.value==keep);s.value=want?keep:(a.ready?a.model:"off");
  $("#agent-note").textContent=a.ready?("ready: "+a.model+" at "+a.url):a.problem;
  s.classList.toggle("bad",!a.ready)}catch(e){}}
function fillSampleSelect(sel,list){const groups={};list.forEach(s=>{(groups[s.group]=groups[s.group]||[]).push(s)});
 const rank=g=>g.indexOf("Local")==0?0:g.indexOf("MalSkillBench")==0?1:g.indexOf("static scan only")>0?3:g.indexOf("Benign")==0?4:2;
 let out='<option value="">Choose a recommended skill...</option>';
 Object.keys(groups).sort((a,b)=>rank(a)-rank(b)).forEach(g=>{out+='<optgroup label="'+esc(g)+'">';
  groups[g].forEach(s=>{const v=s.kind=="local"?"sample:"+s.id:s.url;out+='<option value="'+esc(v)+'">'+esc(s.label)+' ['+esc(s.expected)+'] '+esc(s.shows)+'</option>'});out+='</optgroup>'});
 sel.innerHTML=out}
async function health(){try{const h=await api("/api/health");const chip=(n,ok)=>'<span class="tool '+(ok?'on':'off')+'">'+n+': '+(ok?'ok':'missing')+'</span>';
 const scn=(h.cisco_configured?1:0)+(h.nvidia_configured?1:0);
 $("#sys-summary").innerHTML='<span class="dot '+(scn==2?'ok':'bad')+'"></span>Static engines '+(1+scn)+'/3 &nbsp;&middot;&nbsp; <span class="dot '+(h.sandbox_ready?'ok':'bad')+'"></span>Sandbox '+(h.sandbox_ready?'ready':'not ready')+' <span class="muted small">(details)</span>';
 $("#health").innerHTML=chip("docker",h.tools.docker)+chip("kind",h.tools.kind)+chip("kubectl",h.tools.kubectl)+chip("cluster",h.cluster)+chip("sandbox image",h.images)+chip("Cisco scanner",h.cisco_configured)+chip("NVIDIA scanner",h.nvidia_configured)+'<span class="tool">monitoring: '+esc(h.monitoring_tier)+'</span>';
 $("#sandbox-note").innerHTML=h.sandbox_ready?"":'<div class="warn"><strong>The sandbox is not ready on this machine:</strong> '+esc(h.sandbox_problem)+' Static only still works; Smart scan works until it needs the sandbox. See docs/KALI-QUICKSTART.md.</div>'}catch(e){}}
"""

_NAV = (
    "<nav><a href='/' class='__A_scan__'>Scan</a><a href='/batch' class='__A_batch__'>Batch</a>"
    "<a href='/history' class='__A_history__'>History</a></nav>"
)


def _shell(title: str, active: str, body: str, script: str = "") -> str:
    nav = _NAV
    for name in ("scan", "batch", "history"):
        nav = nav.replace("__A_%s__" % name, "active" if name == active else "")
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>AgentGuard | " + title + "</title><style>" + _STYLE + "</style></head><body><main class='shell'>"
        "<header class='mast'><div><div class='eyebrow'>Static + dynamic security review</div><h1>AgentGuard</h1>"
        "<p class='muted'>Paste a skill, scan it, read the verdict. Static engines first, sandbox proof when it is needed.</p></div>"
        "<div class='trust'>Skill code runs only in isolated Kubernetes</div></header>" + nav + body
        + "</main><script>" + _COMMON_JS + script + "</script></body></html>"
    )


_ACTIONS = (
    "<div class='actions'>"
    "<button class='act primary' type='button' data-mode='smart'>Smart scan"
    "<small>Recommended. Static analysis first. If it is not already conclusive, the skill runs in the sandbox and the "
    "AI agent uses it like a real assistant would.</small></button>"
    "<button class='act ghost' type='button' data-mode='quick'>Static only"
    "<small>Native rules + Cisco + NVIDIA. The skill is never executed.</small></button>"
    "<button class='act ghost' type='button' data-mode='sandbox'>Static + dynamic"
    "<small>Always runs the skill in the locked-down Kubernetes sandbox too (scripted run + AI agent).</small></button></div>"
    "<div class='agentrow'><label for='agent-model'><strong>AI agent</strong> (local Ollama, used in the sandbox):</label> "
    "<select id='agent-model'><option value='auto'>Checking Ollama...</option></select> "
    "<button type='button' class='linkbtn' id='agent-recheck'>recheck</button> "
    "<span class='muted small' id='agent-note'></span></div>"
)

_SYSTEM = "<details class='sys' id='sys'><summary id='sys-summary'>Checking this machine...</summary><div class='chips' id='health'></div></details><div id='sandbox-note'></div>"

_SCAN_BODY = (
    "<section class='panel step'><h3><span class='step-n'>1</span>Skill to scan</h3>"
    "<div class='urlrow'><input type='text' id='source' placeholder='Paste a public GitHub, GitLab or Bitbucket URL' autocomplete='off'></div>"
    "<div class='row'><label class='muted' for='sample'>or pick a recommended test skill:</label>"
    "<select id='sample'><option value=''>Loading...</option></select></div>"
    "<p class='muted small'>A <code>/tree/branch/path</code> link scans one skill; a repository link scans its main folder. "
    "Recommended skills are real malicious test skills: they are only downloaded, and their code can run only inside the sandbox pod.</p></section>"
    "<section class='panel step'><h3><span class='step-n'>2</span>Scan it</h3>" + _ACTIONS + "</section>"
    "<p id='job-status' class='muted'></p>" + _SYSTEM +
    "<div class='panel' id='progress-panel' style='display:none'><div class='row'><strong id='job-title'></strong>"
    "<span id='job-pill'></span><button class='danger' id='cancel' style='display:none'>Cancel</button>"
    "<span id='downloads'></span></div><ul class='timeline' id='timeline'></ul></div>"
    "<div id='results'></div>"
)

_SCAN_SCRIPT = r"""
let timer=null,currentJob=null;
const busy=b=>document.querySelectorAll(".act").forEach(x=>x.disabled=b);
async function loadSamples(){try{fillSampleSelect($("#sample"),await api("/api/samples"))}catch(e){}}
$("#sample").addEventListener("change",e=>{if(e.target.value){$("#source").value=e.target.value}});
function renderJob(j){$("#progress-panel").style.display="block";$("#job-title").textContent=j.label+" - "+modeName(j.scan_mode);$("#job-pill").innerHTML=pill(j.status);
 const lines=(j.progress||[]).map((p,i,a)=>'<li class="'+(i==a.length-1&&(j.status=="running")?"last":"")+'"><strong>'+esc(p.stage)+'</strong> '+esc(p.message)+' <span class="muted">+'+Math.max(0,Math.round(p.time-(a[0].time)))+'s</span></li>');
 if(j.status=="queued"){lines.push("<li><strong>queued</strong> waiting for another scan to finish (one scan that may use the sandbox runs at a time)</li>")}
 $("#timeline").innerHTML=lines.join("");$("#cancel").style.display=(j.status=="queued"||j.status=="running")?"inline-block":"none"}
function done(j){clearInterval(timer);busy(false);
 $("#downloads").innerHTML=j.report?'<a class="btn ghost" href="/report/'+j.id+'/download.json">JSON</a> <a class="btn ghost" href="/report/'+j.id+'/download.html">HTML</a>':"";
 if(j.report){fetch("/report/"+j.id+"?fragment=1").then(r=>r.text()).then(t=>{$("#results").innerHTML=(j.status=="partial"&&j.error?'<div class="error"><strong>Scan finished with a gap:</strong> '+esc(j.error)+'</div>':"")+t;$("#results").scrollIntoView({behavior:"smooth"})})}
 else{$("#results").innerHTML='<div class="error">'+esc(j.status)+": "+esc(j.error||"no report was produced")+"</div>"}}
async function attach(id){currentJob=id;location.hash="job="+id;clearInterval(timer);$("#results").innerHTML="";busy(true);
 const tick=async()=>{try{const j=await api("/api/jobs/"+id);renderJob(j);$("#job-status").textContent="Scan "+j.status;
   if(["complete","partial","failed","cancelled","interrupted"].includes(j.status)){done(j)}}catch(e){clearInterval(timer);$("#job-status").textContent=e.message;busy(false)}};
 await tick();timer=setInterval(tick,1500)}
async function start(btn){const source=$("#source").value.trim();const status=$("#job-status");
 if(!source){status.textContent="Paste a URL or pick a recommended skill first.";$("#source").focus();return}
 busy(true);status.textContent="Queueing scan...";
 try{const job=await api("/api/jobs",JSON_POST(Object.assign({source:source,scan_mode:modeOf(btn)},agentChoice())));attach(job.job_id)}
 catch(error){status.textContent=error.message||"Could not queue scan.";busy(false)}}
document.querySelectorAll(".act").forEach(b=>b.addEventListener("click",()=>start(b)));
$("#source").addEventListener("keydown",e=>{if(e.key=="Enter"){start(document.querySelector(".act.primary"))}});
$("#cancel").addEventListener("click",async()=>{if(currentJob){await api("/api/jobs/"+currentJob+"/cancel",JSON_POST())}});
loadSamples();health();agentStatus();setInterval(agentStatus,20000);document.querySelector("#agent-recheck").addEventListener("click",agentStatus);const m=location.hash.match(/job=([0-9a-f]{32})/);if(m){attach(m[1])}
"""

_BATCH_BODY = (
    "<section class='panel step'><h3><span class='step-n'>1</span>Skills to scan</h3>"
    "<p class='muted small'>One per line: a repository URL (every skill inside it is scanned), a <code>/tree/branch/path</code> URL (one skill), "
    "or <code>sample:ID</code>. Lines starting with # are ignored.</p>"
    "<textarea id='inputs' rows='8' placeholder='https://github.com/trailofbits/overtly-malicious-skills&#10;sample:runtime-exfil-evasive'></textarea>"
    "<div class='row'><span class='muted'>Add a recommended set:</span>"
    "<button class='ghost' id='fill-local' type='button'>Sandbox test samples</button>"
    "<button class='ghost' id='fill-runtime' type='button'>12 MalSkillBench skills</button>"
    "<button class='ghost' id='fill-mal' type='button'>Other malicious samples</button>"
    "<button class='ghost' id='fill-ben' type='button'>Benign controls</button>"
    "<button class='ghost' id='clear' type='button'>Clear</button></div>"
    "<label class='muted small'><input type='checkbox' id='expand' checked> Expand repository URLs into their individual skills</label></section>"
    "<section class='panel step'><h3><span class='step-n'>2</span>Scan them</h3>" + _ACTIONS +
    "<p class='muted small'>Scans that may use the sandbox run one at a time, so a batch can take several minutes per skill.</p></section>"
    "<p id='batch-status' class='muted'></p>" + _SYSTEM + "<div id='batch-result'></div>"
)

_BATCH_SCRIPT = r"""
let samples=[],timer=null,batchId=null;
const busy=b=>document.querySelectorAll(".act").forEach(x=>x.disabled=b);
function add(list){const box=$("#inputs");const have=new Set(box.value.split("\n").map(s=>s.trim()));list.forEach(s=>{const line="sample:"+s.id;if(!have.has(line)){box.value+=(box.value&&!box.value.endsWith("\n")?"\n":"")+line+"\n"}})}
api("/api/samples").then(l=>{samples=l});
$("#fill-local").onclick=()=>add(samples.filter(s=>s.kind=="local"));
$("#fill-runtime").onclick=()=>add(samples.filter(s=>s.runtime));
$("#fill-mal").onclick=()=>add(samples.filter(s=>s.expected=="malicious"&&!s.runtime&&s.kind!="local"));
$("#fill-ben").onclick=()=>add(samples.filter(s=>s.expected=="benign"));
$("#clear").onclick=()=>{$("#inputs").value=""};
function table(b){const rows=b.jobs.map(j=>'<tr><td>'+(j.status=="complete"||j.status=="partial"?'<a href="/report/'+j.id+'">'+esc(j.label)+'</a>':esc(j.label))+'<br><span class="meta">'+esc(j.source)+'</span></td><td>'+esc(modeName(j.scan_mode))+'</td><td>'+pill(j.status)+'</td><td>'+pill(j.verdict)+'</td><td>'+esc(j.severity||"-")+'</td><td>'+esc(j.finding_count==null?"-":j.finding_count)+'</td><td>'+esc(j.expected||"-")+' '+pill(j.outcome)+'</td><td class="meta">'+esc(j.error||"")+'</td></tr>').join("");
 const counts=Object.entries(b.counts).map(([k,v])=>pill(k)+" "+v).join(" &nbsp; ");const out=Object.entries(b.outcomes).map(([k,v])=>pill(k)+" "+v).join(" &nbsp; ");
 return '<div class="panel" style="margin-top:18px"><div class="row"><strong>Batch '+esc(b.status)+'</strong> '+counts+(out?' &nbsp;|&nbsp; '+out:'')+(b.status=="running"?' <button class="danger" id="cancel-batch">Cancel batch</button>':'')+' <a class="btn ghost" href="/api/batches/'+b.id+'/summary.csv">CSV</a></div>'+(b.errors.length?'<div class="warn">'+b.errors.map(esc).join("<br>")+'</div>':'')+'<table><tr><th>Skill</th><th>Scan</th><th>Status</th><th>Verdict</th><th>Severity</th><th>Findings</th><th>Expected / outcome</th><th>Note</th></tr>'+rows+'</table></div>'}
async function poll(){try{const b=await api("/api/batches/"+batchId);$("#batch-result").innerHTML=table(b);const c=$("#cancel-batch");if(c){c.onclick=()=>api("/api/batches/"+batchId+"/cancel",JSON_POST())}
 if(b.status!="running"&&b.status!="expanding"){clearInterval(timer);busy(false)}}catch(e){clearInterval(timer);$("#batch-status").textContent=e.message;busy(false)}}
function attach(id){batchId=id;location.hash="batch="+id;clearInterval(timer);poll();timer=setInterval(poll,2500)}
async function start(btn){const inputs=$("#inputs").value.split("\n");
 if(!inputs.some(l=>l.trim()&&!l.trim().startsWith("#"))){$("#batch-status").textContent="Add at least one URL or sample first.";return}
 busy(true);$("#batch-status").textContent="Queueing...";
 try{const b=await api("/api/batches",JSON_POST(Object.assign({inputs:inputs,scan_mode:modeOf(btn),expand:$("#expand").checked},agentChoice())));$("#batch-status").textContent="";attach(b.batch_id)}catch(e){$("#batch-status").textContent=e.message;busy(false)}}
document.querySelectorAll(".act").forEach(b=>b.addEventListener("click",()=>start(b)));
health();agentStatus();setInterval(agentStatus,20000);document.querySelector("#agent-recheck").addEventListener("click",agentStatus);const m=location.hash.match(/batch=([0-9a-f]{32})/);if(m){busy(true);attach(m[1])}
"""

_HISTORY_BODY = (
    "<div class='panel' style='margin-top:22px'><h3>Scan history</h3>"
    "<p class='muted'>Stored on disk, so it survives dashboard restarts. Reports are downloadable as JSON or standalone HTML.</p>"
    "<div id='history'></div></div><div class='panel' style='margin-top:18px'><h3>Batches</h3><div id='batches'></div></div>"
)

_HISTORY_SCRIPT = """
async function load(){const jobs=await api("/api/jobs");
 $("#history").innerHTML=jobs.length?'<table><tr><th>When (UTC)</th><th>Skill</th><th>Scan</th><th>Status</th><th>Verdict</th><th>Severity</th><th>Findings</th><th></th></tr>'+jobs.map(j=>'<tr><td>'+esc((j.created_at||"").replace("T"," ").replace("+00:00",""))+'</td><td>'+esc(j.label)+'<br><span class="meta">'+esc(j.source)+'</span></td><td>'+esc(modeName(j.scan_mode))+'</td><td>'+pill(j.status)+'</td><td>'+pill(j.verdict)+'</td><td>'+esc(j.severity||"-")+'</td><td>'+esc(j.finding_count==null?"-":j.finding_count)+'</td><td>'+(j.report?'<a href="/report/'+j.id+'">view</a> &middot; <a href="/report/'+j.id+'/download.json">json</a> &middot; <a href="/report/'+j.id+'/download.html">html</a> &middot; ':'')+(["complete","partial","failed","cancelled","interrupted"].includes(j.status)?'<a href="#" data-del="'+j.id+'">delete</a>':'<a href="/#job='+j.id+'">watch</a>')+'</td></tr>').join("")+'</table>':'<p class="muted">No scans yet.</p>';
 document.querySelectorAll("[data-del]").forEach(a=>a.onclick=async e=>{e.preventDefault();await api("/api/jobs/"+a.dataset.del,{method:"DELETE"});load()});
 const bs=await api("/api/batches");$("#batches").innerHTML=bs.length?'<table><tr><th>When (UTC)</th><th>Scan</th><th>Status</th><th>Skills</th><th>Outcomes</th><th></th></tr>'+bs.map(b=>'<tr><td>'+esc((b.created_at||"").replace("T"," ").replace("+00:00",""))+'</td><td>'+esc(b.scan_mode)+'</td><td>'+pill(b.status)+'</td><td>'+b.total+'</td><td>'+Object.entries(b.outcomes).map(([k,v])=>pill(k)+" "+v).join(" ")+'</td><td><a href="/batch#batch='+b.id+'">open</a></td></tr>').join("")+'</table>':'<p class="muted">No batches yet.</p>'}
load().catch(e=>{$("#history").innerHTML='<div class="error">'+esc(e.message)+'</div>'});
"""

_PAGE = _shell("Static + Dynamic Review", "scan", _SCAN_BODY, _SCAN_SCRIPT)
_BATCH_PAGE = _shell("Batch scan", "batch", _BATCH_BODY, _BATCH_SCRIPT)
_HISTORY_PAGE = _shell("History", "history", _HISTORY_BODY, _HISTORY_SCRIPT)


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value))


# ----------------------------------------------------------------------------- readiness
_HEALTH_CACHE: dict = {"time": 0.0, "value": None}


def readiness() -> dict:
    """Can a sandbox scan run here? Cached for 15 seconds because it shells out to kubectl/docker."""
    now = time.time()
    cached = _HEALTH_CACHE["value"]
    if cached is not None and now - _HEALTH_CACHE["time"] < 15:
        return cached
    tools = {name: shutil.which(name) is not None for name in ("docker", "kind", "kubectl")}
    cluster = False
    if tools["kubectl"]:
        try:
            done = subprocess.run(["kubectl", "get", "nodes", "-o", "name"], capture_output=True, text=True,
                                  timeout=6, check=False)
            cluster = done.returncode == 0 and bool(done.stdout.strip())
        except (OSError, subprocess.TimeoutExpired):
            cluster = False
    images = False
    if tools["docker"]:
        try:
            from .dynamic.runner import image_tag

            done = subprocess.run(["docker", "image", "inspect", "agentguard-sandbox:" + image_tag()],
                                  capture_output=True, timeout=8, check=False)
            images = done.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            images = False
    problems = []
    missing = [name for name, present in tools.items() if not present]
    if missing:
        problems.append("missing command(s): " + ", ".join(missing) + ".")
    elif not cluster:
        problems.append("kubectl cannot reach a cluster (run: kind create cluster --name agentguard).")
    elif not images:
        problems.append("sandbox images are not built yet (run: python -m agentguard.cli prepare-sandbox).")
    scanner_info = scanners.status()
    value = {
        "tools": tools, "cluster": cluster, "images": images,
        "sandbox_ready": not problems, "sandbox_problem": " ".join(problems),
        "cisco_configured": scanner_info["cisco"]["available"],
        "nvidia_configured": scanner_info["nvidia"]["available"],
        "scanners": scanner_info,
        "monitoring_tier": _detected_tier() if cluster else "fallback",
    }
    _HEALTH_CACHE.update(time=now, value=value)
    return value


def _detected_tier() -> str:
    """The same tier the scan will report (Tetragon when its DaemonSet is installed)."""
    try:
        from .dynamic import runner

        return runner.monitoring_tier()
    except Exception:  # health must never fail because of an optional probe
        return "fallback"


def _agent_health() -> dict:
    try:
        from .dynamic import runner

        url, _cidr, model = runner.ollama_settings()
        status = runner.ollama_status(url, model)
        model = status["model"]
    except Exception as exc:  # health must never fail the page
        return {"ready": False, "model": "", "models": [], "url": None, "problem": str(exc)}
    return {"ready": status["reachable"] and status["model_present"], "model": model, "models": status["models"],
            "url": url, "problem": status["problem"]}


def _resolve_source(raw: str) -> tuple[str, str | None]:
    """Return ``(source, sample_id)``; local paths are only reachable through the sample library."""
    value = (raw or "").strip()
    if value.startswith("sample:"):
        sample_id = value.split(":", 1)[1].strip()
        try:
            return sample_library.resolve_source(sample_id), sample_id
        except KeyError as exc:
            raise ValueError("Unknown sample: %s" % sample_id) from exc
    return validate_public_git_url(value), None


def _summary_csv(batch: dict) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["label", "source", "mode", "status", "verdict", "severity", "findings", "expected", "outcome", "error"])
    for job in batch.get("jobs", []):
        writer.writerow([job.get("label"), job.get("source"), job.get("scan_mode"), job.get("status"),
                         job.get("verdict"), job.get("severity"), job.get("finding_count"), job.get("expected"),
                         job.get("outcome"), job.get("error")])
    return buffer.getvalue()


def _report_fragment(meta: dict, result: dict) -> str:
    header = (
        "<div class='row' style='margin-top:18px'><strong>%s</strong><span class='meta'>%s</span> %s "
        "<span class='muted'>%s mode</span></div>"
    ) % (_esc(meta.get("label")), _esc(meta.get("source")),
         "<span class='pill %s'>%s</span>" % (_esc(meta.get("status")), _esc(meta.get("status"))),
         _esc(meta.get("scan_mode")))
    return header + render_report(result)


class Handler(BaseHTTPRequestHandler):
    store: JobStore
    server_version = "AgentGuard"

    # -- plumbing
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        _LOGGER.info("%s - %s", self.address_string(), format % args)

    def _send(self, body: str | bytes, status: int = 200, content_type: str = "text/html; charset=utf-8",
              headers: dict | None = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, payload: object, status: int = 200) -> None:
        self._send(json.dumps(payload), status, "application/json")

    def _error(self, message: str, status: int = 400) -> None:
        self._json({"error": message}, status)

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid Content-Length") from None
        if length > MAX_BODY:
            raise ValueError("Request body too large")
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            raise ValueError("Content-Type must be application/json")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            value = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Request body is not valid JSON") from None
        if not isinstance(value, dict):
            raise ValueError("Request body must be a JSON object")
        return value

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        parts = [part for part in parsed.path.split("/") if part]
        query = parse_qs(parsed.query)
        try:
            self._route(method, parts, query)
        except KeyError:
            self._error("Not found", 404)
        except ValueError as exc:
            self._error(str(exc), 400)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # report, never hide
            _LOGGER.exception("Request failed: %s %s", method, self.path)
            self._error("Internal error: %s" % exc, 500)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    # -- routes
    def _route(self, method: str, parts: list[str], query: dict) -> None:
        store = self.store
        if method == "GET":
            if parts == []:
                return self._send(_PAGE)
            if parts == ["batch"]:
                return self._send(_BATCH_PAGE)
            if parts == ["history"]:
                return self._send(_HISTORY_PAGE)
            if parts[:1] == ["report"] and len(parts) >= 2:
                return self._report(parts, query)
            if parts == ["api", "health"]:
                return self._json(readiness())
            if parts == ["api", "agent"]:  # never cached: the user may have just started Ollama or pulled a model
                return self._json(_agent_health())
            if parts == ["api", "samples"]:
                return self._json(sample_library.public_listing())
            if parts == ["api", "jobs"]:
                return self._json(store.list_jobs())
            if len(parts) == 3 and parts[:2] == ["api", "jobs"]:
                return self._json(store.get(parts[2]))
            if parts == ["api", "batches"]:
                return self._json(store.list_batches())
            if len(parts) == 3 and parts[:2] == ["api", "batches"]:
                return self._json(store.get_batch(parts[2]))
            if len(parts) == 4 and parts[:2] == ["api", "batches"] and parts[3] == "summary.csv":
                batch = store.get_batch(parts[2])
                return self._send(_summary_csv(batch), 200, "text/csv; charset=utf-8",
                                  {"Content-Disposition": "attachment; filename=batch-%s.csv" % parts[2][:8]})
            raise KeyError("route")
        if method == "POST":
            if parts == ["api", "jobs"]:
                body = self._body()
                scan_mode = str(body.get("scan_mode") or "quick")
                source, sample_id = _resolve_source(str(body.get("source") or ""))
                job_id = store.submit(source, scan_mode, sample_id=sample_id,
                                      agent=str(body.get("agent") or "auto"), agent_model=str(body.get("agent_model") or ""))
                return self._json({"job_id": job_id, "status": "queued"}, 202)
            if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "cancel":
                self._body()
                return self._json(store.cancel(parts[2]))
            if parts == ["api", "batches"]:
                body = self._body()
                inputs = body.get("inputs")
                if isinstance(inputs, str):
                    inputs = inputs.splitlines()
                if not isinstance(inputs, list):
                    raise ValueError("inputs must be a list of URLs or sample: ids")
                batch_id = store.submit_batch([str(item) for item in inputs[:500]],
                                              str(body.get("scan_mode") or "quick"),
                                              expand=bool(body.get("expand", True)),
                                              agent=str(body.get("agent") or "auto"),
                                              agent_model=str(body.get("agent_model") or ""))
                return self._json({"batch_id": batch_id}, 202)
            if len(parts) == 4 and parts[:2] == ["api", "batches"] and parts[3] == "cancel":
                self._body()
                return self._json(store.cancel_batch(parts[2]))
            raise KeyError("route")
        if method == "DELETE" and len(parts) == 3 and parts[:2] == ["api", "jobs"]:
            store.delete(parts[2])
            return self._json({"deleted": parts[2]})
        raise KeyError("route")

    def _report(self, parts: list[str], query: dict) -> None:
        job_id = parts[1]
        if not ID_PATTERN.match(job_id):
            raise KeyError(job_id)
        meta = self.store.get(job_id)
        if len(parts) == 3 and parts[2] == "download.json":
            path = self.store.report_file(job_id)
            if path is None:
                raise KeyError(job_id)
            return self._send(path.read_bytes(), 200, "application/json",
                              {"Content-Disposition": "attachment; filename=agentguard-%s.json" % job_id[:8]})
        result = self.store.result(job_id)
        if result is None:
            message = "<div class='error'>Scan %s: %s</div>" % (_esc(meta.get("status")), _esc(meta.get("error") or "no report yet"))
            return self._send(message if query.get("fragment") else _shell("Report", "history", message))
        fragment = _report_fragment(meta, result)
        if len(parts) == 3 and parts[2] == "download.html":
            document = _shell("Report " + job_id[:8], "history", fragment).replace(
                "<nav>", "<nav style='display:none'>", 1)
            document = re.sub(r"<script>.*?</script>", "", document, flags=re.S)
            return self._send(document, 200, headers={
                "Content-Disposition": "attachment; filename=agentguard-%s.html" % job_id[:8]})
        if len(parts) != 2:
            raise KeyError(job_id)
        if query.get("fragment"):
            return self._send(fragment)
        return self._send(_shell("Report " + job_id[:8], "history", fragment))


def make_server(host: str, port: int, store: JobStore) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"store": store})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def serve(host: str = "127.0.0.1", port: int = 8080, data_dir: Path | None = None) -> None:
    root = Path(data_dir or os.environ.get("AGENTGUARD_DATA_DIR") or REPO_ROOT / "runs" / "web")
    store = JobStore(root)
    server = make_server(host, port, store)

    def _stop(signum, frame):  # noqa: ARG001
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    print("AgentGuard dashboard: http://%s:%d  (data: %s)" % (host, port, root), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        store.stop_all()
        server.server_close()
