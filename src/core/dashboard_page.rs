pub const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>HostMCP Local Console</title>
<style>
:root{--bg:#0f172a;--panel:#1e293b;--line:#334155;--fg:#e2e8f0;--muted:#94a3b8;--ok:#22c55e;--err:#ef4444;--accent:#38bdf8}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
header{display:flex;align-items:center;justify-content:space-between;padding:12px 20px;border-bottom:1px solid var(--line);background:#0b1220}
h1{font-size:16px;margin:0}main{max-width:1040px;margin:0 auto;padding:16px 20px;display:grid;gap:14px}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
.k{color:var(--muted);font-size:12px;margin-bottom:4px}.v{font-weight:600;word-break:break-all}
.caps{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}.chip{padding:2px 8px;border-radius:999px;font-size:12px;background:#0f172a;border:1px solid var(--line);color:var(--muted)}
.chip.on{color:var(--ok);border-color:rgba(34,197,94,.45)}
button{background:#0f172a;color:var(--fg);border:1px solid var(--line);border-radius:7px;padding:6px 12px;cursor:pointer;font-size:13px}
button:hover{border-color:var(--accent)}button.danger:hover{border-color:var(--err);color:#fecaca}
input{background:#0f172a;color:var(--fg);border:1px solid var(--line);border-radius:7px;padding:6px 10px;width:240px}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
.ok{color:var(--ok)}.err{color:var(--err)}.muted{color:var(--muted)}
.bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
</style>
</head>
<body>
<header>
  <h1 id="title">HostMCP Console</h1>
  <div class="bar">
    <input id="keyInput" type="password" placeholder="Secret key (if not in URL)">
    <button id="btnConnect">Connect</button>
    <button id="btnReload">Reload</button>
    <button id="btnStop" class="danger">Stop</button>
  </div>
</header>
<main>
  <div id="banner" class="card muted">Waiting for connection...</div>
  <div class="row">
    <div class="card"><div class="k">Status / PID</div><div class="v" id="stPid">-</div></div>
    <div class="card"><div class="k">Version / Uptime</div><div class="v" id="stVer">-</div></div>
    <div class="card"><div class="k">MCP Endpoint</div><div class="v" id="stUrl">-</div></div>
    <div class="card"><div class="k">Allowed Roots</div><div class="v" id="stRoots">-</div></div>
  </div>
  <div class="card"><div class="k">Capabilities</div><div class="caps" id="caps"></div></div>
  <div class="card">
    <div class="k" style="margin-bottom:8px">Recent Audit Events (live SSE)</div>
    <div style="overflow:auto;max-height:420px">
      <table><thead><tr><th>Time</th><th>Tool</th><th>OK</th><th>Duration</th><th>Detail</th></tr></thead><tbody id="events"></tbody></table>
    </div>
  </div>
</main>
<script>
(()=>{
  const hash=new URLSearchParams(location.hash.replace(/^#/,''));
  let key=hash.get('key')||'';
  if(location.hash){history.replaceState(null,'',location.pathname+location.search);}
  const $=id=>document.getElementById(id);
  const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
  let es=null;
  function setBanner(msg,cls){const b=$('banner');b.textContent=msg;b.className='card '+(cls||'muted');}
  function addRow(ev,prepend){
    const tr=document.createElement('tr');
    const ok=ev.ok?'<span class="ok">ok</span>':'<span class="err">'+esc(ev.errorCode||'err')+'</span>';
    const detail=esc(ev.error||ev.summary||ev.path||'');
    tr.innerHTML=`<td class="muted">${esc(ev.time||'')}</td><td>${esc(ev.tool||'')}</td><td>${ok}</td><td>${esc(ev.durationMs??'')} ms</td><td>${detail}</td>`;
    const tb=$('events');
    if(prepend&&tb.firstChild){tb.insertBefore(tr,tb.firstChild);}else{tb.appendChild(tr);}
    while(tb.children.length>120){tb.removeChild(tb.lastChild);}
  }
  function renderState(s){
    $('title').textContent='HostMCP · '+(s.name||'local');
    $('stPid').textContent='Running · PID '+s.pid+' (:'+s.port+')';
    $('stVer').textContent='v'+s.version+' · '+s.uptimeSeconds+'s';
    $('stUrl').textContent=s.publicMcpUrl||('http://127.0.0.1:'+s.port+s.mcpPath);
    $('stRoots').textContent=(s.allowedRoots||[]).join(', ')||'-';
    const caps=s.capabilities||{};
    $('caps').innerHTML=Object.keys(caps).sort().map(k=>`<span class="chip ${caps[k]?'on':''}">${esc(k)}: ${caps[k]?'on':'off'}</span>`).join('');
    $('events').innerHTML='';
    (s.recentEvents||[]).slice().reverse().forEach(ev=>addRow(ev,false));
    setBanner('Connected to loopback admin API.','ok');
  }
  async function load(){
    if(!key){setBanner('Paste your secret key or open via `hostmcp ui`.','muted');return;}
    try{
      const r=await fetch('/__local_admin/state',{headers:{'x-secret-key':key}});
      if(!r.ok){setBanner('Auth failed (HTTP '+r.status+'). Check secret key.','err');return;}
      renderState(await r.json());
      if(es){es.close();es=null;}
      es=new EventSource('/__local_admin/events?key='+encodeURIComponent(key));
      es.onmessage=e=>{try{const d=JSON.parse(e.data);if(d&&d.tool){addRow(d,true);}else if(d&&d.pid){renderState(d);}}catch{}};
      es.onerror=()=>setBanner('SSE disconnected; click Connect to retry.','muted');
    }catch(e){setBanner('Request failed: '+e,'err');}
  }
  $('btnConnect').onclick=()=>{key=$('keyInput').value.trim()||key;$('keyInput').value='';load();};
  $('btnReload').onclick=async()=>{
    if(!key)return;
    const r=await fetch('/__local_admin/reload',{method:'POST',headers:{'x-secret-key':key}});
    setBanner(r.ok?'Reloaded configuration.':'Reload failed (HTTP '+r.status+').',r.ok?'ok':'err');
    if(r.ok)load();
  };
  $('btnStop').onclick=async()=>{
    if(!key||!confirm('Stop this HostMCP daemon?'))return;
    const r=await fetch('/__local_admin/shutdown',{method:'POST',headers:{'x-secret-key':key}});
    setBanner(r.ok?'Shutdown signal sent.':'Stop failed (HTTP '+r.status+').',r.ok?'ok':'err');
    if(es){es.close();es=null;}
  };
  load();
})();
</script>
</body>
</html>
"#;
