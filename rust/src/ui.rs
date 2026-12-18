//! Embedded operator UI.
//!
//! The page is one self-contained document served by the API process. It holds
//! no build step and no external assets: it authenticates with the same bearer
//! token as the API, lists sessions, streams a turn's SSE events, resolves
//! approvals and shows the audit chain.

/// The single-page operator console.
pub const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Artex Universal</title>
<style>
:root { color-scheme: dark; --bg:#0f1115; --panel:#171a21; --line:#262b36; --text:#e6e9ef; --muted:#8b93a5; --accent:#5b8cff; --ok:#3fb950; --err:#f85149; }
* { box-sizing: border-box; }
body { margin:0; font:14px/1.5 ui-sans-serif,system-ui,sans-serif; background:var(--bg); color:var(--text); }
header { display:flex; gap:12px; align-items:center; padding:12px 18px; border-bottom:1px solid var(--line); background:var(--panel); position:sticky; top:0; z-index:2; }
header h1 { font-size:16px; margin:0; font-weight:600; }
main { display:grid; grid-template-columns: 300px minmax(0,1fr) 340px; gap:16px; padding:16px; height: calc(100vh - 58px); }
aside, section { border:1px solid var(--line); border-radius:10px; background:var(--panel); overflow:auto; }
aside { padding:12px; }
section { padding:12px; }
h2 { font-size:13px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin:0 0 10px; }
input, select, textarea, button { font:inherit; color:var(--text); background:#11141a; border:1px solid var(--line); border-radius:7px; padding:7px 9px; }
button { cursor:pointer; }
button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
button.ghost { background:transparent; }
.row { display:flex; gap:8px; align-items:center; }
.list { list-style:none; margin:0; padding:0; }
.list li { padding:8px; border:1px solid var(--line); border-radius:8px; margin-bottom:8px; cursor:pointer; }
.list li.active { border-color:var(--accent); }
.list li .meta { color:var(--muted); font-size:12px; }
#log { display:flex; flex-direction:column; gap:10px; }
.msg { border-left:3px solid var(--line); padding:2px 0 2px 10px; }
.msg.user { border-color:var(--accent); }
.msg.assistant { border-color:var(--ok); }
.msg.tool { border-color:#9a6bff; font-size:13px; color:var(--muted); }
.msg.error { border-color:var(--err); color:var(--err); }
.msg .body { white-space:pre-wrap; word-break:break-word; }
.approval { border:1px solid var(--err); border-radius:8px; padding:10px; margin-top:8px; }
.approval .reason { color:var(--muted); font-size:12px; }
#status { color:var(--muted); font-size:12px; }
#audit { font-size:12px; color:var(--muted); }
textarea { width:100%; min-height:80px; resize:vertical; }
.stack { display:flex; flex-direction:column; gap:8px; }
.token { flex:1; }
.badge { padding:2px 7px; border-radius:20px; background:#1d2430; color:var(--muted); font-size:11px; }
@media (max-width: 1050px) { main { grid-template-columns: 1fr; height:auto; } }
</style>
</head>
<body>
<header>
  <h1>Artex Universal</h1>
  <span class="badge" id="purposeBadge">no session</span>
  <input id="token" class="token" type="password" placeholder="Bearer token (ARTEX_API_TOKEN)">
  <button id="saveToken" class="primary">Save token</button>
  <button id="refresh" class="ghost">Refresh</button>
</header>
<main>
  <aside>
    <h2>Sessions</h2>
    <div class="stack">
      <input id="title" placeholder="New session title">
      <select id="purpose">
        <option value="general">general</option>
        <option value="software_engineering">software_engineering</option>
        <option value="security_assessment">security_assessment</option>
        <option value="research">research</option>
        <option value="data_analysis">data_analysis</option>
        <option value="operations">operations</option>
        <option value="incident_response">incident_response</option>
        <option value="education">education</option>
      </select>
      <button id="create" class="primary">Create session</button>
    </div>
    <ul id="sessions" class="list"></ul>
  </aside>
  <section>
    <h2>Conversation</h2>
    <div id="status">Select a session to begin.</div>
    <div id="log" style="margin-top:10px"></div>
    <div id="approvals"></div>
    <div class="stack" style="margin-top:12px">
      <textarea id="input" placeholder="Request for the harness…"></textarea>
      <div class="row">
        <button id="send" class="primary">Send</button>
        <button id="cancel" class="ghost">Cancel turn</button>
        <button id="reload" class="ghost">Reload transcript</button>
      </div>
    </div>
  </section>
  <aside>
    <h2>Audit</h2>
    <div class="row"><button id="verify" class="ghost">Verify chain</button></div>
    <div id="audit" style="margin-top:10px">No audit loaded.</div>
    <h2 style="margin-top:18px">Session</h2>
    <div id="sessionMeta" style="color:var(--muted);font-size:12px"></div>
  </aside>
</main>
<script>
const state = { token: localStorage.getItem('artex.token') || '', session: null, sending: false };
const $ = (id) => document.getElementById(id);
$('token').value = state.token;

function headers() { return { 'authorization': 'Bearer ' + state.token, 'content-type': 'application/json' }; }
async function api(path, options = {}) {
  const response = await fetch(path, { ...options, headers: { ...headers(), ...(options.headers || {}) } });
  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || response.statusText);
  }
  return response;
}
function setStatus(text, bad = false) { $('status').textContent = text; $('status').style.color = bad ? 'var(--err)' : 'var(--muted)'; }

$('saveToken').onclick = () => { state.token = $('token').value.trim(); localStorage.setItem('artex.token', state.token); loadSessions(); };
$('refresh').onclick = () => loadSessions();
$('reload').onclick = () => { if (state.session) loadTranscript(state.session.id); };
$('verify').onclick = () => loadAudit();

async function loadSessions() {
  try {
    const data = await (await api('/v1/sessions?limit=50')).json();
    const list = $('sessions');
    list.innerHTML = '';
    for (const session of data.sessions || []) {
      const item = document.createElement('li');
      item.innerHTML = `<div><strong>${escape(session.title)}</strong></div>
        <div class="meta">${escape(session.purpose)} · ${session.messages} msgs · ${session.status}</div>`;
      if (state.session && state.session.id === session.id) item.classList.add('active');
      item.onclick = () => openSession(session.id);
      list.appendChild(item);
    }
    if (!(data.sessions || []).length) list.innerHTML = '<li class="meta">No sessions yet.</li>';
  } catch (err) { setStatus('Sessions failed: ' + err.message, true); }
}

async function openSession(id) {
  if (state.sending) {
    setStatus('Finish or cancel the running turn before switching sessions.', true);
    return;
  }
  try {
    const data = await (await api('/v1/sessions/' + id)).json();
    state.session = data.session;
    $('purposeBadge').textContent = data.session.purpose;
    $('sessionMeta').innerHTML = `id: ${escape(data.session.id)}<br>workspace: ${escape(data.session.workspace)}<br>status: ${escape(data.session.status)}<br>created: ${escape(data.session.created_at)}`;
    await loadTranscript(id);
    await loadApprovals();
    await loadAudit();
    loadSessions();
  } catch (err) { setStatus('Session failed: ' + err.message, true); }
}

async function loadTranscript(id) {
  try {
    const data = await (await api('/v1/sessions/' + id + '/messages')).json();
    $('log').innerHTML = '';
    for (const stored of data.messages || []) appendMessage(stored.message);
    setStatus(`${(data.messages || []).length} stored messages`);
  } catch (err) { setStatus('Transcript failed: ' + err.message, true); }
}

function appendMessage(message) {
  const role = message.role || 'unknown';
  for (const block of message.blocks || []) {
    if (block.type === 'text') addBlock(role, block.text);
    else if (block.type === 'tool_use') addBlock('tool', `→ ${block.name} ${JSON.stringify(block.input)}`);
    else if (block.type === 'tool_result') addBlock(block.is_error ? 'error' : 'tool', `← ${block.content}`);
  }
}
function addBlock(role, text, id) {
  const node = document.createElement('div');
  node.className = 'msg ' + role;
  node.innerHTML = `<div class="body">${escape(text)}</div>`;
  if (id) node.dataset.id = id;
  $('log').appendChild(node);
  return node;
}
function escape(text) { return String(text).replace(/[&<>"']/g, (ch) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch])); }

$('create').onclick = async () => {
  try {
    const title = $('title').value.trim() || 'session';
    const response = await api('/v1/sessions', { method: 'POST', body: JSON.stringify({ title, purpose: $('purpose').value }) });
    const data = await response.json();
    $('title').value = '';
    await loadSessions();
    await openSession(data.session.id);
  } catch (err) { setStatus('Create failed: ' + err.message, true); }
};

$('send').onclick = async () => {
  if (!state.session) return setStatus('Select a session first.', true);
  const text = $('input').value.trim();
  if (!text || state.sending) return;
  state.sending = true;
  $('input').value = '';
  addBlock('user', text);
  try {
    const response = await api('/v1/sessions/' + state.session.id + '/messages', {
      method: 'POST',
      body: JSON.stringify({ input: text }),
    });
    await consumeStream(response);
    await loadSessions();
    await loadApprovals();
  } catch (err) { addBlock('error', 'Request failed: ' + err.message); }
  state.sending = false;
};

async function consumeStream(response) {
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let current = addBlock('assistant', '');
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let index;
    while ((index = buffer.indexOf('\n\n')) >= 0) {
      const frame = buffer.slice(0, index);
      buffer = buffer.slice(index + 2);
      handleFrame(frame, current);
    }
  }
}
function handleFrame(frame, current) {
  let event = 'message', data = '';
  for (const line of frame.split('\n')) {
    if (line.startsWith('event:')) event = line.slice(6).trim();
    else if (line.startsWith('data:')) data += line.slice(5).trim();
  }
  if (!data || data === 'keepalive') { if (event === 'keepalive') setStatus('streaming…'); return; }
  let payload;
  try { payload = JSON.parse(data); } catch { payload = { type: event, raw: data }; }
  const type = payload.type || event;
  if (type === 'text_delta' || type === 'thinking_delta') {
    current.querySelector('.body').textContent += payload.text || '';
  } else if (type === 'tool_started') {
    current = addBlock('tool', `→ ${payload.tool} ${JSON.stringify(payload.input)}`);
    setTimeout(() => { current = addBlock('assistant', ''); }, 0);
  } else if (type === 'tool_finished') {
    addBlock(payload.is_error ? 'error' : 'tool', `${payload.is_error ? '✗' : '✓'} ${payload.tool} (${payload.duration_ms} ms): ${payload.summary}`);
  } else if (type === 'approval_requested') {
    renderApproval(payload);
  } else if (type === 'error') {
    addBlock('error', payload.code + ': ' + payload.message);
    setStatus('Turn failed: ' + payload.message, true);
  } else if (type === 'turn_started') {
    setStatus('turn ' + payload.turn + ' running');
  } else if (type === 'turn_completed') {
    setStatus(`${payload.steps} steps · ${payload.tool_calls} tool calls`);
    if (payload.text) {
      const assistants = Array.from($('log').querySelectorAll('.msg.assistant'));
      const hasText = assistants.some((node) => node.textContent.trim().length > 0);
      if (!hasText) addBlock('assistant', payload.text);
    }
  }
}

function renderApproval(approval) {
  const node = document.createElement('div');
  node.className = 'approval';
  node.innerHTML = `<strong>Approval ${escape(approval.id)}</strong><div>${escape(approval.tool)} needs ${escape(approval.capability)} on ${escape(approval.resource)}</div><div class="reason">${escape(approval.reason || '')}</div>`;
  const row = document.createElement('div');
  row.className = 'row';
  const approve = document.createElement('button'); approve.textContent = 'Approve'; approve.className = 'primary';
  const deny = document.createElement('button'); deny.textContent = 'Deny';
  approve.onclick = () => decide(approval.id, true, node);
  deny.onclick = () => decide(approval.id, false, node);
  row.append(approve, deny);
  node.appendChild(row);
  $('approvals').appendChild(node);
}
async function decide(id, approve, node) {
  try {
    await api('/v1/approvals/' + id, { method: 'POST', body: JSON.stringify({ decision: approve ? 'approved' : 'denied', reason: approve ? 'approved in UI' : 'denied in UI' }) });
    if (node) node.remove();
  } catch (err) { setStatus('Decision failed: ' + err.message, true); }
}
async function loadApprovals() {
  try {
    const data = await (await api('/v1/approvals?status=pending')).json();
    $('approvals').innerHTML = '';
    for (const approval of data.approvals || []) renderApproval(approval);
  } catch (err) { /* approvals are optional until a session is active */ }
}
async function loadAudit() {
  if (!state.session) return;
  try {
    const data = await (await api('/v1/audit?session_id=' + state.session.id + '&verify=true&limit=100')).json();
    const verification = data.verification || {};
    $('audit').innerHTML = `${(data.entries || []).length} records · ${verification.valid ? 'chain valid' : 'chain invalid'}`
      + (data.entries || []).slice(-8).map((entry) => `<div>${entry.seq} ${escape(entry.action)} ${escape(entry.decision)}</div>`).join('');
  } catch (err) { $('audit').textContent = 'Audit failed: ' + err.message; }
}
$('cancel').onclick = async () => {
  if (!state.session) return;
  try { await api('/v1/sessions/' + state.session.id + '/cancel', { method: 'POST', body: '{}' }); setStatus('cancel requested'); }
  catch (err) { setStatus('Cancel failed: ' + err.message, true); }
};
if (state.token) loadSessions();
</script>
</body>
</html>
"#;
