/* TAKT Studio v2.1 — Stitch 2-Pane Chat-First Agent Studio Client
 * Zero external URLs, single multiplexed fetch()+ReadableStream SSE (/api/events),
 * nonce-locked Click-to-Edit inspector over distinct preview proxy origin,
 * persistent SQLite WAL chat + Undo checkpoints, and live Roast & Heal Arena.
 */
(function () {
  'use strict';

  const qs = new URLSearchParams(window.location.search);
  const TOKEN = qs.get('token') || sessionStorage.getItem('takt_token') || '';
  if (TOKEN) {
    sessionStorage.setItem('takt_token', TOKEN);
    if (qs.has('token')) {
      history.replaceState({}, '', window.location.pathname);
    }
  }

  const state = {
    theme: localStorage.getItem('takt_theme') || 'dark',
    workspace: '',
    projects: [],
    activeProjectId: null,
    activeStageTab: 'preview',
    selectedKit: 'broadcast-bold',
    models: null,
    doctor: null,
    preview: { running: false, url: null, proxy_url: null, proxy_origin: null, inspector_nonce: null },
    inspectMode: false,
    inspectedElement: null,
    mobileViewport: false,
    turns: [],
    checkpoints: [],
    streamingTurnEl: null,
    streamingBuffer: '',
    activeChatJobId: null,
    activeRoastJobId: null,
    lastRoastSvg: '',
    lastProofSvg: '',
    files: [],
    activeFilePath: null,
    pendingPaste: null,
    lastEventId: 0,
    browseDir: '',
  };

  const $ = (id) => document.getElementById(id);

  function toast(msg, ms) {
    const el = $('toast');
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.hidden = true; }, ms || 3200);
  }

  async function api(path, opts) {
    const o = Object.assign({ method: 'GET', headers: {} }, opts || {});
    o.headers = Object.assign({ 'X-Takt-Token': TOKEN }, o.headers);
    if (o.body && typeof o.body !== 'string') {
      o.headers['Content-Type'] = 'application/json';
      o.body = JSON.stringify(o.body);
    }
    const resp = await fetch(path, o);
    const text = await resp.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { raw: text }; }
    if (!resp.ok) {
      throw new Error(data.error || ('HTTP ' + resp.status));
    }
    return data;
  }

  function applyTheme(theme) {
    state.theme = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', state.theme);
    localStorage.setItem('takt_theme', state.theme);
  }

  // ---------------------------------------------------------------------------
  // Single Multiplexed SSE Stream (`fetch` + `ReadableStream` + `X-Takt-Token`)
  // ---------------------------------------------------------------------------
  async function connectEventStream() {
    const statusEl = $('sse-status');
    while (true) {
      try {
        const headers = { 'X-Takt-Token': TOKEN };
        if (state.lastEventId > 0) {
          headers['Last-Event-ID'] = String(state.lastEventId);
        }
        const resp = await fetch('/api/events', { headers });
        if (!resp.ok || !resp.body) {
          throw new Error('SSE HTTP ' + resp.status);
        }
        statusEl.textContent = 'SSE: live';
        const reader = resp.body.getReader();
        const dec = new TextDecoder();
        let buf = '';
        let curId = 0;
        let curEvent = 'message';
        let curData = [];

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let idx;
          while ((idx = buf.indexOf('\n')) >= 0) {
            const line = buf.slice(0, idx).replace(/\r$/, '');
            buf = buf.slice(idx + 1);
            if (line === '') {
              if (curData.length) {
                if (curId > 0) state.lastEventId = curId;
                let parsed = {};
                try { parsed = JSON.parse(curData.join('\n')); } catch (_) {}
                handleSseEvent(curEvent, parsed);
              }
              curId = 0;
              curEvent = 'message';
              curData = [];
            } else if (line.startsWith('id:')) {
              curId = parseInt(line.slice(3).trim(), 10) || 0;
            } else if (line.startsWith('event:')) {
              curEvent = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
              curData.push(line.slice(5).trim());
            }
          }
        }
      } catch (_) {
        statusEl.textContent = 'SSE: reconnecting...';
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
  }

  function handleSseEvent(kind, data) {
    if (kind === 'chat_delta') {
      if (state.streamingTurnEl && (!state.activeChatJobId || data.job_id === state.activeChatJobId)) {
        state.streamingBuffer += data.delta || '';
        state.streamingTurnEl.textContent = state.streamingBuffer;
        const thread = $('chat-thread');
        thread.scrollTop = thread.scrollHeight;
      }
    } else if (kind === 'chat_done') {
      state.streamingTurnEl = null;
      state.streamingBuffer = '';
      state.activeChatJobId = null;
      $('composer-stream-status').textContent = 'Ready';
      $('btn-chat-send').disabled = false;
      loadChatTurns();
      refreshProjects();
      if (state.activeStageTab === 'code') loadFileTree();
      if (state.activeStageTab === 'diff') loadGitDiff();
    } else if (kind === 'chat_error') {
      state.streamingTurnEl = null;
      state.activeChatJobId = null;
      $('composer-stream-status').textContent = 'Error';
      $('btn-chat-send').disabled = false;
      appendLocalAgentNotice('Error: ' + (data.error || 'chat turn failed'), 'err');
    } else if (kind === 'preview_ready') {
      updatePreviewState(data);
    } else if (kind === 'preview_reload') {
      if (state.preview.running) {
        reloadPreviewIframe();
      }
    } else if (kind === 'roast_probe') {
      appendRoastProbeRow(data.probe);
    } else if (kind === 'roast_done') {
      state.activeRoastJobId = null;
      renderRoastDone(data.report, data.card_svg);
    } else if (kind === 'roast_error') {
      state.activeRoastJobId = null;
      $('roast-counters').textContent = 'Failed: ' + (data.error || 'roast error');
      toast('Break It failed: ' + (data.error || 'unknown error'));
    } else if (kind === 'job_event') {
      const ev = data.event || {};
      if (ev.message) {
        $('composer-stream-status').textContent = ev.message.slice(0, 64);
      }
      if (ev.stage && ev.stage !== 'start' && state.activeProjectId) {
        if (ev.stage === 'done' || ev.stage === 'verify' || ev.stage === 'coding') {
          appendCompactJobChip(ev.stage, ev.message);
        }
      }
    } else if (kind === 'job_finish') {
      $('composer-stream-status').textContent = data.ok ? 'Done' : 'Paused';
      refreshProjects();
      if (state.activeStageTab === 'guards') renderGuardsTab();
      if (state.activeStageTab === 'code') loadFileTree();
    }
  }

  // ---------------------------------------------------------------------------
  // Bootstrap & Core Data Refresh
  // ---------------------------------------------------------------------------
  async function bootstrap() {
    applyTheme(state.theme);
    await Promise.all([
      refreshWorkspaceAndProjects(),
      refreshModels(),
      refreshDoctor(),
      loadDesignKits(),
      refreshPreviewStatus(),
      refreshCapabilitiesBadge(),
    ]);
    connectEventStream();
  }

  async function refreshWorkspaceAndProjects() {
    const [ws, pr, gs] = await Promise.all([
      api('/api/workspace'),
      api('/api/projects'),
      api('/api/git/status').catch(() => ({})),
    ]);
    state.workspace = ws.path || ws.current || ws.workspace || '';
    state.browseDir = state.workspace;
    state.projects = pr.projects || [];
    updateTopFolderLabel(state.workspace, gs);
    renderWorkspacesRail();
    if (state.activeProjectId) {
      const stillExists = state.projects.some((p) => p.id === state.activeProjectId);
      if (!stillExists) state.activeProjectId = null;
    }
    if (state.activeProjectId) {
      showWorkspaceView();
    } else if (state.projects.length > 0 && !$('view-workspace').hidden) {
      selectProject(state.projects[0].id);
    }
  }

  async function refreshProjects() {
    const pr = await api('/api/projects');
    state.projects = pr.projects || [];
    renderWorkspacesRail();
    updateActiveProjectHeader();
    if (state.activeStageTab === 'guards') renderGuardsTab();
  }

  function updateTopFolderLabel(wsPath, git) {
    const base = (wsPath || '').split(/[\\/]/).filter(Boolean).pop() || 'Open Folder';
    const g = git || {};
    const branch = g.is_repo && g.branch ? ' / ' + g.branch : '';
    const changedN = (g.dirty_files || g.changed || []).length;
    const changed = changedN > 0 ? ' • ' + changedN + ' changes' : '';
    $('top-folder-label').textContent = base + branch + changed;
  }

  function renderWorkspacesRail() {
    const list = $('rail-project-list');
    list.innerHTML = '';

    // Always allow working directly on the open workspace folder itself (zero-config repo mode!)
    const wsName = (state.workspace || 'Current Folder').split(/[\\/]/).filter(Boolean).pop() || 'Current Folder';
    const wsBtn = document.createElement('button');
    wsBtn.type = 'button';
    wsBtn.className = 'rail-item' + (!state.activeProjectId && !$('view-workspace').hidden ? ' active' : '');
    wsBtn.innerHTML =
      '<div style="min-width:0"><div class="rail-item-name">' + esc(wsName) + '</div>' +
      '<div class="rail-item-sub mono">local folder</div></div>' +
      '<span class="rail-badge mono">repo</span>';
    wsBtn.onclick = () => openRawWorkspaceMode();
    list.appendChild(wsBtn);

    for (const p of state.projects) {
      const total = (p.milestones || []).length;
      const locked = (p.milestones || []).filter((m) => m.status === 'accepted').length;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'rail-item' + (state.activeProjectId === p.id ? ' active' : '');
      btn.innerHTML =
        '<div style="min-width:0"><div class="rail-item-name">' + esc(p.name) + '</div>' +
        '<div class="rail-item-sub mono">' + esc(p.stack) + '</div></div>' +
        '<span class="rail-badge mono' + (total > 0 && locked === total ? ' ok' : '') + '">' + locked + '/' + total + '</span>';
      btn.onclick = () => selectProject(p.id);
      list.appendChild(btn);
    }
  }

  function openRawWorkspaceMode() {
    state.activeProjectId = null;
    showWorkspaceView();
    updateActiveProjectHeader();
    loadChatTurns();
    loadFileTree();
    renderWorkspacesRail();
  }

  function selectProject(id) {
    state.activeProjectId = id;
    showWorkspaceView();
    updateActiveProjectHeader();
    loadChatTurns();
    loadFileTree();
    renderWorkspacesRail();
    if (state.activeStageTab === 'guards') renderGuardsTab();
    if (state.activeStageTab === 'diff') loadGitDiff();
  }

  function showFirstLaunchView() {
    $('view-first-launch').hidden = false;
    $('view-workspace').hidden = true;
    renderWorkspacesRail();
  }

  function showWorkspaceView() {
    $('view-first-launch').hidden = true;
    $('view-workspace').hidden = false;
  }

  function activeProject() {
    return state.projects.find((p) => p.id === state.activeProjectId) || null;
  }

  function updateActiveProjectHeader() {
    const p = activeProject();
    if (p) {
      const total = (p.milestones || []).length;
      const locked = (p.milestones || []).filter((m) => m.status === 'accepted').length;
      $('active-proj-name').textContent = p.name;
      const badge = $('active-proj-badge');
      badge.textContent = locked + '/' + total + ' BLAKE3 locked';
      badge.className = 'rail-badge mono' + (total > 0 && locked === total ? ' ok' : '');
    } else {
      const wsName = (state.workspace || 'Workspace').split(/[\\/]/).filter(Boolean).pop() || 'Workspace';
      $('active-proj-name').textContent = wsName;
      $('active-proj-badge').textContent = 'local repo';
      $('active-proj-badge').className = 'rail-badge mono';
    }
  }

  async function refreshModels() {
    try {
      const m = await api('/api/models');
      state.models = m;
      const g1 = (m.gears && m.gears.gear1_local) || {};
      $('top-model-label').textContent = (g1.model || 'local').slice(0, 22);
      const webOn = !!m.web_enabled;
      const llmLocal = m.llm_egress !== 'cloud_allowed';
      const airGapped = !!m.air_gapped;
      const btn = $('btn-web-toggle');
      btn.className = 'pill ' + (airGapped ? 'pill-warning' : (webOn ? 'pill-verified' : ''));
      $('web-dot').className = 'dot ' + (airGapped ? 'dot-amber' : (webOn ? 'dot-green' : 'dot-red'));
      $('web-label').textContent = airGapped ? 'Air-Gapped' : (webOn ? 'Web On' : 'Web Off');
      $('airgap-label').textContent = llmLocal ? 'Local LLM' : 'Cloud LLM';
    } catch (_) {}
  }

  async function refreshDoctor() {
    try {
      const d = await api('/api/doctor');
      state.doctor = d;
      const gpus = (d.gpus && d.gpus.length) ? (d.gpus[0].name + ' ' + Math.round(d.gpus[0].vram_total_mb / 1024) + 'GB') : (Math.round((d.ram_total_mb || 0) / 1024) + 'GB RAM');
      const br = d.browser && d.browser.ready ? 'Chrome CDP OK' : 'NO BROWSER';
      $('doctor-summary').textContent = gpus + ' · ' + br;
    } catch (_) {}
  }

  async function loadDesignKits() {
    try {
      const res = await api('/api/design-kits');
      const kits = res.kits || [];
      const wrap = $('hero-kit-pills');
      wrap.innerHTML = '';
      for (const k of kits) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'kit-pill' + (state.selectedKit === k.id ? ' active' : '');
        const sw = (k.swatches && k.swatches[0]) || '#10B981';
        btn.innerHTML = '<span class="kit-swatch" style="background:' + esc(sw) + '"></span><span>' + esc(k.label) + '</span>';
        btn.title = k.summary || '';
        btn.onclick = () => {
          state.selectedKit = k.id;
          $('chat-kit-select').value = k.id;
          loadDesignKits();
        };
        wrap.appendChild(btn);
      }
    } catch (_) {}
  }

  async function refreshCapabilitiesBadge() {
    try {
      const caps = await api('/api/capabilities');
      const activeC = (caps.connectors || []).filter((c) => c.mode !== 'off').length;
      const activeS = (caps.skills || []).filter((s) => s.mode !== 'off').length;
      $('top-caps-label').textContent = '@ Skills (' + activeS + ') & MCP (' + activeC + ')';
    } catch (_) {}
  }

  // ---------------------------------------------------------------------------
  // Persistent Conversational Agent Thread & Surgical Edits
  // ---------------------------------------------------------------------------
  async function loadChatTurns() {
    const q = state.activeProjectId ? '?project=' + encodeURIComponent(state.activeProjectId) : '';
    try {
      const data = await api('/api/chat/turns' + q);
      state.turns = data.turns || [];
      state.checkpoints = data.checkpoints || [];
      renderChatThread();
      const undoBtn = $('btn-undo-checkpoint');
      if (state.checkpoints.length > 0) {
        undoBtn.hidden = false;
        undoBtn.title = 'Restore checkpoint ' + state.checkpoints[0].id + ' (' + state.checkpoints[0].label + ')';
      } else {
        undoBtn.hidden = true;
      }
    } catch (_) {}
  }

  function renderChatThread() {
    const thread = $('chat-thread');
    thread.innerHTML = '';
    if (!state.turns.length) {
      const p = activeProject();
      const empty = document.createElement('div');
      empty.className = 'msg-agent';
      empty.innerHTML =
        '<div class="msg-agent-head"><span class="agent-avatar">T</span><span>TAKT Agent</span></div>' +
        '<div class="msg-body">' +
        esc(p
          ? ('Ready on "' + p.name + '". Ask for surgical UI/code edits, click Inspect (V) on the live preview to target any element, or hit Break It to stress-test.')
          : 'Working directly on the open local folder. Ask for surgical edits, paste MCP JSON / SKILL.md, or hit Break It for an instant Vibe-Code Autopsy.') +
        '</div>';
      thread.appendChild(empty);
      return;
    }

    for (const t of state.turns) {
      if (t.role === 'user') {
        const div = document.createElement('div');
        div.className = 'msg-user';
        div.textContent = t.content;
        thread.appendChild(div);
      } else {
        const wrap = document.createElement('div');
        wrap.className = 'msg-agent';
        const chkHtml = t.checkpoint_id
          ? '<span class="mono" style="font-size:11px;color:var(--primary)">· ' + esc(t.checkpoint_id) + '</span>'
          : '';
        let chipsHtml = '';
        if (t.chips && t.chips.length) {
          chipsHtml = '<div class="chip-stack">' + t.chips.map((c) => {
            const cls = c.status === 'ok' ? ' ok' : (c.status === 'error' ? ' err' : (c.kind === 'skill' ? ' warn' : ''));
            return '<span class="action-chip mono' + cls + '" title="' + esc(c.detail || '') + '">' + esc(c.label) + '</span>';
          }).join('') + '</div>';
        }
        wrap.innerHTML =
          '<div class="msg-agent-head"><span class="agent-avatar">T</span><span>TAKT Agent</span>' + chkHtml + '</div>' +
          '<div class="msg-body">' + esc(t.content) + '</div>' + chipsHtml;
        thread.appendChild(wrap);
      }
    }
    thread.scrollTop = thread.scrollHeight;
  }

  function appendLocalAgentNotice(text, cls) {
    const thread = $('chat-thread');
    const wrap = document.createElement('div');
    wrap.className = 'msg-agent';
    wrap.innerHTML = '<div class="chip-stack"><span class="action-chip mono ' + (cls || '') + '">' + esc(text) + '</span></div>';
    thread.appendChild(wrap);
    thread.scrollTop = thread.scrollHeight;
  }

  function appendCompactJobChip(stage, msg) {
    const cls = stage === 'done' ? 'ok' : (stage === 'error' ? 'err' : 'warn');
    appendLocalAgentNotice('[' + stage + '] ' + msg, cls);
  }

  function looksLikePasteInstall(text) {
    const t = (text || '').trim();
    if (t.startsWith('{') && (t.includes('"mcpServers"') || t.includes('"command"') || t.includes('"serverUrl"'))) {
      return true;
    }
    if (t.startsWith('---\n') && t.includes('\n---\n')) {
      return true;
    }
    return false;
  }

  async function sendChatMessage(overrideText) {
    const input = $('chat-input');
    const text = (overrideText !== undefined ? overrideText : input.value).trim();
    if (!text) return;

    // Intercept pasted MCP JSON or SKILL.md -> show Hash-Pinned BLAKE3 Approval Card in-chat!
    if (looksLikePasteInstall(text)) {
      input.value = '';
      await previewPasteInSlot(text, 'global', $('chat-approval-slot'));
      return;
    }

    if (text === '/roast' || text === '/break') {
      input.value = '';
      switchStageTab('breakit');
      await triggerRoast(false);
      return;
    }

    if (text.startsWith('/goal')) {
      input.value = '';
      const obj = text.slice(5).trim();
      if (obj) {
        try {
          await api('/api/goals', {
            method: 'POST',
            body: { project_id: state.activeProjectId, objective: obj, max_hours: 72, max_cost_usd: 25 },
          });
          toast('Created transactional /goal in .takt/goals.db');
        } catch (e) { toast(e.message); }
      }
      await openGoalsDrawer();
      return;
    }

    if (overrideText === undefined) input.value = '';
    const thread = $('chat-thread');
    const userDiv = document.createElement('div');
    userDiv.className = 'msg-user';
    userDiv.textContent = text;
    thread.appendChild(userDiv);

    const agentWrap = document.createElement('div');
    agentWrap.className = 'msg-agent';
    agentWrap.innerHTML = '<div class="msg-agent-head"><span class="agent-avatar">T</span><span>TAKT Agent</span><span class="mono" style="font-size:11px;color:var(--warning)">streaming...</span></div>';
    const bodyEl = document.createElement('div');
    bodyEl.className = 'msg-body';
    bodyEl.textContent = '';
    agentWrap.appendChild(bodyEl);
    thread.appendChild(agentWrap);
    thread.scrollTop = thread.scrollHeight;

    state.streamingTurnEl = bodyEl;
    state.streamingBuffer = '';
    $('composer-stream-status').textContent = 'Streaming...';
    $('btn-chat-send').disabled = true;

    const payload = {
      project_id: state.activeProjectId,
      message: text,
      design_kit: $('chat-kit-select').value,
      inspected_element: state.inspectedElement,
    };
    clearInspectedElement();

    try {
      const res = await api('/api/chat/send', { method: 'POST', body: payload });
      state.activeChatJobId = res.job_id;
    } catch (e) {
      state.streamingTurnEl = null;
      $('btn-chat-send').disabled = false;
      $('composer-stream-status').textContent = 'Error';
      bodyEl.textContent = 'Error: ' + e.message;
    }
  }

  async function undoLastCheckpoint() {
    if (!state.checkpoints.length) return;
    const chk = state.checkpoints[0];
    try {
      const res = await api('/api/chat/undo', {
        method: 'POST',
        body: { project_id: state.activeProjectId, checkpoint_id: chk.id },
      });
      toast('Restored checkpoint ' + chk.id + ' (' + res.restored_files + ' files)');
      if (state.activeStageTab === 'code') loadFileTree();
      if (state.activeStageTab === 'diff') loadGitDiff();
    } catch (e) {
      toast('Undo failed: ' + e.message);
    }
  }

  // ---------------------------------------------------------------------------
  // Isolated Preview & Nonce-Locked Click-to-Edit (`V`) Over Distinct Proxy Origin
  // ---------------------------------------------------------------------------
  async function refreshPreviewStatus() {
    try {
      const st = await api('/api/preview/status');
      updatePreviewState(st);
    } catch (_) {}
  }

  function updatePreviewState(st) {
    state.preview = Object.assign({ running: false }, st || {});
    const iframe = $('preview-iframe');
    const empty = $('preview-empty');
    const badge = $('preview-url-badge');
    const btn = $('btn-preview-launch');

    if (state.preview.running && state.preview.proxy_url) {
      badge.textContent = ':' + state.preview.port;
      btn.textContent = 'Stop';
      btn.className = 'pill pill-warning';
      empty.hidden = true;
      iframe.hidden = false;
      const targetSrc = state.preview.proxy_url + '?t=' + Date.now();
      if (iframe.getAttribute('data-base') !== state.preview.proxy_url) {
        iframe.setAttribute('data-base', state.preview.proxy_url);
        iframe.src = targetSrc;
      }
    } else {
      badge.textContent = 'stopped';
      btn.textContent = 'Launch';
      btn.className = 'pill pill-verified';
      empty.hidden = false;
      iframe.hidden = true;
      iframe.removeAttribute('data-base');
      iframe.src = 'about:blank';
    }
  }

  function reloadPreviewIframe() {
    const iframe = $('preview-iframe');
    if (state.preview.running && state.preview.proxy_url) {
      iframe.src = state.preview.proxy_url + '?t=' + Date.now();
    }
  }

  async function togglePreviewStartStop() {
    if (state.preview.running) {
      await api('/api/preview/stop', { method: 'POST', body: {} });
      updatePreviewState({ running: false });
      toast('Preview stopped');
      return;
    }
    toast('Launching live preview directly on host (unsandboxed)...');
    try {
      let res;
      if (state.activeProjectId) {
        res = await api('/api/projects/' + encodeURIComponent(state.activeProjectId) + '/preview/start', { method: 'POST', body: {} });
      } else {
        res = await api('/api/preview/start-workspace', { method: 'POST', body: {} });
      }
      updatePreviewState(res);
      toast('Live preview running on host (unsandboxed) via loopback proxy');
    } catch (e) {
      toast('Launch failed: ' + e.message);
    }
  }

  function setInspectMode(on) {
    state.inspectMode = !!on;
    const btn = $('btn-inspect-mode');
    btn.classList.toggle('active', state.inspectMode);
    btn.textContent = state.inspectMode ? 'Inspecting (V)' : 'Inspect (V)';
    const iframe = $('preview-iframe');
    if (iframe && iframe.contentWindow && state.preview.proxy_origin && state.preview.inspector_nonce) {
      iframe.contentWindow.postMessage({
        type: 'takt:inspect:toggle',
        nonce: state.preview.inspector_nonce,
        enabled: state.inspectMode,
      }, state.preview.proxy_origin);
    }
  }

  function clearInspectedElement() {
    state.inspectedElement = null;
    $('chip-inspect-target').hidden = true;
    $('inspect-popover').hidden = true;
  }

  // Strictly verify BOTH origin (distinct preview proxy origin) AND cryptographic nonce!
  window.addEventListener('message', (ev) => {
    if (!state.preview.proxy_origin || ev.origin !== state.preview.proxy_origin) return;
    const d = ev.data;
    if (!d || d.nonce !== state.preview.inspector_nonce) return;
    if (d.type === 'takt:inspect:select') {
      state.inspectedElement = {
        selector: d.selector || '',
        tag: d.tag || '',
        text: d.text || '',
        html_snippet: d.htmlSnippet || '',
      };
      $('chip-inspect-text').textContent = 'Target ' + state.inspectedElement.selector;
      $('chip-inspect-target').hidden = false;
      $('inspect-pop-selector').textContent = 'Click-to-Edit · ' + state.inspectedElement.selector;
      $('inspect-pop-snippet').textContent = state.inspectedElement.text || state.inspectedElement.html_snippet;
      $('inspect-pop-input').value = '';
      $('inspect-popover').hidden = false;
      $('inspect-pop-input').focus();
      setInspectMode(false);
    }
  });

  // ---------------------------------------------------------------------------
  // Stage Tabs: Code, Diff, Guards & Proof, Break It Arena
  // ---------------------------------------------------------------------------
  function switchStageTab(tab) {
    state.activeStageTab = tab;
    document.querySelectorAll('[data-stage-tab]').forEach((b) => {
      const active = b.getAttribute('data-stage-tab') === tab;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    $('stage-preview').hidden = tab !== 'preview';
    $('stage-code').hidden = tab !== 'code';
    $('stage-diff').hidden = tab !== 'diff';
    $('stage-guards').hidden = tab !== 'guards';
    $('stage-breakit').hidden = tab !== 'breakit';

    if (tab === 'code') loadFileTree();
    if (tab === 'diff') loadGitDiff();
    if (tab === 'guards') renderGuardsTab();
  }

  async function loadFileTree() {
    const q = state.activeProjectId ? '?project=' + encodeURIComponent(state.activeProjectId) : '';
    try {
      const res = await api('/api/fs/tree' + q);
      state.files = res.files || [];
      const tree = $('code-file-tree');
      tree.innerHTML = '';
      for (const f of state.files) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'file-row mono' + (state.activeFilePath === f.path ? ' active' : '');
        btn.textContent = f.path;
        btn.onclick = () => openCodeFile(f.path);
        tree.appendChild(btn);
      }
      if (!state.activeFilePath && state.files.length) {
        const first = state.files.find((x) => /\.(py|mjs|js|ts|rs|html)$/.test(x.path)) || state.files[0];
        if (first) openCodeFile(first.path);
      }
    } catch (_) {}
  }

  async function openCodeFile(relPath) {
    state.activeFilePath = relPath;
    const q = '?path=' + encodeURIComponent(relPath) + (state.activeProjectId ? '&project=' + encodeURIComponent(state.activeProjectId) : '');
    try {
      const res = await api('/api/fs/file' + q);
      $('code-active-path').textContent = relPath;
      $('code-editor').value = res.content || '';
      document.querySelectorAll('#code-file-tree .file-row').forEach((b) => {
        b.classList.toggle('active', b.textContent === relPath);
      });
    } catch (e) {
      toast('Cannot open file: ' + e.message);
    }
  }

  async function saveActiveCodeFile() {
    if (!state.activeFilePath) return;
    try {
      await api('/api/fs/file', {
        method: 'PUT',
        body: {
          project: state.activeProjectId,
          path: state.activeFilePath,
          content: $('code-editor').value,
        },
      });
      toast('Saved ' + state.activeFilePath);
      reloadPreviewIframe();
    } catch (e) {
      toast('Save failed: ' + e.message);
    }
  }

  async function loadGitDiff() {
    const q = state.activeProjectId ? '?project=' + encodeURIComponent(state.activeProjectId) : '';
    try {
      const res = await api('/api/git/diff' + q);
      const raw = (res.diff || '').trim();
      const pre = $('diff-output');
      if (!raw) {
        pre.textContent = res.is_repo ? 'Working tree is clean (0 unstaged changes).' : 'Not a Git repository yet.';
        return;
      }
      pre.innerHTML = raw.split('\n').map((line) => {
        if (line.startsWith('+') && !line.startsWith('+++')) return '<span class="diff-add">' + esc(line) + '</span>';
        if (line.startsWith('-') && !line.startsWith('---')) return '<span class="diff-del">' + esc(line) + '</span>';
        if (line.startsWith('@@')) return '<span class="diff-hunk">' + esc(line) + '</span>';
        return esc(line);
      }).join('\n');
    } catch (e) {
      $('diff-output').textContent = 'Diff unavailable: ' + e.message;
    }
  }

  async function renderGuardsTab() {
    const p = activeProject();
    const list = $('milestones-list');
    list.innerHTML = '';
    if (!p) {
      list.innerHTML = '<div style="font-size:13px;color:var(--on-surface-var)">This is a raw local folder without TAKT milestone bricks. Use the Break It tab for zero-config hostile verification &amp; BLAKE3 sealing!</div>';
      $('proof-card-svg').innerHTML = '';
      return;
    }
    for (const m of (p.milestones || [])) {
      const ok = m.status === 'accepted';
      const card = document.createElement('div');
      card.className = 'card';
      card.style.background = 'var(--surface-low)';
      card.innerHTML =
        '<div class="card-row">' +
        '<div><strong class="mono">' + esc(m.id) + '</strong> · ' + esc(m.title) + '</div>' +
        '<div style="display:flex;gap:6px;align-items:center">' +
        '<span class="action-chip mono' + (ok ? ' ok' : '') + '">' + esc(m.status) + '</span>' +
        '<button class="pill" style="height:26px;font-size:11.5px" data-build-mid="' + esc(m.id) + '" type="button">' + (ok ? 'Re-verify' : 'Build &amp; Lock') + '</button>' +
        '</div></div>' +
        '<div style="font-size:12px;color:var(--on-surface-var)">' + esc(m.goal) + '</div>' +
        (m.guard_hash ? '<div class="mono" style="font-size:11px;color:var(--verified-fg)">BLAKE3: ' + esc(m.guard_hash.slice(0, 24)) + '...</div>' : '');
      list.appendChild(card);
    }
    list.querySelectorAll('[data-build-mid]').forEach((b) => {
      b.onclick = async () => {
        const mid = b.getAttribute('data-build-mid');
        try {
          await api('/api/projects/' + encodeURIComponent(p.id) + '/milestones/' + encodeURIComponent(mid) + '/build', { method: 'POST', body: {} });
          toast('Started self-healing build for ' + mid);
        } catch (e) { toast(e.message); }
      };
    });
    try {
      const card = await api('/api/projects/' + encodeURIComponent(p.id) + '/proof-card');
      state.lastProofSvg = card.svg || '';
      $('proof-card-svg').innerHTML = state.lastProofSvg;
    } catch (_) {}
  }

  // ---------------------------------------------------------------------------
  // Break It / Roast & Heal Any Vibe-Coded App
  // ---------------------------------------------------------------------------
  async function triggerRoast(heal) {
    showWorkspaceView();
    switchStageTab('breakit');
    $('roast-probe-feed').innerHTML = '';
    $('roast-counters').textContent = heal ? 'Auto-Healing & re-attacking...' : 'Attacking live routes...';
    $('arena-banner').className = 'arena-banner';
    $('arena-headline').textContent = heal ? 'Auto-Healing & Sealing BLAKE3 Proof...' : 'Running Live Break It Autopsy...';
    try {
      const ep = heal ? '/api/roast/heal' : '/api/roast';
      const res = await api(ep, { method: 'POST', body: { project_id: state.activeProjectId } });
      state.activeRoastJobId = res.job_id;
    } catch (e) {
      $('roast-counters').textContent = 'Error: ' + e.message;
      toast('Break It failed: ' + e.message);
    }
  }

  function appendRoastProbeRow(probe) {
    if (!probe) return;
    const feed = $('roast-probe-feed');
    const row = document.createElement('div');
    row.className = 'probe-row' + (probe.survived ? '' : ' fail');
    row.innerHTML =
      '<span>' + esc(probe.method + ' ' + probe.path + ' · ' + probe.label) + '</span>' +
      '<span>' + (probe.survived ? 'OK (' + esc(probe.outcome) + ')' : 'CRACK: ' + esc(probe.outcome)) + '</span>';
    feed.prepend(row);
    $('roast-counters').textContent = 'Attack ' + probe.index + '/' + probe.total;
  }

  function renderRoastDone(rep, svg) {
    if (!rep) return;
    const clean = rep.escapes_found === 0;
    const banner = $('arena-banner');
    banner.className = 'arena-banner ' + (clean ? 'emerald' : 'crimson');
    $('arena-headline').textContent = clean
      ? (rep.attacks_ran + '/' + rep.attacks_ran + ' Attacks Survived · 0 Escapes · BLAKE3 Sealed')
      : (rep.escapes_found + ' Escape(s) Caught in Live Break It');
    const brNote = rep.browser_verdict === 'DEGRADED_NO_BROWSER'
      ? ' · DEGRADED_NO_BROWSER (install Chrome/Edge for live DOM checks)'
      : (' · Chrome CDP: ' + rep.browser_verdict);
    $('arena-sub').textContent = rep.project_name + ' (' + rep.stack + ')' + brNote;
    $('roast-counters').textContent = rep.attacks_ran + ' attacks · ' + rep.escapes_found + ' escapes · ' + rep.duration_ms + ' ms';
    $('btn-run-roast-heal').hidden = clean;
    state.lastRoastSvg = svg || '';
    if (state.lastRoastSvg) {
      $('roast-card-wrap').innerHTML = state.lastRoastSvg;
      $('roast-card-wrap').hidden = false;
      $('btn-download-roast-svg').hidden = false;
    }
  }

  function downloadSvg(svgText, filename) {
    if (!svgText) return;
    const blob = new Blob([svgText], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---------------------------------------------------------------------------
  // First-Launch Quick Ship Builder
  // ---------------------------------------------------------------------------
  async function startQuickShipFromHero() {
    const prompt = $('hero-prompt').value.trim();
    if (!prompt) {
      toast('Describe what you want to build first');
      return;
    }
    if (looksLikePasteInstall(prompt)) {
      openSkillsDrawer();
      $('paste-cap-input').value = prompt;
      await previewPasteInSlot(prompt, 'global', $('drawer-approval-slot'));
      return;
    }
    const stack = $('hero-stack').value;
    try {
      toast('Starting verified Quick Ship...');
      const res = await api('/api/projects/quick-ship', {
        method: 'POST',
        body: { goal: prompt, stack, auto_build: true },
      });
      $('hero-prompt').value = '';
      await refreshProjects();
      if (res.project && res.project.id) {
        selectProject(res.project.id);
        switchStageTab('guards');
        appendLocalAgentNotice('Quick Ship launched for ' + res.project.name + ' (' + state.selectedKit + ')', 'ok');
      }
    } catch (e) {
      toast('Quick Ship failed: ' + e.message);
    }
  }

  // ---------------------------------------------------------------------------
  // Hash-Pinned Paste-to-Install Approval Cards (MCP JSON / SKILL.md)
  // ---------------------------------------------------------------------------
  async function previewPasteInSlot(raw, scope, slotEl) {
    try {
      const prev = await api('/api/capabilities/paste-preview', {
        method: 'POST',
        body: { content: raw, scope: scope || 'global' },
      });
      state.pendingPaste = { content: raw, scope: scope || 'global', hash: prev.approval_hash };
      const summaryLines = (prev.items || []).map((it) => {
        if (prev.kind === 'mcp') {
          return it.name + ': ' + (it.command ? (it.command + ' ' + (it.args || []).join(' ')) : (it.url || ''));
        }
        return 'Skill @' + it.id + ' (' + it.name + ') · triggers: ' + (it.triggers || []).join(', ');
      }).join('\n');

      slotEl.hidden = false;
      slotEl.innerHTML =
        '<div class="approval-card">' +
        '<div class="card-row"><strong>Approval Required · ' + esc(prev.kind.toUpperCase()) + ' (' + prev.count + ')</strong>' +
        '<span class="action-chip warn mono">BLAKE3 pinned</span></div>' +
        '<div class="approval-code mono">' + esc(summaryLines) + '</div>' +
        '<div class="mono" style="font-size:11px;color:var(--on-surface-var)">Hash: ' + esc(prev.approval_hash.slice(0, 24)) + '...</div>' +
        '<div style="display:flex;gap:8px">' +
        '<button id="btn-approve-paste-now" class="pill pill-primary" style="height:30px" type="button">Allow &amp; Attach</button>' +
        '<button id="btn-cancel-paste-now" class="pill" style="height:30px" type="button">Cancel</button>' +
        '</div></div>';

      slotEl.querySelector('#btn-approve-paste-now').onclick = async () => {
        try {
          const ins = await api('/api/capabilities/paste-install', {
            method: 'POST',
            body: {
              content: state.pendingPaste.content,
              approved_hash: state.pendingPaste.hash,
              scope: state.pendingPaste.scope,
              project_id: state.activeProjectId,
            },
          });
          slotEl.hidden = true;
          slotEl.innerHTML = '';
          toast('Attached ' + (ins.installed || []).join(', ') + ' (hash verified)');
          refreshCapabilitiesBadge();
          if (!$('skills-drawer').hidden) loadSkillsDrawerContent();
        } catch (e) {
          toast('Install refused: ' + e.message);
        }
      };
      slotEl.querySelector('#btn-cancel-paste-now').onclick = () => {
        slotEl.hidden = true;
        slotEl.innerHTML = '';
      };
    } catch (e) {
      toast('Invalid MCP/Skill snippet: ' + e.message);
    }
  }

  // ---------------------------------------------------------------------------
  // Popovers & Drawers (Folder/Git Popover, Skills Drawer, Settings Modal)
  // ---------------------------------------------------------------------------
  function closeAllOverlays() {
    $('overlay-backdrop').hidden = true;
    $('folder-popover').hidden = true;
    $('skills-drawer').hidden = true;
    $('memory-drawer').hidden = true;
    $('goals-drawer').hidden = true;
    $('demo-drawer').hidden = true;
    $('settings-modal').hidden = true;
    $('feature-modal').hidden = true;
  }

  async function openFolderPopover() {
    closeAllOverlays();
    $('overlay-backdrop').hidden = false;
    $('folder-popover').hidden = false;
    await browseFolderPath(state.workspace || '');
    await Promise.all([loadPopoverGitStatus(), loadPopoverGitBranches()]);
  }

  async function browseFolderPath(pathStr) {
    try {
      const q = pathStr ? '?path=' + encodeURIComponent(pathStr) : '';
      const res = await api('/api/fs/browse' + q);
      state.browseDir = res.path || res.current || pathStr;
      $('folder-path-input').value = state.browseDir;
      const drivesWrap = $('folder-drives');
      drivesWrap.innerHTML = '';
      for (const d of (res.drives || [])) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'pill mono';
        b.style.height = '24px';
        b.style.fontSize = '11px';
        b.textContent = d;
        b.onclick = () => browseFolderPath(d);
        drivesWrap.appendChild(b);
      }
      const list = $('folder-entries');
      list.innerHTML = '';
      const dirs = res.folders || (res.entries || []).filter((x) => x.is_dir);
      for (const e of dirs.slice(0, 40)) {
        const row = document.createElement('div');
        row.className = 'card-row';
        row.style.padding = '5px 8px';
        row.style.borderRadius = '8px';
        row.style.background = 'var(--surface-container)';
        row.innerHTML =
          '<button type="button" class="mono" style="text-align:left;font-size:12px;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' +
          ((e.is_takt_project || e.has_takt) ? '&#9733; ' : '') + esc(e.name) + (e.is_git ? ' (git)' : '') + '</button>' +
          '<button type="button" class="pill" style="height:24px;font-size:11px;padding:0 8px">Use</button>';
        row.children[0].onclick = () => browseFolderPath(e.path);
        row.children[1].onclick = async () => {
          await api('/api/workspace', { method: 'POST', body: { path: e.path } });
          closeAllOverlays();
          state.activeProjectId = null;
          await refreshWorkspaceAndProjects();
          openRawWorkspaceMode();
          toast('Opened ' + e.name);
        };
        list.appendChild(row);
      }
    } catch (e) {
      toast('Browse error: ' + e.message);
    }
  }

  async function loadPopoverGitStatus() {
    const q = state.activeProjectId ? '?project=' + encodeURIComponent(state.activeProjectId) : '';
    try {
      const gs = await api('/api/git/status' + q);
      $('git-branch-pill').textContent = gs.is_repo ? (gs.branch || 'main') : 'no git repo';
      const wrap = $('git-changed-list');
      wrap.innerHTML = '';
      const files = gs.dirty_files || gs.changed || [];
      if (!files.length) {
        wrap.innerHTML = '<div style="color:var(--on-surface-var)">Clean working tree (0 modified files).</div>';
        return;
      }
      for (const f of files.slice(0, 18)) {
        const div = document.createElement('div');
        div.className = 'card-row mono';
        div.style.padding = '5px 8px';
        div.style.borderRadius = '7px';
        div.style.background = 'var(--surface-low)';
        div.innerHTML = '<span>' + esc(f.path || f) + '</span><span style="color:var(--warning)">' + esc(f.code || f.status || 'M') + '</span>';
        wrap.appendChild(div);
      }
    } catch (_) {}
  }

  async function loadPopoverGitBranches() {
    const q = state.activeProjectId ? '?project=' + encodeURIComponent(state.activeProjectId) : '';
    try {
      const data = await api('/api/git/branches' + q);
      const pills = $('git-branches-pills');
      pills.innerHTML = '';
      for (const b of (data.branches || []).slice(0, 8)) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'pill mono' + (b.current ? ' pill-verified' : '');
        btn.style.height = '24px';
        btn.style.fontSize = '11px';
        btn.textContent = (b.current ? '* ' : '') + b.name;
        btn.onclick = async () => {
          if (b.current) return;
          await api('/api/git/checkout', {
            method: 'POST',
            body: { project_id: state.activeProjectId, branch: b.name, create: false },
          });
          toast('Switched to branch ' + b.name);
          await Promise.all([loadPopoverGitStatus(), loadPopoverGitBranches(), refreshWorkspaceAndProjects()]);
        };
        pills.appendChild(btn);
      }
      const wts = $('git-worktrees-list');
      wts.innerHTML = '';
      for (const wt of (data.worktrees || []).slice(0, 5)) {
        const row = document.createElement('div');
        row.className = 'card-row mono';
        row.style.padding = '4px 8px';
        row.style.borderRadius = '6px';
        row.style.background = 'var(--surface-container)';
        row.innerHTML = '<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(wt.branch) + ' · ' + esc(wt.path) + '</span>';
        wts.appendChild(row);
      }
    } catch (_) {}
  }

  // ---------------------------------------------------------------------------
  // 30-Second Zero-Key Demo, Opt-In Guard Packs & Escape Board (v3.0)
  // ---------------------------------------------------------------------------
  async function openDemoDrawer(autoRun) {
    closeAllOverlays();
    $('overlay-backdrop').hidden = false;
    $('demo-drawer').hidden = false;
    await loadDemoBoardAndPacks();
    if (autoRun) await runZeroKeyDemoLive();
  }

  async function loadDemoBoardAndPacks() {
    try {
      const [packsRes, boardRes] = await Promise.all([
        api('/api/packs'),
        api('/api/escape-board'),
      ]);
      const pWrap = $('scar-packs-list');
      pWrap.innerHTML = '';
      for (const p of (packsRes.packs || [])) {
        const row = document.createElement('div');
        row.className = 'card-row';
        row.style.padding = '6px 8px';
        row.style.borderRadius = '8px';
        row.style.background = 'var(--surface-container)';
        row.innerHTML =
          '<div><strong style="font-size:12px">' + esc(p.name) + '</strong>' +
          '<div class="mono" style="font-size:10.5px;color:var(--on-surface-var)">' + esc(p.id) + ' · ' + (p.rules || []).length + ' rules · 0 raw source</div></div>' +
          '<button type="button" class="pill pill-primary" style="height:24px;font-size:11px" data-install-pack="' + esc(p.id) + '">Install</button>';
        pWrap.appendChild(row);
      }
      pWrap.querySelectorAll('[data-install-pack]').forEach((btn) => {
        btn.onclick = async () => {
          const pid = btn.getAttribute('data-install-pack');
          try {
            const r = await api('/api/packs/install', {
              method: 'POST',
              body: { project_id: state.activeProjectId, pack_id: pid },
            });
            toast('Installed ' + r.pack_id + ' (' + r.rules_installed + ' rules, ' + r.memory_frames_committed + ' .mind scars)');
          } catch (e) { toast(e.message); }
        };
      });

      const bWrap = $('escape-board-list');
      bWrap.innerHTML = '';
      for (const e of (boardRes.entries || [])) {
        const row = document.createElement('div');
        row.style.padding = '6px 8px';
        row.style.borderRadius = '8px';
        row.style.background = 'var(--surface-container)';
        row.innerHTML =
          '<div class="card-row"><strong style="font-size:11.5px">' + esc(e.challenge) + '</strong>' +
          '<span class="mono" style="font-size:10.5px;color:var(--primary)">' + esc(e.proof_status) + '</span></div>' +
          '<div class="mono" style="font-size:10.5px;color:var(--on-surface-var)">TAKT: ' + esc(String(e.takt_escapes)) + ' escapes · ' + esc(e.checks_passed) + '</div>';
        bWrap.appendChild(row);
      }
    } catch (e) {
      $('demo-sub').textContent = 'Escape board error: ' + e.message;
    }
  }

  async function runZeroKeyDemoLive() {
    const box = $('demo-result-box');
    box.textContent = 'Running [SCRIPTED REPLAY — No LLM Call] hostile probe -> prepared fix -> Ed25519 Seal...';
    try {
      const rep = await api('/api/demo/run', { method: 'POST', body: {} });
      const modeTag = rep.is_replay ? '[SCRIPTED REPLAY — No LLM Call]' : '[LIVE MODEL: ' + (rep.model_used || 'configured') + ']';
      const lines = [
        'MODE:           ' + modeTag,
        'CRIMSON BEFORE: ' + rep.before_escapes + ' escape(s) across ' + rep.before_probes_total + ' hostile probe(s)',
        'EMERALD AFTER:  ' + rep.after_escapes + ' escape(s) across ' + rep.after_probes_total + ' hostile probe(s)',
        'SIGNED PROOF:   takt-proof/3 (Ed25519) VERIFIED=' + String(rep.proof_verified) + ' (' + String(rep.proof_digest || '').slice(0, 16) + ')',
        'ELAPSED:        ' + rep.elapsed_ms + ' ms',
      ];
      for (const b of (rep.timeline || [])) {
        lines.push('  [' + String(b.status || '').toUpperCase() + '] ' + b.step + ': ' + b.detail);
      }
      box.style.whiteSpace = 'pre-wrap';
      box.style.color = rep.after_escapes === 0 && rep.proof_verified ? 'var(--primary)' : 'var(--danger)';
      box.textContent = lines.join('\n');
      toast(modeTag + ': ' + rep.before_escapes + ' -> ' + rep.after_escapes + ' escapes · Ed25519 SEALED');
    } catch (e) {
      box.textContent = 'Demo error: ' + e.message;
    }
  }

  // ---------------------------------------------------------------------------
  // Autonomous 72h /goal Ledger, Morning Replay & System-1 Decide Drawer
  // ---------------------------------------------------------------------------
  async function openGoalsDrawer() {
    closeAllOverlays();
    $('overlay-backdrop').hidden = false;
    $('goals-drawer').hidden = false;
    await loadGoalsDrawerContent();
  }

  async function loadGoalsDrawerContent() {
    const pq = state.activeProjectId ? '?project=' + encodeURIComponent(state.activeProjectId) : '';
    try {
      const [dec, glist] = await Promise.all([
        api('/api/decide/status'),
        api('/api/goals' + pq),
      ]);
      const ev = dec.offline_eval || {};
      const acc = Math.round((ev.decide_accuracy || 0) * 100);
      const baseAcc = Math.round((ev.baseline_accuracy || 0) * 100);
      $('decide-eval-banner').textContent =
        'Eval Gate: ' + (ev.gate_passed ? 'PASSED' : 'FAILED') +
        ' · Routing ' + acc + '% vs baseline ' + baseAcc + '%' +
        ' · Dangerous down-routes: ' + (ev.decide_dangerous_downroutes || 0) +
        ' · Injection recall: ' + Math.round((ev.injection_recall || 0) * 100) + '%' +
        ' · CPU-only 0 MB VRAM · Law 1: never skips guards';

      const goals = glist.goals || [];
      $('goals-decide-sub').textContent = goals.length + ' goal(s) in .takt/goals.db · Laya CPU ' + (dec.laya && dec.laya.sidecar_reachable ? 'LIVE' : 'Calibrated Local');
      $('top-goals-label').textContent = goals.length ? ('Goals (' + goals.length + ')') : 'Goals';

      const wrap = $('goals-list-wrap');
      wrap.innerHTML = '';
      if (!goals.length) {
        wrap.innerHTML = '<div style="font-size:12.5px;color:var(--on-surface-var);padding:8px">No autonomous /goal runs yet. Create a 72h goal above or type <code>/goal &lt;objective&gt;</code> in chat.</div>';
        return;
      }
      for (const g of goals) {
        const done = (g.phases || []).filter((p) => p.status === 'accepted').length;
        const tot = (g.phases || []).length;
        const sp = g.spend || {};
        const card = document.createElement('div');
        card.className = 'card';
        card.style.padding = '10px';
        card.innerHTML =
          '<div class="card-row">' +
          '<strong style="font-size:12.5px">' + esc(g.title) + '</strong>' +
          '<span class="mono" style="font-size:11px;color:var(--primary)">' + esc(g.status) + ' · ' + done + '/' + tot + '</span>' +
          '</div>' +
          '<div class="mono" style="font-size:11px;color:var(--on-surface-var)">' +
          esc(g.id) + ' · ' + ((sp.prompt_tokens || 0) + (sp.completion_tokens || 0)) + ' tok · $' + Number(sp.cost_usd || 0).toFixed(3) + ' · parks ' + (sp.outage_parks || 0) + ' · recoveries ' + (sp.crash_recoveries || 0) +
          '</div>' +
          '<div style="font-size:12px;line-height:1.4">' + esc(g.objective) + '</div>' +
          '<div style="display:flex;gap:6px;flex-wrap:wrap">' +
          '<button type="button" class="pill pill-primary" style="height:24px;font-size:11px" data-goal-act="resume" data-gid="' + esc(g.id) + '">Recover / Resume</button>' +
          '<button type="button" class="pill" style="height:24px;font-size:11px" data-goal-act="replay" data-gid="' + esc(g.id) + '">Morning Replay</button>' +
          '<button type="button" class="pill pill-danger" style="height:24px;font-size:11px" data-goal-act="cancel" data-gid="' + esc(g.id) + '">Cancel</button>' +
          '</div>' +
          '<pre class="mono" data-goal-replay="' + esc(g.id) + '" style="display:none;font-size:11px;white-space:pre-wrap;background:var(--surface-container);padding:8px;border-radius:8px;margin:4px 0 0"></pre>';
        wrap.appendChild(card);
      }
      wrap.querySelectorAll('[data-goal-act]').forEach((btn) => {
        btn.onclick = async () => {
          const act = btn.getAttribute('data-goal-act');
          const gid = btn.getAttribute('data-gid');
          try {
            if (act === 'resume') {
              await api('/api/goals/' + encodeURIComponent(gid) + '/resume', { method: 'POST', body: { project_id: state.activeProjectId } });
              toast('Crash-recovered goal ' + gid);
              loadGoalsDrawerContent();
            } else if (act === 'cancel') {
              await api('/api/goals/' + encodeURIComponent(gid) + '/cancel', { method: 'POST', body: { project_id: state.activeProjectId } });
              toast('Cancelled goal ' + gid);
              loadGoalsDrawerContent();
            } else if (act === 'replay') {
              const det = await api('/api/goals/' + encodeURIComponent(gid) + pq);
              const pre = wrap.querySelector('[data-goal-replay="' + CSS.escape(gid) + '"]');
              if (pre && det.replay) {
                pre.style.display = 'block';
                pre.textContent =
                  'Journal BLAKE3 Chain: ' + (det.replay.journal_verified ? 'VERIFIED' : 'INVALID') +
                  ' (' + det.replay.journal_entries + ' entries)\nNext: ' + det.replay.next_action +
                  '\n\n' + (det.replay.authoritative_resume_context || '');
              }
            }
          } catch (e) { toast(e.message); }
        };
      });
    } catch (e) {
      $('goals-decide-sub').textContent = 'Goals error: ' + e.message;
    }
  }

  // ---------------------------------------------------------------------------
  // Sovereign Memory Drawer (.mind)
  // ---------------------------------------------------------------------------
  async function openMemoryDrawer() {
    closeAllOverlays();
    $('overlay-backdrop').hidden = false;
    $('memory-drawer').hidden = false;
    await loadMemoryDrawerContent();
  }

  async function loadMemoryDrawerContent() {
    const pq = state.activeProjectId ? 'project=' + encodeURIComponent(state.activeProjectId) : '';
    const scope = $('mem-scope-filter').value || 'all';
    const search = $('mem-search-input').value.trim();
    const tg = $('mem-trust-group').value.trim();
    const qs = [
      pq,
      'scope=' + encodeURIComponent(scope),
      search ? 'q=' + encodeURIComponent(search) : '',
      tg ? 'trust_group=' + encodeURIComponent(tg) : '',
    ].filter(Boolean).join('&');

    try {
      const [stats, list] = await Promise.all([
        api('/api/memory/stats' + (pq ? '?' + pq : '')),
        api('/api/memory/frames?' + qs),
      ]);
      const pAct = (stats.project && stats.project.active_frames) || 0;
      const gAct = (stats.personal && stats.personal.active_frames) || 0;
      const qCount = ((stats.project && stats.project.quarantined_frames) || 0) + ((stats.personal && stats.personal.quarantined_frames) || 0);
      $('mem-stats-sub').textContent = 'Project: ' + pAct + ' · Personal: ' + gAct + ' · Quarantined: ' + qCount;
      $('top-memory-label').textContent = 'Memory (' + (pAct + gAct) + ')';

      const wrap = $('mem-frames-list');
      wrap.innerHTML = '';
      const items = list.items || [];
      if (!items.length) {
        wrap.innerHTML = '<div style="font-size:12.5px;color:var(--on-surface-var);padding:8px">No active memory frames in this scope yet. Add a fact, preference, or decision above.</div>';
        return;
      }
      for (const it of items) {
        const f = it.frame || it;
        const scopeLbl = typeof f.scope === 'string' ? f.scope : (f.scope.kind + (f.scope.id ? ':' + f.scope.id : ''));
        const card = document.createElement('div');
        card.className = 'card';
        card.style.padding = '10px';
        card.innerHTML =
          '<div class="card-row">' +
          '<span class="mono" style="font-size:11px;color:var(--primary)">' + esc(scopeLbl) + ' · ' + esc(f.frame_type) + ' · ' + esc(f.kind) + '</span>' +
          '<span class="mono" style="font-size:10.5px;color:var(--on-surface-var)">' + esc(f.egress_ceiling) + ' · ' + esc(f.provenance) + '</span>' +
          '</div>' +
          '<div style="font-size:12.5px;line-height:1.45">' + esc(f.content) + '</div>' +
          '<div style="display:flex;gap:6px;flex-wrap:wrap">' +
          '<button type="button" class="pill" style="height:24px;font-size:11px" data-mem-act="private" data-fid="' + esc(f.id) + '">Private Lock</button>' +
          '<button type="button" class="pill" style="height:24px;font-size:11px" data-mem-act="correct" data-fid="' + esc(f.id) + '">Correct (B-Frame)</button>' +
          '<button type="button" class="pill pill-danger" style="height:24px;font-size:11px" data-mem-act="forget" data-fid="' + esc(f.id) + '">Forget</button>' +
          '</div>';
        wrap.appendChild(card);
      }
      wrap.querySelectorAll('[data-mem-act]').forEach((btn) => {
        btn.onclick = async () => {
          const act = btn.getAttribute('data-mem-act');
          const fid = btn.getAttribute('data-fid');
          try {
            if (act === 'forget') {
              await api('/api/memory/forget', { method: 'POST', body: { project_id: state.activeProjectId, frame_id: fid } });
              toast('Frame forgotten');
            } else if (act === 'private') {
              await api('/api/memory/lock-private', { method: 'POST', body: { project_id: state.activeProjectId, frame_id: fid } });
              toast('Locked into Private LocalOnly vault');
            } else if (act === 'correct') {
              const replacement = window.prompt('Enter corrected truth (commits a B-frame superseding this frame):');
              if (!replacement || !replacement.trim()) return;
              await api('/api/memory/correct', {
                method: 'POST',
                body: { project_id: state.activeProjectId, frame_id: fid, content: replacement.trim() },
              });
              toast('Committed B-frame correction');
            }
            loadMemoryDrawerContent();
          } catch (e) { toast(e.message); }
        };
      });
    } catch (e) {
      $('mem-stats-sub').textContent = 'Memory error: ' + e.message;
    }
  }

  // ---------------------------------------------------------------------------
  // Hardware Advisor & Managed Kvark Cocoon v0.9.0 Panel
  // ---------------------------------------------------------------------------
  async function loadCocoonAdvisor() {
    try {
      const data = await api('/api/cocoon/advisor');
      const adv = data.advice || {};
      const side = data.sidecar || {};
      $('cocoon-advisor-summary').textContent = adv.summary || 'Hardware probe complete';
      $('btn-cocoon-stop').hidden = !side.running;
      $('btn-cocoon-install').textContent = side.installed ? 'Cocoon v0.9.0 Installed' : 'Install Cocoon v0.9.0';
      $('cocoon-sidecar-badge').textContent = side.running
        ? ('RUNNING: ' + side.model + ' on ' + side.endpoint + (side.numeric_profile_sha256 ? (' · profile ' + side.numeric_profile_sha256.slice(0, 12)) : ''))
        : ('Pinned v' + (side.pinned_version || '0.9.0') + ' SHA-256: ' + String(side.pinned_sha256 || 'n/a').slice(0, 20) + '...');

      const list = $('cocoon-advisor-list');
      list.innerHTML = '';
      for (const m of (adv.models || [])) {
        const row = document.createElement('div');
        row.className = 'card-row';
        row.style.padding = '7px 9px';
        row.style.borderRadius = '8px';
        row.style.background = 'var(--surface-low)';
        const fitCls = (m.fit === 'optimal' || m.fit === 'fits') ? 'pill-verified' : (m.fit === 'tight' ? 'pill-warning' : '');
        row.innerHTML =
          '<div style="min-width:0;flex:1">' +
          '<div style="font-weight:600;font-size:12px">' + esc(m.display_name) + ' <span class="mono" style="font-size:10.5px;color:var(--on-surface-var)">' + esc(m.quantization) + '</span></div>' +
          '<div class="mono" style="font-size:10.5px;color:var(--on-surface-var)">' + esc(m.est_tok_s) + ' · ' + esc(m.reason) + '</div>' +
          '</div>' +
          '<div style="display:flex;gap:5px;align-items:center">' +
          '<span class="pill mono ' + fitCls + '" style="height:22px;font-size:10.5px;padding:0 7px">' + esc(String(m.fit).toUpperCase()) + '</span>' +
          (m.cocoon_pull_supported ? '<button type="button" class="pill pill-primary" style="height:24px;font-size:11px" data-cocoon-model="' + esc(m.hf_uri) + '">Start</button>' : '') +
          '</div>';
        list.appendChild(row);
      }
      list.querySelectorAll('[data-cocoon-model]').forEach((btn) => {
        btn.onclick = async () => {
          const uri = btn.getAttribute('data-cocoon-model');
          btn.disabled = true;
          toast('Starting Kvark Cocoon with ' + uri + '...');
          try {
            const res = await api('/api/cocoon/start', { method: 'POST', body: { model: uri, bind_gear1: true } });
            toast('Cocoon live & bound to Gear 1: ' + res.endpoint);
            await Promise.all([loadCocoonAdvisor(), refreshModels()]);
          } catch (e) {
            toast('Cocoon start: ' + e.message);
          } finally {
            btn.disabled = false;
          }
        };
      });
    } catch (e) {
      $('cocoon-advisor-summary').textContent = 'Advisor unavailable: ' + e.message;
    }
  }

  async function verifySignedProof() {
    const q = state.activeProjectId ? '?project=' + encodeURIComponent(state.activeProjectId) : '';
    try {
      const v = await api('/api/proof/verify' + q);
      const el = $('proof-verify-badge');
      if (v.valid) {
        el.textContent = 'SIGNED & VERIFIED · key ' + v.key_id + ' · ' + v.guards_verified + ' guard(s) intact';
        el.style.color = 'var(--verified)';
      } else {
        el.textContent = 'INVALID / UNSEALED: ' + ((v.reasons || [])[0] || 'no receipt');
        el.style.color = 'var(--danger)';
      }
    } catch (e) {
      $('proof-verify-badge').textContent = 'Verify failed: ' + e.message;
    }
  }

  async function openSkillsDrawer() {
    closeAllOverlays();
    $('overlay-backdrop').hidden = false;
    $('skills-drawer').hidden = false;
    await loadSkillsDrawerContent();
  }

  async function loadSkillsDrawerContent() {
    const q = state.activeProjectId ? '?project=' + encodeURIComponent(state.activeProjectId) : '';
    const data = await api('/api/capabilities' + q);
    const conns = data.connectors || [];
    const skills = data.skills || [];
    $('conn-count-badge').textContent = String(conns.length);
    $('skill-count-badge').textContent = String(skills.length);

    const clist = $('drawer-connectors-list');
    clist.innerHTML = '';
    for (const c of conns) {
      const row = document.createElement('div');
      row.className = 'card-row';
      row.style.padding = '8px 10px';
      row.style.borderRadius = '9px';
      row.style.background = 'var(--surface-low)';
      row.innerHTML =
        '<div style="min-width:0;flex:1"><div style="font-weight:600;font-size:12.5px">' + esc(c.name) + '</div>' +
        '<div class="mono" style="font-size:11px;color:var(--on-surface-var)">@' + esc(c.id) + ' · ' + esc(c.kind) + '</div></div>' +
        '<div class="mode-seg">' +
        ['auto', 'always', 'off'].map((m) => '<button type="button" class="' + (c.mode === m ? 'active' : '') + '" data-conn-id="' + esc(c.id) + '" data-mode="' + m + '">' + m + '</button>').join('') +
        '</div>';
      clist.appendChild(row);
    }
    clist.querySelectorAll('[data-conn-id]').forEach((b) => {
      b.onclick = async () => {
        await api('/api/connectors/' + encodeURIComponent(b.getAttribute('data-conn-id')) + '/mode', {
          method: 'PUT',
          body: { mode: b.getAttribute('data-mode') },
        });
        loadSkillsDrawerContent();
        refreshCapabilitiesBadge();
      };
    });

    const slist = $('drawer-skills-list');
    slist.innerHTML = '';
    for (const s of skills) {
      const row = document.createElement('div');
      row.className = 'card-row';
      row.style.padding = '8px 10px';
      row.style.borderRadius = '9px';
      row.style.background = 'var(--surface-low)';
      row.innerHTML =
        '<div style="min-width:0;flex:1"><div style="font-weight:600;font-size:12.5px">' + esc(s.name) + '</div>' +
        '<div class="mono" style="font-size:11px;color:var(--on-surface-var)">@' + esc(s.id) + '</div></div>' +
        '<div class="mode-seg">' +
        ['auto', 'always', 'off'].map((m) => '<button type="button" class="' + (s.mode === m ? 'active' : '') + '" data-skill-id="' + esc(s.id) + '" data-mode="' + m + '">' + m + '</button>').join('') +
        '</div>';
      slist.appendChild(row);
    }
    slist.querySelectorAll('[data-skill-id]').forEach((b) => {
      b.onclick = async () => {
        await api('/api/skills/' + encodeURIComponent(b.getAttribute('data-skill-id')) + '/mode', {
          method: 'PUT',
          body: { mode: b.getAttribute('data-mode') },
        });
        loadSkillsDrawerContent();
        refreshCapabilitiesBadge();
      };
    });
  }

  async function openSettingsModal() {
    closeAllOverlays();
    $('overlay-backdrop').hidden = false;
    $('settings-modal').hidden = false;
    await Promise.all([refreshModels(), refreshDoctor(), loadCocoonAdvisor()]);
    const m = state.models || {};
    const g1 = (m.gears && m.gears.gear1_local) || {};
    $('set-llm-egress').value = m.llm_egress || 'local_only';
    $('set-web-access').value = m.web_access || 'safe_public';
    $('set-air-gapped').checked = !!m.air_gapped;
    $('set-g1-endpoint').value = g1.endpoint || '';
    $('set-g1-model').value = g1.model || '';
    $('settings-doctor-json').textContent = JSON.stringify(state.doctor || {}, null, 2);
  }

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // ---------------------------------------------------------------------------
  // Event Wiring & Keyboard Shortcuts (Ctrl+O, V, Ctrl+S, Escape)
  // ---------------------------------------------------------------------------
  $('btn-rail-toggle').onclick = () => $('workspaces-rail').classList.toggle('collapsed');
  $('btn-new-home').onclick = showFirstLaunchView;
  $('btn-rail-new').onclick = showFirstLaunchView;
  $('btn-folder-popover').onclick = openFolderPopover;
  $('hero-btn-demo').onclick = () => openDemoDrawer(true);
  $('btn-demo-close').onclick = closeAllOverlays;
  $('btn-demo-rerun').onclick = runZeroKeyDemoLive;
  $('btn-goals-drawer').onclick = openGoalsDrawer;
  $('btn-goals-close').onclick = closeAllOverlays;
  $('btn-goal-create').onclick = async () => {
    const obj = $('goal-new-objective').value.trim();
    if (!obj) return toast('Enter an objective for /goal');
    try {
      await api('/api/goals', {
        method: 'POST',
        body: {
          project_id: state.activeProjectId,
          objective: obj,
          max_hours: Number($('goal-max-hours').value || 72),
          max_cost_usd: Number($('goal-max-cost').value || 25),
        },
      });
      $('goal-new-objective').value = '';
      toast('Transactional /goal created in .takt/goals.db');
      loadGoalsDrawerContent();
    } catch (e) { toast(e.message); }
  };
  $('btn-memory-drawer').onclick = openMemoryDrawer;
  $('btn-memory-close').onclick = closeAllOverlays;
  $('btn-mem-search').onclick = loadMemoryDrawerContent;
  $('mem-scope-filter').onchange = loadMemoryDrawerContent;
  $('mem-search-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); loadMemoryDrawerContent(); }
  });
  $('btn-mem-add').onclick = async () => {
    const content = $('mem-add-content').value.trim();
    if (!content) return toast('Enter memory content');
    try {
      const res = await api('/api/memory/frames', {
        method: 'POST',
        body: {
          project_id: state.activeProjectId,
          scope: $('mem-add-scope').value,
          egress_ceiling: $('mem-add-egress').value,
          trust_group: $('mem-trust-group').value.trim() || null,
          content,
        },
      });
      $('mem-add-content').value = '';
      toast('Committed ' + (res.frame && res.frame.id ? res.frame.id : 'frame'));
      loadMemoryDrawerContent();
    } catch (e) { toast(e.message); }
  };
  $('btn-mem-sync-scars').onclick = async () => {
    try {
      const res = await api('/api/memory/sync-scars', {
        method: 'POST',
        body: { project_id: state.activeProjectId, trust_group: $('mem-trust-group').value.trim() || null },
      });
      toast('Synced ' + (res.synced_scars || 0) + ' scar(s) into .mind');
      loadMemoryDrawerContent();
    } catch (e) { toast(e.message); }
  };
  $('btn-cocoon-install').onclick = async () => {
    try {
      await api('/api/cocoon/install', { method: 'POST', body: {} });
      toast('Downloading & verifying pinned SHA-256 kvark-cocoon v0.9.0...');
    } catch (e) { toast(e.message); }
  };
  $('btn-cocoon-stop').onclick = async () => {
    try {
      await api('/api/cocoon/stop', { method: 'POST', body: {} });
      toast('Kvark Cocoon stopped');
      loadCocoonAdvisor();
    } catch (e) { toast(e.message); }
  };
  $('btn-seal-proof').onclick = async () => {
    try {
      const res = await api('/api/proof/seal', { method: 'POST', body: { project_id: state.activeProjectId } });
      toast('Sealed signed TAKT_PROOF.json (key ' + (res.receipt && res.receipt.key_id) + ')');
      verifySignedProof();
    } catch (e) { toast('Seal failed: ' + e.message); }
  };
  $('btn-verify-proof').onclick = verifySignedProof;
  $('btn-git-checkout').onclick = async () => {
    const b = $('git-branch-input').value.trim();
    if (!b) return toast('Enter branch name');
    try {
      await api('/api/git/checkout', { method: 'POST', body: { project_id: state.activeProjectId, branch: b, create: false } });
      toast('Switched to ' + b);
      await Promise.all([loadPopoverGitStatus(), loadPopoverGitBranches(), refreshWorkspaceAndProjects()]);
    } catch (e) { toast(e.message); }
  };
  $('btn-git-new-branch').onclick = async () => {
    const b = $('git-branch-input').value.trim();
    if (!b) return toast('Enter new branch name');
    try {
      await api('/api/git/checkout', { method: 'POST', body: { project_id: state.activeProjectId, branch: b, create: true } });
      toast('Created & switched to ' + b);
      await Promise.all([loadPopoverGitStatus(), loadPopoverGitBranches(), refreshWorkspaceAndProjects()]);
    } catch (e) { toast(e.message); }
  };
  $('btn-git-worktree').onclick = async () => {
    const b = $('git-branch-input').value.trim();
    if (!b) return toast('Enter worktree branch name');
    try {
      const res = await api('/api/git/worktree', { method: 'POST', body: { project_id: state.activeProjectId, branch: b } });
      toast('Created worktree at ' + res.path);
      loadPopoverGitBranches();
    } catch (e) { toast(e.message); }
  };
  $('btn-git-commit').onclick = async () => {
    const msg = $('git-commit-msg').value.trim();
    if (!msg) return toast('Enter commit message');
    try {
      const res = await api('/api/git/commit', { method: 'POST', body: { project_id: state.activeProjectId, message: msg } });
      $('git-commit-msg').value = '';
      toast('Committed ' + (res.hash || 'OK'));
      await Promise.all([loadPopoverGitStatus(), refreshWorkspaceAndProjects()]);
    } catch (e) { toast(e.message); }
  };
  $('btn-git-push').onclick = async () => {
    if (!window.confirm('Push current branch to remote origin (non-force)?')) return;
    try {
      const res = await api('/api/git/push', { method: 'POST', body: { project_id: state.activeProjectId, remote: 'origin', confirmed: true } });
      toast('Pushed ' + res.branch + ' to ' + res.remote);
    } catch (e) { toast(e.message); }
  };
  $('btn-git-pr').onclick = async () => {
    const title = window.prompt('Pull Request title (signed TAKT Proof Receipt will be attached automatically):');
    if (!title || !title.trim()) return;
    try {
      const res = await api('/api/git/pr', {
        method: 'POST',
        body: { project_id: state.activeProjectId, title: title.trim(), base: 'main', body: 'Verified with TAKT Studio.', confirmed: true },
      });
      toast('PR opened: ' + (res.url || 'OK'));
    } catch (e) { toast(e.message); }
  };
  $('btn-skills-drawer').onclick = openSkillsDrawer;
  $('hero-btn-caps').onclick = openSkillsDrawer;
  $('btn-composer-caps').onclick = openSkillsDrawer;
  $('btn-model-settings').onclick = openSettingsModal;
  $('btn-theme-toggle').onclick = () => applyTheme(state.theme === 'dark' ? 'light' : 'dark');
  $('btn-break-it').onclick = () => triggerRoast(false);
  $('hero-btn-roast').onclick = () => { openRawWorkspaceMode(); triggerRoast(false); };
  $('btn-empty-roast').onclick = () => triggerRoast(false);
  $('btn-run-roast').onclick = () => triggerRoast(false);
  $('btn-run-roast-heal').onclick = () => triggerRoast(true);
  $('btn-download-roast-svg').onclick = () => downloadSvg(state.lastRoastSvg, 'TAKT-ROAST-AUTOPSY.svg');
  $('btn-download-proof-svg').onclick = () => downloadSvg(state.lastProofSvg, 'TAKT-PROOF-CARD.svg');
  $('btn-ship').onclick = () => { showWorkspaceView(); switchStageTab('guards'); };

  $('btn-web-toggle').onclick = async () => {
    const curWeb = !!(state.models && state.models.web_enabled);
    await api('/api/models', { method: 'PUT', body: { web_enabled: !curWeb } });
    await refreshModels();
    toast(!curWeb ? 'Safe Public Web enabled (Local LLM lock unchanged)' : 'Web Off (Air-Gapped web)');
  };

  $('hero-btn-build').onclick = startQuickShipFromHero;
  $('hero-prompt').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      startQuickShipFromHero();
    }
  });

  document.querySelectorAll('[data-starter]').forEach((card) => {
    card.onclick = () => {
      const k = card.getAttribute('data-starter');
      if (k === 'slagalica') {
        state.selectedKit = 'broadcast-bold';
        $('hero-stack').value = 'python-fastapi';
        $('hero-prompt').value = 'Napravi TV Slagalicu — kompletan interaktivni kviz sa svih 6 igara (Slagalica, Moj broj, Skocko, Spojnice, Ko zna zna, Asocijacije), tajmerom i scoreboard-om.';
        loadDesignKits();
        $('hero-prompt').focus();
      } else if (k === 'linear') {
        state.selectedKit = 'precision-dark';
        $('hero-stack').value = 'node-ts-sqlite';
        $('hero-prompt').value = 'Build Mini-Linear — keyboard-first issue tracker with triage inbox, kanban board, priorities, instant search, and persistence across restarts.';
        loadDesignKits();
        $('hero-prompt').focus();
      } else if (k === 'roast') {
        openFolderPopover();
      }
    };
  });

  $('btn-chat-send').onclick = () => sendChatMessage();
  $('chat-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendChatMessage();
    }
  });
  $('btn-undo-checkpoint').onclick = undoLastCheckpoint;
  $('btn-clear-inspect').onclick = clearInspectedElement;

  $('btn-inspect-mode').onclick = () => setInspectMode(!state.inspectMode);
  $('btn-inspect-pop-close').onclick = clearInspectedElement;
  $('btn-inspect-pop-apply').onclick = () => {
    const val = $('inspect-pop-input').value.trim();
    if (!val) return;
    $('inspect-popover').hidden = true;
    sendChatMessage(val);
  };
  $('inspect-pop-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      $('btn-inspect-pop-apply').click();
    }
  });

  $('btn-viewport-toggle').onclick = () => {
    state.mobileViewport = !state.mobileViewport;
    $('preview-frame-shell').classList.toggle('mobile', state.mobileViewport);
    $('btn-viewport-toggle').textContent = state.mobileViewport ? 'Mobile 390px' : 'Desktop';
  };
  $('btn-preview-launch').onclick = togglePreviewStartStop;
  $('btn-empty-launch').onclick = togglePreviewStartStop;
  $('btn-preview-reload').onclick = reloadPreviewIframe;

  document.querySelectorAll('[data-stage-tab]').forEach((b) => {
    b.onclick = () => switchStageTab(b.getAttribute('data-stage-tab'));
  });
  $('btn-code-save').onclick = saveActiveCodeFile;
  $('btn-diff-refresh').onclick = loadGitDiff;

  $('btn-build-all').onclick = async () => {
    const p = activeProject();
    if (!p) return;
    await api('/api/projects/' + encodeURIComponent(p.id) + '/build-all', { method: 'POST', body: {} });
    toast('Autonomous build-all started for ' + p.name);
  };
  $('btn-add-feature').onclick = () => {
    closeAllOverlays();
    $('overlay-backdrop').hidden = false;
    $('feature-modal').hidden = false;
    $('feat-title').focus();
  };
  $('btn-feature-close').onclick = closeAllOverlays;
  $('btn-feature-submit').onclick = async () => {
    const p = activeProject();
    if (!p) return;
    const title = $('feat-title').value.trim();
    const goal = $('feat-goal').value.trim();
    if (!title || !goal) return toast('Enter feature title and goal');
    await api('/api/projects/' + encodeURIComponent(p.id) + '/features', {
      method: 'POST',
      body: { title, goal, auto_build: true },
    });
    $('feat-title').value = '';
    $('feat-goal').value = '';
    closeAllOverlays();
    toast('Feature brick added & verification started');
    refreshProjects();
  };
  $('btn-export-docker').onclick = async () => {
    const p = activeProject();
    if (!p) return;
    try {
      const res = await api('/api/projects/' + encodeURIComponent(p.id) + '/export', { method: 'POST', body: {} });
      toast('Exported ' + (res.files_written || []).join(', '));
    } catch (e) { toast(e.message); }
  };

  $('overlay-backdrop').onclick = closeAllOverlays;
  $('btn-skills-close').onclick = closeAllOverlays;
  $('btn-settings-close').onclick = closeAllOverlays;

  $('btn-folder-up').onclick = () => {
    const parts = (state.browseDir || '').replace(/[\\/]+$/, '').split(/[\\/]/);
    if (parts.length > 1) {
      parts.pop();
      const parent = parts.length === 1 && parts[0].endsWith(':') ? parts[0] + '\\' : parts.join('/');
      browseFolderPath(parent);
    }
  };
  $('btn-folder-go').onclick = async () => {
    const p = $('folder-path-input').value.trim();
    if (!p) return;
    await api('/api/workspace', { method: 'POST', body: { path: p } });
    closeAllOverlays();
    state.activeProjectId = null;
    await refreshWorkspaceAndProjects();
    openRawWorkspaceMode();
    toast('Switched workspace folder');
  };
  $('btn-popover-peek-diff').onclick = () => { closeAllOverlays(); showWorkspaceView(); switchStageTab('diff'); };
  $('btn-popover-roast-folder').onclick = () => { closeAllOverlays(); openRawWorkspaceMode(); triggerRoast(false); };

  $('btn-paste-preview').onclick = () => {
    previewPasteInSlot($('paste-cap-input').value, $('paste-cap-scope').value, $('drawer-approval-slot'));
  };
  $('btn-import-skills-folder').onclick = async () => {
    const dir = $('import-skills-dir').value.trim();
    if (!dir) return toast('Enter local directory path');
    try {
      const res = await api('/api/skills/import', { method: 'POST', body: { path: dir } });
      toast('Imported ' + (res.imported || 0) + ' skill(s)');
      loadSkillsDrawerContent();
      refreshCapabilitiesBadge();
    } catch (e) { toast(e.message); }
  };

  $('btn-probe-local-models').onclick = async () => {
    const ep = $('set-g1-endpoint').value.trim();
    if (!ep) return;
    try {
      const res = await api('/api/models/probe-endpoint', { method: 'POST', body: { endpoint: ep } });
      const wrap = $('probed-models-list');
      wrap.innerHTML = '';
      for (const m of (res.models || [])) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'pill mono';
        b.style.height = '26px';
        b.style.fontSize = '11.5px';
        b.textContent = m;
        b.onclick = () => { $('set-g1-model').value = m; };
        wrap.appendChild(b);
      }
      if (!(res.models || []).length) toast('No models returned from endpoint');
    } catch (e) { toast(e.message); }
  };

  $('btn-settings-save').onclick = async () => {
    try {
      await api('/api/models', {
        method: 'PUT',
        body: {
          llm_egress: $('set-llm-egress').value,
          web_access: $('set-web-access').value,
          air_gapped: $('set-air-gapped').checked,
        },
      });
      await api('/api/models/gear1_local', {
        method: 'PUT',
        body: {
          provider: 'open_ai_compat',
          endpoint: $('set-g1-endpoint').value.trim(),
          model: $('set-g1-model').value.trim(),
        },
      });
      await refreshModels();
      closeAllOverlays();
      toast('Settings saved');
    } catch (e) { toast('Save failed: ' + e.message); }
  };

  $('btn-settings-test-g1').onclick = async () => {
    try {
      const res = await api('/api/models/gear1_local/test', { method: 'POST', body: {} });
      toast(res.ok ? ('Gear 1 connected (' + res.latency_ms + ' ms)') : ('Failed: ' + (res.error || 'unreachable')));
    } catch (e) { toast(e.message); }
  };

  window.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'o') {
      e.preventDefault();
      openFolderPopover();
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      if (state.activeStageTab === 'code') {
        e.preventDefault();
        saveActiveCodeFile();
      }
    } else if (e.key === 'Escape') {
      closeAllOverlays();
      if (state.inspectMode) setInspectMode(false);
    } else if (
      e.key.toLowerCase() === 'v' &&
      !e.ctrlKey && !e.metaKey && !e.altKey &&
      !['INPUT', 'TEXTAREA', 'SELECT'].includes((document.activeElement && document.activeElement.tagName) || '')
    ) {
      if (!$('view-workspace').hidden && state.activeStageTab === 'preview' && state.preview.running) {
        setInspectMode(!state.inspectMode);
      }
    }
  });

  bootstrap();
})();
