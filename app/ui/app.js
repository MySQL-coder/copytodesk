'use strict';

window.addEventListener('DOMContentLoaded', () => {
  const $ = (id) => document.getElementById(id);
  const STORAGE_KEY_V2 = 'copytodesk_settings_v2';
  const STORAGE_KEY_V1 = 'copytodesk_settings_v1';
  const FILE_CHUNK_BYTES = 256 * 1024; // 256 KB streaming chunks

  const KEY_MOD_SHIFT = 1 << 1;
  const KEY_MOD_CTRL = 1 << 2;
  const KEY_MOD_ALT = 1 << 3;
  const KEY_MOD_META = 1 << 4;

  const CURSOR_CSS_MAP = {
    0: 'default',
    1: 'text',
    2: 'pointer',
    3: 'wait',
    4: 'crosshair',
    5: 'ew-resize',
    6: 'ns-resize',
    7: 'nwse-resize',
    8: 'nesw-resize',
    9: 'move',
    10: 'not-allowed',
  };

  function log(msg) {
    const el = $('eventLog');
    if (!el) return;
    el.textContent = `[${new Date().toLocaleTimeString()}] ${msg}\n` + el.textContent.slice(0, 3800);
  }

  function toast(msg, type = '') {
    const wrap = $('toastWrap');
    if (!wrap) return;
    const d = document.createElement('div');
    d.className = 'toast ' + type;
    d.textContent = msg;
    wrap.appendChild(d);
    setTimeout(() => d.remove(), 3400);
  }

  window.addEventListener('error', (ev) => {
    const m = ev.message || 'Unknown script error';
    if ($('engineText')) $('engineText').textContent = 'JS 错误: ' + m.slice(0, 24);
    log('JS Error: ' + m);
    toast('脚本异常: ' + m, 'err');
  });

  function randomHex(byteCount) {
    const arr = new Uint8Array(byteCount);
    window.crypto.getRandomValues(arr);
    return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  // Unbiased CSPRNG pick from an alphabet (rejection sampling, never Math.random).
  function randomFromAlphabet(alphabet, length) {
    const limit = 256 - (256 % alphabet.length);
    let out = '';
    const buf = new Uint8Array(length * 2);
    while (out.length < length) {
      window.crypto.getRandomValues(buf);
      for (const b of buf) {
        if (b < limit) out += alphabet[b % alphabet.length];
        if (out.length === length) break;
      }
    }
    return out;
  }

  const TEMP_PWD_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
  const TEMP_PWD_LENGTH = 8;
  const LEGACY_DEFAULT_TOKEN = 'demo123';

  function generateTempPassword() {
    return randomFromAlphabet(TEMP_PWD_ALPHABET, TEMP_PWD_LENGTH);
  }

  function generateDeviceCode() {
    return randomFromAlphabet('123456789', 1) + randomFromAlphabet('0123456789', 8);
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function uint8ToBase64(u8) {
    let binary = '';
    const step = 0x8000;
    for (let i = 0; i < u8.length; i += step) {
      binary += String.fromCharCode.apply(null, u8.subarray(i, i + step));
    }
    return btoa(binary);
  }

  function base64ToUint8(b64) {
    const bin = atob(b64);
    const len = bin.length;
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function getNativeTauriInvoke() {
    if (window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === 'function') {
      return window.__TAURI__.core.invoke;
    }
    if (window.__TAURI_INTERNALS__ && typeof window.__TAURI_INTERNALS__.invoke === 'function') {
      return window.__TAURI_INTERNALS__.invoke;
    }
    return null;
  }

  function getTauriInvoke() {
    const native = getNativeTauriInvoke();
    if (native) return native;
    if (window.CopyToDeskWebBridge && typeof window.CopyToDeskWebBridge.invoke === 'function') {
      return window.CopyToDeskWebBridge.invoke;
    }
    return null;
  }

  function getTauriListen() {
    if (window.__TAURI__ && window.__TAURI__.event && typeof window.__TAURI__.event.listen === 'function') {
      return window.__TAURI__.event.listen;
    }
    if (window.CopyToDeskWebBridge && typeof window.CopyToDeskWebBridge.listen === 'function') {
      return window.CopyToDeskWebBridge.listen;
    }
    return null;
  }

  function getTauriChannelCtor() {
    if (window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.Channel === 'function') {
      return window.__TAURI__.core.Channel;
    }
    if (window.__TAURI_INTERNALS__ && typeof window.__TAURI_INTERNALS__.Channel === 'function') {
      return window.__TAURI_INTERNALS__.Channel;
    }
    if (window.CopyToDeskWebBridge && typeof window.CopyToDeskWebBridge.Channel === 'function') {
      return window.CopyToDeskWebBridge.Channel;
    }
    return null;
  }

  let isDesktopApp = Boolean(getNativeTauriInvoke());
  let invoke = getTauriInvoke();
  let isTauri = Boolean(invoke);
  let localOs = navigator.platform.toLowerCase().includes('mac') ? 'macos' : 'windows';
  let remoteOs = '';
  let deviceSecret = '';
  let hostRunning = false;
  let connMode = 'relay';
  let connected = false;
  let reconnecting = false;
  let reconnToken = 0;
  let lastConnectParams = null;
  let ctrlCmdMapEnabled = false;
  let invertScroll = false;
  let scaleOneToOne = false;
  let audioEnabled = false;
  let remoteAudioSupported = false;
  let privacyActive = false;
  let remotePrivacySupported = false;
  let remoteTunnelSupported = false;
  let lockOnDisconnect = false;
  let sessionViewOnly = false;
  let unreadViewerChats = 0;
  let currentAppVersion = '1.5.0';
  let latestReleaseUrl = 'https://github.com/MySQL-coder/copytodesk/releases';
  let audioCtx = null;
  let audioRecordDest = null;
  let audioNextTime = 0;
  let mediaRecorder = null;
  let recTimer = null;
  let recStartTs = 0;
  let recWriteChain = Promise.resolve();
  let recSavedPath = '';
  let savedDevices = [];
  let activeBookGroup = 'all';
  const savedStatusMap = new Map();
  let activeSessionBookKey = '';
  let initialThumbCaptured = false;
  let editingBookKey = null;
  let renamingFilePath = null;
  let transferActive = false;
  let uploadCancelRequested = false;
  let viewerPillHideTimer = null;
  let autoTier = '1280:68';
  let abrPendingTier = '';
  let abrPendingCount = 0;
  let webLoopToken = 0;
  let origW = 1280;
  let origH = 720;
  let streamW = 1280;
  let streamH = 720;
  let lastMoveSent = 0;
  let cursorHideTimer = null;
  let statsHudOpen = false;
  let activeTab = 'home';
  let capsuleCollapsed = false;
  let viewerMenuOpen = false;
  let capsuleCustomPos = null;
  let currentRouteDesc = '未连接';
  let activeConsentReq = null;
  const consentQueue = [];
  let consentTimer = null;

  // Rolling 1s HUD telemetry
  let secFrames = 0;
  let secRenderedFrames = 0;
  let secBytes = 0;
  let curFps = 0;
  let curRenderFps = 0;
  let curKbps = 0;
  let lastEncodeMs = 0;
  let lastRttMs = 0;
  let ewmaRttMs = 0;
  let losslessState = false;

  const heldRemoteVks = new Set();

  const cvs = $('screen');
  const ctx = cvs.getContext('2d');
  const thumbCanvas = document.createElement('canvas');
  thumbCanvas.width = 240;
  thumbCanvas.height = 135;
  const thumbCtx = thumbCanvas.getContext('2d');

  const BOOK_GROUP_LABELS = {
    work: '办公',
    home: '家里',
    server: '服务器',
    other: '其他',
  };

  function currentTargetFps() {
    const v = Number($('viewerFps').value) || 30;
    return Math.max(5, Math.min(60, v));
  }

  function formatDeviceCode(raw) {
    const s = String(raw || '').replace(/\s+/g, '');
    if (/^\d{6,12}$/.test(s)) return s.replace(/(\d{3})(?=\d)/g, '$1 ');
    return s;
  }

  function updatePermBadge() {
    const hasPerm = Boolean($('hostPermPwd').value.trim());
    $('permPwdBadge').style.display = hasPerm ? 'inline-flex' : 'none';
    $('consentModeBadge').style.display = $('hostRequireConsent').checked ? 'inline-flex' : 'none';
  }

  function updateStatsHudPanel() {
    if (!statsHudOpen) return;
    $('statRoute').textContent = connected ? currentRouteDesc : '未连接';
    const refTag = losslessState ? ' (静止无损✓)' : '';
    $('statRes').textContent = connected ? `${origW}×${origH} → ${streamW}×${streamH}${refTag}` : '—';
    $('statFps').textContent = connected ? `${currentTargetFps()} / ${curFps} / ${curRenderFps} FPS` : '—';
    $('statEncode').textContent = (connected && lastEncodeMs > 0) ? `${lastEncodeMs.toFixed(2)} ms` : '—';
    const mbps = (curKbps * 8) / 1000;
    $('statBitrate').textContent = connected ? `${curKbps.toFixed(0)} KB/s (${mbps.toFixed(2)} Mbps)` : '—';
    $('statRtt').textContent = (connected && lastRttMs > 0) ? `${lastRttMs.toFixed(1)} ms` : '测算中...';
  }

  function updateHud() {
    if (!connected) return;
    const rttPart = lastRttMs > 0 ? ` · ${lastRttMs.toFixed(1)}ms` : '';
    const refPart = losslessState ? ' · 无损✓' : '';
    $('hud').textContent = `${streamW}×${streamH} · ${curFps} FPS · ${curKbps.toFixed(0)} KB/s${rttPart}${refPart}`;
    updateStatsHudPanel();
  }

  function updateScrollDirBtn() {
    const btn = $('btnScrollDir');
    if (!btn) return;
    btn.classList.toggle('active', invertScroll);
    btn.textContent = invertScroll ? '⇅ 滚轮反向' : '⇅ 滚轮正向';
  }

  function captureActiveSessionThumbnail() {
    if (!activeSessionBookKey || cvs.width < 16 || cvs.height < 16) return;
    const item = savedDevices.find((x) => x.key === activeSessionBookKey);
    if (!item) return;
    try {
      thumbCtx.drawImage(cvs, 0, 0, thumbCanvas.width, thumbCanvas.height);
      const dataUrl = thumbCanvas.toDataURL('image/jpeg', 0.62);
      if (dataUrl && dataUrl.startsWith('data:image/jpeg') && dataUrl.length < 36000) {
        item.thumb = dataUrl;
        saveSettings();
        renderSavedBook();
      }
    } catch {
      // ignore canvas taint or encode errors
    }
  }

  async function probeSavedBook(silent = false) {
    if (!isTauri || !invoke || !Array.isArray(savedDevices) || savedDevices.length === 0) return;
    const btn = $('btnProbeBook');
    if (btn) {
      btn.disabled = true;
      btn.textContent = '🔄 检测中...';
    }
    try {
      const relayAddr = $('hostRelay').value.trim() || '38.34.13.214:19901';
      const items = savedDevices.map((x) => ({
        key: x.key,
        mode: x.mode,
        target: x.target,
      }));
      const results = await invoke('probe_saved_devices', { relayAddr, items });
      let onlineTotal = 0;
      for (const r of results || []) {
        savedStatusMap.set(r.key, r.status);
        if (r.status === 'lan' || r.status === 'online') onlineTotal++;
      }
      renderSavedBook();
      if (!silent) {
        toast(`伙伴在线检测完成：${onlineTotal} / ${savedDevices.length} 台在线`, onlineTotal > 0 ? 'ok' : '');
      }
    } catch (e) {
      if (!silent) toast('伙伴在线检测失败: ' + e, 'err');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = '🔄 检测在线';
      }
    }
  }

  function renderSavedBook() {
    const wrap = $('savedBookWrap');
    const grid = $('savedBookGrid');
    if (!wrap || !grid) return;
    if (!Array.isArray(savedDevices) || savedDevices.length === 0) {
      wrap.style.display = 'none';
      grid.innerHTML = '';
      return;
    }
    wrap.style.display = 'block';
    grid.innerHTML = '';

    document.querySelectorAll('#bookGroupBar .group-pill').forEach((p) => {
      p.classList.toggle('active', p.dataset.group === activeBookGroup);
    });

    const visibleList = savedDevices.filter((it) => {
      const grp = it.group || 'other';
      return activeBookGroup === 'all' || grp === activeBookGroup;
    });

    if (visibleList.length === 0) {
      const empty = document.createElement('div');
      empty.style.color = 'var(--muted)';
      empty.style.fontSize = '12.5px';
      empty.style.padding = '10px 4px';
      empty.textContent = '当前分组下暂无伙伴设备（点击上方「全部」查看所有设备）';
      grid.appendChild(empty);
      return;
    }

    for (const item of visibleList) {
      const card = document.createElement('div');
      card.className = 'deskhub-card';

      const thumbBox = document.createElement('div');
      thumbBox.className = 'deskhub-thumb';
      if (item.thumb && String(item.thumb).startsWith('data:image/')) {
        const img = document.createElement('img');
        img.src = item.thumb;
        img.alt = 'Partner thumbnail';
        thumbBox.appendChild(img);
      } else {
        const ph = document.createElement('div');
        ph.className = 'deskhub-placeholder';
        const icon = document.createElement('div');
        icon.style.fontSize = '22px';
        icon.textContent = '🖥';
        const hint = document.createElement('div');
        hint.textContent = '连接后自动生成桌面预览';
        ph.appendChild(icon);
        ph.appendChild(hint);
        thumbBox.appendChild(ph);
      }

      const st = savedStatusMap.get(item.key) || '';
      const stPill = document.createElement('span');
      stPill.className = 'deskhub-status' + (st ? ' ' + st : '');
      if (st === 'lan') stPill.textContent = '⚡ 局域网直连可达';
      else if (st === 'online') stPill.textContent = '🟢 中继在线';
      else if (st === 'offline') stPill.textContent = '⚪ 离线';
      else stPill.textContent = '⏳ 待检测';
      thumbBox.appendChild(stPill);

      const grpKey = item.group && BOOK_GROUP_LABELS[item.group] ? item.group : 'other';
      const grpTag = document.createElement('span');
      grpTag.className = 'deskhub-group-tag';
      grpTag.textContent = BOOK_GROUP_LABELS[grpKey];
      thumbBox.appendChild(grpTag);

      const body = document.createElement('div');
      body.className = 'deskhub-body';

      const left = document.createElement('div');
      left.style.minWidth = '0';
      left.style.flex = '1';

      if (editingBookKey === item.key) {
        const editWrap = document.createElement('div');
        editWrap.style.display = 'flex';
        editWrap.style.flexDirection = 'column';
        editWrap.style.gap = '6px';
        editWrap.addEventListener('click', (e) => e.stopPropagation());

        const inp = document.createElement('input');
        inp.className = 'input';
        inp.style.height = '28px';
        inp.style.fontSize = '12px';
        inp.value = item.alias || '';
        inp.placeholder = '输入设备备注名';

        const row2 = document.createElement('div');
        row2.style.display = 'flex';
        row2.style.gap = '6px';

        const grpSel = document.createElement('select');
        grpSel.className = 'input';
        grpSel.style.height = '26px';
        grpSel.style.fontSize = '11.5px';
        grpSel.style.padding = '0 6px';
        for (const [val, label] of Object.entries(BOOK_GROUP_LABELS)) {
          const opt = document.createElement('option');
          opt.value = val;
          opt.textContent = `分组：${label}`;
          if (val === grpKey) opt.selected = true;
          grpSel.appendChild(opt);
        }

        const saveBtn = document.createElement('button');
        saveBtn.type = 'button';
        saveBtn.className = 'btn xs';
        saveBtn.textContent = '保存';

        const commitEdit = () => {
          item.alias = inp.value.trim();
          item.group = grpSel.value || 'other';
          editingBookKey = null;
          saveSettings();
          renderSavedBook();
        };

        saveBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          commitEdit();
        });
        inp.addEventListener('keydown', (e) => {
          if (e.key === 'Enter') commitEdit();
          if (e.key === 'Escape') {
            editingBookKey = null;
            renderSavedBook();
          }
        });

        row2.appendChild(grpSel);
        row2.appendChild(saveBtn);
        editWrap.appendChild(inp);
        editWrap.appendChild(row2);
        left.appendChild(editWrap);
        setTimeout(() => inp.focus(), 10);
      } else {
        const title = document.createElement('div');
        title.style.fontWeight = '600';
        title.style.fontSize = '13px';
        title.style.overflow = 'hidden';
        title.style.textOverflow = 'ellipsis';
        title.style.whiteSpace = 'nowrap';
        const dispTarget = item.mode === 'relay' ? formatDeviceCode(item.target) : item.target;
        title.textContent = item.alias ? `${item.alias} (${dispTarget})` : dispTarget;

        const sub = document.createElement('div');
        sub.style.fontSize = '11px';
        sub.style.color = 'var(--muted)';
        sub.style.marginTop = '2px';
        const modeTag = item.mode === 'relay' ? '🌐 设备码' : '⚡ 直连';
        const pwdTag = item.token ? ' · 已存密' : '';
        sub.textContent = `${modeTag}${pwdTag}`;

        left.appendChild(title);
        left.appendChild(sub);
      }

      const actions = document.createElement('div');
      actions.className = 'book-actions';

      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'icon-btn';
      editBtn.style.width = '26px';
      editBtn.style.height = '26px';
      editBtn.title = '修改备注与分组';
      editBtn.textContent = '✎';
      editBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        editingBookKey = editingBookKey === item.key ? null : item.key;
        renderSavedBook();
      });

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'icon-btn';
      delBtn.style.width = '26px';
      delBtn.style.height = '26px';
      delBtn.title = '移除记录';
      delBtn.textContent = '✕';
      delBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        savedDevices = savedDevices.filter((x) => x.key !== item.key);
        savedStatusMap.delete(item.key);
        saveSettings();
        renderSavedBook();
      });

      actions.appendChild(editBtn);
      actions.appendChild(delBtn);
      body.appendChild(left);
      if (editingBookKey !== item.key) {
        body.appendChild(actions);
      }
      card.appendChild(thumbBox);
      card.appendChild(body);

      card.addEventListener('click', () => {
        if (editingBookKey === item.key) return;
        applyConnMode(item.mode);
        if (item.mode === 'relay') {
          $('connDevId').value = item.target;
        } else {
          $('connDirect').value = item.target;
        }
        if (item.token) {
          $('connToken').value = item.token;
        }
        saveSettings();
        $('btnConnect').click();
      });

      grid.appendChild(card);
    }
  }

  function recordSavedDevice(mode, target, token, remoteOsHint, routeHint = '') {
    const cleanTarget = String(target || '').trim();
    if (!cleanTarget) return '';
    const key = `${mode}:${cleanTarget}`;
    const existing = savedDevices.find((x) => x.key === key);
    const keepPwd = $('connSavePwd').checked;
    const entry = {
      key,
      mode,
      target: cleanTarget,
      alias: existing && existing.alias ? existing.alias : (remoteOsHint ? `${remoteOsHint.toUpperCase()} 设备` : ''),
      group: existing && existing.group ? existing.group : 'other',
      thumb: existing && existing.thumb ? existing.thumb : '',
      token: keepPwd ? token : '',
      updatedAt: Date.now(),
    };
    if (routeHint === 'lan-p2p' || mode === 'direct') {
      savedStatusMap.set(key, 'lan');
    } else if (routeHint) {
      savedStatusMap.set(key, 'online');
    }
    savedDevices = [entry, ...savedDevices.filter((x) => x.key !== key)].slice(0, 12);
    saveSettings();
    renderSavedBook();
    return key;
  }
  function updateKeyMapBtn() {
    const btn = $('btnKeyMap');
    if (!btn) return;
    btn.classList.toggle('active', ctrlCmdMapEnabled);
    if (!ctrlCmdMapEnabled) {
      btn.textContent = '⌘ Ctrl↔Cmd: 关';
    } else if (localOs !== 'macos' && remoteOs === 'macos') {
      btn.textContent = '⌘ Ctrl→Cmd: 开';
    } else if (localOs === 'macos' && remoteOs !== 'macos') {
      btn.textContent = '⌘ Cmd→Ctrl: 开';
    } else {
      btn.textContent = '⌘ Ctrl↔Cmd: 开';
    }
  }

  setInterval(() => {
    if (!connected || !isTauri) return;
    curFps = secFrames;
    curRenderFps = secRenderedFrames;
    curKbps = secBytes / 1024;
    secFrames = 0;
    secRenderedFrames = 0;
    secBytes = 0;
    updateHud();
  }, 1000);

  setInterval(() => {
    if (connected && isTauri) {
      captureActiveSessionThumbnail();
    }
  }, 8000);

  // Auto Adaptive Bitrate Controller (EWMA RTT + 2-tick hysteresis to prevent ping-pong)
  setInterval(() => {
    if (!connected || !isTauri || !invoke) return;
    const rttRef = ewmaRttMs > 0 ? ewmaRttMs : lastRttMs;
    if ($('viewerQuality').value !== 'auto' || rttRef <= 0) {
      abrPendingTier = '';
      abrPendingCount = 0;
      return;
    }
    let nextTier = autoTier;
    if (rttRef < 24) {
      nextTier = '1920:78';
    } else if (rttRef > 98) {
      nextTier = '960:56';
    } else if (rttRef > 34 && rttRef <= 84) {
      nextTier = '1280:68';
    }
    if (nextTier === autoTier) {
      abrPendingTier = '';
      abrPendingCount = 0;
      return;
    }
    if (abrPendingTier === nextTier) {
      abrPendingCount++;
    } else {
      abrPendingTier = nextTier;
      abrPendingCount = 1;
    }
    if (abrPendingCount >= 2) {
      autoTier = nextTier;
      abrPendingTier = '';
      abrPendingCount = 0;
      const [mw, q] = nextTier.split(':').map(Number);
      invoke('remote_set_stream_quality', { maxWidth: mw, quality: q, fps: currentTargetFps() }).catch(() => {});
      log(`智能码率平滑调整: EWMA_RTT=${rttRef.toFixed(1)}ms -> ${mw}p Q=${q}`);
    }
  }, 4000);

  function saveSettings() {
    try {
      if (!deviceSecret) deviceSecret = randomHex(16);
      const data = {
        deviceSecret,
        hostDevId: $('hostDevId').value,
        hostToken: $('hostToken').value,
        hostPermPwd: $('hostPermPwd').value,
        hostViewOnlyPwd: $('hostViewOnlyPwd').value,
        hostBind: $('hostBind').value,
        hostRelay: $('hostRelay').value,
        hostFileRoot: $('hostFileRoot').value,
        hostRequireE2ee: $('hostRequireE2ee').checked,
        hostPreventSleep: $('hostPreventSleep').checked,
        hostCloseToTray: $('hostCloseToTray').checked,
        hostAutoStart: $('hostAutoStart').checked,
        hostAutoClipSync: $('hostAutoClipSync').checked,
        hostAllowAudio: $('hostAllowAudio').checked,
        hostAllowPrivacy: $('hostAllowPrivacy').checked,
        hostLanDiscovery: $('hostLanDiscovery').checked,
        hostAllowInput: $('hostAllowInput').checked,
        hostRequireConsent: $('hostRequireConsent').checked,
        hostAllowTunnel: $('hostAllowTunnel').checked,
        hostExec: $('hostExec').checked,
        connMode,
        connDirect: $('connDirect').value,
        connDevId: $('connDevId').value,
        connToken: $('connSavePwd').checked ? $('connToken').value : '',
        connSavePwd: $('connSavePwd').checked,
        connViewOnly: $('connViewOnly').checked,
        viewerQuality: $('viewerQuality').value,
        viewerFps: $('viewerFps').value,
        invertScroll,
        savedDevices,
      };
      localStorage.setItem(STORAGE_KEY_V2, JSON.stringify(data));
      updatePermBadge();
    } catch {
      // ignore storage errors
    }
  }

  function loadSettings() {
    try {
      let raw = localStorage.getItem(STORAGE_KEY_V2);
      let fromV1 = false;
      if (!raw) {
        raw = localStorage.getItem(STORAGE_KEY_V1);
        fromV1 = Boolean(raw);
      }
      if (raw) {
        const d = JSON.parse(raw);
        if (typeof d.deviceSecret === 'string' && d.deviceSecret.length >= 16) {
          deviceSecret = d.deviceSecret;
        }
        if (typeof d.hostDevId === 'string' && d.hostDevId.trim()) $('hostDevId').value = d.hostDevId;
        if (typeof d.hostToken === 'string') $('hostToken').value = d.hostToken;
        if (typeof d.hostPermPwd === 'string') $('hostPermPwd').value = d.hostPermPwd;
        if (typeof d.hostViewOnlyPwd === 'string') $('hostViewOnlyPwd').value = d.hostViewOnlyPwd;
        if (typeof d.hostBind === 'string' && d.hostBind.trim()) {
          $('hostBind').value = (fromV1 && d.hostBind.trim() === '127.0.0.1:19800') ? '0.0.0.0:19800' : d.hostBind;
        }
        if (typeof d.hostRelay === 'string') $('hostRelay').value = d.hostRelay;
        if (typeof d.hostFileRoot === 'string') $('hostFileRoot').value = d.hostFileRoot;
        if (typeof d.hostRequireE2ee === 'boolean') $('hostRequireE2ee').checked = d.hostRequireE2ee;
        if (typeof d.hostPreventSleep === 'boolean') $('hostPreventSleep').checked = d.hostPreventSleep;
        if (typeof d.hostCloseToTray === 'boolean') $('hostCloseToTray').checked = d.hostCloseToTray;
        if (typeof d.hostAutoStart === 'boolean') $('hostAutoStart').checked = d.hostAutoStart;
        if (typeof d.hostAutoClipSync === 'boolean') $('hostAutoClipSync').checked = d.hostAutoClipSync;
        if (typeof d.hostAllowAudio === 'boolean') $('hostAllowAudio').checked = d.hostAllowAudio;
        if (typeof d.hostAllowPrivacy === 'boolean') $('hostAllowPrivacy').checked = d.hostAllowPrivacy;
        if (typeof d.hostLanDiscovery === 'boolean') $('hostLanDiscovery').checked = d.hostLanDiscovery;
        if (typeof d.hostAllowInput === 'boolean') $('hostAllowInput').checked = d.hostAllowInput;
        if (typeof d.hostRequireConsent === 'boolean') $('hostRequireConsent').checked = d.hostRequireConsent;
        if (typeof d.hostAllowTunnel === 'boolean') $('hostAllowTunnel').checked = d.hostAllowTunnel;
        if (typeof d.hostExec === 'boolean') $('hostExec').checked = d.hostExec;
        if (typeof d.connDirect === 'string') $('connDirect').value = d.connDirect;
        if (typeof d.connDevId === 'string') $('connDevId').value = d.connDevId;
        if (typeof d.connSavePwd === 'boolean') $('connSavePwd').checked = d.connSavePwd;
        if ($('connSavePwd').checked && typeof d.connToken === 'string') {
          $('connToken').value = d.connToken;
        } else {
          $('connToken').value = '';
        }
        if (typeof d.connViewOnly === 'boolean') $('connViewOnly').checked = d.connViewOnly;
        if (typeof d.viewerQuality === 'string') $('viewerQuality').value = d.viewerQuality;
        if (typeof d.viewerFps === 'string' && ['15', '30', '60'].includes(d.viewerFps)) {
          $('viewerFps').value = d.viewerFps;
        }
        if (typeof d.invertScroll === 'boolean') invertScroll = d.invertScroll;
        if (Array.isArray(d.savedDevices)) savedDevices = d.savedDevices;
        if (d.connMode === 'direct' || d.connMode === 'relay') connMode = d.connMode;
      }
      const credsChanged = ensureUniqueHostCredentials();
      if (!deviceSecret) {
        deviceSecret = randomHex(16);
        saveSettings();
      } else if (fromV1 || credsChanged) {
        saveSettings();
      }
      updatePermBadge();
    } catch {
      if (!deviceSecret) deviceSecret = randomHex(16);
      ensureUniqueHostCredentials();
    }
  }

  // Fresh installs used to share device code 888100200 and password demo123.
  // Generate a unique device code and a CSPRNG temp password instead, and replace the legacy password.
  function ensureUniqueHostCredentials() {
    let changed = false;
    if (!$('hostDevId').value.trim()) {
      $('hostDevId').value = generateDeviceCode();
      changed = true;
      log('已为本机生成唯一设备代码');
    }
    const tok = $('hostToken').value.trim();
    if (tok.length < 6 || tok === LEGACY_DEFAULT_TOKEN) {
      $('hostToken').value = generateTempPassword();
      changed = true;
      if (tok === LEGACY_DEFAULT_TOKEN) {
        log('检测到不安全的旧版默认密码 demo123，已自动替换为随机临时密码');
      }
    }
    if ($('connToken').value.trim() === LEGACY_DEFAULT_TOKEN) {
      $('connToken').value = '';
      changed = true;
    }
    return changed;
  }

  function applyConnMode(mode) {
    if (!isDesktopApp && mode === 'direct' && window.CopyToDeskWebBridge) {
      mode = 'relay';
    }
    connMode = mode;
    document.querySelectorAll('.mode-btn').forEach((x) => x.classList.toggle('active', x.dataset.connmode === mode));
    $('fieldDirect').style.display = mode === 'direct' ? 'block' : 'none';
    $('fieldRelay').style.display = mode === 'relay' ? 'block' : 'none';
    $('relayQuickBar').style.display = mode === 'relay' ? 'flex' : 'none';
    $('relayAddrPreview').textContent = $('hostRelay').value.trim() || '38.34.13.214:19901';
  }

  // ---- 100% Full-Window Aspect-Preserving Viewport Scaling (zjdesk videoFullBox style) ----
  function fitCanvasToViewport() {
    const stage = $('viewerStage');
    if (!stage || !cvs) return;
    const cw = Math.max(1, cvs.width || streamW || 1280);
    const ch = Math.max(1, cvs.height || streamH || 720);
    const sw = Math.max(1, stage.clientWidth);
    const sh = Math.max(1, stage.clientHeight);
    if (scaleOneToOne) {
      cvs.style.width = `${cw}px`;
      cvs.style.height = `${ch}px`;
      stage.style.alignItems = ch > sh ? 'flex-start' : 'center';
      stage.style.justifyContent = cw > sw ? 'flex-start' : 'center';
      return;
    }
    stage.style.alignItems = 'center';
    stage.style.justifyContent = 'center';
    const scale = Math.min(sw / cw, sh / ch);
    cvs.style.width = `${Math.max(1, Math.floor(cw * scale))}px`;
    cvs.style.height = `${Math.max(1, Math.floor(ch * scale))}px`;
  }

  function updateMoreDrawerAnchor() {
    const bar = $('viewerBar');
    const drawer = $('viewerMoreDrawer');
    if (!bar || !drawer) return;
    const rect = bar.getBoundingClientRect();
    if (rect.top > window.innerHeight * 0.52) {
      drawer.style.top = 'auto';
      drawer.style.bottom = 'calc(100% + 8px)';
    } else {
      drawer.style.bottom = 'auto';
      drawer.style.top = 'calc(100% + 8px)';
    }
  }

  function setViewerMenuOpen(open) {
    viewerMenuOpen = Boolean(open);
    if (viewerMenuOpen) updateMoreDrawerAnchor();
    $('viewerMoreDrawer').classList.toggle('open', viewerMenuOpen);
    $('btnViewerMenu').classList.toggle('active', viewerMenuOpen);
  }

  function syncImmersiveMode() {
    const inViewer = activeTab === 'viewer' && connected;
    document.body.classList.toggle('viewer-immersive', inViewer);
    $('viewerBar').classList.toggle('visible', inViewer);
    $('viewerBar').classList.toggle('collapsed', inViewer && capsuleCollapsed);
    $('fsHoverTab').classList.toggle('visible', inViewer && capsuleCollapsed);
    $('liveViewerReturnBar').style.display = (connected && activeTab !== 'viewer') ? 'flex' : 'none';
    if (!inViewer || capsuleCollapsed) {
      setViewerMenuOpen(false);
    }
    if (inViewer) {
      requestAnimationFrame(fitCanvasToViewport);
    }
  }

  if (typeof ResizeObserver === 'function' && $('viewerStage')) {
    const ro = new ResizeObserver(() => {
      if (connected && activeTab === 'viewer') fitCanvasToViewport();
    });
    ro.observe($('viewerStage'));
  }
  window.addEventListener('resize', () => {
    if (capsuleCustomPos) {
      const bar = $('viewerBar');
      const bw = Math.max(180, bar.offsetWidth || 320);
      const bh = Math.max(36, bar.offsetHeight || 40);
      capsuleCustomPos.left = Math.max(6, Math.min(window.innerWidth - bw - 6, capsuleCustomPos.left));
      capsuleCustomPos.top = Math.max(6, Math.min(window.innerHeight - bh - 6, capsuleCustomPos.top));
      bar.style.left = `${capsuleCustomPos.left}px`;
      bar.style.top = `${capsuleCustomPos.top}px`;
    }
    if (connected && activeTab === 'viewer') fitCanvasToViewport();
  });

  function switchTab(name) {
    activeTab = name;
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
    document.querySelectorAll('.tab-page').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + name));
    syncImmersiveMode();
    if (name === 'viewer' && connected) {
      setTimeout(() => cvs.focus(), 20);
    }
    if (name === 'files' && connected) {
      refreshRemoteDir().catch(() => {});
    }
    if (name === 'ops' && connected) {
      refreshTunnelList().catch(() => {});
    }
  }

  document.querySelectorAll('.nav-item').forEach((b) => {
    b.addEventListener('click', () => switchTab(b.dataset.tab));
  });
  if ($('btnBackHome')) $('btnBackHome').addEventListener('click', () => switchTab('home'));
  $('btnReturnViewer').addEventListener('click', () => switchTab('viewer'));
  $('btnExitImmersive').addEventListener('click', () => {
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
    switchTab('home');
  });
  if ($('btnClearLog')) $('btnClearLog').addEventListener('click', () => { $('eventLog').textContent = ''; });

  document.querySelectorAll('.mode-btn').forEach((b) => {
    b.addEventListener('click', () => {
      applyConnMode(b.dataset.connmode);
      saveSettings();
    });
  });

  document.querySelectorAll('#bookGroupBar .group-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeBookGroup = btn.dataset.group || 'all';
      renderSavedBook();
    });
  });
  $('btnProbeBook').addEventListener('click', () => {
    probeSavedBook(false);
  });

  function currentQuality() {
    const raw = $('viewerQuality').value || 'auto';
    const spec = raw === 'auto' ? autoTier : raw;
    const parts = spec.split(':');
    return { maxWidth: Number(parts[0]) || 0, quality: Number(parts[1]) || 68 };
  }

  for (const id of ['hostDevId', 'hostToken', 'hostPermPwd', 'hostViewOnlyPwd', 'hostBind', 'hostRelay', 'hostFileRoot', 'connDirect', 'connDevId', 'connToken']) {
    $(id).addEventListener('input', () => {
      if (id === 'hostDevId') $('displayCode').textContent = formatDeviceCode($('hostDevId').value);
      if (id === 'hostBind') $('hostAddrHint').textContent = `局域网直连监听：${$('hostBind').value.trim() || '0.0.0.0:19800'}`;
      if (id === 'hostRelay') $('relayAddrPreview').textContent = $('hostRelay').value.trim() || '未配置中继';
      saveSettings();
    });
    $(id).addEventListener('change', saveSettings);
  }

  $('viewerQuality').addEventListener('change', () => {
    saveSettings();
    if (connected && isTauri && invoke) {
      const { maxWidth, quality } = currentQuality();
      invoke('remote_set_stream_quality', { maxWidth, quality, fps: currentTargetFps() }).catch(() => {});
      toast($('viewerQuality').value === 'auto' ? '已启用智能网络自适应画质' : '已切换画质并请求关键帧');
    }
  });

  $('viewerFps').addEventListener('change', () => {
    saveSettings();
    const fps = currentTargetFps();
    updateStatsHudPanel();
    if (connected && isTauri && invoke) {
      const { maxWidth, quality } = currentQuality();
      invoke('remote_set_stream_quality', { maxWidth, quality, fps }).catch(() => {});
      toast(`已切换目标推流帧率为 ${fps} FPS`, 'ok');
      log(`动态调整远端抓屏目标帧率: ${fps} FPS`);
    }
    cvs.focus();
  });

  $('btnStatsHud').addEventListener('click', () => {
    statsHudOpen = !statsHudOpen;
    $('btnStatsHud').classList.toggle('active', statsHudOpen);
    $('statsHudPanel').style.display = statsHudOpen ? 'flex' : 'none';
    updateStatsHudPanel();
    cvs.focus();
  });

  for (const id of ['hostRequireE2ee', 'hostPreventSleep', 'hostAutoStart', 'hostAutoClipSync', 'hostAllowAudio', 'hostAllowPrivacy', 'hostLanDiscovery', 'hostAllowInput', 'hostRequireConsent', 'hostAllowTunnel', 'hostExec', 'connSavePwd', 'connViewOnly']) {
    $(id).addEventListener('change', saveSettings);
  }
  $('hostOsAutoStart').addEventListener('change', async () => {
    if (!isDesktopApp || !invoke) {
      $('hostOsAutoStart').checked = false;
      toast('仅桌面安装包支持系统开机自启', 'err');
      return;
    }
    const want = $('hostOsAutoStart').checked;
    try {
      await invoke('set_os_autostart', { enabled: want });
      if (want && !$('hostAutoStart').checked) {
        $('hostAutoStart').checked = true;
        saveSettings();
      }
      toast(want ? '已开启系统开机自启（登录时静默进托盘并自动开启被控）' : '已关闭系统开机自启', 'ok');
      log(`系统开机自启状态已更新: ${want}`);
    } catch (e) {
      $('hostOsAutoStart').checked = !want;
      toast('设置开机自启失败: ' + e, 'err');
    }
  });
  $('hostCloseToTray').addEventListener('change', () => {
    saveSettings();
    if (isDesktopApp && invoke) {
      invoke('set_close_to_tray', { enabled: $('hostCloseToTray').checked }).catch(() => {});
    }
  });
  $('btnOpenSharedRoot').addEventListener('click', async () => {
    if (!isDesktopApp || !invoke) {
      toast('仅桌面端支持打开本机共享目录');
      return;
    }
    try {
      const dir = await invoke('open_shared_dir', { customPath: $('hostFileRoot').value.trim() });
      toast('已打开本机共享目录: ' + dir);
    } catch (e) {
      toast('打开共享目录失败: ' + e, 'err');
    }
  });
  $('btnCopyMacFix').addEventListener('click', async () => {
    const cmd = 'sudo xattr -rd com.apple.quarantine /Applications/CopyToDesk.app';
    if (isTauri && invoke) await invoke('local_clipboard_set', { text: cmd }).catch(() => {});
    else if (navigator.clipboard) navigator.clipboard.writeText(cmd).catch(() => {});
    toast('已复制 macOS 放行命令，粘贴至终端执行即可', 'ok');
  });

  $('btnOpenReleasePage').addEventListener('click', async () => {
    if (isDesktopApp && invoke) {
      await invoke('open_external_url', { url: latestReleaseUrl }).catch(() => {});
    } else {
      window.open(latestReleaseUrl, '_blank');
    }
  });

  $('btnRunDiag').addEventListener('click', async () => {
    if (!isTauri || !invoke) {
      toast('仅桌面安装包支持本机硬件与网络诊断', 'err');
      return;
    }
    $('btnRunDiag').disabled = true;
    $('btnRunDiag').textContent = '🩺 诊断中...';
    try {
      const d = await invoke('run_diagnostics', { relayAddr: $('hostRelay').value.trim() });
      const box = $('diagResultBox');
      box.style.display = 'block';
      $('btnOpenReleasePage').style.display = 'none';
      const relayIcon = d.relayOk ? '✅' : '❌';
      const capIcon = d.width > 0 && d.height > 0 ? '✅' : '⚠️';
      const audIcon = d.audioSupported ? '✅ 支持' : 'ℹ️ 未启用/无回环设备';
      $('diagResultText').textContent =
        `[v${d.version} · ${d.os}/${d.arch}] ` +
        `公网中继: ${relayIcon} ${d.relayDetail} ｜ ` +
        `抓屏引擎: ${capIcon} ${d.captureBackend} (${d.width}×${d.height}, ${d.monitors}屏) ｜ ` +
        `系统声音回环: ${audIcon} ｜ ` +
        `开机自启: ${d.osAutoStart ? '已开启' : '未开启'}`;
      toast('系统与网络诊断已完成', d.relayOk ? 'ok' : '');
    } catch (e) {
      toast('诊断失败: ' + e, 'err');
    } finally {
      $('btnRunDiag').disabled = false;
      $('btnRunDiag').textContent = '🩺 网络与权限诊断';
    }
  });

  function compareSemver(a, b) {
    const pa = String(a || '').replace(/^v/i, '').split('.').map(Number);
    const pb = String(b || '').replace(/^v/i, '').split('.').map(Number);
    for (let i = 0; i < 3; i++) {
      const va = pa[i] || 0;
      const vb = pb[i] || 0;
      if (va > vb) return 1;
      if (va < vb) return -1;
    }
    return 0;
  }

  $('btnCheckUpdate').addEventListener('click', async () => {
    $('btnCheckUpdate').disabled = true;
    $('btnCheckUpdate').textContent = '🔄 检查中...';
    try {
      const r = await fetch('https://api.github.com/repos/MySQL-coder/copytodesk/releases/latest');
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const rel = await r.json();
      const latestTag = String(rel.tag_name || '').replace(/^v/i, '');
      latestReleaseUrl = rel.html_url || 'https://github.com/MySQL-coder/copytodesk/releases';
      const box = $('diagResultBox');
      box.style.display = 'block';
      if (compareSemver(latestTag, currentAppVersion) > 0) {
        $('diagResultText').textContent = `🎉 发现新版本 v${latestTag}（当前版本 v${currentAppVersion}）！点击下方按钮即可直接下载对应系统最新安装包。`;
        $('btnOpenReleasePage').style.display = 'inline-flex';
        toast(`发现新版本 v${latestTag}`, 'ok');
      } else {
        $('diagResultText').textContent = `✅ 当前已是最新版本 (v${currentAppVersion})，GitHub 最新发布版本为 v${latestTag || currentAppVersion}。`;
        $('btnOpenReleasePage').style.display = 'inline-flex';
        toast(`当前已是最新版本 v${currentAppVersion}`, 'ok');
      }
    } catch (e) {
      toast('检查更新失败（请确认外网可访问 GitHub API）: ' + e.message, 'err');
    } finally {
      $('btnCheckUpdate').disabled = false;
      $('btnCheckUpdate').textContent = '🔄 检查版本更新';
    }
  });

  $('btnClearBook').addEventListener('click', () => {
    savedDevices = [];
    saveSettings();
    renderSavedBook();
    toast('已清空设备簿记录');
  });

  $('btnRotateSecret').addEventListener('click', () => {
    deviceSecret = randomHex(16);
    saveSettings();
    log('已重新生成本机防抢注密钥（若原设备码已绑定旧密钥，请同步更换新设备代码）');
    toast('已重置本机防抢注密钥', 'ok');
  });

  $('btnCopyCode').addEventListener('click', async () => {
    const val = $('hostDevId').value.trim();
    if (isTauri && invoke) await invoke('local_clipboard_set', { text: val }).catch(() => {});
    else if (navigator.clipboard) navigator.clipboard.writeText(val).catch(() => {});
    toast('已复制设备代码', 'ok');
  });
  $('btnCopyPwd').addEventListener('click', async () => {
    const val = $('hostToken').value;
    if (isTauri && invoke) await invoke('local_clipboard_set', { text: val }).catch(() => {});
    else if (navigator.clipboard) navigator.clipboard.writeText(val).catch(() => {});
    toast('已复制临时密码', 'ok');
  });
  $('btnTogglePwd').addEventListener('click', () => {
    $('hostToken').type = $('hostToken').type === 'password' ? 'text' : 'password';
  });
  $('btnGenPwd').addEventListener('click', () => {
    const p = generateTempPassword();
    $('hostToken').value = p;
    saveSettings();
    toast(hostRunning ? '已刷新临时密码（点「保存并热重载被控」后生效）：' + p : '已刷新临时密码：' + p);
  });

  async function refreshDevices() {
    if (isDesktopApp) {
      toast('当前中继：' + ($('hostRelay').value.trim() || '未配置'));
      return;
    }
    try {
      const r = await fetch('/api/devices');
      const data = await r.json();
      const wrap = $('devCards');
      wrap.innerHTML = '';
      if (data.privacyProtected) {
        log(`中继隐私防枚举已开启（当前在线设备总数: ${data.onlineCount || 0}，请直接输入目标设备码连接）`);
        return;
      }
      for (const d of data.devices || []) {
        const card = document.createElement('div');
        card.className = 'dev-card';
        // Relay-supplied names are untrusted: build DOM nodes, never innerHTML.
        const dot = document.createElement('span');
        dot.className = 'dot ok';
        const body = document.createElement('div');
        const idLine = document.createElement('div');
        idLine.style.fontWeight = '600';
        idLine.style.fontSize = '13.5px';
        idLine.textContent = `${formatDeviceCode(d.deviceId)}${d.owned ? ' 🛡' : ''}`;
        const nameLine = document.createElement('div');
        nameLine.style.fontSize = '11.5px';
        nameLine.style.color = 'var(--muted)';
        nameLine.textContent = String(d.name || '');
        body.appendChild(idLine);
        body.appendChild(nameLine);
        card.appendChild(dot);
        card.appendChild(body);
        card.addEventListener('click', () => {
          $('connDevId').value = d.deviceId;
          saveSettings();
          toast('已选中设备 ' + d.deviceId);
        });
        wrap.appendChild(card);
      }
      if ((data.devices || []).length > 0 && !$('connDevId').value) $('connDevId').value = data.devices[0].deviceId;
      log(`在线设备数: ${(data.devices || []).length}`);
    } catch (e) {
      log('刷新设备失败: ' + e.message);
    }
  }
  $('btnRefreshDevs').addEventListener('click', refreshDevices);

  $('btnScanLan').addEventListener('click', async () => {
    if (!isDesktopApp || !invoke) {
      toast('局域网 UDP 广播扫描仅支持桌面安装包环境', 'err');
      return;
    }
    $('btnScanLan').disabled = true;
    $('btnScanLan').textContent = '📡 扫描中...';
    try {
      const peers = await invoke('scan_lan_devices');
      const wrap = $('lanDiscWrap');
      const grid = $('lanDiscGrid');
      grid.innerHTML = '';
      if (!peers || peers.length === 0) {
        wrap.style.display = 'none';
        toast('未在当前局域网发现开启被控的设备（请确认对方已启动被控且监听 0.0.0.0）');
        return;
      }
      wrap.style.display = 'block';
      $('lanDiscTitle').textContent = `📡 局域网已发现 ${peers.length} 台在线设备（点击卡片自动填入直连地址）`;
      for (const p of peers) {
        const card = document.createElement('div');
        card.className = 'book-card';
        const infoDiv = document.createElement('div');
        infoDiv.style.minWidth = '0';
        infoDiv.style.flex = '1';

        const t1 = document.createElement('div');
        t1.style.fontWeight = '600';
        t1.style.fontSize = '13px';
        t1.textContent = `${p.deviceName || 'CopyToDesk'} (${formatDeviceCode(p.deviceId)})`;

        const t2 = document.createElement('div');
        t2.style.fontSize = '11px';
        t2.style.color = 'var(--muted)';
        t2.textContent = `⚡ ${p.addr} · ${(p.os || '').toUpperCase()}`;

        infoDiv.appendChild(t1);
        infoDiv.appendChild(t2);
        card.appendChild(infoDiv);
        card.addEventListener('click', () => {
          applyConnMode('direct');
          $('connDirect').value = p.addr;
          saveSettings();
          $('connToken').focus();
          toast(`已选中局域网设备 ${p.addr}`, 'ok');
        });
        grid.appendChild(card);
      }
      toast(`扫描完成：发现 ${peers.length} 台局域网设备`, 'ok');
    } catch (e) {
      toast('局域网扫描失败: ' + e, 'err');
    } finally {
      $('btnScanLan').disabled = false;
      $('btnScanLan').textContent = '📡 扫描局域网设备';
    }
  });

  // Poll host relay status + live connected viewers audit
  async function refreshHostStatusAudit() {
    if (!hostRunning || !isTauri || !invoke) return;
    try {
      const st = await invoke('host_status');
      if (!st || !st.running) return;
      const ob = $('ownerInfoBadge');
      if (st.relayStatus === 'connected') {
        ob.style.display = 'inline-flex';
        ob.className = 'badge ok';
        ob.textContent = '🛡 防抢注已锁定 · 中继在线';
      } else if (st.relayStatus === 'already_owned') {
        ob.style.display = 'inline-flex';
        ob.className = 'badge err';
        ob.textContent = '⚠ 设备码已被他人占用';
        $('hostAddrHint').textContent = '⚠ 该设备代码已被其他设备绑定！请在「高级设置」更换本机设备代码后重启服务';
      } else if (st.relayStatus === 'reconnecting' || st.relayStatus === 'connecting') {
        ob.style.display = 'inline-flex';
        ob.className = 'badge';
        ob.textContent = '中继连接中...';
      } else {
        ob.style.display = 'none';
      }

      const sessions = st.activeSessions || [];
      if (sessions.length > 0) {
        $('activeSessionsBar').style.display = 'flex';
        $('activeSessionsText').textContent = `👁 当前正在被远控 (${sessions.length} 台)：${sessions.join(', ')}`;
        $('hostChatWrap').style.display = 'block';
      } else {
        $('activeSessionsBar').style.display = 'none';
      }
    } catch {
      // ignore
    }
  }

  setInterval(() => {
    if (hostRunning) refreshHostStatusAudit();
  }, 3000);

  $('btnKickViewers').addEventListener('click', async () => {
    if (!isTauri || !invoke) return;
    await invoke('host_kick_viewers').catch(() => {});
    $('activeSessionsBar').style.display = 'none';
    log('已主动强制断开所有正在远控本机的会话');
    toast('已断开所有远控会话', 'ok');
    setTimeout(refreshHostStatusAudit, 400);
  });

  async function startHostService(silent = false) {
    isDesktopApp = Boolean(getNativeTauriInvoke());
    invoke = getTauriInvoke();
    if (!isDesktopApp || !invoke) {
      if (!silent) toast('浏览器零安装模式仅作为主控端运行；如需开启本机被控请下载桌面安装包', 'err');
      return false;
    }
    saveSettings();
    $('btnStartHost').disabled = true;
    $('btnStartHost').textContent = '启动中...';
    try {
      const bindAddr = $('hostBind').value.trim() || '0.0.0.0:19800';
      const relayVal = $('hostRelay').value.trim();
      const st = await invoke('start_host', {
        config: {
          bindAddr,
          token: $('hostToken').value,
          unattendedToken: $('hostPermPwd').value.trim(),
          viewOnlyToken: $('hostViewOnlyPwd').value.trim(),
          deviceId: $('hostDevId').value.replace(/\s+/g, ''),
          deviceSecret,
          deviceName: `CopyToDesk-${localOs}`,
          relayAddr: relayVal ? relayVal : null,
          fps: currentTargetFps(),
          jpegQuality: 72,
          forceSynthetic: false,
          fileRoot: $('hostFileRoot').value.trim(),
          allowInput: $('hostAllowInput').checked,
          allowExec: $('hostExec').checked,
          execAllowlist: ['echo', 'hostname', 'whoami'],
          preventSleep: $('hostPreventSleep').checked,
          autoClipboardSync: $('hostAutoClipSync').checked,
          allowAudio: $('hostAllowAudio').checked,
          allowPrivacyMode: $('hostAllowPrivacy').checked,
          lanDiscovery: $('hostLanDiscovery').checked,
          requireE2ee: $('hostRequireE2ee').checked,
          requireConsentForTemp: $('hostRequireConsent').checked,
          allowTcpTunnel: $('hostAllowTunnel').checked,
        },
      });
      hostRunning = true;
      $('hostBadge').textContent = '被控运行中';
      $('hostBadge').className = 'badge ok';
      const monCount = (st.monitors && st.monitors.length) ? ` · ${st.monitors.length}屏` : '';
      $('captureInfoBadge').textContent = `${st.captureBackend} · ${st.width}×${st.height}${monCount}`;
      const lanHint = (st.lanAddrs && st.lanAddrs.length > 0) ? `局域网IP: ${st.lanAddrs.join(', ')}` : st.bindAddr;
      const sleepTag = st.preventSleep ? ' + 防休眠' : '';
      $('hostAddrHint').textContent = `${lanHint}（E2EE${sleepTag} + 20s 保活已启用）`;
      $('hostQuickInfo').textContent = `被控运行中 (${relayVal ? '中继+内网双栈' : st.bindAddr})`;
      $('hostNavDot').className = 'nav-dot on';
      $('btnStartHost').style.display = 'none';
      $('btnStopHost').style.display = 'inline-flex';
      log(`被控启动成功: ${st.captureBackend} ${st.width}x${st.height} | 共享目录=${st.fileRoot || ''}`);
      if (!silent) toast(`被控已启动 (${st.width}×${st.height})`, 'ok');
      setTimeout(refreshHostStatusAudit, 800);
      return true;
    } catch (e) {
      $('hostBadge').textContent = '启动失败';
      $('hostBadge').className = 'badge err';
      log('被控启动失败: ' + e);
      if (!silent) toast('启动失败: ' + e, 'err');
      return false;
    } finally {
      $('btnStartHost').disabled = false;
      $('btnStartHost').textContent = '启动被控服务';
    }
  }

  $('btnStartHost').addEventListener('click', () => {
    startHostService(false);
  });

  $('btnApplyHostSettings').addEventListener('click', async () => {
    saveSettings();
    if (hostRunning) {
      const ok = await startHostService(true);
      if (ok) {
        toast('已保存配置并热重载本机被控服务', 'ok');
      }
    } else {
      toast('设置已保存（下次开启被控立即生效）', 'ok');
    }
  });

  $('btnStopHost').addEventListener('click', async () => {
    invoke = getTauriInvoke();
    if (!invoke) return;
    await invoke('stop_host');
    hostRunning = false;
    $('hostBadge').textContent = '被控已停止';
    $('hostBadge').className = 'badge';
    $('captureInfoBadge').textContent = '待启动';
    $('ownerInfoBadge').style.display = 'none';
    $('activeSessionsBar').style.display = 'none';
    $('hostQuickInfo').textContent = '被控服务：已停止';
    $('hostNavDot').className = 'nav-dot';
    $('btnStopHost').style.display = 'none';
    $('btnStartHost').style.display = 'inline-flex';
    log('被控服务已秒停释放端口');
    toast('已停止本机被控服务');
  });

  // ---- Multi-Monitor Selector Helper ----
  function populateMonitorSelect(monitors, activeIndex) {
    const sel = $('viewerMonitor');
    sel.innerHTML = '';
    const list = Array.isArray(monitors) ? monitors : [];
    if (list.length === 0) {
      sel.style.display = 'none';
      return;
    }
    sel.style.display = 'inline-block';
    for (const m of list) {
      const opt = document.createElement('option');
      opt.value = String(m.index);
      opt.style.color = '#000';
      const pri = m.isPrimary ? '主屏 ' : '';
      opt.textContent = `🖥 屏幕${m.index + 1} (${pri}${m.width}×${m.height})`;
      if (m.index === activeIndex) opt.selected = true;
      sel.appendChild(opt);
    }
  }

  $('viewerMonitor').addEventListener('change', async () => {
    if (!connected || !isTauri || !invoke) return;
    const idx = Number($('viewerMonitor').value) || 0;
    try {
      const ack = await invoke('remote_select_monitor', { index: idx });
      if (ack && ack.ok) {
        origW = ack.width;
        origH = ack.height;
        streamW = ack.width;
        streamH = ack.height;
        populateMonitorSelect(ack.monitors, ack.activeMonitor);
        fitCanvasToViewport();
        toast(`已切换至屏幕 ${ack.activeMonitor + 1} (${ack.width}×${ack.height})`, 'ok');
        log(`远端显示器已切换: index=${ack.activeMonitor} (${ack.width}x${ack.height})`);
      }
    } catch (e) {
      toast('切换显示器失败: ' + e, 'err');
    }
    cvs.focus();
  });

  // ---- Remote Cursor Shape + Floating Indicator ----
  function handleRemoteCursor(cur) {
    if (!connected) return;
    if (!cur.visible) {
      cvs.style.cursor = 'none';
      $('remoteCursorDot').style.display = 'none';
      return;
    }
    cvs.style.cursor = CURSOR_CSS_MAP[cur.shape] || 'default';
    const dot = $('remoteCursorDot');
    dot.style.display = 'block';
    dot.style.opacity = '0.9';
    dot.style.left = `${((cur.normX / 65535) * 100).toFixed(2)}%`;
    dot.style.top = `${((cur.normY / 65535) * 100).toFixed(2)}%`;
    if (cursorHideTimer) clearTimeout(cursorHideTimer);
    cursorHideTimer = setTimeout(() => {
      dot.style.opacity = '0';
    }, 1400);
  }

  // ---- Zero-Base64 Binary IPC Channel + Off-Main-Thread createImageBitmap Renderer ----
  let renderChain = Promise.resolve();
  const snapCanvas = document.createElement('canvas');
  const snapCtx = snapCanvas.getContext('2d');

  async function decodeBlobTile(blob, x, y, w, h) {
    if (typeof createImageBitmap === 'function') {
      try {
        const bmp = await createImageBitmap(blob);
        return { bmp, isBitmap: true, x, y, w, h };
      } catch {
        // fall through to object URL Image fallback
      }
    }
    return new Promise((resolve) => {
      const url = URL.createObjectURL(blob);
      const img = new Image();
      img.onload = () => {
        URL.revokeObjectURL(url);
        resolve({ bmp: img, isBitmap: false, x, y, w, h });
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        resolve(null);
      };
      img.src = url;
    });
  }

  async function decodeTileImage(t) {
    const u8 = base64ToUint8(t.dataBase64);
    const blob = new Blob([u8], { type: t.mime });
    return decodeBlobTile(blob, t.x, t.y, t.w, t.h);
  }

  function enqueueTileBatchRender(screenW, screenH, isKeyFrame, hasLossless, byteLen, decodeAllFn) {
    if (!connected) return;
    secFrames++;
    secBytes += byteLen || 0;
    streamW = screenW;
    streamH = screenH;
    if (isKeyFrame) losslessState = false;
    if (hasLossless) losslessState = true;

    renderChain = renderChain.then(async () => {
      if (!connected) return;
      if (cvs.width !== screenW || cvs.height !== screenH) {
        const hadPixels = cvs.width > 0 && cvs.height > 0 && !isKeyFrame;
        if (hadPixels) {
          snapCanvas.width = cvs.width;
          snapCanvas.height = cvs.height;
          snapCtx.drawImage(cvs, 0, 0);
        }
        cvs.width = screenW;
        cvs.height = screenH;
        fitCanvasToViewport();
        if (hadPixels) {
          ctx.drawImage(snapCanvas, 0, 0, screenW, screenH);
        }
      }
      const decoded = await decodeAllFn();
      for (const item of decoded) {
        if (item) {
          ctx.drawImage(item.bmp, item.x, item.y, item.w, item.h);
          if (item.isBitmap && typeof item.bmp.close === 'function') {
            item.bmp.close();
          }
        }
      }
      secRenderedFrames++;
      if (!initialThumbCaptured && activeSessionBookKey) {
        initialThumbCaptured = true;
        setTimeout(() => {
          if (connected) captureActiveSessionThumbnail();
        }, 250);
      }
      updateHud();
    }).catch(() => {});
  }

  function handleBinaryTileFrame(rawMsg) {
    if (!connected) return;
    let u8 = null;
    if (rawMsg instanceof ArrayBuffer) {
      u8 = new Uint8Array(rawMsg);
    } else if (ArrayBuffer.isView(rawMsg)) {
      u8 = new Uint8Array(rawMsg.buffer, rawMsg.byteOffset, rawMsg.byteLength);
    } else if (Array.isArray(rawMsg)) {
      u8 = new Uint8Array(rawMsg);
    }
    if (!u8 || u8.byteLength < 25) return;

    const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const hdrFlags = view.getUint8(0);
    const screenW = view.getUint16(13, true);
    const screenH = view.getUint16(15, true);
    const count = view.getUint16(19, true);
    const encodeUs = view.getUint32(21, true);
    if (encodeUs > 0) {
      lastEncodeMs = encodeUs / 1000;
    }
    const isKeyFrame = (hdrFlags & 1) !== 0;
    const hasLossless = (hdrFlags & 2) !== 0;
    const byteLen = u8.byteLength - 1;

    const tileSlices = [];
    let pos = 25;
    for (let i = 0; i < count; i++) {
      if (pos + 14 > u8.byteLength) break;
      const x = view.getUint16(pos, true);
      const y = view.getUint16(pos + 2, true);
      const w = view.getUint16(pos + 4, true);
      const h = view.getUint16(pos + 6, true);
      const enc = view.getUint8(pos + 8);
      const len = view.getUint32(pos + 10, true);
      pos += 14;
      if (pos + len > u8.byteLength) break;
      const mime = enc === 2 ? 'image/png' : 'image/jpeg';
      const bytes = u8.subarray(pos, pos + len);
      tileSlices.push({ bytes, mime, x, y, w, h });
      pos += len;
    }

    enqueueTileBatchRender(screenW, screenH, isKeyFrame, hasLossless, byteLen, () =>
      Promise.all(tileSlices.map((s) => decodeBlobTile(new Blob([s.bytes], { type: s.mime }), s.x, s.y, s.w, s.h)))
    );
  }

  // ---- IMA-ADPCM 4:1 Real-Time WebAudio Player + Binary Audio Channel ----
  const IMA_INDEX_TABLE = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];
  const IMA_STEP_TABLE = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
  ];

  function ensureAudioContext() {
    const AudioCtor = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtor) return null;
    if (!audioCtx) {
      audioCtx = new AudioCtor();
      if (typeof audioCtx.createMediaStreamDestination === 'function') {
        audioRecordDest = audioCtx.createMediaStreamDestination();
      }
      audioNextTime = 0;
    }
    if (audioCtx.state === 'suspended') {
      audioCtx.resume().catch(() => {});
    }
    return audioCtx;
  }

  function handleBinaryAudioFrame(rawMsg) {
    if (!connected || !audioEnabled) return;
    let u8 = null;
    if (rawMsg instanceof ArrayBuffer) {
      u8 = new Uint8Array(rawMsg);
    } else if (ArrayBuffer.isView(rawMsg)) {
      u8 = new Uint8Array(rawMsg.buffer, rawMsg.byteOffset, rawMsg.byteLength);
    } else if (Array.isArray(rawMsg)) {
      u8 = new Uint8Array(rawMsg);
    }
    if (!u8 || u8.byteLength < 13) return;

    const ac = ensureAudioContext();
    if (!ac) return;

    const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const sampleRate = view.getUint32(0, true) || 24000;
    const sampleCount = view.getUint16(6, true);
    let pred = view.getInt16(8, true);
    let idx = Math.max(0, Math.min(88, view.getUint8(10)));
    if (sampleCount === 0) return;

    const floats = new Float32Array(sampleCount);
    const dataOff = 12;
    for (let i = 0; i < sampleCount; i++) {
      const bytePos = dataOff + (i >> 1);
      if (bytePos >= u8.byteLength) break;
      const code = (i & 1) === 0 ? (u8[bytePos] & 0x0f) : ((u8[bytePos] >> 4) & 0x0f);
      const step = IMA_STEP_TABLE[idx];
      let vpdiff = step >> 3;
      if (code & 4) vpdiff += step;
      if (code & 2) vpdiff += step >> 1;
      if (code & 1) vpdiff += step >> 2;
      if (code & 8) pred -= vpdiff;
      else pred += vpdiff;
      if (pred > 32767) pred = 32767;
      else if (pred < -32768) pred = -32768;
      idx += IMA_INDEX_TABLE[code];
      if (idx < 0) idx = 0;
      else if (idx > 88) idx = 88;
      floats[i] = pred / 32768.0;
    }

    try {
      const buf = ac.createBuffer(1, sampleCount, sampleRate);
      buf.getChannelData(0).set(floats);
      const src = ac.createBufferSource();
      src.buffer = buf;
      src.connect(ac.destination);
      if (audioRecordDest) {
        src.connect(audioRecordDest);
      }
      const now = ac.currentTime;
      if (audioNextTime < now + 0.005 || audioNextTime > now + 0.35) {
        audioNextTime = now + 0.045;
      }
      src.start(audioNextTime);
      audioNextTime += buf.duration;
    } catch {
      // ignore WebAudio scheduling errors
    }
  }

  function createAudioStreamChannel() {
    const ChannelCtor = getTauriChannelCtor();
    if (!ChannelCtor) return null;
    const ch = new ChannelCtor();
    ch.onmessage = (msg) => {
      handleBinaryAudioFrame(msg);
    };
    return ch;
  }

  function updateViewerP6Buttons() {
    $('btnAudioToggle').classList.toggle('active', audioEnabled);
    $('btnAudioToggle').textContent = audioEnabled ? '🔊 声音: 开' : '🔇 声音: 关';
    $('btnPrivacyToggle').classList.toggle('active', privacyActive);
    $('btnPrivacyToggle').textContent = privacyActive ? '🕶 隐私屏: 开' : '🕶 隐私屏: 关';
    $('btnAutoLock').classList.toggle('active', lockOnDisconnect);
    $('btnAutoLock').textContent = lockOnDisconnect ? '🔒 断开锁屏: 开' : '🔒 断开锁屏: 关';
  }

  async function stopSessionRecording() {
    if (recTimer) {
      clearInterval(recTimer);
      recTimer = null;
    }
    const mr = mediaRecorder;
    mediaRecorder = null;
    $('btnRecordSession').classList.remove('recording');
    $('btnRecordSession').textContent = '⏺ 录制';
    if (!mr) return;
    if (mr.state !== 'inactive') {
      await new Promise((resolve) => {
        mr.addEventListener('stop', resolve, { once: true });
        try {
          mr.stop();
        } catch {
          resolve();
        }
      });
    }
    await recWriteChain.catch(() => {});
    if (recSavedPath) {
      toast(`录像已保存至 ${recSavedPath}`, 'ok');
      log(`会话录像保存完成: ${recSavedPath}`);
    }
  }

  function createFrameStreamChannel() {
    const ChannelCtor = getTauriChannelCtor();
    if (!ChannelCtor) return null;
    const ch = new ChannelCtor();
    ch.onmessage = (msg) => {
      handleBinaryTileFrame(msg);
    };
    return ch;
  }

  function handleTilePushEvent(ev) {
    if (typeof ev.encodeUs === 'number' && ev.encodeUs > 0) {
      lastEncodeMs = ev.encodeUs / 1000;
    }
    enqueueTileBatchRender(
      ev.screenW,
      ev.screenH,
      ev.isKeyFrame,
      ev.hasLossless,
      ev.byteLen || 0,
      () => Promise.all((ev.tiles || []).map(decodeTileImage))
    );
  }

  async function runWebFallbackLoop(_myToken) {
    // Retired: browser plaintext proxy mode removed to enforce strict E2EE.
    connected = false;
  }

  function releaseAllRemoteModifiers() {
    if (!isTauri || !invoke || heldRemoteVks.size === 0) return;
    for (const vk of Array.from(heldRemoteVks)) {
      invoke('remote_key_event', { action: 1, vk, flags: 0, unicodeChar: 0 }).catch(() => {});
    }
    heldRemoteVks.clear();
  }

  window.addEventListener('blur', releaseAllRemoteModifiers);

  function updateTunnelSupportUi() {
    const badge = $('tunnelSupportBadge');
    if (!badge) return;
    if (!connected) {
      badge.className = 'badge blue';
      badge.textContent = '连接后可用';
    } else if (remoteTunnelSupported) {
      badge.className = 'badge ok';
      badge.textContent = '✅ 远端已开启隧道权限';
    } else {
      badge.className = 'badge err';
      badge.textContent = '⚠ 远端未开启端口隧道权限';
    }
  }

  function applyConnectedInfo(info) {
    const ack = info.ack;
    origW = ack.width;
    origH = ack.height;
    streamW = ack.width;
    streamH = ack.height;
    remoteOs = (ack.codecProbe && ack.codecProbe.os) ? String(ack.codecProbe.os) : '';
    remoteAudioSupported = Boolean(ack.codecProbe && ack.codecProbe.audioSupported);
    remotePrivacySupported = Boolean(ack.codecProbe && ack.codecProbe.privacySupported);
    remoteTunnelSupported = Boolean(ack.codecProbe && ack.codecProbe.tunnelSupported);
    sessionViewOnly = Boolean(ack.viewOnly);

    populateMonitorSelect(ack.monitors || [], ack.activeMonitor || 0);

    ctrlCmdMapEnabled = Boolean(remoteOs && ((localOs === 'macos') !== (remoteOs === 'macos')));
    updateKeyMapBtn();

    $('e2eeBadge').style.display = info.encrypted ? 'inline-block' : 'none';
    $('viewOnlyBadge').style.display = sessionViewOnly ? 'inline-block' : 'none';
    const rb = $('routeBadge');
    rb.style.display = 'inline-block';
    const e2eePrefix = info.encrypted ? 'E2EE ' : '';
    if (info.route === 'lan-p2p') {
      rb.textContent = `⚡ 局域网直连 (${info.endpoint})`;
      rb.style.color = '#86efac';
      currentRouteDesc = `${e2eePrefix}LAN P2P (${info.endpoint})`;
    } else if (info.route === 'relay') {
      rb.textContent = '🌐 公网中继穿透';
      rb.style.color = '#93c5fd';
      currentRouteDesc = `${e2eePrefix}Relay 中继穿透`;
    } else {
      rb.textContent = `⚡ 直连 (${info.endpoint})`;
      rb.style.color = '#86efac';
      currentRouteDesc = `${e2eePrefix}Direct (${info.endpoint})`;
    }
    updateTunnelSupportUi();
    updateStatsHudPanel();
  }

  async function handleUnexpectedDisconnect(reason) {
    if (!connected || reconnecting || !isTauri || !invoke || !lastConnectParams) return;
    releaseAllRemoteModifiers();
    reconnecting = true;
    const myReconn = ++reconnToken;
    const delays = [1200, 2400, 4500, 8000, 12000];
    $('reconnBanner').style.display = 'inline-flex';
    log(`远端连接中断 (${reason || 'network'})，启动自动重连...`);

    for (let i = 0; i < delays.length; i++) {
      if (!reconnecting || reconnToken !== myReconn) return;
      $('reconnText').textContent = `🔄 连接中断，正在第 ${i + 1}/${delays.length} 次自动重连...`;
      await new Promise((r) => setTimeout(r, delays[i]));
      if (!reconnecting || reconnToken !== myReconn) return;
      try {
        const { maxWidth, quality } = currentQuality();
        const params = {
          ...lastConnectParams,
          initialMaxWidth: maxWidth,
          initialQuality: quality,
          initialFps: currentTargetFps(),
        };
        const frameChannel = createFrameStreamChannel();
        const audioChannel = createAudioStreamChannel();
        const info = (frameChannel && audioChannel)
          ? await invoke('connect_remote', { params, frameChannel, audioChannel })
          : await invoke('connect_remote_fallback', { params });
        if (!reconnecting || reconnToken !== myReconn) return;
        applyConnectedInfo(info);
        if (audioEnabled && remoteAudioSupported) {
          invoke('remote_set_audio', { enabled: true }).catch(() => {});
        }
        if (privacyActive && remotePrivacySupported) {
          invoke('remote_set_privacy', { enabled: true }).catch(() => {});
        }
        refreshTunnelList().catch(() => {});
        reconnecting = false;
        $('reconnBanner').style.display = 'none';
        log(`自动重连成功 [${info.route} -> ${info.endpoint}]`);
        toast('已自动恢复远控连接', 'ok');
        cvs.focus();
        return;
      } catch {
        // continue backoff
      }
    }

    if (reconnecting && reconnToken === myReconn) {
      reconnecting = false;
      $('reconnBanner').style.display = 'none';
      toast('自动重连失败，远端可能已关闭或更换密码', 'err');
      $('btnDisconnect').click();
    }
  }

  $('btnCancelReconn').addEventListener('click', () => {
    reconnecting = false;
    reconnToken++;
    $('reconnBanner').style.display = 'none';
    $('btnDisconnect').click();
  });

  $('btnConnect').addEventListener('click', async () => {
    reconnecting = false;
    reconnToken++;
    $('reconnBanner').style.display = 'none';
    webLoopToken++;
    connected = false;
    invoke = getTauriInvoke();
    isTauri = Boolean(invoke);
    saveSettings();
    $('btnConnect').disabled = true;
    $('btnConnect').textContent = '密钥协商 / 等待确认...';
    try {
      autoTier = '1280:68';
      abrPendingTier = '';
      abrPendingCount = 0;
      const { maxWidth, quality } = currentQuality();
      const useRelay = connMode === 'relay';
      const targetStr = useRelay
        ? $('connDevId').value.replace(/\s+/g, '')
        : ($('connDirect').value.trim() || '127.0.0.1:19800');
      if (!isTauri) {
        throw new Error('浏览器模式已停用（被控端强制端到端加密），请使用 CopyToDesk 桌面客户端');
      }
      if (!targetStr) {
        throw new Error(useRelay ? '请输入伙伴设备代码' : '请输入远程主机地址');
      }
      if (!$('connToken').value) {
        throw new Error('请输入访问密码');
      }

      if (isTauri) {
        const relayAddr = $('hostRelay').value.trim() || '38.34.13.214:19901';
        const params = {
          directAddr: useRelay ? null : targetStr,
          relayAddr: useRelay ? relayAddr : null,
          deviceId: useRelay ? targetStr : null,
          token: $('connToken').value,
          clientName: `CopyToDesk-${localOs}`,
          initialMaxWidth: maxWidth,
          initialQuality: quality,
          initialFps: currentTargetFps(),
          requestViewOnly: $('connViewOnly').checked,
        };
        const frameChannel = createFrameStreamChannel();
        const audioChannel = createAudioStreamChannel();
        const info = (frameChannel && audioChannel)
          ? await invoke('connect_remote', { params, frameChannel, audioChannel })
          : await invoke('connect_remote_fallback', { params });
        lastConnectParams = params;
        audioEnabled = false;
        privacyActive = false;
        initialThumbCaptured = false;
        updateViewerP6Buttons();
        connected = true;
        applyConnectedInfo(info);
        activeSessionBookKey = recordSavedDevice(connMode, targetStr, $('connToken').value, remoteOs, info.route);
        refreshTunnelList().catch(() => {});
        const ack = info.ack;
        log(`E2EE 连接成功 [${info.route} -> ${info.endpoint}]: 远端=${remoteOs || 'unknown'} ${ack.captureBackend} ${ack.width}x${ack.height} (${(ack.monitors || []).length}屏)`);
        toast(info.route === 'lan-p2p' ? `🔒 E2EE 局域网直连 (${info.endpoint})` : `🔒 E2EE 已连接 (${ack.inputBackend})`, 'ok');
      } else {
        activeSessionBookKey = recordSavedDevice(connMode, targetStr, $('connToken').value, 'web', 'relay');
        toast('已建立 Web 远程连接', 'ok');
      }
      connected = true;
      capsuleCollapsed = false;
      setViewerMenuOpen(false);
      secFrames = 0;
      secRenderedFrames = 0;
      secBytes = 0;
      curFps = 0;
      curRenderFps = 0;
      curKbps = 0;
      lastEncodeMs = 0;
      lastRttMs = 0;
      ewmaRttMs = 0;
      losslessState = false;
      updateStatsHudPanel();
      $('hud').textContent = '等待首帧推流...';
      $('connNavDot').className = 'nav-dot on';
      $('emptyStage').style.display = 'none';
      $('canvasWrap').style.display = 'inline-flex';
      switchTab('viewer');
      fitCanvasToViewport();
      cvs.focus();
      if (!isTauri) {
        const myToken = ++webLoopToken;
        runWebFallbackLoop(myToken);
      }
    } catch (e) {
      log('连接失败: ' + e);
      toast('连接失败: ' + e, 'err');
    } finally {
      $('btnConnect').disabled = false;
      $('btnConnect').textContent = '立即连接';
    }
  });

  $('btnDisconnect').addEventListener('click', async () => {
    const wasConnected = connected;
    if (wasConnected) {
      captureActiveSessionThumbnail();
    }
    activeSessionBookKey = '';
    initialThumbCaptured = false;
    reconnecting = false;
    reconnToken++;
    lastConnectParams = null;
    $('reconnBanner').style.display = 'none';
    releaseAllRemoteModifiers();
    if (mediaRecorder) {
      await stopSessionRecording();
    }
    if (wasConnected && lockOnDisconnect && isTauri && invoke) {
      const lockCombo = remoteOs === 'macos' ? 'lock_mac' : 'lock_win';
      await invoke('remote_send_combo', { combo: lockCombo }).catch(() => {});
      await new Promise((r) => setTimeout(r, 60));
    }
    audioEnabled = false;
    privacyActive = false;
    remoteTunnelSupported = false;
    updateViewerP6Buttons();
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
    webLoopToken++;
    connected = false;
    ewmaRttMs = 0;
    abrPendingTier = '';
    abrPendingCount = 0;
    capsuleCollapsed = false;
    setViewerMenuOpen(false);
    currentRouteDesc = '未连接';
    updateTunnelSupportUi();
    updateStatsHudPanel();
    renderTunnelItems([]);
    $('connNavDot').className = 'nav-dot';
    $('e2eeBadge').style.display = 'none';
    $('viewOnlyBadge').style.display = 'none';
    $('viewerChatDrawer').style.display = 'none';
    unreadViewerChats = 0;
    $('btnChatToggle').textContent = '💬 聊天';
    sessionViewOnly = false;
    $('routeBadge').style.display = 'none';
    $('viewerMonitor').style.display = 'none';
    $('remoteCursorDot').style.display = 'none';
    $('hud').textContent = '已断开';
    $('canvasWrap').style.display = 'none';
    $('emptyStage').style.display = 'flex';
    switchTab('home');
    toast('已断开远程连接');
    if (isTauri && invoke) {
      invoke('disconnect_remote').catch(() => {});
    }
  });

  $('btnAudioToggle').addEventListener('click', async () => {
    if (!connected || !isTauri || !invoke) return;
    if (!audioEnabled && !remoteAudioSupported) {
      toast('远端系统当前未提供回环声卡或已在设置中关闭远程声音权限', 'err');
      return;
    }
    const next = !audioEnabled;
    try {
      if (next) ensureAudioContext();
      await invoke('remote_set_audio', { enabled: next });
      audioEnabled = next;
      audioNextTime = 0;
      updateViewerP6Buttons();
      toast(audioEnabled ? '🔊 已开启远端系统声音实时同步' : '🔇 已静音远端系统声音', 'ok');
    } catch (e) {
      toast('切换远程声音失败: ' + e, 'err');
    }
    cvs.focus();
  });

  $('btnPrivacyToggle').addEventListener('click', async () => {
    if (!connected || !isTauri || !invoke) return;
    const next = !privacyActive;
    try {
      const ack = await invoke('remote_set_privacy', { enabled: next });
      if (ack && ack.ok) {
        privacyActive = Boolean(ack.enabled);
        updateViewerP6Buttons();
        toast(privacyActive ? '🕶 已开启远端物理显示器隐私屏保护' : '已恢复远端本地显示器正常显示', 'ok');
      } else {
        toast((ack && ack.message) ? ack.message : '远端不支持隐私屏模式', 'err');
      }
    } catch (e) {
      toast('切换隐私屏失败: ' + e, 'err');
    }
    cvs.focus();
  });

  $('btnAutoLock').addEventListener('click', () => {
    lockOnDisconnect = !lockOnDisconnect;
    updateViewerP6Buttons();
    toast(lockOnDisconnect ? '已开启「断开远控时自动锁定远端屏幕」' : '已关闭断开自动锁屏');
    cvs.focus();
  });

  $('btnTakeShot').addEventListener('click', async () => {
    if (!connected || !isTauri || !invoke) {
      toast('请先在桌面端连接远端设备后再截屏', 'err');
      return;
    }
    $('btnTakeShot').disabled = true;
    try {
      const now = new Date();
      const pad2 = (n) => String(n).padStart(2, '0');
      const fileName = `Shot_${now.getFullYear()}${pad2(now.getMonth() + 1)}${pad2(now.getDate())}_${pad2(now.getHours())}${pad2(now.getMinutes())}${pad2(now.getSeconds())}.png`;
      const savedPath = await invoke('remote_save_screenshot', { fileName, copyToClipboard: true });
      toast(`📷 原画截图已保存并复制至剪贴板：${savedPath}`, 'ok');
      log(`原画无损截屏已保存: ${savedPath}`);
    } catch (e) {
      toast('截屏保存失败: ' + e, 'err');
    } finally {
      $('btnTakeShot').disabled = false;
      cvs.focus();
    }
  });

  function appendChatBubble(containerId, sender, text, isMe) {
    const box = $(containerId);
    if (!box) return;
    const row = document.createElement('div');
    row.className = 'chat-msg' + (isMe ? ' me' : '');
    const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    row.textContent = `[${timeStr}] ${sender}: ${text}`;
    box.appendChild(row);
    box.scrollTop = box.scrollHeight;
  }

  $('btnChatToggle').addEventListener('click', () => {
    const drawer = $('viewerChatDrawer');
    const open = drawer.style.display !== 'flex';
    drawer.style.display = open ? 'flex' : 'none';
    if (open) {
      unreadViewerChats = 0;
      $('btnChatToggle').classList.remove('active');
      $('btnChatToggle').textContent = '💬 聊天';
      $('viewerChatInput').focus();
    } else {
      cvs.focus();
    }
  });

  $('viewerChatClose').addEventListener('click', () => {
    $('viewerChatDrawer').style.display = 'none';
    cvs.focus();
  });

  $('btnViewerSendChat').addEventListener('click', async () => {
    if (!connected || !isTauri || !invoke) return;
    const text = $('viewerChatInput').value.trim();
    if (!text) return;
    try {
      await invoke('remote_send_chat', { text });
      $('viewerChatInput').value = '';
      appendChatBubble('viewerChatHistory', '我', text, true);
    } catch (e) {
      toast('发送消息失败: ' + e, 'err');
    }
  });
  $('viewerChatInput').addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') $('btnViewerSendChat').click();
  });

  $('btnHostSendChat').addEventListener('click', async () => {
    if (!hostRunning || !isTauri || !invoke) {
      toast('请先启动本机被控服务', 'err');
      return;
    }
    const text = $('hostChatInput').value.trim();
    if (!text) return;
    try {
      await invoke('host_send_chat', { text });
      $('hostChatInput').value = '';
      appendChatBubble('hostChatHistory', '本机回复', text, true);
    } catch (e) {
      toast('发送回复失败: ' + e, 'err');
    }
  });
  $('hostChatInput').addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') $('btnHostSendChat').click();
  });

  $('btnRecordSession').addEventListener('click', async () => {
    if (!connected) return;
    if (mediaRecorder) {
      await stopSessionRecording();
      cvs.focus();
      return;
    }
    if (typeof cvs.captureStream !== 'function' || typeof window.MediaRecorder === 'undefined') {
      toast('当前 WebView 环境不支持 Canvas MediaRecorder 录像', 'err');
      return;
    }
    try {
      ensureAudioContext();
      const tracks = [...cvs.captureStream(25).getVideoTracks()];
      if (audioRecordDest && audioRecordDest.stream) {
        tracks.push(...audioRecordDest.stream.getAudioTracks());
      }
      const combined = new MediaStream(tracks);
      const mimeCandidates = [
        'video/webm;codecs=vp9,opus',
        'video/webm;codecs=vp8,opus',
        'video/webm',
      ];
      const chosenMime = mimeCandidates.find((m) => MediaRecorder.isTypeSupported(m)) || '';
      const now = new Date();
      const pad2 = (n) => String(n).padStart(2, '0');
      const fileName = `CopyToDesk_${now.getFullYear()}${pad2(now.getMonth() + 1)}${pad2(now.getDate())}_${pad2(now.getHours())}${pad2(now.getMinutes())}${pad2(now.getSeconds())}.webm`;

      let chunkIdx = 0;
      const webFallbackBlobs = [];
      recSavedPath = '';
      recWriteChain = Promise.resolve();

      const mr = chosenMime ? new MediaRecorder(combined, { mimeType: chosenMime }) : new MediaRecorder(combined);
      mr.ondataavailable = (ev) => {
        if (!ev.data || ev.data.size === 0) return;
        const blob = ev.data;
        if (isDesktopApp && invoke) {
          const isAppend = chunkIdx > 0;
          chunkIdx++;
          recWriteChain = recWriteChain.then(async () => {
            const ab = await blob.arrayBuffer();
            const b64 = uint8ToBase64(new Uint8Array(ab));
            recSavedPath = await invoke('save_recording_chunk', {
              fileName,
              append: isAppend,
              chunkBase64: b64,
            });
          });
        } else {
          webFallbackBlobs.push(blob);
        }
      };
      mr.onstop = () => {
        if (!isDesktopApp && webFallbackBlobs.length > 0) {
          const full = new Blob(webFallbackBlobs, { type: chosenMime || 'video/webm' });
          const url = URL.createObjectURL(full);
          const a = document.createElement('a');
          a.href = url;
          a.download = fileName;
          a.click();
          URL.revokeObjectURL(url);
          toast(`浏览器已下载录像 ${fileName}`, 'ok');
        }
      };

      mr.start(1000);
      mediaRecorder = mr;
      recStartTs = Date.now();
      $('btnRecordSession').classList.add('recording');
      $('btnRecordSession').textContent = '🔴 00:00 停止';
      recTimer = setInterval(() => {
        const sec = Math.floor((Date.now() - recStartTs) / 1000);
        const mm = String(Math.floor(sec / 60)).padStart(2, '0');
        const ss = String(sec % 60).padStart(2, '0');
        $('btnRecordSession').textContent = `🔴 ${mm}:${ss} 停止`;
      }, 1000);
      toast('⏺ 已开始录制远控会话（再次点击即停止并保存 WebM 视频）', 'ok');
    } catch (e) {
      toast('启动会话录像失败: ' + e, 'err');
    }
    cvs.focus();
  });

  // ---- Floating Capsule Drag, Collapse, Quick Actions & Scale Mode ----
  $('btnViewerMenu').addEventListener('click', (ev) => {
    ev.stopPropagation();
    setViewerMenuOpen(!viewerMenuOpen);
  });
  document.addEventListener('pointerdown', (ev) => {
    if (viewerMenuOpen && !$('viewerBar').contains(ev.target)) {
      setViewerMenuOpen(false);
    }
  });

  $('btnQuickUpload').addEventListener('click', () => {
    if (!connected) {
      toast('请先连接远端设备后再上传文件', 'err');
      return;
    }
    $('filePicker').click();
  });

  $('btnCollapseCapsule').addEventListener('click', () => {
    capsuleCollapsed = true;
    syncImmersiveMode();
    cvs.focus();
  });

  $('fsHoverTab').addEventListener('click', () => {
    capsuleCollapsed = false;
    syncImmersiveMode();
  });
  $('fsHoverTab').addEventListener('mouseenter', () => {
    if (document.fullscreenElement && capsuleCollapsed) {
      capsuleCollapsed = false;
      syncImmersiveMode();
    }
  });

  function resetCapsulePosition() {
    capsuleCustomPos = null;
    const bar = $('viewerBar');
    bar.style.top = '10px';
    bar.style.left = '50%';
    bar.style.transform = 'translateX(-50%)';
    updateMoreDrawerAnchor();
  }

  let dragState = null;
  $('viewerDragGrip').addEventListener('pointerdown', (ev) => {
    ev.preventDefault();
    const bar = $('viewerBar');
    const rect = bar.getBoundingClientRect();
    bar.style.transform = 'none';
    bar.style.left = `${rect.left}px`;
    bar.style.top = `${rect.top}px`;
    capsuleCustomPos = { left: rect.left, top: rect.top };
    dragState = {
      pointerId: ev.pointerId,
      offsetX: ev.clientX - rect.left,
      offsetY: ev.clientY - rect.top,
      width: rect.width,
      height: rect.height,
    };
    try {
      $('viewerDragGrip').setPointerCapture(ev.pointerId);
    } catch {
      // ignore pointer capture failure
    }
  });
  $('viewerDragGrip').addEventListener('pointermove', (ev) => {
    if (!dragState || ev.pointerId !== dragState.pointerId) return;
    const bar = $('viewerBar');
    const nextLeft = Math.max(6, Math.min(window.innerWidth - dragState.width - 6, ev.clientX - dragState.offsetX));
    const nextTop = Math.max(6, Math.min(window.innerHeight - dragState.height - 6, ev.clientY - dragState.offsetY));
    capsuleCustomPos = { left: nextLeft, top: nextTop };
    bar.style.left = `${nextLeft}px`;
    bar.style.top = `${nextTop}px`;
    if (viewerMenuOpen) updateMoreDrawerAnchor();
  });
  $('viewerDragGrip').addEventListener('pointerup', (ev) => {
    if (dragState && ev.pointerId === dragState.pointerId) {
      dragState = null;
    }
  });
  $('viewerDragGrip').addEventListener('dblclick', () => {
    resetCapsulePosition();
    toast('悬浮工具栏已恢复顶部居中');
  });

  $('btnScaleMode').addEventListener('click', () => {
    scaleOneToOne = !scaleOneToOne;
    $('canvasWrap').classList.toggle('scale-1to1', scaleOneToOne);
    $('btnScaleMode').classList.toggle('active', scaleOneToOne);
    $('btnScaleMode').textContent = scaleOneToOne ? '🔍 1:1 原寸' : '🔍 铺满窗口';
    fitCanvasToViewport();
    cvs.focus();
  });

  $('btnFullscreen').addEventListener('click', async () => {
    const page = $('tab-viewer');
    try {
      if (!document.fullscreenElement) {
        await page.requestFullscreen();
      } else {
        await document.exitFullscreen();
      }
    } catch {
      // ignore if unsupported
    }
    setTimeout(fitCanvasToViewport, 40);
    cvs.focus();
  });

  document.addEventListener('fullscreenchange', () => {
    const isFs = Boolean(document.fullscreenElement);
    $('btnFullscreen').classList.toggle('active', isFs);
    $('btnFullscreen').textContent = isFs ? '⛶ 退出全屏' : '⛶ 全屏';
    setTimeout(fitCanvasToViewport, 40);
  });

  $('btnScrollDir').addEventListener('click', () => {
    invertScroll = !invertScroll;
    updateScrollDirBtn();
    saveSettings();
    toast(invertScroll ? '已切换为反向滚动（macOS 自然滚动风格）' : '已切换为正向滚动');
    cvs.focus();
  });

  $('comboSelect').addEventListener('change', async () => {
    const raw = $('comboSelect').value;
    $('comboSelect').value = '';
    if (!raw || !connected || !isTauri || !invoke) return;

    let combo = raw;
    if (raw === 'show_desktop') {
      combo = remoteOs === 'macos' ? 'show_desktop_mac' : 'show_desktop_win';
    } else if (raw === 'app_switch') {
      combo = remoteOs === 'macos' ? 'app_switch_mac' : 'app_switch_win';
    } else if (raw === 'lock_screen') {
      combo = remoteOs === 'macos' ? 'lock_mac' : 'lock_win';
    }

    try {
      await invoke('remote_send_combo', { combo });
      toast('已发送远程组合键: ' + combo, 'ok');
    } catch (e) {
      toast('发送组合键失败: ' + e, 'err');
    }
    cvs.focus();
  });

  $('btnKeyMap').addEventListener('click', () => {
    releaseAllRemoteModifiers();
    ctrlCmdMapEnabled = !ctrlCmdMapEnabled;
    updateKeyMapBtn();
    toast(ctrlCmdMapEnabled ? '已开启 Ctrl ↔ Command 智能快捷键映射' : '已关闭 Ctrl ↔ Command 映射');
    cvs.focus();
  });

  $('btnQuickClipSync').addEventListener('click', async () => {
    if (!connected || !isTauri || !invoke) return;
    try {
      const remoteTxt = await invoke('remote_clipboard_get');
      if (remoteTxt) {
        await invoke('local_clipboard_set', { text: remoteTxt });
        $('clipBox').value = remoteTxt;
        toast('已将远端剪贴板同步到本机', 'ok');
      } else {
        toast('远端剪贴板当前为空');
      }
    } catch (e) {
      toast('同步剪贴板失败: ' + e, 'err');
    }
    cvs.focus();
  });

  // ---- Zero-Blocking Normalized Mouse Control (0..65535) ----
  function mapNormXY(ev) {
    const r = cvs.getBoundingClientRect();
    const nx = Math.max(0, Math.min(65535, Math.round(((ev.clientX - r.left) / Math.max(1, r.width)) * 65535)));
    const ny = Math.max(0, Math.min(65535, Math.round(((ev.clientY - r.top) / Math.max(1, r.height)) * 65535)));
    return { nx, ny };
  }

  function mapBtn(evButton) {
    if (evButton === 2) return 2;
    if (evButton === 1) return 3;
    return 1;
  }

  function sendMouseNorm(action, button, nx, ny, wheelDelta = 0) {
    if (!connected || sessionViewOnly || !isTauri || !invoke) return;
    invoke('remote_mouse_norm', { action, button, normX: nx, normY: ny, wheelDelta }).catch(() => {});
  }

  cvs.addEventListener('contextmenu', (ev) => ev.preventDefault());

  cvs.addEventListener('mousedown', (ev) => {
    ev.preventDefault();
    if (viewerMenuOpen) setViewerMenuOpen(false);
    cvs.focus();
    const { nx, ny } = mapNormXY(ev);
    sendMouseNorm(1, mapBtn(ev.button), nx, ny, 0);
  });

  cvs.addEventListener('mouseup', (ev) => {
    ev.preventDefault();
    const { nx, ny } = mapNormXY(ev);
    sendMouseNorm(2, mapBtn(ev.button), nx, ny, 0);
  });

  cvs.addEventListener('mousemove', (ev) => {
    if (!connected || !isTauri) return;
    const now = performance.now();
    if (now - lastMoveSent < 25) return;
    lastMoveSent = now;
    const { nx, ny } = mapNormXY(ev);
    sendMouseNorm(0, 0, nx, ny, 0);
  });

  cvs.addEventListener('wheel', (ev) => {
    if (!connected || !isTauri) return;
    ev.preventDefault();
    const { nx, ny } = mapNormXY(ev);
    let rawDy = ev.deltaY;
    if (ev.deltaMode === 1) rawDy *= 40;
    else if (ev.deltaMode === 2) rawDy *= 360;
    if (rawDy === 0) return;
    let delta = Math.round((invertScroll ? rawDy : -rawDy) * 1.2);
    if (delta === 0) delta = (invertScroll ? rawDy : -rawDy) > 0 ? 15 : -15;
    delta = Math.max(-600, Math.min(600, delta));
    sendMouseNorm(3, 0, nx, ny, delta);
  }, { passive: false });

  // ---- Mobile / Tablet Multi-Touch Gesture Engine & Soft Keyboard ----
  let touchState = null;

  function clearTouchLongPress() {
    if (touchState && touchState.longTimer) {
      clearTimeout(touchState.longTimer);
      touchState.longTimer = null;
    }
  }

  cvs.addEventListener('touchstart', (ev) => {
    if (!connected || !isTauri) return;
    ev.preventDefault();
    if (viewerMenuOpen) setViewerMenuOpen(false);

    if (ev.touches.length === 1) {
      clearTouchLongPress();
      const t = ev.touches[0];
      const { nx, ny } = mapNormXY(t);
      sendMouseNorm(0, 0, nx, ny, 0);
      const st = {
        mode: 'single',
        startX: t.clientX,
        startY: t.clientY,
        startNx: nx,
        startNy: ny,
        lastNx: nx,
        lastNy: ny,
        dragging: false,
        longFired: false,
        longTimer: null,
      };
      st.longTimer = setTimeout(() => {
        if (touchState !== st || st.dragging || st.mode !== 'single') return;
        st.longFired = true;
        sendMouseNorm(1, 2, st.startNx, st.startNy, 0);
        sendMouseNorm(2, 2, st.startNx, st.startNy, 0);
      }, 480);
      touchState = st;
    } else if (ev.touches.length >= 2) {
      if (touchState && touchState.dragging) {
        sendMouseNorm(2, 1, touchState.lastNx, touchState.lastNy, 0);
      }
      clearTouchLongPress();
      const t0 = ev.touches[0];
      const t1 = ev.touches[1];
      const midX = (t0.clientX + t1.clientX) * 0.5;
      const midY = (t0.clientY + t1.clientY) * 0.5;
      const { nx, ny } = mapNormXY({ clientX: midX, clientY: midY });
      touchState = {
        mode: 'scroll',
        lastMidY: midY,
        nx,
        ny,
      };
    }
  }, { passive: false });

  cvs.addEventListener('touchmove', (ev) => {
    if (!connected || !isTauri || !touchState) return;
    ev.preventDefault();
    if (touchState.mode === 'single' && ev.touches.length === 1) {
      const t = ev.touches[0];
      const dx = t.clientX - touchState.startX;
      const dy = t.clientY - touchState.startY;
      const { nx, ny } = mapNormXY(t);
      touchState.lastNx = nx;
      touchState.lastNy = ny;
      if (!touchState.dragging && !touchState.longFired && (dx * dx + dy * dy) > 64) {
        clearTouchLongPress();
        touchState.dragging = true;
        sendMouseNorm(1, 1, touchState.startNx, touchState.startNy, 0);
      }
      if (touchState.dragging) {
        const now = performance.now();
        if (now - lastMoveSent >= 20) {
          lastMoveSent = now;
          sendMouseNorm(0, 0, nx, ny, 0);
        }
      }
    } else if (touchState.mode === 'scroll' && ev.touches.length >= 2) {
      const t0 = ev.touches[0];
      const t1 = ev.touches[1];
      const midY = (t0.clientY + t1.clientY) * 0.5;
      const dy = midY - touchState.lastMidY;
      if (Math.abs(dy) >= 4) {
        touchState.lastMidY = midY;
        const rawDelta = Math.round((invertScroll ? -dy : dy) * 3.2);
        const delta = Math.max(-480, Math.min(480, rawDelta));
        if (delta !== 0) {
          sendMouseNorm(3, 0, touchState.nx, touchState.ny, delta);
        }
      }
    }
  }, { passive: false });

  function finishTouchGesture(ev) {
    if (!touchState) return;
    ev.preventDefault();
    const st = touchState;
    clearTouchLongPress();
    if (ev.touches.length === 0) {
      touchState = null;
      if (st.mode === 'single') {
        if (st.dragging) {
          sendMouseNorm(2, 1, st.lastNx, st.lastNy, 0);
        } else if (!st.longFired) {
          sendMouseNorm(1, 1, st.lastNx, st.lastNy, 0);
          sendMouseNorm(2, 1, st.lastNx, st.lastNy, 0);
        }
      }
    }
  }
  cvs.addEventListener('touchend', finishTouchGesture, { passive: false });
  cvs.addEventListener('touchcancel', finishTouchGesture, { passive: false });

  let mobileComposing = false;
  $('btnMobileKb').addEventListener('click', () => {
    if (!connected) {
      toast('请先连接远端设备后再唤起键盘', 'err');
      return;
    }
    const inp = $('mobileKbInput');
    inp.value = '';
    inp.focus();
    toast('已唤起输入焦点，可直接通过软键盘向远端输入');
  });
  $('mobileKbInput').addEventListener('compositionstart', () => {
    mobileComposing = true;
  });
  $('mobileKbInput').addEventListener('compositionend', (ev) => {
    mobileComposing = false;
    const text = ev.data || $('mobileKbInput').value;
    $('mobileKbInput').value = '';
    if (text && connected && !sessionViewOnly && isTauri && invoke) {
      invoke('remote_type', { text }).catch(() => {});
    }
  });
  $('mobileKbInput').addEventListener('input', () => {
    if (mobileComposing) return;
    const text = $('mobileKbInput').value;
    if (!text) return;
    $('mobileKbInput').value = '';
    if (connected && !sessionViewOnly && isTauri && invoke) {
      invoke('remote_type', { text }).catch(() => {});
    }
  });
  $('mobileKbInput').addEventListener('keydown', (ev) => {
    if (!connected || sessionViewOnly || !isTauri || !invoke || mobileComposing) return;
    const vk = SPECIAL_VK[ev.key];
    if (vk && (ev.key === 'Backspace' || ev.key === 'Enter' || ev.key === 'Tab' || ev.key === 'Escape' || ev.key.startsWith('Arrow'))) {
      ev.preventDefault();
      invoke('remote_key_event', { action: 0, vk, flags: 0, unicodeChar: 0 }).catch(() => {});
      invoke('remote_key_event', { action: 1, vk, flags: 0, unicodeChar: 0 }).catch(() => {});
    }
  });

  // ---- Full Developer Cross-OS Keyboard + Seamless Clipboard Sync ----
  const SPECIAL_VK = {
    Backspace: 0x08, Tab: 0x09, Enter: 0x0d, CapsLock: 0x14, Escape: 0x1b, ' ': 0x20,
    PageUp: 0x21, PageDown: 0x22, End: 0x23, Home: 0x24,
    ArrowLeft: 0x25, ArrowUp: 0x26, ArrowRight: 0x27, ArrowDown: 0x28,
    Insert: 0x2d, Delete: 0x2e, Shift: 0x10, Control: 0x11, Alt: 0x12, Meta: 0x5b,
    F1: 0x70, F2: 0x71, F3: 0x72, F4: 0x73, F5: 0x74, F6: 0x75,
    F7: 0x76, F8: 0x77, F9: 0x78, F10: 0x79, F11: 0x7a, F12: 0x7b,
  };

  const CODE_TO_OEM_VK = {
    Semicolon: 0xba,
    Equal: 0xbb,
    Comma: 0xbc,
    Minus: 0xbd,
    Period: 0xbe,
    Slash: 0xbf,
    Backquote: 0xc0,
    BracketLeft: 0xdb,
    Backslash: 0xdc,
    BracketRight: 0xdd,
    Quote: 0xde,
  };

  function resolveShortcutVk(ev) {
    if (CODE_TO_OEM_VK[ev.code]) return CODE_TO_OEM_VK[ev.code];
    if (ev.code && ev.code.startsWith('Key') && ev.code.length === 4) {
      return ev.code.charCodeAt(3); // 'A'..'Z' (0x41..0x5A)
    }
    if (ev.code && ev.code.startsWith('Digit') && ev.code.length === 6) {
      return ev.code.charCodeAt(5); // '0'..'9' (0x30..0x39)
    }
    if (ev.key && ev.key.length === 1) {
      return ev.key.toUpperCase().charCodeAt(0);
    }
    return 0;
  }

  function computeRemoteModifiers(ev) {
    let ctrl = ev.ctrlKey;
    let meta = ev.metaKey;
    if (ctrlCmdMapEnabled) {
      ctrl = ev.metaKey;
      meta = ev.ctrlKey;
    }
    let flags = 0;
    if (ev.shiftKey) flags |= KEY_MOD_SHIFT;
    if (ctrl) flags |= KEY_MOD_CTRL;
    if (ev.altKey) flags |= KEY_MOD_ALT;
    if (meta) flags |= KEY_MOD_META;
    return { ctrl, meta, flags };
  }

  function mapModifierVk(key) {
    if (ctrlCmdMapEnabled) {
      if (key === 'Control') return 0x5b;
      if (key === 'Meta') return 0x11;
    }
    return SPECIAL_VK[key] || 0;
  }

  cvs.addEventListener('keydown', async (ev) => {
    if (!connected || !isTauri || !invoke) return;
    // Allow Escape to exit fullscreen naturally when in fullscreen
    if (ev.key === 'Escape' && document.fullscreenElement) return;
    if (sessionViewOnly) return;
    ev.preventDefault();

    const { ctrl, meta, flags } = computeRemoteModifiers(ev);

    if (ev.key === 'Control' || ev.key === 'Meta' || ev.key === 'Shift' || ev.key === 'Alt') {
      const mvk = mapModifierVk(ev.key);
      if (mvk) {
        heldRemoteVks.add(mvk);
        invoke('remote_key_event', { action: 0, vk: mvk, flags, unicodeChar: 0 }).catch(() => {});
      }
      return;
    }

    if (SPECIAL_VK[ev.key]) {
      invoke('remote_key_event', { action: 0, vk: SPECIAL_VK[ev.key], flags, unicodeChar: 0 }).catch(() => {});
      return;
    }

    if (ev.key.length === 1 && !ctrl && !meta && !ev.altKey) {
      invoke('remote_key_event', { action: 2, vk: 0, flags: 0, unicodeChar: ev.key.codePointAt(0) }).catch(() => {});
      return;
    }

    const vkCode = resolveShortcutVk(ev);
    if (vkCode) {
      const upper = ev.key.length === 1 ? ev.key.toUpperCase() : '';
      const isPrimaryShortcut = (remoteOs === 'macos') ? meta : ctrl;

      if (isPrimaryShortcut && upper === 'V' && !ev.repeat) {
        try {
          const localTxt = await invoke('local_clipboard_get');
          if (localTxt) {
            await invoke('remote_clipboard_set', { text: localTxt });
          } else {
            const localPng = await invoke('local_clipboard_get_image');
            if (localPng) {
              await invoke('remote_clipboard_set_image', { pngBase64: localPng });
            }
          }
        } catch {
          // continue key injection
        }
      }

      invoke('remote_key_event', { action: 0, vk: vkCode, flags, unicodeChar: 0 }).catch(() => {});

      if (isPrimaryShortcut && (upper === 'C' || upper === 'X') && !ev.repeat) {
        setTimeout(async () => {
          try {
            const remoteTxt = await invoke('remote_clipboard_get');
            if (remoteTxt) {
              await invoke('local_clipboard_set', { text: remoteTxt });
              $('clipBox').value = remoteTxt;
            } else {
              const remotePng = await invoke('remote_clipboard_get_image');
              if (remotePng) {
                await invoke('local_clipboard_set_image', { pngBase64: remotePng });
              }
            }
          } catch {
            // ignore
          }
        }, 160);
      }
    }
  });

  cvs.addEventListener('keyup', (ev) => {
    if (!connected || !isTauri || !invoke) return;
    ev.preventDefault();

    const { flags } = computeRemoteModifiers(ev);

    if (ev.key === 'Control' || ev.key === 'Meta' || ev.key === 'Shift' || ev.key === 'Alt') {
      const mvk = mapModifierVk(ev.key);
      if (mvk) {
        heldRemoteVks.delete(mvk);
        invoke('remote_key_event', { action: 1, vk: mvk, flags, unicodeChar: 0 }).catch(() => {});
      }
      return;
    }

    if (SPECIAL_VK[ev.key]) {
      invoke('remote_key_event', { action: 1, vk: SPECIAL_VK[ev.key], flags, unicodeChar: 0 }).catch(() => {});
    } else {
      const vkCode = resolveShortcutVk(ev);
      if (vkCode) {
        invoke('remote_key_event', { action: 1, vk: vkCode, flags, unicodeChar: 0 }).catch(() => {});
      }
    }
  });

  $('btnSendText').addEventListener('click', async () => {
    const text = $('typeInput').value;
    if (!text) return;
    if (isTauri) {
      await invoke('remote_type', { text });
      $('typeInput').value = '';
      toast('已发送文本', 'ok');
      cvs.focus();
    } else {
      toast('浏览器模式请在「剪贴板与运维」推送文本');
    }
  });
  $('typeInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') $('btnSendText').click();
  });

  // ---- Native System Clipboard Tab ----
  $('btnReadLocalClip').addEventListener('click', async () => {
    try {
      const txt = isTauri
        ? await invoke('local_clipboard_get')
        : (navigator.clipboard ? await navigator.clipboard.readText() : '');
      $('clipBox').value = txt || '';
      toast('已读取本机系统剪贴板', 'ok');
    } catch (e) {
      toast('读取本机剪贴板失败: ' + e, 'err');
    }
  });

  $('btnClipGet').addEventListener('click', async () => {
    if (!isTauri || !invoke || !connected) {
      toast('请先在桌面客户端连接远端设备', 'err');
      return;
    }
    try {
      const txt = await invoke('remote_clipboard_get');
      $('clipBox').value = txt || '';
      if (txt) {
        await invoke('local_clipboard_set', { text: txt });
      }
      toast('已拉取远端剪贴板并同步到本机系统', 'ok');
    } catch (e) {
      toast('剪贴板错误: ' + e, 'err');
    }
  });

  $('btnClipSet').addEventListener('click', async () => {
    if (!isTauri || !invoke || !connected) {
      toast('请先在桌面客户端连接远端设备', 'err');
      return;
    }
    try {
      const text = $('clipBox').value;
      await invoke('remote_clipboard_set', { text });
      toast('已写入远端操作系统剪贴板', 'ok');
    } catch (e) {
      toast('剪贴板错误: ' + e, 'err');
    }
  });

  function showClipImagePreview(b64, label) {
    if (!b64) return;
    $('clipImgPreviewWrap').style.display = 'block';
    $('clipImgLabel').textContent = label;
    $('clipImgPreview').src = `data:image/png;base64,${b64}`;
  }

  $('btnClipImgGet').addEventListener('click', async () => {
    if (!isTauri || !invoke || !connected) {
      toast('请先在桌面端连接远端设备', 'err');
      return;
    }
    try {
      const b64 = await invoke('remote_clipboard_get_image');
      if (!b64) {
        toast('远端系统剪贴板当前没有图片/截图');
        return;
      }
      await invoke('local_clipboard_set_image', { pngBase64: b64 });
      showClipImagePreview(b64, '✓ 已从远端拉取并写入本机系统剪贴板');
      toast('已将远端截图同步到本机剪贴板（可直接 Ctrl+V 粘贴）', 'ok');
    } catch (e) {
      toast('拉取远端图片失败: ' + e, 'err');
    }
  });

  $('btnClipImgSet').addEventListener('click', async () => {
    if (!isTauri || !invoke || !connected) {
      toast('请先在桌面端连接远端设备', 'err');
      return;
    }
    try {
      const b64 = await invoke('local_clipboard_get_image');
      if (!b64) {
        toast('本机系统剪贴板当前没有图片（可先截图后再试）');
        return;
      }
      const bytes = await invoke('remote_clipboard_set_image', { pngBase64: b64 });
      showClipImagePreview(b64, `✓ 已推送本机截图至远端剪贴板 (${formatBytes(bytes)})`);
      toast('本机截图已推送至远端系统剪贴板', 'ok');
    } catch (e) {
      toast('推送本机图片失败: ' + e, 'err');
    }
  });

  // ---- Chunked Streaming File Transfer + Recursive Folder Drop + Sandbox File Manager ----
  function requestCancelTransfer() {
    if (!transferActive) return;
    uploadCancelRequested = true;
    if (isTauri && invoke) {
      invoke('remote_cancel_transfer').catch(() => {});
    }
    toast('正在中止当前传输...');
  }

  function showTransferProgress(title, transferred, total, speedMBs, active = false) {
    transferActive = active;
    const box = $('transferProgressBox');
    box.style.display = 'block';
    $('btnCancelTransfer').style.display = active ? 'inline-flex' : 'none';
    const pct = total > 0 ? Math.min(100, Math.round((transferred / total) * 100)) : 100;
    $('transferTitle').textContent = title;
    const speedStr = speedMBs > 0 ? ` · ${speedMBs.toFixed(1)} MB/s` : '';
    const statText = `${pct}% (${formatBytes(transferred)} / ${formatBytes(total)}${speedStr})`;
    $('transferStat').textContent = statText;
    $('transferBar').style.width = `${pct}%`;

    const pill = $('viewerTransferPill');
    if (pill) {
      if (viewerPillHideTimer) {
        clearTimeout(viewerPillHideTimer);
        viewerPillHideTimer = null;
      }
      pill.style.display = 'inline-flex';
      $('viewerTransferText').textContent = `${title} · ${pct}%${speedStr}`;
      $('viewerCancelTransferBtn').style.display = active ? 'inline-flex' : 'none';
      if (!active) {
        viewerPillHideTimer = setTimeout(() => {
          pill.style.display = 'none';
        }, 3200);
      }
    }
  }

  $('btnCancelTransfer').addEventListener('click', requestCancelTransfer);
  $('viewerCancelTransferBtn').addEventListener('click', requestCancelTransfer);

  function joinRemotePath(dir, name) {
    const cleanDir = String(dir || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    const cleanName = String(name || '').replace(/\\/g, '/').replace(/^\/+/, '');
    return cleanDir ? `${cleanDir}/${cleanName}` : cleanName;
  }

  async function downloadRemoteDirZip(relPath, folderName) {
    if (!connected || !isTauri || !invoke) {
      toast('文件夹打包 ZIP 下载请使用桌面端连接', 'err');
      return;
    }
    try {
      showTransferProgress(`📦 正在打包并流式下载 ${folderName}.zip`, 0, 1, 0, true);
      const t0 = performance.now();
      const res = await invoke('remote_download_dir_zip', { remotePath: relPath });
      const sec = Math.max(0.01, (performance.now() - t0) / 1000);
      const speed = (res.bytes / (1024 * 1024)) / sec;
      showTransferProgress(`✓ 文件夹打包下载完成 ${folderName}.zip`, res.bytes, Math.max(1, res.bytes), speed, false);
      log(`文件夹 ZIP 下载完成: ${res.localPath} (${formatBytes(res.bytes)}, SHA256=${res.sha256.slice(0, 16)}...)`);
      toast(`已保存至 ${res.localPath}`, 'ok');
    } catch (e) {
      showTransferProgress(`✕ 打包下载中断 (${folderName}.zip)`, 0, 1, 0, false);
      toast('文件夹下载中断: ' + e, 'err');
    }
  }

  async function downloadRemoteEntry(relPath, fileName) {
    if (!connected || !isTauri || !invoke) {
      toast('请先在桌面客户端连接远端设备', 'err');
      return;
    }
    try {
      showTransferProgress(`⬇ 正在下载 ${fileName}`, 0, 1, 0, true);
      const t0 = performance.now();
      const res = await invoke('remote_download_file', { remotePath: relPath });
      const sec = Math.max(0.01, (performance.now() - t0) / 1000);
      const speed = (res.bytes / (1024 * 1024)) / sec;
      showTransferProgress(`✓ 下载完成 ${fileName}`, res.bytes, res.bytes, speed, false);
      log(`文件下载成功: ${res.localPath} (${res.bytes} B, SHA256=${res.sha256.slice(0, 16)}...)`);
      toast(`已保存至 ${res.localPath}`, 'ok');
    } catch (e) {
      showTransferProgress(`✕ 下载已停止 (${fileName})`, 0, 1, 0, false);
      toast('下载中断: ' + e, 'err');
      log('下载中断: ' + e);
    }
  }

  async function runRemoteFileAction(action, relPath, newName = null) {
    if (!connected || !isTauri || !invoke) {
      toast('请先在桌面端连接远端设备', 'err');
      return false;
    }
    const raw = await invoke('remote_file_action', { action, remotePath: relPath, newName });
    const res = JSON.parse(raw);
    if (!res.ok) {
      toast(`操作失败: ${res.error}`, 'err');
      return false;
    }
    return true;
  }

  async function refreshRemoteDir() {
    if (!isTauri || !invoke || !connected) return;
    const curDir = $('dirPath').value.trim();
    const raw = await invoke('remote_list_dir', { remotePath: curDir });
    const res = JSON.parse(raw);
    const box = $('fileList');
    box.innerHTML = '';
    if (!res.ok) {
      box.textContent = res.error;
      return;
    }
    if ($('remoteRootHint')) {
      $('remoteRootHint').textContent = res.root ? `远端共享根目录：${res.root}` : '';
    }
    for (const f of res.entries || []) {
      const row = document.createElement('div');
      row.className = 'file-row';
      const entryRelPath = joinRemotePath(curDir, f.name);

      if (renamingFilePath === entryRelPath) {
        const inp = document.createElement('input');
        inp.className = 'input';
        inp.style.height = '28px';
        inp.style.fontSize = '12.5px';
        inp.value = f.name;
        const commitRename = async () => {
          const nextName = inp.value.trim();
          renamingFilePath = null;
          if (nextName && nextName !== f.name) {
            if (await runRemoteFileAction('rename', entryRelPath, nextName)) {
              toast(`已重命名为 ${nextName}`, 'ok');
            }
          }
          refreshRemoteDir().catch(() => {});
        };
        inp.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter') commitRename();
          if (ev.key === 'Escape') {
            renamingFilePath = null;
            refreshRemoteDir().catch(() => {});
          }
        });
        inp.addEventListener('blur', commitRename);
        row.appendChild(inp);
        setTimeout(() => inp.focus(), 10);
      } else {
        const nameBtn = document.createElement('button');
        nameBtn.type = 'button';
        nameBtn.className = 'file-name-btn' + (f.isDir ? ' dir' : '');
        nameBtn.textContent = `${f.isDir ? '📁 ' : '📄 '}${f.name}`;
        if (f.isDir) {
          nameBtn.addEventListener('click', () => {
            $('dirPath').value = entryRelPath;
            refreshRemoteDir().catch(() => {});
          });
        }
        row.appendChild(nameBtn);
      }

      const right = document.createElement('div');
      right.style.display = 'flex';
      right.style.alignItems = 'center';
      right.style.gap = '6px';
      right.style.flexShrink = '0';

      const metaSpan = document.createElement('span');
      metaSpan.style.color = 'var(--muted)';
      metaSpan.style.fontSize = '12px';
      metaSpan.textContent = f.isDir ? '目录' : formatBytes(f.size);
      right.appendChild(metaSpan);

      if (!f.isDir) {
        const dlBtn = document.createElement('button');
        dlBtn.type = 'button';
        dlBtn.className = 'btn xs ghost';
        dlBtn.textContent = '⬇ 下载';
        dlBtn.addEventListener('click', () => {
          downloadRemoteEntry(entryRelPath, f.name);
        });
        right.appendChild(dlBtn);
      } else if (isTauri) {
        const zipBtn = document.createElement('button');
        zipBtn.type = 'button';
        zipBtn.className = 'btn xs ghost';
        zipBtn.textContent = '⬇ 打包 (.zip)';
        zipBtn.addEventListener('click', () => {
          downloadRemoteDirZip(entryRelPath, f.name);
        });
        right.appendChild(zipBtn);
      }

      if (isTauri) {
        const rnBtn = document.createElement('button');
        rnBtn.type = 'button';
        rnBtn.className = 'icon-btn';
        rnBtn.style.width = '26px';
        rnBtn.style.height = '26px';
        rnBtn.title = '重命名';
        rnBtn.textContent = '✎';
        rnBtn.addEventListener('click', () => {
          renamingFilePath = entryRelPath;
          refreshRemoteDir().catch(() => {});
        });
        right.appendChild(rnBtn);

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'icon-btn';
        delBtn.style.width = '26px';
        delBtn.style.height = '26px';
        delBtn.title = '删除';
        delBtn.textContent = '🗑';
        delBtn.addEventListener('click', async () => {
          if (await runRemoteFileAction('delete', entryRelPath, null)) {
            toast(`已删除 ${f.name}`, 'ok');
            refreshRemoteDir().catch(() => {});
          }
        });
        right.appendChild(delBtn);
      }

      row.appendChild(right);
      box.appendChild(row);
    }
    if (!res.entries || res.entries.length === 0) {
      box.innerHTML = '<div style="color:var(--muted);font-size:13px;padding:12px 0">(当前共享目录为空)</div>';
    }
  }

  $('btnListDir').addEventListener('click', () => {
    refreshRemoteDir().catch((e) => toast('读取目录失败: ' + e, 'err'));
  });

  $('btnDirUp').addEventListener('click', () => {
    const cur = $('dirPath').value.trim().replace(/\\/g, '/').replace(/\/+$/g, '');
    if (!cur) return;
    const idx = cur.lastIndexOf('/');
    $('dirPath').value = idx >= 0 ? cur.slice(0, idx) : '';
    refreshRemoteDir().catch(() => {});
  });

  $('btnMkdir').addEventListener('click', async () => {
    const name = $('newFolderName').value.trim();
    if (!name) {
      toast('请先输入新文件夹名称');
      return;
    }
    const curDir = $('dirPath').value.trim();
    const rel = joinRemotePath(curDir, name);
    try {
      if (await runRemoteFileAction('mkdir', rel, null)) {
        $('newFolderName').value = '';
        toast(`已创建文件夹 ${name}`, 'ok');
        refreshRemoteDir().catch(() => {});
      }
    } catch (e) {
      toast('创建文件夹失败: ' + e, 'err');
    }
  });
  $('newFolderName').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') $('btnMkdir').click();
  });

  $('btnOpenDownloads').addEventListener('click', async () => {
    if (!isDesktopApp || !invoke) {
      toast('浏览器模式文件已直接保存至系统默认下载目录');
      return;
    }
    try {
      const p = await invoke('open_downloads_dir');
      toast('已打开下载目录: ' + p);
    } catch (e) {
      toast('打开目录失败: ' + e, 'err');
    }
  });

  async function extractDroppedEntries(dataTransfer) {
    const rawItems = dataTransfer && dataTransfer.items ? Array.from(dataTransfer.items) : [];
    const fallbackFiles = dataTransfer && dataTransfer.files ? Array.from(dataTransfer.files) : [];
    const rootEntries = rawItems
      .map((it) => (typeof it.webkitGetAsEntry === 'function' ? it.webkitGetAsEntry() : null))
      .filter(Boolean);

    if (rootEntries.length === 0) {
      return fallbackFiles.map((f) => ({ file: f, relPath: f.webkitRelativePath || f.name }));
    }

    const collected = [];
    async function walkEntry(entry, prefix) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        collected.push({ file, relPath: rel });
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        const children = [];
        while (true) {
          const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
          if (!batch || batch.length === 0) break;
          children.push(...batch);
        }
        if (children.length === 0) {
          collected.push({ emptyDir: rel });
        } else {
          for (const child of children) {
            await walkEntry(child, rel);
          }
        }
      }
    }

    for (const root of rootEntries) {
      await walkEntry(root, '');
    }
    return collected;
  }

  async function uploadEntryItems(items) {
    if (!items || items.length === 0) return;
    if (!connected) {
      toast('请先连接远端设备后再上传文件或文件夹', 'err');
      return;
    }
    uploadCancelRequested = false;
    const baseDir = $('upTargetDir').value.trim() || $('dirPath').value.trim();
    let uploadedFiles = 0;

    for (const item of items) {
      if (uploadCancelRequested) break;
      if (item.emptyDir) {
        if (isTauri && invoke) {
          const dirRel = joinRemotePath(baseDir, item.emptyDir);
          await invoke('remote_file_action', { action: 'mkdir', remotePath: dirRel, newName: null }).catch(() => {});
        }
        continue;
      }

      const file = item.file;
      const relName = item.relPath || file.webkitRelativePath || file.name;
      const remotePath = joinRemotePath(baseDir, relName);
      const total = file.size;
      const uploadId = `up-${randomHex(6)}`;
      const t0 = performance.now();

      try {
        showTransferProgress(`⬆ 正在上传 ${relName}`, 0, Math.max(1, total), 0, true);

        if (isTauri && invoke) {
          if (total === 0) {
            await invoke('remote_upload_chunk', {
              uploadId,
              remotePath,
              offset: 0,
              totalSize: 0,
              eof: true,
              chunkBase64: '',
            });
          } else {
            // v1.0.2 P1: 4-chunk ordered sliding-window pipelined upload (4x WAN throughput)
            const UPLOAD_WINDOW = 4;
            const inFlight = [];
            let offset = 0;
            let ackedBytes = 0;
            const drainOne = async () => {
              const slot = inFlight.shift();
              if (!slot) return;
              await slot.promise;
              ackedBytes = Math.max(ackedBytes, slot.end);
              const sec = Math.max(0.01, (performance.now() - t0) / 1000);
              const speed = (ackedBytes / (1024 * 1024)) / sec;
              showTransferProgress(`⬆ 正在上传 ${relName}`, ackedBytes, total, speed, true);
            };
            while (offset < total) {
              if (uploadCancelRequested) {
                await Promise.allSettled(inFlight.map((s) => s.promise));
                await invoke('remote_file_action', { action: 'cancelUpload', remotePath, newName: null }).catch(() => {});
                showTransferProgress(`✕ 已取消上传 ${relName}`, ackedBytes, total, 0, false);
                toast(`已取消上传 ${relName}`);
                return;
              }
              const end = Math.min(offset + FILE_CHUNK_BYTES, total);
              const eof = end >= total;
              const ab = await file.slice(offset, end).arrayBuffer();
              const b64 = uint8ToBase64(new Uint8Array(ab));
              const promise = invoke('remote_upload_chunk', {
                uploadId,
                remotePath,
                offset,
                totalSize: total,
                eof,
                chunkBase64: b64,
              });
              inFlight.push({ end, promise });
              offset = end;
              if (inFlight.length >= UPLOAD_WINDOW) {
                await drainOne();
              }
            }
            while (inFlight.length > 0) {
              await drainOne();
            }
          }
          const sec = Math.max(0.01, (performance.now() - t0) / 1000);
          const speed = (total / (1024 * 1024)) / sec;
          showTransferProgress(`✓ 上传成功 ${relName} (SHA-256 已校验)`, total, Math.max(1, total), speed, false);
          log(`分块上传完成: ${remotePath} (${formatBytes(total)})`);
          uploadedFiles++;
        } else {
          throw new Error('请使用 CopyToDesk 桌面客户端进行端到端加密文件上传');
        }
      } catch (e) {
        showTransferProgress(`✕ 上传中断 (${relName})`, 0, 1, 0, false);
        toast(`上传 ${relName} 失败: ` + e, 'err');
        log(`上传失败 (${relName}): ` + e);
        return;
      }
    }

    if (uploadedFiles > 0) {
      toast(uploadedFiles === 1 ? '文件上传完成 (SHA-256 已校验)' : `已完成 ${uploadedFiles} 个文件递归上传`, 'ok');
    }
    refreshRemoteDir().catch(() => {});
  }

  async function uploadFileList(files) {
    if (!files || files.length === 0) return;
    const items = Array.from(files).map((f) => ({ file: f, relPath: f.webkitRelativePath || f.name }));
    await uploadEntryItems(items);
  }

  $('btnPickFiles').addEventListener('click', (ev) => {
    ev.stopPropagation();
    $('filePicker').click();
  });
  $('btnPickFolder').addEventListener('click', (ev) => {
    ev.stopPropagation();
    $('folderPicker').click();
  });
  $('dropZone').addEventListener('click', () => $('filePicker').click());
  $('filePicker').addEventListener('change', () => {
    if ($('filePicker').files && $('filePicker').files.length > 0) {
      uploadFileList($('filePicker').files);
      $('filePicker').value = '';
    }
  });
  $('folderPicker').addEventListener('change', () => {
    if ($('folderPicker').files && $('folderPicker').files.length > 0) {
      uploadFileList($('folderPicker').files);
      $('folderPicker').value = '';
    }
  });

  for (const zone of [$('dropZone'), $('viewerStage')]) {
    if (!zone) continue;
    zone.addEventListener('dragover', (ev) => {
      ev.preventDefault();
      if (zone === $('viewerStage') && !connected) return;
      zone.classList.add('dragover');
    });
    zone.addEventListener('dragleave', (ev) => {
      if (!zone.contains(ev.relatedTarget)) {
        zone.classList.remove('dragover');
      }
    });
    zone.addEventListener('drop', async (ev) => {
      ev.preventDefault();
      zone.classList.remove('dragover');
      if (!ev.dataTransfer) return;
      try {
        const items = await extractDroppedEntries(ev.dataTransfer);
        if (items.length > 0) {
          await uploadEntryItems(items);
        }
      } catch (e) {
        toast('读取拖拽文件失败: ' + e, 'err');
      }
    });
  }

  $('btnUpload').addEventListener('click', async () => {
    if (!isTauri || !invoke || !connected) {
      toast('请先在桌面客户端连接远端设备', 'err');
      return;
    }
    try {
      const b64 = btoa(unescape(encodeURIComponent($('upContent').value)));
      const raw = await invoke('remote_upload_base64', { remotePath: $('upName').value, contentBase64: b64 });
      const res = JSON.parse(raw);
      if (res.ok) {
        toast(`文本已保存 (${res.bytes} B, SHA-256 已校验)`, 'ok');
        refreshRemoteDir().catch(() => {});
      } else {
        toast('上传被拦截: ' + res.error, 'err');
      }
    } catch (e) {
      toast('上传失败: ' + e, 'err');
    }
  });

  $('btnExec').addEventListener('click', async () => {
    if (!isTauri || !invoke || !connected) {
      $('execOut').textContent = '[提示] 请先在桌面客户端建立 E2EE 远控连接';
      return;
    }
    try {
      const raw = await invoke('remote_exec_guarded', { command: $('execCmd').value });
      const res = JSON.parse(raw);
      $('execOut').textContent = res.ok ? (res.stdout || '(无输出)') : `[拦截/错误] ${res.error}`;
    } catch (e) {
      $('execOut').textContent = 'Error: ' + e;
    }
  });

  // ---- E2EE Multiplexed TCP Port Tunneling ----
  function renderTunnelItems(list) {
    const box = $('tunnelList');
    if (!box) return;
    box.innerHTML = '';
    if (!Array.isArray(list) || list.length === 0) {
      const empty = document.createElement('div');
      empty.style.color = 'var(--muted)';
      empty.style.fontSize = '12.5px';
      empty.style.padding = '8px 0';
      empty.textContent = '当前暂无活动的本地端口转发隧道';
      box.appendChild(empty);
      return;
    }
    for (const t of list) {
      const row = document.createElement('div');
      row.className = 'file-row';

      const left = document.createElement('div');
      left.style.fontFamily = 'Consolas, "SF Mono", monospace';
      left.style.fontSize = '12.5px';
      left.style.fontWeight = '600';
      left.textContent = `127.0.0.1:${t.localPort}  ──🔒 E2EE──▶  ${t.targetHost}:${t.targetPort}`;

      const right = document.createElement('div');
      right.style.display = 'flex';
      right.style.gap = '6px';
      right.style.alignItems = 'center';

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn xs ghost';
      copyBtn.textContent = '📋 复制本地地址';
      copyBtn.addEventListener('click', async () => {
        const addr = `127.0.0.1:${t.localPort}`;
        if (isTauri && invoke) await invoke('local_clipboard_set', { text: addr }).catch(() => {});
        else if (navigator.clipboard) navigator.clipboard.writeText(addr).catch(() => {});
        toast(`已复制本地隧道地址 ${addr}`, 'ok');
      });

      const stopBtn = document.createElement('button');
      stopBtn.type = 'button';
      stopBtn.className = 'btn xs danger';
      stopBtn.textContent = '✕ 停止';
      stopBtn.addEventListener('click', async () => {
        if (!isTauri || !invoke) return;
        await invoke('remote_stop_tunnel', { localPort: Number(t.localPort) }).catch(() => {});
        toast(`已关闭本地端口转发 127.0.0.1:${t.localPort}`);
        log(`已停止 TCP 端口隧道: 127.0.0.1:${t.localPort}`);
        refreshTunnelList().catch(() => {});
      });

      right.appendChild(copyBtn);
      right.appendChild(stopBtn);
      row.appendChild(left);
      row.appendChild(right);
      box.appendChild(row);
    }
  }

  async function refreshTunnelList() {
    if (!isTauri || !invoke || !connected) {
      renderTunnelItems([]);
      return;
    }
    try {
      const list = await invoke('remote_list_tunnels');
      renderTunnelItems(list || []);
    } catch {
      renderTunnelItems([]);
    }
  }

  document.querySelectorAll('.tun-preset-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const parts = String(btn.dataset.preset || '').split(':');
      if (parts.length === 3) {
        $('tunLocalPort').value = parts[0];
        $('tunTargetHost').value = parts[1];
        $('tunTargetPort').value = parts[2];
      }
    });
  });

  $('btnAddTunnel').addEventListener('click', async () => {
    if (!isDesktopApp) {
      toast('本地 TCP 回环端口监听 (127.0.0.1) 需使用 CopyToDesk 桌面客户端', 'err');
      return;
    }
    if (!isTauri || !invoke || !connected) {
      toast('请先连接远程设备后再开启加密端口转发', 'err');
      return;
    }
    if (!remoteTunnelSupported) {
      toast('远端主机尚未开启端口转发权限（需被控端在高级设置勾选开启）', 'err');
      return;
    }
    const localPort = Number($('tunLocalPort').value) || 0;
    const targetHost = $('tunTargetHost').value.trim() || '127.0.0.1';
    const targetPort = Number($('tunTargetPort').value) || 0;
    if (localPort < 1024 || localPort > 65535 || targetPort < 1 || targetPort > 65535) {
      toast('本地监听端口需在 1024~65535，远端目标端口需在 1~65535', 'err');
      return;
    }
    $('btnAddTunnel').disabled = true;
    try {
      const info = await invoke('remote_start_tunnel', { localPort, targetHost, targetPort });
      toast(`🔀 已建立 E2EE 端口映射 127.0.0.1:${info.localPort} → ${info.targetHost}:${info.targetPort}`, 'ok');
      log(`E2EE TCP 端口隧道已就绪: 127.0.0.1:${info.localPort} -> ${info.targetHost}:${info.targetPort}`);
      await refreshTunnelList();
    } catch (e) {
      toast('开启端口转发失败: ' + e, 'err');
    } finally {
      $('btnAddTunnel').disabled = false;
    }
  });

  // ---- Host Interactive Connection Consent Modal ----
  function presentNextConsentModal() {
    if (activeConsentReq || consentQueue.length === 0) return;
    activeConsentReq = consentQueue.shift();
    let remain = Math.max(1, Number(activeConsentReq.timeoutSec) || 20);
    const modeLabel = activeConsentReq.requestedViewOnly ? '请求只读观看画面' : '请求完整远程控制';
    $('consentClientText').textContent = `请求方设备：${activeConsentReq.clientName || '远控端'}`;
    $('consentSourceText').textContent = `来源地址：${activeConsentReq.source || '未知'} · ${modeLabel}`;
    $('consentCountdown').textContent = `请在 ${remain} 秒内确认，超时将自动拒绝本次临时密码连入`;
    $('consentModal').style.display = 'flex';

    if (consentTimer) clearInterval(consentTimer);
    consentTimer = setInterval(() => {
      remain -= 1;
      if (remain <= 0) {
        resolveActiveConsent('reject', true);
      } else {
        $('consentCountdown').textContent = `请在 ${remain} 秒内确认，超时将自动拒绝本次临时密码连入`;
      }
    }, 1000);
  }

  async function resolveActiveConsent(decision, autoTimeout = false) {
    if (consentTimer) {
      clearInterval(consentTimer);
      consentTimer = null;
    }
    const req = activeConsentReq;
    activeConsentReq = null;
    $('consentModal').style.display = 'none';
    if (req && isTauri && invoke) {
      await invoke('host_resolve_consent', { reqId: req.reqId, decision }).catch(() => {});
      if (autoTimeout) {
        log(`临时密码连入请求超时自动拒绝: ${req.clientName} (${req.source})`);
      } else {
        log(`已处理临时密码连入确认 [${decision}]: ${req.clientName} (${req.source})`);
      }
    }
    presentNextConsentModal();
  }

  $('btnConsentFull').addEventListener('click', () => resolveActiveConsent('allow_full', false));
  $('btnConsentViewOnly').addEventListener('click', () => resolveActiveConsent('allow_view_only', false));
  $('btnConsentReject').addEventListener('click', () => resolveActiveConsent('reject', false));

  async function initMode() {
    loadSettings();
    applyConnMode(connMode);
    updateKeyMapBtn();
    updateScrollDirBtn();
    renderSavedBook();
    $('displayCode').textContent = formatDeviceCode($('hostDevId').value);
    $('hostAddrHint').textContent = `局域网直连监听：${$('hostBind').value.trim() || '0.0.0.0:19800'}`;

    for (let i = 0; i < 10 && !getNativeTauriInvoke(); i++) {
      await new Promise((r) => setTimeout(r, 40));
    }
    isDesktopApp = Boolean(getNativeTauriInvoke());
    invoke = getTauriInvoke();
    isTauri = Boolean(invoke);

    if (isTauri) {
      const listen = getTauriListen();
      if (listen) {
        listen('remote-tile-frame', (event) => handleTilePushEvent(event.payload));
        listen('remote-cursor', (event) => handleRemoteCursor(event.payload));
        listen('remote-rtt', (event) => {
          const sample = Number(event.payload) || 0;
          lastRttMs = sample;
          if (sample > 0) {
            ewmaRttMs = ewmaRttMs > 0 ? (ewmaRttMs * 0.7 + sample * 0.3) : sample;
          }
          updateHud();
        });
        listen('remote-disconnected', (event) => {
          handleUnexpectedDisconnect(event.payload);
        });
        listen('host-consent-request', (event) => {
          const req = event.payload || {};
          if (!req.reqId) return;
          consentQueue.push(req);
          presentNextConsentModal();
        });
        listen('remote-clipboard-push', async (event) => {
          if (!connected || !$('hostAutoClipSync').checked) return;
          const txt = typeof event.payload === 'string' ? event.payload : '';
          if (!txt) return;
          $('clipBox').value = txt;
          await invoke('local_clipboard_set', { text: txt }).catch(() => {});
          log(`剪贴板已无感同步自远端 (${txt.length} 字符)`);
        });
        listen('remote-chat-msg', (event) => {
          const m = event.payload || {};
          if (!m.text) return;
          appendChatBubble('viewerChatHistory', m.sender || '被控主机', m.text, false);
          if ($('viewerChatDrawer').style.display !== 'flex') {
            unreadViewerChats++;
            $('btnChatToggle').classList.add('active');
            $('btnChatToggle').textContent = `💬 聊天 (${unreadViewerChats})`;
            toast(`💬 ${m.sender || '被控主机'}: ${m.text.slice(0, 40)}`);
          }
        });
        listen('host-chat-msg', (event) => {
          const m = event.payload || {};
          if (!m.text) return;
          $('hostChatWrap').style.display = 'block';
          appendChatBubble('hostChatHistory', m.sender || '远控端', m.text, false);
          toast(`💬 收到远控消息 (${m.sender || '远控端'}): ${m.text.slice(0, 40)}`);
        });
        listen('file-transfer-progress', (event) => {
          const p = event.payload || {};
          if (p.direction === 'download') {
            showTransferProgress(`⬇ 正在下载 ${p.name}`, p.transferred || 0, p.total || 1, 0, true);
          }
        });
      }
      try {
        if (isDesktopApp) {
          await invoke('set_close_to_tray', { enabled: $('hostCloseToTray').checked }).catch(() => {});
        }
        const info = await invoke('get_platform_info');
        localOs = info.os || localOs;
        currentAppVersion = info.version || currentAppVersion;
        updateKeyMapBtn();
        if (isDesktopApp) {
          if (typeof info.osAutoStart === 'boolean') {
            $('hostOsAutoStart').checked = info.osAutoStart;
          }
          if (info.sharedDir && !$('hostFileRoot').value) {
            $('hostFileRoot').placeholder = `默认持久化至 ${info.sharedDir}`;
          }
          $('modeSubtitle').textContent = `Tauri 2 · ${info.os}/${info.arch}`;
          $('engineDot').className = 'dot ok';
          $('engineText').textContent = `原生引擎就绪 v${info.version}`;
          log(`Tauri 2 引擎就绪 (${info.os}/${info.arch} v${info.version})`);
          if (savedDevices.length > 0) {
            probeSavedBook(true);
          }
          const bootMinimized = Boolean(info.launchedMinimized);
          if ((bootMinimized || $('hostAutoStart').checked) && !hostRunning) {
            log(bootMinimized ? '开机静默自启：正在后台开启被控服务...' : '检测到已勾选「启动时自动开启被控服务」，正在自动启动...');
            await startHostService(bootMinimized);
          }
          if (bootMinimized) {
            await invoke('hide_to_tray').catch(() => {});
          }
        } else {
          // CrossDesk-style Zero-Trust Browser E2EE v2 Client Mode
          $('modeSubtitle').textContent = 'Web 零信任 E2EE v2';
          $('engineDot').className = 'dot ok';
          $('engineText').textContent = `Web E2EE 就绪 v${info.version}`;
          $('btnStartHost').disabled = true;
          $('btnStartHost').textContent = '仅桌面端支持被控';
          $('hostBadge').textContent = '零安装 Web 主控端';
          $('hostBadge').className = 'badge blue';
          $('captureInfoBadge').textContent = '浏览器免安装远控';
          $('hostAddrHint').textContent = '🔒 零信任浏览器端到端加密已启用（X25519 + 10万轮 PBKDF2 + ChaCha20-Poly1305 在浏览器本地完成，中继零明文）；开启本机被控请下载桌面安装包。';
          document.querySelectorAll('.mode-btn[data-connmode="direct"]').forEach((b) => {
            b.style.display = 'none';
          });
          applyConnMode('relay');
          log(`零信任浏览器 E2EE v2 引擎就绪 (v${info.version})：支持免安装设备码加密远控、声音、文件与剪贴板`);
          if (savedDevices.length > 0) {
            probeSavedBook(true);
          }
        }
      } catch (e) {
        $('engineDot').className = 'dot warn';
        $('engineText').textContent = 'IPC 通信异常';
        log('IPC 初始化失败: ' + e);
        toast('IPC 初始化失败: ' + e, 'err');
      }
    } else {
      // The relay no longer proxies plaintext sessions: hosts require E2EE, and the old
      // browser path sent the access password to the relay in clear text.
      $('modeSubtitle').textContent = '浏览器模式已停用';
      $('engineDot').className = 'dot warn';
      $('engineText').textContent = '请使用桌面客户端';
      $('btnStartHost').disabled = true;
      $('btnConnect').disabled = true;
      $('hostBadge').textContent = '浏览器模式已停用';
      $('hostAddrHint').textContent = '为保证端到端加密，浏览器零安装模式已停用。请下载 CopyToDesk 桌面客户端（GitHub Releases）。';
      log('浏览器零安装模式已停用：被控端强制端到端加密，中继不再代理明文会话。');
      applyConnMode('relay');
    }
  }

  initMode();
});
