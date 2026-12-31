/* ==========================================================================
   Mycelium — Thin Presenter Web & Tauri UI
   ========================================================================== */
(() => {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const VIRAL_INVITE_PREFIX = "Hey, let's connect on Mycelium! Install the app and tap or paste my invite link:\n";
  const DEFAULT_SIGNAL_QUICK_REACTIONS = ['❤️', '👍', '👎', '😂', '😮', '😢'];
  const DEFAULT_SKIN_TONE_OPTIONS = ['🖐️', '🖐🏻', '🖐🏼', '🖐🏽', '🖐🏾', '🖐🏿'];
  const DEFAULT_AVATAR_COLOR = '#1185fe';
  const byId = (id) => document.getElementById(id);

  // IME-Safe Enter-to-Submit (Guards CJK composition + Safari WebKit-165004 inverted compositionend)
  const lastCompositionEndByTarget = new WeakMap();
  document.addEventListener('compositionend', (event) => {
    if (event.target && typeof event.target === 'object') {
      lastCompositionEndByTarget.set(event.target, event.timeStamp);
    }
  }, true);

  function isImeComposingKeyEvent(event) {
    if (!event) return false;
    if (event.isComposing || event.keyCode === 229) return true;
    const lastCompositionEndAt = event.target ? lastCompositionEndByTarget.get(event.target) : undefined;
    return typeof lastCompositionEndAt === 'number' && Math.abs(event.timeStamp - lastCompositionEndAt) < 50;
  }

  // 1. Trusted Types Policy Registration & Pure DOM Helpers
  const escapeHtml = (input) =>
    String(input).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');
  if (!globalThis.trustedTypes) globalThis.trustedTypes = { createPolicy: (_n, rules) => rules };
  const myceliumTrustedPolicy = globalThis.trustedTypes.createPolicy('mycelium-ui-policy', { createHTML: (raw) => escapeHtml(raw) });

  function el(tag, opts = {}, children = []) {
    const node = document.createElement(tag);
    if (opts.className) node.className = opts.className;
    if (opts.id) node.id = opts.id;
    if (opts.type) node.type = opts.type;
    if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
    if (opts.value !== undefined) node.value = String(opts.value);
    if (opts.title) node.title = opts.title;
    if (opts.hidden !== undefined) node.hidden = Boolean(opts.hidden);
    if (opts.disabled !== undefined) node.disabled = Boolean(opts.disabled);
    if (opts.checked !== undefined) node.checked = Boolean(opts.checked);
    if (opts.src) node.src = opts.src;
    if (opts.href !== undefined) node.href = opts.href;
    if (opts.download !== undefined) node.download = opts.download;
    if (opts.alt !== undefined) node.alt = opts.alt;
    if (opts.loading) node.loading = opts.loading;
    if (opts.decoding) node.decoding = opts.decoding;
    if (opts.tabIndex !== undefined) node.tabIndex = opts.tabIndex;
    if (opts.dataset) Object.entries(opts.dataset).forEach(([k, v]) => { if (v !== undefined && v !== null) node.dataset[k] = String(v); });
    if (opts.attrs) Object.entries(opts.attrs).forEach(([k, v]) => { if (v !== undefined && v !== null) node.setAttribute(k, String(v)); });
    if (opts.on) Object.entries(opts.on).forEach(([ev, fn]) => { if (fn) node.addEventListener(ev, fn); });
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child !== null && child !== undefined && child !== false) {
        node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
      }
    }
    return node;
  }

  const btnEl = (className, text, onClick, opts = {}, children = []) =>
    el('button', { type: 'button', className, text, on: { click: onClick }, ...opts }, children);

  function svgEl(paths, size = 18, filled = false, extraClass = '') {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', filled ? 'currentColor' : 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.85');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    if (extraClass) svg.setAttribute('class', extraClass);
    for (const d of paths) {
      const p = document.createElementNS(SVG_NS, 'path');
      p.setAttribute('d', d);
      svg.appendChild(p);
    }
    return svg;
  }

  // 2. Navigation, Feed & Visibility Descriptors
  const VISIBILITY_RINGS = Object.freeze([
    { id: 'RING_FRIENDS', label: 'Friends', composerLabel: 'Friends', eventEligible: true },
    { id: 'RING_PUBLIC', label: 'Public', composerLabel: 'Public', eventEligible: false },
  ]);

  const FEED_TABS = Object.freeze([
    { id: 'FOLLOWING', label: 'Following' },
    { id: 'RING_FRIENDS', label: 'Friends' },
    { id: 'LOCAL', label: 'Local', requiresLocalOptIn: true },
  ]);

  const CHAT_FILTER_TABS = Object.freeze([
    { id: 'all', label: 'All' },
    { id: 'dm', label: 'DMs' },
    { id: 'group', label: 'Groups' },
    { id: 'event', label: 'Events' },
  ]);

  const EVENTS_SCOPE_TABS = Object.freeze([
    { id: 'following', label: 'Following' },
    { id: 'friends', label: 'Friends' },
    { id: 'local', label: 'Local', requiresLocalOptIn: true },
  ]);

  const FRIENDS_SUB_TABS = Object.freeze([
    { id: 'friends', label: 'Friends' },
    { id: 'groups', label: 'Groups' },
  ]);

  const NAV_TABS = Object.freeze([
    { id: 'feed', label: 'Home', paths: ['M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1v-9.5Z'] },
    { id: 'chat', label: 'Messages', paths: ['M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4v8Z'], hasBadge: true, badgeId: 'chat-unread-badge' },
    { id: 'friends', label: 'Friends', paths: ['M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2', 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Z', 'M22 21v-2a4 4 0 0 0-3-3.87', 'M16 3.13a4 4 0 0 1 0 7.75'], hasBadge: true, badgeId: 'friends-unread-badge' },
    { id: 'gatherings', label: 'Events', paths: ['M16 2v4M8 2v4M3 10h18', 'M5 4h14a2 2 0 0 1 2 2v13a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z'] },
    { id: 'rooms', label: 'Profile', paths: ['M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8Z', 'M4 20c0-3.8 3.6-6.5 8-6.5s8 2.7 8 6.5'] },
  ]);

  const ICONS = Object.freeze({
    reply: ['M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4v8Z'],
    repost: ['M17 2l4 4-4 4', 'M3 11v-1a4 4 0 0 1 4-4h14', 'M7 22l-4-4 4-4', 'M21 13v1a4 4 0 0 1-4 4H3'],
    like: ['M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78Z'],
    share: ['M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8', 'M16 6l-4-4-4 4', 'M12 2v13'],
    pin: ['M12 17v5', 'M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z'],
    calendar: ['M16 2v4M8 2v4M3 10h18', 'M5 4h14a2 2 0 0 1 2 2v13a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z'],
    people: ['M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2', 'M9 7a4 4 0 1 0 0-8 4 4 0 0 0 0 8', 'M22 21v-2a4 4 0 0 0-3-3.87', 'M16 3.13a4 4 0 0 1 0 7.75'],
    video: ['M2 7a2 2 0 0 1 2-2h11a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7Z', 'm17 10 5-3v10l-5-3v-4Z'],
    file: ['M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z', 'M14 2v6h6', 'M16 13H8', 'M16 17H8'],
    download: ['M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4', 'm7 10 5 5 5-5', 'M12 15V3'],
    chevronDown: ['m6 9 6 6 6-6'],
    archive: ['M21 8v13H3V8', 'M1 3h22v5H1z', 'M10 12h4'],
    trash: ['M3 6h18', 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6', 'M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2'],
    contextNote: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Z', 'M12 16v-4', 'M12 8h.01'],
    eyeOff: ['M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94', 'M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19', 'm1 1 22 22'],
  });

  // 3. Presentation Helpers
  const formatHandle = (raw) => (!raw ? '@you' : String(raw).trim().startsWith('@') ? String(raw).trim() : `@${String(raw).trim()}`);
  const cleanShortTag = (shortTag) => String(shortTag || '').trim().replace(/^#+/, '');
  function buildHandleSpan(handle, shortTag = '') {
    const formatted = formatHandle(handle);
    const tag = cleanShortTag(shortTag);
    const children = [formatted];
    if (tag && !formatted.includes('#')) {
      children.push(el('span', { className: 'handle-tag', text: `#${tag}` }));
    }
    return el('span', { className: 'handle-with-tag' }, children);
  }
  function formatLocalChatTime(displayTimestampMs, fallback = '') {
    const ms = Number(displayTimestampMs);
    if (!Number.isFinite(ms) || ms <= 0) return fallback || '';
    const d = new Date(ms);
    if (Number.isNaN(d.getTime())) return fallback || '';
    const now = new Date();
    const isSameDay =
      d.getFullYear() === now.getFullYear() &&
      d.getMonth() === now.getMonth() &&
      d.getDate() === now.getDate();
    const timePart = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
    if (isSameDay) return timePart;
    return `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })}, ${timePart}`;
  }
  function formatLocalEventTime(startsUnixS, fallback = '') {
    const s = Number(startsUnixS);
    if (!Number.isFinite(s) || s <= 0) return fallback || '';
    const d = new Date(s * 1000);
    if (Number.isNaN(d.getTime())) return fallback || '';
    return `${d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' })} · ${d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`;
  }
  function unixSecondsToDatetimeLocalValue(unixS) {
    const s = Number(unixS);
    if (!Number.isFinite(s) || s <= 0) return '';
    const d = new Date(s * 1000);
    if (Number.isNaN(d.getTime())) return '';
    const pad2 = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }
  function currentDatetimeLocalValue() {
    const d = new Date();
    d.setSeconds(0, 0);
    const pad2 = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }
  function defaultCreateEventDatetimeLocalValue() {
    const d = new Date();
    d.setDate(d.getDate() + 1);
    d.setHours(19, 0, 0, 0);
    const pad2 = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }
  function smartDefaultRelativeDeadline(startsUnixS) {
    const nowUnixS = Math.floor(Date.now() / 1000);
    const leadS = Math.floor(Number(startsUnixS) || 0) - nowUnixS;
    if (leadS > 86400 + 3600) return { value: '24', unit: 'hours' };
    if (leadS > 7200) return { value: '1', unit: 'hours' };
    if (leadS > 2400) return { value: '30', unit: 'minutes' };
    return null;
  }
  function escapeIcsText(raw) {
    return String(raw || '')
      .replace(/\\/g, '\\\\')
      .replace(/;/g, '\\;')
      .replace(/,/g, '\\,')
      .replace(/\r\n|\r|\n/g, '\\n');
  }
  function formatIcsUtc(unixS) {
    const d = new Date(Math.floor(Number(unixS) || 0) * 1000);
    const pad2 = (n) => String(n).padStart(2, '0');
    return `${d.getUTCFullYear()}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}T${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}Z`;
  }
  function buildEventIcsContent(evt, cleanVenue, unlocked) {
    const nowS = Math.floor(Date.now() / 1000);
    const startS = Number(evt?.startsUnixS) > 0 ? Math.floor(Number(evt.startsUnixS)) : nowS;
    const rawEndS = Number(evt?.endsUnixS) || 0;
    const endS = rawEndS > startS ? Math.floor(rawEndS) : startS + 7200;
    const uid = escapeIcsText(String(evt?.eventId || evt?.id || `evt-${startS}`));
    const lines = [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//Mycelium//Events//EN',
      'CALSCALE:GREGORIAN',
      'METHOD:PUBLISH',
      'BEGIN:VEVENT',
      `UID:${uid}@mycelium`,
      `DTSTAMP:${formatIcsUtc(nowS)}`,
      `DTSTART:${formatIcsUtc(startS)}`,
      `DTEND:${formatIcsUtc(endS)}`,
      `SUMMARY:${escapeIcsText(evt?.title || 'Mycelium Event')}`,
    ];
    const cleanDesc = String(evt?.description || '').trim();
    if (cleanDesc) lines.push(`DESCRIPTION:${escapeIcsText(cleanDesc)}`);
    if (unlocked && cleanVenue) lines.push(`LOCATION:${escapeIcsText(cleanVenue)}`);
    lines.push('END:VEVENT', 'END:VCALENDAR');
    return `${lines.join('\r\n')}\r\n`;
  }
  function buildEventIcsFilename(evt) {
    const rawId = String(evt?.id || evt?.eventId || 'invite');
    const slug = rawId.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32) || 'invite';
    return `mycelium-event-${slug}.ics`;
  }
  function downloadEventIcs(evt, cleanVenue, unlocked) {
    const ics = buildEventIcsContent(evt, cleanVenue, unlocked);
    const filename = buildEventIcsFilename(evt);
    const blob = new Blob([ics], { type: 'text/calendar;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function exportEventCalendarIcs(evt, cleanVenue, unlocked) {
    const rawId = String(evt?.id || evt?.eventId || '').trim();
    const filename = buildEventIcsFilename(evt);
    if (rawId) {
      const endpoint = `/api/event-ics/${encodeURIComponent(rawId)}`;
      try {
        const res = await fetch(endpoint, { method: 'GET' });
        if (res.ok) {
          const isTauriWebView = Boolean(globalThis.__TAURI__ || globalThis.__TAURI_INTERNALS__);
          if (isTauriWebView) {
            const a = el('a', { href: endpoint, download: filename, hidden: true });
            document.body.appendChild(a);
            a.click();
            a.remove();
            showToast('Calendar invite downloaded');
            return;
          }
          const text = await res.text();
          if (text && text.includes('BEGIN:VCALENDAR')) {
            const blob = new Blob([text], { type: 'text/calendar;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const a = el('a', { href: url, download: filename, hidden: true });
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
            showToast('Calendar invite downloaded');
            return;
          }
        }
      } catch { /* fall back to client Blob .ics below */ }
    }
    downloadEventIcs(evt, cleanVenue, unlocked);
    showToast('Calendar invite downloaded');
  }

  const copyFeedbackTimers = new WeakMap();
  const copyOriginalLabels = new WeakMap();
  let lastCopyAnnouncement = '';

  async function copyTextWithFallback(text) {
    const clean = String(text || '').trim();
    if (!clean) return false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(clean);
        return true;
      }
    } catch { /* fallback below */ }
    const previousFocus = document.activeElement;
    try {
      const ta = document.createElement('textarea');
      ta.value = clean;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.insetBlockStart = '0';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return Boolean(ok);
    } catch {
      return false;
    } finally {
      previousFocus?.focus?.({ preventScroll: true });
    }
  }

  function reportCopyFeedback(button, ok, { copiedText = null, restoreText = null, statusMessage = null } = {}) {
    let message = statusMessage || (ok ? 'Copied' : 'Copy failed');
    if (message === lastCopyAnnouncement) {
      message += '\u00A0';
    }
    lastCopyAnnouncement = message;

    if (!button) {
      const liveEl = byId('live-announcer');
      if (liveEl) liveEl.textContent = message;
      return;
    }

    // Never disable a copy button: preserves keyboard focus and allows immediate retries.
    clearTimeout(copyFeedbackTimers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');

    const tip = button.nextElementSibling?.classList?.contains('copy-status-tip')
      ? button.nextElementSibling
      : null;
    if (tip) tip.textContent = '';

    if (copiedText && ok) {
      if (!copyOriginalLabels.has(button)) {
        copyOriginalLabels.set(button, restoreText ?? button.textContent ?? '');
      }
      button.textContent = copiedText;
    }

    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    requestAnimationFrame(() => {
      if (tip) {
        tip.textContent = message;
      } else {
        const liveEl = byId('live-announcer');
        if (liveEl) liveEl.textContent = message;
      }
    });

    copyFeedbackTimers.set(button, setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      if (tip) tip.textContent = '';
      if (copyOriginalLabels.has(button)) {
        const orig = copyOriginalLabels.get(button);
        copyOriginalLabels.delete(button);
        if (typeof orig === 'string') button.textContent = orig;
      }
    }, 2000));
  }
  const displayInitials = (initials, name, handle) => {
    const pre = String(initials || '').trim();
    return pre || String(name || handle || '?').replace(/^@+/, '').trim().slice(0, 1).toUpperCase() || '?';
  };

  function sanitizeUserError(rawErr, fallback = 'Something went wrong. Please try again.') {
    const msg = String(rawErr?.message || rawErr || '').trim();
    return msg || fallback;
  }

  function safeAvatarHex(avatarColorHex) {
    return typeof avatarColorHex === 'string' && /^#[0-9a-fA-F]{3,8}$/.test(avatarColorHex.trim())
      ? avatarColorHex.trim()
      : DEFAULT_AVATAR_COLOR;
  }

  function buildAvatarNode({ name, handle, avatarDataUrl, avatarColorHex, initials, sizeClass = 'avatar-sm', isOnline = false }) {
    const av = el('div', { className: `avatar ${sizeClass}` });
    av.style.background = safeAvatarHex(avatarColorHex);
    if (avatarDataUrl && String(avatarDataUrl).startsWith('data:image/')) {
      av.appendChild(el('img', { className: 'avatar-img', src: avatarDataUrl, alt: name || handle || 'Avatar' }));
    } else {
      av.appendChild(el('span', { text: displayInitials(initials, name, handle) }));
    }
    if (isOnline) av.appendChild(el('span', { className: 'online-dot', title: 'Online' }));
    return av;
  }

  let activeMoreMenu = null;
  function closeFloatingActionMenu() {
    if (!activeMoreMenu) return;
    const { menuEl, anchorEl, armTimerId, abortController } = activeMoreMenu;
    activeMoreMenu = null;
    if (armTimerId !== null) clearTimeout(armTimerId);
    abortController?.abort();
    if (anchorEl) anchorEl.setAttribute('aria-expanded', 'false');
    menuEl?.remove();
  }
  const closeActiveMoreMenu = closeFloatingActionMenu;

  function openFloatingActionMenu(anchorEl, items, { clientX = null, clientY = null } = {}) {
    if (!anchorEl && (clientX === null || clientY === null)) return;
    const wasSameAnchor = Boolean(activeMoreMenu && anchorEl && activeMoreMenu.anchorEl === anchorEl);
    closeFloatingActionMenu();
    if (wasSameAnchor) return;
    const validItems = (items || []).filter(Boolean);
    if (validItems.length === 0) return;

    const menuEl = el('div', {
      className: 'more-menu-popover',
      attrs: { role: 'menu' },
      on: { click: (e) => e.stopPropagation() },
    });
    validItems.forEach((item) => {
      if (item.divider) {
        menuEl.appendChild(el('div', { className: 'more-menu-divider', attrs: { role: 'separator' } }));
        return;
      }
      menuEl.appendChild(btnEl(
        item.danger ? 'more-menu-item is-danger' : 'more-menu-item',
        item.label,
        (e) => {
          e.stopPropagation();
          closeFloatingActionMenu();
          item.onSelect?.();
        },
        { attrs: { role: 'menuitem' } },
      ));
    });

    const host = anchorEl?.closest('dialog') || document.body;
    host.appendChild(menuEl);
    if (anchorEl) anchorEl.setAttribute('aria-expanded', 'true');

    const vh = window.innerHeight || document.documentElement.clientHeight || 600;
    const vw = window.innerWidth || document.documentElement.clientWidth || 800;
    const menuRect = menuEl.getBoundingClientRect();
    const mw = Math.max(menuRect.width, 170);
    const mh = menuRect.height || 120;
    let top;
    let left;
    if (clientX !== null && clientY !== null) {
      left = Math.max(8, Math.min(clientX, vw - mw - 8));
      top = clientY + mh + 8 > vh ? Math.max(8, clientY - mh - 4) : Math.max(8, clientY + 4);
    } else {
      const rect = anchorEl.getBoundingClientRect();
      left = Math.max(8, Math.min(rect.right - mw, vw - mw - 8));
      top = rect.bottom + mh + 10 > vh && rect.top > mh + 10
        ? rect.top - mh - 6
        : Math.min(vh - mh - 8, rect.bottom + 6);
    }
    menuEl.style.top = `${Math.round(top)}px`;
    menuEl.style.left = `${Math.round(left)}px`;

    const abortController = new AbortController();
    const { signal } = abortController;
    const menuSession = {
      menuEl,
      anchorEl,
      armTimerId: null,
      abortController,
    };
    activeMoreMenu = menuSession;
    menuSession.armTimerId = setTimeout(() => {
      menuSession.armTimerId = null;
      if (signal.aborted || activeMoreMenu !== menuSession) return;
      document.addEventListener('pointerdown', (e) => {
        if (activeMoreMenu !== menuSession) return;
        if (!menuEl.contains(e.target) && e.target !== anchorEl && !anchorEl?.contains(e.target)) {
          closeFloatingActionMenu();
        }
      }, { signal });
      document.addEventListener('keydown', (e) => {
        if (activeMoreMenu !== menuSession) return;
        if (e.key === 'Escape') {
          e.stopPropagation();
          closeFloatingActionMenu();
          anchorEl?.focus();
        }
      }, { capture: true, signal });
      const onViewportChange = () => {
        if (activeMoreMenu === menuSession) closeFloatingActionMenu();
      };
      window.addEventListener('resize', onViewportChange, { passive: true, signal });
      window.addEventListener('scroll', onViewportChange, { passive: true, capture: true, signal });
    }, 0);
    menuEl.querySelector('.more-menu-item')?.focus();
  }

  // 4. Safe SVG Reconstructor for QR Codes (Pure DOM)
  const ALLOWED_SVG_TAGS = new Set(['svg', 'g', 'rect', 'path']);
  const ALLOWED_SVG_ATTRS = new Map([
    ['viewbox', 'viewBox'], ['width', 'width'], ['height', 'height'], ['x', 'x'], ['y', 'y'],
    ['d', 'd'], ['fill', 'fill'], ['role', 'role'], ['aria-label', 'aria-label'], ['shape-rendering', 'shape-rendering'],
  ]);

  function isSafeSvgAttrValue(name, rawVal) {
    const val = String(rawVal ?? '').trim();
    if (!val || /javascript:|data:|url\s*\(|[<>{}`\\]/i.test(val)) return false;
    if (name === 'd') return /^[0-9eE.,+\-MmLlHhVvCcSsQqTtAaZz\s]+$/.test(val);
    if (name === 'fill') return /^(#[0-9a-fA-F]{3,8}|currentColor|none|transparent)$/i.test(val);
    if (name === 'width' || name === 'height' || name === 'x' || name === 'y') return /^-?[0-9]+(?:\.[0-9]+)?(?:px)?$/.test(val);
    if (name === 'viewBox') return /^-?[0-9]+(?:\.[0-9]+)?(?:\s+-?[0-9]+(?:\.[0-9]+)?){3}$/.test(val);
    if (name === 'role') return /^[a-z]+$/.test(val);
    if (name === 'shape-rendering') return /^(auto|optimizeSpeed|crispEdges|geometricPrecision)$/.test(val);
    return name === 'aria-label' && val.length <= 160;
  }

  function buildSafeSvgFromMarkup(svgMarkup, opts = {}) {
    if (typeof svgMarkup !== 'string' || !svgMarkup.includes('<svg')) return null;
    const safeSize = String(Math.max(64, Math.min(512, Math.floor(Number(opts?.sizePx) || 184))));
    const safeLabel = String(opts?.ariaLabel || 'Friend invite QR code').slice(0, 160);
    const tokenRe = /<\/?([a-zA-Z0-9:-]+)([^>]*)>/g;
    const stack = [];
    let rootSvg = null;
    let match = null;
    while ((match = tokenRe.exec(svgMarkup)) !== null) {
      const full = match[0];
      const tagLower = match[1].toLowerCase();
      if (!ALLOWED_SVG_TAGS.has(tagLower)) continue;
      if (full.startsWith('</')) {
        if (stack.length > 0 && stack[stack.length - 1].tagName.toLowerCase() === tagLower) stack.pop();
        continue;
      }
      const node = document.createElementNS(SVG_NS, tagLower);
      const attrRe = /([a-zA-Z_:][a-zA-Z0-9:._-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
      let am = null;
      while ((am = attrRe.exec(match[2] || '')) !== null) {
        const canonical = ALLOWED_SVG_ATTRS.get(am[1].toLowerCase());
        const val = am[2] ?? am[3] ?? '';
        if (canonical && isSafeSvgAttrValue(canonical, val)) node.setAttribute(canonical, val);
      }
      if (tagLower === 'svg') {
        if (!node.getAttribute('viewBox')) node.setAttribute('viewBox', '0 0 37 37');
        node.setAttribute('width', safeSize);
        node.setAttribute('height', safeSize);
        if (!node.getAttribute('role')) node.setAttribute('role', 'img');
        node.setAttribute('aria-label', safeLabel);
        rootSvg = node;
        stack.push(node);
      } else if (stack.length > 0) {
        stack[stack.length - 1].appendChild(node);
        if (!full.endsWith('/>')) stack.push(node);
      }
    }
    return rootSvg;
  }

  // 5. Thin Presenter State
  const DEFAULT_STATE = {
    localHandle: '@you',
    localPeerId: '',
    localRootId: '',
    localProfile: { peerId: '', rootId: '', handle: '@you', displayName: 'You', bio: '', avatarDataUrl: null, bannerDataUrl: null, wallPosts: [], relayAddrs: [] },
    relayAddrs: [],
    udpListenAddr: '',
    connectedPeers: [],
    peers: {},
    followedAuthors: [],
    introductions: [],
    pendingFriendInvites: [],
    pendingGroupInductions: [],
    mutedHandles: [],
    mutedCanonicalHandles: [],
    mutedRootIds: [],
    blockedRootIds: [],
    blockedAccounts: [],
    appVersion: '1.1.3',
    appInstallerUrl: '',
    pendingDeferredInviteUri: '',
    reviewOptedIn: false,
    pendingReviewCount: 0,
    myReachRestrictionTier: 0,
    myRestrictionExpiresAtMs: 0,
    linkedDevices: [],
    posts: [],
    conversations: [],
    archivedConversations: [],
    chatMessages: [],
    gatherings: [],
    groups: [],
    localBoardOptedIn: true,
    localDefaultPseudonymous: true,
    airshare: {
      active: false,
      receiveWindow: null,
      pendingOffers: [],
      activeTransfers: [],
      nearbyReceivers: [],
      completedItems: [],
    },
    privacySettings: { readReceiptsEnabled: true },
    emojiPreferences: {
      sex: 'neither',
      skinToneIndex: 0,
      skinToneHand: '🖐️',
      skinToneOptions: [...DEFAULT_SKIN_TONE_OPTIONS],
      variantSlot: 0,
      quickReactions: [...DEFAULT_SIGNAL_QUICK_REACTIONS],
    },
    activeTab: 'feed',
    activeRing: 'FOLLOWING',
    activeChatFilter: 'all',
    activeEventsScope: 'following',
    activeFriendsSubTab: 'friends',
    activeGroupId: null,
    activePairTab: 'pair',
    activeChannel: '',
    activeThreadOpen: false,
    draftConversation: null,
    activeRoomPeerId: 'local',
    activeAuthorProfile: null,
    focusedEventId: null,
    friendsFilterQuery: '',
    searchQuery: '',
    universalSearchResults: null,
  };

  let appState = structuredClone(DEFAULT_STATE);
  let sessionEpoch = 1;
  let nextRefreshReqGen = 0;
  let lastAppliedRefreshGen = 0;
  let nextThreadRefreshGen = 0;
  let lastAppliedThreadRefreshGen = 0;
  let nextAirShareRefreshGen = 0;
  let lastAppliedAirShareRefreshGen = 0;
  let nextReviewRefreshGen = 0;
  let lastAppliedReviewRefreshGen = 0;
  let nextSearchReqGen = 0;
  let overrideSeq = 0;
  let inviteTicketGen = 0;
  let modalOpenSeq = 0;
  const modalOwnershipByDialogId = new Map();
  const inFlightActions = new Set();

  let sseSource = null;
  let sseRefreshTimer = null;
  let airshareSseTimer = null;
  let airshareTimerInterval = null;
  let airshareExpiryStoppingFor = '';
  const airshareQrSvgCache = new Map();
  const airshareQrFailedUris = new Set();
  let airshareQrInFlightUri = '';
  let focusScrollTimer = null;
  let lastFocusPayloadKey = null;
  let toastTimer = null;

  // Explicit chat composer mode (`'idle' | 'replying' | 'editing'`) & drafts scoped per `conversationId`
  let chatComposerMode = {
    conversationId: '',
    mode: 'idle',
    targetMessageId: null,
    preEditDraft: null,
  };
  let lastActiveComposerConversationId = '';
  const chatDraftsByConversationId = new Map();
  let activeReplyToId = null;
  let activeEditMessageId = null;

  let activeChatReactionTargetId = null;
  let activeEmojiPickerMessageId = null;
  let activeEmojiCategoryId = '';
  let emojiCatalogCache = null;
  let emojiCatalogCacheSlot = -1;
  let groupMembersExpanded = false;
  let archivedSectionExpanded = false;
  let focusedEventHighlightTimer = null;
  const MAX_MEDIA_BYTES = 64 * 1024 * 1024;
  let pendingMediaAttachment = null;
  let pendingChatAttachment = null;
  let pendingThreadMedia = null;
  let pendingWallMedia = null;
  let appearanceMode = 'system';
  let navStack = [{ type: 'tab', tab: 'feed' }];
  let navHistorySeq = 0;
  let navHistoryDepth = 0;
  let ignorePopStateCount = 0;
  let isSyncingThreadDialog = false;

  let activeThreadPostId = null;
  let activeThreadData = null;
  let activeThreadReplyTargetId = null;
  const threadCacheByPostId = new Map();
  const failedThreadPostIds = new Set();
  let activeRepostTargetPost = null;
  let activeQuoteTargetPost = null;
  let activeShareTargetPost = null;
  let activeContentEditTarget = null;
  let activeContentDeleteTarget = null;
  let activeEventEditTarget = null;
  let activeInviteTargetEvent = null;
  let selectedShareConvIds = new Set();
  let activeRevokePeerTarget = null;
  let activeBlockTarget = null;
  let activeContextNoteTargetPost = null;
  let activeReportTarget = null;
  let activeCheckinQrData = null;
  let checkinCameraStream = null;
  let checkinCameraTimer = null;
  let checkinCameraGen = 0;
  let checkinCameraStarting = false;
  let checkinScanInFlight = false;
  let openCreateEventForm = null;
  const expandedProposedNotesPostIds = new Set();
  const reviewCasePhaseState = new Map();
  let activeReviewInboxData = { notices: [], cases: [] };

  const pendingLikeOverrides = new Map();
  const pendingRepostOverrides = new Map();
  const pendingOptimisticMessages = new Map();
  const pendingChatReactionOverrides = new Map();
  const pendingRsvpOverrides = new Map();
  const pendingPinOverrides = new Map();
  let optMessageSeq = 0;
  let lastMintedPairTicket = null;
  let activePairCelebrationPeer = null;
  let activeQrWakeLock = null;
  let qrWakeLockPending = false;
  let qrWakeLockGen = 0;
  let pendingDeferredInviteUri = '';
  let onboardingAvatarDataUrl = null;
  const expandedDeclinedEventIds = new Set();
  const seenNotificationKeys = new Set();
  const blobUrlCache = new Map();
  const blobFetchPending = new Map();

  function isActionInFlight(key) {
    return Boolean(key && inFlightActions.has(key));
  }

  async function runExclusiveAction(key, btnOrBtns, fn) {
    if (key && inFlightActions.has(key)) return undefined;
    const epochAtStart = sessionEpoch;
    if (key) inFlightActions.add(key);
    const btns = (Array.isArray(btnOrBtns) ? btnOrBtns : [btnOrBtns]).filter(Boolean);
    btns.forEach((b) => { b.disabled = true; });
    try {
      return await fn(epochAtStart);
    } finally {
      if (sessionEpoch === epochAtStart && key) {
        inFlightActions.delete(key);
      }
      btns.forEach((b) => {
        if (b && b.isConnected && (!key || !inFlightActions.has(key))) {
          b.disabled = false;
        }
      });
    }
  }

  function bindModalOpenToken(dialogId, kind, targetId = '', target = null) {
    modalOpenSeq += 1;
    const entry = {
      dialogId,
      kind: String(kind || dialogId),
      targetId: String(targetId ?? ''),
      target,
      token: modalOpenSeq,
    };
    modalOwnershipByDialogId.set(dialogId, entry);
    const dlg = byId(dialogId);
    if (dlg) dlg.dataset.modalToken = String(entry.token);
    return entry;
  }

  function currentModalToken(dialogId) {
    return modalOwnershipByDialogId.get(dialogId)?.token ?? 0;
  }

  function isModalTokenCurrent(dialogId, token) {
    return Boolean(token && modalOwnershipByDialogId.get(dialogId)?.token === token);
  }

  function clearModalTokenOnClose(dialogId, expectedToken = null) {
    const cur = modalOwnershipByDialogId.get(dialogId);
    if (!cur) return;
    if (expectedToken === null || cur.token === expectedToken) {
      modalOwnershipByDialogId.delete(dialogId);
    }
  }

  function closeDialogIfTokenMatches(dialogId, token, onBeforeClose = null) {
    if (!isModalTokenCurrent(dialogId, token)) return false;
    const dlg = byId(dialogId);
    onBeforeClose?.(dlg);
    if (dlg?.open) dlg.close();
    return true;
  }

  function nextOptimisticOverrideSeq() {
    overrideSeq += 1;
    return overrideSeq;
  }

  function markOverrideCommitted(map, key, seq) {
    const cur = map.get(key);
    if (cur && cur.seq === seq) {
      cur.minRefreshGen = nextRefreshReqGen + 1;
    }
  }

  function clearOverrideIfSeqMatches(map, key, seq) {
    const cur = map.get(key);
    if (cur && cur.seq === seq) {
      map.delete(key);
      return true;
    }
    return false;
  }

  // 6. Rust IPC Bridge + Media Fetcher + Live SSE Updates
  const VAULT_ADMIN_COMMANDS = new Set([
    'vault_status', 'vault_unlock', 'vault_lock',
    'apk_register_installed', 'apk_seed_release_manifest', 'apk_update_prepare_install',
    'profile_backup_publish', 'profile_backup_restore', 'profile_recovery_code_get',
    'account_recover', 'account_backup_export', 'account_backup_import',
    'device_revoke',
  ]);

  function windowLabelForCommand(cmd) {
    return VAULT_ADMIN_COMMANDS.has(cmd) ? 'vault-admin' : 'main-shell';
  }

  async function invokeIpc(cmd, payload = {}) {
    try {
      const response = await fetch('/api/ipc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cmd, payload, window: windowLabelForCommand(cmd) }),
      });
      const data = await response.json().catch(() => null);
      if (response.ok) return data ?? { ok: true };
      return { ok: false, error: sanitizeUserError(data?.error, 'Request could not be completed.') };
    } catch {
      return { ok: false, error: 'Unable to connect to Mycelium.' };
    }
  }

  function computeVisibleUpToTimestampMs() {
    const listEl = byId('chat-messages-list');
    if (!listEl || listEl.hidden) return null;
    const headerRect = byId('chat-thread-header')?.closest('.sticky-header')?.getBoundingClientRect();
    const topBound = headerRect ? Math.max(0, headerRect.bottom) : 0;
    const composerEl = byId('chat-composer-form');
    const composerRect = composerEl && !composerEl.hidden ? composerEl.getBoundingClientRect() : null;
    const viewportH = window.innerHeight || document.documentElement.clientHeight || 0;
    const bottomBound = composerRect ? Math.min(viewportH, composerRect.top) : viewportH;
    let maxTs = null;
    listEl.querySelectorAll('.chat-row[data-timestamp-ms]').forEach((row) => {
      const ts = Number(row.dataset.timestampMs || 0);
      if (!Number.isFinite(ts) || ts <= 0) return;
      const rect = row.getBoundingClientRect();
      if (rect.height > 0 && rect.bottom > topBound && rect.top < bottomBound) {
        if (maxTs === null || ts > maxTs) maxTs = ts;
      }
    });
    return maxTs;
  }

  function syncFocusState() {
    if (nodeLifecycleStatus.state !== 'active') return;
    const appInForeground = !document.hidden;
    const baseRoute = effectiveBaseNavRoute();
    const activeConversationId =
      appInForeground && baseRoute?.type === 'chatThread' && baseRoute.channelId
        ? baseRoute.channelId
        : null;
    const visibleUpToTimestampMs = activeConversationId ? computeVisibleUpToTimestampMs() : null;
    const key = `${activeConversationId || ''}|${appInForeground}|${visibleUpToTimestampMs ?? ''}`;
    if (key === lastFocusPayloadKey) return;
    lastFocusPayloadKey = key;
    void invokeIpc('ui_focus_state', { activeConversationId, appInForeground, visibleUpToTimestampMs });
  }

  function scheduleFocusStateSync(delayMs = 120) {
    clearTimeout(focusScrollTimer);
    focusScrollTimer = setTimeout(() => { syncFocusState(); }, delayMs);
  }

  function resolveFetchUrl(rawUri) {
    if (typeof rawUri !== 'string') return null;
    const trimmed = rawUri.trim();
    if (!trimmed) return null;
    if (trimmed.startsWith('mycblob://')) return `/mycblob/${trimmed.slice('mycblob://'.length)}`;
    return trimmed.startsWith('/mycblob/') ? trimmed : null;
  }

  function loadSafeMediaIntoElement(rawUri, mediaEl) {
    const fetchUrl = resolveFetchUrl(rawUri);
    if (!fetchUrl) return;
    const cached = blobUrlCache.get(fetchUrl);
    if (cached) { mediaEl.src = cached; return; }
    const myEpoch = sessionEpoch;
    if (!blobFetchPending.has(fetchUrl)) {
      const p = fetch(fetchUrl)
        .then((res) => (res.ok ? res.blob() : null))
        .then((blob) => {
          if (!blob || sessionEpoch !== myEpoch) return null;
          const objUrl = URL.createObjectURL(blob);
          blobUrlCache.set(fetchUrl, objUrl);
          return objUrl;
        })
        .catch(() => null)
        .finally(() => {
          if (sessionEpoch === myEpoch) blobFetchPending.delete(fetchUrl);
        });
      blobFetchPending.set(fetchUrl, p);
    }
    blobFetchPending.get(fetchUrl)?.then((objUrl) => {
      if (sessionEpoch !== myEpoch) return;
      mediaEl.src = objUrl || fetchUrl;
    });
  }

  function formatMediaSize(bytes) {
    const n = Number(bytes || 0);
    if (!Number.isFinite(n) || n <= 0) return '';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1).replace(/\.0$/, '')} KB`;
    return `${(n / (1024 * 1024)).toFixed(1).replace(/\.0$/, '')} MB`;
  }

  function resolveMediaKind(item) {
    const explicit = String(item?.mediaKind || '').toLowerCase();
    if (explicit === 'image' || explicit === 'video' || explicit === 'file') return explicit;
    const mime = String(item?.mediaMime || item?.mime || '').toLowerCase();
    if (mime.startsWith('video/')) return 'video';
    if (mime.startsWith('image/')) return 'image';
    const dataUrl = typeof item?.mediaDataUrl === 'string' ? item.mediaDataUrl : '';
    if (dataUrl.startsWith('data:video/')) return 'video';
    if (dataUrl.startsWith('data:image/')) return 'image';
    return item?.mediaFilename ? 'file' : 'image';
  }

  function attachSafeMediaSource(mediaDataUrl, mediaUri, mediaEl) {
    const hasData = typeof mediaDataUrl === 'string' && (mediaDataUrl.startsWith('data:') || mediaDataUrl.startsWith('blob:'));
    if (hasData) {
      mediaEl.src = mediaDataUrl;
      return;
    }
    if (!mediaUri) return;
    if (resolveFetchUrl(mediaUri)) {
      loadSafeMediaIntoElement(mediaUri, mediaEl);
    } else {
      mediaEl.src = mediaUri;
    }
  }

  async function readAndScrubMediaFile(file, { allowAnyFile = false } = {}) {
    if (!file) return null;
    if (Number(file.size || 0) > MAX_MEDIA_BYTES) {
      showToast('File must be 64 MB or smaller.');
      return null;
    }
    try {
      const dataBase64 = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const res = String(reader.result || '');
          const idx = res.indexOf(',');
          resolve(idx >= 0 ? res.slice(idx + 1) : res);
        };
        reader.onerror = () => reject(new Error('read failed'));
        reader.readAsDataURL(file);
      });
      const res = await invokeIpc('media_upload_scrub', {
        filename: file.name,
        dataBase64,
        mime: file.type,
        allowAnyFile: Boolean(allowAnyFile),
      });
      if (!res?.ok || !res?.mediaUri) {
        showToast(sanitizeUserError(res?.error, 'Could not attach file.'));
        return null;
      }
      const mediaMime = res.mediaMime || res.mime || file.type || 'application/octet-stream';
      const mediaKind = res.mediaKind || (mediaMime.startsWith('video/') ? 'video' : (mediaMime.startsWith('image/') ? 'image' : 'file'));
      return {
        mediaUri: res.mediaUri,
        mediaMime,
        mediaFilename: res.mediaFilename || file.name || 'attachment',
        mediaKind,
        mediaSizeBytes: Number.isFinite(Number(res.mediaSizeBytes)) ? Number(res.mediaSizeBytes) : Number(file.size || 0),
        mediaDataUrl: res.mediaDataUrl || null,
        animated: Boolean(res.animated),
      };
    } catch {
      showToast('Could not read file.');
      return null;
    }
  }

  function applyLikeOverride(post, refreshGen = lastAppliedRefreshGen) {
    if (!post?.id) return post;
    const canonicalId = (post.isPureRepost && post.repostOfId) ? post.repostOfId : post.id;
    const ov = pendingLikeOverrides.get(canonicalId) || pendingLikeOverrides.get(post.id);
    if (!ov) return post;
    if (ov.minRefreshGen !== null && refreshGen >= ov.minRefreshGen) {
      pendingLikeOverrides.delete(canonicalId);
      pendingLikeOverrides.delete(post.id);
      return post;
    }
    const curLiked = typeof post.isLikedByMe === 'boolean' ? post.isLikedByMe : Boolean(post.likedByMe);
    if (curLiked === ov.desiredLiked) {
      return post;
    }
    return { ...post, isLikedByMe: ov.desiredLiked, likedByMe: ov.desiredLiked, likeCount: Math.max(0, Number(post.likeCount || 0) + (ov.desiredLiked ? 1 : -1)) };
  }

  function applyRepostOverride(post, refreshGen = lastAppliedRefreshGen) {
    if (!post?.id) return post;
    const canonicalId = (post.isPureRepost && post.repostOfId) ? post.repostOfId : post.id;
    const ov = pendingRepostOverrides.get(canonicalId) || pendingRepostOverrides.get(post.id);
    if (!ov) return post;
    if (ov.minRefreshGen !== null && refreshGen >= ov.minRefreshGen) {
      pendingRepostOverrides.delete(canonicalId);
      pendingRepostOverrides.delete(post.id);
      return post;
    }
    const curReposted = typeof post.isRepostedByMe === 'boolean'
      ? post.isRepostedByMe
      : (typeof post.repostedByMe === 'boolean' ? post.repostedByMe : (Array.isArray(post.myReactions) && post.myReactions.includes('🔁')));
    if (curReposted === ov.desiredReposted) {
      return post;
    }
    return {
      ...post,
      isRepostedByMe: ov.desiredReposted,
      repostedByMe: ov.desiredReposted,
      repostCount: Math.max(0, Number(post.repostCount || 0) + (ov.desiredReposted ? 1 : -1)),
    };
  }

  const applyPostOverrides = (post, refreshGen = lastAppliedRefreshGen) =>
    applyRepostOverride(applyLikeOverride(post, refreshGen), refreshGen);

  function syncSettingsVersionAndInstallerUi() {
    const verEl = byId('settings-app-version');
    if (verEl) {
      const cleanVer = String(appState.appVersion || '1.1.3').trim().replace(/^v/i, '') || '1.1.3';
      verEl.textContent = `Version ${cleanVer}`;
    }
    const installerBtn = byId('settings-send-installer-btn');
    if (installerBtn) {
      installerBtn.hidden = !Boolean(String(appState.appInstallerUrl || '').trim());
    }
  }

  function applyInitialState(data, refreshGen = lastAppliedRefreshGen) {
    if (!data || typeof data !== 'object') return;
    const projectPost = (p) => applyPostOverrides(p, refreshGen);
    if (typeof data.appVersion === 'string' && data.appVersion.trim()) {
      appState.appVersion = data.appVersion.trim();
    }
    if (typeof data.appInstallerUrl === 'string') {
      appState.appInstallerUrl = data.appInstallerUrl.trim();
    }
    appState.pendingDeferredInviteUri = pendingDeferredInviteUri;
    if (data.localHandle) appState.localHandle = data.localHandle;
    if (data.localPeerId) appState.localPeerId = data.localPeerId;
    if (data.localRootId) appState.localRootId = data.localRootId;
    if (data.localProfile) {
      const nextLocal = { ...appState.localProfile, ...data.localProfile };
      if (Array.isArray(nextLocal.wallPosts)) nextLocal.wallPosts = nextLocal.wallPosts.map(projectPost);
      if (Array.isArray(nextLocal.wallNotes)) nextLocal.wallNotes = nextLocal.wallNotes.map(projectPost);
      appState.localProfile = nextLocal;
    }
    if (Array.isArray(data.relayAddrs)) appState.relayAddrs = data.relayAddrs;
    if (typeof data.udpListenAddr === 'string') appState.udpListenAddr = data.udpListenAddr;
    if (Array.isArray(data.connectedPeers)) appState.connectedPeers = data.connectedPeers;
    const previousPeers = appState.peers && typeof appState.peers === 'object' ? appState.peers : {};
    if (data.peers && typeof data.peers === 'object') {
      const nextPeersMap = {};
      Object.entries(data.peers).forEach(([k, p]) => {
        if (!p || typeof p !== 'object') { nextPeersMap[k] = p; return; }
        const patched = { ...p };
        if (Array.isArray(patched.wallPosts)) patched.wallPosts = patched.wallPosts.map(projectPost);
        if (Array.isArray(patched.wallNotes)) patched.wallNotes = patched.wallNotes.map(projectPost);
        nextPeersMap[k] = patched;
      });
      appState.peers = nextPeersMap;
    }
    if (Array.isArray(data.followedAuthors)) appState.followedAuthors = data.followedAuthors;
    appState.introductions = Array.isArray(data.introductions) ? data.introductions : [];
    appState.pendingFriendInvites = Array.isArray(data.pendingFriendInvites) ? data.pendingFriendInvites : [];
    appState.pendingGroupInductions = Array.isArray(data.pendingGroupInductions) ? data.pendingGroupInductions : [];
    appState.mutedHandles = Array.isArray(data.mutedHandles) ? data.mutedHandles : [];
    appState.mutedCanonicalHandles = Array.isArray(data.mutedCanonicalHandles) ? data.mutedCanonicalHandles : [];
    appState.mutedRootIds = Array.isArray(data.mutedRootIds) ? data.mutedRootIds : [];
    appState.blockedRootIds = Array.isArray(data.blockedRootIds) ? data.blockedRootIds : [];
    appState.blockedAccounts = Array.isArray(data.blockedAccounts) ? data.blockedAccounts : [];
    if (typeof data.reviewOptedIn === 'boolean') appState.reviewOptedIn = data.reviewOptedIn;
    if (Number.isFinite(Number(data.pendingReviewCount))) {
      appState.pendingReviewCount = Math.max(0, Math.floor(Number(data.pendingReviewCount)));
    }
    if (Number.isFinite(Number(data.myReachRestrictionTier))) {
      appState.myReachRestrictionTier = Math.max(0, Math.min(3, Math.floor(Number(data.myReachRestrictionTier))));
    }
    if (Number.isFinite(Number(data.myRestrictionExpiresAtMs))) {
      appState.myRestrictionExpiresAtMs = Math.max(0, Number(data.myRestrictionExpiresAtMs));
    }
    appState.linkedDevices = Array.isArray(data.linkedDevices) ? data.linkedDevices : [];
    const rawPosts = Array.isArray(data.posts) ? data.posts : (Array.isArray(data.feed) ? data.feed : null);
    if (rawPosts) appState.posts = rawPosts.map(projectPost);
    if (Array.isArray(data.conversations)) {
      appState.conversations = data.conversations.map((c) => {
        if (!c?.id || !pendingPinOverrides.has(c.id)) return c;
        const ov = pendingPinOverrides.get(c.id);
        if (ov.minRefreshGen !== null && refreshGen >= ov.minRefreshGen) {
          pendingPinOverrides.delete(c.id);
          return c;
        }
        return Boolean(c.isPinned) === ov.desiredPinned ? c : { ...c, isPinned: ov.desiredPinned };
      });
    }
    if (Array.isArray(data.archivedConversations)) {
      appState.archivedConversations = data.archivedConversations;
    } else if (Array.isArray(data.conversations)) {
      appState.archivedConversations = [];
    }
    if (appState.draftConversation) {
      const draftId = appState.draftConversation.id;
      const persisted = (appState.conversations || []).some((c) => c.id === draftId)
        || (appState.archivedConversations || []).some((c) => c.id === draftId);
      if (persisted) appState.draftConversation = null;
    }
    if (data.peers && typeof data.peers === 'object') {
      const nextPeers = Object.values(appState.peers).filter(Boolean);
      const removedIds = new Set();
      Object.entries(previousPeers).forEach(([key, prevPeer]) => {
        if (!prevPeer || prevPeer.isFriend === false) return;
        const pId = String(prevPeer.id || prevPeer.peerId || key || '').trim();
        const pRid = String(prevPeer.rootId || '').trim();
        const stillFriend = nextPeers.some((np) => {
          if (np.isFriend === false) return false;
          const npId = String(np.id || np.peerId || '').trim();
          const npRid = String(np.rootId || '').trim();
          return (pId && (npId === pId || (npRid && npRid === pId)))
            || (pRid && (npRid === pRid || npId === pRid));
        });
        if (!stillFriend) {
          if (key) removedIds.add(key);
          if (pId) removedIds.add(pId);
          if (pRid) removedIds.add(pRid);
        }
      });
      if (removedIds.size > 0) {
        const shouldPrune = navStack.some((r) => {
          if (r?.type !== 'profile') return false;
          const ap = r.authorProfile;
          return removedIds.has(r.peerId) || (ap?.peerId && removedIds.has(ap.peerId)) || (ap?.rootId && removedIds.has(ap.rootId));
        });
        if (shouldPrune) {
          popNavRoutesMatching((r) => {
            if (r?.type !== 'profile') return false;
            const ap = r.authorProfile;
            return removedIds.has(r.peerId) || (ap?.peerId && removedIds.has(ap.peerId)) || (ap?.rootId && removedIds.has(ap.rootId));
          });
        }
      }
    }
    if (Array.isArray(data.chatMessages)) {
      const incoming = data.chatMessages.map((m) => {
        if (!m?.id || !pendingChatReactionOverrides.has(m.id)) return m;
        const ov = pendingChatReactionOverrides.get(m.id);
        if (ov.minRefreshGen !== null && refreshGen >= ov.minRefreshGen) {
          pendingChatReactionOverrides.delete(m.id);
          return m;
        }
        return { ...m, reactions: ov.reactions, myReactions: ov.myReactions };
      });
      for (const optMsg of pendingOptimisticMessages.values()) {
        const ch = optMsg.channel || optMsg.channelId;
        const alreadyArrived = incoming.some((m) => Boolean(m?.isFromMe)
          && (m.channel || m.channelId) === ch
          && String(m.body || '') === String(optMsg.body || '')
          && Math.abs(Number(m.timestampMs || 0) - Number(optMsg.timestampMs || 0)) < 15000);
        if (!alreadyArrived) incoming.push(optMsg);
      }
      appState.chatMessages = incoming;
    }
    if (Array.isArray(data.gatherings)) {
      appState.gatherings = data.gatherings.map((ev) => {
        const key = String(ev?.eventId || ev?.id || '');
        if (!key || !pendingRsvpOverrides.has(key)) return ev;
        const ov = pendingRsvpOverrides.get(key);
        if (ov.minRefreshGen !== null && refreshGen >= ov.minRefreshGen) {
          pendingRsvpOverrides.delete(key);
          return ev;
        }
        const curRsvp = String(ev.myRsvp || '').trim().toLowerCase();
        if (curRsvp === ov.status) {
          return ev;
        }
        return {
          ...ev,
          myRsvp: ov.status,
          goingCount: ov.goingCount,
          goingAttendees: ov.goingAttendees,
          maybeAttendees: ov.maybeAttendees,
          notGoingAttendees: ov.notGoingAttendees,
          invitedAttendees: ov.invitedAttendees,
        };
      });
    }
    if (Array.isArray(data.groups)) appState.groups = data.groups;
    if (typeof data.localBoardOptedIn === 'boolean') appState.localBoardOptedIn = data.localBoardOptedIn;
    if (typeof data.localDefaultPseudonymous === 'boolean') appState.localDefaultPseudonymous = data.localDefaultPseudonymous;
    if (data.airshare && typeof data.airshare === 'object') {
      appState.airshare = {
        active: Boolean(data.airshare.active),
        receiveWindow: normalizeAirShareReceiveWindow(data.airshare.receiveWindow),
        pendingOffers: Array.isArray(data.airshare.pendingOffers) ? data.airshare.pendingOffers : [],
        activeTransfers: Array.isArray(data.airshare.activeTransfers) ? data.airshare.activeTransfers : [],
        nearbyReceivers: Array.isArray(data.airshare.nearbyReceivers) ? data.airshare.nearbyReceivers : [],
        completedItems: Array.isArray(data.airshare.completedItems) ? data.airshare.completedItems : [],
      };
    }
    if (!appState.localBoardOptedIn) {
      if (appState.activeRing === 'LOCAL') appState.activeRing = 'FOLLOWING';
      if (appState.activeEventsScope === 'local') appState.activeEventsScope = 'following';
    }
    if (appState.activeGroupId && !(appState.groups || []).some((g) => g.id === appState.activeGroupId)) {
      appState.activeGroupId = null;
    }
    if (data.privacySettings && typeof data.privacySettings === 'object') {
      appState.privacySettings = {
        readReceiptsEnabled: data.privacySettings.readReceiptsEnabled !== false,
      };
    }
    if (data.emojiPreferences && typeof data.emojiPreferences === 'object') {
      const nextSlot = Number(data.emojiPreferences.variantSlot ?? 0);
      if (nextSlot !== emojiCatalogCacheSlot) emojiCatalogCache = null;
      appState.emojiPreferences = {
        sex: data.emojiPreferences.sex || 'neither',
        skinToneIndex: Number(data.emojiPreferences.skinToneIndex ?? 0),
        skinToneHand: data.emojiPreferences.skinToneHand || '🖐️',
        skinToneOptions: Array.isArray(data.emojiPreferences.skinToneOptions) ? data.emojiPreferences.skinToneOptions : [...DEFAULT_SKIN_TONE_OPTIONS],
        variantSlot: nextSlot,
        quickReactions: Array.isArray(data.emojiPreferences.quickReactions) && data.emojiPreferences.quickReactions.length > 0
          ? data.emojiPreferences.quickReactions
          : [...DEFAULT_SIGNAL_QUICK_REACTIONS],
      };
    }
    syncSettingsVersionAndInstallerUi();
    syncPrivacyToggles();
    syncLocalBoardSettingsUi();
    syncFeedTabsAndComposer();
    syncEventsScopeTabs();
    syncCreateEventScopeControls();
    syncEmojiPreferencesUi();
    renderSettingsMutedAccounts();
    renderSettingsBlockedAccounts();
    syncCommunityReviewSettingsUi();
    renderSettingsLinkedDevices();
    renderAirShareUi();
    applyOnboardingVisibility(false);
  }

  async function refreshThreadData() {
    const requestedPostId = activeThreadPostId;
    if (!requestedPostId || !byId('post-thread-dialog')?.open) return;
    const myEpoch = sessionEpoch;
    const reqGen = ++nextThreadRefreshGen;
    const res = await invokeIpc('feed_thread', { postId: requestedPostId });
    if (sessionEpoch !== myEpoch || reqGen < lastAppliedThreadRefreshGen) return;
    lastAppliedThreadRefreshGen = reqGen;
    const stillOnStack = navStack.some((r) => r?.type === 'postThread' && r.postId === requestedPostId);
    if (res && res.ok !== false && res.focal) {
      const hydrated = {
        ancestors: Array.isArray(res.ancestors) ? res.ancestors.map((p) => applyPostOverrides(p)) : [],
        focal: applyPostOverrides(res.focal),
        replies: Array.isArray(res.replies) ? res.replies.map((r) => ({ post: applyPostOverrides(r.post || r), depth: Number(r.depth || 0) })) : [],
      };
      failedThreadPostIds.delete(requestedPostId);
      if (stillOnStack) threadCacheByPostId.set(requestedPostId, hydrated);
      if (activeThreadPostId === requestedPostId) {
        activeThreadData = hydrated;
        renderThreadModal();
      }
    } else if (stillOnStack && !threadCacheByPostId.has(requestedPostId)) {
      failedThreadPostIds.add(requestedPostId);
      if (activeThreadPostId === requestedPostId) renderThreadModal();
    }
  }

  async function refreshState() {
    const myEpoch = sessionEpoch;
    if (nodeLifecycleStatus.state !== 'active') {
      const status = await checkNodeLifecycle();
      if (sessionEpoch !== myEpoch || status.state !== 'active') return;
    }
    const reqGen = ++nextRefreshReqGen;
    const data = await invokeIpc('initial_state', {});
    if (sessionEpoch !== myEpoch || reqGen < lastAppliedRefreshGen) return;
    if (data && data.ok !== false) {
      lastAppliedRefreshGen = reqGen;
      nodeLifecycleStatus.state = 'active';
      nodeLifecycleStatus.needsOnboarding = false;
      nodeLifecycleStatus.error = '';
      applyInitialState(data, reqGen);
      renderAllViews();
      if (activeThreadPostId && byId('post-thread-dialog')?.open) await refreshThreadData();
    }
  }

  function openNotificationProfileTarget(targetPeerId) {
    const clean = String(targetPeerId || '').trim();
    const localPid = String(appState.localPeerId || '').trim();
    const localRid = String(appState.localRootId || '').trim();
    if (!clean || clean === 'local' || (localPid && clean === localPid) || (localRid && clean === localRid)) {
      openDeepLinkNav('rooms');
      return;
    }
    const peerKey = Object.keys(appState.peers || {}).find((k) => {
      const p = appState.peers[k];
      return p && (k === clean || p.id === clean || p.peerId === clean || p.rootId === clean);
    });
    if (peerKey) {
      openDeepLinkNav('friends', { type: 'profile', peerId: peerKey, authorProfile: null });
      return;
    }
    openDeepLinkNav('feed', {
      type: 'profile',
      peerId: clean,
      authorProfile: { peerId: clean, rootId: clean, handle: '', shortTag: '', displayName: 'Profile' },
    });
  }

  function dispatchDesktopNotification(ev) {
    if (!ev?.title || !ev?.body) return;
    if (typeof Notification !== 'function' || Notification.permission !== 'granted') return;
    const category = String(ev.category || '').trim();
    const key = String(ev.dedupeKey || `${category || 'ev'}:${ev.title}:${ev.body}`);
    if (seenNotificationKeys.has(key)) return;
    if (seenNotificationKeys.size >= 512) seenNotificationKeys.delete(seenNotificationKeys.values().next().value);
    seenNotificationKeys.add(key);
    try {
      let notifTitle = String(ev.title);
      if (ev.senderDisplayName && ev.senderHandle && notifTitle.trim().toLowerCase() === formatHandle(ev.senderHandle).toLowerCase()) {
        notifTitle = String(ev.senderDisplayName);
      }
      const n = new Notification(notifTitle, { body: ev.body, icon: 'icon.svg', tag: key });
      n.addEventListener('click', () => {
        window.focus?.();
        closeOpenModalsForNavigation();
        switch (category) {
          case 'direct_message':
          case 'group_message':
          case 'event_message':
          case 'chat_reaction':
          case 'message':
            if (ev.conversationId) openDeepLinkNav('chat', { type: 'chatThread', channelId: ev.conversationId });
            else openDeepLinkNav('chat');
            break;
          case 'event_invite':
          case 'event_update':
          case 'event_rsvp':
          case 'event_address_unlocked':
          case 'event':
            if (ev.eventId) openDeepLinkNav('gatherings', { type: 'eventFocus', eventId: ev.eventId });
            else if (ev.conversationId) openDeepLinkNav('chat', { type: 'chatThread', channelId: ev.conversationId });
            else openDeepLinkNav('gatherings');
            break;
          case 'mention':
            if (ev.postId) openDeepLinkNav('feed', { type: 'postThread', postId: ev.postId });
            else if (ev.conversationId) openDeepLinkNav('chat', { type: 'chatThread', channelId: ev.conversationId });
            else if (ev.eventId) openDeepLinkNav('gatherings', { type: 'eventFocus', eventId: ev.eventId });
            else if (ev.targetPeerId) openNotificationProfileTarget(ev.targetPeerId);
            else openDeepLinkNav('feed');
            break;
          case 'post_reply':
          case 'post_reaction':
          case 'post_repost':
            if (ev.postId) openDeepLinkNav('feed', { type: 'postThread', postId: ev.postId });
            else openDeepLinkNav('feed');
            break;
          case 'wall_note':
          case 'wall':
            openNotificationProfileTarget(ev.targetPeerId || 'local');
            break;
          case 'friend_introduction':
          case 'friend_invite':
          case 'introduction':
            openDeepLinkNav('friends');
            break;
          case 'new_friend':
            if (ev.targetPeerId) openNotificationProfileTarget(ev.targetPeerId);
            else openDeepLinkNav('friends');
            break;
          case 'group_invite':
          case 'group_induction': {
            appState.activeFriendsSubTab = 'groups';
            const matchedGroup = ev.groupId
              || findConversationById(ev.conversationId)?.groupId
              || (appState.groups || []).find((g) => g?.channelId && g.channelId === ev.conversationId)?.id
              || null;
            if (matchedGroup) appState.activeGroupId = matchedGroup;
            openDeepLinkNav('friends');
            break;
          }
          case 'airshare_offer': {
            const dlg = byId('pair-qr-dialog');
            if (dlg && !dlg.open) dlg.showModal?.();
            setPairModalTab('airshare');
            break;
          }
          case 'community_review':
            openDeepLinkNav('feed');
            void openReviewInboxDialog();
            break;
          default:
            if (ev.conversationId) openDeepLinkNav('chat', { type: 'chatThread', channelId: ev.conversationId });
            else if (ev.postId) openDeepLinkNav('feed', { type: 'postThread', postId: ev.postId });
            else if (ev.eventId) openDeepLinkNav('gatherings', { type: 'eventFocus', eventId: ev.eventId });
            else if (ev.targetPeerId) openNotificationProfileTarget(ev.targetPeerId);
            break;
        }
        n.close();
      });
    } catch { /* ignore */ }
  }

  function startLiveUpdates() {
    const scheduleAirShareRefresh = () => {
      clearTimeout(airshareSseTimer);
      airshareSseTimer = setTimeout(() => { void refreshAirShareStatus(); }, 40);
    };
    if (typeof EventSource !== 'function' || sseSource) return;
    try {
      const scheduleSseRefresh = () => {
        clearTimeout(sseRefreshTimer);
        sseRefreshTimer = setTimeout(() => { void refreshState(); }, 80);
      };
      const EDITED_SSE_EVENTS = ['chat_edited', 'feed_edited', 'wall_post_edited', 'gathering_edited'];
      const DELETED_SSE_EVENTS = ['chat_deleted', 'feed_deleted', 'wall_post_deleted', 'gathering_deleted'];
      const REFRESH_ONLY_SSE_EVENTS = [...EDITED_SSE_EVENTS, ...DELETED_SSE_EVENTS];
      sseSource = new EventSource('/api/events');
      sseSource.addEventListener('message', (evt) => {
        let parsed = null;
        try { parsed = JSON.parse(evt.data); } catch { return; }
        const kind = parsed?.type || parsed?.event || '';
        const payload = parsed?.data || parsed;
        if (kind === 'notification_dispatch') { dispatchDesktopNotification(payload); return; }
        if (kind === 'airshare_updated') { scheduleAirShareRefresh(); return; }
        if (kind === 'conversation_deleted') {
          if (payload?.conversationId) {
            if (payload.conversationId === appState.activeChannel) {
              appState.activeChannel = '';
              appState.activeThreadOpen = false;
              exitChatEditMode({ resetInput: true });
            }
            if (appState.draftConversation?.id === payload.conversationId) {
              appState.draftConversation = null;
            }
            popNavRoutesMatching((r) => r?.type === 'chatThread' && r.channelId === payload.conversationId);
          }
          scheduleSseRefresh();
          return;
        }
        if (REFRESH_ONLY_SSE_EVENTS.includes(kind)) { scheduleSseRefresh(); return; }
        if (kind) {
          // Refreshes on chat_message, chat_reacted, chat_receipt, settings_updated, and other live mesh updates.
          scheduleSseRefresh();
        }
      });
      sseSource.addEventListener('airshare_updated', scheduleAirShareRefresh);
      REFRESH_ONLY_SSE_EVENTS.forEach((evName) => sseSource.addEventListener(evName, scheduleSseRefresh));
    } catch { /* ignore */ }
  }

  // 7. Toast & 3-Point Appearance
  const announcerEl = byId('live-announcer');
  const toastEl = byId('toast-banner');

  function showToast(message) {
    if (announcerEl) announcerEl.textContent = message;
    if (!toastEl) return;
    toastEl.textContent = message;
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toastEl.hidden = true; }, 3200);
  }

  const resolveColorScheme = (mode) => (mode === 'dark' || mode === 'light' ? mode : (window.matchMedia?.('(prefers-color-scheme: dark)')?.matches ? 'dark' : 'light'));

  function applyAppearanceMode(mode) {
    appearanceMode = mode === 'dark' || mode === 'light' ? mode : 'system';
    const resolved = resolveColorScheme(appearanceMode);
    document.documentElement.setAttribute('data-theme', resolved);
    document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', resolved);
    byId('theme-toggle-btn')?.setAttribute('aria-pressed', resolved === 'dark' ? 'true' : 'false');
    const moon = byId('theme-icon-moon'), sun = byId('theme-icon-sun');
    if (moon) moon.hidden = resolved === 'dark';
    if (sun) sun.hidden = resolved === 'light';
    document.querySelectorAll('.appearance-seg-btn').forEach((seg) => {
      const active = seg.dataset.appearance === appearanceMode;
      seg.classList.toggle('is-active', active);
      seg.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
  }

  function setAppearanceMode(mode) {
    applyAppearanceMode(mode);
    try { localStorage.setItem('mycelium-appearance', appearanceMode); } catch { /* ignore */ }
  }

  function setupThemeToggle() {
    let saved = 'system';
    try {
      const stored = localStorage.getItem('mycelium-appearance');
      if (stored === 'system' || stored === 'light' || stored === 'dark') saved = stored;
    } catch { /* ignore */ }
    applyAppearanceMode(saved);
    try { window.matchMedia?.('(prefers-color-scheme: dark)')?.addEventListener('change', () => { if (appearanceMode === 'system') applyAppearanceMode('system'); }); } catch { /* ignore */ }
    byId('theme-toggle-btn')?.addEventListener('click', () => {
      const order = ['system', 'light', 'dark'];
      const next = order[(order.indexOf(appearanceMode) + 1) % order.length];
      setAppearanceMode(next);
      showToast(`Appearance: ${next.charAt(0).toUpperCase() + next.slice(1)}`);
    });
  }

  // 8. Navigation Tabs, Back Stack & Dialog Polyfills
  function navRouteKey(route) {
    if (!route) return '';
    if (route.type === 'tab') return `tab:${route.tab}`;
    if (route.type === 'search') return 'search';
    if (route.type === 'postThread') return `postThread:${route.postId || ''}`;
    if (route.type === 'chatThread') return `chatThread:${route.channelId}`;
    if (route.type === 'eventFocus') return `eventFocus:${route.eventId || ''}`;
    if (route.type === 'profile') {
      const ap = route.authorProfile;
      const id = route.peerId || ap?.peerId || ap?.rootId || ap?.handle || 'local';
      return `profile:${id}`;
    }
    return '';
  }

  function currentNavRoute() {
    return navStack[navStack.length - 1] || { type: 'tab', tab: 'feed' };
  }

  function previousNavRoute() {
    return navStack.length >= 2 ? navStack[navStack.length - 2] : null;
  }

  function effectiveBaseNavRoute() {
    const cur = currentNavRoute();
    if (cur.type !== 'postThread') return cur;
    for (let i = navStack.length - 2; i >= 0; i -= 1) {
      if (navStack[i]?.type !== 'postThread') return navStack[i];
    }
    return { type: 'tab', tab: lastTabOnStack('feed') };
  }

  function effectiveBaseRoutePrevious() {
    const cur = currentNavRoute();
    if (cur.type !== 'postThread') return previousNavRoute();
    for (let i = navStack.length - 2; i >= 0; i -= 1) {
      if (navStack[i]?.type !== 'postThread') {
        return i >= 1 ? navStack[i - 1] : null;
      }
    }
    return null;
  }

  function navRouteBackLabel(route) {
    if (!route) return 'Back';
    if (route.type === 'tab') {
      if (route.tab === 'feed') return 'Feed';
      if (route.tab === 'chat') return 'Messages';
      if (route.tab === 'friends') return 'Friends';
      if (route.tab === 'gatherings') return 'Events';
      if (route.tab === 'rooms') return 'Profile';
      return 'Back';
    }
    if (route.type === 'search') return 'Search';
    if (route.type === 'postThread') return 'Post';
    if (route.type === 'chatThread') return 'Chat';
    if (route.type === 'eventFocus') return 'Events';
    if (route.type === 'profile') return 'Profile';
    return 'Back';
  }

  function lastTabOnStack(fallback = 'feed') {
    for (let i = navStack.length - 1; i >= 0; i -= 1) {
      const r = navStack[i];
      if (r?.type === 'tab') return r.tab;
    }
    return fallback;
  }

  function serializableNavStack() {
    return navStack.map((r) => {
      if (r.type === 'profile') {
        return { type: 'profile', peerId: r.peerId || '', authorProfile: r.authorProfile || null };
      }
      return { ...r };
    });
  }

  function syncBrowserHistory(mode = 'replace') {
    try {
      if (!window.history?.pushState || !window.history?.replaceState) return;
      if (mode === 'push') {
        navHistoryDepth += 1;
        navHistorySeq += 1;
      }
      const snapshot = { myceliumNav: true, seq: navHistorySeq, depth: navHistoryDepth, navStack: serializableNavStack() };
      if (mode === 'push') window.history.pushState(snapshot, '');
      else window.history.replaceState(snapshot, '');
    } catch { /* ignore in restricted webviews */ }
  }

  function pruneUnusedDraftConversation() {
    if (!appState.draftConversation) return;
    const draftId = appState.draftConversation.id;
    const stillOnStack = navStack.some((r) => r?.type === 'chatThread' && r.channelId === draftId);
    if (!stillOnStack) appState.draftConversation = null;
  }

  function pruneThreadCache() {
    const activeIds = new Set(navStack.filter((r) => r?.type === 'postThread' && r.postId).map((r) => r.postId));
    for (const key of threadCacheByPostId.keys()) {
      if (!activeIds.has(key)) threadCacheByPostId.delete(key);
    }
    for (const key of failedThreadPostIds.values()) {
      if (!activeIds.has(key)) failedThreadPostIds.delete(key);
    }
  }

  function closeThreadDialogSilently() {
    const dlg = byId('post-thread-dialog');
    if (dlg?.open) {
      isSyncingThreadDialog = true;
      try { dlg.close(); } finally { isSyncingThreadDialog = false; }
    }
  }

  function replaceNavRouteChannelId(oldChannelId, newChannelId) {
    if (!oldChannelId || !newChannelId || oldChannelId === newChannelId) return;
    let changed = false;
    const next = [];
    for (const r of navStack) {
      const candidate = (r?.type === 'chatThread' && r.channelId === oldChannelId)
        ? { ...r, channelId: newChannelId }
        : r;
      if (candidate !== r) changed = true;
      if (next.length > 0 && navRouteKey(next[next.length - 1]) === navRouteKey(candidate)) continue;
      next.push(candidate);
    }
    if (changed) {
      navStack = next.length > 0 ? next : [{ type: 'tab', tab: 'feed' }];
      syncBrowserHistory('replace');
    }
  }

  function popNavRoutesMatching(predicate) {
    const prevLen = navStack.length;
    const next = [];
    for (const r of navStack) {
      if (predicate(r)) continue;
      if (next.length > 0 && navRouteKey(next[next.length - 1]) === navRouteKey(r)) continue;
      next.push(r);
    }
    navStack = next.length > 0 ? next : [{ type: 'tab', tab: 'feed' }];
    if (navStack.length !== prevLen) {
      syncBrowserHistory('replace');
    }
    pruneUnusedDraftConversation();
    pruneThreadCache();
    syncNavStackToUi();
  }

  function selectWorkspaceTab(tabId, { focusTab = false, navTabId = null } = {}) {
    const highlighted = navTabId || tabId;
    appState.activeTab = highlighted;
    document.querySelectorAll('.workspace-tab').forEach((tab) => {
      const selected = tab.dataset.tab === highlighted;
      tab.setAttribute('aria-selected', selected ? 'true' : 'false');
      tab.classList.toggle('is-active', selected);
      tab.tabIndex = selected ? 0 : -1;
      if (selected && focusTab) tab.focus();
    });
    document.querySelectorAll('.workspace-tabpanel').forEach((panel) => {
      if (panel.dataset.tabPanel === tabId) panel.removeAttribute('hidden');
      else panel.setAttribute('hidden', 'until-found');
    });
    renderUnreadBadge();
    syncFocusState();
  }

  function renderBaseRoute(route, { focusTab = false, highlightedTab = null } = {}) {
    const navTab = highlightedTab || lastTabOnStack('feed');
    const nextChatConvId = route.type === 'chatThread' && route.channelId ? route.channelId : '';
    syncChatComposerForActiveRoute(nextChatConvId);
    if (route.type === 'tab') {
      if (route.tab === 'chat') {
        appState.activeThreadOpen = false;
        activeChatReactionTargetId = null;
        groupMembersExpanded = false;
        renderChat();
      } else if (route.tab === 'friends') {
        appState.activeRoomPeerId = 'local';
        appState.activeAuthorProfile = null;
        renderFriendsDirectory();
      } else if (route.tab === 'rooms') {
        appState.activeRoomPeerId = 'local';
        appState.activeAuthorProfile = null;
        renderProfileView();
      } else if (route.tab === 'gatherings') {
        renderGatherings();
      } else if (route.tab === 'feed') {
        renderFeed();
      }
      selectWorkspaceTab(route.tab, { focusTab, navTabId: navTab });
      return;
    }
    if (route.type === 'search') {
      renderSearchPanel();
      selectWorkspaceTab('search', { focusTab, navTabId: navTab });
      return;
    }
    if (route.type === 'chatThread') {
      appState.activeChannel = route.channelId;
      appState.activeThreadOpen = true;
      renderChat();
      selectWorkspaceTab('chat', { focusTab, navTabId: navTab });
      return;
    }
    if (route.type === 'profile') {
      if (route.authorProfile) {
        appState.activeRoomPeerId = null;
        appState.activeAuthorProfile = route.authorProfile;
      } else {
        appState.activeAuthorProfile = null;
        appState.activeRoomPeerId = route.peerId || 'local';
      }
      renderProfileView();
      selectWorkspaceTab('rooms', { focusTab, navTabId: navTab });
      return;
    }
    if (route.type === 'eventFocus') {
      appState.focusedEventId = route.eventId || null;
      selectWorkspaceTab('gatherings', { focusTab, navTabId: navTab });
      renderGatherings();
    }
  }

  function syncNavStackToUi({ focusTab = false } = {}) {
    pruneUnusedDraftConversation();
    pruneThreadCache();
    const cur = currentNavRoute();
    const highlightedTab = lastTabOnStack('feed');

    if (cur.type === 'postThread') {
      const baseRoute = effectiveBaseNavRoute();
      renderBaseRoute(baseRoute, { focusTab, highlightedTab });
      const prevThreadId = activeThreadPostId;
      activeThreadPostId = cur.postId;
      if (prevThreadId !== cur.postId) activeThreadReplyTargetId = null;
      if (threadCacheByPostId.has(cur.postId)) {
        activeThreadData = threadCacheByPostId.get(cur.postId);
      } else {
        const localMatch = (appState.posts || []).find((p) => p.id === cur.postId) || null;
        activeThreadData = localMatch
          ? { ancestors: [], focal: applyPostOverrides(localMatch), replies: [] }
          : null;
      }
      renderThreadModal();
      const dlg = byId('post-thread-dialog');
      if (dlg && !dlg.open) {
        isSyncingThreadDialog = true;
        try { dlg.showModal(); } finally { isSyncingThreadDialog = false; }
      }
      if (prevThreadId !== cur.postId || !threadCacheByPostId.has(cur.postId)) {
        void refreshThreadData();
      }
      return;
    }

    activeThreadPostId = null;
    activeThreadData = null;
    activeThreadReplyTargetId = null;
    closeThreadDialogSilently();
    renderBaseRoute(cur, { focusTab, highlightedTab });
  }

  function pushNavRoute(route, { pushHistory = true } = {}) {
    const key = navRouteKey(route);
    if (!key) return;
    if (navRouteKey(currentNavRoute()) === key) {
      if (route.type === 'profile' && route.authorProfile) {
        navStack[navStack.length - 1] = route;
      }
      syncNavStackToUi();
      return;
    }
    // Collapse loops (e.g. EventFocus -> Event Chat -> EventFocus)
    const existingIdx = navStack.findIndex((r) => navRouteKey(r) === key);
    if (existingIdx >= 0) {
      navStack = navStack.slice(0, existingIdx + 1);
      if (route.type === 'profile' && route.authorProfile) navStack[existingIdx] = route;
      if (pushHistory) syncBrowserHistory('replace');
    } else {
      navStack.push(route);
      if (pushHistory) syncBrowserHistory('push');
    }
    syncNavStackToUi();
  }

  function popNavRoute({ fromPopState = false } = {}) {
    if (navStack.length <= 1) return false;
    navStack.pop();
    syncNavStackToUi();
    if (!fromPopState) {
      if (navHistoryDepth > 0 && typeof window.history?.back === 'function') {
        navHistoryDepth -= 1;
        ignorePopStateCount += 1;
        window.history.back();
      } else {
        syncBrowserHistory('replace');
      }
    }
    return true;
  }

  function openDeepLinkNav(tabId, route = null) {
    closeOpenModalsForNavigation();
    appState.searchQuery = '';
    appState.universalSearchResults = null;
    syncAllSearchInputs('');
    const next = tabId === 'feed'
      ? [{ type: 'tab', tab: 'feed' }]
      : [{ type: 'tab', tab: 'feed' }, { type: 'tab', tab: tabId }];
    if (route && navRouteKey(route) && navRouteKey(route) !== navRouteKey({ type: 'tab', tab: tabId }) && navRouteKey(route) !== 'tab:feed') {
      next.push(route);
    }
    navStack = next;
    syncBrowserHistory('replace');
    syncNavStackToUi();
  }

  function selectTopLevelTab(tabId, { focusTab = false } = {}) {
    closeOpenModalsForNavigation();
    const target = tabId === 'feed'
      ? [{ type: 'tab', tab: 'feed' }]
      : [{ type: 'tab', tab: 'feed' }, { type: 'tab', tab: tabId }];
    appState.searchQuery = '';
    appState.universalSearchResults = null;
    syncAllSearchInputs('');
    navStack = target;
    syncBrowserHistory('replace');
    syncNavStackToUi({ focusTab });
  }

  function openSearchRoute({ focusInputId = null } = {}) {
    closeOpenModalsForNavigation();
    if (currentNavRoute()?.type !== 'search') {
      pushNavRoute({ type: 'search' });
    } else {
      syncNavStackToUi();
    }
    if (focusInputId) {
      requestAnimationFrame(() => byId(focusInputId)?.focus());
    }
  }

  function openFocusedEvent(eventId) {
    closeOpenModalsForNavigation();
    const cleanId = String(eventId || '').trim();
    if (!cleanId) {
      selectTopLevelTab('gatherings');
      return;
    }
    pushNavRoute({ type: 'eventFocus', eventId: cleanId });
  }

  function setupNavigationTabs() {
    const tablist = byId('nav-menu-tablist');
    if (tablist) {
      tablist.replaceChildren();
      NAV_TABS.forEach((entry, idx) => {
        const badgeId = entry.badgeId || `${entry.id}-unread-badge`;
        const badge = entry.hasBadge ? el('span', { id: badgeId, className: 'nav-badge', hidden: true, text: '0' }) : null;
        tablist.appendChild(el('button', {
          type: 'button', id: `tab-${entry.id}`,
          className: idx === 0 ? 'nav-item workspace-tab is-active' : 'nav-item workspace-tab',
          tabIndex: idx === 0 ? 0 : -1, dataset: { tab: entry.id },
          attrs: { role: 'tab', 'aria-selected': idx === 0 ? 'true' : 'false' },
        }, [svgEl(entry.paths, 22, false, 'nav-icon'), el('span', { className: 'nav-label', text: entry.label }), badge]));
      });
    }
    const tabs = Array.from(document.querySelectorAll('.workspace-tab'));
    const activateTopLevelTab = (nextTab, { focusTab = false } = {}) => {
      selectTopLevelTab(nextTab, { focusTab });
    };
    tabs.forEach((tab) => tab.addEventListener('click', () => activateTopLevelTab(tab.dataset.tab || 'feed')));
    tablist?.addEventListener('keydown', (e) => {
      const idx = tabs.indexOf(document.activeElement);
      if (idx === -1) return;
      const keyMap = { ArrowDown: (idx + 1) % tabs.length, ArrowRight: (idx + 1) % tabs.length, ArrowUp: (idx - 1 + tabs.length) % tabs.length, ArrowLeft: (idx - 1 + tabs.length) % tabs.length, Home: 0, End: tabs.length - 1 };
      if (e.key in keyMap) { e.preventDefault(); activateTopLevelTab(tabs[keyMap[e.key]].dataset.tab || 'feed', { focusTab: true }); }
    });
    document.querySelectorAll('.workspace-tabpanel').forEach((p) => p.addEventListener('beforematch', () => selectTopLevelTab(p.dataset.tabPanel || 'feed')));
    byId('brand-home-link')?.addEventListener('click', (e) => { e.preventDefault(); selectTopLevelTab('feed'); });
    byId('nav-compose-btn')?.addEventListener('click', () => {
      closeOpenModalsForNavigation();
      selectTopLevelTab('feed');
      const ta = byId('composer-textarea');
      ta?.focus();
      ta?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
    byId('sidebar-view-events-btn')?.addEventListener('click', () => {
      closeOpenModalsForNavigation();
      selectTopLevelTab('gatherings');
    });
    syncBrowserHistory('replace');
    window.addEventListener('popstate', (e) => {
      if (ignorePopStateCount > 0) {
        ignorePopStateCount -= 1;
        syncBrowserHistory('replace');
        return;
      }
      if (e.state?.myceliumNav && Array.isArray(e.state.navStack) && e.state.navStack.length > 0) {
        navStack = e.state.navStack;
        navHistorySeq = Number(e.state.seq || 0);
        navHistoryDepth = Math.max(0, Number(e.state.depth || 0));
        syncNavStackToUi();
      } else if (navStack.length > 1) {
        popNavRoute({ fromPopState: true });
      }
    });
  }

  function shouldHoldQrWakeLock() {
    return Boolean(
      !document.hidden
      && (byId('pair-qr-dialog')?.open || byId('event-checkin-qr-dialog')?.open),
    );
  }

  async function syncQrDialogWakeLock() {
    const wantLock = shouldHoldQrWakeLock();
    const myGen = ++qrWakeLockGen;
    if (!wantLock) {
      if (activeQrWakeLock) {
        const lock = activeQrWakeLock;
        activeQrWakeLock = null;
        try { await lock.release?.(); } catch { /* ignore */ }
      }
      return;
    }
    if (activeQrWakeLock && !activeQrWakeLock.released) return;
    activeQrWakeLock = null;
    if (qrWakeLockPending || typeof navigator.wakeLock?.request !== 'function') return;
    qrWakeLockPending = true;
    try {
      const sentinel = await navigator.wakeLock.request('screen');
      sentinel?.addEventListener?.('release', () => {
        if (activeQrWakeLock === sentinel) activeQrWakeLock = null;
      });
      if (!shouldHoldQrWakeLock() || activeQrWakeLock) {
        try { await sentinel?.release?.(); } catch { /* ignore */ }
      } else {
        activeQrWakeLock = sentinel;
      }
    } catch { /* ignore unsupported / battery-saver denial */ } finally {
      qrWakeLockPending = false;
      const nowWant = shouldHoldQrWakeLock();
      if (!nowWant && activeQrWakeLock) {
        const staleLock = activeQrWakeLock;
        activeQrWakeLock = null;
        try { void staleLock.release?.(); } catch { /* ignore */ }
      } else if (
        nowWant
        && (!activeQrWakeLock || activeQrWakeLock.released)
        && qrWakeLockGen !== myGen
        && typeof navigator.wakeLock?.request === 'function'
      ) {
        void syncQrDialogWakeLock();
      }
    }
  }

  function setupDialogFallbacks() {
    if (!('commandForElement' in HTMLButtonElement.prototype)) {
      document.addEventListener('click', (event) => {
        const btn = event.target.closest('button[command][commandfor]');
        const target = btn && byId(btn.getAttribute('commandfor'));
        if (!target) return;
        if (btn.getAttribute('command') === 'show-modal') target.showModal?.();
        else if (btn.getAttribute('command') === 'close') target.close?.();
      });
    }

    // Track dirty modal form state so unsaved form edits switch closedby="any" -> "closerequest"
    const DIRTY_GUARDED_DIALOG_IDS = new Set([
      'quote-composer-dialog',
      'edit-profile-dialog',
      'sign-in-dialog',
      'content-edit-dialog',
      'event-edit-dialog',
      'create-group-dialog',
      'context-note-dialog',
      'report-dialog',
      'backup-export-dialog',
      'backup-import-dialog',
    ]);
    const resetDialogDirtyState = (dlg) => {
      if (!dlg || !DIRTY_GUARDED_DIALOG_IDS.has(dlg.id)) return;
      delete dlg.dataset.dirty;
      dlg.setAttribute('closedby', 'any');
    };
    DIRTY_GUARDED_DIALOG_IDS.forEach((id) => {
      const dlg = byId(id);
      if (!dlg) return;
      const markDirty = (ev) => {
        const t = ev.target;
        if (!(t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement || t instanceof HTMLSelectElement)) return;
        if (t.readOnly || t.type === 'search') return;
        dlg.dataset.dirty = '1';
        dlg.setAttribute('closedby', 'closerequest');
      };
      dlg.addEventListener('input', markDirty);
      dlg.addEventListener('change', markDirty);
      dlg.addEventListener('reset', () => resetDialogDirtyState(dlg), true);
      dlg.addEventListener('close', () => resetDialogDirtyState(dlg));
    });

    if (!('closedBy' in HTMLDialogElement.prototype)) {
      const outside = (e, d) => {
        const r = d.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let backdropDownDialog = null;
      document.addEventListener('pointerdown', (e) => {
        const d = e.target instanceof HTMLDialogElement ? e.target : null;
        backdropDownDialog = (d && d.open && d.getAttribute('closedby') === 'any' && d.dataset.dirty !== '1' && outside(e, d))
          ? d
          : null;
      });
      document.addEventListener('pointerup', (e) => {
        const d = backdropDownDialog;
        backdropDownDialog = null;
        if (d && e.target === d && d.open && d.getAttribute('closedby') === 'any' && d.dataset.dirty !== '1' && outside(e, d)) {
          d.close();
        }
      });
    }

    // Acquire & release Screen Wake Lock whenever QR dialogs open or close
    ['pair-qr-dialog', 'event-checkin-qr-dialog'].forEach((id) => {
      const dlg = byId(id);
      if (!dlg) return;
      dlg.addEventListener('close', () => { void syncQrDialogWakeLock(); });
      if (typeof MutationObserver === 'function') {
        const obs = new MutationObserver(() => { void syncQrDialogWakeLock(); });
        obs.observe(dlg, { attributes: true, attributeFilter: ['open'] });
      }
    });
    document.addEventListener('visibilitychange', () => { void syncQrDialogWakeLock(); });
    const revokeDialog = byId('cap-revoke-dialog');
    revokeDialog?.addEventListener('close', async () => {
      const result = revokeDialog.returnValue;
      revokeDialog.returnValue = '';
      const closedToken = Number(revokeDialog.dataset.modalToken || 0);
      const owned = modalOwnershipByDialogId.get('cap-revoke-dialog');
      const boundEntry = owned && owned.token === closedToken ? owned : null;
      clearModalTokenOnClose('cap-revoke-dialog', closedToken || null);
      const action = boundEntry?.kind || revokeDialog.dataset.action || 'unfollow';
      const targetPeerId = boundEntry?.targetId || revokeDialog.dataset.peerId || '';
      const fallbackTarget = boundEntry?.target || activeRevokePeerTarget;
      activeRevokePeerTarget = null;
      revokeDialog.dataset.action = '';
      revokeDialog.dataset.peerId = '';
      delete revokeDialog.dataset.modalToken;
      if (result !== 'confirm') return;
      const peer = (targetPeerId && appState.peers?.[targetPeerId])
        || (fallbackTarget && findKnownPeer({
          rootId: fallbackTarget.rootId || '',
          peerId: fallbackTarget.id || fallbackTarget.peerId || targetPeerId || '',
          handle: fallbackTarget.handle || '',
        }))
        || fallbackTarget;
      const peerId = peer?.id || peer?.peerId || targetPeerId || '';
      if (!peer || !peerId || (action === 'remove' && peer.isFriend === false)) return;
      const actionKey = `friend-rel:${peer.rootId || peerId}`;
      await runExclusiveAction(actionKey, null, async (myEpoch) => {
        const res = await invokeIpc(action === 'remove' ? 'friend_remove' : 'friend_unfollow', { peerId });
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not update friend.')); return; }
        if (action === 'remove') {
          const pruneIds = new Set([peer.id, peer.peerId, peer.rootId].filter(Boolean));
          if (pruneIds.has(appState.activeRoomPeerId)) appState.activeRoomPeerId = 'local';
          popNavRoutesMatching((r) => {
            if (r?.type !== 'profile') return false;
            const ap = r.authorProfile;
            return pruneIds.has(r.peerId) || (ap?.peerId && pruneIds.has(ap.peerId)) || (ap?.rootId && pruneIds.has(ap.rootId));
          });
        }
        await refreshState();
        if (sessionEpoch !== myEpoch) return;
        const label = peer.displayName || formatHandle(peer.handle);
        showToast(action === 'remove' ? `Removed ${label} from friends` : `Unfollowed ${label}`);
      });
    });
    const deviceRevokeDialog = byId('device-revoke-dialog');
    deviceRevokeDialog?.addEventListener('close', async () => {
      const result = deviceRevokeDialog.returnValue;
      deviceRevokeDialog.returnValue = '';
      const closedToken = Number(deviceRevokeDialog.dataset.modalToken || 0);
      const owned = modalOwnershipByDialogId.get('device-revoke-dialog');
      const boundDeviceId = (owned && owned.token === closedToken ? owned.targetId : '') || deviceRevokeDialog.dataset.deviceId || '';
      clearModalTokenOnClose('device-revoke-dialog', closedToken || null);
      deviceRevokeDialog.dataset.deviceId = '';
      delete deviceRevokeDialog.dataset.modalToken;
      if (result !== 'confirm' || !boundDeviceId) return;
      await runExclusiveAction(`device-revoke:${boundDeviceId}`, null, async (myEpoch) => {
        const res = await invokeIpc('device_revoke', { deviceId: boundDeviceId });
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not remove device.')); return; }
        await refreshState();
        if (sessionEpoch === myEpoch) showToast('Device removed');
      });
    });
  }

  // 8b. Unified Identity Profile Navigation, Rich Body Spans & @mention Autocomplete
  function normalizeHandleForLookup(raw, canonicalHandle = '') {
    const pre = String(canonicalHandle || '').trim();
    if (pre) return pre.replace(/^@+/, '').split('#')[0].toLowerCase();
    return String(raw || '').trim().replace(/^@+/, '').split('#')[0].toLowerCase();
  }

  function resolveCanonicalHandle(subject, fallbackHandle = '') {
    if (subject && typeof subject === 'object') {
      return normalizeHandleForLookup(fallbackHandle || subject.handle || '', subject.canonicalHandle || subject.partnerCanonicalHandle || '');
    }
    return normalizeHandleForLookup(fallbackHandle || String(subject || ''));
  }

  function closeOpenModalsForNavigation() {
    closeFloatingActionMenu();
    [
      'settings-dialog',
      'pair-qr-dialog',
      'introduce-dialog',
      'gathering-invite-dialog',
      'repost-menu-dialog',
      'quote-composer-dialog',
      'share-post-dialog',
      'new-chat-dialog',
      'photo-lightbox-dialog',
      'event-edit-dialog',
      'content-edit-dialog',
      'content-delete-dialog',
      'cap-revoke-dialog',
      'device-revoke-dialog',
      'recovery-code-dialog',
      'sign-in-dialog',
      'edit-profile-dialog',
      'receipt-info-dialog',
      'emoji-picker-dialog',
      'block-account-dialog',
      'context-note-dialog',
      'report-dialog',
      'review-dialog',
      'create-group-dialog',
      'event-checkin-qr-dialog',
      'event-checkin-scan-dialog',
      'backup-export-dialog',
      'backup-import-dialog',
    ].forEach((id) => {
      const dlg = byId(id);
      if (dlg?.open) dlg.close();
    });
  }

  function openProfileByIdentity({
    peerId = '',
    rootId = '',
    handle = '',
    shortTag = '',
    displayName = '',
    avatarDataUrl = null,
    avatarColorHex = null,
    fromFriends = false,
    introducedByDisplayName = '',
    introducedByHandle = '',
    introducedByPeerId = '',
  } = {}) {
    closeOpenModalsForNavigation();
    const pid = String(peerId || '').trim();
    const rid = String(rootId || '').trim();
    const pidLower = pid.toLowerCase();
    const ridLower = rid.toLowerCase();
    const localPidLower = String(appState.localPeerId || '').trim().toLowerCase();
    const localRidLower = String(appState.localRootId || appState.localProfile?.rootId || '').trim().toLowerCase();
    const rawHandleStr = String(handle || '').trim().replace(/^@+/, '');
    const hashIdx = rawHandleStr.indexOf('#');
    const baseHandlePart = hashIdx >= 0 ? rawHandleStr.slice(0, hashIdx) : rawHandleStr;
    const explicitTag = String(hashIdx >= 0 ? rawHandleStr.slice(hashIdx + 1) : (shortTag || ''))
      .trim()
      .replace(/^#+/, '')
      .toLowerCase();
    const normHandle = normalizeHandleForLookup(baseHandlePart);
    const localRawHandle = String(appState.localHandle || appState.localProfile?.handle || '').trim();
    const localNormHandle = normalizeHandleForLookup(localRawHandle.split('#')[0]);
    const localShortTag = cleanShortTag(appState.localProfile?.shortTag).toLowerCase();

    const isExplicitSelf = pidLower === 'local'
      || pidLower === 'local-self'
      || (Boolean(localPidLower) && (pidLower === localPidLower || ridLower === localPidLower))
      || (Boolean(localRidLower) && (ridLower === localRidLower || pidLower === localRidLower));
    const hasExplicitCryptoId = Boolean(pidLower || ridLower);

    let isSelf = false;
    if (isExplicitSelf) {
      isSelf = true;
    } else if (hasExplicitCryptoId) {
      // Explicit non-matching peerId/rootId proves this is a different cryptographic identity,
      // even when two accounts share the same base handle (e.g. @alice#7ccf vs @alice#25bb).
      isSelf = false;
    } else if (normHandle && localNormHandle && normHandle === localNormHandle) {
      if (explicitTag) {
        isSelf = Boolean(localShortTag) && explicitTag === localShortTag;
      } else {
        const isDifferentKnownAccount = (entry) => {
          if (!entry) return false;
          const ePid = String(entry.peerId || entry.id || '').trim().toLowerCase();
          const eRid = String(entry.rootId || '').trim().toLowerCase();
          if ((localRidLower && eRid === localRidLower) || (localPidLower && ePid === localPidLower)) return false;
          const eBase = String(entry.handle || '').trim().split('#')[0];
          return normalizeHandleForLookup(eBase) === normHandle;
        };
        const collidesWithKnown = Object.values(appState.peers || {}).some(isDifferentKnownAccount)
          || (appState.followedAuthors || []).some(isDifferentKnownAccount);
        isSelf = !collidesWithKnown;
      }
    }

    if (isSelf) {
      pushNavRoute({ type: 'profile', peerId: 'local', authorProfile: null });
      return;
    }

    const peersObj = appState.peers || {};
    let matchedKey = null;
    if (pid && peersObj[pid]) {
      matchedKey = pid;
    } else {
      for (const [key, peer] of Object.entries(peersObj)) {
        if (!peer) continue;
        const kLower = key.toLowerCase();
        const pIdLower = String(peer.id || peer.peerId || '').trim().toLowerCase();
        const pRidLower = String(peer.rootId || '').trim().toLowerCase();
        const pNorm = normalizeHandleForLookup(String(peer.handle || '').split('#')[0]);
        const pTag = cleanShortTag(peer.shortTag).toLowerCase();
        const handleMatches = !hasExplicitCryptoId
          && normHandle
          && pNorm
          && pNorm === normHandle
          && (!explicitTag || (pTag && pTag === explicitTag));
        if ((pidLower && (kLower === pidLower || pIdLower === pidLower || pRidLower === pidLower))
          || (ridLower && (pRidLower === ridLower || pIdLower === ridLower || kLower === ridLower))
          || handleMatches) {
          matchedKey = key;
          break;
        }
      }
    }
    if (matchedKey) {
      openPeerProfile(matchedKey, { fromFriends: Boolean(fromFriends) });
      return;
    }

    const followedMatch = (appState.followedAuthors || []).find((a) => {
      const aPid = String(a.peerId || '').trim().toLowerCase();
      const aRid = String(a.rootId || '').trim().toLowerCase();
      const aNorm = normalizeHandleForLookup(String(a.handle || '').split('#')[0]);
      const aTag = cleanShortTag(a.shortTag).toLowerCase();
      const handleMatches = !hasExplicitCryptoId
        && normHandle
        && aNorm
        && aNorm === normHandle
        && (!explicitTag || (aTag && aTag === explicitTag));
      return (pidLower && (aPid === pidLower || aRid === pidLower))
        || (ridLower && (aRid === ridLower || aPid === ridLower))
        || handleMatches;
    }) || null;

    const targetId = pid || rid || normHandle;
    if (!targetId) return;
    const authorProfile = {
      ...(followedMatch || {}),
      peerId: pid || followedMatch?.peerId || '',
      rootId: rid || followedMatch?.rootId || '',
      handle: handle || followedMatch?.handle || '',
      shortTag: cleanShortTag(shortTag || followedMatch?.shortTag),
      displayName: displayName || followedMatch?.displayName || (handle ? formatHandle(handle) : 'User'),
      avatarDataUrl: avatarDataUrl || followedMatch?.avatarDataUrl || null,
      avatarColorHex: avatarColorHex || followedMatch?.avatarColorHex || null,
      introducedByDisplayName: introducedByDisplayName || followedMatch?.introducedByDisplayName || '',
      introducedByHandle: introducedByHandle || followedMatch?.introducedByHandle || '',
      introducedByPeerId: introducedByPeerId || followedMatch?.introducedByPeerId || '',
    };
    pushNavRoute({ type: 'profile', peerId: targetId, authorProfile });
  }

  function appendRichBodySpans(container, spans, fallbackText = '') {
    if (!container) return container;
    if (Array.isArray(spans) && spans.length > 0) {
      for (const span of spans) {
        if (!span) continue;
        if (span.kind === 'mention') {
          container.appendChild(btnEl('mention-link', span.text || formatHandle(span.handle || ''), (e) => {
            e.stopPropagation();
            openProfileByIdentity({
              peerId: span.targetPeerId || '',
              rootId: span.targetRootId || '',
              handle: span.handle || span.text || '',
              displayName: span.displayName || '',
            });
          }));
        } else {
          container.appendChild(document.createTextNode(String(span.text ?? '')));
        }
      }
      return container;
    }
    if (fallbackText) container.appendChild(document.createTextNode(String(fallbackText)));
    return container;
  }

  function collectMentionCandidates() {
    const out = [];
    const seen = new Set();
    const pushCand = (item) => {
      const rawHandle = String(item?.handle || '').trim();
      const key = normalizeHandleForLookup(rawHandle);
      if (!key) return;
      const rid = String(item?.rootId || '').trim().toLowerCase();
      const pid = String(item?.peerId || item?.id || '').trim().toLowerCase();
      const dedupeKey = rid || pid || key;
      if (seen.has(dedupeKey)) return;
      seen.add(dedupeKey);
      out.push({
        key,
        peerId: item.peerId || item.id || '',
        rootId: item.rootId || '',
        handle: formatHandle(rawHandle),
        shortTag: cleanShortTag(item?.shortTag),
        displayName: item.displayName || formatHandle(rawHandle),
        avatarDataUrl: item.avatarDataUrl || null,
        avatarColorHex: item.avatarColorHex || null,
        isOnline: Boolean(item.isOnline),
      });
    };
    Object.values(appState.peers || {}).forEach((p) => pushCand({
      peerId: p.id || p.peerId,
      rootId: p.rootId,
      handle: p.handle,
      shortTag: p.shortTag,
      displayName: p.displayName,
      avatarDataUrl: p.avatarDataUrl,
      avatarColorHex: p.avatarColorHex,
      isOnline: Boolean(p.isLiveOnline ?? p.isOnline),
    }));
    (appState.followedAuthors || []).forEach((a) => pushCand({
      peerId: a.peerId,
      rootId: a.rootId,
      handle: a.handle,
      shortTag: a.shortTag,
      displayName: a.displayName,
      avatarDataUrl: a.avatarDataUrl,
      avatarColorHex: a.avatarColorHex,
      isOnline: false,
    }));
    if (appState.localHandle) {
      pushCand({
        peerId: appState.localPeerId || 'local',
        rootId: appState.localRootId || '',
        handle: appState.localHandle,
        shortTag: appState.localProfile?.shortTag || '',
        displayName: appState.localProfile?.displayName || 'You',
        avatarDataUrl: appState.localProfile?.avatarDataUrl || null,
        avatarColorHex: appState.localProfile?.avatarColorHex || null,
        isOnline: true,
      });
    }
    return out;
  }

  function attachMentionAutocomplete(inputEl) {
    if (!inputEl || inputEl.dataset.mentionAutocompleteBound === '1') return;
    inputEl.dataset.mentionAutocompleteBound = '1';

    let popoverEl = null;
    let candidates = [];
    let activeIdx = 0;
    let activeRange = null;

    const ensurePopover = () => {
      if (popoverEl && popoverEl.isConnected) return popoverEl;
      popoverEl = el('div', {
        className: 'mention-autocomplete-popover',
        hidden: true,
        attrs: { role: 'listbox', 'aria-label': 'Mention suggestions' },
      });
      const host = inputEl.closest('dialog') || document.body;
      host.appendChild(popoverEl);
      return popoverEl;
    };

    const closePopover = () => {
      candidates = [];
      activeRange = null;
      activeIdx = 0;
      if (popoverEl) {
        popoverEl.hidden = true;
        popoverEl.replaceChildren();
      }
      inputEl.removeAttribute('aria-expanded');
    };

    const positionPopover = () => {
      if (!popoverEl || popoverEl.hidden) return;
      const rect = inputEl.getBoundingClientRect();
      const vh = window.innerHeight || document.documentElement.clientHeight || 600;
      const vw = window.innerWidth || document.documentElement.clientWidth || 800;
      const width = Math.min(Math.max(rect.width, 220), 340, vw - 16);
      const left = Math.max(8, Math.min(rect.left, vw - width - 8));
      popoverEl.style.width = `${Math.round(width)}px`;
      popoverEl.style.left = `${Math.round(left)}px`;
      const spaceBelow = vh - rect.bottom;
      const spaceAbove = rect.top;
      if (spaceBelow < 210 && spaceAbove > spaceBelow) {
        popoverEl.style.top = 'auto';
        popoverEl.style.bottom = `${Math.round(vh - rect.top + 6)}px`;
      } else {
        popoverEl.style.bottom = 'auto';
        popoverEl.style.top = `${Math.round(rect.bottom + 6)}px`;
      }
    };

    const selectCandidate = (cand) => {
      if (!cand || !activeRange) { closePopover(); return; }
      const val = inputEl.value || '';
      const insertText = `${formatHandle(cand.handle)} `;
      const before = val.slice(0, activeRange.start);
      const after = val.slice(activeRange.end);
      inputEl.value = `${before}${insertText}${after}`;
      const nextPos = before.length + insertText.length;
      try { inputEl.setSelectionRange(nextPos, nextPos); } catch { /* ignore */ }
      closePopover();
      inputEl.dispatchEvent(new Event('input', { bubbles: true }));
      inputEl.focus();
    };

    const renderPopover = () => {
      const pop = ensurePopover();
      pop.replaceChildren();
      if (candidates.length === 0) {
        closePopover();
        return;
      }
      candidates.forEach((cand, idx) => {
        const active = idx === activeIdx;
        const opt = btnEl(active ? 'mention-ac-item is-active' : 'mention-ac-item', '', () => selectCandidate(cand), {
          attrs: { role: 'option', 'aria-selected': active ? 'true' : 'false' },
          on: { mousedown: (e) => e.preventDefault() },
        }, [
          buildAvatarNode({ name: cand.displayName, handle: cand.handle, avatarDataUrl: cand.avatarDataUrl, avatarColorHex: cand.avatarColorHex, peerId: cand.peerId || cand.handle, sizeClass: 'avatar-xs', isOnline: cand.isOnline }),
          el('div', { className: 'mention-ac-meta' }, [
            el('span', { className: 'mention-ac-name', text: cand.displayName }),
            el('span', { className: 'mention-ac-handle' }, buildHandleSpan(cand.handle, cand.shortTag)),
          ]),
        ]);
        pop.appendChild(opt);
      });
      pop.hidden = false;
      inputEl.setAttribute('aria-expanded', 'true');
      positionPopover();
    };

    const updateSuggestions = () => {
      const caret = typeof inputEl.selectionStart === 'number' ? inputEl.selectionStart : (inputEl.value || '').length;
      const prefix = (inputEl.value || '').slice(0, caret);
      const match = prefix.match(/(?:^|[\s([{"'])@([A-Za-z0-9._-]{0,40})$/);
      if (!match) { closePopover(); return; }
      const query = match[1].toLowerCase();
      const atStart = caret - match[1].length - 1;
      const all = collectMentionCandidates();
      const filtered = all.filter((c) => !query || c.key.includes(query) || c.displayName.toLowerCase().includes(query) || c.handle.toLowerCase().includes(query)).slice(0, 6);
      if (filtered.length === 0) { closePopover(); return; }
      activeRange = { start: atStart, end: caret };
      candidates = filtered;
      if (activeIdx >= candidates.length) activeIdx = 0;
      renderPopover();
    };

    inputEl.addEventListener('input', updateSuggestions);
    inputEl.addEventListener('click', updateSuggestions);
    inputEl.addEventListener('keydown', (e) => {
      if (!popoverEl || popoverEl.hidden || candidates.length === 0) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        e.stopPropagation();
        activeIdx = (activeIdx + 1) % candidates.length;
        renderPopover();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        e.stopPropagation();
        activeIdx = (activeIdx - 1 + candidates.length) % candidates.length;
        renderPopover();
      } else if (e.key === 'Enter' || e.key === 'Tab') {
        if (isImeComposingKeyEvent(e)) return;
        e.preventDefault();
        e.stopPropagation();
        selectCandidate(candidates[activeIdx]);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closePopover();
      }
    });
    inputEl.addEventListener('blur', () => {
      setTimeout(() => {
        if (document.activeElement !== inputEl && (!popoverEl || !popoverEl.contains(document.activeElement))) {
          closePopover();
        }
      }, 120);
    });
    window.addEventListener('resize', () => { if (popoverEl && !popoverEl.hidden) positionPopover(); }, { passive: true });
    window.addEventListener('scroll', () => { if (popoverEl && !popoverEl.hidden) positionPopover(); }, { passive: true, capture: true });
  }

  // 9. Account Dock & Discovery Sidebar
  function computeProjectedUnreadChatCount() {
    const convs = Array.isArray(appState.conversations) ? appState.conversations : [];
    return convs.reduce((sum, conv) => {
      if (!conv || conv.isArchived) return sum;
      const n = Number(conv.unreadCount);
      return Number.isFinite(n) && n > 0 ? sum + Math.floor(n) : sum;
    }, 0);
  }

  function computeProjectedPendingFriendsCount() {
    const inboundFriendInvites = (Array.isArray(appState.pendingFriendInvites) ? appState.pendingFriendInvites : [])
      .filter((inv) => inv && (inv.direction === 'inbound' || inv.isInbound === true)).length;
    const pendingIntros = (Array.isArray(appState.introductions) ? appState.introductions : [])
      .filter((intro) => intro && intro.status === 'pending' && (typeof intro.canAccept === 'boolean' ? intro.canAccept : !intro.isIntroducer)).length;
    const inboundGroupInvites = (Array.isArray(appState.pendingGroupInductions) ? appState.pendingGroupInductions : [])
      .filter((ind) => ind && (ind.direction === 'inbound' || ind.isInbound === true)).length;
    return inboundFriendInvites + pendingIntros + inboundGroupInvites;
  }

  function renderUnreadBadge() {
    const chatBadge = byId('chat-unread-badge');
    if (chatBadge) {
      const count = computeProjectedUnreadChatCount();
      const show = count > 0 && appState.activeTab !== 'chat';
      chatBadge.hidden = !show;
      if (show) chatBadge.textContent = count > 9 ? '9+' : String(count);
    }
    const friendsBadge = byId('friends-unread-badge');
    if (friendsBadge) {
      const pendingFriends = computeProjectedPendingFriendsCount();
      const showFriends = pendingFriends > 0;
      friendsBadge.hidden = !showFriends;
      if (showFriends) friendsBadge.textContent = pendingFriends > 9 ? '9+' : String(pendingFriends);
    }
  }

  function renderAccountDock() {
    const displayName = appState.localProfile?.displayName || 'You';
    const initial = displayInitials(appState.localProfile?.initials, displayName, appState.localHandle);
    const avDataUrl = appState.localProfile?.avatarDataUrl;
    const hasImg = typeof avDataUrl === 'string' && avDataUrl.startsWith('data:image/');
    const set = (id, txt) => { const n = byId(id); if (n) n.textContent = txt; };
    set('account-display-name', displayName);
    const accHandle = byId('account-handle');
    if (accHandle) accHandle.replaceChildren(buildHandleSpan(appState.localHandle, appState.localProfile?.shortTag));

    const localAvatarHex = safeAvatarHex(appState.localProfile?.avatarColorHex);
    const accWrap = byId('account-avatar-wrap');
    if (accWrap) {
      const dot = byId('account-online-dot');
      accWrap.style.background = localAvatarHex;
      accWrap.replaceChildren();
      if (hasImg) accWrap.appendChild(el('img', { className: 'avatar-img', src: avDataUrl, alt: displayName }));
      else accWrap.appendChild(el('span', { id: 'account-avatar-initial', text: initial }));
      if (dot) {
        dot.hidden = !Array.isArray(appState.connectedPeers) || appState.connectedPeers.length === 0;
        accWrap.appendChild(dot);
      }
    }
    const compWrap = byId('composer-avatar-wrap');
    if (compWrap) {
      compWrap.style.background = localAvatarHex;
      compWrap.replaceChildren();
      if (hasImg) compWrap.appendChild(el('img', { className: 'avatar-img', src: avDataUrl, alt: displayName }));
      else compWrap.appendChild(el('span', { id: 'composer-avatar-initial', text: initial }));
    }
  }

  function renderDiscoverySidebar() {
    const connected = Array.isArray(appState.connectedPeers) ? appState.connectedPeers : [];
    const onlineEl = byId('live-friends-online');
    if (onlineEl) {
      onlineEl.hidden = connected.length === 0;
      if (connected.length > 0) onlineEl.textContent = `● ${connected.length} ${connected.length === 1 ? 'friend' : 'friends'} online now`;
    }
    const peopleList = byId('whos-here-list');
    if (peopleList) {
      peopleList.replaceChildren();
      const peers = Object.values(appState.peers || {});
      peers.forEach((peer) => {
        const pid = peer.id || peer.peerId;
        const isOnline = Boolean(peer.isLiveOnline ?? peer.isOnline);
        peopleList.appendChild(btnEl('person-row-btn', '', () => openPeerProfile(pid), {}, [
          buildAvatarNode({ name: peer.displayName, handle: peer.handle, avatarDataUrl: peer.avatarDataUrl, avatarColorHex: peer.avatarColorHex, initials: peer.initials, sizeClass: 'avatar-sm', isOnline }),
          el('div', { className: 'person-row-meta' }, [
            el('span', { className: 'person-row-name', text: peer.displayName || formatHandle(peer.handle) }),
            el('span', { className: 'person-row-handle' }, buildHandleSpan(peer.handle, peer.shortTag)),
          ]),
          isOnline ? el('span', { className: 'online-pill', text: 'Online' }) : null,
        ]));
      });
      if (peers.length === 0) peopleList.appendChild(el('p', { className: 'field-help', text: 'No friends connected yet.' }));
    }
    const sidebarEvents = byId('sidebar-events-list');
    if (sidebarEvents) {
      sidebarEvents.replaceChildren();
      const events = (appState.gatherings || []).filter((e) => e.isDeleted !== true).slice(0, 2);
      events.forEach((evt) => {
        const eid = evt.eventId || evt.id;
        sidebarEvents.appendChild(btnEl('sidebar-event-btn', '', () => {
          openFocusedEvent(eid);
        }, {}, [
          el('span', { className: 'sidebar-event-date', text: formatLocalEventTime(evt.startsUnixS, evt.startsLabel) || 'Upcoming' }),
          el('span', { className: 'sidebar-event-name', text: evt.title }),
        ]));
      });
      if (events.length === 0) sidebarEvents.appendChild(el('p', { className: 'field-help', text: 'No upcoming events.' }));
    }
  }

  // 10. Post Cards, Engagement Actions, Media, Thread Modal, Repost/Share
  const isSelfPost = (p) => Boolean(p && (p.isFromMe === true || p.peerId === 'local' || p.peerId === 'local-self' || (appState.localPeerId && p.peerId === appState.localPeerId)));

  function openPhotoLightbox(srcUrl) {
    const dialog = byId('photo-lightbox-dialog'), img = byId('photo-lightbox-img');
    if (dialog && img && srcUrl) { img.src = srcUrl; dialog.showModal(); }
  }

  function normalizeMediaLabel(item) {
    const raw = String(item?.mediaLabel || 'normal').trim().toLowerCase();
    if (raw === 'withheld') return 'withheld';
    if (raw === 'mature') return 'mature';
    return 'normal';
  }

  function buildWithheldMediaStub() {
    return el('div', { className: 'media-withheld-stub', attrs: { role: 'note' } }, [
      svgEl(ICONS.eyeOff, 16),
      el('span', { className: 'media-withheld-text', text: 'Withheld media — safety policy' }),
    ]);
  }

  function wrapMatureHoldToView(mediaNode) {
    const wrap = el('div', {
      className: 'media-mature-blur',
      on: { click: (e) => e.stopPropagation() },
    });
    let revealed = false;
    const holdBtn = el('button', {
      type: 'button',
      className: 'media-mature-hold-btn',
      text: 'Sensitive media · Hold to view',
      attrs: { 'aria-pressed': 'false' },
    });
    const setRevealed = (next) => {
      if (revealed === next) return;
      revealed = next;
      wrap.classList.toggle('is-revealed', next);
      holdBtn.setAttribute('aria-pressed', next ? 'true' : 'false');
      if (!next) {
        const vid = wrap.querySelector('video');
        if (vid && typeof vid.pause === 'function') {
          try { vid.pause(); } catch { /* ignore */ }
        }
      }
    };
    holdBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    holdBtn.addEventListener('pointerdown', (e) => {
      e.stopPropagation();
      setRevealed(true);
    });
    ['pointerup', 'pointerleave', 'pointercancel', 'lostpointercapture', 'blur'].forEach((evName) => {
      holdBtn.addEventListener(evName, (e) => {
        e.stopPropagation();
        setRevealed(false);
      });
    });
    holdBtn.addEventListener('keydown', (e) => {
      if (e.key === ' ' || e.key === 'Enter') {
        e.preventDefault();
        e.stopPropagation();
        setRevealed(true);
      }
    });
    holdBtn.addEventListener('keyup', (e) => {
      if (e.key === ' ' || e.key === 'Enter') {
        e.preventDefault();
        e.stopPropagation();
        setRevealed(false);
      }
    });
    wrap.append(mediaNode, holdBtn);
    return wrap;
  }

  function buildMediaElement(mediaDataUrl, mediaUri, item = null) {
    const mediaLabel = normalizeMediaLabel(item);
    if (mediaLabel === 'withheld') return buildWithheldMediaStub();
    const hasData = typeof mediaDataUrl === 'string' && (mediaDataUrl.startsWith('data:') || mediaDataUrl.startsWith('blob:'));
    if (!hasData && !mediaUri) return null;
    const mediaMime = String(item?.mediaMime || item?.mime || '').toLowerCase();
    const isVideo = item?.mediaKind === 'video' || mediaMime.startsWith('video/') || (typeof mediaDataUrl === 'string' && mediaDataUrl.startsWith('data:video/'));
    if (isVideo) {
      const video = el('video', {
        className: 'post-media-video',
        attrs: { controls: '', playsinline: '', preload: 'metadata' },
        on: {
          error: (e) => { e.currentTarget.hidden = true; },
          click: (e) => { e.stopPropagation(); },
        },
      });
      video.controls = true;
      video.playsInline = true;
      video.preload = 'metadata';
      attachSafeMediaSource(mediaDataUrl, mediaUri, video);
      return el('div', { className: 'post-media-box' }, mediaLabel === 'mature' ? wrapMatureHoldToView(video) : video);
    }
    const img = el('img', {
      className: 'post-media-img', loading: 'lazy', decoding: 'async', alt: item?.mediaFilename || 'Shared photo',
      on: {
        error: (e) => { e.currentTarget.hidden = true; },
        click: (e) => { e.stopPropagation(); const s = e.currentTarget.currentSrc || e.currentTarget.src; if (s) openPhotoLightbox(s); },
      },
    });
    attachSafeMediaSource(mediaDataUrl, mediaUri, img);
    return el('div', { className: 'post-media-box' }, mediaLabel === 'mature' ? wrapMatureHoldToView(img) : img);
  }

  function sanitizeHttpsUrl(rawUrl) {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed || !trimmed.toLowerCase().startsWith('https://')) return null;
    try {
      const parsed = new URL(trimmed);
      return parsed.protocol === 'https:' ? parsed.href : null;
    } catch {
      return null;
    }
  }

  function openContextNoteDialog(post) {
    const dialog = byId('context-note-dialog');
    const form = byId('context-note-form');
    const statusEl = byId('context-note-status');
    const bodyInput = byId('context-note-body');
    const urlInput = byId('context-note-source-url');
    if (!dialog || !form || !post?.id) return;
    activeContextNoteTargetPost = post;
    bindModalOpenToken('context-note-dialog', 'context_note', post.id, post);
    form.reset();
    if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }
    bodyInput?.removeAttribute('aria-invalid');
    urlInput?.removeAttribute('aria-invalid');
    dialog.showModal();
    bodyInput?.focus();
  }

  async function rateContextNote(postId, noteId, rating, btn = null) {
    const cleanPostId = String(postId || '').trim();
    const cleanNoteId = String(noteId || '').trim();
    if (!cleanPostId || !cleanNoteId || !rating) return;
    await runExclusiveAction(`context-note-rate:${cleanNoteId}`, btn, async (myEpoch) => {
      const res = await invokeIpc('context_note_rate', { noteId: cleanNoteId, postId: cleanPostId, rating });
      if (sessionEpoch !== myEpoch) return;
      if (res?.ok === false) {
        showToast(sanitizeUserError(res.error, 'Could not submit rating.'));
        return;
      }
      await refreshState();
    });
  }

  function buildSingleContextNoteCard(postId, note, { isBridged = false } = {}) {
    const noteId = note.noteId || note.id || '';
    const safeUrl = sanitizeHttpsUrl(note.sourceUrl);
    let sourceLinkEl = null;
    if (safeUrl) {
      let hostLabel = safeUrl;
      try { hostLabel = `Source: ${new URL(safeUrl).hostname.replace(/^www\./, '')}`; } catch { /* ignore */ }
      sourceLinkEl = el('a', {
        className: 'context-note-source',
        href: safeUrl,
        text: hostLabel,
        attrs: { target: '_blank', rel: 'noopener noreferrer' },
        on: { click: (e) => e.stopPropagation() },
      });
    }
    const myRating = String(note.myRating || '').trim().toLowerCase();
    const rateActionKey = noteId ? `context-note-rate:${noteId}` : '';
    const ratingOptions = [
      { value: 'helpful', label: 'Helpful', count: Number(note.helpfulCount || 0) },
      { value: 'somewhat', label: 'Somewhat', count: Number(note.somewhatCount || 0) },
      { value: 'not_helpful', label: 'Not helpful', count: Number(note.notHelpfulCount || 0) },
    ];
    const ratingsRow = noteId
      ? el('div', { className: 'context-note-ratings', attrs: { role: 'group', 'aria-label': 'Rate context note' } }, [
        el('span', { className: 'context-note-rate-label', text: 'Is this helpful?' }),
        ...ratingOptions.map((opt) => {
          const active = myRating === opt.value;
          const label = opt.count > 0 ? `${opt.label} · ${opt.count}` : opt.label;
          return btnEl(
            active ? 'context-rate-pill is-active' : 'context-rate-pill',
            label,
            (e) => {
              e.stopPropagation();
              void rateContextNote(postId, noteId, opt.value, e.currentTarget);
            },
            {
              disabled: isActionInFlight(rateActionKey),
              attrs: { 'aria-pressed': active ? 'true' : 'false' },
            },
          );
        }),
      ])
      : null;

    return el('div', {
      className: isBridged ? 'context-note-card is-bridged' : 'context-note-card is-proposed',
      on: { click: (e) => e.stopPropagation() },
    }, [
      isBridged
        ? el('div', { className: 'context-note-head' }, [
          svgEl(ICONS.contextNote, 15),
          el('span', { className: 'context-note-heading', text: 'Readers added context' }),
        ])
        : null,
      el('p', { className: 'context-note-body', text: String(note.body || '').trim() }),
      sourceLinkEl,
      ratingsRow,
    ]);
  }

  function buildContextNotesBlock(post) {
    if (!post || post.isDeleted === true) return null;
    const canonicalPostId = (post.isPureRepost && post.repostOfId) ? post.repostOfId : post.id;
    const bridged = post.contextNote && typeof post.contextNote === 'object' && String(post.contextNote.body || '').trim()
      ? post.contextNote
      : null;
    const bridgedId = bridged ? String(bridged.noteId || bridged.id || '') : '';
    const proposed = (Array.isArray(post.proposedContextNotes) ? post.proposedContextNotes : []).filter((n) => {
      if (!n || !String(n.body || '').trim()) return false;
      const nId = String(n.noteId || n.id || '');
      return !bridgedId || nId !== bridgedId;
    });
    if (!bridged && proposed.length === 0) return null;

    let proposedDetailsEl = null;
    if (proposed.length > 0) {
      proposedDetailsEl = el('details', {
        className: 'context-proposed-details',
        on: {
          click: (e) => e.stopPropagation(),
          toggle: (e) => {
            if (!canonicalPostId) return;
            if (e.currentTarget.open) expandedProposedNotesPostIds.add(canonicalPostId);
            else expandedProposedNotesPostIds.delete(canonicalPostId);
          },
        },
      }, [
        el('summary', { className: 'context-proposed-summary', text: `Proposed context (${proposed.length})` }),
        el('div', { className: 'context-proposed-list' }, proposed.map((n) => buildSingleContextNoteCard(canonicalPostId, n, { isBridged: false }))),
      ]);
      if (canonicalPostId && expandedProposedNotesPostIds.has(canonicalPostId)) {
        proposedDetailsEl.open = true;
      }
    }

    return el('div', {
      className: 'context-notes-wrap',
      on: { click: (e) => e.stopPropagation() },
    }, [
      bridged ? buildSingleContextNoteCard(canonicalPostId, bridged, { isBridged: true }) : null,
      proposedDetailsEl,
    ]);
  }

  function triggerReactionBounce(btn) {
    btn.classList.remove('is-bouncing');
    void btn.offsetWidth;
    btn.classList.add('is-bouncing');
    setTimeout(() => btn.classList.remove('is-bouncing'), 95);
  }

  function getPostLikeState(post) {
    const my = Array.isArray(post.myReactions) ? post.myReactions : [];
    const isLiked = typeof post.isLikedByMe === 'boolean' ? post.isLikedByMe : typeof post.likedByMe === 'boolean' ? post.likedByMe : (my.includes('❤️') || my.includes('❤'));
    const likeCount = typeof post.likeCount === 'number' ? post.likeCount : Number(post.reactions?.['❤️'] || post.reactions?.['❤'] || 0);
    return { isLiked, likeCount };
  }

  function getPostRepostState(post) {
    const my = Array.isArray(post.myReactions) ? post.myReactions : [];
    const isReposted = typeof post.isRepostedByMe === 'boolean' ? post.isRepostedByMe : typeof post.repostedByMe === 'boolean' ? post.repostedByMe : my.includes('🔁');
    const repostCount = typeof post.repostCount === 'number' ? post.repostCount : Number(post.reactions?.['🔁'] || 0);
    return { isReposted, repostCount };
  }

  function syncPostLikeLocally(post, desiredLiked, likeCount, myReactions, reactions) {
    const apply = (t) => {
      if (!t || t.id !== post.id) return;
      t.isLikedByMe = desiredLiked; t.likedByMe = desiredLiked; t.likeCount = likeCount;
      if (myReactions) t.myReactions = myReactions;
      if (reactions) t.reactions = reactions;
    };
    apply(post);
    (appState.posts || []).forEach(apply);
    if (Array.isArray(appState.localProfile?.wallPosts)) appState.localProfile.wallPosts.forEach(apply);
    if (Array.isArray(appState.localProfile?.wallNotes)) appState.localProfile.wallNotes.forEach(apply);
    if (appState.peers && typeof appState.peers === 'object') {
      Object.values(appState.peers).forEach((peer) => {
        if (!peer) return;
        if (Array.isArray(peer.wallPosts)) peer.wallPosts.forEach(apply);
        if (Array.isArray(peer.wallNotes)) peer.wallNotes.forEach(apply);
      });
    }
    if (Array.isArray(appState.activeAuthorProfile?.wallPosts)) appState.activeAuthorProfile.wallPosts.forEach(apply);
    if (Array.isArray(appState.activeAuthorProfile?.wallNotes)) appState.activeAuthorProfile.wallNotes.forEach(apply);
    if (activeThreadData) {
      (activeThreadData.ancestors || []).forEach(apply);
      apply(activeThreadData.focal);
      (activeThreadData.replies || []).forEach((r) => apply(r.post));
    }
    for (const cached of threadCacheByPostId.values()) {
      (cached.ancestors || []).forEach(apply);
      apply(cached.focal);
      (cached.replies || []).forEach((r) => apply(r.post));
    }
  }

  function syncPostRepostLocally(post, desiredReposted, repostCount) {
    const canonicalId = (post?.isPureRepost && post.repostOfId) ? post.repostOfId : post?.id;
    const matchesTarget = (t) => Boolean(t && (t.id === post.id || t.id === canonicalId || (t.isPureRepost && t.repostOfId === canonicalId)));
    const apply = (t) => {
      if (!matchesTarget(t)) return;
      t.isRepostedByMe = desiredReposted;
      t.repostedByMe = desiredReposted;
      t.repostCount = repostCount;
    };
    apply(post);
    (appState.posts || []).forEach(apply);
    if (Array.isArray(appState.localProfile?.wallPosts)) appState.localProfile.wallPosts.forEach(apply);
    if (Array.isArray(appState.localProfile?.wallNotes)) appState.localProfile.wallNotes.forEach(apply);
    if (appState.peers && typeof appState.peers === 'object') {
      Object.values(appState.peers).forEach((peer) => {
        if (!peer) return;
        if (Array.isArray(peer.wallPosts)) peer.wallPosts.forEach(apply);
        if (Array.isArray(peer.wallNotes)) peer.wallNotes.forEach(apply);
      });
    }
    if (Array.isArray(appState.activeAuthorProfile?.wallPosts)) appState.activeAuthorProfile.wallPosts.forEach(apply);
    if (Array.isArray(appState.activeAuthorProfile?.wallNotes)) appState.activeAuthorProfile.wallNotes.forEach(apply);
    if (activeThreadData) {
      (activeThreadData.ancestors || []).forEach(apply);
      apply(activeThreadData.focal);
      (activeThreadData.replies || []).forEach((r) => apply(r.post));
    }
    for (const cached of threadCacheByPostId.values()) {
      (cached.ancestors || []).forEach(apply);
      apply(cached.focal);
      (cached.replies || []).forEach((r) => apply(r.post));
    }
  }

  async function togglePostRepost(post) {
    if (!post?.id) return;
    const myEpoch = sessionEpoch;
    const { isReposted, repostCount } = getPostRepostState(post);
    const canonicalId = (post.isPureRepost && post.repostOfId) ? post.repostOfId : post.id;
    const desiredReposted = !isReposted;
    const seq = nextOptimisticOverrideSeq();
    pendingRepostOverrides.set(canonicalId, { desiredReposted, seq, minRefreshGen: null });
    const nextCount = Math.max(0, repostCount + (desiredReposted ? 1 : -1));
    syncPostRepostLocally(post, desiredReposted, nextCount);
    renderFeed();
    renderProfileView();
    if (activeThreadPostId && byId('post-thread-dialog')?.open) renderThreadModal();
    const res = await invokeIpc(isReposted ? 'feed_unrepost' : 'feed_repost', { postId: canonicalId });
    if (sessionEpoch !== myEpoch) return;
    if (res?.ok === false) {
      if (clearOverrideIfSeqMatches(pendingRepostOverrides, canonicalId, seq)) {
        syncPostRepostLocally(post, isReposted, repostCount);
        renderFeed();
        renderProfileView();
        if (activeThreadPostId && byId('post-thread-dialog')?.open) renderThreadModal();
      }
      showToast(sanitizeUserError(res.error, 'Could not update repost.'));
      return;
    }
    markOverrideCommitted(pendingRepostOverrides, canonicalId, seq);
    showToast(desiredReposted ? 'Reposted' : 'Removed repost');
    await refreshState();
    if (sessionEpoch !== myEpoch) return;
    renderFeed();
    renderProfileView();
    if (activeThreadPostId && byId('post-thread-dialog')?.open) renderThreadModal();
  }

  async function togglePostLike(post, likeBtn) {
    if (likeBtn) triggerReactionBounce(likeBtn);
    const myEpoch = sessionEpoch;
    const { isLiked, likeCount } = getPostLikeState(post);
    const canonicalId = (post.isPureRepost && post.repostOfId) ? post.repostOfId : post.id;
    const desiredLiked = !isLiked;
    const seq = nextOptimisticOverrideSeq();
    pendingLikeOverrides.set(canonicalId, { desiredLiked, seq, minRefreshGen: null });
    const nextCount = Math.max(0, likeCount + (desiredLiked ? 1 : -1));
    const filtered = (Array.isArray(post.myReactions) ? post.myReactions : []).filter((e) => e !== '❤️' && e !== '❤');
    if (desiredLiked) filtered.push('❤️');
    syncPostLikeLocally(post, desiredLiked, nextCount, filtered, null);
    renderFeed(); renderProfileView();
    if (activeThreadPostId && byId('post-thread-dialog')?.open) renderThreadModal();
    const res = await invokeIpc('feed_react', { postId: canonicalId, emoji: '❤️', added: desiredLiked });
    if (sessionEpoch !== myEpoch) return;
    if (res?.ok === false) {
      if (clearOverrideIfSeqMatches(pendingLikeOverrides, canonicalId, seq)) {
        syncPostLikeLocally(post, isLiked, likeCount, Array.isArray(post.myReactions) ? post.myReactions : [], null);
      }
    } else {
      markOverrideCommitted(pendingLikeOverrides, canonicalId, seq);
      if (pendingLikeOverrides.get(canonicalId)?.seq === seq || !pendingLikeOverrides.has(canonicalId)) {
        syncPostLikeLocally(post, typeof res?.added === 'boolean' ? res.added : desiredLiked, typeof res?.likeCount === 'number' ? res.likeCount : nextCount, Array.isArray(res?.myReactions) ? res.myReactions : filtered, res?.reactions || null);
      }
      await refreshState();
      if (sessionEpoch !== myEpoch) return;
    }
    renderFeed(); renderProfileView();
    if (activeThreadPostId && byId('post-thread-dialog')?.open) renderThreadModal();
  }

  function buildQuotedPostCard(quoted) {
    const isDeleted = quoted.isDeleted === true;
    const quotedName = quoted.displayName || formatHandle(quoted.handle);
    const qRoot = quoted.originRootId || quoted.rootId || '';
    const qTag = cleanShortTag(quoted.shortTag || quoted.authorShortTag);
    const onAuthorProfile = (e) => {
      e.stopPropagation();
      openProfileByIdentity({
        peerId: quoted.peerId || '',
        rootId: qRoot,
        handle: quoted.handle || '',
        shortTag: qTag,
        displayName: quotedName,
        avatarDataUrl: quoted.avatarDataUrl || null,
        avatarColorHex: quoted.avatarColorHex || null,
      });
    };
    const bodyEl = isDeleted
      ? el('p', { className: 'quoted-post-body is-deleted', text: quoted.parentPostId ? 'Reply deleted' : 'Post deleted' })
      : (quoted.body?.trim() ? appendRichBodySpans(el('p', { className: 'quoted-post-body' }), quoted.bodySpans, quoted.body) : null);
    const openQuoted = (e) => { e.stopPropagation(); void openPostThreadById(quoted.id, quoted); };
    return el('div', {
      className: 'quoted-post-card',
      tabIndex: 0,
      attrs: { role: 'button' },
      on: {
        click: openQuoted,
        keydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openQuoted(e); } },
      },
    }, [
      el('div', { className: 'quoted-post-head' }, [
        btnEl('inline-avatar-btn', '', onAuthorProfile, { attrs: { 'aria-label': `View ${quotedName}'s profile` } },
          buildAvatarNode({ name: quotedName, handle: quoted.handle, avatarDataUrl: quoted.avatarDataUrl, avatarColorHex: quoted.avatarColorHex, peerId: quoted.peerId, sizeClass: 'avatar-sm quoted-avatar-xs' })
        ),
        btnEl('quoted-post-author inline-profile-btn', quotedName, onAuthorProfile),
        btnEl('quoted-post-meta inline-profile-btn', '', onAuthorProfile, {}, buildHandleSpan(quoted.handle, qTag)),
        quoted.timestamp || (!isDeleted && quoted.isEdited === true)
          ? el('span', { className: 'quoted-post-meta', text: `· ${quoted.timestamp || ''}${!isDeleted && quoted.isEdited === true ? ' · Edited' : ''}` })
          : null,
      ]),
      bodyEl,
      !isDeleted ? buildMediaElement(quoted.mediaDataUrl, quoted.mediaUri, quoted) : null,
    ]);
  }

  function buildPostActionBar(node, replyCount, { showCounts = true, iconSize = 17, inThread = false } = {}) {
    const { isLiked, likeCount } = getPostLikeState(node);
    const { isReposted, repostCount } = getPostRepostState(node);
    const makeBtn = (cls, label, paths, count, active, filled, onClick) => {
      const kids = [svgEl(paths, iconSize, filled)];
      if (showCounts && cls !== 'share-btn') kids.push(el('span', { className: 'engage-count', text: count > 0 ? String(count) : '' }));
      const attrs = { 'aria-label': label };
      if (active !== null) attrs['aria-pressed'] = active ? 'true' : 'false';
      return btnEl(active ? `engage-btn ${cls} is-active` : `engage-btn ${cls}`, '', onClick, { attrs }, kids);
    };
    return el('div', { className: 'post-actions' }, [
      makeBtn('reply-btn', 'Reply', ICONS.reply, replyCount, null, false, (e) => {
        e.stopPropagation();
        if (!inThread) { void openPostThread(node); return; }
        activeThreadReplyTargetId = node.id === activeThreadPostId ? null : node.id;
        updateThreadReplyTargetUi(activeThreadData?.focal || node);
        byId('thread-reply-input')?.focus();
      }),
      makeBtn('repost-btn', 'Repost', ICONS.repost, repostCount, isReposted, false, (e) => {
        e.stopPropagation(); triggerReactionBounce(e.currentTarget); openRepostMenu(node);
      }),
      makeBtn('like-btn', isLiked ? 'Unlike' : 'Like', ICONS.like, likeCount, isLiked, isLiked, (e) => {
        e.stopPropagation(); void togglePostLike(node, e.currentTarget);
      }),
      makeBtn('share-btn', 'Share post', ICONS.share, 0, null, false, (e) => {
        e.stopPropagation(); openShareSheet(node);
      }),
    ]);
  }

  function openAuthorOrPeerProfile(post) {
    if (!post || post.isPseudonymous) return;
    const rid = post.originRootId || post.rootId || post.authorRootId || '';
    openProfileByIdentity({
      peerId: isSelfPost(post) ? (appState.localPeerId || 'local') : (post.peerId || ''),
      rootId: rid,
      handle: post.handle || '',
      shortTag: cleanShortTag(post.shortTag || post.authorShortTag),
      displayName: post.authorName || post.displayName || '',
      avatarDataUrl: post.avatarDataUrl || null,
      avatarColorHex: post.avatarColorHex || null,
    });
  }

  async function blockAndPurgeLocalActor(post) {
    if (!post?.id && !post?.pseudonymPrincipalId) return;
    const actionKey = `local-block:${post.pseudonymPrincipalId || post.id}`;
    await runExclusiveAction(actionKey, null, async (myEpoch) => {
      const res = await invokeIpc('local_actor_block_purge', {
        postId: post.id || undefined,
        principalId: post.pseudonymPrincipalId || undefined,
      });
      if (sessionEpoch !== myEpoch) return;
      if (res?.ok === false) {
        showToast(sanitizeUserError(res.error, 'Could not block neighbor.'));
        return;
      }
      if (byId('post-thread-dialog')?.open && activeThreadPostId === post.id) {
        if (currentNavRoute()?.type === 'postThread') popNavRoute();
        else byId('post-thread-dialog')?.close();
      }
      await refreshState();
      if (sessionEpoch === myEpoch) showToast('Blocked and removed posts from this neighbor');
    });
  }

  function buildPostScopeBadges(post) {
    const badges = [];
    if (post?.groupTitle) badges.push(el('span', { className: 'post-scope-badge is-group', text: post.groupTitle }));
    if (post?.isLocal) badges.push(el('span', { className: 'post-scope-badge is-local', text: 'Local' }));
    return badges.length > 0 ? el('div', { className: 'post-scope-badges' }, badges) : null;
  }

  function buildPostMoreMenuItems(post, displayName, self) {
    const rid = post.originRootId || post.rootId || post.authorRootId || '';
    const items = [];
    if (post.canEdit === true) {
      items.push({ label: post.parentPostId ? 'Edit reply' : 'Edit', onSelect: () => openContentEditDialog({ kind: 'feed', post }) });
    }
    if (post.canDelete === true) {
      items.push({ label: post.parentPostId ? 'Delete reply' : 'Delete', danger: true, onSelect: () => openContentDeleteDialog({ kind: 'feed', post }) });
    }
    if (post.canAuthorContextNote === true && post.isDeleted !== true) {
      if (items.length > 0) items.push({ divider: true });
      items.push({ label: 'Add context note', onSelect: () => openContextNoteDialog(post) });
    }
    if (!post.isPseudonymous) {
      if (items.length > 0) items.push({ divider: true });
      items.push({ label: 'View profile', onSelect: () => openAuthorOrPeerProfile(post) });
    }
    if (!self) {
      const groupObj = post.groupId ? (appState.groups || []).find((g) => g?.id === post.groupId) : null;
      const channelId = groupObj?.channelId || post.channelId || '';
      if (post.isPseudonymous) {
        if (items.length > 0) items.push({ divider: true });
        if (post.isLocal) {
          items.push({ label: 'Block & hide', danger: true, onSelect: () => void blockAndPurgeLocalActor(post) });
        }
        items.push({
          label: 'Report…',
          danger: true,
          onSelect: () => openReportDialog({
            targetKind: 'post',
            entityId: post.id,
            actorRootId: rid || post.pseudonymPrincipalId || '',
            channelId,
            targetLabel: displayName,
            post,
          }),
        });
      } else {
        const ladderItems = buildAccountFiveRungMenuItems({
          subject: post,
          rootId: rid,
          peerId: post.peerId || '',
          handle: post.handle || '',
          displayName,
          avatarDataUrl: post.avatarDataUrl || null,
          fallbackFollowing: post.isFollowingAuthor,
          channelId,
          reportTargetKind: 'post',
          reportEntityId: post.id,
          post,
          localFallbackPost: post.isLocal ? post : null,
        });
        if (post.isLocal) {
          const hasLocalBlockHide = ladderItems.some((it) => it && it.label === 'Block & hide');
          if (!hasLocalBlockHide) {
            const blockIdx = ladderItems.findIndex((it) => it && it.label === 'Block');
            const localItem = { label: 'Block & hide', danger: true, onSelect: () => void blockAndPurgeLocalActor(post) };
            if (blockIdx >= 0) ladderItems[blockIdx] = localItem;
            else ladderItems.push(localItem);
          }
        }
        if (ladderItems.length > 0) {
          if (items.length > 0) items.push({ divider: true });
          items.push(...ladderItems);
        }
      }
    }
    return items;
  }

  function buildPostArticle(post) {
    const peer = (!post.isPseudonymous && post.peerId && appState.peers?.[post.peerId]) || null;
    const isPseudo = Boolean(post.isPseudonymous);
    const displayName = post.authorName || post.displayName || peer?.displayName || (post.handle ? formatHandle(post.handle) : 'Nearby neighbor');
    const self = isSelfPost(post);
    const isOnline = !self && !isPseudo && Boolean(post.isAuthorOnline ?? peer?.isLiveOnline ?? peer?.isOnline);
    const isDeleted = post.isDeleted === true;
    const isReply = Boolean(post.parentPostId);
    const postRoot = post.originRootId || post.rootId || post.authorRootId || peer?.rootId || '';
    const postTag = cleanShortTag(post.shortTag || post.authorShortTag || peer?.shortTag);
    const onAuthorClick = (e) => { e.stopPropagation(); if (!isPseudo) openAuthorOrPeerProfile(post); };
    const onWallOwnerClick = (e) => {
      e.stopPropagation();
      openProfileByIdentity({
        peerId: post.targetWallPeerId || '',
        handle: post.targetWallHandle || '',
        displayName: post.targetWallDisplayName || '',
      });
    };

    const headerActions = [];
    if (!isDeleted) {
      if (!self && !peer && !isPseudo && !post.isLocal) {
        const following = Boolean(post.isFollowingAuthor);
        const followKey = `friend-rel:${postRoot || post.peerId || normalizeHandleForLookup(post.handle || '')}`;
        headerActions.push(btnEl('btn-outline-sm', following ? 'Following' : 'Follow', async (e) => {
          e.stopPropagation();
          await runExclusiveAction(followKey, e.currentTarget, async (myEpoch) => {
            const res = await invokeIpc(following ? 'author_unfollow' : 'author_follow', {
              rootId: postRoot, peerId: post.peerId || '', handle: post.handle, displayName, avatarDataUrl: post.avatarDataUrl || null,
            });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok !== false) {
              await refreshState();
              if (sessionEpoch === myEpoch) showToast(following ? `Unfollowed ${displayName}` : `Following ${displayName}`);
            }
          });
        }, {
          disabled: isActionInFlight(followKey),
          attrs: { 'aria-pressed': following ? 'true' : 'false' },
        }));
      }
      const menuItems = buildPostMoreMenuItems(post, displayName, self);
      if (menuItems.length > 0) {
        headerActions.push(btnEl('icon-btn', '⋯', (e) => {
          e.stopPropagation();
          openFloatingActionMenu(e.currentTarget, menuItems);
        }, { attrs: { 'aria-label': 'More options', 'aria-haspopup': 'menu', 'aria-expanded': 'false' } }));
      }
    }

    const authorLine = el('div', { className: 'post-author-line' }, [
      isPseudo
        ? el('span', { className: 'post-display-name', text: displayName })
        : btnEl('post-display-name', displayName, onAuthorClick),
      post.targetWallDisplayName ? el('span', { className: 'post-wall-arrow', text: '▸' }) : null,
      post.targetWallDisplayName ? btnEl('post-display-name', post.targetWallDisplayName, onWallOwnerClick) : null,
      !isPseudo && post.handle ? btnEl('post-handle post-handle-btn', '', onAuthorClick, {}, buildHandleSpan(post.handle, postTag)) : null,
      isPseudo && postTag ? el('span', { className: 'post-handle handle-tag', text: `#${postTag}` }) : null,
      el('span', { className: 'post-dot', text: '·' }),
      el('span', { className: 'post-time', text: `${post.timestamp || ''}${!isDeleted && post.isEdited === true ? ' · Edited' : ''}` }),
      buildPostScopeBadges(post),
    ]);

    const bodyNode = isDeleted
      ? el('p', { className: 'post-body is-deleted', text: isReply ? 'Reply deleted' : 'Post deleted' })
      : (post.body?.trim() ? appendRichBodySpans(el('p', { className: 'post-body' }), post.bodySpans, post.body) : null);

    const content = el('div', { className: 'post-content' }, [
      el('div', { className: 'post-header' }, [authorLine, el('div', { className: 'post-header-actions' }, headerActions)]),
      bodyNode,
      !isDeleted ? buildMediaElement(post.mediaDataUrl, post.mediaUri, post) : null,
      !isDeleted && !post.isPureRepost && post.quotedPost ? buildQuotedPostCard(post.quotedPost) : null,
      !isDeleted ? buildContextNotesBlock(post) : null,
      !isDeleted ? buildPostActionBar(post, Number(post.replyCount || 0), { showCounts: true, iconSize: 17, inThread: false }) : null,
    ]);

    const avatarNode = buildAvatarNode({ name: displayName, handle: post.handle, avatarDataUrl: post.avatarDataUrl || peer?.avatarDataUrl, avatarColorHex: post.avatarColorHex || peer?.avatarColorHex, initials: post.initials || peer?.initials, sizeClass: 'avatar-post', isOnline });
    const avatarBtn = isPseudo
      ? el('div', { className: 'post-avatar-btn' }, avatarNode)
      : btnEl('post-avatar-btn', '', onAuthorClick, { attrs: { 'aria-label': `View ${displayName}'s profile` } }, avatarNode);

    const repostBanner = !isDeleted && post.isPureRepost && (post.repostedByDisplayName || post.repostedByHandle)
      ? el('div', { className: 'post-repost-banner' }, [
        document.createTextNode('🔁 '),
        btnEl('inline-profile-link', post.repostedByDisplayName || formatHandle(post.repostedByHandle), (e) => {
          e.stopPropagation();
          openProfileByIdentity({
            peerId: post.repostedByPeerId || '',
            handle: post.repostedByHandle || '',
            displayName: post.repostedByDisplayName || '',
          });
        }),
        document.createTextNode(' reposted'),
      ])
      : null;

    return el('article', { className: 'post-row is-clickable', on: { click: () => void openPostThread(post) } }, [
      repostBanner,
      post.foafBanner ? el('div', { className: 'post-context-row' }, [svgEl(ICONS.people, 14), el('span', { text: post.foafBanner })]) : null,
      el('div', { className: 'post-grid' }, [avatarBtn, content]),
    ]);
  }

  // 11. Thread Drawer / Modal (`feed_thread`)
  function findNodeInThread(id) {
    if (!activeThreadData || !id) return null;
    if (activeThreadData.focal?.id === id) return activeThreadData.focal;
    return (activeThreadData.ancestors || []).find((a) => a.id === id) || (activeThreadData.replies || []).find((r) => r.post?.id === id)?.post || null;
  }

  function updateThreadReplyTargetUi(focalPost) {
    const pill = byId('thread-reply-target-pill'), labelEl = byId('thread-reply-target-label'), replyInput = byId('thread-reply-input');
    const targetNode = (activeThreadReplyTargetId && findNodeInThread(activeThreadReplyTargetId)) || focalPost;
    const isSub = Boolean(targetNode && focalPost && targetNode.id !== focalPost.id);
    const targetName = targetNode ? (targetNode.displayName || targetNode.authorName || formatHandle(targetNode.handle)) : '';
    if (pill) pill.hidden = !isSub;
    if (labelEl && isSub) labelEl.textContent = `Replying to ${targetName}`;
    if (replyInput && targetNode) {
      replyInput.placeholder = `Reply to ${targetName}...`;
    }
  }

  function buildThreadNodeRow(node, { depth = 0, isAncestor = false } = {}) {
    const peer = (!node.isPseudonymous && node.peerId && appState.peers?.[node.peerId]) || null;
    const isPseudo = Boolean(node.isPseudonymous);
    const displayName = node.authorName || node.displayName || peer?.displayName || (node.handle ? formatHandle(node.handle) : 'Nearby neighbor');
    const self = isSelfPost(node);
    const isOnline = !self && !isPseudo && Boolean(node.isAuthorOnline ?? peer?.isLiveOnline ?? peer?.isOnline);
    const isDeleted = node.isDeleted === true;
    const isReply = !isAncestor || Boolean(node.parentPostId);
    const nodeRoot = node.originRootId || node.rootId || node.authorRootId || peer?.rootId || '';
    const nodeTag = cleanShortTag(node.shortTag || node.authorShortTag || peer?.shortTag);
    const onOpenProfile = (e) => { e.stopPropagation(); if (!isPseudo) openAuthorOrPeerProfile(node); };
    const onWallOwnerClick = (e) => {
      e.stopPropagation();
      openProfileByIdentity({
        peerId: node.targetWallPeerId || '',
        handle: node.targetWallHandle || '',
        displayName: node.targetWallDisplayName || '',
      });
    };
    const avatarNode = buildAvatarNode({
      name: displayName, handle: node.handle, avatarDataUrl: node.avatarDataUrl || peer?.avatarDataUrl, avatarColorHex: node.avatarColorHex || peer?.avatarColorHex, initials: node.initials || peer?.initials, sizeClass: isAncestor ? 'avatar-md' : 'avatar-sm', isOnline,
    });
    const avatarBtn = isPseudo
      ? el('div', { className: 'post-avatar-btn' }, avatarNode)
      : btnEl('post-avatar-btn', '', onOpenProfile, { attrs: { 'aria-label': `View ${displayName}'s profile` } }, avatarNode);
    const bodyEl = isDeleted
      ? el('p', { className: 'post-body is-deleted', text: isReply ? 'Reply deleted' : 'Post deleted' })
      : (node.body?.trim() ? appendRichBodySpans(el('p', { className: 'post-body is-clickable' }), node.bodySpans, node.body) : null);
    const nodeMenuItems = !isDeleted ? buildPostMoreMenuItems(node, displayName, self) : [];
    const nodeMoreBtn = !isDeleted && nodeMenuItems.length > 0
      ? btnEl('icon-btn', '⋯', (e) => {
        e.stopPropagation();
        openFloatingActionMenu(e.currentTarget, nodeMenuItems);
      }, { attrs: { 'aria-label': 'More options', 'aria-haspopup': 'menu', 'aria-expanded': 'false' } })
      : null;
    const col = el('div', { className: 'post-content' }, [
      el('div', { className: 'post-header' }, [
        el('div', { className: 'post-author-line' }, [
          isPseudo
            ? el('span', { className: 'post-display-name', text: displayName })
            : btnEl('post-display-name', displayName, onOpenProfile),
          node.targetWallDisplayName ? el('span', { className: 'post-wall-arrow', text: '▸' }) : null,
          node.targetWallDisplayName ? btnEl('post-display-name', node.targetWallDisplayName, onWallOwnerClick) : null,
          !isPseudo && node.handle ? btnEl('post-handle post-handle-btn', '', onOpenProfile, {}, buildHandleSpan(node.handle, nodeTag)) : null,
          isPseudo && nodeTag ? el('span', { className: 'post-handle handle-tag', text: `#${nodeTag}` }) : null,
          el('span', { className: 'post-dot', text: '·' }),
          el('span', { className: 'post-time', text: `${node.timestamp || ''}${!isDeleted && node.isEdited === true ? ' · Edited' : ''}` }),
          buildPostScopeBadges(node),
        ]),
        nodeMoreBtn ? el('div', { className: 'post-header-actions' }, nodeMoreBtn) : null,
      ]),
      bodyEl,
      !isDeleted ? buildMediaElement(node.mediaDataUrl, node.mediaUri, node) : null,
      !isDeleted && !node.isPureRepost && node.quotedPost ? buildQuotedPostCard(node.quotedPost) : null,
      !isDeleted ? buildContextNotesBlock(node) : null,
      !isDeleted ? buildPostActionBar(node, Number(node.replyCount || 0), { showCounts: true, iconSize: 15, inThread: true }) : null,
    ]);
    if (isAncestor) {
      return el('div', { className: 'thread-ancestor-node', on: { click: () => void openPostThread(node) } }, [
        el('div', { className: 'thread-ancestor-rail' }, [avatarBtn, el('div', { className: 'thread-ancestor-line' })]),
        col,
      ]);
    }
    const indent = Math.min(Math.max(0, depth), 4);
    const guides = indent > 0 ? el('div', { className: 'thread-tree-guides' }, Array.from({ length: indent }, () => el('div', { className: 'thread-guide-col' }))) : null;
    return el('div', { className: 'thread-tree-node', on: { click: () => void openPostThread(node) } }, [guides, avatarBtn, col]);
  }

  function renderThreadModal() {
    const bodyEl = byId('thread-focal-body'), titleEl = byId('thread-dialog-title');
    if (!bodyEl) return;
    if (!activeThreadData?.focal) {
      if (titleEl) titleEl.textContent = 'Post';
      bodyEl.replaceChildren();
      const unavailable = activeThreadPostId && failedThreadPostIds.has(activeThreadPostId);
      bodyEl.appendChild(el('div', {
        className: 'feed-empty-state',
        text: unavailable ? 'Post unavailable.' : 'Loading post...',
      }));
      return;
    }
    const { ancestors, focal, replies } = activeThreadData;
    if (titleEl) titleEl.textContent = ancestors.length > 0 ? 'Thread' : 'Post';
    bodyEl.replaceChildren();
    ancestors.forEach((anc) => bodyEl.appendChild(buildThreadNodeRow(anc, { isAncestor: true })));

    const peer = (!focal.isPseudonymous && focal.peerId && appState.peers?.[focal.peerId]) || null;
    const isFocalPseudo = Boolean(focal.isPseudonymous);
    const displayName = focal.authorName || focal.displayName || peer?.displayName || (focal.handle ? formatHandle(focal.handle) : 'Nearby neighbor');
    const focalSelf = isSelfPost(focal);
    const isOnline = !focalSelf && !isFocalPseudo && Boolean(focal.isAuthorOnline ?? peer?.isLiveOnline ?? peer?.isOnline);
    const isFocalDeleted = focal.isDeleted === true;
    const isFocalReply = Boolean(focal.parentPostId);
    const focalRoot = focal.originRootId || focal.rootId || focal.authorRootId || peer?.rootId || '';
    const focalTag = cleanShortTag(focal.shortTag || focal.authorShortTag || peer?.shortTag);
    const { likeCount } = getPostLikeState(focal);
    const { repostCount } = getPostRepostState(focal);
    const replyCount = Math.max(Number(focal.replyCount || 0), replies.length);
    const onFocalAuthorClick = (e) => { e.stopPropagation(); if (!isFocalPseudo) openAuthorOrPeerProfile(focal); };
    const onFocalWallClick = (e) => {
      e.stopPropagation();
      openProfileByIdentity({
        peerId: focal.targetWallPeerId || '',
        handle: focal.targetWallHandle || '',
        displayName: focal.targetWallDisplayName || '',
      });
    };

    const focalRepostBanner = !isFocalDeleted && focal.isPureRepost && (focal.repostedByDisplayName || focal.repostedByHandle)
      ? el('div', { className: 'post-repost-banner' }, [
        document.createTextNode('🔁 '),
        btnEl('inline-profile-link', focal.repostedByDisplayName || formatHandle(focal.repostedByHandle), (e) => {
          e.stopPropagation();
          openProfileByIdentity({
            peerId: focal.repostedByPeerId || '',
            handle: focal.repostedByHandle || '',
            displayName: focal.repostedByDisplayName || '',
          });
        }),
        document.createTextNode(' reposted'),
      ])
      : null;

    const focalBodyEl = isFocalDeleted
      ? el('p', { className: 'post-body is-deleted', text: isFocalReply ? 'Reply deleted' : 'Post deleted' })
      : (focal.body?.trim() ? appendRichBodySpans(el('p', { className: 'post-body' }), focal.bodySpans, focal.body) : null);

    const focalAvatarNode = buildAvatarNode({ name: displayName, handle: focal.handle, avatarDataUrl: focal.avatarDataUrl || peer?.avatarDataUrl, avatarColorHex: focal.avatarColorHex || peer?.avatarColorHex, initials: focal.initials || peer?.initials, sizeClass: 'avatar-md', isOnline });
    const focalMenuItems = !isFocalDeleted ? buildPostMoreMenuItems(focal, displayName, focalSelf) : [];
    bodyEl.appendChild(el('div', { className: 'thread-focal-post' }, [
      focalRepostBanner,
      el('div', { className: 'post-author-line thread-focal-header' }, [
        isFocalPseudo
          ? el('div', { className: 'post-avatar-btn' }, focalAvatarNode)
          : btnEl('post-avatar-btn', '', onFocalAuthorClick, { attrs: { 'aria-label': `View ${displayName}'s profile` } }, focalAvatarNode),
        el('div', { className: 'thread-focal-identity' }, [
          el('div', { className: 'post-author-line' }, [
            isFocalPseudo
              ? el('span', { className: 'post-display-name', text: displayName })
              : btnEl('post-display-name', displayName, onFocalAuthorClick),
            focal.targetWallDisplayName ? el('span', { className: 'post-wall-arrow', text: '▸' }) : null,
            focal.targetWallDisplayName ? btnEl('post-display-name', focal.targetWallDisplayName, onFocalWallClick) : null,
            buildPostScopeBadges(focal),
          ]),
          el('div', { className: 'post-author-line' }, [
            !isFocalPseudo && focal.handle ? btnEl('post-handle post-handle-btn', '', onFocalAuthorClick, {}, buildHandleSpan(focal.handle, focalTag)) : null,
            isFocalPseudo && focalTag ? el('span', { className: 'post-handle handle-tag', text: `#${focalTag}` }) : null,
            el('span', { className: 'post-dot', text: '·' }),
            el('span', { className: 'post-time', text: `${focal.timestamp || ''}${!isFocalDeleted && focal.isEdited === true ? ' · Edited' : ''}` }),
          ]),
        ]),
        !isFocalDeleted && focalMenuItems.length > 0
          ? btnEl('icon-btn', '⋯', (e) => {
            e.stopPropagation();
            openFloatingActionMenu(e.currentTarget, focalMenuItems);
          }, { attrs: { 'aria-label': 'More options', 'aria-haspopup': 'menu', 'aria-expanded': 'false' } })
          : null,
      ]),
      focalBodyEl,
      !isFocalDeleted ? buildMediaElement(focal.mediaDataUrl, focal.mediaUri, focal) : null,
      !isFocalDeleted && !focal.isPureRepost && focal.quotedPost ? buildQuotedPostCard(focal.quotedPost) : null,
      !isFocalDeleted ? buildContextNotesBlock(focal) : null,
      !isFocalDeleted && (replyCount > 0 || repostCount > 0 || likeCount > 0)
        ? el('div', { className: 'thread-counts-line', text: `${replyCount} ${replyCount === 1 ? 'Reply' : 'Replies'} · ${repostCount} ${repostCount === 1 ? 'Repost' : 'Reposts'} · ${likeCount} ${likeCount === 1 ? 'Like' : 'Likes'}` })
        : null,
      !isFocalDeleted ? buildPostActionBar(focal, replyCount, { showCounts: true, iconSize: 18, inThread: true }) : null,
    ]));

    if (replies.length === 0) bodyEl.appendChild(el('div', { className: 'feed-empty-state', text: 'No replies yet. Start the conversation below.' }));
    else replies.forEach((entry) => bodyEl.appendChild(buildThreadNodeRow(entry.post || entry, { depth: Number(entry.depth || 0) })));
    updateThreadReplyTargetUi(focal);
  }

  async function openPostThread(post) {
    if (!post?.id) return;
    closeOpenModalsForNavigation();
    failedThreadPostIds.delete(post.id);
    if (!threadCacheByPostId.has(post.id)) {
      threadCacheByPostId.set(post.id, { ancestors: [], focal: applyPostOverrides(post), replies: [] });
    }
    pushNavRoute({ type: 'postThread', postId: post.id });
    await refreshThreadData();
  }

  function findWallNoteAsPost(postId) {
    if (!postId) return null;
    const localList = Array.isArray(appState.localProfile?.wallPosts)
      ? appState.localProfile.wallPosts
      : (Array.isArray(appState.localProfile?.wallNotes) ? appState.localProfile.wallNotes : []);
    const localHit = localList.find((n) => n?.id === postId);
    if (localHit) return wallNoteToPost(localHit, localHit.targetPeerId || appState.localPeerId || 'local');
    if (appState.peers && typeof appState.peers === 'object') {
      for (const peer of Object.values(appState.peers)) {
        if (!peer) continue;
        const pList = Array.isArray(peer.wallPosts) ? peer.wallPosts : (Array.isArray(peer.wallNotes) ? peer.wallNotes : []);
        const hit = pList.find((n) => n?.id === postId);
        if (hit) return wallNoteToPost(hit, hit.targetPeerId || peer.id || peer.peerId || '');
      }
    }
    return null;
  }

  async function openPostThreadById(postId, fallback = null) {
    if (!postId) return;
    const existing = (appState.posts || []).find((p) => p.id === postId) || findWallNoteAsPost(postId) || fallback;
    if (existing) {
      await openPostThread(existing);
      return;
    }
    closeOpenModalsForNavigation();
    failedThreadPostIds.delete(postId);
    pushNavRoute({ type: 'postThread', postId });
    await refreshThreadData();
  }

  function openRepostMenu(post) {
    if (!post?.id) return;
    activeRepostTargetPost = post;
    bindModalOpenToken('repost-menu-dialog', 'repost_menu', post.id, post);
    const { isReposted } = getPostRepostState(post);
    const t = byId('repost-action-title'), s = byId('repost-action-sub');
    if (t) t.textContent = isReposted ? 'Undo Repost' : 'Repost';
    if (s) s.textContent = isReposted ? "Remove your repost from your friends' feeds" : 'Share immediately with your friends';
    byId('repost-menu-dialog')?.showModal();
  }

  function openQuoteComposer(post) {
    if (!post?.id) return;
    activeQuoteTargetPost = post;
    bindModalOpenToken('quote-composer-dialog', 'quote_post', post.id, post);
    const input = byId('quote-composer-input'), preview = byId('quote-preview-container');
    if (input) input.value = '';
    if (preview) preview.replaceChildren(buildQuotedPostCard(post));
    byId('quote-composer-dialog')?.showModal();
    input?.focus();
  }

  function openContentEditDialog(target) {
    const dialog = byId('content-edit-dialog');
    const form = byId('content-edit-form');
    const titleEl = byId('content-edit-title');
    const labelEl = byId('content-edit-label');
    const textarea = byId('content-edit-textarea');
    const errEl = byId('content-edit-error');
    if (!dialog || !form || !textarea || !target) return;
    const isWall = target.kind === 'wall';
    const item = isWall ? target.note : target.post;
    if (!item?.id) return;
    activeContentEditTarget = target;
    bindModalOpenToken('content-edit-dialog', target.kind, item.id, target);
    if (errEl) errEl.hidden = true;
    textarea.removeAttribute('aria-invalid');
    textarea.maxLength = isWall ? 280 : 2000;
    if (titleEl) titleEl.textContent = isWall ? 'Edit Wall Note' : (item.parentPostId ? 'Edit Reply' : 'Edit Post');
    if (labelEl) labelEl.textContent = isWall ? 'Wall Note' : (item.parentPostId ? 'Reply' : 'Post');
    textarea.value = isWall ? (item.body || item.text || '') : (item.body || '');
    dialog.showModal();
    textarea.focus();
  }

  function syncDeadlineModeControls(prefix) {
    const mode = byId(`${prefix}-deadline-mode`)?.value || 'none';
    const relWrap = byId(`${prefix}-deadline-relative-wrap`);
    const absWrap = byId(`${prefix}-deadline-absolute-wrap`);
    if (relWrap) relWrap.hidden = mode !== 'relative';
    if (absWrap) absWrap.hidden = mode !== 'absolute';
    const absInput = byId(`${prefix}-deadline-absolute-input`);
    const startsInput = byId(prefix === 'event-edit' ? 'event-edit-starts-input' : 'gathering-starts-input');
    if (absInput) {
      if (prefix === 'gathering') {
        absInput.min = currentDatetimeLocalValue();
      }
      if (startsInput?.value) absInput.max = startsInput.value;
      else absInput.removeAttribute('max');
    }
  }

  function populateDeadlineFields(prefix, ev) {
    const modeSel = byId(`${prefix}-deadline-mode`);
    const valInput = byId(`${prefix}-deadline-rel-value`);
    const unitSel = byId(`${prefix}-deadline-rel-unit`);
    const absInput = byId(`${prefix}-deadline-absolute-input`);
    const rawModeVal = ev?.rsvpDeadlineMode;
    const rawModeStr = String(rawModeVal ?? ev?.rsvpDeadlineModeCode ?? 'none').trim().toLowerCase();
    const mode = (rawModeVal === 1 || rawModeStr === 'relative' || rawModeStr === '1')
      ? 'relative'
      : ((rawModeVal === 2 || rawModeStr === 'absolute' || rawModeStr === '2') ? 'absolute' : 'none');
    if (modeSel) modeSel.value = mode;
    if (mode === 'relative') {
      const offsetS = Math.max(60, Number(ev?.rsvpDeadlineOffsetS || 86400));
      if (offsetS % 86400 === 0) {
        if (valInput) valInput.value = String(offsetS / 86400);
        if (unitSel) unitSel.value = 'days';
      } else if (offsetS % 3600 === 0) {
        if (valInput) valInput.value = String(offsetS / 3600);
        if (unitSel) unitSel.value = 'hours';
      } else {
        if (valInput) valInput.value = String(Math.max(1, Math.round(offsetS / 60)));
        if (unitSel) unitSel.value = 'minutes';
      }
    } else {
      if (valInput) valInput.value = '24';
      if (unitSel) unitSel.value = 'hours';
    }
    if (absInput) {
      const dlUnixS = Number(ev?.rsvpDeadlineUnixS || (ev?.rsvpDeadlineMs ? Number(ev.rsvpDeadlineMs) / 1000 : 0) || 0);
      absInput.value = dlUnixS > 0 ? unixSecondsToDatetimeLocalValue(dlUnixS) : '';
    }
    syncDeadlineModeControls(prefix);
  }

  function readDeadlineFields(prefix, startsUnixS, { requireFuture = true, startsChanged = true, deadlineChanged = true } = {}) {
    const mode = byId(`${prefix}-deadline-mode`)?.value || 'none';
    const nowUnixS = Math.floor(Date.now() / 1000);
    if (mode === 'none') {
      return { ok: true, rsvpDeadlineMode: 'none', rsvpDeadlineOffsetS: 0, rsvpDeadlineUnixS: 0 };
    }
    if (mode === 'relative') {
      const rawVal = Number(byId(`${prefix}-deadline-rel-value`)?.value || 0);
      const unit = byId(`${prefix}-deadline-rel-unit`)?.value || 'hours';
      if (!Number.isFinite(rawVal) || rawVal <= 0) {
        return { ok: false, error: 'Please enter a positive RSVP deadline offset.' };
      }
      const mult = unit === 'days' ? 86400 : (unit === 'minutes' ? 60 : 3600);
      const offsetS = Math.floor(rawVal * mult);
      if (startsUnixS > 0 && offsetS > startsUnixS) {
        return { ok: false, error: 'RSVP deadline offset cannot exceed event start time.' };
      }
      if (requireFuture && (startsChanged || deadlineChanged) && startsUnixS > 0 && (startsUnixS - offsetS) < nowUnixS) {
        return { ok: false, error: 'RSVP deadline must be in the future.' };
      }
      return { ok: true, rsvpDeadlineMode: 'relative', rsvpDeadlineOffsetS: offsetS, rsvpDeadlineUnixS: 0 };
    }
    if (mode === 'absolute') {
      const val = (byId(`${prefix}-deadline-absolute-input`)?.value || '').trim();
      const ms = val ? new Date(val).getTime() : NaN;
      if (!Number.isFinite(ms) || ms <= 0) {
        return { ok: false, error: 'Please choose a valid RSVP deadline date and time.' };
      }
      const deadlineUnixS = Math.floor(ms / 1000);
      if (startsUnixS > 0 && deadlineUnixS > startsUnixS && (startsChanged || deadlineChanged)) {
        return { ok: false, error: 'RSVP deadline must be on or before the event start time.' };
      }
      if (requireFuture && deadlineChanged && deadlineUnixS < nowUnixS) {
        return { ok: false, error: 'RSVP deadline must be in the future.' };
      }
      return { ok: true, rsvpDeadlineMode: 'absolute', rsvpDeadlineOffsetS: 0, rsvpDeadlineUnixS: deadlineUnixS };
    }
    return { ok: true, rsvpDeadlineMode: 'none', rsvpDeadlineOffsetS: 0, rsvpDeadlineUnixS: 0 };
  }

  function deleteTargetActionKey(target) {
    if (!target || typeof target !== 'object') return '';
    if (target.kind === 'conversation' && target.conversationId) return `delete:conversation:${target.conversationId}`;
    if (target.kind === 'chat' && target.message?.id) return `delete:chat:${target.message.id}`;
    if (target.kind === 'feed' && target.post?.id) return `delete:feed:${target.post.id}`;
    if (target.kind === 'wall' && target.note?.id) return `delete:wall:${target.note.id}`;
    if (target.kind === 'gathering') {
      const eid = target.event?.id || target.event?.resourceId || target.event?.eventId;
      return eid ? `delete:gathering:${eid}` : '';
    }
    return '';
  }

  function openEventEditDialog(ev) {
    const dialog = byId('event-edit-dialog');
    const form = byId('event-edit-form');
    const titleInput = byId('event-edit-title-input');
    const startsInput = byId('event-edit-starts-input');
    const locationInput = byId('event-edit-location-input');
    const descInput = byId('event-edit-desc-input');
    const absInput = byId('event-edit-deadline-absolute-input');
    const errEl = byId('event-edit-error');
    if (!dialog || !form || !ev) return;
    activeEventEditTarget = ev;
    bindModalOpenToken('event-edit-dialog', 'gathering_edit', ev.id || ev.resourceId || ev.eventId || '', ev);
    if (errEl) errEl.hidden = true;
    titleInput?.removeAttribute('aria-invalid');
    if (titleInput) titleInput.value = ev.title || '';
    const nowUnixS = Math.floor(Date.now() / 1000);
    const nowLocal = currentDatetimeLocalValue();
    if (startsInput) {
      startsInput.min = (Number(ev.startsUnixS) || 0) > nowUnixS ? nowLocal : '';
      startsInput.value = unixSecondsToDatetimeLocalValue(ev.startsUnixS);
    }
    if (locationInput) locationInput.value = ev.location || ev.revealedVenue || ev.venueRevealed || ev.secretVenue || '';
    if (descInput) descInput.value = ev.description || '';
    const checkinCb = byId('event-edit-checkin-checkbox');
    if (checkinCb) checkinCb.checked = Boolean(ev.checkinEnabled);
    populateDeadlineFields('event-edit', ev);
    if (absInput) {
      const origDlUnixS = Number(ev.rsvpDeadlineUnixS || (ev.rsvpDeadlineMs ? Number(ev.rsvpDeadlineMs) / 1000 : 0) || 0);
      absInput.min = (origDlUnixS <= 0 || origDlUnixS > nowUnixS) ? nowLocal : '';
      if (startsInput?.value) absInput.max = startsInput.value;
    }
    dialog.showModal();
    titleInput?.focus();
  }

  function openContentDeleteDialog(target) {
    const dialog = byId('content-delete-dialog');
    const titleEl = byId('content-delete-title');
    const msgEl = byId('content-delete-message');
    const errEl = byId('content-delete-error');
    const confirmBtn = byId('content-delete-confirm-btn');
    if (!dialog || !target) return;
    let title = 'Delete?';
    let message = '';
    let targetId = '';
    if (target.kind === 'conversation') {
      if (!target.conversationId) return;
      targetId = String(target.conversationId);
      title = 'Delete conversation?';
      message = 'Delete this conversation from this device?';
    } else if (target.kind === 'chat') {
      if (!target.message?.id || !Boolean(target.message.isFromMe) || target.message.canDelete !== true) return;
      targetId = String(target.message.id);
      title = 'Delete message?';
      message = 'This will remove the message for everyone in this chat.';
    } else if (target.kind === 'feed') {
      if (!target.post?.id) return;
      targetId = String(target.post.id);
      const isReply = typeof target.isReply === 'boolean' ? target.isReply : Boolean(target.post.parentPostId);
      title = isReply ? 'Delete reply?' : 'Delete post?';
      message = isReply ? 'This will remove your reply.' : 'This will remove your post.';
    } else if (target.kind === 'wall') {
      if (!target.note?.id) return;
      targetId = String(target.note.id);
      title = 'Delete note?';
      message = 'This will remove this note from the wall.';
    } else if (target.kind === 'gathering') {
      const eventId = target.event?.id || target.event?.resourceId || target.event?.eventId;
      if (!eventId) return;
      targetId = String(eventId);
      title = 'Delete event?';
      message = 'This will cancel and remove the event for all guests.';
    } else {
      return;
    }
    activeContentDeleteTarget = target;
    bindModalOpenToken('content-delete-dialog', target.kind, targetId, target);
    if (titleEl) titleEl.textContent = title;
    if (msgEl) msgEl.textContent = message;
    if (errEl) { errEl.textContent = ''; errEl.hidden = true; }
    if (confirmBtn) confirmBtn.disabled = isActionInFlight(deleteTargetActionKey(target));
    dialog.showModal();
    byId('content-delete-cancel-btn')?.focus();
  }

  function openShareSheet(post) {
    if (!post?.id) return;
    activeShareTargetPost = post;
    selectedShareConvIds = new Set();
    bindModalOpenToken('share-post-dialog', 'share_post', post.id, post);
    const sendWrap = byId('share-send-in-mycelium-wrap'), convRow = byId('share-conversations-row'), noteRow = byId('share-note-row'), noteInput = byId('share-note-input');
    if (noteInput) noteInput.value = '';
    if (noteRow) noteRow.hidden = true;
    const convs = Array.isArray(appState.conversations) ? appState.conversations : [];
    if (sendWrap && convRow) {
      sendWrap.hidden = convs.length === 0;
      convRow.replaceChildren();
      convs.forEach((conv) => {
        const convTitle = resolveConversationTitle(conv);
        convRow.appendChild(btnEl('share-conv-chip', '', (e) => {
          if (selectedShareConvIds.has(conv.id)) { selectedShareConvIds.delete(conv.id); e.currentTarget.classList.remove('is-selected'); }
          else { selectedShareConvIds.add(conv.id); e.currentTarget.classList.add('is-selected'); }
          if (noteRow) noteRow.hidden = selectedShareConvIds.size === 0;
        }, {}, [
          buildAvatarNode({ name: convTitle, handle: conv.partnerHandle || convTitle, avatarDataUrl: conv.avatarDataUrl, avatarColorHex: conv.avatarColorHex, peerId: conv.partnerPeerId || conv.id, sizeClass: 'avatar-md' }),
          el('span', { text: convTitle }),
        ]));
      });
    }
    byId('share-post-dialog')?.showModal();
  }

  // 12. Home Feed Renderer
  function syncComposerAudienceOptions() {
    const sel = byId('composer-audience');
    const pseudoWrap = byId('composer-local-pseudo-wrap');
    const pseudoCb = byId('composer-local-pseudo-cb');
    if (!sel) return;
    const prev = sel.value || 'RING_FRIENDS';
    sel.replaceChildren();
    VISIBILITY_RINGS.forEach((r) => {
      sel.appendChild(el('option', { value: r.id, text: r.composerLabel }));
    });
    (appState.groups || []).forEach((g) => {
      if (g?.id) sel.appendChild(el('option', { value: `group:${g.id}`, text: `Group: ${g.title || 'Group'}` }));
    });
    if (appState.localBoardOptedIn) {
      sel.appendChild(el('option', { value: 'LOCAL', text: 'Local' }));
    }
    const stillValid = Array.from(sel.options).some((opt) => opt.value === prev);
    sel.value = stillValid ? prev : 'RING_FRIENDS';
    const isLocal = appState.localBoardOptedIn && sel.value === 'LOCAL';
    if (pseudoWrap) pseudoWrap.hidden = !isLocal;
    if (pseudoCb && !isLocal) pseudoCb.checked = Boolean(appState.localDefaultPseudonymous);
  }

  function syncFeedTabsAndComposer() {
    const ringTabsWrap = byId('feed-ring-tabs');
    if (ringTabsWrap) {
      if (appState.activeRing === 'LOCAL' && !appState.localBoardOptedIn) {
        appState.activeRing = 'FOLLOWING';
      }
      ringTabsWrap.querySelectorAll('.ring-tab').forEach((btn) => {
        const ring = btn.dataset.ring || '';
        if (ring === 'LOCAL') btn.hidden = !appState.localBoardOptedIn;
        const act = ring === (appState.activeRing || 'FOLLOWING');
        btn.classList.toggle('is-active', act);
        btn.setAttribute('aria-selected', act ? 'true' : 'false');
      });
    }
    syncComposerAudienceOptions();
  }

  function postMatchesTab(post, tabId) {
    if (post.isTopLevel === false || post.parentPostId) return false;
    if (tabId === 'LOCAL') return Boolean(appState.localBoardOptedIn && post.isLocal === true);
    if (post.isLocal) return false;
    if (tabId === 'FOLLOWING') return typeof post.showInFollowing === 'boolean' ? post.showInFollowing : Boolean(post.isFromMe || post.isFollowingAuthor || appState.peers?.[post.peerId]);
    if (tabId === 'RING_FRIENDS') return typeof post.showInFriends === 'boolean' ? post.showInFriends : post.ring === 'RING_FRIENDS';
    return typeof post.showInFollowing === 'boolean' ? post.showInFollowing : true;
  }

  function syncAllSearchInputs(raw) {
    ['trigram-search-input', 'mobile-search-input', 'search-panel-input'].forEach((id) => {
      const input = byId(id);
      if (input && input.value !== raw) input.value = raw;
    });
  }

  function renderSearchPanel() {
    const backBtn = byId('search-back-btn');
    if (backBtn) {
      const prev = effectiveBaseRoutePrevious();
      backBtn.textContent = prev ? `← Back to ${navRouteBackLabel(prev)}` : '← Back';
    }
    const listEl = byId('search-results-list');
    if (!listEl) return;
    listEl.replaceChildren();
    const rawQ = appState.searchQuery.trim();
    if (!rawQ) {
      listEl.appendChild(el('div', { className: 'feed-empty-state', text: 'Search friends, messages, events, or posts.' }));
      return;
    }
    if (rawQ.startsWith('myc://post/v1/')) {
      listEl.appendChild(el('div', { className: 'feed-search-section-title', text: 'Shared Post Link' }));
      listEl.appendChild(btnEl('person-row-btn', `Open Shared Post · ${rawQ}`, async () => {
        const res = await invokeIpc('post_link_open', { uri: rawQ });
        if (res?.post) void openPostThread(res.post); else showToast(sanitizeUserError(res?.error, "Couldn't open shared post link."));
      }));
    }
    if (appState.universalSearchResults) {
      const usr = appState.universalSearchResults;
      const addSection = (title, items, renderItem) => {
        if (!Array.isArray(items) || items.length === 0) return;
        listEl.appendChild(el('div', { className: 'feed-search-section-title', text: title }));
        items.forEach((item) => listEl.appendChild(renderItem(item)));
      };
      addSection('Friends', usr.friends, (f) => {
        const name = f.displayName || formatHandle(f.handle);
        const fTag = cleanShortTag(f.shortTag);
        return btnEl('person-row-btn', '', () => openProfileByIdentity({
          peerId: f.peerId || f.id || '',
          rootId: f.rootId || '',
          handle: f.handle || '',
          shortTag: fTag,
          displayName: name,
          avatarDataUrl: f.avatarDataUrl || null,
          avatarColorHex: f.avatarColorHex || null,
        }), {}, [
          buildAvatarNode({ name, handle: f.handle, avatarDataUrl: f.avatarDataUrl, avatarColorHex: f.avatarColorHex, peerId: f.peerId || f.id || f.handle, sizeClass: 'avatar-sm', isOnline: Boolean(f.isLiveOnline ?? f.isOnline) }),
          el('div', { className: 'person-row-meta' }, [
            el('span', { className: 'person-row-name', text: name }),
            el('span', { className: 'person-row-handle' }, buildHandleSpan(f.handle, fTag)),
          ]),
        ]);
      });
      addSection('Conversations', usr.conversations, (c) => btnEl('person-row-btn', c.title || c.id, () => openConversationThread(c.id)));
      addSection('Events', usr.events, (ev) => {
        const eid = ev.eventId || ev.id;
        const hostName = ev.hostDisplayName || formatHandle(ev.hostHandle || '');
        return el('div', { className: 'search-result-row' }, [
          btnEl('person-row-btn search-result-main', `${ev.title} · ${formatLocalEventTime(ev.startsUnixS, ev.startsLabel)}`, () => {
            openFocusedEvent(eid);
          }),
          hostName ? btnEl('inline-profile-link search-result-author', hostName, (e) => {
            e.stopPropagation();
            openProfileByIdentity({ peerId: ev.hostPeerId || '', rootId: ev.hostRootId || '', handle: ev.hostHandle || '', shortTag: cleanShortTag(ev.hostShortTag), displayName: hostName });
          }) : null,
        ]);
      });
      addSection('Messages', usr.messages, (m) => {
        const sName = m.senderDisplayName || formatHandle(m.senderHandle);
        const sTag = cleanShortTag(m.senderShortTag || m.shortTag);
        return el('div', { className: 'search-result-row' }, [
          btnEl('inline-profile-link search-result-author', '', (e) => {
            e.stopPropagation();
            openProfileByIdentity({ peerId: m.senderPeerId || '', rootId: m.senderRootId || '', handle: m.senderHandle || '', shortTag: sTag, displayName: sName, avatarDataUrl: m.senderAvatarDataUrl || null });
          }, {}, [
            el('span', { text: `${sName} ` }),
            buildHandleSpan(m.senderHandle, sTag),
          ]),
          btnEl('person-row-btn search-result-main', m.body || 'Attachment', () => openConversationThread(m.channel || m.channelId)),
        ]);
      });
      addSection('Posts', usr.posts, (p) => {
        const aName = p.displayName || formatHandle(p.handle);
        const pRoot = p.originRootId || p.rootId || p.authorRootId || '';
        const pTag = cleanShortTag(p.shortTag || p.authorShortTag);
        return el('div', { className: 'search-result-row' }, [
          btnEl('inline-profile-link search-result-author', '', (e) => {
            e.stopPropagation();
            openAuthorOrPeerProfile(p);
          }, {}, [
            el('span', { text: `${aName} ` }),
            buildHandleSpan(p.handle, pTag),
          ]),
          btnEl('person-row-btn search-result-main', p.body || 'Shared a photo', () => void openPostThread(p)),
        ]);
      });
      if (listEl.children.length === 0) listEl.appendChild(el('div', { className: 'feed-empty-state', text: 'No matches found.' }));
    } else if (!rawQ.startsWith('myc://post/v1/')) {
      listEl.appendChild(el('div', { className: 'feed-empty-state', text: 'Searching...' }));
    }
  }

  function renderFeed() {
    const listEl = byId('feed-list');
    if (!listEl) return;
    listEl.replaceChildren();
    const visible = (appState.posts || []).filter((p) => postMatchesTab(p, appState.activeRing));
    if (visible.length === 0) {
      listEl.appendChild(el('div', { className: 'feed-empty-state', text: 'No posts yet.' }));
      return;
    }
    visible.forEach((post) => listEl.appendChild(buildPostArticle(post)));
  }

  // 13. Messages View Renderer
  function getAllConversations() {
    const active = Array.isArray(appState.conversations) ? appState.conversations : [];
    const archived = Array.isArray(appState.archivedConversations) ? appState.archivedConversations : [];
    const all = [...active, ...archived];
    return appState.draftConversation && !all.some((c) => c.id === appState.draftConversation.id)
      ? [appState.draftConversation, ...all]
      : all;
  }

  function findConversationById(id) {
    if (!id) return null;
    return getAllConversations().find((c) => c.id === id) || null;
  }

  function clearChatAttachment() {
    pendingChatAttachment = null;
    const input = byId('chat-media-input');
    const preview = byId('chat-attachment-preview');
    if (input) input.value = '';
    if (preview) {
      preview.replaceChildren();
      preview.hidden = true;
    }
  }

  function renderChatAttachmentPreview() {
    const preview = byId('chat-attachment-preview');
    if (!preview) return;
    preview.replaceChildren();
    if (!pendingChatAttachment?.mediaUri) {
      preview.hidden = true;
      return;
    }
    const att = pendingChatAttachment;
    const kind = resolveMediaKind(att);
    const sizeStr = formatMediaSize(att.mediaSizeBytes);
    const nameStr = att.mediaFilename || (kind === 'video' ? 'Video' : (kind === 'image' ? 'Photo' : 'File'));

    let leadEl = null;
    if (kind === 'image') {
      const thumb = el('img', { className: 'chat-attachment-thumb', alt: nameStr });
      attachSafeMediaSource(att.mediaDataUrl, att.mediaUri, thumb);
      leadEl = thumb;
    } else if (kind === 'video') {
      leadEl = el('span', { className: 'chat-attachment-badge' }, [svgEl(ICONS.video, 15), el('span', { text: 'Video' })]);
    } else {
      leadEl = el('span', { className: 'chat-attachment-badge' }, [svgEl(ICONS.file, 15)]);
    }

    const metaEl = el('div', { className: 'chat-attachment-meta' }, [
      el('span', { className: 'chat-attachment-name', text: nameStr }),
      sizeStr ? el('span', { className: 'chat-attachment-size', text: sizeStr }) : null,
    ]);

    const removeBtn = btnEl('chat-attachment-remove', '×', clearChatAttachment, {
      attrs: { 'aria-label': 'Remove attachment', title: 'Remove attachment' },
    });

    preview.appendChild(el('div', { className: 'chat-attachment-chip' }, [leadEl, metaEl, removeBtn]));
    preview.hidden = false;
  }

  function buildChatAttachmentElement(msg) {
    if (!msg || msg.isDeleted === true) return null;
    const mediaLabel = normalizeMediaLabel(msg);
    if (mediaLabel === 'withheld') return buildWithheldMediaStub();
    if (!msg.mediaDataUrl && !msg.mediaUri && !msg.mediaFilename) return null;
    const kind = resolveMediaKind(msg);
    if (kind === 'image') {
      const img = el('img', {
        className: 'chat-media-image',
        loading: 'lazy',
        decoding: 'async',
        alt: msg.mediaFilename || 'Shared photo',
        on: {
          error: (e) => { e.currentTarget.hidden = true; },
          click: (e) => {
            e.stopPropagation();
            const s = e.currentTarget.currentSrc || e.currentTarget.src;
            if (s) openPhotoLightbox(s);
          },
        },
      });
      attachSafeMediaSource(msg.mediaDataUrl, msg.mediaUri, img);
      return mediaLabel === 'mature' ? wrapMatureHoldToView(img) : img;
    }
    if (kind === 'video') {
      const video = el('video', {
        className: 'chat-media-video',
        attrs: { controls: '', playsinline: '', preload: 'metadata' },
        on: {
          error: (e) => { e.currentTarget.hidden = true; },
          click: (e) => { e.stopPropagation(); },
        },
      });
      video.controls = true;
      video.playsInline = true;
      video.preload = 'metadata';
      attachSafeMediaSource(msg.mediaDataUrl, msg.mediaUri, video);
      return mediaLabel === 'mature' ? wrapMatureHoldToView(video) : video;
    }
    const filename = msg.mediaFilename || 'file';
    const hasData = typeof msg.mediaDataUrl === 'string' && (msg.mediaDataUrl.startsWith('data:') || msg.mediaDataUrl.startsWith('blob:'));
    const href = hasData ? msg.mediaDataUrl : (resolveFetchUrl(msg.mediaUri) || msg.mediaUri || '#');
    const sizeText = formatMediaSize(msg.mediaSizeBytes);
    const fileCard = el('a', {
      className: 'chat-file-card',
      href,
      download: filename,
      on: { click: (e) => { e.stopPropagation(); } },
    }, [
      el('span', { className: 'chat-file-card-icon' }, svgEl(ICONS.file, 18)),
      el('span', { className: 'chat-file-card-meta' }, [
        el('span', { className: 'chat-file-card-name', text: filename }),
        sizeText ? el('span', { className: 'chat-file-card-size', text: sizeText }) : null,
      ]),
      el('span', { className: 'chat-file-card-dl' }, svgEl(ICONS.download, 16)),
    ]);
    return mediaLabel === 'mature' ? wrapMatureHoldToView(fileCard) : fileCard;
  }

  function saveCurrentChatDraftForConversation(convId) {
    const cleanConv = String(convId || '').trim();
    if (!cleanConv) return;
    if (chatComposerMode.mode === 'editing' && chatComposerMode.conversationId === cleanConv) {
      const saved = chatComposerMode.preEditDraft;
      if (saved && (String(saved.text || '').trim() || saved.attachment?.mediaUri)) {
        chatDraftsByConversationId.set(cleanConv, saved);
      } else {
        chatDraftsByConversationId.delete(cleanConv);
      }
      return;
    }
    const text = String(byId('chat-input')?.value || '');
    const attachment = pendingChatAttachment ? { ...pendingChatAttachment } : null;
    if (text.trim() || attachment?.mediaUri) {
      chatDraftsByConversationId.set(cleanConv, { text, attachment });
    } else {
      chatDraftsByConversationId.delete(cleanConv);
    }
  }

  function resetChatComposerModeBanners() {
    activeEditMessageId = null;
    activeReplyToId = null;
    chatComposerMode = {
      conversationId: appState.activeChannel || '',
      mode: 'idle',
      targetMessageId: null,
      preEditDraft: null,
    };
    const editBanner = byId('chat-edit-banner');
    if (editBanner) editBanner.hidden = true;
    const replyBanner = byId('chat-reply-banner');
    if (replyBanner) replyBanner.hidden = true;
    const sendBtn = byId('chat-composer-form')?.querySelector('button[type="submit"]');
    if (sendBtn) sendBtn.setAttribute('aria-label', 'Send message');
  }

  function restoreChatDraftForConversation(convId) {
    const cleanConv = String(convId || '').trim();
    const chatInput = byId('chat-input');
    const mediaInput = byId('chat-media-input');
    if (mediaInput) mediaInput.value = '';
    const draft = cleanConv ? chatDraftsByConversationId.get(cleanConv) : null;
    if (chatInput) chatInput.value = draft?.text || '';
    pendingChatAttachment = draft?.attachment ? { ...draft.attachment } : null;
    renderChatAttachmentPreview();
  }

  function syncChatComposerForActiveRoute(nextConversationId) {
    const nextConv = String(nextConversationId || '').trim();
    const prevConv = lastActiveComposerConversationId;
    if (prevConv === nextConv) return;
    if (prevConv) {
      saveCurrentChatDraftForConversation(prevConv);
    }
    lastActiveComposerConversationId = nextConv;
    activeChatReactionTargetId = null;
    resetChatComposerModeBanners();
    chatComposerMode.conversationId = nextConv;
    restoreChatDraftForConversation(nextConv);
  }

  function migrateScopedChatDraft(oldConvId, newConvId) {
    const oldClean = String(oldConvId || '').trim();
    const newClean = String(newConvId || '').trim();
    if (!oldClean || !newClean || oldClean === newClean) return;
    if (chatDraftsByConversationId.has(oldClean)) {
      const existing = chatDraftsByConversationId.get(oldClean);
      chatDraftsByConversationId.delete(oldClean);
      if (!chatDraftsByConversationId.has(newClean)) {
        chatDraftsByConversationId.set(newClean, existing);
      }
    }
    if (lastActiveComposerConversationId === oldClean) {
      lastActiveComposerConversationId = newClean;
    }
    if (chatComposerMode.conversationId === oldClean) {
      chatComposerMode.conversationId = newClean;
    }
  }

  function exitChatEditMode({ resetInput = false, restorePreEditDraft = false } = {}) {
    const preEdit = chatComposerMode.mode === 'editing' ? chatComposerMode.preEditDraft : null;
    const convId = chatComposerMode.conversationId || appState.activeChannel || '';
    activeEditMessageId = null;
    if (chatComposerMode.mode === 'editing') {
      chatComposerMode = {
        conversationId: convId,
        mode: 'idle',
        targetMessageId: null,
        preEditDraft: null,
      };
    }
    const editBanner = byId('chat-edit-banner');
    if (editBanner) editBanner.hidden = true;
    const sendBtn = byId('chat-composer-form')?.querySelector('button[type="submit"]');
    if (sendBtn) sendBtn.setAttribute('aria-label', 'Send message');
    if (restorePreEditDraft && preEdit) {
      const chatInput = byId('chat-input');
      if (chatInput) chatInput.value = preEdit.text || '';
      pendingChatAttachment = preEdit.attachment ? { ...preEdit.attachment } : null;
      renderChatAttachmentPreview();
    } else if (resetInput) {
      byId('chat-composer-form')?.reset();
      clearChatAttachment();
    }
  }

  function enterChatEditMode(msg) {
    const convId = String(appState.activeChannel || '').trim();
    if (!convId || !msg?.id || !Boolean(msg.isFromMe) || msg.canEdit !== true) return;
    const preEditDraft = chatComposerMode.mode === 'editing' && chatComposerMode.conversationId === convId
      ? chatComposerMode.preEditDraft
      : {
        text: String(byId('chat-input')?.value || ''),
        attachment: pendingChatAttachment ? { ...pendingChatAttachment } : null,
      };
    activeReplyToId = null;
    clearChatAttachment();
    const replyBanner = byId('chat-reply-banner');
    if (replyBanner) replyBanner.hidden = true;
    activeEditMessageId = msg.id;
    chatComposerMode = {
      conversationId: convId,
      mode: 'editing',
      targetMessageId: msg.id,
      preEditDraft,
    };
    activeChatReactionTargetId = null;
    const editBanner = byId('chat-edit-banner');
    const editText = byId('chat-edit-text');
    if (editText) editText.textContent = 'Editing message';
    if (editBanner) editBanner.hidden = false;
    const chatInput = byId('chat-input');
    if (chatInput) chatInput.value = msg.body || '';
    const sendBtn = byId('chat-composer-form')?.querySelector('button[type="submit"]');
    if (sendBtn) sendBtn.setAttribute('aria-label', 'Save edited message');
    renderChat();
    chatInput?.focus();
  }

  function openConversationThread(channelId, draftConv = null) {
    closeOpenModalsForNavigation();
    if (appState.activeChannel !== channelId || !appState.activeThreadOpen) {
      groupMembersExpanded = false;
    }
    if (draftConv) appState.draftConversation = draftConv;
    pushNavRoute({ type: 'chatThread', channelId });
  }

  function openDirectMessageWithPeer(peer) {
    if (!peer) return;
    const dmChannelId = String(peer.dmChannelId || '').trim();
    const pid = String(peer.id || peer.peerId || '').trim();
    const pidAlt = String(peer.peerId || peer.id || '').trim();
    const rid = String(peer.rootId || '').trim();
    const pidLower = pid.toLowerCase();
    const pidAltLower = pidAlt.toLowerCase();
    const ridLower = rid.toLowerCase();
    const peerNorm = normalizeHandleForLookup(peer.handle || '');
    const existing = getAllConversations().find((c) => {
      if (!c || c.kind !== 'dm') return false;
      if (dmChannelId && c.id === dmChannelId) return true;
      const cPartnerRoot = String(c.partnerRootId || '').trim().toLowerCase();
      const cPartnerPeer = String(c.partnerPeerId || '').trim().toLowerCase();
      const cPartIds = Array.isArray(c.participantPeerIds)
        ? c.participantPeerIds.map((x) => String(x || '').trim().toLowerCase()).filter(Boolean)
        : [];
      if (ridLower && (cPartnerRoot === ridLower || cPartnerPeer === ridLower || cPartIds.includes(ridLower))) return true;
      if (pidLower && (cPartnerPeer === pidLower || cPartnerRoot === pidLower || cPartIds.includes(pidLower))) return true;
      if (pidAltLower && pidAltLower !== pidLower && (cPartnerPeer === pidAltLower || cPartnerRoot === pidAltLower || cPartIds.includes(pidAltLower))) return true;
      if (peerNorm) {
        if (normalizeHandleForLookup(c.partnerHandle || '') === peerNorm) return true;
        if (Array.isArray(c.participantHandles) && c.participantHandles.some((h) => normalizeHandleForLookup(h) === peerNorm)) return true;
      }
      return false;
    });
    if (existing) { openConversationThread(existing.id); return; }
    const draftId = dmChannelId || `draft:dm:${rid || pid || normalizeHandleForLookup(peer.handle || '')}`;
    const localPid = appState.localPeerId || appState.localProfile?.peerId || '';
    const localHandle = appState.localHandle || appState.localProfile?.handle || '@you';
    openConversationThread(draftId, {
      id: draftId, kind: 'dm', title: peer.displayName || formatHandle(peer.handle),
      avatarDataUrl: peer.avatarDataUrl || null,
      avatarColorHex: peer.avatarColorHex || null,
      isOnline: Boolean(peer.isLiveOnline ?? peer.isOnline),
      partnerPeerId: pid,
      partnerRootId: rid || null,
      partnerHandle: peer.handle,
      partnerRestrictionTier: Number(peer.restrictionTier || 0),
      participantHandles: [localHandle, peer.handle],
      participantPeerIds: [localPid, pid].filter(Boolean),
      isPinned: false, isArchived: false, lastMessagePreview: '', relativeTime: '',
    });
  }

  function openNewChatDialog() {
    const dialog = byId('new-chat-dialog'), listEl = byId('new-chat-friends-list'), groupWrap = byId('new-chat-group-name-wrap'), groupInput = byId('new-chat-group-name'), startBtn = byId('new-chat-start-btn');
    if (!dialog || !listEl) return;
    const friends = Object.values(appState.peers || {});
    listEl.replaceChildren();
    if (groupInput) groupInput.value = '';
    if (groupWrap) groupWrap.hidden = true;
    if (startBtn) { startBtn.disabled = true; startBtn.textContent = 'Start Chat'; }
    if (friends.length === 0) {
      listEl.appendChild(el('div', { className: 'feed-empty-state' }, [
        el('p', { text: 'Add a friend first to start messaging.' }),
        btnEl('btn-primary-pill btn-sm', 'Add Friend', () => { dialog.close(); void mintAndRenderPairQr(); byId('pair-qr-dialog')?.showModal(); }),
      ]));
      dialog.showModal();
      return;
    }
    const updateSel = () => {
      const n = listEl.querySelectorAll('input[type="checkbox"]:checked').length;
      if (groupWrap) groupWrap.hidden = n < 2;
      if (startBtn) { startBtn.disabled = n === 0; startBtn.textContent = n >= 2 ? 'Start Group Chat' : 'Start Chat'; }
    };
    friends.forEach((f) => {
      const pid = f.id || f.peerId;
      listEl.appendChild(el('label', { className: 'new-chat-friend-row' }, [
        el('div', { className: 'new-chat-friend-meta' }, [
          buildAvatarNode({ name: f.displayName, handle: f.handle, avatarDataUrl: f.avatarDataUrl, avatarColorHex: f.avatarColorHex, peerId: pid, sizeClass: 'avatar-sm', isOnline: Boolean(f.isLiveOnline ?? f.isOnline) }),
          el('div', {}, [
            el('div', { className: 'person-row-name', text: f.displayName || formatHandle(f.handle) }),
            el('div', { className: 'person-row-handle' }, buildHandleSpan(f.handle, f.shortTag)),
          ]),
        ]),
        el('input', { type: 'checkbox', value: pid, on: { change: updateSel } }),
      ]));
    });
    dialog.showModal();
  }

  async function toggleConversationPin(conv) {
    if (!conv?.id) return;
    const myEpoch = sessionEpoch;
    const prevPinned = Boolean(conv.isPinned);
    const desiredPinned = !prevPinned;
    const seq = nextOptimisticOverrideSeq();
    conv.isPinned = desiredPinned;
    pendingPinOverrides.set(conv.id, { desiredPinned, seq, minRefreshGen: null });
    renderChat();
    const res = await invokeIpc('conversation_pin_toggle', { conversationId: conv.id });
    if (sessionEpoch !== myEpoch) return;
    if (res?.ok === false) {
      if (clearOverrideIfSeqMatches(pendingPinOverrides, conv.id, seq)) {
        conv.isPinned = prevPinned;
        renderChat();
      }
      showToast(sanitizeUserError(res.error, 'Could not update pin state.'));
      return;
    }
    markOverrideCommitted(pendingPinOverrides, conv.id, seq);
    await refreshState();
  }

  async function toggleConversationArchive(conversationId) {
    if (!conversationId) return;
    await runExclusiveAction(`conv-archive:${conversationId}`, null, async (myEpoch) => {
      const res = await invokeIpc('conversation_archive_toggle', { conversationId });
      if (sessionEpoch !== myEpoch) return;
      if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not update archive state.')); return; }
      await refreshState();
      if (sessionEpoch === myEpoch) showToast(res?.isArchived ? 'Conversation archived' : 'Conversation unarchived');
    });
  }

  function deleteConversationLocal(conversationId) {
    if (!conversationId) return;
    openContentDeleteDialog({ kind: 'conversation', conversationId });
  }

  function buildConversationMenuItems(conv, { isArchived = false, isDraft = false } = {}) {
    if (!conv?.id) return [];
    const pinned = !isArchived && Boolean(conv.isPinned);
    const items = [];
    if (!isDraft) {
      if (!isArchived) {
        items.push({ label: pinned ? 'Unpin' : 'Pin', onSelect: () => void toggleConversationPin(conv) });
      }
      items.push({ label: isArchived ? 'Unarchive' : 'Archive', onSelect: () => void toggleConversationArchive(conv.id) });
      items.push({ divider: true });
      items.push({ label: 'Delete conversation', danger: true, onSelect: () => deleteConversationLocal(conv.id) });
    }
    if (getConversationChannelKind(conv) === 'dm') {
      const dmLadder = buildAccountFiveRungMenuItems({
        rootId: conv.partnerRootId || '',
        peerId: conv.partnerPeerId || '',
        handle: conv.partnerHandle || '',
        displayName: conv.partnerDisplayName || conv.title || conv.partnerHandle || 'Conversation',
        avatarDataUrl: conv.avatarDataUrl || null,
        channelId: isDraft ? '' : conv.id,
        reportTargetKind: 'account',
        reportEntityId: conv.partnerRootId || conv.partnerPeerId || conv.id,
      });
      if (dmLadder.length > 0) {
        if (items.length > 0) items.push({ divider: true });
        items.push(...dmLadder);
      }
    }
    return items;
  }

  function getConversationChannelKind(conv) {
    const raw = String(conv?.channelKind || conv?.kind || '').trim().toLowerCase();
    if (raw === 'dm' || raw === 'group' || raw === 'event') return raw;
    if (conv?.eventId) return 'event';
    if (conv?.groupId) return 'group';
    return 'dm';
  }

  function resolveConversationEventId(conv) {
    if (!conv) return '';
    if (conv.eventId) return String(conv.eventId);
    const matched = (appState.gatherings || []).find((g) => g && (g.conversationId === conv.id || g.chatChannelId === conv.id));
    if (matched) return String(matched.eventId || matched.id || '');
    return '';
  }

  function resolveConversationTitle(conv) {
    if (!conv) return '';
    if (getConversationChannelKind(conv) === 'dm') {
      return conv.partnerDisplayName || conv.title || (conv.partnerHandle ? formatHandle(conv.partnerHandle) : '') || conv.id;
    }
    return conv.title || conv.id;
  }

  function formatInboxPreviewText(conv) {
    const raw = String(conv?.lastMessagePreview || '').trim();
    if (!raw) return 'No messages yet';
    const senderDn = String(conv?.lastSenderDisplayName || '').trim();
    const senderH = conv?.lastSenderHandle ? formatHandle(conv.lastSenderHandle) : '';
    if (senderDn && senderH && raw.toLowerCase().startsWith(`${senderH.toLowerCase()}:`)) {
      return `${senderDn}:${raw.slice(senderH.length + 1)}`;
    }
    return raw;
  }

  function buildInboxConversationRow(conv, { isArchived = false } = {}) {
    const pinned = !isArchived && Boolean(conv.isPinned);
    const kind = getConversationChannelKind(conv);
    const isEvent = kind === 'event';
    const isGroup = kind === 'group';
    const isDm = kind === 'dm';
    const title = resolveConversationTitle(conv);
    const avatarEl = isEvent
      ? el('div', { className: 'avatar avatar-md avatar-tone-teal' }, svgEl(ICONS.calendar, 18))
      : (isGroup
        ? el('div', { className: 'avatar avatar-md avatar-tone-blue' }, svgEl(ICONS.people, 18))
        : buildAvatarNode({ name: title, handle: conv.partnerHandle || title, avatarDataUrl: conv.avatarDataUrl, avatarColorHex: conv.avatarColorHex, peerId: conv.partnerPeerId || conv.id, sizeClass: 'avatar-md', isOnline: Boolean(conv.isOnline) }));

    const avatarLead = isDm
      ? btnEl('inbox-avatar-btn', '', (e) => {
        e.stopPropagation();
        openProfileByIdentity({
          peerId: conv.partnerPeerId || '',
          rootId: conv.partnerRootId || '',
          handle: conv.partnerHandle || '',
          shortTag: cleanShortTag(conv.partnerShortTag || conv.shortTag),
          displayName: title,
          avatarDataUrl: conv.avatarDataUrl || null,
          avatarColorHex: conv.avatarColorHex || null,
        });
      }, { attrs: { 'aria-label': `View ${title}'s profile` } }, avatarEl)
      : el('span', { className: 'inbox-avatar-static' }, avatarEl);

    const kindBadge = isGroup
      ? el('span', { className: 'inbox-kind-badge is-group', text: 'Group' })
      : (isEvent ? el('span', { className: 'inbox-kind-badge is-group', text: 'Event' }) : null);

    const mainBtn = btnEl('inbox-row-main', '', () => openConversationThread(conv.id), {}, [
      el('div', { className: 'inbox-row-content' }, [
        el('div', { className: 'inbox-row-top' }, [
          el('div', { className: 'inbox-row-title-wrap' }, [
            el('span', { className: 'inbox-row-title', text: title }),
            kindBadge,
          ]),
          conv.relativeTime ? el('span', { className: 'inbox-row-time', text: conv.relativeTime }) : null,
        ]),
        el('p', { className: 'inbox-row-preview', text: formatInboxPreviewText(conv) }),
      ]),
    ]);

    const moreBtn = btnEl('icon-btn', '⋯', (e) => {
      e.stopPropagation();
      openFloatingActionMenu(e.currentTarget, buildConversationMenuItems(conv, { isArchived }));
    }, { attrs: { 'aria-label': `More options for ${title}`, 'aria-haspopup': 'menu', 'aria-expanded': 'false' } });

    return el('div', {
      className: pinned ? 'inbox-row is-pinned' : (isArchived ? 'inbox-row is-archived' : 'inbox-row'),
      on: {
        contextmenu: (e) => {
          e.preventDefault();
          openFloatingActionMenu(moreBtn, buildConversationMenuItems(conv, { isArchived }), { clientX: e.clientX, clientY: e.clientY });
        },
      },
    }, [
      avatarLead,
      mainBtn,
      el('div', { className: 'inbox-row-actions' }, moreBtn),
    ]);
  }

  function renderChatInbox(inboxListEl) {
    inboxListEl.replaceChildren();
    const allActive = Array.isArray(appState.conversations) ? appState.conversations : [];
    const allArchived = Array.isArray(appState.archivedConversations) ? appState.archivedConversations : [];
    const filterKind = appState.activeChatFilter || 'all';
    const matchesFilter = (c) => filterKind === 'all' || getConversationChannelKind(c) === filterKind;
    const conversations = allActive.filter(matchesFilter);
    const archivedConversations = allArchived.filter(matchesFilter);
    const friendCount = Object.keys(appState.peers || {}).length;
    if (allActive.length === 0 && allArchived.length === 0) {
      inboxListEl.appendChild(el('div', { className: 'feed-empty-state' }, [
        el('p', { text: 'No messages yet' }),
        btnEl('btn-primary-pill btn-sm', friendCount === 0 ? 'Add Friend' : '+ New Message', () => {
          if (friendCount === 0) {
            bindModalOpenToken('pair-qr-dialog', 'pair_qr', '', null);
            void mintAndRenderPairQr();
            byId('pair-qr-dialog')?.showModal();
          } else {
            openNewChatDialog();
          }
        }),
      ]));
      return;
    }
    if (conversations.length === 0 && archivedConversations.length === 0) {
      const emptyLabels = { dm: 'No direct messages yet', group: 'No group chats yet', event: 'No event chats yet', all: 'No messages yet' };
      inboxListEl.appendChild(el('div', { className: 'feed-empty-state' }, el('p', { text: emptyLabels[filterKind] || 'No messages yet' })));
      return;
    }
    if (conversations.length === 0) {
      inboxListEl.appendChild(el('div', { className: 'feed-empty-state' }, el('p', { text: 'No active messages' })));
    } else {
      conversations.forEach((conv) => inboxListEl.appendChild(buildInboxConversationRow(conv, { isArchived: false })));
    }
    if (archivedConversations.length > 0) {
      const detailsEl = el('details', {
        className: 'archived-chats-section',
        on: { toggle: (e) => { archivedSectionExpanded = Boolean(e.currentTarget.open); } },
      }, [
        el('summary', { className: 'archived-chats-summary', text: `Archived (${archivedConversations.length})` }),
        el('div', { className: 'archived-chats-list' }, archivedConversations.map((conv) => buildInboxConversationRow(conv, { isArchived: true }))),
      ]);
      if (archivedSectionExpanded) detailsEl.open = true;
      inboxListEl.appendChild(detailsEl);
    }
  }

  function buildSignalReceiptSvg(rawStatus, { onAccent = true } = {}) {
    const status = String(rawStatus || '').toLowerCase();
    if (status !== 'sending' && status !== 'sent' && status !== 'received' && status !== 'read') return null;
    const isSingle = status === 'sending' || status === 'sent';
    const width = isSingle ? 14 : 20;
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('width', String(width));
    svg.setAttribute('height', '14');
    svg.setAttribute('viewBox', `0 0 ${width} 14`);
    svg.setAttribute('fill', 'none');
    svg.setAttribute('class', 'chat-receipt-icon');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', status === 'read' ? 'Read' : (status === 'received' ? 'Delivered' : (status === 'sending' ? 'Sending' : 'Sent')));

    const wireColor = onAccent ? 'rgba(255, 255, 255, 0.80)' : 'var(--text-secondary)';
    const filledColor = onAccent ? 'rgba(255, 255, 255, 0.92)' : 'var(--accent)';
    const bubbleFill = onAccent ? 'var(--accent)' : 'var(--surface)';

    const makeCircle = (cx, cy, r, { fill = 'none', stroke = 'none', strokeWidth = 0, dash = '' } = {}) => {
      const c = document.createElementNS(SVG_NS, 'circle');
      c.setAttribute('cx', String(cx));
      c.setAttribute('cy', String(cy));
      c.setAttribute('r', String(r));
      c.setAttribute('fill', fill);
      if (stroke !== 'none') {
        c.setAttribute('stroke', stroke);
        c.setAttribute('stroke-width', String(strokeWidth));
      }
      if (dash) c.setAttribute('stroke-dasharray', dash);
      return c;
    };

    const makeCheck = (offsetX, stroke, strokeWidth) => {
      const p = document.createElementNS(SVG_NS, 'path');
      p.setAttribute('d', `M${4.5 + offsetX} 7.2 L${6.3 + offsetX} 9.0 L${9.7 + offsetX} 5.3`);
      p.setAttribute('fill', 'none');
      p.setAttribute('stroke', stroke);
      p.setAttribute('stroke-width', String(strokeWidth));
      p.setAttribute('stroke-linecap', 'round');
      p.setAttribute('stroke-linejoin', 'round');
      return p;
    };

    if (status === 'sending') {
      svg.appendChild(makeCircle(7, 7, 5.6, { stroke: wireColor, strokeWidth: 1.3, dash: '2.2 2.2' }));
      return svg;
    }
    if (status === 'sent') {
      svg.appendChild(makeCircle(7, 7, 5.8, { stroke: wireColor, strokeWidth: 1.35 }));
      svg.appendChild(makeCheck(0, wireColor, 1.35));
    } else if (status === 'received') {
      svg.appendChild(makeCircle(6.8, 7, 5.8, { stroke: wireColor, strokeWidth: 1.35 }));
      svg.appendChild(makeCheck(-0.2, wireColor, 1.35));
      svg.appendChild(makeCircle(13.0, 7, 7.0, { fill: bubbleFill }));
      svg.appendChild(makeCircle(13.0, 7, 5.8, { stroke: wireColor, strokeWidth: 1.35 }));
      svg.appendChild(makeCheck(6.0, wireColor, 1.35));
    } else {
      svg.appendChild(makeCircle(6.8, 7, 5.8, { fill: filledColor }));
      svg.appendChild(makeCheck(-0.2, bubbleFill, 1.45));
      svg.appendChild(makeCircle(13.0, 7, 7.0, { fill: bubbleFill }));
      svg.appendChild(makeCircle(13.0, 7, 5.8, { fill: filledColor }));
      svg.appendChild(makeCheck(6.0, bubbleFill, 1.45));
    }
    return svg;
  }

  function openReceiptInfoDialog(msg) {
    if (!msg) return;
    let dialog = byId('receipt-info-dialog');
    if (!dialog) {
      dialog = document.createElement('dialog');
      dialog.id = 'receipt-info-dialog';
      dialog.className = 'social-dialog receipt-info-dialog';
      dialog.setAttribute('closedby', 'any');
      dialog.addEventListener('click', (e) => {
        if (e.target === dialog) dialog.close();
      });
      document.body.appendChild(dialog);
    }

    const recipients = Array.isArray(msg.recipientReceipts) ? msg.recipientReceipts : [];
    const readList = recipients.filter((r) => r.status === 'read');
    const deliveredList = recipients.filter((r) => r.status === 'received');
    const sentList = recipients.filter((r) => r.status === 'sent');

    const buildReceiptSection = (title, iconStatus, items) => {
      if (items.length === 0) return null;
      return el('div', { className: 'receipt-info-section' }, [
        el('div', { className: 'receipt-info-section-header' }, [
          buildSignalReceiptSvg(iconStatus, { onAccent: false }),
          el('span', { className: 'receipt-info-section-title', text: `${title} (${items.length})` }),
        ]),
        el('div', { className: 'receipt-info-list' }, items.map((item) => {
          const name = item.displayName || formatHandle(item.handle);
          const timeText = formatLocalChatTime(item.timestampMs, '');
          return el('div', { className: 'receipt-info-row' }, [
            buildAvatarNode({
              name,
              handle: item.handle,
              avatarDataUrl: item.avatarDataUrl,
              avatarColorHex: item.avatarColorHex,
              peerId: item.peerId || item.rootId || item.handle || name,
              sizeClass: 'avatar-xs',
            }),
            el('div', { className: 'receipt-info-identity' }, [
              el('span', { className: 'receipt-info-name', text: name }),
              item.handle ? el('span', { className: 'receipt-info-handle' }, buildHandleSpan(item.handle, item.shortTag)) : null,
            ]),
            timeText ? el('span', { className: 'receipt-info-time', text: timeText }) : null,
          ]);
        })),
      ]);
    };

    const sections = [
      buildReceiptSection('Read by', 'read', readList),
      buildReceiptSection('Delivered to', 'received', deliveredList),
      buildReceiptSection('Sent to', 'sent', sentList),
    ].filter(Boolean);

    const summaryStatus = String(msg.deliveryStatus || msg.receiptStatus || 'sent').toLowerCase();
    const sentTimeText = formatLocalChatTime(msg.sentTimestampMs || msg.timestampMs, msg.relativeTime || '');
    const statusTimeText = formatLocalChatTime(msg.statusTimestampMs || msg.timestampMs, msg.relativeTime || '');
    const summaryLabel = summaryStatus === 'read' ? 'Read' : (summaryStatus === 'received' ? 'Delivered' : 'Sent');

    dialog.replaceChildren(
      el('div', { className: 'receipt-info-card' }, [
        el('div', { className: 'dialog-top-bar' }, [
          el('h3', { className: 'dialog-title', text: 'Message info' }),
          btnEl('icon-btn receipt-info-close-btn', '✕', () => dialog.close(), { attrs: { type: 'button', 'aria-label': 'Close message info' } }),
        ]),
        el('div', { className: 'receipt-info-meta' }, [
          sentTimeText ? el('span', { className: 'receipt-info-sent-at', text: `Sent ${sentTimeText}` }) : null,
          el('span', { className: 'receipt-info-summary', text: `${summaryLabel}${statusTimeText ? ` · ${statusTimeText}` : ''}` }),
        ]),
        sections.length > 0
          ? el('div', { className: 'receipt-info-sections' }, sections)
          : el('div', { className: 'receipt-info-empty', text: `${summaryLabel} — waiting for recipient details.` }),
      ]),
    );
    dialog.showModal();
  }

  function isGroupConversation(conv) {
    return Boolean(conv && getConversationChannelKind(conv) === 'group');
  }

  function isEventConversation(conv) {
    return Boolean(conv && getConversationChannelKind(conv) === 'event');
  }

  function getConversationRoster(conv, isEventConv) {
    if (!conv) return [];
    if (isEventConv) {
      return Array.isArray(conv.goingAttendees) ? conv.goingAttendees : [];
    }
    return Array.isArray(conv.participants) ? conv.participants : [];
  }

  function renderGroupMembersControls(activeConv, { isGroupConv = false, isEventConv = false } = {}) {
    const toggleBtn = byId('chat-group-members-toggle');
    const panelEl = byId('chat-group-members-panel');
    if ((!isGroupConv && !isEventConv) || !activeConv) {
      groupMembersExpanded = false;
      if (toggleBtn) {
        toggleBtn.replaceChildren();
        toggleBtn.hidden = true;
        toggleBtn.classList.remove('is-expanded');
        toggleBtn.setAttribute('aria-expanded', 'false');
      }
      if (panelEl) {
        panelEl.replaceChildren();
        panelEl.hidden = true;
      }
      return;
    }
    const members = getConversationRoster(activeConv, isEventConv);
    if (!isEventConv && members.length === 0) {
      groupMembersExpanded = false;
      if (toggleBtn) { toggleBtn.replaceChildren(); toggleBtn.hidden = true; }
      if (panelEl) { panelEl.replaceChildren(); panelEl.hidden = true; }
      return;
    }

    if (toggleBtn) {
      if (members.length === 0) {
        toggleBtn.replaceChildren();
        toggleBtn.hidden = true;
      } else {
        const stackChildren = members.slice(0, 5).map((p) => {
          const rawHandle = p.handle || (p.isMe ? (appState.localHandle || appState.localProfile?.handle || '') : '');
          const name = p.displayName || (rawHandle ? formatHandle(rawHandle) : (p.isMe ? 'You' : 'Member'));
          return buildAvatarNode({
            name,
            handle: rawHandle,
            avatarDataUrl: p.avatarDataUrl,
            avatarColorHex: p.avatarColorHex,
            peerId: p.peerId || rawHandle || name,
            sizeClass: 'avatar-xs chat-group-stack-avatar',
            isOnline: false,
          });
        });
        if (members.length > 5) {
          stackChildren.push(el('span', { className: 'chat-group-overflow-badge', text: `+${members.length - 5}` }));
        }
        toggleBtn.replaceChildren(
          el('span', { className: 'chat-group-avatar-stack' }, stackChildren),
          svgEl(ICONS.chevronDown, 14, false, 'chat-group-chevron'),
        );
        toggleBtn.hidden = false;
        toggleBtn.classList.toggle('is-expanded', groupMembersExpanded);
        toggleBtn.setAttribute('aria-expanded', groupMembersExpanded ? 'true' : 'false');
        const kindLabel = isEventConv ? 'attendees' : 'group members';
        toggleBtn.setAttribute('aria-label', `${groupMembersExpanded ? 'Hide' : 'Show'} ${members.length} ${kindLabel}`);
        toggleBtn.title = `${members.length} ${isEventConv ? (members.length === 1 ? 'attendee' : 'attendees') : (members.length === 1 ? 'member' : 'members')}`;
      }
    }

    if (panelEl) {
      panelEl.replaceChildren();
      panelEl.hidden = !groupMembersExpanded;
      if (groupMembersExpanded) {
        const headerText = isEventConv
          ? `Attendees (${members.length})`
          : `Members (${members.length})`;
        panelEl.appendChild(el('div', { className: 'chat-group-members-header' }, [
          el('span', { text: headerText }),
        ]));
        if (members.length === 0) {
          panelEl.appendChild(el('p', { className: 'field-help', text: 'No confirmed attendees yet.' }));
        } else {
          const rows = members.map((p) => {
            const rawHandle = p.handle || (p.isMe ? (appState.localHandle || appState.localProfile?.handle || '') : '');
            const handleText = rawHandle ? formatHandle(rawHandle) : '';
            const displayName = p.displayName || handleText || (p.isMe ? 'You' : 'Member');
            const isMe = Boolean(p.isMe);
            return btnEl('chat-group-member-row', '', () => openProfileByIdentity({
              peerId: isMe ? (appState.localPeerId || 'local') : (p.peerId || ''),
              rootId: p.rootId || '',
              handle: rawHandle,
              displayName,
              avatarDataUrl: p.avatarDataUrl || null,
            }), { attrs: { role: 'listitem' } }, [
              buildAvatarNode({
                name: displayName,
                handle: rawHandle,
                avatarDataUrl: p.avatarDataUrl,
                avatarColorHex: p.avatarColorHex,
                peerId: p.peerId || rawHandle || displayName,
                sizeClass: 'avatar-sm',
                isOnline: Boolean(p.isOnline),
              }),
              el('div', { className: 'chat-group-member-meta' }, [
                el('div', { className: 'chat-group-member-name-row' }, [
                  el('span', { className: 'chat-group-member-name', text: displayName }),
                  isMe ? el('span', { className: 'chat-group-you-pill', text: 'You' }) : null,
                ]),
                handleText ? el('span', { className: 'chat-group-member-handle' }, buildHandleSpan(rawHandle, p.shortTag)) : null,
              ]),
            ]);
          });
          panelEl.appendChild(el('div', { className: 'chat-group-members-list', attrs: { role: 'list' } }, rows));
        }
      }
    }
  }

  function setReplyTarget(msg) {
    const convId = String(appState.activeChannel || '').trim();
    if (!convId || !msg || msg.isDeleted === true || !msg.id) return;
    if (chatComposerMode.mode === 'editing') {
      exitChatEditMode({ restorePreEditDraft: true });
    }
    activeChatReactionTargetId = null;
    const replyId = String(msg.id).trim() || null;
    activeReplyToId = replyId;
    chatComposerMode = {
      conversationId: convId,
      mode: replyId ? 'replying' : 'idle',
      targetMessageId: replyId,
      preEditDraft: null,
    };
    const isMine = Boolean(msg.isFromMe);
    const senderName = isMine
      ? (appState.localProfile?.displayName || 'You')
      : (msg.senderDisplayName || formatHandle(msg.senderHandle));
    const peer = (msg.senderPeerId && appState.peers?.[msg.senderPeerId]) || null;
    const banner = byId('chat-reply-banner');
    const txt = byId('chat-reply-text');
    if (banner && txt) {
      txt.replaceChildren(
        document.createTextNode('Replying to '),
        btnEl('inline-profile-link', senderName, (e) => {
          e.stopPropagation();
          openProfileByIdentity({
            peerId: isMine ? (appState.localPeerId || 'local') : (msg.senderPeerId || ''),
            rootId: isMine ? (appState.localRootId || '') : (msg.senderRootId || ''),
            handle: isMine ? appState.localHandle : (msg.senderHandle || ''),
            displayName: senderName,
            avatarDataUrl: isMine ? (appState.localProfile?.avatarDataUrl || null) : (msg.senderAvatarDataUrl || peer?.avatarDataUrl || null),
            avatarColorHex: isMine ? (appState.localProfile?.avatarColorHex || null) : (msg.avatarColorHex || msg.senderAvatarColorHex || peer?.avatarColorHex || null),
          });
        }),
        document.createTextNode(`: "${(msg.body || msg.mediaFilename || (msg.sharedPost ? 'Shared post' : 'Attachment')).slice(0, 56)}"`),
      );
      banner.hidden = false;
    }
    renderChat();
    byId('chat-input')?.focus();
  }

  async function toggleChatMessageReaction(messageId, emoji) {
    if (!messageId || !emoji || String(messageId).startsWith('opt-')) return;
    const myEpoch = sessionEpoch;
    activeChatReactionTargetId = null;
    const msg = (appState.chatMessages || []).find((m) => m?.id === messageId) || null;
    const prevReactions = msg && msg.reactions && typeof msg.reactions === 'object' ? { ...msg.reactions } : {};
    const prevMyReactions = msg && Array.isArray(msg.myReactions) ? [...msg.myReactions] : [];
    const seq = nextOptimisticOverrideSeq();
    if (msg) {
      const had = prevMyReactions.includes(emoji);
      const nextMy = had ? prevMyReactions.filter((e) => e !== emoji) : [...prevMyReactions, emoji];
      const nextCounts = { ...prevReactions };
      const curCount = Math.max(0, Number(nextCounts[emoji] || 0));
      if (had) {
        if (curCount <= 1) delete nextCounts[emoji];
        else nextCounts[emoji] = curCount - 1;
      } else {
        nextCounts[emoji] = curCount + 1;
      }
      msg.myReactions = nextMy;
      msg.reactions = nextCounts;
      pendingChatReactionOverrides.set(messageId, {
        reactions: nextCounts,
        myReactions: nextMy,
        seq,
        minRefreshGen: null,
      });
      renderChat();
    }
    const res = await invokeIpc('chat_react', { messageId, emoji });
    if (sessionEpoch !== myEpoch) return;
    if (res?.ok === false) {
      if (clearOverrideIfSeqMatches(pendingChatReactionOverrides, messageId, seq) && msg) {
        msg.reactions = prevReactions;
        msg.myReactions = prevMyReactions;
        renderChat();
      }
      showToast(sanitizeUserError(res.error, 'Could not react to message.'));
      return;
    }
    markOverrideCommitted(pendingChatReactionOverrides, messageId, seq);
    if (msg && (pendingChatReactionOverrides.get(messageId)?.seq === seq || !pendingChatReactionOverrides.has(messageId))) {
      if (res?.reactions) msg.reactions = res.reactions;
      if (Array.isArray(res?.myReactions)) msg.myReactions = res.myReactions;
    }
    await refreshState();
  }

  function renderChat() {
    const inboxHeader = byId('chat-inbox-header'), chatFilterTabs = byId('chat-filter-tabs'), threadHeader = byId('chat-thread-header'), inboxListEl = byId('chat-inbox-list');
    const listEl = byId('chat-messages-list'), composerForm = byId('chat-composer-form'), threadTitleEl = byId('chat-thread-title');
    const threadAvatarSlotEl = byId('chat-thread-avatar-slot'), threadOnlineEl = byId('chat-thread-online-indicator');
    const threadMoreBtn = byId('chat-thread-more-btn');
    const chatEventFocusBtn = byId('chat-event-focus-btn');
    const restrictionNoticeEl = byId('chat-restriction-notice');
    if (!listEl) return;
    const channel = appState.activeChannel || '';
    if (appState.activeThreadOpen && !channel) appState.activeThreadOpen = false;
    const threadOpen = Boolean(appState.activeThreadOpen && channel);
    if (inboxHeader) inboxHeader.hidden = threadOpen;
    if (chatFilterTabs) chatFilterTabs.hidden = threadOpen;
    if (threadHeader) threadHeader.hidden = !threadOpen;
    if (inboxListEl) inboxListEl.hidden = threadOpen;
    listEl.hidden = !threadOpen;
    if (composerForm) composerForm.hidden = !threadOpen;
    if (!threadOpen) {
      if (restrictionNoticeEl) restrictionNoticeEl.hidden = true;
      if (chatEventFocusBtn) chatEventFocusBtn.hidden = true;
      renderGroupMembersControls(null, { isGroupConv: false, isEventConv: false });
      if (inboxListEl) renderChatInbox(inboxListEl);
      return;
    }

    const activeConv = findConversationById(channel);
    const activeTitle = resolveConversationTitle(activeConv) || channel;
    const isEventConv = isEventConversation(activeConv);
    const isGroupConv = isGroupConversation(activeConv);
    const isDmConv = Boolean(getConversationChannelKind(activeConv) === 'dm' && !isEventConv && !isGroupConv);
    if (chatEventFocusBtn) chatEventFocusBtn.hidden = !isEventConv;
    const isDraft = Boolean(!activeConv || activeConv === appState.draftConversation);
    const isArchived = Boolean(activeConv?.isArchived);
    const dmPartnerPeer = isDmConv
      ? findKnownPeer({
        rootId: activeConv?.partnerRootId || '',
        peerId: activeConv?.partnerPeerId || '',
        handle: activeConv?.partnerHandle || '',
      })
      : null;
    const partnerRestrictionTier = Number(activeConv?.partnerRestrictionTier ?? dmPartnerPeer?.restrictionTier ?? 0);
    if (restrictionNoticeEl) {
      restrictionNoticeEl.hidden = !(isDmConv && partnerRestrictionTier >= 2);
    }

    if (threadAvatarSlotEl) {
      threadAvatarSlotEl.replaceChildren();
      if (isDmConv) {
        threadAvatarSlotEl.appendChild(btnEl('chat-avatar-btn', '', () => openProfileByIdentity({
          peerId: activeConv.partnerPeerId || '',
          rootId: activeConv.partnerRootId || '',
          handle: activeConv.partnerHandle || '',
          displayName: activeTitle,
          avatarDataUrl: activeConv.avatarDataUrl || null,
          avatarColorHex: activeConv.avatarColorHex || null,
        }), { attrs: { 'aria-label': `View ${activeTitle}'s profile` } },
          buildAvatarNode({ name: activeTitle, handle: activeConv.partnerHandle || activeTitle, avatarDataUrl: activeConv.avatarDataUrl, avatarColorHex: activeConv.avatarColorHex, peerId: activeConv.partnerPeerId || activeConv.id, sizeClass: 'avatar-sm', isOnline: Boolean(activeConv.isOnline) })
        ));
        threadAvatarSlotEl.hidden = false;
      } else threadAvatarSlotEl.hidden = true;
    }
    const backBtn = byId('chat-back-btn');
    if (backBtn) {
      const prev = effectiveBaseRoutePrevious();
      if (!prev || (prev.type === 'tab' && prev.tab === 'chat')) {
        backBtn.textContent = '← All Messages';
      } else {
        backBtn.textContent = `← Back to ${navRouteBackLabel(prev)}`;
      }
    }
    if (threadTitleEl) {
      threadTitleEl.textContent = isEventConv ? `📅 ${activeTitle}` : activeTitle;
      if (isDmConv) {
        threadTitleEl.title = `View ${activeTitle}'s profile`;
        threadTitleEl.removeAttribute('aria-expanded');
      } else if (isEventConv) {
        threadTitleEl.title = 'View event';
        threadTitleEl.removeAttribute('aria-expanded');
      } else if (isGroupConv) {
        threadTitleEl.title = groupMembersExpanded ? 'Hide members' : 'Show members';
        threadTitleEl.setAttribute('aria-expanded', groupMembersExpanded ? 'true' : 'false');
      } else {
        threadTitleEl.title = '';
        threadTitleEl.removeAttribute('aria-expanded');
      }
    }
    if (threadOnlineEl) threadOnlineEl.hidden = isGroupConv || isEventConv || !Boolean(activeConv?.isOnline);
    renderGroupMembersControls(activeConv, { isGroupConv, isEventConv });

    if (threadMoreBtn) {
      threadMoreBtn.hidden = !activeConv || (isDraft && !isDmConv);
    }

    listEl.replaceChildren();
    const messages = (appState.chatMessages || []).filter((m) => (m.channel || m.channelId) === channel);
    if (messages.length === 0) { listEl.appendChild(el('div', { className: 'feed-empty-state' }, el('p', { text: 'No messages yet' }))); return; }

    messages.forEach((msg) => {
      const isMine = Boolean(msg.isFromMe);
      const isDeleted = msg.isDeleted === true;
      const senderName = isMine ? (appState.localProfile?.displayName || 'You') : (msg.senderDisplayName || formatHandle(msg.senderHandle));
      const peer = (msg.senderPeerId && appState.peers?.[msg.senderPeerId]) || null;
      const onSenderProfile = (e) => {
        e.stopPropagation();
        openProfileByIdentity({
          peerId: isMine ? (appState.localPeerId || 'local') : (msg.senderPeerId || ''),
          rootId: isMine ? (appState.localRootId || '') : (msg.senderRootId || ''),
          handle: isMine ? appState.localHandle : (msg.senderHandle || ''),
          displayName: senderName,
          avatarDataUrl: isMine ? (appState.localProfile?.avatarDataUrl || null) : (msg.senderAvatarDataUrl || peer?.avatarDataUrl || null),
          avatarColorHex: isMine ? (appState.localProfile?.avatarColorHex || null) : (msg.avatarColorHex || msg.senderAvatarColorHex || peer?.avatarColorHex || null),
        });
      };

      let sharedCard = null;
      if (!isDeleted && msg.sharedPost) {
        const sp = msg.sharedPost;
        const spDeleted = sp.isDeleted === true;
        const spName = sp.displayName || formatHandle(sp.handle);
        const onSharedAuthorClick = (e) => {
          e.stopPropagation();
          openProfileByIdentity({
            peerId: sp.peerId || '',
            rootId: sp.originRootId || sp.rootId || '',
            handle: sp.handle || '',
            displayName: spName,
            avatarDataUrl: sp.avatarDataUrl || null,
            avatarColorHex: sp.avatarColorHex || null,
          });
        };
        const spBodyEl = spDeleted
          ? el('p', { className: 'quoted-post-body is-deleted', text: sp.parentPostId ? 'Reply deleted' : 'Post deleted' })
          : (sp.body?.trim() ? appendRichBodySpans(el('p', { className: 'quoted-post-body' }), sp.bodySpans, sp.body) : null);
        const openShared = (e) => { e.stopPropagation(); void openPostThreadById(sp.id, sp); };
        sharedCard = el('div', {
          className: 'shared-post-card',
          tabIndex: 0,
          attrs: { role: 'button' },
          on: {
            click: openShared,
            keydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openShared(e); } },
          },
        }, [
          el('div', { className: 'quoted-post-head' }, [
            btnEl('quoted-post-author inline-profile-btn', spName, onSharedAuthorClick),
            btnEl('quoted-post-meta inline-profile-btn', '', onSharedAuthorClick, {}, buildHandleSpan(sp.handle, sp.shortTag || sp.authorShortTag)),
          ]),
          spBodyEl,
          !spDeleted ? buildMediaElement(sp.mediaDataUrl, sp.mediaUri, sp) : null,
          el('span', { className: 'shared-post-tap-hint', text: 'Tap to view post' }),
        ]);
      }

      const repliedMsg = !isDeleted && msg.replyToId ? messages.find((m) => m.id === msg.replyToId) : null;
      const replyPreview = !isDeleted ? (msg.replyPreviewText || (repliedMsg ? (repliedMsg.body || repliedMsg.mediaFilename || (repliedMsg.sharedPost ? 'Shared post' : 'Attachment')) : null)) : null;
      let replyQuoteEl = null;
      if (!isDeleted && (msg.replyToId || replyPreview)) {
        const replyIsDeleted = msg.replyIsDeleted === true;
        const rSenderName = msg.replySenderDisplayName
          || (repliedMsg
            ? (repliedMsg.isFromMe ? (appState.localProfile?.displayName || 'You') : (repliedMsg.senderDisplayName || formatHandle(repliedMsg.senderHandle)))
            : (replyIsDeleted ? 'Message' : 'Reply'));
        const rPreviewStr = String(replyPreview || (replyIsDeleted ? 'Message deleted' : 'Attachment')).slice(0, 120);
        const jumpToReplied = (e) => {
          e.stopPropagation();
          if (!msg.replyToId) return;
          const targetRow = listEl.querySelector(`.chat-row[data-message-id="${CSS.escape(String(msg.replyToId))}"]`);
          if (targetRow) {
            targetRow.scrollIntoView({ behavior: 'smooth', block: 'center' });
            targetRow.classList.add('is-reply-highlighted');
            setTimeout(() => targetRow.classList.remove('is-reply-highlighted'), 1500);
          }
        };
        replyQuoteEl = el('button', {
          type: 'button',
          className: 'chat-reply-quote',
          on: { click: jumpToReplied },
        }, [
          el('span', { className: 'chat-reply-quote-sender', text: rSenderName }),
          el('span', {
            className: replyIsDeleted ? 'chat-reply-quote-preview is-deleted' : 'chat-reply-quote-preview',
            text: rPreviewStr,
          }),
        ]);
      }

      const counts = !isDeleted ? (msg.reactions || {}) : {};
      const myReacts = !isDeleted && Array.isArray(msg.myReactions) ? msg.myReactions : [];
      const activeReactions = Object.entries(counts).filter(([, c]) => Number(c) > 0).sort(([a], [b]) => a.localeCompare(b));
      const hasReactions = !isDeleted && activeReactions.length > 0;
      const toggleChatReact = (emoji) => toggleChatMessageReaction(msg.id, emoji);
      const fallbackTime = (typeof msg.spacetimeTimeLabel === 'string' && msg.spacetimeTimeLabel.trim())
        ? msg.spacetimeTimeLabel.trim()
        : (msg.relativeTime || '');
      const timeLabel = formatLocalChatTime(msg.displayTimestampMs || msg.timestampMs, fallbackTime);
      const footerTimeText = isDeleted ? timeLabel : (msg.isEdited === true ? `Edited · ${timeLabel}` : timeLabel);
      const receiptSvg = (isMine && !isDeleted) ? buildSignalReceiptSvg(msg.deliveryStatus || msg.receiptStatus) : null;
      const receiptIcon = receiptSvg
        ? btnEl('chat-receipt-trigger', '', (e) => {
          e.stopPropagation();
          openReceiptInfoDialog(msg);
        }, { attrs: { type: 'button', 'aria-label': 'View message delivery info' } }, receiptSvg)
        : null;
      const bubbleFooter = (footerTimeText || receiptIcon)
        ? el('div', { className: 'chat-bubble-footer' }, [
          footerTimeText ? el('span', { className: 'chat-bubble-time', text: footerTimeText }) : null,
          receiptIcon,
        ])
        : null;
      const chatAttachmentEl = !isDeleted ? buildChatAttachmentElement(msg) : null;
      const captionEl = !isDeleted && msg.body?.trim()
        ? appendRichBodySpans(el('div', { className: 'chat-bubble-caption' }), msg.bodySpans, msg.body)
        : null;
      let suppressSwipeClickUntil = 0;
      const bubbleEl = el('div', {
        className: isDeleted ? 'chat-bubble is-deleted' : 'chat-bubble',
        on: !isDeleted ? {
          click: (e) => {
            if (Date.now() < suppressSwipeClickUntil) {
              e.stopPropagation();
              return;
            }
            if (e.target.closest('.shared-post-card') || e.target.closest('.chat-file-card') || e.target.closest('.mention-link') || e.target.closest('.chat-reply-quote') || e.target.closest('.chat-receipt-trigger')) return;
            activeChatReactionTargetId = activeChatReactionTargetId === msg.id ? null : msg.id;
            renderChat();
          },
          dblclick: (e) => {
            if (e.target.closest('button, a, video, audio')) return;
            e.preventDefault();
            e.stopPropagation();
            setReplyTarget(msg);
          },
        } : undefined,
      }, isDeleted ? [
        el('div', { className: 'chat-deleted-text', text: 'Message deleted' }),
        bubbleFooter,
      ] : [
        replyQuoteEl,
        sharedCard,
        chatAttachmentEl,
        captionEl,
        bubbleFooter,
      ]);
      if (!isDeleted) {
        let swipePointerId = null;
        let swipeStartX = 0;
        let swipeStartY = 0;
        let swiping = false;
        let swipeVerticalLocked = false;
        let swipeArmed = false;
        const resetBubbleSwipe = () => {
          swipePointerId = null;
          swiping = false;
          swipeVerticalLocked = false;
          swipeArmed = false;
          bubbleEl.classList.remove('is-swiping', 'is-swipe-armed');
          bubbleEl.style.removeProperty('--swipe-x');
        };
        bubbleEl.addEventListener('pointerdown', (e) => {
          if (e.pointerType !== 'touch') return;
          if (e.target.closest('button, a, video, audio')) return;
          swipePointerId = e.pointerId;
          swipeStartX = e.clientX;
          swipeStartY = e.clientY;
          swiping = false;
          swipeVerticalLocked = false;
          swipeArmed = false;
        });
        bubbleEl.addEventListener('pointermove', (e) => {
          if (swipePointerId === null || e.pointerId !== swipePointerId) return;
          const dx = e.clientX - swipeStartX;
          const dy = e.clientY - swipeStartY;
          if (!swiping && !swipeVerticalLocked) {
            if (Math.abs(dy) > 12 && Math.abs(dy) > Math.abs(dx)) {
              swipeVerticalLocked = true;
              return;
            }
            if (Math.abs(dx) > 12 && Math.abs(dx) > Math.abs(dy) * 1.15) {
              swiping = true;
              try { bubbleEl.setPointerCapture?.(e.pointerId); } catch { /* ignore */ }
            }
          }
          if (!swiping) return;
          const clamped = Math.max(-72, Math.min(72, dx * 0.78));
          bubbleEl.classList.add('is-swiping');
          bubbleEl.style.setProperty('--swipe-x', `${Math.round(clamped)}px`);
          const nowArmed = Math.abs(dx) > 56;
          if (nowArmed !== swipeArmed) {
            swipeArmed = nowArmed;
            bubbleEl.classList.toggle('is-swipe-armed', nowArmed);
          }
        });
        const finishSwipe = (e, cancelled = false) => {
          if (swipePointerId === null || e.pointerId !== swipePointerId) return;
          const dx = e.clientX - swipeStartX;
          const shouldReply = !cancelled && swiping && Math.abs(dx) > 56;
          const wasSwiping = swiping;
          resetBubbleSwipe();
          if (wasSwiping) suppressSwipeClickUntil = Date.now() + 260;
          if (shouldReply) setReplyTarget(msg);
        };
        bubbleEl.addEventListener('pointerup', (e) => finishSwipe(e, false));
        bubbleEl.addEventListener('pointercancel', (e) => finishSwipe(e, true));
      }
      const reactionBar = hasReactions ? el('div', { className: 'msg-reaction-bar' }, activeReactions.map(([emoji, count]) => {
        const active = myReacts.includes(emoji);
        const pillText = Number(count) > 1 ? `${emoji} ${Number(count)}` : emoji;
        return btnEl(active ? 'chat-react-pill is-active' : 'chat-react-pill', pillText, (e) => {
          e.stopPropagation();
          void toggleChatReact(emoji);
        });
      })) : null;
      const incomingAvatarBtn = !isMine
        ? btnEl('chat-avatar-btn', '', onSenderProfile, { attrs: { 'aria-label': `View ${senderName}'s profile` } },
          buildAvatarNode({ name: senderName, handle: msg.senderHandle, avatarDataUrl: msg.senderAvatarDataUrl || peer?.avatarDataUrl, avatarColorHex: msg.avatarColorHex || msg.senderAvatarColorHex || peer?.avatarColorHex, peerId: msg.senderPeerId || msg.senderHandle, sizeClass: 'avatar-sm', isOnline: Boolean(peer?.isLiveOnline ?? peer?.isOnline) })
        )
        : null;
      const quickReplyBtn = (!isDeleted && !String(msg.id || '').startsWith('opt-'))
        ? btnEl('chat-quick-reply-btn', '↩', (e) => {
          e.stopPropagation();
          setReplyTarget(msg);
        }, { title: 'Reply', attrs: { 'aria-label': 'Reply' } })
        : null;
      const bubbleRow = el('div', { className: hasReactions ? 'chat-bubble-row has-reactions' : 'chat-bubble-row' }, isMine ? [
        quickReplyBtn,
        bubbleEl,
      ] : [
        incomingAvatarBtn,
        bubbleEl,
        quickReplyBtn,
      ]);
      const quickReactions = Array.isArray(appState.emojiPreferences?.quickReactions) && appState.emojiPreferences.quickReactions.length > 0
        ? appState.emojiPreferences.quickReactions
        : DEFAULT_SIGNAL_QUICK_REACTIONS;
      const pickerEl = (!isDeleted && activeChatReactionTargetId === msg.id) ? el('div', { className: 'chat-reaction-picker' }, [
        ...quickReactions.map((emoji) => {
          const selected = myReacts.includes(emoji);
          return btnEl(selected ? 'chat-picker-emoji is-selected' : 'chat-picker-emoji', emoji, (e) => {
            e.stopPropagation();
            void toggleChatReact(emoji);
          });
        }),
        btnEl('chat-picker-more', '•••', (e) => {
          e.stopPropagation();
          void openEmojiPickerDialog(msg.id);
        }, { title: 'More reactions', attrs: { 'aria-label': 'More reactions' } }),
        btnEl('chat-reply-trigger', 'Reply', () => {
          setReplyTarget(msg);
        }),
        isMine ? btnEl('chat-info-trigger', 'Info', () => {
          activeChatReactionTargetId = null;
          openReceiptInfoDialog(msg);
        }) : null,
        isMine && msg.canEdit === true ? btnEl('chat-edit-trigger', 'Edit', () => {
          enterChatEditMode(msg);
        }) : null,
        isMine && msg.canDelete === true ? btnEl('chat-delete-trigger', 'Delete', () => {
          activeChatReactionTargetId = null;
          openContentDeleteDialog({ kind: 'chat', conversationId: channel, message: msg });
        }) : null,
        !isMine ? btnEl('chat-report-trigger', 'Report', () => {
          activeChatReactionTargetId = null;
          openReportDialog({
            targetKind: 'message',
            entityId: msg.id,
            actorRootId: msg.senderRootId || peer?.rootId || msg.senderPeerId || '',
            channelId: channel,
            targetLabel: senderName,
            message: msg,
          });
        }) : null,
      ]) : null;
      const showSenderName = !isMine && (isGroupConv || isEventConv);
      const col = el('div', { className: 'chat-bubble-col' }, [
        showSenderName ? btnEl('chat-sender-name chat-sender-btn', senderName, onSenderProfile) : null,
        bubbleRow,
        reactionBar,
        pickerEl,
      ]);
      const tsNum = Number(msg.timestampMs || 0);
      const rowDataset = { messageId: msg.id };
      if (tsNum > 0) rowDataset.timestampMs = String(tsNum);
      listEl.appendChild(el('div', {
        className: isMine ? 'chat-row is-mine' : 'chat-row',
        dataset: rowDataset,
      }, col));
    });
    if (appState.activeTab === 'chat' && appState.activeThreadOpen) {
      requestAnimationFrame(() => syncFocusState());
    }
  }

  // 14. Events View Renderer, Selective Invitees & Invite Dialog
  function renderCreateEventInviteesPicker() {
    const listEl = byId('gathering-invitees-list');
    if (!listEl) return;
    const prevChecked = new Map();
    listEl.querySelectorAll('.event-invitee-row').forEach((row) => {
      const cb = row.querySelector('.event-invitee-cb');
      const delCb = row.querySelector('.event-can-invite-cb');
      if (cb?.value && cb.checked) prevChecked.set(cb.value, Boolean(delCb?.checked));
    });
    listEl.replaceChildren();
    const friends = Object.values(appState.peers || {}).filter((p) => p && p.isFriend !== false).sort((a, b) =>
      String(a.displayName || a.handle || '').localeCompare(String(b.displayName || b.handle || ''))
    );
    if (friends.length === 0) {
      listEl.appendChild(el('p', { className: 'field-help', text: 'Add friends first to invite them directly.' }));
      return;
    }
    friends.forEach((f) => {
      const pid = f.id || f.peerId;
      const name = f.displayName || formatHandle(f.handle);
      const isChecked = prevChecked.has(pid);
      const canInviteChecked = Boolean(prevChecked.get(pid));
      const delCb = el('input', {
        type: 'checkbox',
        className: 'event-can-invite-cb',
        checked: canInviteChecked,
        disabled: !isChecked,
      });
      const delWrap = el('label', { className: 'event-can-invite-label', hidden: !isChecked }, [
        delCb,
        el('span', { text: 'Can invite others' }),
      ]);
      const mainCb = el('input', {
        type: 'checkbox',
        className: 'event-invitee-cb',
        value: pid,
        checked: isChecked,
        dataset: { handle: f.handle || '' },
        on: {
          change: (e) => {
            const on = Boolean(e.currentTarget.checked);
            delWrap.hidden = !on;
            delCb.disabled = !on;
            if (!on) delCb.checked = false;
          },
        },
      });
      listEl.appendChild(el('div', { className: 'event-invitee-row' }, [
        el('label', { className: 'event-invitee-main' }, [
          mainCb,
          buildAvatarNode({ name, handle: f.handle, avatarDataUrl: f.avatarDataUrl, avatarColorHex: f.avatarColorHex, peerId: pid, sizeClass: 'avatar-xs', isOnline: Boolean(f.isLiveOnline ?? f.isOnline) }),
          el('span', { className: 'event-invitee-meta' }, [
            el('span', { className: 'event-invitee-name', text: name }),
            el('span', { className: 'event-invitee-handle' }, buildHandleSpan(f.handle, f.shortTag)),
          ]),
        ]),
        delWrap,
      ]));
    });
  }

  function openGatheringInviteDialog(evt) {
    const dialog = byId('gathering-invite-dialog');
    const listEl = byId('gathering-invite-list');
    const subEl = byId('gathering-invite-subtitle');
    const statusEl = byId('gathering-invite-status');
    const submitBtn = byId('gathering-invite-submit-btn');
    if (!dialog || !listEl || !evt) return;
    activeInviteTargetEvent = evt;
    bindModalOpenToken('gathering-invite-dialog', 'gathering_invite', evt.eventId || evt.id || '', evt);
    if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }
    const isHost = evt.isHost === true;
    if (subEl) {
      subEl.textContent = isHost
        ? `Invite friends to "${evt.title}". You can also allow guests to invite others.`
        : `Invite friends to "${evt.title}".`;
    }
    const existingIds = new Set();
    const existingHandles = new Set();
    const registerExisting = (a) => {
      if (!a) return;
      if (a.peerId) existingIds.add(String(a.peerId).toLowerCase());
      if (a.rootId) existingIds.add(String(a.rootId).toLowerCase());
      const nh = normalizeHandleForLookup(a.handle || '');
      if (nh) existingHandles.add(nh);
    };
    (evt.attendees || []).forEach(registerExisting);
    (evt.goingAttendees || []).forEach(registerExisting);
    (evt.maybeAttendees || []).forEach(registerExisting);
    (evt.notGoingAttendees || []).forEach(registerExisting);
    (evt.invitedAttendees || []).forEach(registerExisting);
    if (evt.hostPeerId) existingIds.add(String(evt.hostPeerId).toLowerCase());
    if (evt.hostRootId) existingIds.add(String(evt.hostRootId).toLowerCase());
    if (evt.hostHandle) existingHandles.add(normalizeHandleForLookup(evt.hostHandle));

    const eligibleFriends = Object.values(appState.peers || []).filter((p) => {
      const pid = String(p.id || p.peerId || '').toLowerCase();
      const rid = String(p.rootId || '').toLowerCase();
      const nh = normalizeHandleForLookup(p.handle || '');
      return !(pid && existingIds.has(pid)) && !(rid && existingIds.has(rid)) && !(nh && existingHandles.has(nh));
    }).sort((a, b) => String(a.displayName || a.handle || '').localeCompare(String(b.displayName || b.handle || '')));

    listEl.replaceChildren();
    const updateSubmitEnabled = () => {
      if (!submitBtn) return;
      const n = listEl.querySelectorAll('.event-invitee-cb:checked').length;
      submitBtn.disabled = n === 0;
      submitBtn.textContent = n > 0 ? `Send Invites (${n})` : 'Send Invites';
    };

    if (eligibleFriends.length === 0) {
      listEl.appendChild(el('p', { className: 'field-help', text: 'All your friends are already invited to this event.' }));
      if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = 'Send Invites'; }
      dialog.showModal();
      return;
    }

    eligibleFriends.forEach((f) => {
      const pid = f.id || f.peerId;
      const name = f.displayName || formatHandle(f.handle);
      let delWrap = null;
      let delCb = null;
      if (isHost) {
        delCb = el('input', { type: 'checkbox', className: 'event-can-invite-cb', disabled: true });
        delWrap = el('label', { className: 'event-can-invite-label', hidden: true }, [
          delCb,
          el('span', { text: 'Can invite others' }),
        ]);
      }
      const mainCb = el('input', {
        type: 'checkbox',
        className: 'event-invitee-cb',
        value: pid,
        dataset: { handle: f.handle || '' },
        on: {
          change: (e) => {
            const on = Boolean(e.currentTarget.checked);
            if (delWrap && delCb) {
              delWrap.hidden = !on;
              delCb.disabled = !on;
              if (!on) delCb.checked = false;
            }
            updateSubmitEnabled();
          },
        },
      });
      listEl.appendChild(el('div', { className: 'event-invitee-row' }, [
        el('label', { className: 'event-invitee-main' }, [
          mainCb,
          buildAvatarNode({ name, handle: f.handle, avatarDataUrl: f.avatarDataUrl, avatarColorHex: f.avatarColorHex, peerId: pid, sizeClass: 'avatar-xs', isOnline: Boolean(f.isLiveOnline ?? f.isOnline) }),
          el('span', { className: 'event-invitee-meta' }, [
            el('span', { className: 'event-invitee-name', text: name }),
            el('span', { className: 'event-invitee-handle' }, buildHandleSpan(f.handle, f.shortTag)),
          ]),
        ]),
        delWrap,
      ]));
    });
    updateSubmitEnabled();
    dialog.showModal();
  }

  function syncEventsScopeTabs() {
    const wrap = byId('events-scope-tabs');
    if (!wrap) return;
    if (appState.activeEventsScope === 'local' && !appState.localBoardOptedIn) {
      appState.activeEventsScope = 'following';
    }
    wrap.querySelectorAll('.ring-tab').forEach((btn) => {
      const scope = btn.dataset.eventScope || '';
      if (scope === 'local') btn.hidden = !appState.localBoardOptedIn;
      const act = scope === (appState.activeEventsScope || 'following');
      btn.classList.toggle('is-active', act);
      btn.setAttribute('aria-selected', act ? 'true' : 'false');
    });
  }

  function syncCreateEventScopeControls() {
    const groupSel = byId('gathering-group-select');
    const localWrap = byId('gathering-local-wrap');
    const localCb = byId('gathering-local-checkbox');
    const inviteesFs = byId('gathering-invitees-fieldset');
    if (groupSel) {
      const prev = groupSel.value || '';
      groupSel.replaceChildren(el('option', { value: '', text: 'None (personal event)' }));
      (appState.groups || []).forEach((g) => {
        if (g?.id) groupSel.appendChild(el('option', { value: g.id, text: g.title || 'Group' }));
      });
      groupSel.value = Array.from(groupSel.options).some((o) => o.value === prev) ? prev : '';
    }
    if (localWrap) localWrap.hidden = !appState.localBoardOptedIn;
    if (localCb && !appState.localBoardOptedIn) localCb.checked = false;
    const isLocal = Boolean(appState.localBoardOptedIn && localCb?.checked);
    const hasGroup = Boolean(groupSel?.value);
    if (groupSel) groupSel.disabled = isLocal;
    if (localCb) localCb.disabled = hasGroup;
    if (inviteesFs) inviteesFs.hidden = isLocal || hasGroup;
  }

  function eventMatchesScope(evt, scope) {
    if (!evt) return false;
    if (scope === 'local') return Boolean(appState.localBoardOptedIn && evt.isLocal === true);
    if (evt.isLocal) return false;
    if (scope === 'friends') {
      if (evt.isHost || evt.parentGroupId || evt.ring === 'RING_FRIENDS') return true;
      const hPid = evt.hostPeerId || '';
      const hRid = evt.hostRootId || '';
      return Object.values(appState.peers || {}).some((p) => p && p.isFriend !== false && ((hPid && (p.id === hPid || p.peerId === hPid)) || (hRid && p.rootId === hRid)));
    }
    return true;
  }

  function renderGatherings() {
    const eventsBackBtn = byId('events-back-btn');
    if (eventsBackBtn) {
      const cur = effectiveBaseNavRoute();
      const prev = effectiveBaseRoutePrevious();
      const showEventsBack = cur?.type === 'eventFocus' && Boolean(prev);
      eventsBackBtn.hidden = !showEventsBack;
      if (showEventsBack) eventsBackBtn.textContent = `← Back to ${navRouteBackLabel(prev)}`;
    }
    const listEl = byId('gatherings-list');
    if (!listEl) return;
    listEl.replaceChildren();
    const allEvents = Array.isArray(appState.gatherings) ? appState.gatherings : [];
    if (appState.focusedEventId) {
      const focusedEvt = allEvents.find((ev) => String(ev.eventId || ev.id || '') === String(appState.focusedEventId));
      if (focusedEvt && !eventMatchesScope(focusedEvt, appState.activeEventsScope)) {
        appState.activeEventsScope = (focusedEvt.isLocal && appState.localBoardOptedIn) ? 'local' : 'following';
        syncEventsScopeTabs();
      }
    }
    const events = allEvents.filter((evt) => eventMatchesScope(evt, appState.activeEventsScope || 'following'));
    if (events.length === 0) {
      listEl.appendChild(el('div', { className: 'feed-empty-state', text: appState.activeEventsScope === 'local' ? 'No nearby events yet.' : 'No events yet.' }));
      return;
    }
    let focusedCardEl = null;
    events.forEach((evt, idx) => {
      const eventId = evt.eventId || evt.id;
      const eventKey = String(eventId || '');
      const hostName = evt.hostDisplayName || formatHandle(evt.hostHandle || evt.creatorHandle);
      const isHost = evt.isHost === true;
      const isDeleted = evt.isDeleted === true;
      const goingAttendees = Array.isArray(evt.goingAttendees) ? evt.goingAttendees : [];
      const maybeAttendees = Array.isArray(evt.maybeAttendees) ? evt.maybeAttendees : [];
      const notGoingAttendees = Array.isArray(evt.notGoingAttendees) ? evt.notGoingAttendees : [];
      const invitedAttendees = Array.isArray(evt.invitedAttendees) ? evt.invitedAttendees : [];
      const checkedInAttendees = Array.isArray(evt.checkedInAttendees) ? evt.checkedInAttendees : [];
      const checkinEnabled = evt.checkinEnabled === true;
      const myCheckedIn = evt.myCheckedIn === true;
      const checkedInCount = typeof evt.checkedInCount === 'number' ? evt.checkedInCount : checkedInAttendees.length;
      const checkedInIdSet = new Set();
      checkedInAttendees.forEach((ca) => {
        if (ca?.rootId) checkedInIdSet.add(String(ca.rootId).toLowerCase());
        if (ca?.peerId) checkedInIdSet.add(String(ca.peerId).toLowerCase());
      });
      const goingCount = typeof evt.goingCount === 'number' ? evt.goingCount : goingAttendees.length;
      const rawMyRsvp = String(evt.myRsvp || '').trim().toLowerCase();
      const myRsvpNorm = (rawMyRsvp === 'going' || rawMyRsvp === 'maybe' || rawMyRsvp === 'not_going')
        ? rawMyRsvp
        : '';
      const isDeclined = myRsvpNorm === 'not_going' && !isHost && !isDeleted;
      const isFocused = Boolean(appState.focusedEventId && String(appState.focusedEventId) === eventKey);
      const startsText = formatLocalEventTime(evt.startsUnixS, evt.startsLabel) || 'Upcoming';

      if (isDeclined && !expandedDeclinedEventIds.has(eventKey) && !isFocused) {
        listEl.appendChild(el('article', {
          className: 'event-card event-card-declined-collapsed',
          dataset: { eventId },
        }, [
          btnEl('event-declined-bar', '', () => {
            expandedDeclinedEventIds.add(eventKey);
            renderGatherings();
          }, {
            attrs: { 'aria-expanded': 'false' },
          }, [
            el('span', { className: 'event-declined-main' }, [
              el('span', { className: 'event-declined-title', text: evt.title }),
              el('span', { className: 'event-declined-meta', text: `${startsText} · Not going` }),
            ]),
            el('span', { className: 'event-declined-chevron', text: '▾', attrs: { 'aria-hidden': 'true' } }),
          ]),
        ]));
        return;
      }

      const rawVenue = evt.revealedVenue || evt.venueRevealed || '';
      const cleanVenue = String(rawVenue).replace(/^📍\s*/, '').trim();
      const unlocked = (myRsvpNorm === 'going' || isHost) && Boolean(cleanVenue);
      const convId = evt.conversationId || evt.chatChannelId || `draft:evt:${String(eventId)}`;
      const deadlinePassed = evt.deadlinePassed === true;
      const canRsvpMaybe = typeof evt.canRsvpMaybe === 'boolean' ? evt.canRsvpMaybe : (!deadlinePassed && !isHost);
      const deadlineUnixS = Number(evt.rsvpDeadlineUnixS || 0) || (Number(evt.rsvpDeadlineMs || 0) > 0 ? Math.floor(Number(evt.rsvpDeadlineMs) / 1000) : 0);

      const rsvpActionKey = `event-rsvp:${eventKey}`;
      const deleteEventActionKey = `delete:gathering:${eventKey}`;

      const sendRsvp = async (status) => {
        if (myRsvpNorm === status || isActionInFlight(rsvpActionKey) || isActionInFlight(deleteEventActionKey)) return;
        await runExclusiveAction(rsvpActionKey, null, async (myEpoch) => {
          const prevSnapshot = {
            myRsvp: evt.myRsvp,
            goingCount: evt.goingCount,
            goingAttendees: [...goingAttendees],
            maybeAttendees: [...maybeAttendees],
            notGoingAttendees: [...notGoingAttendees],
            invitedAttendees: [...invitedAttendees],
          };
          const localRid = String(appState.localRootId || '').toLowerCase();
          const localPid = String(appState.localPeerId || '').toLowerCase();
          const isMeAtt = (a) => Boolean(
            a && (a.isMe === true
              || (localRid && String(a.rootId || '').toLowerCase() === localRid)
              || (localPid && String(a.peerId || '').toLowerCase() === localPid)),
          );
          const existingMe = [...goingAttendees, ...maybeAttendees, ...notGoingAttendees, ...invitedAttendees].find(isMeAtt);
          const meEntry = existingMe
            ? { ...existingMe, status, isMe: true }
            : {
              peerId: appState.localPeerId || 'local',
              rootId: appState.localRootId || '',
              handle: appState.localHandle || '@you',
              shortTag: appState.localProfile?.shortTag || '',
              displayName: appState.localProfile?.displayName || 'You',
              avatarDataUrl: appState.localProfile?.avatarDataUrl || null,
              avatarColorHex: appState.localProfile?.avatarColorHex || null,
              initials: appState.localProfile?.initials || '',
              isOnline: true,
              isMe: true,
              status,
            };
          const nextGoing = goingAttendees.filter((a) => !isMeAtt(a));
          const nextMaybe = maybeAttendees.filter((a) => !isMeAtt(a));
          const nextNotGoing = notGoingAttendees.filter((a) => !isMeAtt(a));
          const nextInvited = invitedAttendees.filter((a) => !isMeAtt(a));
          if (status === 'going') nextGoing.push(meEntry);
          else if (status === 'maybe') nextMaybe.push(meEntry);
          else if (status === 'not_going') nextNotGoing.push(meEntry);

          const seq = nextOptimisticOverrideSeq();
          evt.myRsvp = status;
          evt.goingAttendees = nextGoing;
          evt.maybeAttendees = nextMaybe;
          evt.notGoingAttendees = nextNotGoing;
          evt.invitedAttendees = nextInvited;
          evt.goingCount = nextGoing.length;
          if (status === 'not_going') expandedDeclinedEventIds.delete(eventKey);
          pendingRsvpOverrides.set(eventKey, {
            status,
            goingCount: nextGoing.length,
            goingAttendees: nextGoing,
            maybeAttendees: nextMaybe,
            notGoingAttendees: nextNotGoing,
            invitedAttendees: nextInvited,
            seq,
            minRefreshGen: null,
          });
          renderGatherings();

          const res = await invokeIpc('gathering_rsvp', { eventId, status });
          if (sessionEpoch !== myEpoch) return;
          if (res?.ok === false) {
            if (clearOverrideIfSeqMatches(pendingRsvpOverrides, eventKey, seq)) {
              Object.assign(evt, prevSnapshot);
            }
            showToast(sanitizeUserError(res.error, 'Could not update RSVP.'));
            return;
          }
          markOverrideCommitted(pendingRsvpOverrides, eventKey, seq);
          await refreshState();
        });
        renderGatherings();
      };

      const rsvpBusy = isActionInFlight(rsvpActionKey) || isActionInFlight(deleteEventActionKey);
      const showRsvpChoices = !isHost && evt.showRsvpChoices !== false;
      const rsvpSegmentedEl = showRsvpChoices
        ? el('div', { className: 'rsvp-segmented' }, [
          { label: 'Going', value: 'going', disabled: rsvpBusy },
          { label: 'Maybe', value: 'maybe', disabled: rsvpBusy || !canRsvpMaybe || deadlinePassed || isHost },
          { label: 'Not going', value: 'not_going', disabled: rsvpBusy || isHost },
        ].map((opt) => btnEl(
          myRsvpNorm === opt.value ? 'rsvp-btn is-active' : 'rsvp-btn',
          opt.label,
          () => void sendRsvp(opt.value),
          {
            disabled: opt.disabled,
            title: opt.value === 'maybe' && deadlinePassed ? 'RSVP deadline has passed' : '',
            attrs: { 'aria-pressed': myRsvpNorm === opt.value ? 'true' : 'false' },
          },
        )))
        : null;

      const hostLine = el('p', { className: 'event-host' }, [
        document.createTextNode('Hosted by '),
        btnEl('event-host-link', hostName, () => openProfileByIdentity({
          peerId: evt.hostPeerId || '',
          rootId: evt.hostRootId || '',
          handle: evt.hostHandle || evt.creatorHandle || '',
          displayName: hostName,
        })),
        !isDeleted && evt.isEdited === true ? document.createTextNode(' · Edited') : null,
      ]);

      const eventCardBanner = el('div', { className: `event-banner banner-${idx % 3}` }, [
        el('div', {}, [
          el('div', {}, [
            el('span', { className: 'event-date-pill', text: startsText }),
            evt.parentGroupTitle || evt.parentGroupId
              ? el('span', { className: 'event-scope-badge is-group', text: evt.parentGroupTitle || 'Group' })
              : null,
            evt.isLocal ? el('span', { className: 'event-scope-badge is-local', text: 'Local' }) : null,
          ]),
          el('h2', { className: 'event-title', text: evt.title }),
          hostLine,
        ]),
        el('div', { className: 'event-banner-actions' }, [
          !isDeleted ? el('span', { className: 'event-going-pill', text: `${goingCount} Going` }) : null,
          !isDeleted && checkinEnabled ? el('span', { className: 'event-checkin-pill', text: `${checkedInCount} checked in` }) : null,
          !isDeleted && checkinEnabled && myCheckedIn ? el('span', { className: 'event-checked-in-badge', text: '✓ Checked in' }) : null,
          isDeclined && (expandedDeclinedEventIds.has(eventKey) || isFocused)
            ? btnEl('event-collapse-btn', 'Collapse', () => {
              expandedDeclinedEventIds.delete(eventKey);
              renderGatherings();
            })
            : null,
          !isDeleted && !evt.parentGroupId && evt.canInvite === true ? btnEl('event-invite-btn', 'Invite', () => openGatheringInviteDialog(evt)) : null,
          !isDeleted && evt.canEdit === true ? btnEl('event-edit-btn', 'Edit', () => openEventEditDialog(evt)) : null,
          !isDeleted && evt.canDelete === true
            ? btnEl('event-delete-btn', 'Delete', () => openContentDeleteDialog({ kind: 'gathering', event: evt }), {
              disabled: isActionInFlight(deleteEventActionKey),
            })
            : null,
        ]),
      ]);

      const deadlineBadge = !isDeleted && deadlineUnixS > 0
        ? el('div', {
          className: deadlinePassed ? 'event-deadline-badge is-passed' : 'event-deadline-badge',
          text: deadlinePassed ? 'RSVP deadline passed' : `RSVP deadline: ${formatLocalEventTime(deadlineUnixS)}`,
        })
        : null;

      const buildAttendeeGroup = (label, list, { showCheckinTag = true } = {}) => {
        if (!Array.isArray(list) || list.length === 0) return null;
        return el('div', { className: 'event-rsvp-group' }, [
          el('span', { className: 'event-rsvp-group-label', text: `${label} (${list.length})` }),
          el('div', { className: 'event-rsvp-chips' }, list.map((att) => {
            const attName = att.displayName || formatHandle(att.handle);
            const attRid = String(att.rootId || '').toLowerCase();
            const attPid = String(att.peerId || '').toLowerCase();
            const isCheckedInAtt = checkinEnabled && showCheckinTag && (
              att.checkedIn === true
              || (attRid && checkedInIdSet.has(attRid))
              || (attPid && checkedInIdSet.has(attPid))
            );
            return btnEl('event-attendee-chip', '', () => openProfileByIdentity({
              peerId: att.isMe ? (appState.localPeerId || 'local') : (att.peerId || ''),
              rootId: att.rootId || '',
              handle: att.handle || '',
              shortTag: cleanShortTag(att.shortTag),
              displayName: attName,
              avatarDataUrl: att.avatarDataUrl || null,
            }), { title: `${formatHandle(att.handle)}${cleanShortTag(att.shortTag) ? `#${cleanShortTag(att.shortTag)}` : ''}` }, [
              buildAvatarNode({
                name: attName,
                handle: att.handle,
                avatarDataUrl: att.avatarDataUrl,
                avatarColorHex: att.avatarColorHex,
                initials: att.initials,
                sizeClass: 'avatar-xs',
                isOnline: Boolean(att.isOnline),
              }),
              el('span', { className: 'event-attendee-name', text: attName }),
              att.isHost ? el('span', { className: 'event-attendee-role', text: 'Host' }) : null,
              isCheckedInAtt ? el('span', { className: 'event-attendee-role is-checked-in', text: '✓ Checked in' }) : null,
              !att.isHost && att.canInvite === true ? el('span', { className: 'event-attendee-role', text: 'Can invite' }) : null,
              att.status === 'invited'
                ? el('span', {
                    className: att.inviteDelivered ? 'event-attendee-role is-delivered' : 'event-attendee-role is-pending',
                    text: att.inviteDelivered ? '✓✓ Delivered' : '✓ Sent',
                  })
                : null,
            ]);
          })),
        ]);
      };

      const rsvpGroups = !isDeleted
        ? [
          checkinEnabled ? buildAttendeeGroup('Checked in', checkedInAttendees, { showCheckinTag: false }) : null,
          buildAttendeeGroup('Going', goingAttendees),
          !deadlinePassed ? buildAttendeeGroup('Maybe', maybeAttendees) : null,
          buildAttendeeGroup('Not going', notGoingAttendees),
          buildAttendeeGroup('Invited', invitedAttendees),
        ].filter(Boolean)
        : [];
      const rsvpListsEl = rsvpGroups.length > 0 ? el('div', { className: 'event-rsvp-lists' }, rsvpGroups) : null;

      const descEl = !isDeleted && evt.description?.trim()
        ? appendRichBodySpans(el('p', { className: 'event-desc' }), evt.descriptionSpans, evt.description)
        : null;

      const isEventChatMember = typeof evt.isEventChatMember === 'boolean'
        ? evt.isEventChatMember
        : (isHost || myRsvpNorm === 'going' || myRsvpNorm === 'maybe');
      const isUnlockingVenue = !unlocked && myRsvpNorm === 'going' && !isHost;
      const locationPillEl = unlocked
        ? el('span', { className: 'copy-feedback-wrap copy-feedback-block' }, [
          btnEl('event-location-pill is-unlocked', `📍 ${cleanVenue}`, async (e) => {
            const btn = e.currentTarget;
            const copied = await copyTextWithFallback(cleanVenue);
            reportCopyFeedback(btn, copied, {
              copiedText: '✓ Copied',
              restoreText: `📍 ${cleanVenue}`,
              statusMessage: copied ? 'Address copied' : 'Copy failed',
            });
            showToast(copied ? 'Address copied' : 'Could not copy address');
          }, { title: 'Copy address', attrs: { 'aria-label': `Copy address ${cleanVenue}` } }),
          el('span', { className: 'copy-status-tip', attrs: { role: 'status' } }),
        ])
        : (isUnlockingVenue
          ? el('div', {
            className: 'event-location-pill is-unlocking',
            attrs: { role: 'status' },
            text: '📍 Unlocking address…',
          })
          : el('div', {
            className: 'event-location-pill is-locked',
            text: isHost ? '📍 Address saved for Going guests' : '📍 RSVP "Going" to see the address',
          }));

      const calendarBtnEl = btnEl('event-calendar-btn', '', () => {
        void exportEventCalendarIcs(evt, cleanVenue, unlocked);
      }, {}, [
        svgEl(ICONS.calendar, 15),
        el('span', { text: 'Add to Calendar' }),
      ]);

      const shareEventBtnEl = btnEl('event-share-btn', '', (e) => {
        void mintAndSharePairInvite(e.currentTarget, {
          eventTitle: evt.title || '',
          eventTimeLabel: startsText,
        });
      }, { attrs: { 'aria-label': `Share ${evt.title || 'event'}` } }, [
        svgEl(ICONS.share, 15),
        el('span', { text: 'Share' }),
      ]);

      const eventChatBtnEl = isEventChatMember
        ? btnEl('event-chat-full-btn', 'Event Chat', () => openConversationThread(convId, {
          id: convId,
          kind: 'event',
          channelKind: 'event',
          title: evt.title,
          eventId,
          participantHandles: [appState.localHandle || '@you'],
          participantPeerIds: [appState.localPeerId].filter(Boolean),
          goingAttendees,
          isPinned: false,
          isArchived: false,
          lastMessagePreview: '',
        }))
        : null;

      const checkinActionBtnEl = !isDeleted && checkinEnabled
        ? (isHost
          ? btnEl('btn-outline-sm event-checkin-qr-btn', 'Check-In QR', () => { void openEventCheckinQrDialog(evt); })
          : (!myCheckedIn
            ? btnEl('btn-primary-pill btn-sm event-checkin-scan-btn', 'Check In', () => openEventCheckinScanDialog(evt))
            : null))
        : null;

      const eventCardBody = el('div', { className: 'event-body' }, isDeleted ? [
        el('p', { className: 'event-desc is-deleted', text: 'Event deleted' }),
      ] : [
        descEl,
        deadlineBadge,
        locationPillEl,
        rsvpSegmentedEl,
        rsvpListsEl,
        el('div', { className: 'event-actions-row' }, [checkinActionBtnEl, calendarBtnEl, shareEventBtnEl, eventChatBtnEl].filter(Boolean)),
      ]);

      const cardEl = el('article', {
        className: isFocused ? 'event-card is-focused-event' : 'event-card',
        dataset: { eventId },
      }, [eventCardBanner, eventCardBody]);
      if (isFocused) focusedCardEl = cardEl;
      listEl.appendChild(cardEl);
    });

    if (focusedCardEl) {
      appState.focusedEventId = null;
      requestAnimationFrame(() => {
        focusedCardEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
      clearTimeout(focusedEventHighlightTimer);
      focusedEventHighlightTimer = setTimeout(() => {
        focusedCardEl.classList.remove('is-focused-event');
      }, 2400);
    }
  }

  // 15. Friends Directory & In-Tab Friend Profile View
  function openPeerProfile(peerId) {
    closeOpenModalsForNavigation();
    if (!appState.peers?.[peerId]) return;
    pushNavRoute({ type: 'profile', peerId, authorProfile: null });
  }

  function openAuthorProfile(author, { fromFriends = false } = {}) {
    if (!author) return;
    openProfileByIdentity({
      peerId: author.peerId || author.id || '',
      rootId: author.originRootId || author.rootId || '',
      handle: author.handle || '',
      displayName: author.displayName || '',
      avatarDataUrl: author.avatarDataUrl || null,
      avatarColorHex: author.avatarColorHex || null,
      fromFriends,
      introducedByDisplayName: author.introducedByDisplayName || '',
      introducedByHandle: author.introducedByHandle || '',
      introducedByPeerId: author.introducedByPeerId || '',
    });
  }

  function showRemoveOrUnfollowDialog(peer, action) {
    const dialog = byId('cap-revoke-dialog');
    if (!dialog || !peer) return;
    const targetPeerId = peer.id || peer.peerId || peer.rootId || '';
    activeRevokePeerTarget = peer;
    bindModalOpenToken('cap-revoke-dialog', action, targetPeerId, peer);
    dialog.dataset.action = action;
    dialog.dataset.peerId = peer.id || peer.peerId || '';
    const titleEl = byId('revoke-dialog-title'), subEl = dialog.querySelector('.dialog-subtitle'), confirmBtn = dialog.querySelector('button[value="confirm"]');
    const name = peer.displayName || formatHandle(peer.handle);
    if (titleEl) titleEl.textContent = action === 'remove' ? `Remove ${name} as a friend?` : `Unfollow ${name}?`;
    if (subEl) {
      subEl.textContent = action === 'remove'
        ? "You will both be removed from each other's friends lists. Past messages, replies, and shared groups stay visible."
        : "Their posts and reposts won't appear in your Following feed. Your friendship, messages, and shared groups stay intact.";
    }
    if (confirmBtn) {
      confirmBtn.textContent = action === 'remove' ? 'Remove friend' : 'Unfollow';
      confirmBtn.disabled = isActionInFlight(`friend-rel:${peer.rootId || targetPeerId}`);
    }
    dialog.showModal();
  }

  function renderPendingFriendInvitesSection() {
    const section = byId('friends-pending-requests-section');
    if (!section) return;
    section.replaceChildren();
    const pending = Array.isArray(appState.pendingFriendInvites) ? appState.pendingFriendInvites.filter(Boolean) : [];
    if (pending.length === 0 || appState.activeFriendsSubTab === 'groups') {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    section.appendChild(el('div', { className: 'friends-section-heading-row' }, [
      el('h2', { className: 'friends-section-heading', text: 'Friend Requests' }),
      el('span', { className: 'intro-count-badge', text: String(pending.length) }),
    ]));
    const q = (appState.friendsFilterQuery || '').trim().toLowerCase();
    const filtered = pending.filter((inv) => {
      if (!q) return true;
      const haystack = `${inv.displayName || ''} ${formatHandle(inv.handle)} ${inv.shortTag || ''}`.toLowerCase();
      return haystack.includes(q);
    });
    if (filtered.length === 0) {
      section.appendChild(el('div', { className: 'feed-empty-state', text: 'No matching friend requests.' }));
      return;
    }
    filtered.forEach((inv) => {
      const name = inv.displayName || formatHandle(inv.handle);
      const isInbound = inv.direction === 'inbound' || inv.isInbound === true;
      const invActionKey = `friend-invite:${inv.rootId || inv.peerId || inv.handle}`;
      const invBusy = isActionInFlight(invActionKey);
      const actions = [];
      if (isInbound) {
        let acceptBtn = null;
        let declineBtn = null;
        acceptBtn = btnEl('btn-primary-pill btn-sm', 'Accept', async () => {
          await runExclusiveAction(invActionKey, [acceptBtn, declineBtn], async (myEpoch) => {
            const res = await invokeIpc('friend_invite_accept', { rootId: inv.rootId });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok === false) {
              showToast(sanitizeUserError(res.error, 'Could not accept friend request.'));
              return;
            }
            await refreshState();
            if (sessionEpoch === myEpoch) showToast(`Added ${name} as a friend`);
          });
        }, { disabled: invBusy });
        declineBtn = btnEl('btn-ghost-pill btn-sm', 'Decline', async () => {
          await runExclusiveAction(invActionKey, [acceptBtn, declineBtn], async (myEpoch) => {
            const res = await invokeIpc('friend_invite_decline', { rootId: inv.rootId });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok === false) {
              showToast(sanitizeUserError(res.error, 'Could not decline friend request.'));
              return;
            }
            await refreshState();
            if (sessionEpoch === myEpoch) showToast(`Declined request from ${name}`);
          });
        }, { disabled: invBusy });
        actions.push(acceptBtn, declineBtn);
      } else {
        actions.push(el('span', { className: 'pending-status-pill', text: 'Request sent' }));
        actions.push(btnEl('btn-ghost-pill btn-sm', 'Cancel', async (e) => {
          await runExclusiveAction(invActionKey, e.currentTarget, async (myEpoch) => {
            const res = await invokeIpc('friend_invite_decline', { rootId: inv.rootId });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok === false) {
              showToast(sanitizeUserError(res.error, 'Could not cancel friend request.'));
              return;
            }
            await refreshState();
            if (sessionEpoch === myEpoch) showToast(`Canceled request to ${name}`);
          });
        }, { disabled: invBusy }));
      }

      section.appendChild(el('article', { className: 'intro-card' }, [
        el('div', { className: 'intro-card-top' }, [
          buildAvatarNode({
            name,
            handle: inv.handle,
            avatarDataUrl: inv.avatarDataUrl,
            avatarColorHex: inv.avatarColorHex,
            initials: inv.initials,
            peerId: inv.peerId || inv.rootId || inv.handle,
            sizeClass: 'avatar-md',
          }),
          el('div', { className: 'intro-card-meta' }, [
            el('span', { className: 'friend-row-name', text: name }),
            inv.handle ? el('span', { className: 'friend-row-handle' }, buildHandleSpan(inv.handle, inv.shortTag)) : null,
            el('span', { className: 'intro-card-provenance', text: isInbound ? 'Friend request' : 'Waiting for acceptance' }),
          ]),
        ]),
        el('div', { className: 'intro-card-actions' }, actions),
      ]));
    });
  }

  function renderIntroductionsSection() {
    const section = byId('friends-introductions-section');
    if (!section) return;
    section.replaceChildren();
    const pending = (appState.introductions || []).filter((intro) => intro && intro.status === 'pending');
    if (pending.length === 0) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    section.appendChild(el('div', { className: 'friends-section-heading-row' }, [
      el('h2', { className: 'friends-section-heading', text: 'Introductions' }),
      el('span', { className: 'intro-count-badge', text: String(pending.length) }),
    ]));
    const q = (appState.friendsFilterQuery || '').trim().toLowerCase();
    const filtered = pending.filter((intro) => {
      if (!q) return true;
      const haystack = `${intro.otherDisplayName || ''} ${formatHandle(intro.otherHandle)} ${intro.introducerDisplayName || ''} ${formatHandle(intro.introducerHandle)} ${intro.note || ''}`.toLowerCase();
      return haystack.includes(q);
    });
    if (filtered.length === 0) {
      section.appendChild(el('div', { className: 'feed-empty-state', text: 'No matching introductions.' }));
      return;
    }
    filtered.forEach((intro) => {
      const otherName = intro.otherDisplayName || formatHandle(intro.otherHandle);
      const otherHandle = formatHandle(intro.otherHandle);
      const introducerName = intro.introducerDisplayName || formatHandle(intro.introducerHandle);
      const canAccept = typeof intro.canAccept === 'boolean' ? intro.canAccept : !intro.isIntroducer;
      const canReject = typeof intro.canReject === 'boolean' ? intro.canReject : !intro.isIntroducer;

      const openIntroProfile = () => {
        openProfileByIdentity({
          peerId: intro.otherPeerId || '',
          rootId: intro.otherRootId || '',
          handle: intro.otherHandle || '',
          displayName: intro.otherDisplayName || '',
          avatarDataUrl: intro.otherAvatarDataUrl || null,
          avatarColorHex: intro.otherAvatarColorHex || intro.avatarColorHex || null,
          fromFriends: true,
          introducedByDisplayName: intro.isIntroducer ? '' : (intro.introducerDisplayName || ''),
          introducedByHandle: intro.isIntroducer ? '' : (intro.introducerHandle || ''),
          introducedByPeerId: intro.isIntroducer ? '' : (intro.introducerPeerId || ''),
        });
      };
      const openIntroducerProfile = () => {
        openProfileByIdentity({
          peerId: intro.isIntroducer ? (appState.localPeerId || 'local') : (intro.introducerPeerId || ''),
          rootId: intro.isIntroducer ? appState.localRootId : (intro.introducerRootId || ''),
          handle: intro.isIntroducer ? appState.localHandle : (intro.introducerHandle || ''),
          displayName: intro.isIntroducer ? (appState.localProfile?.displayName || 'You') : introducerName,
          fromFriends: true,
        });
      };
      const openIntroMessage = () => {
        const existingPeer = intro.otherPeerId ? appState.peers?.[intro.otherPeerId] : null;
        openDirectMessageWithPeer(existingPeer || {
          id: intro.otherPeerId || '',
          peerId: intro.otherPeerId || '',
          rootId: intro.otherRootId || '',
          handle: intro.otherHandle || '',
          displayName: intro.otherDisplayName || '',
          avatarDataUrl: intro.otherAvatarDataUrl || null,
          avatarColorHex: intro.otherAvatarColorHex || intro.avatarColorHex || null,
        });
      };

      const introActionKey = `intro:${intro.id}`;
      const introBusy = isActionInFlight(introActionKey);
      let introAcceptBtn = null;
      let introRejectBtn = null;
      const actions = [
        btnEl('btn-outline-sm', 'Profile', openIntroProfile),
        btnEl('btn-outline-sm', 'Message', openIntroMessage),
      ];
      if (canAccept) {
        introAcceptBtn = btnEl('btn-primary-pill btn-sm', 'Add Friend', async () => {
          await runExclusiveAction(introActionKey, [introAcceptBtn, introRejectBtn], async (myEpoch) => {
            const res = await invokeIpc('introduction_accept', { introId: intro.id });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok === false) {
              showToast(sanitizeUserError(res.error, 'Could not accept introduction.'));
              return;
            }
            await refreshState();
            if (sessionEpoch !== myEpoch) return;
            if (res?.connectError) {
              showToast(`Added ${otherName}, but couldn't connect right now (${sanitizeUserError(res.connectError, 'peer unreachable')}). They'll connect when online.`);
            } else {
              showToast(`Added ${otherName} as a friend`);
            }
          });
        }, { disabled: introBusy });
        actions.push(introAcceptBtn);
      }
      if (canReject) {
        introRejectBtn = btnEl('btn-ghost-pill btn-sm', 'Dismiss', async () => {
          await runExclusiveAction(introActionKey, [introAcceptBtn, introRejectBtn], async (myEpoch) => {
            const res = await invokeIpc('introduction_reject', { introId: intro.id });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok === false) {
              showToast(sanitizeUserError(res.error, 'Could not dismiss introduction.'));
              return;
            }
            await refreshState();
            if (sessionEpoch === myEpoch) showToast('Introduction dismissed');
          });
        }, { disabled: introBusy });
        actions.push(introRejectBtn);
      }

      const provenanceNode = intro.isIntroducer
        ? el('span', { className: 'intro-card-provenance' }, [
          document.createTextNode('Introduced by '),
          btnEl('inline-profile-link', 'you', openIntroducerProfile),
        ])
        : el('span', { className: 'intro-card-provenance' }, [
          document.createTextNode('Introduced by '),
          btnEl('inline-profile-link', introducerName, openIntroducerProfile),
        ]);

      section.appendChild(el('article', { className: 'intro-card' }, [
        el('div', { className: 'intro-card-top' }, [
          btnEl('post-avatar-btn', '', openIntroProfile, { attrs: { 'aria-label': `View ${otherName}'s profile` } },
            buildAvatarNode({
              name: otherName,
              handle: intro.otherHandle,
              avatarDataUrl: intro.otherAvatarDataUrl,
              avatarColorHex: intro.otherAvatarColorHex || intro.avatarColorHex,
              peerId: intro.otherPeerId || intro.otherRootId || intro.otherHandle,
              sizeClass: 'avatar-md',
            })
          ),
          el('div', { className: 'intro-card-meta' }, [
            btnEl('friend-row-name inline-profile-btn', otherName, openIntroProfile),
            btnEl('friend-row-handle inline-profile-btn', '', openIntroProfile, {}, buildHandleSpan(intro.otherHandle, intro.otherShortTag)),
            provenanceNode,
          ]),
        ]),
        intro.note && String(intro.note).trim() ? el('p', { className: 'intro-card-note', text: String(intro.note).trim() }) : null,
        el('div', { className: 'intro-card-actions' }, actions),
      ]));
    });
  }

  function openIntroduceDialog(preselectedPeerId = '') {
    const dialog = byId('introduce-dialog');
    const selectA = byId('introduce-friend-a');
    const selectB = byId('introduce-friend-b');
    const noteInput = byId('introduce-note-input');
    const statusEl = byId('introduce-status');
    const submitBtn = byId('introduce-submit-btn');
    if (!dialog || !selectA || !selectB) return;
    bindModalOpenToken('introduce-dialog', 'friend_introduce', preselectedPeerId || '', null);

    const friends = Object.values(appState.peers || {}).filter((p) => p && p.isFriend !== false).sort((a, b) =>
      String(a.displayName || a.handle || '').localeCompare(String(b.displayName || b.handle || ''))
    );
    const populateFriendsSelect = (sel) => {
      sel.replaceChildren();
      friends.forEach((p) => {
        const pid = p.id || p.peerId;
        const pTag = cleanShortTag(p.shortTag);
        const label = `${p.displayName || formatHandle(p.handle)} (${formatHandle(p.handle)}${pTag ? `#${pTag}` : ''})`;
        sel.appendChild(el('option', { value: pid, text: label }));
      });
    };
    populateFriendsSelect(selectA);
    populateFriendsSelect(selectB);
    if (noteInput) noteInput.value = '';
    if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }

    if (friends.length < 2) {
      selectA.disabled = true;
      selectB.disabled = true;
      if (submitBtn) submitBtn.disabled = true;
      if (statusEl) {
        statusEl.hidden = false;
        statusEl.className = 'dialog-status is-error';
        statusEl.textContent = 'You need at least two friends to make an introduction.';
      }
      dialog.showModal();
      return;
    }

    selectA.disabled = false;
    selectB.disabled = false;
    if (submitBtn) submitBtn.disabled = false;

    const hasPreselected = preselectedPeerId && friends.some((p) => (p.id || p.peerId) === preselectedPeerId);
    selectA.value = hasPreselected ? preselectedPeerId : (friends[0].id || friends[0].peerId);
    const second = friends.find((p) => (p.id || p.peerId) !== selectA.value);
    if (second) selectB.value = second.id || second.peerId;
    dialog.showModal();
  }

  function renderFriendsDirectory() {
    renderPendingFriendInvitesSection();
    renderIntroductionsSection();
    const listEl = byId('friends-directory-list');
    if (!listEl) return;
    listEl.replaceChildren();
    const q = (appState.friendsFilterQuery || '').trim().toLowerCase();
    const filterInput = byId('friends-filter-input');
    if (filterInput && filterInput.value !== (appState.friendsFilterQuery || '')) filterInput.value = appState.friendsFilterQuery || '';

    const allPeers = Object.values(appState.peers || {}).filter(Boolean);
    const realFriends = allPeers.filter((p) => p.isFriend !== false);
    const followingPeers = allPeers.filter((p) => p.isFriend === false && (p.isFollowing === true || (p.isFollowing === undefined && p.capchainValid !== false && p.following !== false)));
    const introduceBtn = byId('open-introduce-btn');
    if (introduceBtn) introduceBtn.hidden = realFriends.length < 2;
    const pairedIds = new Set(allPeers.map((p) => p.id || p.peerId));
    const followedOnly = (appState.followedAuthors || []).filter((a) => !a.peerId || !pairedIds.has(a.peerId));
    if (realFriends.length === 0 && followingPeers.length === 0 && followedOnly.length === 0) {
      listEl.appendChild(el('div', { className: 'feed-empty-state' }, [
        el('p', { text: 'No friends yet' }),
        btnEl('btn-primary-pill btn-sm', 'Add Friend', () => { void mintAndRenderPairQr(); byId('pair-qr-dialog')?.showModal(); }),
      ]));
      return;
    }
    const matches = (name, handle, bio) => !q || `${name || ''} ${formatHandle(handle)} ${bio || ''}`.toLowerCase().includes(q);
    const sortPeers = (a, b) => {
      const od = Number(Boolean(b.isLiveOnline ?? b.isOnline)) - Number(Boolean(a.isLiveOnline ?? a.isOnline));
      return od !== 0 ? od : String(a.displayName || a.handle || '').localeCompare(String(b.displayName || b.handle || ''));
    };
    const filteredPeers = realFriends.filter((p) => matches(p.displayName, p.handle, p.bio)).sort(sortPeers);
    const filteredFollowingPeers = followingPeers.filter((p) => matches(p.displayName, p.handle, p.bio)).sort(sortPeers);

    const renderPeerRow = (peer) => {
      const pid = peer.id || peer.peerId, name = peer.displayName || formatHandle(peer.handle);
      const pTag = cleanShortTag(peer.shortTag);
      const isFollowing = peer.capchainValid !== false && peer.following !== false, isOnline = Boolean(peer.isLiveOnline ?? peer.isOnline);
      const peerActionKey = `friend-rel:${peer.rootId || pid}`;
      listEl.appendChild(el('div', { className: 'friend-row' }, [
        btnEl('friend-row-main', '', () => openPeerProfile(pid, { fromFriends: true }), {}, [
          buildAvatarNode({ name, handle: peer.handle, avatarDataUrl: peer.avatarDataUrl, avatarColorHex: peer.avatarColorHex, peerId: pid, sizeClass: 'avatar-md', isOnline }),
          el('div', { className: 'friend-row-meta' }, [
            el('div', { className: 'friend-row-name-line' }, [el('span', { className: 'friend-row-name', text: name })]),
            el('span', { className: 'friend-row-handle' }, buildHandleSpan(peer.handle, pTag)),
            peer.bio?.trim() ? el('p', { className: 'friend-row-bio', text: peer.bio.trim() }) : null,
          ]),
        ]),
        el('div', { className: 'friend-row-actions' }, [
          btnEl('btn-primary-pill btn-sm', 'Message', (e) => { e.stopPropagation(); openDirectMessageWithPeer(peer); }),
          btnEl(isFollowing ? 'btn-following-pill btn-sm' : 'btn-outline-sm', isFollowing ? 'Following' : 'Follow', async (e) => {
            e.stopPropagation();
            if (isFollowing) { showRemoveOrUnfollowDialog(peer, 'unfollow'); return; }
            await runExclusiveAction(peerActionKey, e.currentTarget, async (myEpoch) => {
              const res = await invokeIpc('friend_follow', { peerId: pid });
              if (sessionEpoch !== myEpoch) return;
              if (res?.ok === false) {
                showToast(sanitizeUserError(res.error, 'Could not follow friend.'));
                return;
              }
              await refreshState();
              if (sessionEpoch === myEpoch) showToast(`Following ${name}`);
            });
          }, {
            disabled: isActionInFlight(peerActionKey),
            attrs: { 'aria-pressed': isFollowing ? 'true' : 'false' },
          }),
          btnEl('icon-btn', '⋯', (e) => {
            e.stopPropagation();
            const items = buildAccountFiveRungMenuItems({
              peer,
              rootId: peer.rootId || '',
              peerId: pid,
              handle: peer.handle || '',
              displayName: name,
              avatarDataUrl: peer.avatarDataUrl || null,
              fallbackFollowing: isFollowing,
              reportTargetKind: 'account',
              reportEntityId: peer.rootId || pid,
              includeIntroduce: true,
            });
            openFloatingActionMenu(e.currentTarget, items);
          }, { attrs: { 'aria-label': `More options for ${name}`, 'aria-haspopup': 'menu', 'aria-expanded': 'false' } }),
        ]),
      ]));
    };

    listEl.appendChild(el('h2', { className: 'friends-section-heading', text: 'Friends' }));
    if (filteredPeers.length === 0) listEl.appendChild(el('div', { className: 'feed-empty-state', text: 'No matching friends.' }));
    else filteredPeers.forEach(renderPeerRow);

    const filteredFollowed = followedOnly.filter((a) => matches(a.displayName, a.handle, a.bio));
    if (filteredFollowingPeers.length > 0 || filteredFollowed.length > 0) {
      listEl.appendChild(el('h2', { className: 'friends-section-heading', text: 'Following' }));
      filteredFollowingPeers.forEach(renderPeerRow);
      filteredFollowed.forEach((author) => {
        const name = author.displayName || formatHandle(author.handle);
        const aTag = cleanShortTag(author.shortTag);
        listEl.appendChild(el('div', { className: 'friend-row' }, [
          btnEl('friend-row-main', '', () => openAuthorProfile(author, { fromFriends: true }), {}, [
            buildAvatarNode({ name, handle: author.handle, avatarDataUrl: author.avatarDataUrl, avatarColorHex: author.avatarColorHex, peerId: author.peerId || author.rootId || author.handle, sizeClass: 'avatar-md' }),
            el('div', { className: 'friend-row-meta' }, [
              el('div', { className: 'friend-row-name-line' }, el('span', { className: 'friend-row-name', text: name })),
              el('span', { className: 'friend-row-handle' }, buildHandleSpan(author.handle, aTag)),
              author.bio?.trim() ? el('p', { className: 'friend-row-bio', text: author.bio.trim() }) : null,
            ]),
          ]),
          el('div', { className: 'friend-row-actions' }, [
            (() => {
              const authorKey = `friend-rel:${author.rootId || author.peerId || normalizeHandleForLookup(author.handle || '')}`;
              return btnEl('btn-following-pill btn-sm', 'Following', async (e) => {
                e.stopPropagation();
                await runExclusiveAction(authorKey, e.currentTarget, async (myEpoch) => {
                  const res = await invokeIpc('author_unfollow', { rootId: author.rootId || '', peerId: author.peerId || '', handle: author.handle });
                  if (sessionEpoch !== myEpoch) return;
                  if (res?.ok !== false) {
                    await refreshState();
                    if (sessionEpoch === myEpoch) showToast(`Unfollowed ${name}`);
                  }
                });
              }, {
                disabled: isActionInFlight(authorKey),
                attrs: { 'aria-pressed': 'true' },
              });
            })(),
            btnEl('icon-btn', '⋯', (e) => {
              e.stopPropagation();
              const items = buildAccountFiveRungMenuItems({
                subject: author,
                rootId: author.rootId || '',
                peerId: author.peerId || '',
                handle: author.handle || '',
                displayName: name,
                avatarDataUrl: author.avatarDataUrl || null,
                fallbackFollowing: true,
                reportTargetKind: 'account',
                reportEntityId: author.rootId || author.peerId || author.handle,
              });
              openFloatingActionMenu(e.currentTarget, items);
            }, { attrs: { 'aria-label': `More options for ${name}`, 'aria-haspopup': 'menu', 'aria-expanded': 'false' } }),
          ]),
        ]));
      });
    }
    syncFriendsSubTabVisibility();
    renderGroupsPanel();
  }

  function joinPolicyLabel(policy) {
    const kind = String(policy?.kind || policy || '').toLowerCase();
    if (kind === 'member_vouched') return 'Members can invite';
    if (kind === 'local_proximity_open') return 'Open nearby';
    return 'Admin invite only';
  }

  function formatGroupRoleLabel(rawRole) {
    const role = String(rawRole || 'member').toLowerCase();
    if (role === 'founder') return 'Founder';
    if (role === 'steward') return 'Admin';
    return 'Member';
  }

  function canVouchInGroup(group) {
    if (!group) return false;
    const role = String(group.myRole || '').toLowerCase();
    if (role === 'founder' || role === 'steward') return true;
    const kind = String(group.joinPolicy?.kind || '').toLowerCase();
    return kind === 'member_vouched' || kind === 'local_proximity_open';
  }

  function syncFriendsSubTabVisibility() {
    const isGroups = appState.activeFriendsSubTab === 'groups';
    const titleEl = byId('friends-page-title');
    if (titleEl) titleEl.textContent = isGroups ? 'Groups' : 'Friends';
    if (byId('friends-header-actions')) byId('friends-header-actions').hidden = isGroups;
    if (byId('groups-header-actions')) byId('groups-header-actions').hidden = !isGroups;
    if (byId('friends-filter-bar')) byId('friends-filter-bar').hidden = isGroups;
    if (byId('friends-pending-requests-section')) {
      if (isGroups) byId('friends-pending-requests-section').hidden = true;
    }
    if (byId('friends-introductions-section')) {
      if (isGroups) byId('friends-introductions-section').hidden = true;
    }
    if (byId('friends-directory-list')) byId('friends-directory-list').hidden = isGroups;
    if (byId('groups-panel')) byId('groups-panel').hidden = !isGroups;
    byId('friends-sub-tabs')?.querySelectorAll('.ring-tab').forEach((btn) => {
      const act = (btn.dataset.friendsTab || 'friends') === (isGroups ? 'groups' : 'friends');
      btn.classList.toggle('is-active', act);
      btn.setAttribute('aria-selected', act ? 'true' : 'false');
    });
  }

  function openCreateGroupDialog() {
    const dialog = byId('create-group-dialog');
    const form = byId('create-group-form');
    const listEl = byId('create-group-members-list');
    const statusEl = byId('create-group-status');
    if (!dialog || !form) return;
    bindModalOpenToken('create-group-dialog', 'group_create', '', null);
    form.reset();
    if (byId('create-group-chat-cb')) byId('create-group-chat-cb').checked = true;
    if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }
    if (listEl) {
      listEl.replaceChildren();
      const friends = Object.values(appState.peers || {}).filter((p) => p && p.isFriend !== false).sort((a, b) =>
        String(a.displayName || a.handle || '').localeCompare(String(b.displayName || b.handle || ''))
      );
      if (friends.length === 0) {
        listEl.appendChild(el('p', { className: 'field-help', text: 'You can invite friends after creating the group.' }));
      } else {
        friends.forEach((f) => {
          const rid = f.rootId || f.id || f.peerId;
          const name = f.displayName || formatHandle(f.handle);
          listEl.appendChild(el('div', { className: 'event-invitee-row' }, [
            el('label', { className: 'event-invitee-main' }, [
              el('input', { type: 'checkbox', className: 'create-group-member-cb', value: rid }),
              buildAvatarNode({ name, handle: f.handle, avatarDataUrl: f.avatarDataUrl, avatarColorHex: f.avatarColorHex, peerId: f.id || f.peerId || rid, sizeClass: 'avatar-xs', isOnline: Boolean(f.isLiveOnline ?? f.isOnline) }),
              el('span', { className: 'event-invitee-meta' }, [
                el('span', { className: 'event-invitee-name', text: name }),
                el('span', { className: 'event-invitee-handle' }, buildHandleSpan(f.handle, f.shortTag)),
              ]),
            ]),
          ]));
        });
      }
    }
    dialog.showModal();
    byId('create-group-name-input')?.focus();
  }

  function renderGroupsPanel() {
    const listView = byId('groups-list-view');
    const detailView = byId('group-detail-view');
    if (!listView || !detailView) return;
    const groups = Array.isArray(appState.groups) ? appState.groups : [];
    const pendingInductions = Array.isArray(appState.pendingGroupInductions) ? appState.pendingGroupInductions.filter(Boolean) : [];
    const activeGroup = appState.activeGroupId ? groups.find((g) => g.id === appState.activeGroupId) : null;
    if (!activeGroup) {
      appState.activeGroupId = null;
      listView.hidden = false;
      detailView.hidden = true;
      listView.replaceChildren();

      const inboundInductions = pendingInductions.filter((ind) => ind.direction === 'inbound' || ind.isInbound === true);
      const outboundInductions = pendingInductions.filter((ind) => !(ind.direction === 'inbound' || ind.isInbound === true));
      if (inboundInductions.length > 0 || outboundInductions.length > 0) {
        const indSection = el('section', { className: 'friends-introductions-section group-inductions-section', attrs: { 'aria-label': 'Group invites' } }, [
          el('div', { className: 'friends-section-heading-row' }, [
            el('h2', { className: 'friends-section-heading', text: 'Group Invites' }),
            el('span', { className: 'intro-count-badge', text: String(inboundInductions.length + outboundInductions.length) }),
          ]),
        ]);
        inboundInductions.forEach((ind) => {
          const indId = ind.inductionId || ind.id;
          const groupTitle = ind.groupTitle || 'Group';
          const inductorName = ind.inductorDisplayName || formatHandle(ind.inductorHandle);
          const indActionKey = `group-induct:${indId}`;
          const indBusy = isActionInFlight(indActionKey);
          let indAcceptBtn = null;
          let indDeclineBtn = null;
          indAcceptBtn = btnEl('btn-primary-pill btn-sm', 'Accept', async () => {
            await runExclusiveAction(indActionKey, [indAcceptBtn, indDeclineBtn], async (myEpoch) => {
              const res = await invokeIpc('group_induction_accept', { inductionId: indId });
              if (sessionEpoch !== myEpoch) return;
              if (res?.ok === false) {
                showToast(sanitizeUserError(res.error, 'Could not accept group invite.'));
                return;
              }
              await refreshState();
              if (sessionEpoch === myEpoch) showToast(`Joined ${groupTitle}`);
            });
          }, { disabled: indBusy });
          indDeclineBtn = btnEl('btn-ghost-pill btn-sm', 'Decline', async () => {
            await runExclusiveAction(indActionKey, [indAcceptBtn, indDeclineBtn], async (myEpoch) => {
              const res = await invokeIpc('group_induction_decline', { inductionId: indId });
              if (sessionEpoch !== myEpoch) return;
              if (res?.ok === false) {
                showToast(sanitizeUserError(res.error, 'Could not decline group invite.'));
                return;
              }
              await refreshState();
              if (sessionEpoch === myEpoch) showToast(`Declined invite to ${groupTitle}`);
            });
          }, { disabled: indBusy });
          indSection.appendChild(el('article', { className: 'intro-card' }, [
            el('div', { className: 'intro-card-top' }, [
              el('div', { className: 'avatar avatar-md avatar-tone-blue' }, svgEl(ICONS.people, 18)),
              el('div', { className: 'intro-card-meta' }, [
                el('span', { className: 'friend-row-name', text: groupTitle }),
                el('span', { className: 'intro-card-provenance', text: `Invited by ${inductorName}` }),
                ind.inductorHandle ? el('span', { className: 'friend-row-handle' }, buildHandleSpan(ind.inductorHandle)) : null,
              ]),
            ]),
            ind.note && String(ind.note).trim() ? el('p', { className: 'intro-card-note', text: String(ind.note).trim() }) : null,
            el('div', { className: 'intro-card-actions' }, [indAcceptBtn, indDeclineBtn]),
          ]));
        });
        outboundInductions.forEach((ind) => {
          const candidateName = ind.candidateDisplayName || formatHandle(ind.candidateHandle);
          const groupTitle = ind.groupTitle || 'Group';
          indSection.appendChild(el('div', { className: 'group-outbound-induction-row' }, [
            el('span', { className: 'pending-status-pill', text: 'Pending' }),
            el('span', { className: 'group-outbound-induction-text', text: `Pending invite for ${candidateName} · ${groupTitle}` }),
          ]));
        });
        listView.appendChild(indSection);
      }

      if (groups.length === 0) {
        listView.appendChild(el('div', { className: 'feed-empty-state' }, [
          el('p', { text: 'No groups yet' }),
          el('div', { className: 'group-detail-actions' }, [
            btnEl('btn-primary-pill btn-sm', '+ Create Group', () => openCreateGroupDialog()),
          ]),
        ]));
        return;
      }
      groups.forEach((g) => {
        const count = Number(g.memberCount || (Array.isArray(g.members) ? g.members.length : 1));
        const role = String(g.myRole || 'member').toLowerCase();
        const roleClass = role === 'founder' ? 'is-founder' : (role === 'steward' ? 'is-steward' : 'is-member');
        listView.appendChild(el('div', { className: 'group-card-row', on: { click: () => { appState.activeGroupId = g.id; renderGroupsPanel(); } } }, [
          el('button', { type: 'button', className: 'group-card-main' }, [
            el('div', { className: 'avatar avatar-md avatar-tone-blue' }, svgEl(ICONS.people, 18)),
            el('div', { className: 'group-card-meta' }, [
              el('span', { className: 'group-card-title', text: g.title || 'Group' }),
              el('span', { className: 'group-card-sub', text: `${count} ${count === 1 ? 'member' : 'members'} · ${joinPolicyLabel(g.joinPolicy)}` }),
              g.description ? el('p', { className: 'group-card-desc', text: g.description }) : null,
            ]),
          ]),
          el('span', { className: `group-role-badge ${roleClass}`, text: formatGroupRoleLabel(role) }),
        ]));
      });
      return;
    }

    listView.hidden = true;
    detailView.hidden = false;
    detailView.replaceChildren();

    const members = Array.isArray(activeGroup.members) ? activeGroup.members : [];
    const myRole = String(activeGroup.myRole || 'member').toLowerCase();
    const isStewardOrFounder = myRole === 'founder' || myRole === 'steward';
    const localRid = String(appState.localRootId || '').toLowerCase();
    const memberRoots = new Set(members.map((m) => String(m.rootId || '').toLowerCase()));
    const pendingForThisGroup = pendingInductions.filter((ind) => String(ind.groupId || '') === String(activeGroup.id || ''));
    const pendingCandidateRoots = new Set(pendingForThisGroup.map((ind) => String(ind.candidateRootId || '').toLowerCase()).filter(Boolean));
    const inductCandidates = Object.values(appState.peers || {}).filter((p) => {
      if (!p || p.isFriend === false) return false;
      const rid = String(p.rootId || p.id || p.peerId || '').toLowerCase();
      return rid && !memberRoots.has(rid) && !pendingCandidateRoots.has(rid);
    });

    const headerActions = [];
    if (activeGroup.chatEnabled || activeGroup.channelId) {
      const chId = activeGroup.channelId || `draft:grp:${activeGroup.id}`;
      headerActions.push(btnEl('btn-primary-pill btn-sm', 'Open Group Chat', () => openConversationThread(chId, {
        id: chId,
        kind: 'group',
        channelKind: 'group',
        title: activeGroup.title || 'Group',
        groupId: activeGroup.id,
        participants: members,
        isPinned: false,
        isArchived: false,
        lastMessagePreview: '',
      })));
    }
    headerActions.push(btnEl('btn-outline-sm', 'Create Group Event', () => {
      selectTopLevelTab('gatherings');
      if (typeof openCreateEventForm === 'function') {
        openCreateEventForm({ parentGroupId: activeGroup.id });
      }
    }));
    const leaveGroupActionKey = `group-leave:${activeGroup.id}`;
    headerActions.push(btnEl('btn-outline-sm btn-danger-outline', 'Leave Group', async (e) => {
      await runExclusiveAction(leaveGroupActionKey, e.currentTarget, async (myEpoch) => {
        const res = await invokeIpc('group_leave', { groupId: activeGroup.id });
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) {
          showToast(sanitizeUserError(res.error, 'Could not leave group.'));
          return;
        }
        if (appState.activeGroupId === activeGroup.id) appState.activeGroupId = null;
        await refreshState();
        if (sessionEpoch === myEpoch) showToast(`Left ${activeGroup.title || 'group'}`);
      });
    }, { disabled: isActionInFlight(leaveGroupActionKey) }));

    detailView.appendChild(el('div', { className: 'group-detail-header' }, [
      el('div', { className: 'group-detail-top-bar' }, [
        btnEl('btn-ghost-pill btn-sm', '← All Groups', () => { appState.activeGroupId = null; renderGroupsPanel(); }),
        el('span', { className: `group-role-badge is-${myRole}`, text: formatGroupRoleLabel(myRole) }),
      ]),
      el('h2', { className: 'group-detail-title', text: activeGroup.title || 'Group' }),
      activeGroup.description ? el('p', { className: 'group-detail-desc', text: activeGroup.description }) : null,
      el('div', { className: 'group-detail-meta' }, [
        el('span', { text: `${members.length} ${members.length === 1 ? 'member' : 'members'}` }),
        el('span', { text: '·' }),
        el('span', { text: joinPolicyLabel(activeGroup.joinPolicy) }),
      ]),
      el('div', { className: 'group-detail-actions' }, headerActions),
    ]));

    const membersSectionChildren = [
      el('h3', { className: 'group-detail-section-title', text: `Members (${members.length})` }),
    ];
    if (canVouchInGroup(activeGroup) && inductCandidates.length > 0) {
      const vouchActionKey = `group-vouch:${activeGroup.id}`;
      const inductSel = el('select', { attrs: { 'aria-label': 'Choose a friend to invite' } }, inductCandidates.map((p) => {
        const rid = p.rootId || p.id || p.peerId;
        const pTag = cleanShortTag(p.shortTag);
        return el('option', { value: rid, text: `${p.displayName || formatHandle(p.handle)} (${formatHandle(p.handle)}${pTag ? `#${pTag}` : ''})` });
      }));
      membersSectionChildren.push(el('div', { className: 'group-vouch-row' }, [
        inductSel,
        btnEl('btn-outline-sm', 'Invite Friend', async (e) => {
          const memberRootId = inductSel.value;
          if (!memberRootId) return;
          await runExclusiveAction(vouchActionKey, e.currentTarget, async (myEpoch) => {
            const res = await invokeIpc('group_member_induct', { groupId: activeGroup.id, memberRootId, role: 'member' });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok === false) {
              showToast(sanitizeUserError(res.error, 'Could not send group invite.'));
              return;
            }
            await refreshState();
            if (sessionEpoch === myEpoch) showToast('Invite sent');
          });
        }, { disabled: isActionInFlight(vouchActionKey) }),
      ]));
    }
    pendingForThisGroup.forEach((ind) => {
      const candidateName = ind.candidateDisplayName || formatHandle(ind.candidateHandle);
      membersSectionChildren.push(el('div', { className: 'group-outbound-induction-row' }, [
        el('span', { className: 'pending-status-pill', text: 'Pending' }),
        el('span', { className: 'group-outbound-induction-text', text: `Pending invite for ${candidateName}` }),
      ]));
    });
    const memberByRootLower = new Map();
    members.forEach((m) => {
      if (m?.rootId) memberByRootLower.set(String(m.rootId).toLowerCase(), m);
    });
    membersSectionChildren.push(el('div', { className: 'group-members-list' }, members.map((m) => {
      const mRole = String(m.role || 'member').toLowerCase();
      const mName = m.displayName || formatHandle(m.handle);
      const isMe = localRid && String(m.rootId || '').toLowerCase() === localRid;
      const canRemove = isStewardOrFounder && mRole !== 'founder' && !isMe;
      const canPromoteToAdmin = isStewardOrFounder && mRole === 'member' && !isMe;
      const memberActionKey = `group-member:${activeGroup.id}:${m.rootId}`;
      const memberBusy = isActionInFlight(memberActionKey) || isActionInFlight(leaveGroupActionKey);
      const inviterRootLower = String(m.vouchedByRootId || m.invitedByRootId || '').toLowerCase();
      const selfRootLower = String(m.rootId || '').toLowerCase();
      let provenanceText = '';
      if (mRole !== 'founder' && inviterRootLower && inviterRootLower !== selfRootLower) {
        const inviterMember = memberByRootLower.get(inviterRootLower);
        const inviterPeer = !inviterMember ? findKnownPeer({ rootId: inviterRootLower }) : null;
        const inviterName = m.invitedByDisplayName
          || inviterMember?.displayName
          || inviterPeer?.displayName
          || (inviterMember?.handle ? formatHandle(inviterMember.handle) : '');
        if (inviterName) provenanceText = `Invited by ${inviterName}`;
      }
      const depthNum = Number(m.inviteDepth ?? m.vouchDepth ?? 0);
      if (Number.isFinite(depthNum) && depthNum > 0) {
        provenanceText = provenanceText ? `${provenanceText} · Invite depth ${depthNum}` : `Invite depth ${depthNum}`;
      }
      let promoteBtn = null;
      let removeBtn = null;
      let evictBtn = null;
      const memberBtns = () => [promoteBtn, removeBtn, evictBtn].filter(Boolean);
      if (canPromoteToAdmin) {
        promoteBtn = btnEl('btn-outline-sm', 'Make Admin', async () => {
          await runExclusiveAction(memberActionKey, memberBtns(), async (myEpoch) => {
            const res = await invokeIpc('group_role_update', { groupId: activeGroup.id, memberRootId: m.rootId, role: 'steward' });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok === false) {
              showToast(sanitizeUserError(res.error, 'Could not update role.'));
              return;
            }
            await refreshState();
            if (sessionEpoch === myEpoch) showToast(`${mName} is now an Admin`);
          });
        }, { disabled: memberBusy });
      }
      if (canRemove) {
        removeBtn = btnEl('btn-outline-sm', 'Remove', async () => {
          await runExclusiveAction(memberActionKey, memberBtns(), async (myEpoch) => {
            const res = await invokeIpc('group_member_remove', { groupId: activeGroup.id, memberRootId: m.rootId, evictSubtree: false });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not remove member.')); await refreshState(); return; }
            await refreshState();
            if (sessionEpoch === myEpoch) showToast(`Removed ${mName}`);
          });
        }, { disabled: memberBusy });
        evictBtn = btnEl('btn-outline-sm btn-danger-outline', 'Evict Branch', async () => {
          await runExclusiveAction(memberActionKey, memberBtns(), async (myEpoch) => {
            const res = await invokeIpc('group_member_remove', { groupId: activeGroup.id, memberRootId: m.rootId, evictSubtree: true });
            if (sessionEpoch !== myEpoch) return;
            if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not evict branch.')); await refreshState(); return; }
            await refreshState();
            if (sessionEpoch === myEpoch) showToast(`Removed ${mName} and invited members`);
          });
        }, { disabled: memberBusy, title: 'Remove this member and anyone they invited' });
      }
      return el('div', { className: 'group-member-item' }, [
        el('div', { className: 'group-member-info' }, [
          el('span', { className: 'group-member-name', text: mName }),
          m.handle ? el('span', { className: 'group-member-handle' }, buildHandleSpan(m.handle)) : null,
          el('span', { className: `group-role-badge is-${mRole}`, text: formatGroupRoleLabel(mRole) }),
          isMe ? el('span', { className: 'chat-group-you-pill', text: 'You' }) : null,
          provenanceText ? el('span', { className: 'group-member-provenance', text: provenanceText }) : null,
        ]),
        (canRemove || canPromoteToAdmin) ? el('div', { className: 'group-member-actions' }, [
          promoteBtn,
          removeBtn,
          evictBtn,
        ]) : null,
      ]);
    })));
    detailView.appendChild(el('div', { className: 'group-detail-section' }, membersSectionChildren));

    const groupComposerInput = el('textarea', {
      attrs: { rows: '2', maxlength: '2000', placeholder: `Share with ${activeGroup.title || 'the group'}...` },
      on: {
        keydown: (e) => {
          if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
            if (isImeComposingKeyEvent(e)) return;
            e.preventDefault();
            e.currentTarget.form?.requestSubmit();
          }
        },
      },
    });
    const groupComposerForm = el('form', {
      className: 'group-composer-form',
      on: {
        submit: async (e) => {
          e.preventDefault();
          const body = (groupComposerInput.value || '').trim();
          if (!body) return;
          const res = await invokeIpc('feed_publish', { body, ring: 'RING_FRIENDS', groupId: activeGroup.id });
          if (res?.ok === false) {
            showToast(sanitizeUserError(res.error, 'Could not post to group.'));
            return;
          }
          groupComposerForm.reset();
          await refreshState();
          showToast('Posted to group');
        },
      },
    }, [
      groupComposerInput,
      el('button', { type: 'submit', className: 'btn-primary-pill btn-sm', text: 'Post' }),
    ]);

    const groupPosts = (appState.posts || []).filter((p) => p.groupId === activeGroup.id && p.isTopLevel !== false && !p.parentPostId);
    const groupFeedEl = el('div', { className: 'feed-list' },
      groupPosts.length === 0
        ? [el('div', { className: 'feed-empty-state', text: 'No group posts yet.' })]
        : groupPosts.map((p) => buildPostArticle(p)),
    );
    detailView.appendChild(el('div', { className: 'group-detail-section' }, [
      el('h3', { className: 'group-detail-section-title', text: 'Group Feed' }),
      groupComposerForm,
    ]));
    detailView.appendChild(groupFeedEl);
  }

  function formatWallNoteTimestamp(note) {
    if (note?.relativeTime) return String(note.relativeTime);
    if (note?.timestamp) return String(note.timestamp);
    const unixS = Number(note?.createdAtUnixS || note?.timestampUnixS || 0);
    if (unixS > 0) {
      const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixS);
      if (diff < 60) return 'Just now';
      if (diff < 3600) return `${Math.floor(diff / 60)}m`;
      if (diff < 86400) return `${Math.floor(diff / 3600)}h`;
      if (diff < 604800) return `${Math.floor(diff / 86400)}d`;
      return `${Math.floor(diff / 604800)}w`;
    }
    return '';
  }

  function wallNoteToPost(note, targetPeerId = '') {
    const authorHandle = note.authorHandle || note.handle || note.author || '@friend';
    const authorName = note.authorDisplayName || note.displayName || formatHandle(authorHandle);
    const authorRootId = note.authorRootId || note.rootId || note.originRootId || '';
    const authorPeerId = note.authorPeerId || note.peerId || '';
    const shortTag = cleanShortTag(note.authorShortTag || note.shortTag);
    const avatarDataUrl = note.avatarDataUrl || note.authorAvatarDataUrl || null;
    const avatarColorHex = note.avatarColorHex || note.authorAvatarColorHex || null;
    const myReactions = Array.isArray(note.myReactions) ? [...note.myReactions] : [];
    const reactions = note.reactions && typeof note.reactions === 'object' ? { ...note.reactions } : {};
    const isLikedByMe = typeof note.isLikedByMe === 'boolean'
      ? note.isLikedByMe
      : (typeof note.likedByMe === 'boolean' ? note.likedByMe : (myReactions.includes('❤️') || myReactions.includes('❤')));
    const likeCount = typeof note.likeCount === 'number'
      ? note.likeCount
      : Number(reactions['❤️'] || reactions['❤'] || 0);
    const isRepostedByMe = typeof note.isRepostedByMe === 'boolean'
      ? note.isRepostedByMe
      : (typeof note.repostedByMe === 'boolean' ? note.repostedByMe : myReactions.includes('🔁'));
    const repostCount = typeof note.repostCount === 'number'
      ? note.repostCount
      : Number(reactions['🔁'] || 0);
    const replyCount = typeof note.replyCount === 'number' ? note.replyCount : 0;
    return {
      id: note.id,
      peerId: authorPeerId,
      authorPeerId,
      rootId: authorRootId,
      originRootId: authorRootId,
      authorRootId,
      handle: authorHandle,
      shortTag,
      authorShortTag: shortTag,
      displayName: authorName,
      avatarDataUrl,
      avatarColorHex,
      body: note.body || note.text || '',
      bodySpans: Array.isArray(note.bodySpans) ? note.bodySpans : [],
      ring: 'RING_FRIENDS',
      timestamp: formatWallNoteTimestamp(note),
      createdAtUnixS: Number(note.createdAtUnixS || note.timestampUnixS || 0),
      mediaDataUrl: note.mediaDataUrl || note.mediaUri || null,
      mediaUri: note.mediaUri || null,
      mediaMime: note.mediaMime || null,
      mediaKind: note.mediaKind || null,
      mediaFilename: note.mediaFilename || null,
      mediaSizeBytes: note.mediaSizeBytes ?? null,
      mediaLabel: note.mediaLabel || 'normal',
      animated: Boolean(note.animated),
      canAuthorContextNote: Boolean(note.canAuthorContextNote),
      contextNote: note.contextNote || null,
      proposedContextNotes: Array.isArray(note.proposedContextNotes) ? note.proposedContextNotes : [],
      reactions,
      myReactions,
      likeCount,
      isLikedByMe,
      likedByMe: isLikedByMe,
      canReact: note.canReact !== false,
      replyCount,
      repostCount,
      isRepostedByMe,
      repostedByMe: isRepostedByMe,
      isTopLevel: true,
      isPureRepost: false,
      isFromMe: Boolean(note.canEdit),
      isEdited: note.isEdited === true,
      editedAtMs: Number(note.editedAtMs || 0),
      canEdit: note.canEdit === true,
      isDeleted: note.isDeleted === true,
      deletedAtMs: Number(note.deletedAtMs || 0),
      canDelete: note.canDelete === true,
      targetWallPeerId: note.targetPeerId || targetPeerId || '',
      targetWallHandle: note.targetHandle || '',
      targetWallDisplayName: note.targetDisplayName || '',
      isWallNote: true,
    };
  }

  function buildWallNoteCard(note, targetPeerId = '') {
    const post = wallNoteToPost(applyPostOverrides(note), targetPeerId);
    const authorHandle = post.handle;
    const authorName = post.displayName;
    const authorTag = post.shortTag;
    const isDeleted = post.isDeleted === true;
    const timeText = `${post.timestamp || ''}${!isDeleted && post.isEdited === true ? ' · Edited' : ''}`;
    const onWallAuthorClick = (e) => {
      if (e) e.stopPropagation();
      openProfileByIdentity({
        peerId: post.authorPeerId || '',
        rootId: post.authorRootId || '',
        handle: authorHandle,
        shortTag: authorTag,
        displayName: authorName,
        avatarDataUrl: post.avatarDataUrl || null,
        avatarColorHex: post.avatarColorHex || null,
      });
    };
    const rawBody = post.body || '';
    const noteBodyEl = isDeleted
      ? el('p', { className: 'wall-note-text is-deleted', text: 'Note deleted' })
      : (rawBody.trim() ? appendRichBodySpans(el('p', { className: 'wall-note-text' }), post.bodySpans, rawBody) : null);
    const onCardClick = (e) => {
      if (isDeleted || !post.id) return;
      if (e?.target?.closest?.('button, a, video, audio, input, textarea, .post-media-box, .mention-link')) return;
      void openPostThread(post);
    };
    return el('article', {
      className: isDeleted ? 'wall-note-card' : 'wall-note-card is-clickable',
      on: isDeleted ? {} : { click: onCardClick },
    }, [
      el('div', { className: 'wall-note-header' }, [
        el('div', { className: 'wall-note-author' }, [
          btnEl('post-avatar-btn', '', onWallAuthorClick, { attrs: { 'aria-label': `View ${authorName}'s profile` } },
            buildAvatarNode({ name: authorName, handle: authorHandle, avatarDataUrl: post.avatarDataUrl, avatarColorHex: post.avatarColorHex, peerId: post.authorPeerId || authorHandle, sizeClass: 'avatar-sm' })
          ),
          el('div', { className: 'wall-note-author-text' }, [
            btnEl('inline-profile-btn wall-note-author-btn', authorName, onWallAuthorClick),
            btnEl('post-handle post-handle-btn wall-note-handle-btn', '', onWallAuthorClick, {}, buildHandleSpan(authorHandle, authorTag)),
          ]),
        ]),
        el('div', { className: 'wall-note-meta' }, [
          timeText ? el('span', { className: 'wall-note-time', text: timeText }) : null,
          !isDeleted && note.canEdit === true ? btnEl('text-btn-muted post-edit-btn', 'Edit', (e) => {
            e.stopPropagation();
            openContentEditDialog({ kind: 'wall', note, targetPeerId });
          }) : null,
          !isDeleted && note.canDelete === true ? btnEl('text-btn-danger post-delete-btn', 'Delete', (e) => {
            e.stopPropagation();
            openContentDeleteDialog({ kind: 'wall', note, targetPeerId });
          }) : null,
          !isDeleted && !isSelfPost(post) ? btnEl('icon-btn', '⋯', (e) => {
            e.stopPropagation();
            openFloatingActionMenu(e.currentTarget, buildPostMoreMenuItems(post, authorName, false));
          }, { attrs: { 'aria-label': 'More options', 'aria-haspopup': 'menu', 'aria-expanded': 'false' } }) : null,
        ]),
      ]),
      noteBodyEl,
      !isDeleted ? buildMediaElement(post.mediaDataUrl, post.mediaUri, post) : null,
      !isDeleted ? buildContextNotesBlock(post) : null,
      !isDeleted ? buildPostActionBar(post, Number(post.replyCount || 0), { showCounts: true, iconSize: 16, inThread: false }) : null,
    ]);
  }

  function renderProfileView() {
    const authorProfile = !appState.activeRoomPeerId && appState.activeAuthorProfile ? appState.activeAuthorProfile : null;
    const peer = !authorProfile && appState.activeRoomPeerId && appState.activeRoomPeerId !== 'local' ? appState.peers?.[appState.activeRoomPeerId] || null : null;
    const viewingSelf = !authorProfile && !peer;
    if (viewingSelf) appState.activeRoomPeerId = 'local';

    const subject = viewingSelf ? appState.localProfile : (peer || authorProfile);
    const name = subject?.displayName || formatHandle(subject?.handle || appState.localHandle);
    const handle = formatHandle(subject?.handle || appState.localHandle);
    const bio = (subject?.bio || '').trim();
    const isOnline = Boolean(peer && (peer.isLiveOnline ?? peer.isOnline));

    const curRoute = effectiveBaseNavRoute();
    const prevRoute = effectiveBaseRoutePrevious();
    const showBack = curRoute?.type === 'profile' && Boolean(prevRoute);
    const backBtnEl = byId('profile-back-btn');
    if (backBtnEl) {
      backBtnEl.hidden = !showBack;
      if (showBack) backBtnEl.textContent = `← Back to ${navRouteBackLabel(prevRoute)}`;
    }
    if (byId('profile-page-title')) byId('profile-page-title').textContent = showBack ? name : 'Profile';

    const cover = byId('profile-cover-banner');
    if (cover) {
      cover.className = 'profile-cover tone-sky';
      cover.replaceChildren();
      if (subject?.bannerDataUrl && String(subject.bannerDataUrl).startsWith('data:image/')) {
        cover.appendChild(el('img', { className: 'profile-cover-img', src: subject.bannerDataUrl, alt: 'Profile banner' }));
      }
    }
    const avatarEl = byId('profile-avatar-circle');
    if (avatarEl) {
      avatarEl.className = 'profile-avatar-lg';
      avatarEl.style.background = safeAvatarHex(subject?.avatarColorHex);
      avatarEl.replaceChildren();
      if (subject?.avatarDataUrl && String(subject.avatarDataUrl).startsWith('data:image/')) avatarEl.appendChild(el('img', { className: 'avatar-img', src: subject.avatarDataUrl, alt: name }));
      else avatarEl.appendChild(el('span', { text: displayInitials(subject?.initials, name, handle) }));
      if (isOnline) avatarEl.appendChild(el('span', { className: 'online-dot', title: 'Online' }));
    }

    if (byId('profile-display-name')) byId('profile-display-name').textContent = name;
    const handleEl = byId('profile-handle-text');
    if (handleEl) {
      handleEl.replaceChildren(buildHandleSpan(handle, subject?.shortTag));
    }
    const introByEl = byId('profile-introduced-by');
    if (introByEl) {
      introByEl.replaceChildren();
      const introByName = !viewingSelf && subject?.introducedByDisplayName ? String(subject.introducedByDisplayName).trim() : '';
      const introByHandle = !viewingSelf && subject?.introducedByHandle ? formatHandle(subject.introducedByHandle) : '';
      const introByPeerId = !viewingSelf && subject?.introducedByPeerId ? String(subject.introducedByPeerId).trim() : '';
      if (introByName) {
        introByEl.appendChild(document.createTextNode('Introduced by '));
        introByEl.appendChild(btnEl('inline-profile-link', introByName, () => openProfileByIdentity({
          peerId: introByPeerId,
          handle: subject?.introducedByHandle || '',
          displayName: introByName,
          fromFriends: lastTabOnStack('feed') === 'friends',
        }), { title: introByHandle || '' }));
        introByEl.hidden = false;
      } else {
        introByEl.title = '';
        introByEl.hidden = true;
      }
    }
    const mutualsEl = byId('profile-mutual-friends');
    if (mutualsEl) {
      mutualsEl.replaceChildren();
      const mutuals = !viewingSelf && Array.isArray(subject?.mutualFriendProfiles) ? subject.mutualFriendProfiles : [];
      if (mutuals.length > 0) {
        mutualsEl.appendChild(el('span', { className: 'profile-mutual-label', text: 'Mutual friends:' }));
        mutuals.forEach((mf) => {
          const mfName = mf.displayName || formatHandle(mf.handle);
          mutualsEl.appendChild(btnEl('profile-mutual-pill', '', () => openProfileByIdentity({
            peerId: mf.peerId || '',
            handle: mf.handle || '',
            displayName: mfName,
            avatarDataUrl: mf.avatarDataUrl || null,
            fromFriends: lastTabOnStack('feed') === 'friends',
          }), { title: formatHandle(mf.handle) }, [
            buildAvatarNode({
              name: mfName,
              handle: mf.handle,
              avatarDataUrl: mf.avatarDataUrl,
              avatarColorHex: mf.avatarColorHex,
              peerId: mf.peerId || mf.handle || mfName,
              sizeClass: 'avatar-xs',
            }),
            el('span', { text: mfName }),
          ]));
        });
        mutualsEl.hidden = false;
      } else {
        mutualsEl.hidden = true;
      }
    }
    const bioEl = byId('profile-bio-text');
    if (bioEl) {
      const showBio = Boolean(bio) || viewingSelf;
      bioEl.hidden = !showBio;
      bioEl.textContent = bio || (viewingSelf ? 'No bio' : '');
      bioEl.classList.toggle('is-empty', !bio);
    }

    const editBtn = byId('profile-edit-btn'), msgBtn = byId('profile-message-peer-btn'), followBtn = byId('studio-revoke-peer-btn'), moreBtn = byId('profile-more-btn'), wallForm = byId('studio-guestbook-form'), wallInput = byId('studio-guestbook-input');
    const qrBtn = byId('profile-qr-btn'), shareInviteBtn = byId('profile-share-invite-btn');
    if (qrBtn) qrBtn.hidden = !viewingSelf;
    if (shareInviteBtn) shareInviteBtn.hidden = !viewingSelf;
    if (editBtn) editBtn.hidden = !viewingSelf;
    const canMessageProfile = Boolean(peer || (authorProfile && (authorProfile.introducedByDisplayName || authorProfile.introducedByHandle || authorProfile.introducedByPeerId)));
    if (msgBtn) msgBtn.hidden = !canMessageProfile;
    if (moreBtn) moreBtn.hidden = viewingSelf;
    if (wallForm) wallForm.hidden = !peer;
    if (wallInput && peer) wallInput.placeholder = `Leave a note on ${name.split(' ')[0] || 'their'}'s wall...`;
    if (followBtn) {
      if (viewingSelf) {
        followBtn.hidden = true;
        followBtn.disabled = false;
      } else if (peer) {
        const pKey = `friend-rel:${peer.rootId || peer.id || peer.peerId || ''}`;
        followBtn.hidden = false;
        followBtn.disabled = isActionInFlight(pKey);
        followBtn.textContent = peer.capchainValid !== false && peer.following !== false ? 'Following' : 'Follow';
      } else {
        const aKey = `friend-rel:${authorProfile.rootId || authorProfile.peerId || normalizeHandleForLookup(authorProfile.handle || '')}`;
        const sf = (appState.followedAuthors || []).some((a) => (authorProfile.rootId && a.rootId === authorProfile.rootId) || a.handle === authorProfile.handle);
        followBtn.hidden = false;
        followBtn.disabled = isActionInFlight(aKey);
        followBtn.textContent = sf ? 'Following' : 'Follow';
      }
    }

    const wallSec = byId('profile-wall-notes-section');
    if (wallSec) {
      wallSec.replaceChildren();
      const notes = Array.isArray(subject?.wallPosts) ? subject.wallPosts : (Array.isArray(subject?.wallNotes) ? subject.wallNotes : []);
      const resolvedWallPeerId = viewingSelf ? (appState.localPeerId || 'local') : (peer?.id || peer?.peerId || authorProfile?.peerId || '');
      if (notes.length > 0) {
        wallSec.appendChild(el('h3', { className: 'profile-section-heading', text: viewingSelf ? 'Posts on Your Wall' : 'Wall Posts' }));
        notes.forEach((n) => wallSec.appendChild(buildWallNoteCard(n, n.targetPeerId || resolvedWallPeerId)));
      }
    }
    const postsSec = byId('profile-posts-section');
    if (postsSec) {
      postsSec.replaceChildren();
      const topPosts = (appState.posts || []).filter((p) => {
        if (p.isTopLevel === false || p.parentPostId) return false;
        if (viewingSelf) return isSelfPost(p);
        if (peer) {
          const pRoot = p.originRootId || p.rootId || '';
          return p.peerId === (peer.id || peer.peerId)
            || (Boolean(peer.rootId) && pRoot === peer.rootId)
            || (!peer.rootId && !pRoot && p.handle === peer.handle);
        }
        const pRoot = p.originRootId || p.rootId || '';
        return (Boolean(authorProfile.rootId) && pRoot === authorProfile.rootId)
          || (!authorProfile.rootId && !pRoot && p.handle === authorProfile.handle);
      });
      if (viewingSelf || topPosts.length > 0) postsSec.appendChild(el('h3', { className: 'profile-section-heading', text: viewingSelf ? 'Your Posts' : `${name}'s Posts` }));
      if (viewingSelf && topPosts.length === 0) postsSec.appendChild(el('div', { className: 'wall-note-card', text: 'No posts yet.' }));
      else topPosts.forEach((p) => postsSec.appendChild(buildPostArticle(p)));
    }
  }

  // 16. Mute, Settings, QR Modal, and Full View Refresh
  function isAccountMuted({ rootId = '', peerId = '', handle = '', canonicalHandle = '', subject = null } = {}) {
    const mutedRoots = Array.isArray(appState.mutedRootIds) ? appState.mutedRootIds : [];
    const ridLower = String(rootId || subject?.rootId || '').trim().toLowerCase();
    const pidLower = String(peerId || subject?.peerId || subject?.id || '').trim().toLowerCase();
    if (mutedRoots.length > 0) {
      if (ridLower && mutedRoots.some((r) => String(r || '').trim().toLowerCase() === ridLower)) return true;
      if (pidLower && mutedRoots.some((r) => String(r || '').trim().toLowerCase() === pidLower)) return true;
      if (ridLower) return false;
    }
    const canon = resolveCanonicalHandle(subject, canonicalHandle || handle);
    if (!canon) return false;
    const mutedCanonical = Array.isArray(appState.mutedCanonicalHandles) ? appState.mutedCanonicalHandles : [];
    if (mutedCanonical.some((h) => normalizeHandleForLookup(h) === canon)) return true;
    return (Array.isArray(appState.mutedHandles) ? appState.mutedHandles : []).some((h) => normalizeHandleForLookup(h) === canon);
  }

  function muteActionKeyFor({ rootId = '', peerId = '', handle = '' } = {}) {
    const cleanRoot = String(rootId || '').trim().toLowerCase();
    const cleanPeer = String(peerId || '').trim().toLowerCase();
    const cleanHandle = normalizeHandleForLookup(handle);
    return `mute:${cleanRoot || cleanPeer || cleanHandle}`;
  }

  async function toggleAccountMute(handle, displayName = '', { rootId = '', peerId = '', btn = null } = {}) {
    const raw = String(handle || '').trim();
    const cleanRoot = String(rootId || '').trim();
    const cleanPeer = String(peerId || '').trim();
    if (!raw && !cleanRoot && !cleanPeer) return;
    const actionKey = muteActionKeyFor({ rootId: cleanRoot, peerId: cleanPeer, handle: raw });
    await runExclusiveAction(actionKey, btn, async (myEpoch) => {
      const currentlyMuted = isAccountMuted({ rootId: cleanRoot, peerId: cleanPeer, handle: raw });
      const cmd = currentlyMuted ? 'account_unmute' : 'account_mute';
      const payload = {};
      if (raw) payload.handle = raw;
      if (cleanRoot) payload.rootId = cleanRoot;
      if (cleanPeer) payload.peerId = cleanPeer;
      const res = await invokeIpc(cmd, payload);
      if (sessionEpoch !== myEpoch) return;
      if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not update mute setting.')); return; }
      await refreshState();
      if (sessionEpoch !== myEpoch) return;
      const label = displayName || (raw ? formatHandle(raw) : `#${cleanRoot.slice(0, 4)}`);
      showToast((res?.muted ?? !currentlyMuted) ? `Muted ${label}` : `Unmuted ${label}`);
    });
  }

  function syncPrivacyToggles() {
    const read = byId('settings-read-receipts-toggle');
    if (read) read.checked = appState.privacySettings?.readReceiptsEnabled !== false;
  }

  function syncLocalBoardSettingsUi() {
    const boardToggle = byId('settings-local-board-toggle');
    const pseudoToggle = byId('settings-local-pseudo-toggle');
    if (boardToggle) boardToggle.checked = Boolean(appState.localBoardOptedIn);
    if (pseudoToggle) pseudoToggle.checked = appState.localDefaultPseudonymous !== false;
  }

  function syncEmojiPreferencesUi() {
    const prefs = appState.emojiPreferences || {};
    const sexSel = byId('settings-emoji-sex-select');
    if (sexSel) sexSel.value = prefs.sex || 'neither';
    const toneIdx = Number(prefs.skinToneIndex ?? 0);
    document.querySelectorAll('.settings-emoji-tone-btn').forEach((btn) => {
      const idx = Number(btn.dataset.skinToneIndex ?? -1);
      const isSelected = idx === toneIdx;
      btn.classList.toggle('is-active', isSelected);
      btn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
    });
  }

  function renderEmojiCatalogDialog(catalog) {
    const tabsEl = byId('emoji-picker-tabs');
    const gridEl = byId('emoji-picker-grid');
    if (!tabsEl || !gridEl) return;
    const categories = Array.isArray(catalog?.categories) ? catalog.categories : [];
    tabsEl.replaceChildren();
    gridEl.replaceChildren();
    if (categories.length === 0) {
      gridEl.appendChild(el('p', { className: 'emoji-picker-empty', text: 'No matching emojis' }));
      return;
    }
    if (!activeEmojiCategoryId || !categories.some((c) => c.id === activeEmojiCategoryId)) {
      activeEmojiCategoryId = categories[0].id;
    }
    categories.forEach((cat) => {
      const isActive = cat.id === activeEmojiCategoryId;
      tabsEl.appendChild(btnEl(isActive ? 'emoji-picker-tab is-active' : 'emoji-picker-tab', cat.icon || '😀', () => {
        activeEmojiCategoryId = cat.id;
        renderEmojiCatalogDialog(catalog);
        const sec = gridEl.querySelector(`[data-emoji-category="${CSS.escape(cat.id)}"]`);
        if (sec) sec.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, {
        title: cat.label || cat.id,
        attrs: { role: 'tab', 'aria-selected': isActive ? 'true' : 'false', 'aria-label': cat.label || cat.id },
      }));
    });
    categories.forEach((cat) => {
      const emojis = Array.isArray(cat.emojis) ? cat.emojis : [];
      if (emojis.length === 0) return;
      gridEl.appendChild(el('section', {
        className: 'emoji-picker-category',
        dataset: { emojiCategory: cat.id },
      }, [
        el('div', { className: 'emoji-picker-cat-title', text: cat.label || cat.id }),
        el('div', { className: 'emoji-picker-cat-grid' }, emojis.map((emoji) => btnEl('emoji-picker-btn', emoji, () => {
          const msgId = activeEmojiPickerMessageId;
          byId('emoji-picker-dialog')?.close();
          activeChatReactionTargetId = null;
          activeEmojiPickerMessageId = null;
          if (!msgId) return;
          void toggleChatMessageReaction(msgId, emoji);
        }, { attrs: { 'aria-label': emoji } }))),
      ]));
    });
  }

  async function openEmojiPickerDialog(messageId) {
    activeEmojiPickerMessageId = messageId;
    activeEmojiCategoryId = '';
    const myEpoch = sessionEpoch;
    const modalBinding = bindModalOpenToken('emoji-picker-dialog', 'emoji_picker', messageId || '', null);
    const searchInput = byId('emoji-picker-search');
    if (searchInput) searchInput.value = '';
    const dlg = byId('emoji-picker-dialog');
    if (dlg && !dlg.open) dlg.showModal();
    const curSlot = Number(appState.emojiPreferences?.variantSlot ?? 0);
    if (emojiCatalogCache && emojiCatalogCacheSlot === curSlot) {
      renderEmojiCatalogDialog(emojiCatalogCache);
      searchInput?.focus();
      return;
    }
    const res = await invokeIpc('emoji_catalog', {});
    if (sessionEpoch !== myEpoch || !isModalTokenCurrent('emoji-picker-dialog', modalBinding.token)) return;
    if (res && res.ok !== false) {
      emojiCatalogCache = res;
      emojiCatalogCacheSlot = Number(res.preferences?.variantSlot ?? curSlot);
      renderEmojiCatalogDialog(res);
    }
    searchInput?.focus();
  }

  function renderSettingsMutedAccounts() {
    const section = byId('settings-muted-section'), list = byId('settings-muted-list');
    if (!section || !list) return;
    const mutedRoots = Array.isArray(appState.mutedRootIds) ? appState.mutedRootIds : [];
    const mutedCanonical = Array.isArray(appState.mutedCanonicalHandles) ? appState.mutedCanonicalHandles : [];
    const mutedHandles = [...mutedCanonical, ...(Array.isArray(appState.mutedHandles) ? appState.mutedHandles : [])];
    const entries = [];
    const coveredHandles = new Set();
    const allKnown = [
      ...Object.values(appState.peers || {}),
      ...(appState.followedAuthors || []),
    ];
    mutedRoots.forEach((rid) => {
      const cleanRid = String(rid || '').trim();
      if (!cleanRid) return;
      const ridLower = cleanRid.toLowerCase();
      const match = allKnown.find((p) => String(p.rootId || '').trim().toLowerCase() === ridLower || String(p.id || p.peerId || '').trim().toLowerCase() === ridLower);
      const handle = match?.handle || '';
      const shortTag = cleanShortTag(match?.shortTag);
      const displayName = match?.displayName || '';
      if (handle) coveredHandles.add(normalizeHandleForLookup(handle));
      entries.push({ rootId: cleanRid, peerId: match?.id || match?.peerId || '', handle, shortTag, displayName });
    });
    mutedHandles.forEach((h) => {
      const norm = normalizeHandleForLookup(h);
      if (!norm || coveredHandles.has(norm)) return;
      const match = allKnown.find((p) => normalizeHandleForLookup(p.handle || '') === norm);
      entries.push({
        rootId: match?.rootId || '',
        peerId: match?.id || match?.peerId || '',
        handle: h,
        shortTag: cleanShortTag(match?.shortTag),
        displayName: match?.displayName || '',
      });
    });
    section.hidden = entries.length === 0;
    list.replaceChildren();
    entries.forEach((entry) => {
      const labelNodes = entry.handle
        ? [
            entry.displayName ? el('span', { text: `${entry.displayName} ` }) : null,
            buildHandleSpan(entry.handle, entry.shortTag),
          ].filter(Boolean)
        : [el('span', { className: 'handle-tag', text: `#${entry.shortTag || entry.rootId.slice(0, 4)}` })];
      list.appendChild(el('div', { className: 'settings-muted-row' }, [
        btnEl('settings-muted-label inline-profile-btn', '', () => openProfileByIdentity({
          peerId: entry.peerId,
          rootId: entry.rootId,
          handle: entry.handle,
          shortTag: entry.shortTag,
          displayName: entry.displayName,
        }), {}, labelNodes),
        btnEl('btn-outline-sm', 'Unmute', (e) => void toggleAccountMute(entry.handle, entry.displayName, {
          rootId: entry.rootId,
          peerId: entry.peerId,
          btn: e.currentTarget,
        }), {
          disabled: isActionInFlight(muteActionKeyFor(entry)),
        }),
      ]));
    });
  }

  // 16b. Five-Rung Negative Trust, Blocked Accounts, 4-Track Reports & Blind Reviews
  const REPORT_CATEGORY_LABELS = Object.freeze({
    child_safety: 'Child safety',
    terrorism_gore: 'Extreme violence or terrorism',
    ncii: 'Intimate media shared without consent',
    self_harm: 'Self-harm or suicide concern',
    doxxing: 'Private personal information',
    explicit_media: 'Unlabeled adult media',
    spam: 'Spam or repetitive flooding',
    scam_fraud: 'Scam or financial fraud',
    impersonation: 'Impersonation',
    not_a_human: 'Automated or fake account',
    harassment_hate: 'Harassment, hate, or threats',
    illegal_behavior: 'Illegal or dangerous goods',
    self_harm_encouragement: 'Encouraging self-harm',
  });

  function formatReportCategoryLabel(rawCategory) {
    const key = String(rawCategory || '').trim().toLowerCase();
    if (REPORT_CATEGORY_LABELS[key]) return REPORT_CATEGORY_LABELS[key];
    if (!key) return 'Community standards';
    return key.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
  }

  function findKnownPeer({ rootId = '', peerId = '', handle = '' } = {}) {
    const peersObj = appState.peers || {};
    const pid = String(peerId || '').trim();
    if (pid && peersObj[pid]) return peersObj[pid];
    const pidLower = pid.toLowerCase();
    const ridLower = String(rootId || '').trim().toLowerCase();
    const normHandle = normalizeHandleForLookup(String(handle || '').split('#')[0]);
    for (const [key, peer] of Object.entries(peersObj)) {
      if (!peer) continue;
      const kLower = key.toLowerCase();
      const pIdLower = String(peer.id || peer.peerId || '').trim().toLowerCase();
      const pRidLower = String(peer.rootId || '').trim().toLowerCase();
      if (ridLower && (pRidLower === ridLower || pIdLower === ridLower || kLower === ridLower)) return peer;
      if (pidLower && (kLower === pidLower || pIdLower === pidLower || pRidLower === pidLower)) return peer;
      if (!ridLower && !pidLower && normHandle && normalizeHandleForLookup(String(peer.handle || '').split('#')[0]) === normHandle) {
        return peer;
      }
    }
    return null;
  }

  function isFriendIdentity(peer, subject = null) {
    if (peer) return peer.isFriend !== false;
    if (subject && typeof subject.isFriend === 'boolean') return subject.isFriend;
    return false;
  }

  function isFollowingIdentity({ peer = null, rootId = '', peerId = '', handle = '', fallbackFollowing = null } = {}) {
    if (peer) {
      if (peer.isFriend === false) {
        return typeof peer.isFollowing === 'boolean'
          ? peer.isFollowing
          : (peer.capchainValid !== false && peer.following !== false);
      }
      return peer.capchainValid !== false && peer.following !== false;
    }
    const ridLower = String(rootId || '').trim().toLowerCase();
    const pidLower = String(peerId || '').trim().toLowerCase();
    const normHandle = normalizeHandleForLookup(String(handle || '').split('#')[0]);
    const inFollowed = (appState.followedAuthors || []).some((a) => {
      if (!a) return false;
      const aRid = String(a.rootId || '').trim().toLowerCase();
      const aPid = String(a.peerId || '').trim().toLowerCase();
      if (ridLower && (aRid === ridLower || aPid === ridLower)) return true;
      if (pidLower && (aPid === pidLower || aRid === pidLower)) return true;
      return !ridLower && !pidLower && Boolean(normHandle) && normalizeHandleForLookup(String(a.handle || '').split('#')[0]) === normHandle;
    });
    if (inFollowed) return true;
    return typeof fallbackFollowing === 'boolean' ? fallbackFollowing : false;
  }

  function isAccountBlocked({ rootId = '', handle = '', subject = null } = {}) {
    if (subject?.isBlocked === true) return true;
    const ridLower = String(rootId || '').trim().toLowerCase();
    if (ridLower && (appState.blockedRootIds || []).some((r) => String(r || '').trim().toLowerCase() === ridLower)) {
      return true;
    }
    const normHandle = normalizeHandleForLookup(String(handle || '').split('#')[0]);
    return (appState.blockedAccounts || []).some((entry) => {
      if (!entry || entry.isBlocked === false) return false;
      const eRid = String(entry.rootId || '').trim().toLowerCase();
      if (ridLower && eRid === ridLower) return true;
      return !ridLower && Boolean(normHandle) && normalizeHandleForLookup(String(entry.handle || '').split('#')[0]) === normHandle;
    });
  }

  function getAccountReblockAvailableAtMs({ rootId = '', handle = '', subject = null } = {}) {
    const direct = Number(subject?.reblockAvailableAtMs || 0);
    if (Number.isFinite(direct) && direct > 0) return direct;
    const ridLower = String(rootId || '').trim().toLowerCase();
    const normHandle = normalizeHandleForLookup(String(handle || '').split('#')[0]);
    const match = (appState.blockedAccounts || []).find((entry) => {
      if (!entry) return false;
      const eRid = String(entry.rootId || '').trim().toLowerCase();
      if (ridLower && eRid === ridLower) return true;
      return !ridLower && Boolean(normHandle) && normalizeHandleForLookup(String(entry.handle || '').split('#')[0]) === normHandle;
    });
    const ts = Number(match?.reblockAvailableAtMs || 0);
    return Number.isFinite(ts) && ts > 0 ? ts : 0;
  }

  function formatRemainingCooldown(reblockAvailableAtMs) {
    const targetMs = Number(reblockAvailableAtMs || 0);
    if (!Number.isFinite(targetMs) || targetMs <= 0) return '';
    const remMs = targetMs - Date.now();
    if (remMs <= 0) return '';
    const totalMins = Math.max(1, Math.ceil(remMs / 60000));
    if (totalMins < 60) return `${totalMins}m`;
    const hrs = Math.floor(totalMins / 60);
    const mins = totalMins % 60;
    return mins > 0 && hrs < 48 ? `${hrs}h ${mins}m` : `${Math.ceil(totalMins / 60)}h`;
  }

  async function toggleFollowIdentity({
    peer = null,
    rootId = '',
    peerId = '',
    handle = '',
    displayName = '',
    avatarDataUrl = null,
    currentlyFollowing = false,
  } = {}) {
    const label = displayName || (handle ? formatHandle(handle) : 'account');
    if (peer && peer.isFriend !== false) {
      if (currentlyFollowing) {
        showRemoveOrUnfollowDialog(peer, 'unfollow');
        return;
      }
      const pid = peer.id || peer.peerId || peerId;
      const pKey = `friend-rel:${peer.rootId || pid}`;
      await runExclusiveAction(pKey, null, async (myEpoch) => {
        const res = await invokeIpc('friend_follow', { peerId: pid });
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) {
          showToast(sanitizeUserError(res.error, 'Could not follow friend.'));
          return;
        }
        await refreshState();
        if (sessionEpoch === myEpoch) showToast(`Following ${label}`);
      });
      return;
    }
    const aKey = `friend-rel:${rootId || peerId || normalizeHandleForLookup(handle)}`;
    await runExclusiveAction(aKey, null, async (myEpoch) => {
      const res = await invokeIpc(currentlyFollowing ? 'author_unfollow' : 'author_follow', {
        rootId,
        peerId,
        handle,
        displayName: label,
        avatarDataUrl,
      });
      if (sessionEpoch !== myEpoch) return;
      if (res?.ok === false) {
        showToast(sanitizeUserError(res.error, 'Could not update follow status.'));
        return;
      }
      await refreshState();
      if (sessionEpoch === myEpoch) showToast(currentlyFollowing ? `Unfollowed ${label}` : `Following ${label}`);
    });
  }

  function blockActionKeyFor(target) {
    if (!target) return '';
    return `block:${target.rootId || target.peerId || normalizeHandleForLookup(target.handle || '')}`;
  }

  function reportActionKeyFor(target) {
    if (!target) return '';
    return `report:${target.targetKind || 'account'}:${target.entityId || target.actorRootId || ''}`;
  }

  function openBlockAccountDialog(target) {
    const dialog = byId('block-account-dialog');
    const titleEl = byId('block-account-title');
    const statusEl = byId('block-account-status');
    const confirmBtn = byId('block-account-confirm-btn');
    if (!dialog || !target) return;
    activeBlockTarget = target;
    bindModalOpenToken('block-account-dialog', 'account_block', target.rootId || target.peerId || target.handle || '', target);
    const label = target.displayName || (target.handle ? formatHandle(target.handle) : 'this account');
    if (titleEl) titleEl.textContent = `Block ${label}?`;
    if (confirmBtn) confirmBtn.disabled = isActionInFlight(blockActionKeyFor(target));
    const remaining = formatRemainingCooldown(target.reblockAvailableAtMs);
    if (statusEl) {
      if (remaining) {
        statusEl.textContent = `You recently unblocked ${label}. You can block this account again in ${remaining}.`;
        statusEl.hidden = false;
      } else {
        statusEl.textContent = '';
        statusEl.hidden = true;
      }
    }
    dialog.showModal();
    byId('block-account-cancel-btn')?.focus();
  }

  async function unblockAccount(rootId, displayName = '', btn = null) {
    const cleanRoot = String(rootId || '').trim();
    if (!cleanRoot) return;
    await runExclusiveAction(`unblock:${cleanRoot}`, btn, async (myEpoch) => {
      const res = await invokeIpc('account_unblock', { rootId: cleanRoot });
      if (sessionEpoch !== myEpoch) return;
      if (res?.ok === false) {
        showToast(sanitizeUserError(res.error, 'Could not unblock account.'));
        return;
      }
      await refreshState();
      if (sessionEpoch !== myEpoch) return;
      const label = displayName || `#${cleanRoot.slice(0, 6)}`;
      showToast(`Unblocked ${label}`);
    });
  }

  function buildAccountFiveRungMenuItems({
    peer = null,
    subject = null,
    rootId = '',
    peerId = '',
    handle = '',
    displayName = '',
    avatarDataUrl = null,
    fallbackFollowing = null,
    channelId = '',
    reportTargetKind = 'account',
    reportEntityId = '',
    post = null,
    message = null,
    includeIntroduce = false,
    localFallbackPost = null,
  } = {}) {
    const knownPeer = peer || findKnownPeer({ rootId, peerId, handle });
    const effectiveRootId = String(rootId || knownPeer?.rootId || subject?.rootId || '').trim();
    const effectivePeerId = String(peerId || knownPeer?.id || knownPeer?.peerId || subject?.peerId || '').trim();
    const effectiveHandle = String(handle || knownPeer?.handle || subject?.handle || '').trim();
    const effectiveName = displayName
      || knownPeer?.displayName
      || subject?.displayName
      || (effectiveHandle ? formatHandle(effectiveHandle) : 'this account');
    const isFriend = isFriendIdentity(knownPeer, subject);
    const isFollowing = isFollowingIdentity({
      peer: knownPeer,
      rootId: effectiveRootId,
      peerId: effectivePeerId,
      handle: effectiveHandle,
      fallbackFollowing,
    });
    const isMuted = isAccountMuted({
      rootId: effectiveRootId,
      peerId: effectivePeerId,
      handle: effectiveHandle,
    });
    const isBlocked = isAccountBlocked({
      rootId: effectiveRootId,
      handle: effectiveHandle,
      subject: subject || knownPeer,
    });
    const reblockAvailableAtMs = getAccountReblockAvailableAtMs({
      rootId: effectiveRootId,
      handle: effectiveHandle,
      subject: subject || knownPeer,
    });

    const items = [];
    if (includeIntroduce && isFriend) {
      const realFriendCount = Object.values(appState.peers || {}).filter((p) => p && p.isFriend !== false).length;
      if (realFriendCount >= 2 && effectivePeerId) {
        items.push({ label: 'Introduce to a friend', onSelect: () => openIntroduceDialog(effectivePeerId) });
        items.push({ divider: true });
      }
    }

    if (effectiveRootId || effectivePeerId || effectiveHandle) {
      items.push({
        label: isFollowing ? 'Unfollow' : 'Follow',
        onSelect: () => void toggleFollowIdentity({
          peer: knownPeer,
          rootId: effectiveRootId,
          peerId: effectivePeerId,
          handle: effectiveHandle,
          displayName: effectiveName,
          avatarDataUrl,
          currentlyFollowing: isFollowing,
        }),
      });
      items.push({
        label: isMuted ? 'Unmute' : 'Mute',
        onSelect: () => void toggleAccountMute(effectiveHandle, effectiveName, {
          rootId: effectiveRootId,
          peerId: effectivePeerId,
        }),
      });
    }

    const dangerItems = [];
    if (isFriend) {
      dangerItems.push({
        label: 'Remove friend',
        danger: true,
        onSelect: () => showRemoveOrUnfollowDialog(knownPeer || {
          id: effectivePeerId,
          peerId: effectivePeerId,
          rootId: effectiveRootId,
          handle: effectiveHandle,
          displayName: effectiveName,
          isFriend: true,
        }, 'remove'),
      });
    }

    if (isBlocked && effectiveRootId) {
      dangerItems.push({
        label: 'Unblock',
        onSelect: () => void unblockAccount(effectiveRootId, effectiveName),
      });
    } else if (effectiveRootId || effectiveHandle) {
      dangerItems.push({
        label: 'Block',
        danger: true,
        onSelect: () => openBlockAccountDialog({
          rootId: effectiveRootId || effectivePeerId,
          peerId: effectivePeerId,
          handle: effectiveHandle,
          displayName: effectiveName,
          reblockAvailableAtMs,
        }),
      });
    } else if (localFallbackPost) {
      dangerItems.push({
        label: 'Block',
        danger: true,
        onSelect: () => void blockAndPurgeLocalActor(localFallbackPost),
      });
    }

    dangerItems.push({
      label: 'Report…',
      danger: true,
      onSelect: () => openReportDialog({
        targetKind: reportTargetKind,
        entityId: reportEntityId || effectiveRootId || effectivePeerId,
        actorRootId: effectiveRootId || effectivePeerId,
        channelId,
        targetLabel: effectiveName,
        post,
        message,
      }),
    });

    if (dangerItems.length > 0) {
      if (items.length > 0) items.push({ divider: true });
      items.push(...dangerItems);
    }
    return items;
  }

  function renderSettingsBlockedAccounts() {
    const section = byId('settings-blocked-section');
    const list = byId('settings-blocked-list');
    if (!section || !list) return;
    const rawEntries = Array.isArray(appState.blockedAccounts) ? appState.blockedAccounts : [];
    const blockedRoots = Array.isArray(appState.blockedRootIds) ? appState.blockedRootIds : [];
    const seenRoots = new Set();
    const entries = [];
    const allKnown = [
      ...Object.values(appState.peers || {}),
      ...(appState.followedAuthors || []),
    ];

    rawEntries.forEach((entry) => {
      if (!entry) return;
      const rid = String(entry.rootId || '').trim();
      const ridLower = rid.toLowerCase();
      if (ridLower) seenRoots.add(ridLower);
      const isBlocked = entry.isBlocked !== false;
      const cooldownRem = formatRemainingCooldown(entry.reblockAvailableAtMs);
      if (!isBlocked && !cooldownRem) return;
      const match = ridLower
        ? allKnown.find((p) => String(p?.rootId || '').trim().toLowerCase() === ridLower)
        : null;
      entries.push({
        rootId: rid,
        handle: entry.handle || match?.handle || '',
        displayName: entry.displayName || match?.displayName || '',
        isBlocked,
        reblockAvailableAtMs: Number(entry.reblockAvailableAtMs || 0),
        cooldownRem,
      });
    });

    blockedRoots.forEach((rawRid) => {
      const rid = String(rawRid || '').trim();
      const ridLower = rid.toLowerCase();
      if (!rid || seenRoots.has(ridLower)) return;
      seenRoots.add(ridLower);
      const match = allKnown.find((p) => String(p?.rootId || '').trim().toLowerCase() === ridLower);
      entries.push({
        rootId: rid,
        handle: match?.handle || '',
        displayName: match?.displayName || '',
        isBlocked: true,
        reblockAvailableAtMs: 0,
        cooldownRem: '',
      });
    });

    section.hidden = entries.length === 0;
    list.replaceChildren();
    entries.forEach((entry) => {
      const label = entry.displayName || (entry.handle ? formatHandle(entry.handle) : `#${entry.rootId.slice(0, 6)}`);
      const titleNodes = entry.handle
        ? [
          entry.displayName ? el('span', { text: `${entry.displayName} ` }) : null,
          buildHandleSpan(entry.handle),
        ].filter(Boolean)
        : [el('span', { className: 'handle-tag', text: `#${entry.rootId.slice(0, 8)}` })];

      list.appendChild(el('div', { className: 'settings-muted-row' }, [
        el('div', { className: 'settings-blocked-meta' }, [
          el('span', { className: 'settings-muted-label' }, titleNodes),
          !entry.isBlocked && entry.cooldownRem
            ? el('span', { className: 'settings-cooldown-note', text: `48h cooldown · can block again in ${entry.cooldownRem}` })
            : null,
        ]),
        entry.isBlocked
          ? btnEl('btn-outline-sm', 'Unblock', (e) => void unblockAccount(entry.rootId, label, e.currentTarget), {
            disabled: isActionInFlight(`unblock:${entry.rootId}`),
          })
          : el('span', { className: 'device-status-badge is-offline', text: `${entry.cooldownRem} left` }),
      ]));
    });
  }

  function describeReachTierSummary(tier, expiresAtMs = 0) {
    const t = Number(tier || 0);
    if (t <= 0) return '';
    let base = 'Public and nearby posting is currently paused following a community review.';
    if (t === 2) {
      base = 'Public spaces, group invites, and new invitations are currently paused following a community review.';
    } else if (t >= 3) {
      base = 'Network reach for this account has been permanently restricted following a community review.';
    }
    const exp = Number(expiresAtMs || 0);
    if (t < 3 && Number.isFinite(exp) && exp > Date.now()) {
      const d = new Date(exp);
      if (!Number.isNaN(d.getTime())) {
        return `${base} Until ${d.toLocaleDateString([], { month: 'short', day: 'numeric' })}, ${d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}.`;
      }
    }
    return base;
  }

  function syncCommunityReviewSettingsUi() {
    const toggle = byId('settings-review-opt-in-toggle');
    if (toggle) toggle.checked = Boolean(appState.reviewOptedIn);
    const count = Math.max(0, Number(appState.pendingReviewCount || 0));
    const pill = byId('settings-pending-review-pill');
    if (pill) {
      pill.hidden = count === 0;
      if (count > 0) pill.textContent = count > 99 ? '99+' : String(count);
    }
    const dialogBadge = byId('review-pending-count-badge');
    if (dialogBadge) {
      dialogBadge.hidden = count === 0;
      if (count > 0) dialogBadge.textContent = String(count);
    }
    const banner = byId('settings-my-restriction-banner');
    if (banner) {
      const tier = Number(appState.myReachRestrictionTier || 0);
      const summary = describeReachTierSummary(tier, appState.myRestrictionExpiresAtMs);
      banner.hidden = !summary;
      banner.textContent = summary;
    }
  }

  function openReportDialog(target) {
    const dialog = byId('report-dialog');
    const form = byId('report-form');
    const mainView = byId('report-main-view');
    const crisisPanel = byId('report-crisis-panel');
    const statusEl = byId('report-status');
    const submitBtn = byId('report-submit-btn');
    const subtitleEl = byId('report-dialog-subtitle');
    const calloutEl = byId('report-context-note-callout');
    if (!dialog || !form || !target) return;
    activeReportTarget = target;
    bindModalOpenToken('report-dialog', target.targetKind || 'account', target.entityId || target.actorRootId || '', target);
    form.reset();
    if (mainView) mainView.hidden = false;
    if (crisisPanel) crisisPanel.hidden = true;
    if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }
    if (submitBtn) {
      submitBtn.disabled = isActionInFlight(reportActionKeyFor(target));
      submitBtn.textContent = 'Submit Report';
    }
    if (calloutEl) calloutEl.hidden = false;
    if (subtitleEl) {
      const kindNoun = target.targetKind === 'post' ? 'post' : (target.targetKind === 'message' ? 'message' : 'account');
      subtitleEl.textContent = `Choose the reason that best describes the issue with this ${kindNoun}.`;
    }
    dialog.showModal();
    form.querySelector('input[type="radio"]')?.focus();
  }

  function anonymizeTranscriptSpeaker(rawSpeaker, idx = 0, isRespondent = false) {
    if (isRespondent) return 'Respondent';
    const clean = String(rawSpeaker || '').trim();
    if (!clean) return idx === 0 ? 'Respondent' : 'Participant A';
    if (/^(Respondent|Participant\s+[A-Z0-9]+)$/i.test(clean)) return clean;
    if (clean.startsWith('@')) return 'Participant A';
    return clean;
  }

  function buildReviewPriorSummaryCard(priorSummary) {
    const count = Number(
      priorSummary?.count
      ?? priorSummary?.priorIndictmentCount
      ?? priorSummary?.priorCount
      ?? (Array.isArray(priorSummary?.items || priorSummary?.priors || priorSummary?.excerpts)
        ? (priorSummary.items || priorSummary.priors || priorSummary.excerpts).length
        : 0),
    );
    const categories = Array.isArray(priorSummary?.categories)
      ? priorSummary.categories.map(formatReportCategoryLabel).filter(Boolean)
      : [];
    const items = Array.isArray(priorSummary?.items)
      ? priorSummary.items
      : (Array.isArray(priorSummary?.priors)
        ? priorSummary.priors
        : (Array.isArray(priorSummary?.excerpts) ? priorSummary.excerpts : []));
    const summaryText = typeof priorSummary === 'string'
      ? priorSummary.trim()
      : String(priorSummary?.summary || '').trim();

    if (count <= 0 && !summaryText && items.length === 0 && categories.length === 0) {
      return el('div', { className: 'review-prior-card' }, [
        el('strong', { text: 'Prior account history' }),
        el('span', { className: 'field-help', text: 'No previous confirmed violations on record.' }),
      ]);
    }

    const children = [
      el('strong', { text: `Prior confirmed violations (${Math.max(count, items.length, 1)})` }),
    ];
    if (summaryText) {
      children.push(el('span', { text: summaryText }));
    }
    if (categories.length > 0) {
      children.push(el('span', { className: 'field-help', text: `Categories: ${categories.join(', ')}` }));
    }
    items.slice(0, 5).forEach((item) => {
      if (typeof item === 'string') {
        children.push(el('span', { className: 'field-help', text: item }));
        return;
      }
      if (!item || typeof item !== 'object') return;
      const cat = formatReportCategoryLabel(item.category);
      const tierNum = Number(item.reachTier ?? item.sentenceTier ?? 0);
      const tierText = tierNum > 0 ? ` · Level ${tierNum}` : '';
      const excerpt = item.excerpt ? ` — "${String(item.excerpt).slice(0, 120)}"` : '';
      children.push(el('span', { className: 'field-help', text: `${cat}${tierText}${excerpt}` }));
    });
    return el('div', { className: 'review-prior-card' }, children);
  }

  function buildPendingReviewCaseCard(caseItem) {
    const caseId = String(caseItem?.caseId || caseItem?.id || '').trim();
    if (!caseId) return null;
    if (!reviewCasePhaseState.has(caseId)) {
      const preLockedIndict = caseItem.phase === 2
        || (caseItem.phase1Locked === true && String(caseItem.myPhase1Choice || caseItem.phase1Choice || '').toLowerCase() === 'indict');
      reviewCasePhaseState.set(caseId, {
        phase1Locked: preLockedIndict,
        phase1Choice: preLockedIndict ? 'indict' : '',
        priorSummary: preLockedIndict ? (caseItem.priorSummary ?? null) : null,
        completed: Boolean(caseItem.completed),
      });
    }
    const phaseState = reviewCasePhaseState.get(caseId);
    if (phaseState?.completed) return null;

    const categoryLabel = caseItem.categoryLabel || formatReportCategoryLabel(caseItem.category);
    const rawEntries = Array.isArray(caseItem.transcript)
      ? caseItem.transcript
      : (Array.isArray(caseItem.entries)
        ? caseItem.entries
        : (Array.isArray(caseItem.evidence)
          ? caseItem.evidence
          : (Array.isArray(caseItem.messages) ? caseItem.messages : [])));

    const transcriptChildren = rawEntries.length > 0
      ? rawEntries.map((entry, idx) => {
        const isRespondent = Boolean(entry?.isRespondent) || String(entry?.speakerLabel || entry?.speaker || '').toLowerCase() === 'respondent';
        const speaker = anonymizeTranscriptSpeaker(entry?.speakerLabel || entry?.speaker || entry?.actorLabel, idx, isRespondent);
        const isTarget = Boolean(entry?.isTarget || entry?.isReported || entry?.isFlagged);
        const isWithheld = Boolean(
          entry?.isWithheld
          || entry?.isAbsenceStub
          || entry?.intentionalAbsenceStub
          || entry?.kind === 'withheld'
          || entry?.kind === 'absence_stub'
          || String(entry?.mediaLabel || '').toLowerCase() === 'withheld',
        );
        const bodyText = String(entry?.body || entry?.text || '').trim();
        return el('div', {
          className: isTarget ? 'review-transcript-entry is-target' : 'review-transcript-entry',
        }, [
          el('div', { className: 'review-transcript-meta' }, [
            el('span', {
              className: speaker === 'Respondent' ? 'review-speaker-pill is-respondent' : 'review-speaker-pill',
              text: speaker,
            }),
            isTarget ? el('span', { className: 'review-target-badge', text: 'Reported' }) : null,
          ]),
          bodyText ? el('p', { className: 'review-transcript-body', text: bodyText }) : null,
          isWithheld
            ? buildWithheldMediaStub()
            : ((entry?.mediaDataUrl || entry?.mediaUri) ? buildMediaElement(entry.mediaDataUrl, entry.mediaUri, entry) : null),
        ]);
      })
      : [
        caseItem.withheldMedia || String(caseItem.mediaLabel || '').toLowerCase() === 'withheld'
          ? buildWithheldMediaStub()
          : el('p', { className: 'field-help', text: 'Signed report transcript attached.' }),
      ];

    const transcriptEl = el('div', { className: 'review-transcript' }, transcriptChildren);
    const voteActionKey = `tribunal-vote:${caseId}`;

    let phaseControlEl;
    if (!phaseState.phase1Locked || phaseState.phase1Choice !== 'indict') {
      const p1StatusEl = el('div', { className: 'dialog-status is-error', hidden: true, attrs: { role: 'status' } });
      const p1SubmitBtn = el('button', {
        type: 'submit',
        className: 'btn-primary-pill btn-sm',
        text: 'Lock Decision',
        disabled: isActionInFlight(voteActionKey),
      });
      const radioName = `review-p1-${caseId}`;
      const p1Options = [
        { value: 'indict', title: 'Violation', sub: 'This transcript breaks community standards' },
        { value: 'exonerate', title: 'No violation', sub: 'Does not break community standards' },
        { value: 'abstain', title: 'Skip', sub: 'Not enough context for me to judge fairly' },
      ];
      const p1Form = el('form', {
        className: 'review-phase-box',
        attrs: { novalidate: '' },
        on: {
          submit: async (e) => {
            e.preventDefault();
            if (isActionInFlight(voteActionKey)) return;
            const chosen = p1Form.querySelector(`input[name="${CSS.escape(radioName)}"]:checked`)?.value || '';
            if (!chosen) {
              p1StatusEl.textContent = 'Please select Violation, No violation, or Skip before locking your decision.';
              p1StatusEl.hidden = false;
              return;
            }
            p1StatusEl.hidden = true;
            await runExclusiveAction(voteActionKey, p1SubmitBtn, async (myEpoch) => {
              const res = await invokeIpc('tribunal_vote_commit', { caseId, phase: 1, choice: chosen });
              if (sessionEpoch !== myEpoch) return;
              if (res?.ok === false) {
                p1StatusEl.textContent = sanitizeUserError(res.error, 'Could not record Step 1 decision.');
                p1StatusEl.hidden = false;
                return;
              }
              if (chosen === 'indict') {
                reviewCasePhaseState.set(caseId, {
                  phase1Locked: true,
                  phase1Choice: 'indict',
                  priorSummary: res?.priorSummary ?? null,
                  completed: false,
                });
                renderReviewInboxDialog();
              } else {
                reviewCasePhaseState.set(caseId, {
                  phase1Locked: true,
                  phase1Choice: chosen,
                  priorSummary: null,
                  completed: true,
                });
                await refreshReviewInboxData();
                if (sessionEpoch !== myEpoch) return;
                await refreshState();
                if (sessionEpoch === myEpoch) {
                  showToast(chosen === 'exonerate' ? 'Recorded: No violation' : 'Review skipped');
                }
              }
            });
          },
        },
      }, [
        el('h3', { className: 'review-phase-title', text: 'Step 1 · Fact review' }),
        el('p', { className: 'review-phase-sub', text: 'Judge only the anonymized transcript above. Any prior account history stays hidden until a violation is locked.' }),
        el('fieldset', { className: 'review-tier-fieldset' }, [
          el('legend', { className: 'visually-hidden', text: 'Fact decision' }),
          ...p1Options.map((opt) => el('label', { className: 'report-radio-card' }, [
            el('input', { type: 'radio', attrs: { name: radioName }, value: opt.value }),
            el('span', { className: 'report-radio-copy' }, [
              el('span', { className: 'report-radio-title', text: opt.title }),
              el('span', { className: 'report-radio-sub', text: opt.sub }),
            ]),
          ])),
        ]),
        p1StatusEl,
        el('div', { className: 'form-actions-end' }, p1SubmitBtn),
      ]);
      phaseControlEl = p1Form;
    } else {
      const DURATION_OPTIONS_MIN = [
        { hours: 1, label: '1 hour' },
        { hours: 6, label: '6 hours' },
        { hours: 24, label: '1 day' },
        { hours: 72, label: '3 days' },
        { hours: 168, label: '7 days' },
        { hours: 720, label: '30 days' },
        { hours: 2160, label: '90 days' },
        { hours: 8760, label: '1 year' },
      ];
      const DURATION_OPTIONS_MAX = [
        { value: '6', hours: 6, label: '6 hours' },
        { value: '24', hours: 24, label: '1 day' },
        { value: '72', hours: 72, label: '3 days' },
        { value: '168', hours: 168, label: '7 days' },
        { value: '720', hours: 720, label: '30 days' },
        { value: '2160', hours: 2160, label: '90 days' },
        { value: '8760', hours: 8760, label: '1 year' },
        { value: 'permanent', hours: 87600, label: 'Permanent' },
      ];
      const minId = `review-min-dur-${caseId}`;
      const maxId = `review-max-dur-${caseId}`;
      const minSelect = el('select', { id: minId }, DURATION_OPTIONS_MIN.map((o) => el('option', {
        value: String(o.hours),
        text: o.label,
        attrs: o.hours === 24 ? { selected: '' } : {},
      })));
      minSelect.value = '24';
      const maxSelect = el('select', { id: maxId }, DURATION_OPTIONS_MAX.map((o) => el('option', {
        value: o.value,
        text: o.label,
        attrs: o.value === '168' ? { selected: '' } : {},
      })));
      maxSelect.value = '168';
      minSelect.addEventListener('change', () => {
        if (maxSelect.value === 'permanent') return;
        const minH = Number(minSelect.value || 24);
        const maxH = Number(maxSelect.value || 168);
        if (maxH < minH) {
          const bumped = DURATION_OPTIONS_MAX.find((o) => o.hours >= minH);
          if (bumped) maxSelect.value = bumped.value;
        }
      });

      const tierRadioName = `review-tier-${caseId}`;
      const tierOptions = [
        {
          tier: 1,
          title: 'Level 1 · Public & nearby spaces',
          sub: 'Pauses public, friend-of-friend, and Local posts while keeping existing friends, direct messages, and private groups.',
        },
        {
          tier: 2,
          title: 'Level 2 · Social freeze & invite lock',
          sub: 'Also pauses invitations and group invites, and adds a safety notice in direct messages.',
        },
        {
          tier: 3,
          title: 'Level 3 · Full network removal',
          sub: 'Permanently disconnects this account across shared spaces and reduces standing for accounts that invited it.',
        },
      ];
      const p2StatusEl = el('div', { className: 'dialog-status is-error', hidden: true, attrs: { role: 'status' } });
      const p2SubmitBtn = el('button', {
        type: 'submit',
        className: 'btn-primary-pill btn-sm',
        text: 'Submit Sentence',
        disabled: isActionInFlight(voteActionKey),
      });
      const p2Form = el('form', {
        className: 'review-phase-box',
        attrs: { novalidate: '' },
        on: {
          submit: async (e) => {
            e.preventDefault();
            if (isActionInFlight(voteActionKey)) return;
            const minDurationHours = Math.max(1, Math.floor(Number(minSelect.value || 24)));
            const isPermanent = maxSelect.value === 'permanent';
            const maxDurationHours = isPermanent
              ? Math.max(minDurationHours, 87600)
              : Math.max(1, Math.floor(Number(maxSelect.value || 168)));
            if (!isPermanent && maxDurationHours < minDurationHours) {
              p2StatusEl.textContent = 'Maximum duration must be at least the minimum duration.';
              p2StatusEl.hidden = false;
              maxSelect.focus();
              return;
            }
            const rawTier = Number(p2Form.querySelector(`input[name="${CSS.escape(tierRadioName)}"]:checked`)?.value || 0);
            if (rawTier !== 1 && rawTier !== 2 && rawTier !== 3) {
              p2StatusEl.textContent = 'Please select a reach restriction level.';
              p2StatusEl.hidden = false;
              return;
            }
            p2StatusEl.hidden = true;
            await runExclusiveAction(voteActionKey, p2SubmitBtn, async (myEpoch) => {
              const res = await invokeIpc('tribunal_vote_commit', {
                caseId,
                phase: 2,
                minDurationHours,
                maxDurationHours,
                isPermanent,
                reachTier: rawTier,
              });
              if (sessionEpoch !== myEpoch) return;
              if (res?.ok === false) {
                p2StatusEl.textContent = sanitizeUserError(res.error, 'Could not submit sentence.');
                p2StatusEl.hidden = false;
                return;
              }
              reviewCasePhaseState.set(caseId, {
                ...phaseState,
                completed: true,
              });
              await refreshReviewInboxData();
              if (sessionEpoch !== myEpoch) return;
              await refreshState();
              if (sessionEpoch === myEpoch) showToast('Review completed');
            });
          },
        },
      }, [
        el('span', { className: 'review-locked-pill', text: 'Step 1 locked: Violation' }),
        el('h3', { className: 'review-phase-title', text: 'Step 2 · Duration & reach level' }),
        buildReviewPriorSummaryCard(phaseState.priorSummary),
        el('div', { className: 'review-duration-grid' }, [
          el('div', { className: 'field-group' }, [
            el('label', { className: 'field-label', text: 'Minimum duration', attrs: { for: minId } }),
            minSelect,
          ]),
          el('div', { className: 'field-group' }, [
            el('label', { className: 'field-label', text: 'Maximum duration', attrs: { for: maxId } }),
            maxSelect,
          ]),
        ]),
        el('fieldset', { className: 'review-tier-fieldset' }, [
          el('legend', { text: 'Reach restriction level' }),
          ...tierOptions.map((opt, idx) => el('label', { className: 'report-radio-card' }, [
            el('input', {
              type: 'radio',
              attrs: { name: tierRadioName },
              value: String(opt.tier),
              checked: idx === 0,
            }),
            el('span', { className: 'report-radio-copy' }, [
              el('span', { className: 'report-radio-title', text: opt.title }),
              el('span', { className: 'report-radio-sub', text: opt.sub }),
            ]),
          ])),
        ]),
        p2StatusEl,
        el('div', { className: 'form-actions-end' }, p2SubmitBtn),
      ]);
      phaseControlEl = p2Form;
    }

    return el('article', { className: 'review-case-card' }, [
      el('div', { className: 'review-case-head' }, [
        el('span', { className: 'review-case-category', text: categoryLabel }),
        el('span', { className: 'review-case-id', text: `Case #${caseId.slice(0, 8)}` }),
      ]),
      transcriptEl,
      phaseControlEl,
    ]);
  }

  function renderReviewInboxDialog() {
    const noticesListEl = byId('review-notices-list');
    const pendingListEl = byId('review-pending-list');
    if (!noticesListEl || !pendingListEl) return;

    noticesListEl.replaceChildren();
    const notices = Array.isArray(activeReviewInboxData.notices) ? activeReviewInboxData.notices : [];
    const activeTier = Number(appState.myReachRestrictionTier || 0);
    if (notices.length === 0 && activeTier <= 0) {
      noticesListEl.appendChild(el('p', { className: 'field-help', text: 'No notices about your account.' }));
    } else {
      if (activeTier > 0 && notices.length === 0) {
        noticesListEl.appendChild(el('div', { className: 'review-notice-card' }, [
          el('strong', { text: `Active reach restriction (Level ${activeTier})` }),
          el('p', { className: 'review-transcript-body', text: describeReachTierSummary(activeTier, appState.myRestrictionExpiresAtMs) }),
          el('span', { className: 'field-help', text: 'Reviews evaluate signed message transcripts directly — no written reply is needed.' }),
        ]));
      }
      notices.forEach((notice) => {
        const nid = String(notice?.caseId || notice?.dossierId || notice?.id || '').trim();
        const cat = notice?.categoryLabel || formatReportCategoryLabel(notice?.category);
        const tier = Number(notice?.reachTier ?? notice?.sentenceTier ?? 0);
        const statusText = tier > 0
          ? `Outcome: Level ${tier} reach restriction`
          : (notice?.status ? `Status: ${String(notice.status)}` : 'Under community review');
        const withheldCount = Number(notice?.withheldCount ?? notice?.stubCount ?? 0);
        noticesListEl.appendChild(el('div', { className: 'review-notice-card' }, [
          el('div', { className: 'review-case-head' }, [
            el('span', { className: 'review-case-category', text: cat }),
            nid ? el('span', { className: 'review-case-id', text: `Dossier #${nid.slice(0, 8)}` }) : null,
          ]),
          el('span', { className: 'review-phase-sub', text: statusText }),
          tier > 0 ? el('p', { className: 'review-transcript-body', text: describeReachTierSummary(tier, notice?.expiresAtMs || appState.myRestrictionExpiresAtMs) }) : null,
          withheldCount > 0 ? buildWithheldMediaStub() : null,
          el('span', { className: 'field-help', text: 'Full evidence summary provided automatically. Reviews evaluate signed message transcripts directly — no written reply is needed.' }),
        ]));
      });
    }

    pendingListEl.replaceChildren();
    const cases = Array.isArray(activeReviewInboxData.cases) ? activeReviewInboxData.cases : [];
    const renderedCards = cases.map((c) => buildPendingReviewCaseCard(c)).filter(Boolean);
    appState.pendingReviewCount = renderedCards.length;
    syncCommunityReviewSettingsUi();

    if (renderedCards.length === 0) {
      pendingListEl.appendChild(el('p', {
        className: 'field-help',
        text: appState.reviewOptedIn
          ? 'No pending reviews right now.'
          : 'Community review is off in Settings.',
      }));
      return;
    }
    renderedCards.forEach((card) => pendingListEl.appendChild(card));
  }

  async function refreshReviewInboxData() {
    const myEpoch = sessionEpoch;
    nextReviewRefreshGen += 1;
    const myGen = nextReviewRefreshGen;
    const res = await invokeIpc('tribunal_inbox_list', {});
    if (sessionEpoch !== myEpoch || myGen < lastAppliedReviewRefreshGen) return;
    if (res && res.ok !== false) {
      lastAppliedReviewRefreshGen = myGen;
      const notices = Array.isArray(res.notices)
        ? res.notices
        : (Array.isArray(res.accountNotices)
          ? res.accountNotices
          : (Array.isArray(res.discoveryNotices) ? res.discoveryNotices : []));
      const cases = Array.isArray(res.cases)
        ? res.cases
        : (Array.isArray(res.pendingReviews)
          ? res.pendingReviews
          : (Array.isArray(res.reviews) ? res.reviews : []));
      activeReviewInboxData = { notices, cases };
      renderReviewInboxDialog();
    }
  }

  async function openReviewInboxDialog() {
    const dialog = byId('review-dialog');
    if (!dialog) return;
    bindModalOpenToken('review-dialog', 'review_inbox', '', null);
    renderReviewInboxDialog();
    if (!dialog.open) dialog.showModal();
    await refreshReviewInboxData();
  }

  const defaultDeviceLabel = () => 'Web';
  // Explicit fail-closed lifecycle state: 'loading' | 'unconfigured' | 'active' | 'error'
  let nodeLifecycleStatus = {
    state: 'loading',
    needsOnboarding: true,
    relayAddrs: [],
    homeRelayAddr: '',
    error: '',
  };

  function ensureLifecycleGateScreen() {
    let gate = byId('lifecycle-gate-screen');
    if (gate) return gate;
    const titleEl = el('h1', { id: 'lifecycle-gate-title', className: 'onboarding-title', text: 'Starting Mycelium…' });
    const subEl = el('p', {
      id: 'lifecycle-gate-subtitle',
      className: 'onboarding-subtitle',
      text: 'Checking your account status.',
    });
    const statusEl = el('div', {
      id: 'lifecycle-gate-error',
      className: 'dialog-status is-error',
      hidden: true,
      attrs: { role: 'alert' },
    });
    const retryBtn = btnEl('btn-primary-pill onboarding-submit', 'Try Again', (e) => {
      const btn = e.currentTarget;
      void runExclusiveAction('lifecycle:retry', btn, async (myEpoch) => {
        applyLifecycleGateUi('loading');
        const st = await checkNodeLifecycle();
        if (sessionEpoch !== myEpoch) return;
        if (st.state === 'active') {
          await refreshState();
          if (sessionEpoch !== myEpoch) return;
          syncFocusState();
          await redeemPendingDeferredInviteIfReady();
        }
      });
    }, { id: 'lifecycle-gate-retry-btn', hidden: true });
    const actionsEl = el('div', { id: 'lifecycle-gate-actions', className: 'form-actions-end', hidden: true }, retryBtn);
    gate = el('section', {
      id: 'lifecycle-gate-screen',
      className: 'onboarding-screen',
      hidden: true,
      attrs: { 'aria-labelledby': 'lifecycle-gate-title' },
    }, [
      el('div', { className: 'onboarding-card' }, [
        el('div', { className: 'onboarding-brand' }, [
          titleEl,
          subEl,
        ]),
        statusEl,
        actionsEl,
      ]),
    ]);
    const anchor = byId('onboarding-screen') || byId('app-shell');
    if (anchor?.parentNode) {
      anchor.parentNode.insertBefore(gate, anchor);
    } else if (document.body) {
      document.body.appendChild(gate);
    }
    return gate;
  }

  function applyLifecycleGateUi(lifecycleState, errorMessage = '') {
    const screen = byId('onboarding-screen');
    const shell = byId('app-shell');
    const gate = (lifecycleState === 'loading' || lifecycleState === 'error')
      ? ensureLifecycleGateScreen()
      : byId('lifecycle-gate-screen');
    if (lifecycleState === 'active') {
      if (gate) gate.hidden = true;
      if (screen) screen.hidden = true;
      if (shell) shell.hidden = false;
      return;
    }
    if (lifecycleState === 'unconfigured') {
      if (gate) gate.hidden = true;
      if (shell) shell.hidden = true;
      if (screen) screen.hidden = false;
      const devInput = byId('onboarding-device-label');
      if (devInput) devInput.placeholder = defaultDeviceLabel();
      return;
    }
    // Fail-closed hold for 'loading' and 'error': never expose #app-shell or mutate unverified onboarding state
    if (shell) shell.hidden = true;
    if (screen) screen.hidden = true;
    if (!gate) return;
    gate.hidden = false;
    const titleEl = byId('lifecycle-gate-title');
    const subEl = byId('lifecycle-gate-subtitle');
    const errEl = byId('lifecycle-gate-error');
    const actionsEl = byId('lifecycle-gate-actions');
    const retryBtn = byId('lifecycle-gate-retry-btn');
    if (lifecycleState === 'error') {
      if (titleEl) titleEl.textContent = 'Connection interrupted';
      if (subEl) subEl.textContent = 'Mycelium could not verify your local account right now.';
      if (errEl) {
        errEl.textContent = errorMessage || 'Unable to connect to Mycelium.';
        errEl.hidden = false;
      }
      if (actionsEl) actionsEl.hidden = false;
      if (retryBtn) {
        retryBtn.hidden = false;
        retryBtn.disabled = isActionInFlight('lifecycle:retry');
      }
    } else {
      if (titleEl) titleEl.textContent = 'Starting Mycelium…';
      if (subEl) subEl.textContent = 'Checking your account status.';
      if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
      if (actionsEl) actionsEl.hidden = true;
      if (retryBtn) retryBtn.hidden = true;
    }
  }

  function applyOnboardingVisibility(needsOnboarding) {
    applyLifecycleGateUi(needsOnboarding ? 'unconfigured' : 'active');
  }

  async function checkNodeLifecycle() {
    const myEpoch = sessionEpoch;
    const status = await invokeIpc('node_lifecycle_status', {});
    if (status && status.ok !== false && typeof status.state === 'string') {
      const isConfiguredActive = status.state === 'active' && status.needsOnboarding !== true;
      const resolvedState = isConfiguredActive ? 'active' : 'unconfigured';
      const needsOnboarding = !isConfiguredActive;
      const relayAddrs = Array.isArray(status.relayAddrs) ? status.relayAddrs.filter((x) => typeof x === 'string' && x.trim()) : [];
      const homeRelayAddr = String(status.homeRelayAddr || relayAddrs[0] || '').trim();
      if (sessionEpoch !== myEpoch) return nodeLifecycleStatus;
      nodeLifecycleStatus = { state: resolvedState, needsOnboarding, relayAddrs, homeRelayAddr, error: '' };
      appState.relayAddrs = relayAddrs;
      if (appState.localProfile) appState.localProfile.relayAddrs = relayAddrs;
      if (byId('settings-home-relay-input')) byId('settings-home-relay-input').value = homeRelayAddr;
      if (byId('settings-home-relay-clear')) byId('settings-home-relay-clear').hidden = !homeRelayAddr;
      applyLifecycleGateUi(resolvedState);
      return nodeLifecycleStatus;
    }
    if (sessionEpoch !== myEpoch) return nodeLifecycleStatus;
    const errMsg = sanitizeUserError(status?.error, 'Unable to connect to Mycelium.');
    nodeLifecycleStatus = {
      state: 'error',
      needsOnboarding: true,
      relayAddrs: [],
      homeRelayAddr: '',
      error: errMsg,
    };
    applyLifecycleGateUi('error', errMsg);
    return nodeLifecycleStatus;
  }

  function openDeviceRevokeDialog(device) {
    const dialog = byId('device-revoke-dialog');
    if (!dialog || !device?.deviceId) return;
    const label = device.label || 'this device';
    bindModalOpenToken('device-revoke-dialog', 'device_revoke', device.deviceId, device);
    dialog.dataset.deviceId = device.deviceId;
    const titleEl = byId('device-revoke-title'), subEl = byId('device-revoke-subtitle');
    const confirmBtn = dialog.querySelector('button[value="confirm"]');
    if (titleEl) titleEl.textContent = `Remove ${label}?`;
    if (subEl) subEl.textContent = `Remove ${label}? It will immediately lose access to your account.`;
    if (confirmBtn) confirmBtn.disabled = isActionInFlight(`device-revoke:${device.deviceId}`);
    dialog.showModal();
  }

  function renderSettingsLinkedDevices() {
    const list = byId('settings-linked-devices-list');
    if (!list) return;
    const devices = Array.isArray(appState.linkedDevices) ? appState.linkedDevices : [];
    list.replaceChildren();
    if (devices.length === 0) {
      list.appendChild(el('p', { className: 'field-help', text: 'Only this device is linked.' }));
      return;
    }
    devices.forEach((device) => {
      const label = device.label || 'Device';
      const shortId = device.shortId || '';
      let statusBadge;
      if (device.isCurrent) {
        statusBadge = el('span', { className: 'device-status-badge is-current', text: 'This device' });
      } else if (device.online || device.isOnline) {
        statusBadge = el('span', { className: 'device-status-badge is-online' }, [
          el('span', { className: 'device-online-dot', attrs: { 'aria-hidden': 'true' } }),
          'Online',
        ]);
      } else {
        statusBadge = el('span', { className: 'device-status-badge is-offline', text: 'Offline' });
      }
      const revokeKey = device.deviceId ? `device-revoke:${device.deviceId}` : '';
      list.appendChild(el('div', { className: 'settings-device-row' }, [
        el('div', { className: 'settings-device-meta' }, [
          el('div', { className: 'settings-device-title-row' }, [
            el('span', { className: 'settings-device-label', text: label }),
            statusBadge,
          ]),
          shortId ? el('span', { className: 'settings-device-id', text: shortId }) : null,
        ]),
        ((typeof device.canRevoke === 'boolean' ? device.canRevoke : !device.isCurrent) && !device.revoked)
          ? btnEl('btn-outline-sm btn-danger-outline', 'Remove', () => openDeviceRevokeDialog(device), {
            disabled: isActionInFlight(revokeKey),
          })
          : null,
      ]));
    });
  }

  function resetPerAccountSessionState() {
    sessionEpoch += 1;
    inviteTicketGen += 1;
    checkinCameraGen += 1;
    qrWakeLockGen += 1;
    nextRefreshReqGen += 1;
    lastAppliedRefreshGen = nextRefreshReqGen;
    nextThreadRefreshGen += 1;
    lastAppliedThreadRefreshGen = nextThreadRefreshGen;
    nextAirShareRefreshGen += 1;
    lastAppliedAirShareRefreshGen = nextAirShareRefreshGen;
    nextReviewRefreshGen += 1;
    lastAppliedReviewRefreshGen = nextReviewRefreshGen;
    nextSearchReqGen += 1;

    stopCheckinCamera();
    checkinScanInFlight = false;
    checkinCameraStarting = false;
    closeFloatingActionMenu();
    closeThreadDialogSilently();
    closeOpenModalsForNavigation();
    modalOwnershipByDialogId.clear();

    clearTimeout(sseRefreshTimer);
    sseRefreshTimer = null;
    clearTimeout(airshareSseTimer);
    airshareSseTimer = null;
    clearInterval(airshareTimerInterval);
    airshareTimerInterval = null;
    clearTimeout(focusScrollTimer);
    focusScrollTimer = null;
    clearTimeout(focusedEventHighlightTimer);
    focusedEventHighlightTimer = null;

    for (const objUrl of blobUrlCache.values()) {
      try { URL.revokeObjectURL(objUrl); } catch { /* ignore */ }
    }
    blobUrlCache.clear();
    blobFetchPending.clear();

    const preservedVersion = appState.appVersion || DEFAULT_STATE.appVersion;
    const preservedInstallerUrl = appState.appInstallerUrl || '';
    const preservedDeferredInvite = pendingDeferredInviteUri || appState.pendingDeferredInviteUri || '';
    appState = structuredClone(DEFAULT_STATE);
    appState.appVersion = preservedVersion;
    appState.appInstallerUrl = preservedInstallerUrl;
    appState.pendingDeferredInviteUri = preservedDeferredInvite;

    inFlightActions.clear();
    airshareQrSvgCache.clear();
    airshareQrFailedUris.clear();
    airshareQrInFlightUri = '';
    airshareExpiryStoppingFor = '';
    chatDraftsByConversationId.clear();
    threadCacheByPostId.clear();
    failedThreadPostIds.clear();
    selectedShareConvIds.clear();
    expandedProposedNotesPostIds.clear();
    reviewCasePhaseState.clear();
    activeReviewInboxData = { notices: [], cases: [] };
    pendingLikeOverrides.clear();
    pendingRepostOverrides.clear();
    pendingOptimisticMessages.clear();
    pendingChatReactionOverrides.clear();
    pendingRsvpOverrides.clear();
    pendingPinOverrides.clear();
    expandedDeclinedEventIds.clear();
    seenNotificationKeys.clear();

    lastFocusPayloadKey = null;
    lastActiveComposerConversationId = '';
    chatComposerMode = {
      conversationId: '',
      mode: 'idle',
      targetMessageId: null,
      preEditDraft: null,
    };
    activeReplyToId = null;
    activeEditMessageId = null;
    activeChatReactionTargetId = null;
    activeEmojiPickerMessageId = null;
    activeEmojiCategoryId = '';
    emojiCatalogCache = null;
    emojiCatalogCacheSlot = -1;
    groupMembersExpanded = false;
    archivedSectionExpanded = false;
    pendingMediaAttachment = null;
    pendingChatAttachment = null;
    pendingThreadMedia = null;
    pendingWallMedia = null;
    activeThreadPostId = null;
    activeThreadData = null;
    activeThreadReplyTargetId = null;
    activeRepostTargetPost = null;
    activeQuoteTargetPost = null;
    activeShareTargetPost = null;
    activeContentEditTarget = null;
    activeContentDeleteTarget = null;
    activeEventEditTarget = null;
    activeInviteTargetEvent = null;
    activeRevokePeerTarget = null;
    activeBlockTarget = null;
    activeContextNoteTargetPost = null;
    activeReportTarget = null;
    activeCheckinQrData = null;
    lastMintedPairTicket = null;
    activePairCelebrationPeer = null;
    onboardingAvatarDataUrl = null;

    byId('feed-composer-form')?.reset();
    if (byId('composer-char-count')) byId('composer-char-count').textContent = '0 / 2000';
    if (byId('composer-attachment-row')) byId('composer-attachment-row').hidden = true;
    if (byId('media-scrub-pill')) { byId('media-scrub-pill').hidden = true; byId('media-scrub-pill').textContent = ''; }
    if (byId('media-clear-btn')) byId('media-clear-btn').hidden = true;
    byId('thread-reply-form')?.reset();
    if (byId('thread-media-preview-row')) byId('thread-media-preview-row').hidden = true;
    byId('studio-guestbook-form')?.reset();
    if (byId('wall-media-preview-row')) byId('wall-media-preview-row').hidden = true;
    byId('chat-composer-form')?.reset();
    clearChatAttachment();
    resetChatComposerModeBanners();
    syncAllSearchInputs('');
    if (byId('friends-filter-input')) byId('friends-filter-input').value = '';
    if (byId('pair-minted-uri')) byId('pair-minted-uri').value = '';
    byId('pair-qr-svg-wrap')?.replaceChildren();
    byId('airshare-send-form')?.reset();
    if (byId('airshare-outbound-result')) byId('airshare-outbound-result').hidden = true;

    navStack = [{ type: 'tab', tab: 'feed' }];
    syncBrowserHistory('replace');
    syncNavStackToUi();
    renderAllViews();
    void syncQrDialogWakeLock();
  }

  async function submitRecoverySignIn({
    form,
    codeInput,
    labelInput,
    relayInput,
    relayDetails,
    statusEl,
    submitBtn,
    onSuccess,
    useAccountRecover = false,
    modalDialogId = '',
    modalToken = 0,
  }) {
    const recoveryCode = (codeInput?.value || '').trim();
    if (!recoveryCode) {
      if (statusEl) { statusEl.hidden = false; statusEl.textContent = 'Please enter your Recovery Key.'; }
      codeInput?.focus();
      return;
    }
    if (statusEl) statusEl.hidden = true;
    const deviceLabel = (labelInput?.value || '').trim() || defaultDeviceLabel();
    const customRelay = (relayInput?.value || '').trim();
    await runExclusiveAction('account:recover-signin', submitBtn, async (myEpoch) => {
      if (submitBtn) submitBtn.textContent = 'Signing in...';
      try {
        const recoverPayload = { recoveryCode, deviceLabel };
        if (customRelay) recoverPayload.relayAddrs = [customRelay];
        const cmd = (useAccountRecover || nodeLifecycleStatus.needsOnboarding) ? 'account_recover' : 'profile_backup_restore';
        const res = await invokeIpc(cmd, recoverPayload);
        if (sessionEpoch !== myEpoch) return;
        if (!res || res.ok === false) {
          if (modalDialogId && modalToken && !isModalTokenCurrent(modalDialogId, modalToken)) return;
          if (statusEl) {
            statusEl.hidden = false;
            statusEl.textContent = sanitizeUserError(res?.error, "Couldn't sign in with that Recovery Key. Check for typos and try again.");
          }
          return;
        }
        if (!modalDialogId || !modalToken || isModalTokenCurrent(modalDialogId, modalToken)) {
          form?.reset();
          if (relayDetails) relayDetails.open = false;
          if (statusEl) statusEl.hidden = true;
          onSuccess?.();
        }
        resetPerAccountSessionState();
        nodeLifecycleStatus = { ...nodeLifecycleStatus, state: 'active', needsOnboarding: false, error: '' };
        applyLifecycleGateUi('active');
        const lc = await checkNodeLifecycle();
        if (lc.state === 'active') {
          await refreshState();
          syncFocusState();
          showToast('Signed in');
          await redeemPendingDeferredInviteIfReady();
        }
      } finally {
        if (submitBtn) submitBtn.textContent = 'Sign In';
      }
    });
  }

  function normalizePairTicketUriInput(raw) {
    let trimmed = String(raw || '').trim();
    if (!trimmed) return '';
    const hashIdx = trimmed.indexOf('#');
    if (hashIdx >= 0) {
      const frag = trimmed.slice(hashIdx + 1).trim();
      if (/^(?:myc:\/\/)?pair\/v[0-9]+\//i.test(frag)) {
        trimmed = frag;
      }
    }
    if (/^pair\/v[0-9]+\/[A-Za-z0-9._:?=&%\/\-]{6,}$/i.test(trimmed)) {
      return `myc://${trimmed}`;
    }
    return trimmed;
  }

  function extractDeferredPairUriFromHash() {
    const rawHash = String(window.location?.hash || '').trim();
    if (!rawHash || rawHash === '#') return '';
    let candidate = rawHash.replace(/^#+/, '').trim();
    try {
      if (candidate.includes('%')) candidate = decodeURIComponent(candidate).trim();
    } catch { /* ignore malformed percent-encoding */ }
    const normalized = normalizePairTicketUriInput(candidate);
    if (!/^myc:\/\/pair\/v[0-9]+\/[A-Za-z0-9._:?=&%\/\-]{6,}$/.test(normalized)) {
      return '';
    }
    try {
      const cleanUrl = `${window.location.pathname || '/'}${window.location.search || ''}`;
      window.history?.replaceState?.(window.history.state, '', cleanUrl);
    } catch { /* ignore */ }
    pendingDeferredInviteUri = normalized;
    appState.pendingDeferredInviteUri = normalized;
    return normalized;
  }

  function resetPairCelebrationPanel() {
    activePairCelebrationPeer = null;
    const celPanel = byId('pair-celebration-panel');
    if (celPanel) celPanel.hidden = true;
    const switchEl = document.querySelector('#pair-qr-dialog .pair-modal-switch');
    if (switchEl) switchEl.hidden = false;
    const isAir = appState.activePairTab === 'airshare';
    if (byId('pair-tab-panel')) byId('pair-tab-panel').hidden = isAir;
    if (byId('airshare-tab-panel')) byId('airshare-tab-panel').hidden = !isAir;
  }

  function showPairCelebrationPanel(res) {
    const dlg = byId('pair-qr-dialog');
    const celPanel = byId('pair-celebration-panel');
    const avWrap = byId('pair-celebration-avatar');
    const titleEl = byId('pair-celebration-title');
    const handleEl = byId('pair-celebration-handle');
    const sayHelloBtn = byId('pair-celebration-say-hello-btn');
    const knownPeer = findKnownPeer({
      rootId: res?.rootId || '',
      peerId: res?.peerId || '',
      handle: res?.handle || '',
    });
    const peerId = String(knownPeer?.id || knownPeer?.peerId || res?.peerId || '').trim();
    const rootId = String(knownPeer?.rootId || res?.rootId || '').trim();
    const handle = String(knownPeer?.handle || res?.handle || '').trim();
    const friendName = knownPeer?.displayName || res?.displayName || (handle ? formatHandle(handle) : 'Friend');
    activePairCelebrationPeer = knownPeer || {
      id: peerId,
      peerId,
      rootId,
      handle,
      displayName: friendName,
      dmChannelId: res?.dmChannelId || (peerId ? `dm:${peerId}` : ''),
      avatarDataUrl: res?.avatarDataUrl || null,
      avatarColorHex: res?.avatarColorHex || null,
      isOnline: res?.online !== false,
    };
    if (!dlg || !celPanel) {
      showToast(`${friendName} connected!`);
      return;
    }
    if (avWrap) {
      avWrap.replaceChildren(buildAvatarNode({
        name: friendName,
        handle: handle || friendName,
        avatarDataUrl: activePairCelebrationPeer.avatarDataUrl,
        avatarColorHex: activePairCelebrationPeer.avatarColorHex,
        initials: knownPeer?.initials,
        sizeClass: 'avatar-post',
        isOnline: activePairCelebrationPeer.isOnline !== false,
      }));
    }
    if (titleEl) titleEl.textContent = `${friendName} connected!`;
    if (handleEl) {
      handleEl.replaceChildren();
      if (handle) handleEl.appendChild(buildHandleSpan(handle, knownPeer?.shortTag));
      handleEl.hidden = !handle;
    }
    const switchEl = dlg.querySelector('.pair-modal-switch');
    if (switchEl) switchEl.hidden = true;
    if (byId('pair-tab-panel')) byId('pair-tab-panel').hidden = true;
    if (byId('airshare-tab-panel')) byId('airshare-tab-panel').hidden = true;
    celPanel.hidden = false;
    if (!dlg.open) {
      bindModalOpenToken('pair-qr-dialog', 'pair_celebration', peerId || rootId, activePairCelebrationPeer);
      dlg.showModal?.();
    }
    void syncQrDialogWakeLock();
    sayHelloBtn?.focus();
  }

  async function redeemPendingDeferredInviteIfReady() {
    if (!pendingDeferredInviteUri || nodeLifecycleStatus.state !== 'active') return;
    const myEpoch = sessionEpoch;
    const uri = pendingDeferredInviteUri;
    pendingDeferredInviteUri = '';
    appState.pendingDeferredInviteUri = '';
    const res = await invokeIpc('pair_ticket_connect', { uri });
    if (sessionEpoch !== myEpoch) return;
    if (res?.ok === false) {
      showToast(sanitizeUserError(res.error, 'Could not connect with that invite link.'));
      return;
    }
    await refreshState();
    if (sessionEpoch !== myEpoch) return;
    if (res?.pendingAcceptance === true) {
      showToast(`Friend request sent to ${res.displayName || 'friend'}.`);
    } else {
      showPairCelebrationPanel(res);
    }
  }

  async function mintAndRenderPairQr() {
    resetPairCelebrationPanel();
    const rotStatus = byId('pair-rotate-status');
    if (rotStatus) { rotStatus.hidden = true; rotStatus.textContent = ''; }
    const myEpoch = sessionEpoch;
    const myGen = ++inviteTicketGen;
    const res = await invokeIpc('pair_ticket_mint', {});
    if (sessionEpoch !== myEpoch || myGen !== inviteTicketGen) return;
    if (res && res.ok !== false) lastMintedPairTicket = res;
    const uri = res?.shareUrl || res?.uri || '';
    if (byId('pair-minted-uri')) byId('pair-minted-uri').value = uri;
    const wrap = byId('pair-qr-svg-wrap');
    if (!wrap) return;
    const qrSvg = buildSafeSvgFromMarkup(res?.qrSvg);
    if (qrSvg) {
      wrap.replaceChildren(qrSvg);
    } else {
      const errMsg = sanitizeUserError(res?.error, 'Could not generate invite QR code. Please try again.');
      wrap.replaceChildren(
        el('div', { className: 'pair-qr-error', attrs: { role: 'alert' } }, [
          el('p', { className: 'empty-sub', text: errMsg }),
          btnEl('btn-secondary', 'Retry', () => { void mintAndRenderPairQr(); }),
        ]),
      );
    }
  }

  async function mintAndSharePairInvite(triggerBtn = null, { eventTitle = '', eventTimeLabel = '', reuseDialogTicket = false } = {}) {
    const myEpoch = sessionEpoch;
    let ticket = reuseDialogTicket && lastMintedPairTicket?.uri ? lastMintedPairTicket : null;
    if (!ticket) {
      const myGen = ++inviteTicketGen;
      const res = await invokeIpc('pair_ticket_mint', {});
      if (sessionEpoch !== myEpoch) return;
      if (!res || res.ok === false || (!res.shareUrl && !res.uri)) {
        showToast(sanitizeUserError(res?.error, 'Could not create invite link.'));
        return;
      }
      if (myGen !== inviteTicketGen) {
        if (lastMintedPairTicket?.uri) {
          ticket = lastMintedPairTicket;
        } else {
          return;
        }
      } else {
        lastMintedPairTicket = res;
        ticket = res;
        if (byId('pair-qr-dialog')?.open && byId('pair-minted-uri')) {
          byId('pair-minted-uri').value = res.shareUrl || res.uri || '';
          const qrSvg = buildSafeSvgFromMarkup(res.qrSvg);
          if (qrSvg && byId('pair-qr-svg-wrap')) byId('pair-qr-svg-wrap').replaceChildren(qrSvg);
        }
      }
    }
    const link = ticket.shareUrl || ticket.uri || '';
    if (!link) return;
    const prefixLine = eventTitle
      ? `${eventTitle}${eventTimeLabel ? ` · ${eventTimeLabel}` : ''}\n`
      : '';
    const message = `${prefixLine}${VIRAL_INVITE_PREFIX}${link}`;
    if (typeof navigator.share === 'function') {
      try {
        await navigator.share({ title: eventTitle || 'Connect on Mycelium', text: message });
        return;
      } catch (err) {
        if (err && err.name === 'AbortError') return;
      }
    }
    const copied = await copyTextWithFallback(message);
    if (sessionEpoch !== myEpoch) return;
    reportCopyFeedback(triggerBtn, copied, {
      statusMessage: copied ? 'Invite copied' : 'Copy failed',
    });
    showToast(copied ? 'Invite link copied' : 'Could not copy invite link');
  }

  function normalizeAirShareReceiveWindow(rawRw) {
    if (!rawRw || typeof rawRw !== 'object') return null;
    const rawRem = rawRw.remainingSecs ?? rawRw.remainingWindowSecs;
    const hasCanonicalRem = rawRem !== undefined && rawRem !== null && Number.isFinite(Number(rawRem));
    const expUnixS = Number(rawRw.expiresAtUnixS) || 0;
    const baseRemainingSecs = hasCanonicalRem
      ? Math.max(0, Math.floor(Number(rawRem)))
      : (expUnixS > 0 ? Math.max(0, expUnixS - Math.floor(Date.now() / 1000)) : 0);
    return {
      ...rawRw,
      active: Boolean(rawRw.active) && baseRemainingSecs > 0,
      remainingSecs: baseRemainingSecs,
      syncedAtMonoMs: performance.now(),
    };
  }

  function currentAirShareWindowRemainingSecs(rw) {
    if (!rw || !rw.active) return 0;
    const base = Math.max(0, Math.floor(Number(rw.remainingSecs ?? rw.remainingWindowSecs) || 0));
    const syncedAt = Number(rw.syncedAtMonoMs);
    const elapsedS = Number.isFinite(syncedAt)
      ? Math.floor(Math.max(0, performance.now() - syncedAt) / 1000)
      : 0;
    return Math.max(0, base - elapsedS);
  }

  function formatCountdownMmSs(remainingSecs) {
    const s = Math.max(0, Math.floor(Number(remainingSecs) || 0));
    const mm = String(Math.floor(s / 60));
    const ss = String(s % 60).padStart(2, '0');
    return `${mm}:${ss}`;
  }

  function syncAirShareTimer() {
    clearInterval(airshareTimerInterval);
    airshareTimerInterval = null;
    const timerEl = byId('airshare-receive-timer');
    const rw = appState.airshare?.receiveWindow;
    const dlg = byId('pair-qr-dialog');
    if (!appState.airshare?.active || !rw?.active) {
      airshareExpiryStoppingFor = '';
      if (timerEl) timerEl.textContent = '';
      return;
    }
    if (!timerEl) return;
    const myEpoch = sessionEpoch;
    const myWindowKey = String(rw.sessionId || rw.expiresAtUnixS || 'active');
    const tick = () => {
      if (sessionEpoch !== myEpoch || appState.airshare?.receiveWindow !== rw) {
        clearInterval(airshareTimerInterval);
        airshareTimerInterval = null;
        return;
      }
      const left = currentAirShareWindowRemainingSecs(rw);
      timerEl.textContent = `Listening... ${formatCountdownMmSs(left)}`;
      if (left <= 0) {
        clearInterval(airshareTimerInterval);
        airshareTimerInterval = null;
        if (dlg?.open && airshareExpiryStoppingFor !== myWindowKey) {
          airshareExpiryStoppingFor = myWindowKey;
          void invokeIpc('airshare_receive_stop', {}).finally(() => {
            if (sessionEpoch === myEpoch) void refreshAirShareStatus();
          });
        }
      }
    };
    tick();
    if (sessionEpoch === myEpoch && dlg?.open && currentAirShareWindowRemainingSecs(rw) > 0) {
      airshareTimerInterval = setInterval(tick, 1000);
    }
  }

  function decodeBase64ToBytes(rawBase64) {
    const normalized = String(rawBase64 || '').trim().replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLen);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function encodeBytesToBase64(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    const CHUNK = 0x8000;
    const parts = [];
    for (let i = 0; i < arr.length; i += CHUNK) {
      const slice = arr.subarray(i, Math.min(i + CHUNK, arr.length));
      parts.push(String.fromCharCode.apply(null, slice));
    }
    return btoa(parts.join(''));
  }

  function triggerBlobDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function openEventCheckinQrDialog(evt) {
    const dialog = byId('event-checkin-qr-dialog');
    const titleEl = byId('event-checkin-qr-event-title');
    const wrap = byId('event-checkin-qr-svg-wrap');
    const uriInput = byId('event-checkin-qr-uri');
    const statusEl = byId('event-checkin-qr-status');
    const downloadBtn = byId('event-checkin-qr-download-btn');
    const printBtn = byId('event-checkin-qr-print-btn');
    if (!dialog || !evt) return;
    const eventId = evt.eventId || evt.id;
    const myEpoch = sessionEpoch;
    const modalEntry = bindModalOpenToken('event-checkin-qr-dialog', 'checkin_qr', String(eventId || ''), evt);
    activeCheckinQrData = null;
    if (titleEl) titleEl.textContent = evt.title || 'Event Check-In';
    if (uriInput) uriInput.value = '';
    if (wrap) wrap.replaceChildren(el('p', { className: 'empty-sub', text: 'Loading QR code...' }));
    if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }
    if (downloadBtn) downloadBtn.disabled = true;
    if (printBtn) printBtn.disabled = true;
    dialog.showModal();

    const res = await invokeIpc('gathering_checkin_qr', { eventId });
    if (sessionEpoch !== myEpoch || !dialog.open || !isModalTokenCurrent('event-checkin-qr-dialog', modalEntry.token)) return;
    if (res?.ok === false || !res?.qrSvg) {
      const msg = sanitizeUserError(res?.error, 'Could not load venue check-in QR code.');
      if (wrap) wrap.replaceChildren();
      if (statusEl) { statusEl.hidden = false; statusEl.textContent = msg; }
      return;
    }
    const cleanTitle = res.title || evt.title || 'Event Check-In';
    if (titleEl) titleEl.textContent = cleanTitle;
    if (uriInput) uriInput.value = res.uri || '';
    const svgNode = buildSafeSvgFromMarkup(res.qrSvg, { sizePx: 260, ariaLabel: `${cleanTitle} check-in QR code` });
    if (wrap) {
      if (svgNode) wrap.replaceChildren(svgNode);
      else wrap.replaceChildren(el('p', { className: 'empty-sub', text: 'Could not display QR code.' }));
    }
    activeCheckinQrData = {
      eventId,
      title: cleanTitle,
      uri: res.uri || '',
      qrSvg: res.qrSvg,
    };
    if (downloadBtn) downloadBtn.disabled = false;
    if (printBtn) printBtn.disabled = false;
  }

  function stopCheckinCamera() {
    checkinCameraGen += 1;
    checkinCameraStarting = false;
    if (checkinCameraTimer) {
      clearInterval(checkinCameraTimer);
      checkinCameraTimer = null;
    }
    if (checkinCameraStream) {
      try {
        checkinCameraStream.getTracks().forEach((t) => t.stop());
      } catch { /* ignore */ }
      checkinCameraStream = null;
    }
    const video = byId('checkin-camera-video');
    if (video) {
      try { video.pause(); } catch { /* ignore */ }
      video.srcObject = null;
    }
    const wrap = byId('checkin-camera-wrap');
    if (wrap) wrap.hidden = true;
    const toggleBtn = byId('checkin-camera-toggle-btn');
    if (toggleBtn) toggleBtn.textContent = 'Use Camera';
  }

  function openEventCheckinScanDialog(evt) {
    const dialog = byId('event-checkin-scan-dialog');
    const subtitleEl = byId('event-checkin-scan-subtitle');
    const form = byId('event-checkin-paste-form');
    const statusEl = byId('event-checkin-scan-status');
    const photoInput = byId('checkin-photo-input');
    if (!dialog) return;
    stopCheckinCamera();
    checkinScanInFlight = false;
    bindModalOpenToken('event-checkin-scan-dialog', 'checkin_scan', String(evt?.eventId || evt?.id || ''), evt || null);
    form?.reset();
    if (photoInput) photoInput.value = '';
    if (statusEl) { statusEl.hidden = true; statusEl.className = 'dialog-status'; statusEl.textContent = ''; }
    if (subtitleEl) {
      const evTitle = evt?.title ? ` for "${evt.title}"` : '';
      subtitleEl.textContent = `Scan the venue QR code${evTitle} with your camera, choose a photo, or paste the check-in link.`;
    }
    dialog.showModal();
  }

  async function decodeQrFromCanvasSource(source, rawW, rawH) {
    if (!rawW || !rawH) return null;
    const maxDim = 1024;
    const scale = Math.min(1, maxDim / Math.max(rawW, rawH));
    const width = Math.max(21, Math.min(4096, Math.round(rawW * scale)));
    const height = Math.max(21, Math.min(4096, Math.round(rawH * scale)));
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) return null;
    ctx.drawImage(source, 0, 0, width, height);
    const rgba = ctx.getImageData(0, 0, width, height).data;
    const gray = new Uint8Array(width * height);
    for (let i = 0, p = 0; i < gray.length; i += 1, p += 4) {
      gray[i] = Math.round(0.299 * rgba[p] + 0.587 * rgba[p + 1] + 0.114 * rgba[p + 2]);
    }
    const grayBase64 = encodeBytesToBase64(gray);
    const res = await invokeIpc('qr_decode_gray', { width, height, grayBase64 });
    return (res && res.ok !== false && typeof res.decoded === 'string' && res.decoded.trim())
      ? res.decoded.trim()
      : null;
  }

  async function submitCheckinUri(rawUri) {
    const uri = String(rawUri || '').trim();
    const statusEl = byId('event-checkin-scan-status');
    const submitBtn = byId('event-checkin-scan-submit-btn');
    if (!uri) {
      if (statusEl) { statusEl.hidden = false; statusEl.className = 'dialog-status is-error'; statusEl.textContent = 'Please scan a QR code or paste a check-in link.'; }
      return false;
    }
    if (checkinScanInFlight || isActionInFlight('checkin:scan')) return false;
    const myModalToken = currentModalToken('event-checkin-scan-dialog');
    let okResult = false;
    await runExclusiveAction('checkin:scan', submitBtn, async (myEpoch) => {
      checkinScanInFlight = true;
      if (statusEl) { statusEl.hidden = false; statusEl.className = 'dialog-status'; statusEl.textContent = 'Checking in...'; }
      try {
        const res = await invokeIpc('gathering_checkin_scan', { uri });
        if (sessionEpoch !== myEpoch) return;
        const tokenStillCurrent = !myModalToken || isModalTokenCurrent('event-checkin-scan-dialog', myModalToken);
        if (res?.ok === false) {
          if (tokenStillCurrent && statusEl) {
            statusEl.hidden = false;
            statusEl.className = 'dialog-status is-error';
            statusEl.textContent = sanitizeUserError(res.error, 'Could not verify that check-in code.');
          }
          return;
        }
        if (tokenStillCurrent) {
          stopCheckinCamera();
          byId('event-checkin-paste-form')?.reset();
          if (statusEl) statusEl.hidden = true;
          if (myModalToken) {
            closeDialogIfTokenMatches('event-checkin-scan-dialog', myModalToken);
          } else {
            byId('event-checkin-scan-dialog')?.close();
          }
        }
        await refreshState();
        if (sessionEpoch === myEpoch) showToast('Checked in!');
        okResult = true;
      } finally {
        if (sessionEpoch === myEpoch) checkinScanInFlight = false;
      }
    });
    return okResult;
  }

  async function startCheckinCamera() {
    const dialog = byId('event-checkin-scan-dialog');
    const statusEl = byId('event-checkin-scan-status');
    const video = byId('checkin-camera-video');
    const wrap = byId('checkin-camera-wrap');
    const toggleBtn = byId('checkin-camera-toggle-btn');
    if (!dialog?.open || !video || !wrap || checkinCameraStream || checkinCameraStarting) return;
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
      if (statusEl) {
        statusEl.hidden = false;
        statusEl.className = 'dialog-status is-error';
        statusEl.textContent = 'Camera is unavailable in this browser. Choose a QR photo or paste the link instead.';
      }
      return;
    }
    const myEpoch = sessionEpoch;
    const myModalToken = currentModalToken('event-checkin-scan-dialog');
    const myCamGen = ++checkinCameraGen;
    checkinCameraStarting = true;
    if (toggleBtn) toggleBtn.textContent = 'Starting Camera...';
    const isCameraGenStale = () => (
      sessionEpoch !== myEpoch
      || myCamGen !== checkinCameraGen
      || !dialog.open
      || (Boolean(myModalToken) && !isModalTokenCurrent('event-checkin-scan-dialog', myModalToken))
    );
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false,
      });
      if (isCameraGenStale()) {
        try { stream.getTracks().forEach((t) => t.stop()); } catch { /* ignore */ }
        return;
      }
      checkinCameraStream = stream;
      checkinCameraStarting = false;
      video.srcObject = stream;
      await video.play();
      if (isCameraGenStale()) {
        stopCheckinCamera();
        return;
      }
      wrap.hidden = false;
      if (toggleBtn) toggleBtn.textContent = 'Stop Camera';
      if (statusEl) { statusEl.hidden = false; statusEl.className = 'dialog-status'; statusEl.textContent = 'Point your camera at the venue check-in QR code...'; }
      let frameBusy = false;
      checkinCameraTimer = setInterval(async () => {
        if (frameBusy || checkinScanInFlight || !checkinCameraStream || isCameraGenStale()) return;
        if (!video.videoWidth || !video.videoHeight) return;
        frameBusy = true;
        try {
          const decoded = await decodeQrFromCanvasSource(video, video.videoWidth, video.videoHeight);
          if (decoded && !isCameraGenStale()) {
            stopCheckinCamera();
            await submitCheckinUri(decoded);
          }
        } catch { /* keep scanning */ } finally {
          frameBusy = false;
        }
      }, 450);
    } catch {
      if (myCamGen === checkinCameraGen) {
        stopCheckinCamera();
        if (dialog.open && (!myModalToken || isModalTokenCurrent('event-checkin-scan-dialog', myModalToken)) && statusEl) {
          statusEl.hidden = false;
          statusEl.className = 'dialog-status is-error';
          statusEl.textContent = 'Could not access camera. Choose a QR photo or paste the check-in link instead.';
        }
      }
    } finally {
      if (myCamGen === checkinCameraGen) {
        checkinCameraStarting = false;
      }
    }
  }

  function sanitizeDownloadFileName(rawName, fallbackCid = '') {
    const base = String(rawName || '').trim().split(/[\\/]/).pop().replace(/^\.+/, '').trim();
    if (base) return base;
    const prefix = String(fallbackCid || '').trim().slice(0, 8);
    return prefix ? `received-${prefix}` : 'received-file';
  }

  function cacheAirShareQrSvg(qrUri, svgMarkup) {
    const cleanUri = String(qrUri || '').trim();
    if (!cleanUri || typeof svgMarkup !== 'string' || !svgMarkup.includes('<svg')) return;
    if (airshareQrSvgCache.size >= 32 && !airshareQrSvgCache.has(cleanUri)) {
      airshareQrSvgCache.delete(airshareQrSvgCache.keys().next().value);
    }
    airshareQrSvgCache.set(cleanUri, svgMarkup);
    airshareQrFailedUris.delete(cleanUri);
  }

  function syncAirShareReceiveQr(rw) {
    const qrWrap = byId('airshare-receive-qr-wrap');
    if (!qrWrap) return;
    const qrUri = String(rw?.active ? (rw.qrUri || '') : '').trim();
    if (!qrUri) {
      qrWrap.hidden = true;
      qrWrap.replaceChildren();
      delete qrWrap.dataset.qrUri;
      return;
    }
    if (typeof rw?.qrSvg === 'string' && rw.qrSvg.includes('<svg')) {
      cacheAirShareQrSvg(qrUri, rw.qrSvg);
    }
    const cachedSvg = airshareQrSvgCache.get(qrUri);
    if (cachedSvg) {
      if (qrWrap.dataset.qrUri !== qrUri || qrWrap.childElementCount === 0) {
        const svgNode = buildSafeSvgFromMarkup(cachedSvg, { sizePx: 176, ariaLabel: 'Nearby receive QR code' });
        if (svgNode) {
          qrWrap.replaceChildren(svgNode);
          qrWrap.dataset.qrUri = qrUri;
          qrWrap.hidden = false;
        }
      } else {
        qrWrap.hidden = false;
      }
      return;
    }
    if (airshareQrFailedUris.has(qrUri) || airshareQrInFlightUri === qrUri) return;
    airshareQrInFlightUri = qrUri;
    const myEpoch = sessionEpoch;
    void invokeIpc('qr_svg', { data: qrUri })
      .then((res) => {
        if (sessionEpoch !== myEpoch) return;
        const rawSvg = res?.ok !== false ? (res?.svg || res?.qrSvg || '') : '';
        if (typeof rawSvg === 'string' && rawSvg.includes('<svg')) {
          cacheAirShareQrSvg(qrUri, rawSvg);
          const curUri = String(appState.airshare?.receiveWindow?.qrUri || '').trim();
          if (curUri === qrUri && qrWrap) {
            const svgNode = buildSafeSvgFromMarkup(rawSvg, { sizePx: 176, ariaLabel: 'Nearby receive QR code' });
            if (svgNode) {
              qrWrap.replaceChildren(svgNode);
              qrWrap.dataset.qrUri = qrUri;
              qrWrap.hidden = false;
            }
          }
        } else {
          airshareQrFailedUris.add(qrUri);
          if (qrWrap && qrWrap.dataset.qrUri !== qrUri) qrWrap.hidden = true;
        }
      })
      .finally(() => {
        if (sessionEpoch === myEpoch && airshareQrInFlightUri === qrUri) airshareQrInFlightUri = '';
      });
  }

  async function refreshAirShareStatus() {
    const myEpoch = sessionEpoch;
    nextAirShareRefreshGen += 1;
    const myGen = nextAirShareRefreshGen;
    const res = await invokeIpc('airshare_status', {});
    if (sessionEpoch !== myEpoch || myGen < lastAppliedAirShareRefreshGen) return;
    if (res && res.ok !== false) {
      lastAppliedAirShareRefreshGen = myGen;
      appState.airshare = {
        active: Boolean(res.active),
        receiveWindow: normalizeAirShareReceiveWindow(res.receiveWindow),
        pendingOffers: Array.isArray(res.pendingOffers) ? res.pendingOffers : [],
        activeTransfers: Array.isArray(res.activeTransfers) ? res.activeTransfers : [],
        nearbyReceivers: Array.isArray(res.nearbyReceivers) ? res.nearbyReceivers : [],
        completedItems: Array.isArray(res.completedItems) ? res.completedItems : [],
      };
      renderAirShareUi();
    }
  }

  function setPairModalTab(tab) {
    resetPairCelebrationPanel();
    const isAir = tab === 'airshare';
    appState.activePairTab = isAir ? 'airshare' : 'pair';
    const pairBtn = byId('pair-tab-btn'), airBtn = byId('airshare-tab-btn');
    const pairPanel = byId('pair-tab-panel'), airPanel = byId('airshare-tab-panel');
    if (pairBtn) { pairBtn.classList.toggle('is-active', !isAir); pairBtn.setAttribute('aria-selected', !isAir ? 'true' : 'false'); }
    if (airBtn) { airBtn.classList.toggle('is-active', isAir); airBtn.setAttribute('aria-selected', isAir ? 'true' : 'false'); }
    if (pairPanel) pairPanel.hidden = isAir;
    if (airPanel) airPanel.hidden = !isAir;
    if (isAir) void refreshAirShareStatus();
  }

  function renderAirShareUi() {
    const air = appState.airshare || {};
    const rw = air.receiveWindow;
    const isActive = Boolean(air.active && rw?.active);
    const toggleBtn = byId('airshare-receive-toggle-btn');
    const activeWrap = byId('airshare-receive-active');
    const sasEl = byId('airshare-receive-sas');
    const uriEl = byId('airshare-receive-uri');
    if (toggleBtn) {
      toggleBtn.textContent = isActive ? 'Stop Receiving' : 'Start Receiving';
      toggleBtn.className = isActive ? 'btn-outline-sm btn-danger-outline' : 'btn-primary-pill btn-sm';
      toggleBtn.disabled = isActionInFlight('airshare:toggle');
    }
    const sendSubmitBtn = byId('airshare-send-submit-btn');
    if (sendSubmitBtn) {
      sendSubmitBtn.disabled = isActionInFlight('airshare:send');
    }
    if (activeWrap) activeWrap.hidden = !isActive;
    if (isActive) {
      if (sasEl) sasEl.textContent = rw.sasCode || '---';
      if (uriEl) uriEl.value = rw.qrUri || '';
      syncAirShareReceiveQr(rw);
      syncAirShareTimer();
    } else {
      syncAirShareReceiveQr(null);
      clearInterval(airshareTimerInterval);
      airshareTimerInterval = null;
    }

    const nearbyWrap = byId('airshare-nearby-receivers-wrap');
    const nearbyList = byId('airshare-nearby-receivers-list');
    const sendUriInput = byId('airshare-send-uri-input');
    const nowUnixS = Math.floor(Date.now() / 1000);
    const nearbyReceivers = (Array.isArray(air.nearbyReceivers) ? air.nearbyReceivers : []).filter(
      (rx) => rx && typeof rx.qrUri === 'string' && rx.qrUri.trim() && (!rx.expiresAtUnixS || Number(rx.expiresAtUnixS) > nowUnixS),
    );
    if (nearbyWrap) nearbyWrap.hidden = nearbyReceivers.length === 0;
    if (nearbyList) {
      const currentTargetUri = String(sendUriInput?.value || '').trim();
      nearbyList.replaceChildren();
      nearbyReceivers.forEach((rx) => {
        const rxUri = String(rx.qrUri || '').trim();
        const isSelected = Boolean(currentTargetUri && currentTargetUri === rxUri);
        const chip = btnEl(
          isSelected ? 'airshare-receiver-chip is-selected' : 'airshare-receiver-chip',
          `Code ${rx.sasCode || '---'}`,
          () => {
            const input = byId('airshare-send-uri-input');
            const statusEl = byId('airshare-send-status');
            if (input) input.value = rxUri;
            if (statusEl) statusEl.hidden = true;
            renderAirShareUi();
            const fileInput = byId('airshare-send-file-input');
            if (fileInput && (!fileInput.files || fileInput.files.length === 0)) {
              fileInput.focus();
            }
          },
          {
            dataset: { qrUri: rxUri },
            attrs: { 'aria-pressed': isSelected ? 'true' : 'false' },
          },
        );
        nearbyList.appendChild(chip);
      });
    }

    const pendingList = byId('airshare-pending-list');
    const pendingOffers = Array.isArray(air.pendingOffers) ? air.pendingOffers : [];
    if (pendingList) {
      pendingList.replaceChildren();
      if (pendingOffers.length === 0) {
        pendingList.appendChild(el('p', { className: 'field-help', text: 'No pending nearby offers.' }));
      } else {
        pendingOffers.forEach((offer) => {
          const offerItems = Array.isArray(offer.items) ? offer.items : [];
          const itemCount = Math.max(Number(offer.itemCount || 0), offerItems.length);
          const itemNames = offerItems
            .map((it) => String(it?.titleHint || '').trim() || String(it?.mime || '').trim())
            .filter(Boolean);
          const mimes = Array.isArray(offer.mimeTypes) && offer.mimeTypes.length > 0 ? offer.mimeTypes.join(', ') : 'File';
          const detailLabel = itemNames.length > 0 ? itemNames.join(', ') : mimes;
          const sizeStr = formatMediaSize(offer.totalBytes) || `${Number(offer.totalBytes || 0)} B`;
          const sasMatches = Boolean(isActive && rw?.sasCode && offer.sasCode === rw.sasCode);
          const offerActionKey = `airshare:offer:${offer.transferId}`;
          const offerBusy = isActionInFlight(offerActionKey);
          let declineBtn;
          let acceptBtn;
          declineBtn = btnEl('btn-ghost-pill btn-sm', 'Decline', async () => {
            await runExclusiveAction(offerActionKey, [declineBtn, acceptBtn], async (myEpoch) => {
              const res = await invokeIpc('airshare_offer_decline', { transferId: offer.transferId });
              if (sessionEpoch !== myEpoch) return;
              if (!res || res.ok === false) {
                showToast(sanitizeUserError(res?.error, 'Could not decline offer.'));
              }
              await refreshAirShareStatus();
            });
          }, { disabled: offerBusy });
          acceptBtn = btnEl('btn-primary-pill btn-sm', 'Accept', async () => {
            await runExclusiveAction(offerActionKey, [declineBtn, acceptBtn], async (myEpoch) => {
              const res = await invokeIpc('airshare_offer_accept', { transferId: offer.transferId });
              if (sessionEpoch !== myEpoch) return;
              if (!res || res.ok === false) {
                showToast(sanitizeUserError(res?.error, 'Could not accept offer.'));
              } else {
                showToast('Transfer accepted');
              }
              await refreshAirShareStatus();
            });
          }, { disabled: offerBusy });
          pendingList.appendChild(el('div', { className: 'airshare-item-row' }, [
            el('div', { className: 'airshare-item-top' }, [
              el('strong', { text: `${itemCount} ${itemCount === 1 ? 'item' : 'items'} · ${sizeStr}` }),
              el('span', { className: sasMatches ? 'post-scope-badge is-local' : 'post-scope-badge is-group', text: `Code: ${offer.sasCode || '---'}` }),
            ]),
            el('span', { className: 'airshare-item-meta', text: detailLabel }),
            el('div', { className: 'airshare-item-actions' }, [
              declineBtn,
              acceptBtn,
            ]),
          ]));
        });
      }
    }

    const transfersSec = byId('airshare-transfers-section');
    const transfersList = byId('airshare-transfers-list');
    const activeTransfers = Array.isArray(air.activeTransfers) ? air.activeTransfers : [];
    if (transfersSec) transfersSec.hidden = activeTransfers.length === 0;
    if (transfersList) {
      transfersList.replaceChildren();
      activeTransfers.forEach((tr) => {
        const totalChunks = Math.max(1, Number(tr.totalChunks || 1));
        const recvChunks = Math.max(0, Number(tr.receivedChunks || 0));
        const totalBytes = Math.max(0, Number(tr.totalBytes || 0));
        const recvBytes = Math.max(0, Number(tr.receivedBytes || 0));
        const rawRatio = totalBytes > 0 ? (recvBytes / totalBytes) : (recvChunks / totalChunks);
        const pct = tr.completed ? 100 : Math.min(100, Math.max(0, Math.round(rawRatio * 100)));
        const dirLabel = tr.direction === 'outbound' ? 'Sending' : 'Receiving';
        const progressFill = el('div', { className: 'airshare-progress-fill' });
        progressFill.style.width = `${pct}%`;
        transfersList.appendChild(el('div', { className: 'airshare-item-row' }, [
          el('div', { className: 'airshare-item-top' }, [
            el('strong', { text: `${dirLabel} · Code ${tr.sasCode || '---'}` }),
            el('span', { className: 'airshare-item-meta', text: tr.completed ? 'Complete' : `${pct}%` }),
          ]),
          el('div', { className: 'airshare-progress-bar' }, progressFill),
          el('span', {
            className: 'airshare-item-meta',
            text: `${formatMediaSize(recvBytes) || `${recvBytes} B`} / ${formatMediaSize(totalBytes) || `${totalBytes} B`}`,
          }),
        ]));
      });
    }

    const completedSec = byId('airshare-completed-section');
    const completedList = byId('airshare-completed-list');
    const completedItems = Array.isArray(air.completedItems) ? air.completedItems : [];
    if (completedSec) completedSec.hidden = completedItems.length === 0;
    if (completedList) {
      completedList.replaceChildren();
      completedItems.forEach((item) => {
        const fileName = sanitizeDownloadFileName(item.titleHint, item.cid);
        const sizeLabel = formatMediaSize(item.byteLen) || `${Number(item.byteLen || 0)} B`;
        const hasTextPreview = typeof item.textPreview === 'string';
        const isTextItem = hasTextPreview || String(item.mime || '').toLowerCase().startsWith('text/');
        const exportActionKey = `airshare:export:${item.transferId}:${item.cid}`;
        const exportBusy = isActionInFlight(exportActionKey);
        const actions = [];
        if (isTextItem) {
          const copyBtn = btnEl('btn-outline-sm', 'Copy', async (e) => {
            const btn = e.currentTarget;
            await runExclusiveAction(exportActionKey, btn, async (myEpoch) => {
              const res = await invokeIpc('airshare_item_export', {
                transferId: item.transferId,
                cid: item.cid,
              });
              if (sessionEpoch !== myEpoch) return;
              const textToCopy = typeof res?.textUtf8 === 'string'
                ? res.textUtf8
                : (typeof item.textPreview === 'string' ? item.textPreview : '');
              if (!textToCopy) {
                reportCopyFeedback(btn, false);
                showToast(sanitizeUserError(res?.error, 'Could not copy text.'));
                return;
              }
              const copied = await copyTextWithFallback(textToCopy);
              if (sessionEpoch !== myEpoch) return;
              reportCopyFeedback(btn, copied, { copiedText: 'Copied', restoreText: 'Copy' });
              showToast(copied ? 'Copied to clipboard' : 'Could not copy text.');
            });
          }, { disabled: exportBusy });
          actions.push(el('span', { className: 'copy-feedback-wrap' }, [
            copyBtn,
            el('span', { className: 'copy-status-tip', attrs: { role: 'status' } }),
          ]));
        }
        actions.push(btnEl('btn-primary-pill btn-sm', 'Download', async (e) => {
          const btn = e.currentTarget;
          await runExclusiveAction(exportActionKey, btn, async (myEpoch) => {
            try {
              const res = await invokeIpc('airshare_item_export', {
                transferId: item.transferId,
                cid: item.cid,
              });
              if (sessionEpoch !== myEpoch) return;
              if (!res || res.ok === false || typeof res.dataBase64 !== 'string') {
                showToast(sanitizeUserError(res?.error, 'Could not download received file.'));
                return;
              }
              const bytes = decodeBase64ToBytes(res.dataBase64);
              const mime = String(res.mime || item.mime || 'application/octet-stream').trim() || 'application/octet-stream';
              const dlName = sanitizeDownloadFileName(res.titleHint || fileName, item.cid);
              const blob = new Blob([bytes], { type: mime });
              const objUrl = URL.createObjectURL(blob);
              const anchor = el('a', { href: objUrl, download: dlName, hidden: true });
              document.body.appendChild(anchor);
              anchor.click();
              anchor.remove();
              setTimeout(() => URL.revokeObjectURL(objUrl), 1000);
            } catch {
              if (sessionEpoch === myEpoch) showToast('Could not download received file.');
            }
          });
        }, { disabled: exportBusy }));

        completedList.appendChild(el('div', { className: 'airshare-item-row' }, [
          el('div', { className: 'airshare-item-top' }, [
            el('strong', { className: 'airshare-item-filename', text: fileName }),
            el('span', { className: 'post-scope-badge is-local', text: `Code: ${item.sasCode || '---'}` }),
          ]),
          el('span', { className: 'airshare-item-meta', text: sizeLabel }),
          hasTextPreview && item.textPreview.length > 0
            ? el('pre', { className: 'airshare-text-preview', text: item.textPreview })
            : null,
          el('div', { className: 'airshare-item-actions' }, actions),
        ]));
      });
    }
  }

  function renderAllViews() {
    renderAccountDock(); renderDiscoverySidebar(); renderUnreadBadge();
    renderFeed(); renderSearchPanel(); renderChat(); renderFriendsDirectory(); renderGatherings(); renderProfileView();
    if (byId('pair-qr-dialog')?.open && appState.activePairTab === 'airshare') {
      renderAirShareUi();
    }
    if (byId('gathering-create-form') && !byId('gathering-create-form').hidden) {
      renderCreateEventInviteesPicker();
    }
  }

  // 17. Interactive Controls & Boot
  function wireMediaPicker(inputId, rowId, clearId, onScrubbed, pillId = null, hidePillOnClear = Boolean(pillId)) {
    const input = byId(inputId), row = byId(rowId), clearBtn = byId(clearId), pill = pillId ? byId(pillId) : null;
    const clear = () => {
      onScrubbed(null);
      if (input) input.value = '';
      if (row) row.hidden = true;
      if (pill && hidePillOnClear) { pill.hidden = true; pill.textContent = ''; }
      if (clearBtn && hidePillOnClear) clearBtn.hidden = true;
    };
    clearBtn?.addEventListener('click', clear);
    input?.addEventListener('change', async () => {
      const file = input.files?.[0];
      if (!file) return;
      const scrubbed = await readAndScrubMediaFile(file, { allowAnyFile: false });
      if (!scrubbed?.mediaUri) {
        input.value = '';
        return;
      }
      onScrubbed(scrubbed);
      if (row) row.hidden = false;
      if (pill) {
        pill.hidden = false;
        pill.textContent = scrubbed.mediaKind === 'video' ? 'Video attached' : 'Photo attached';
      }
      if (clearBtn) clearBtn.hidden = false;
    });
    return clear;
  }

  function wireInteractiveControls() {
    document.addEventListener('visibilitychange', syncFocusState);
    const onViewportScrollOrResize = () => {
      if (appState.activeTab === 'chat' && appState.activeThreadOpen && !document.hidden) {
        scheduleFocusStateSync(120);
      }
    };
    window.addEventListener('scroll', onViewportScrollOrResize, { passive: true });
    window.addEventListener('resize', onViewportScrollOrResize, { passive: true });
    window.addEventListener('pagehide', stopCheckinCamera);
    ['open-pair-qr-btn', 'mobile-add-friend-btn', 'friends-add-btn'].forEach((id) => byId(id)?.addEventListener('click', () => {
      bindModalOpenToken('pair-qr-dialog', 'pair_qr', '', null);
      setPairModalTab('pair');
      void mintAndRenderPairQr();
    }));
    byId('profile-qr-btn')?.addEventListener('click', () => {
      bindModalOpenToken('pair-qr-dialog', 'pair_qr', '', null);
      setPairModalTab('pair');
      void mintAndRenderPairQr();
      const dlg = byId('pair-qr-dialog');
      if (dlg && !dlg.open) dlg.showModal?.();
    });
    byId('profile-share-invite-btn')?.addEventListener('click', (e) => {
      void mintAndSharePairInvite(e.currentTarget);
    });
    byId('share-pair-ticket-btn')?.addEventListener('click', (e) => {
      void mintAndSharePairInvite(e.currentTarget, { reuseDialogTicket: true });
    });
    byId('pair-celebration-say-hello-btn')?.addEventListener('click', () => {
      const targetPeer = activePairCelebrationPeer;
      byId('pair-qr-dialog')?.close();
      resetPairCelebrationPanel();
      if (targetPeer) {
        openDirectMessageWithPeer(targetPeer);
      }
    });
    byId('pair-celebration-done-btn')?.addEventListener('click', () => {
      byId('pair-qr-dialog')?.close();
      resetPairCelebrationPanel();
    });
    byId('pair-tab-btn')?.addEventListener('click', () => setPairModalTab('pair'));
    byId('airshare-tab-btn')?.addEventListener('click', () => setPairModalTab('airshare'));
    byId('pair-qr-dialog')?.addEventListener('close', () => {
      const dlg = byId('pair-qr-dialog');
      clearModalTokenOnClose('pair-qr-dialog', Number(dlg?.dataset?.modalToken || 0) || null);
      if (dlg) delete dlg.dataset.modalToken;
      clearInterval(airshareTimerInterval);
      airshareTimerInterval = null;
      airshareQrFailedUris.clear();
      resetPairCelebrationPanel();
      const rotStatus = byId('pair-rotate-status');
      if (rotStatus) { rotStatus.hidden = true; rotStatus.textContent = ''; }
      void syncQrDialogWakeLock();
    });
    byId('airshare-receive-toggle-btn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      await runExclusiveAction('airshare:toggle', btn, async (myEpoch) => {
        airshareQrFailedUris.clear();
        const active = Boolean(appState.airshare?.active && appState.airshare?.receiveWindow?.active);
        const res = await invokeIpc(active ? 'airshare_receive_stop' : 'airshare_receive_start', {});
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) {
          showToast(sanitizeUserError(res.error, 'Could not update nearby receive mode.'));
          return;
        }
        if (!active && res?.qrUri && (res?.svg || res?.qrSvg)) {
          cacheAirShareQrSvg(res.qrUri, res.svg || res.qrSvg);
        }
        await refreshAirShareStatus();
      });
    });
    byId('airshare-copy-uri-btn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      const uriEl = byId('airshare-receive-uri');
      if (!uriEl?.value) return;
      const ok = await copyTextWithFallback(uriEl.value);
      reportCopyFeedback(btn, ok, { copiedText: 'Copied', restoreText: 'Copy Receive Link' });
      if (ok) showToast('Receive link copied'); else uriEl.select();
    });
    byId('airshare-send-uri-input')?.addEventListener('input', () => {
      const cur = String(byId('airshare-send-uri-input')?.value || '').trim();
      document.querySelectorAll('#airshare-nearby-receivers-list .airshare-receiver-chip').forEach((chip) => {
        const selected = Boolean(cur && chip.dataset.qrUri === cur);
        chip.classList.toggle('is-selected', selected);
        chip.setAttribute('aria-pressed', selected ? 'true' : 'false');
      });
    });
    byId('airshare-send-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isActionInFlight('airshare:send')) return;
      const form = e.currentTarget;
      const uriInput = byId('airshare-send-uri-input');
      const fileInput = byId('airshare-send-file-input');
      const statusEl = byId('airshare-send-status');
      const submitBtn = byId('airshare-send-submit-btn');
      const outWrap = byId('airshare-outbound-result');
      const outSas = byId('airshare-outbound-sas');
      const outMeta = byId('airshare-outbound-meta');
      const receiverQrUri = (uriInput?.value || '').trim();
      const files = Array.from(fileInput?.files || []);
      if (!receiverQrUri || !receiverQrUri.startsWith('myc://airshare/v1/')) {
        if (statusEl) { statusEl.hidden = false; statusEl.className = 'dialog-status is-error'; statusEl.textContent = 'Paste a valid nearby share link.'; }
        uriInput?.focus();
        return;
      }
      if (files.length === 0) {
        if (statusEl) { statusEl.hidden = false; statusEl.className = 'dialog-status is-error'; statusEl.textContent = 'Choose at least one file to send.'; }
        fileInput?.focus();
        return;
      }
      if (statusEl) statusEl.hidden = true;
      if (outWrap) outWrap.hidden = true;
      await runExclusiveAction('airshare:send', submitBtn, async (myEpoch) => {
        if (submitBtn) submitBtn.textContent = 'Preparing...';
        try {
          const readBase64 = (file) => new Promise((resolve, reject) => {
            const r = new FileReader();
            r.onload = () => {
              const s = String(r.result || '');
              const idx = s.indexOf(',');
              resolve(idx >= 0 ? s.slice(idx + 1) : s);
            };
            r.onerror = () => reject(new Error('Could not read file.'));
            r.readAsDataURL(file);
          });
          const items = [];
          for (const f of files) {
            if (Number(f.size || 0) > MAX_MEDIA_BYTES) {
              if (statusEl) { statusEl.hidden = false; statusEl.className = 'dialog-status is-error'; statusEl.textContent = `${f.name} exceeds 64 MB limit.`; }
              return;
            }
            const dataBase64 = await readBase64(f);
            if (sessionEpoch !== myEpoch) return;
            items.push({ titleHint: f.name, mime: f.type || 'application/octet-stream', dataBase64 });
          }
          const res = await invokeIpc('airshare_offer_create', { receiverQrUri, items });
          if (sessionEpoch !== myEpoch) return;
          if (res?.ok === false) {
            if (statusEl) { statusEl.hidden = false; statusEl.className = 'dialog-status is-error'; statusEl.textContent = sanitizeUserError(res.error, 'Could not create nearby transfer.'); }
            return;
          }
          form.reset();
          if (outWrap && outSas && outMeta) {
            outSas.textContent = res.sasCode || '---';
            outMeta.textContent = `${Number(res.itemCount || items.length)} item(s) · ${formatMediaSize(res.totalBytes) || '0 B'}`;
            outWrap.hidden = false;
          }
          await refreshAirShareStatus();
          if (sessionEpoch === myEpoch) showToast('Nearby transfer ready');
        } finally {
          if (submitBtn) submitBtn.textContent = 'Send Nearby';
        }
      });
    });
    byId('copy-pair-ticket-btn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      const uriEl = byId('pair-minted-uri');
      const val = uriEl?.value || lastMintedPairTicket?.shareUrl || lastMintedPairTicket?.uri || '';
      if (!val) return;
      const ok = await copyTextWithFallback(val);
      reportCopyFeedback(btn, ok, { copiedText: 'Copied', restoreText: 'Copy Link' });
      if (ok) showToast('Invite link copied'); else uriEl?.select();
    });
    byId('rotate-pair-ticket-btn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      const rotStatus = byId('pair-rotate-status');
      await runExclusiveAction('pair-ticket:rotate', btn, async (myEpoch) => {
        const myGen = ++inviteTicketGen;
        const res = await invokeIpc('pair_ticket_rotate', {});
        if (sessionEpoch !== myEpoch || myGen !== inviteTicketGen) return;
        if (res?.ok === false || !res?.uri) {
          if (rotStatus) {
            rotStatus.hidden = false;
            rotStatus.className = 'dialog-status is-error';
            rotStatus.textContent = sanitizeUserError(res?.error, 'Could not generate a new invite code.');
          }
          return;
        }
        lastMintedPairTicket = res;
        if (byId('pair-minted-uri')) byId('pair-minted-uri').value = res.shareUrl || res.uri;
        const wrap = byId('pair-qr-svg-wrap');
        const qrSvg = buildSafeSvgFromMarkup(res?.qrSvg);
        if (wrap && qrSvg) wrap.replaceChildren(qrSvg);
        if (rotStatus) {
          rotStatus.hidden = false;
          rotStatus.className = 'dialog-status';
          rotStatus.textContent = 'New invite code generated. Previous codes are disabled.';
        }
      });
    });

    const openSelfProfile = () => openProfileByIdentity({
      peerId: appState.localPeerId || 'local',
      rootId: appState.localRootId || '',
      handle: appState.localHandle || '',
      displayName: appState.localProfile?.displayName || 'You',
    });
    byId('account-profile-btn')?.addEventListener('click', () => selectTopLevelTab('rooms'));
    byId('composer-avatar-wrap')?.addEventListener('click', openSelfProfile);

    [
      'composer-textarea',
      'quote-composer-input',
      'content-edit-textarea',
      'thread-reply-input',
      'studio-guestbook-input',
      'chat-input',
      'gathering-desc-input',
      'event-edit-desc-input',
    ].forEach((id) => attachMentionAutocomplete(byId(id)));

    const pairForm = byId('pair-connect-form'), pairInput = byId('pair-connect-input'), pairStatus = byId('pair-connect-status');
    pairForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isActionInFlight('pair:connect')) return;
      const rawUri = (pairInput?.value || '').trim();
      const uri = normalizePairTicketUriInput(rawUri);
      if (!uri || !/^myc:\/\/pair\/v[0-9]+\/[A-Za-z0-9._:?=&%\/\-]{6,}$/.test(uri)) {
        if (pairStatus) { pairStatus.hidden = false; pairStatus.className = 'dialog-status is-error'; pairStatus.textContent = 'Please paste a valid invite link.'; }
        return;
      }
      const myModalToken = currentModalToken('pair-qr-dialog');
      const submitBtn = pairForm.querySelector('button[type="submit"]');
      if (pairStatus) { pairStatus.hidden = false; pairStatus.className = 'dialog-status'; pairStatus.textContent = 'Connecting...'; }
      await runExclusiveAction('pair:connect', submitBtn, async (myEpoch) => {
        const res = await invokeIpc('pair_ticket_connect', { uri });
        if (sessionEpoch !== myEpoch) return;
        const tokenStillCurrent = !myModalToken || isModalTokenCurrent('pair-qr-dialog', myModalToken);
        if (res?.ok === false) {
          if (tokenStillCurrent && pairStatus) {
            pairStatus.hidden = false;
            pairStatus.className = 'dialog-status is-error';
            pairStatus.textContent = sanitizeUserError(res.error, 'Could not connect with that invite link. Check that your friend is online or try again.');
          }
          return;
        }
        if (tokenStillCurrent) {
          if (pairStatus) pairStatus.hidden = true;
          pairForm.reset();
        }
        await refreshState();
        if (sessionEpoch !== myEpoch) return;
        if (res?.pendingAcceptance === true) {
          if (tokenStillCurrent) {
            if (myModalToken) closeDialogIfTokenMatches('pair-qr-dialog', myModalToken);
            else byId('pair-qr-dialog')?.close();
          }
          showToast(`Friend request sent to ${res.displayName || 'friend'}.`);
        } else {
          showPairCelebrationPanel(res);
          if (res?.online === false) {
            showToast("Friend added, but they couldn't be reached right now. They'll connect when online.");
          }
        }
      });
    });

    byId('friends-filter-input')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && isImeComposingKeyEvent(e)) e.preventDefault();
    });
    byId('friends-filter-input')?.addEventListener('input', (e) => { appState.friendsFilterQuery = e.target.value || ''; renderFriendsDirectory(); });
    byId('open-create-group-btn')?.addEventListener('click', () => openCreateGroupDialog());
    byId('create-group-dialog')?.addEventListener('close', () => {
      const dlg = byId('create-group-dialog');
      clearModalTokenOnClose('create-group-dialog', Number(dlg?.dataset?.modalToken || 0) || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('create-group-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isActionInFlight('group:create')) return;
      const form = e.currentTarget;
      const title = (byId('create-group-name-input')?.value || '').trim();
      const description = (byId('create-group-desc-input')?.value || '').trim();
      const joinPolicy = byId('create-group-policy-select')?.value || 'steward_invite_only';
      const chatEnabled = Boolean(byId('create-group-chat-cb')?.checked ?? true);
      const statusEl = byId('create-group-status');
      const submitBtn = byId('create-group-submit-btn');
      if (!title) {
        if (statusEl) { statusEl.hidden = false; statusEl.textContent = 'Please enter a group name.'; }
        byId('create-group-name-input')?.focus();
        return;
      }
      if (statusEl) statusEl.hidden = true;
      const myModalToken = currentModalToken('create-group-dialog');
      const memberRoots = Array.from(document.querySelectorAll('.create-group-member-cb:checked'))
        .map((cb) => cb.value)
        .filter(Boolean);
      await runExclusiveAction('group:create', submitBtn, async (myEpoch) => {
        const res = await invokeIpc('group_create', { title, description, joinPolicy, chatEnabled, memberRoots });
        if (sessionEpoch !== myEpoch) return;
        const tokenStillCurrent = !myModalToken || isModalTokenCurrent('create-group-dialog', myModalToken);
        if (res?.ok === false) {
          if (tokenStillCurrent && statusEl) {
            statusEl.hidden = false;
            statusEl.textContent = sanitizeUserError(res.error, 'Could not create group.');
          }
          return;
        }
        if (tokenStillCurrent) {
          form.reset();
          if (myModalToken) closeDialogIfTokenMatches('create-group-dialog', myModalToken);
          else byId('create-group-dialog')?.close();
        }
        appState.activeFriendsSubTab = 'groups';
        appState.activeGroupId = res?.group?.id || null;
        await refreshState();
        if (sessionEpoch === myEpoch) showToast(`Created ${title}`);
      });
    });
    const friendsSubTabsWrap = byId('friends-sub-tabs');
    if (friendsSubTabsWrap) {
      friendsSubTabsWrap.replaceChildren();
      FRIENDS_SUB_TABS.forEach((desc, idx) => {
        friendsSubTabsWrap.appendChild(btnEl(idx === 0 ? 'ring-tab is-active' : 'ring-tab', '', () => {
          appState.activeFriendsSubTab = desc.id;
          if (desc.id === 'friends') appState.activeGroupId = null;
          syncFriendsSubTabVisibility();
          renderFriendsDirectory();
        }, { dataset: { friendsTab: desc.id }, attrs: { role: 'tab', 'aria-selected': idx === 0 ? 'true' : 'false' } }, el('span', { text: desc.label })));
      });
    }
    const chatFilterTabsWrap = byId('chat-filter-tabs');
    if (chatFilterTabsWrap) {
      chatFilterTabsWrap.replaceChildren();
      CHAT_FILTER_TABS.forEach((desc, idx) => {
        chatFilterTabsWrap.appendChild(btnEl(idx === 0 ? 'ring-tab is-active' : 'ring-tab', '', (e) => {
          appState.activeChatFilter = desc.id;
          chatFilterTabsWrap.querySelectorAll('.ring-tab').forEach((o) => {
            const act = o === e.currentTarget;
            o.classList.toggle('is-active', act);
            o.setAttribute('aria-selected', act ? 'true' : 'false');
          });
          const inboxEl = byId('chat-inbox-list');
          if (inboxEl) renderChatInbox(inboxEl);
        }, { dataset: { chatFilter: desc.id }, attrs: { role: 'tab', 'aria-selected': idx === 0 ? 'true' : 'false' } }, el('span', { text: desc.label })));
      });
    }
    const eventsScopeTabsWrap = byId('events-scope-tabs');
    if (eventsScopeTabsWrap) {
      eventsScopeTabsWrap.replaceChildren();
      EVENTS_SCOPE_TABS.forEach((desc, idx) => {
        eventsScopeTabsWrap.appendChild(btnEl(idx === 0 ? 'ring-tab is-active' : 'ring-tab', '', () => {
          appState.activeEventsScope = desc.id;
          syncEventsScopeTabs();
          renderGatherings();
        }, {
          hidden: Boolean(desc.requiresLocalOptIn && !appState.localBoardOptedIn),
          dataset: { eventScope: desc.id },
          attrs: { role: 'tab', 'aria-selected': idx === 0 ? 'true' : 'false' },
        }, el('span', { text: desc.label })));
      });
    }
    byId('open-introduce-btn')?.addEventListener('click', () => openIntroduceDialog());
    byId('profile-more-btn')?.addEventListener('click', (e) => {
      e.stopPropagation();
      const peer = appState.activeRoomPeerId && appState.activeRoomPeerId !== 'local' ? appState.peers?.[appState.activeRoomPeerId] : null;
      const target = peer || appState.activeAuthorProfile;
      if (!target) return;
      const rid = target.rootId || '';
      const pid = target.id || target.peerId || '';
      const name = target.displayName || formatHandle(target.handle);
      const items = buildAccountFiveRungMenuItems({
        peer,
        subject: target,
        rootId: rid,
        peerId: pid,
        handle: target.handle || '',
        displayName: name,
        avatarDataUrl: target.avatarDataUrl || null,
        reportTargetKind: 'account',
        reportEntityId: rid || pid,
        includeIntroduce: true,
      });
      openFloatingActionMenu(e.currentTarget, items);
    });
    byId('introduce-dialog')?.addEventListener('close', () => {
      const dlg = byId('introduce-dialog');
      clearModalTokenOnClose('introduce-dialog', Number(dlg?.dataset?.modalToken || 0) || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    const introduceForm = byId('introduce-form'), introduceSelectA = byId('introduce-friend-a'), introduceSelectB = byId('introduce-friend-b'), introduceNote = byId('introduce-note-input'), introduceStatus = byId('introduce-status'), introduceSubmit = byId('introduce-submit-btn');
    const clearIntroduceMismatch = () => {
      if (introduceStatus && introduceSelectA?.value && introduceSelectB?.value && introduceSelectA.value !== introduceSelectB.value) {
        introduceStatus.hidden = true;
      }
    };
    introduceSelectA?.addEventListener('change', clearIntroduceMismatch);
    introduceSelectB?.addEventListener('change', clearIntroduceMismatch);
    introduceForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const friendAId = introduceSelectA?.value || '';
      const friendBId = introduceSelectB?.value || '';
      const note = (introduceNote?.value || '').trim();
      if (!friendAId || !friendBId || friendAId === friendBId) {
        if (introduceStatus) {
          introduceStatus.hidden = false;
          introduceStatus.className = 'dialog-status is-error';
          introduceStatus.textContent = 'Please choose two different friends.';
        }
        return;
      }
      const actionKey = `friend:introduce:${[friendAId, friendBId].sort().join(':')}`;
      if (isActionInFlight(actionKey)) return;
      if (introduceStatus) introduceStatus.hidden = true;
      const myModalToken = currentModalToken('introduce-dialog');
      await runExclusiveAction(actionKey, introduceSubmit, async (myEpoch) => {
        const res = await invokeIpc('friend_introduce', { friendAId, friendBId, note });
        if (sessionEpoch !== myEpoch) return;
        const tokenStillCurrent = !myModalToken || isModalTokenCurrent('introduce-dialog', myModalToken);
        if (res?.ok === false) {
          if (tokenStillCurrent && introduceStatus) {
            introduceStatus.hidden = false;
            introduceStatus.className = 'dialog-status is-error';
            introduceStatus.textContent = sanitizeUserError(res.error, 'Could not send introduction.');
          }
          return;
        }
        if (tokenStillCurrent) {
          introduceForm.reset();
          if (myModalToken) closeDialogIfTokenMatches('introduce-dialog', myModalToken);
          else byId('introduce-dialog')?.close();
        }
        await refreshState();
        if (sessionEpoch === myEpoch) showToast('Introduction sent');
      });
    });
    byId('profile-message-peer-btn')?.addEventListener('click', () => {
      const p = appState.peers?.[appState.activeRoomPeerId] || appState.activeAuthorProfile;
      if (p) openDirectMessageWithPeer(p);
    });
    byId('profile-back-btn')?.addEventListener('click', () => {
      if (!popNavRoute()) {
        appState.activeRoomPeerId = 'local'; appState.activeAuthorProfile = null;
        selectTopLevelTab('friends');
      }
    });
    byId('events-back-btn')?.addEventListener('click', () => {
      if (!popNavRoute()) selectTopLevelTab('gatherings');
    });

    syncComposerAudienceOptions();
    byId('composer-audience')?.addEventListener('change', (e) => {
      const val = e.target.value || 'RING_FRIENDS';
      const pseudoWrap = byId('composer-local-pseudo-wrap');
      const pseudoCb = byId('composer-local-pseudo-cb');
      const isLocal = appState.localBoardOptedIn && val === 'LOCAL';
      if (pseudoWrap) pseudoWrap.hidden = !isLocal;
      if (pseudoCb && isLocal) pseudoCb.checked = Boolean(appState.localDefaultPseudonymous);
    });

    const ringTabsWrap = byId('feed-ring-tabs');
    if (ringTabsWrap) {
      ringTabsWrap.replaceChildren();
      FEED_TABS.forEach((desc, idx) => {
        ringTabsWrap.appendChild(btnEl(idx === 0 ? 'ring-tab is-active' : 'ring-tab', '', () => {
          appState.activeRing = desc.id;
          syncFeedTabsAndComposer();
          renderFeed();
        }, {
          hidden: Boolean(desc.requiresLocalOptIn && !appState.localBoardOptedIn),
          dataset: { ring: desc.id },
          attrs: { role: 'tab', 'aria-selected': idx === 0 ? 'true' : 'false' },
        }, el('span', { text: desc.label })));
      });
    }

    const searchInput = byId('trigram-search-input');
    const mobileSearchBtn = byId('mobile-search-btn');
    const mobileSearchRow = byId('mobile-search-row');
    const mobileSearchInput = byId('mobile-search-input');
    const panelSearchInput = byId('search-panel-input');
    const runSearch = async (raw, { pushRoute = true } = {}) => {
      const q = raw.trim();
      const myEpoch = sessionEpoch;
      nextSearchReqGen += 1;
      const mySearchGen = nextSearchReqGen;
      appState.searchQuery = q;
      syncAllSearchInputs(raw);
      if (pushRoute && currentNavRoute()?.type !== 'search') {
        openSearchRoute();
      }
      if (!q) {
        appState.universalSearchResults = null;
        renderSearchPanel();
        return;
      }
      renderSearchPanel();
      const res = await invokeIpc('feed_search', { query: q, ring: appState.activeRing || 'FOLLOWING' });
      if (sessionEpoch !== myEpoch || mySearchGen !== nextSearchReqGen || appState.searchQuery !== q) return;
      if (res && res.ok !== false) appState.universalSearchResults = res;
      renderSearchPanel();
    };
    const closeSearchViaBack = () => {
      appState.searchQuery = '';
      appState.universalSearchResults = null;
      syncAllSearchInputs('');
      if (mobileSearchRow && mobileSearchBtn) {
        mobileSearchRow.hidden = true;
        mobileSearchBtn.setAttribute('aria-expanded', 'false');
      }
      if (!popNavRoute()) selectTopLevelTab('feed');
    };
    byId('search-back-btn')?.addEventListener('click', closeSearchViaBack);
    mobileSearchBtn?.addEventListener('click', () => {
      openSearchRoute({ focusInputId: 'search-panel-input' });
    });
    const wireSearchField = (field) => {
      if (!field) return;
      field.addEventListener('focus', () => {
        if (currentNavRoute()?.type !== 'search') openSearchRoute();
      });
      field.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && isImeComposingKeyEvent(e)) {
          e.preventDefault();
          return;
        }
        if (e.key === 'Escape' && !field.value.trim() && currentNavRoute()?.type === 'search') {
          e.preventDefault();
          closeSearchViaBack();
        }
      });
      field.addEventListener('input', () => void runSearch(field.value, { pushRoute: true }));
    };
    wireSearchField(searchInput);
    wireSearchField(mobileSearchInput);
    wireSearchField(panelSearchInput);
    byId('trigram-search-form')?.addEventListener('click', () => { openSearchRoute({ focusInputId: 'trigram-search-input' }); });
    byId('trigram-search-form')?.addEventListener('submit', (e) => { e.preventDefault(); void runSearch(searchInput?.value || '', { pushRoute: true }); });
    byId('mobile-search-form')?.addEventListener('submit', (e) => { e.preventDefault(); void runSearch(mobileSearchInput?.value || '', { pushRoute: true }); });
    byId('search-panel-form')?.addEventListener('submit', (e) => { e.preventDefault(); void runSearch(panelSearchInput?.value || '', { pushRoute: true }); });
    document.addEventListener('keydown', (e) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = document.activeElement?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || document.activeElement?.isContentEditable) return;
      if (document.querySelector('dialog[open]')) return;
      e.preventDefault();
      if (mobileSearchBtn && getComputedStyle(mobileSearchBtn).display !== 'none') {
        openSearchRoute({ focusInputId: 'search-panel-input' });
      } else {
        openSearchRoute({ focusInputId: 'trigram-search-input' });
      }
    });
    byId('thread-close-btn')?.addEventListener('click', () => {
      if (currentNavRoute()?.type === 'postThread') {
        popNavRoute();
      } else {
        closeThreadDialogSilently();
      }
    });
    byId('post-thread-dialog')?.addEventListener('close', () => {
      if (isSyncingThreadDialog) return;
      if (currentNavRoute()?.type === 'postThread') {
        popNavRoute();
      }
    });

    const clearFeedMedia = wireMediaPicker('feed-media-input', 'composer-attachment-row', 'media-clear-btn', (v) => { pendingMediaAttachment = v; }, 'media-scrub-pill', true);
    const composerForm = byId('feed-composer-form'), composerText = byId('composer-textarea'), composerCount = byId('composer-char-count'), composerErr = byId('composer-error');
    composerText?.addEventListener('input', () => { if (composerErr) composerErr.hidden = true; if (composerCount) composerCount.textContent = `${composerText.value.length} / 2000`; });
    composerText?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
        if (isImeComposingKeyEvent(e)) return;
        e.preventDefault();
        composerForm?.requestSubmit();
      }
    });
    composerForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isActionInFlight('feed:publish')) return;
      const body = (composerText?.value || '').trim();
      if (!body && !pendingMediaAttachment?.mediaUri) { if (composerErr) composerErr.hidden = false; composerText?.focus(); return; }
      if (composerErr) composerErr.hidden = true;
      const audience = byId('composer-audience')?.value || 'RING_FRIENDS';
      const payload = { body };
      if (audience === 'LOCAL') {
        payload.isLocal = true;
        payload.pseudonymous = Boolean(byId('composer-local-pseudo-cb')?.checked ?? appState.localDefaultPseudonymous);
      } else if (audience.startsWith('group:')) {
        payload.ring = 'RING_FRIENDS';
        payload.groupId = audience.slice('group:'.length);
      } else {
        payload.ring = audience;
      }
      if (pendingMediaAttachment?.mediaUri) {
        payload.mediaUri = pendingMediaAttachment.mediaUri;
        payload.mediaMime = pendingMediaAttachment.mediaMime;
        if (pendingMediaAttachment.mediaFilename) payload.mediaFilename = pendingMediaAttachment.mediaFilename;
      }
      const submitBtn = composerForm.querySelector('button[type="submit"]');
      await runExclusiveAction('feed:publish', submitBtn, async (myEpoch) => {
        const res = await invokeIpc('feed_publish', payload);
        if (sessionEpoch !== myEpoch) return;
        if (!res?.ok) { showToast(sanitizeUserError(res?.error, 'Could not publish post.')); return; }
        composerForm.reset(); if (composerCount) composerCount.textContent = '0 / 2000'; clearFeedMedia();
        syncComposerAudienceOptions();
        if (byId('composer-local-pseudo-cb')) byId('composer-local-pseudo-cb').checked = Boolean(appState.localDefaultPseudonymous);
        await refreshState();
        if (sessionEpoch === myEpoch) showToast('Posted!');
      });
    });

    const clearThreadMedia = wireMediaPicker('thread-media-input', 'thread-media-preview-row', 'thread-media-clear-btn', (v) => { pendingThreadMedia = v; }, 'thread-media-pill', false);
    byId('thread-reply-target-clear')?.addEventListener('click', () => { activeThreadReplyTargetId = null; if (activeThreadData?.focal) updateThreadReplyTargetUi(activeThreadData.focal); });
    const threadReplyForm = byId('thread-reply-form');
    byId('thread-reply-input')?.addEventListener('keydown', (e) => {
      if (e.defaultPrevented) return;
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        if (isImeComposingKeyEvent(e)) return;
        threadReplyForm?.requestSubmit();
      }
    });
    threadReplyForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = e.currentTarget || threadReplyForm;
      if (!activeThreadPostId) return;
      const body = (byId('thread-reply-input')?.value || '').trim();
      if (!body && !pendingThreadMedia?.mediaUri) return;
      const targetNode = (activeThreadReplyTargetId && findNodeInThread(activeThreadReplyTargetId)) || activeThreadData?.focal;
      const rawId = targetNode?.id || activeThreadPostId;
      const targetId = targetNode?.isPureRepost && targetNode.repostOfId ? targetNode.repostOfId : rawId;
      const actionKey = `thread:reply:${targetId}`;
      if (isActionInFlight(actionKey)) return;
      const payload = { postId: targetId, parentPostId: targetId, rootPostId: targetNode?.rootPostId || targetId, body };
      if (pendingThreadMedia?.mediaUri) {
        payload.mediaUri = pendingThreadMedia.mediaUri;
        payload.mediaMime = pendingThreadMedia.mediaMime;
        if (pendingThreadMedia.mediaFilename) payload.mediaFilename = pendingThreadMedia.mediaFilename;
      }
      const submitBtn = form?.querySelector('button[type="submit"]');
      await runExclusiveAction(actionKey, submitBtn, async (myEpoch) => {
        const res = await invokeIpc('feed_comment', payload);
        if (sessionEpoch !== myEpoch) return;
        if (!res?.ok) { showToast(sanitizeUserError(res?.error, 'Could not post reply.')); return; }
        form?.reset(); clearThreadMedia(); activeThreadReplyTargetId = null; await refreshState();
      });
    });

    byId('repost-menu-dialog')?.addEventListener('close', () => {
      const dlg = byId('repost-menu-dialog');
      const closedToken = Number(dlg?.dataset?.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('repost-menu-dialog', closedToken)) {
        activeRepostTargetPost = null;
      }
      clearModalTokenOnClose('repost-menu-dialog', closedToken || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('repost-action-btn')?.addEventListener('click', () => {
      const post = activeRepostTargetPost;
      byId('repost-menu-dialog')?.close();
      if (!post) return;
      void togglePostRepost(post);
    });
    byId('quote-action-btn')?.addEventListener('click', () => { const p = activeRepostTargetPost; byId('repost-menu-dialog')?.close(); if (p) openQuoteComposer(p); });
    byId('quote-composer-dialog')?.addEventListener('close', () => {
      const dlg = byId('quote-composer-dialog');
      const closedToken = Number(dlg?.dataset?.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('quote-composer-dialog', closedToken)) {
        activeQuoteTargetPost = null;
      }
      clearModalTokenOnClose('quote-composer-dialog', closedToken || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('quote-composer-input')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
        if (isImeComposingKeyEvent(e)) return;
        e.preventDefault();
        byId('quote-composer-form')?.requestSubmit();
      }
    });
    byId('quote-composer-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const post = activeQuoteTargetPost;
      if (!post) return;
      const actionKey = `quote:publish:${post.id}`;
      if (isActionInFlight(actionKey)) return;
      const myModalToken = currentModalToken('quote-composer-dialog');
      const submitBtn = byId('quote-composer-form')?.querySelector('button[type="submit"]');
      const body = (byId('quote-composer-input')?.value || '').trim();
      await runExclusiveAction(actionKey, submitBtn, async (myEpoch) => {
        const res = await invokeIpc('feed_publish', { body, ring: 'RING_FRIENDS', repostOfId: post.id });
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not publish quote post.')); return; }
        if (myModalToken) closeDialogIfTokenMatches('quote-composer-dialog', myModalToken);
        else byId('quote-composer-dialog')?.close();
        await refreshState();
        if (sessionEpoch === myEpoch) showToast('Quoted post published');
      });
    });
    byId('share-post-dialog')?.addEventListener('close', () => {
      const dlg = byId('share-post-dialog');
      const closedToken = Number(dlg?.dataset?.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('share-post-dialog', closedToken)) {
        activeShareTargetPost = null;
      }
      clearModalTokenOnClose('share-post-dialog', closedToken || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('share-send-btn')?.addEventListener('click', async (e) => {
      const post = activeShareTargetPost;
      if (!post || selectedShareConvIds.size === 0) return;
      const actionKey = `share:post:${post.id}`;
      if (isActionInFlight(actionKey)) return;
      const myModalToken = currentModalToken('share-post-dialog');
      const note = (byId('share-note-input')?.value || '').trim();
      const convs = getAllConversations().filter((c) => selectedShareConvIds.has(c.id));
      await runExclusiveAction(actionKey, e.currentTarget, async (myEpoch) => {
        for (const conv of convs) {
          const parts = Array.isArray(conv.participants) ? conv.participants : [];
          const pHandles = parts.length > 0 ? parts.map((p) => p.handle).filter(Boolean) : (conv.participantHandles || []);
          const pPeerIds = parts.length > 0 ? parts.map((p) => p.peerId).filter(Boolean) : (conv.participantPeerIds || []);
          const res = await invokeIpc('chat_send', {
            channel: conv.id,
            body: note,
            sharedPostId: post.id,
            participantHandles: pHandles,
            participantPeerIds: pPeerIds,
            title: conv.title || conv.id,
            eventId: conv.eventId || undefined,
          });
          if (sessionEpoch !== myEpoch) return;
          if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not send message.')); return; }
        }
        if (myModalToken) closeDialogIfTokenMatches('share-post-dialog', myModalToken);
        else byId('share-post-dialog')?.close();
        await refreshState();
        if (sessionEpoch === myEpoch) {
          showToast(convs.length === 1 ? `Sent to ${convs[0].title || convs[0].id}` : 'Sent in Mycelium');
        }
      });
    });
    byId('share-note-input')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        if (isImeComposingKeyEvent(e)) return;
        byId('share-send-btn')?.click();
      }
    });
    const mintAndShare = async (external, triggerBtn = null) => {
      const post = activeShareTargetPost;
      if (!post) return;
      const myEpoch = sessionEpoch;
      const myModalToken = currentModalToken('share-post-dialog');
      const res = await invokeIpc('post_link_mint', { postId: post.id });
      if (sessionEpoch !== myEpoch) return;
      const uri = res?.uri || `myc://post/v1/${post.id}`;
      const text = external && post.body ? `${post.body}\n\n${uri}` : uri;
      if (external && typeof navigator.share === 'function') {
        try {
          await navigator.share({ title: 'Mycelium Post', text });
          if (myModalToken) closeDialogIfTokenMatches('share-post-dialog', myModalToken);
          else byId('share-post-dialog')?.close();
          return;
        } catch (err) {
          if (err && err.name === 'AbortError') return;
        }
      }
      const ok = await copyTextWithFallback(text);
      if (sessionEpoch !== myEpoch) return;
      reportCopyFeedback(triggerBtn, ok);
      if (myModalToken) closeDialogIfTokenMatches('share-post-dialog', myModalToken);
      else byId('share-post-dialog')?.close();
      showToast(ok ? 'Link copied' : 'Could not copy link');
    };
    byId('share-copy-link-btn')?.addEventListener('click', (e) => void mintAndShare(false, e.currentTarget));
    byId('share-external-btn')?.addEventListener('click', (e) => void mintAndShare(true, e.currentTarget));

    byId('chat-new-message-btn')?.addEventListener('click', openNewChatDialog);
    byId('chat-back-btn')?.addEventListener('click', () => {
      if (appState.activeChannel) {
        saveCurrentChatDraftForConversation(appState.activeChannel);
      }
      appState.draftConversation = null;
      activeChatReactionTargetId = null;
      groupMembersExpanded = false;
      resetChatComposerModeBanners();
      if (!popNavRoute()) {
        appState.activeThreadOpen = false;
        syncChatComposerForActiveRoute('');
        renderChat();
        syncFocusState();
      }
    });
    byId('chat-group-members-toggle')?.addEventListener('click', () => {
      const activeConv = findConversationById(appState.activeChannel);
      const isGroupConv = isGroupConversation(activeConv);
      const isEventConv = isEventConversation(activeConv);
      if (!appState.activeThreadOpen || (!isGroupConv && !isEventConv)) return;
      groupMembersExpanded = !groupMembersExpanded;
      renderGroupMembersControls(activeConv, { isGroupConv, isEventConv });
      const titleBtn = byId('chat-thread-title');
      if (titleBtn && isGroupConv) {
        titleBtn.title = groupMembersExpanded ? 'Hide members' : 'Show members';
        titleBtn.setAttribute('aria-expanded', groupMembersExpanded ? 'true' : 'false');
      }
    });
    const jumpFromEventChatToEvent = () => {
      const activeConv = findConversationById(appState.activeChannel);
      if (!appState.activeThreadOpen || !activeConv || !isEventConversation(activeConv)) return;
      groupMembersExpanded = false;
      renderGroupMembersControls(null, { isGroupConv: false, isEventConv: false });
      openFocusedEvent(resolveConversationEventId(activeConv));
    };
    byId('chat-event-focus-btn')?.addEventListener('click', jumpFromEventChatToEvent);
    byId('chat-thread-title')?.addEventListener('click', () => {
      const activeConv = findConversationById(appState.activeChannel);
      if (!appState.activeThreadOpen || !activeConv) return;
      const isEventConv = isEventConversation(activeConv);
      const isGroupConv = isGroupConversation(activeConv);
      if (isEventConv) {
        jumpFromEventChatToEvent();
        return;
      }
      if (isGroupConv) {
        groupMembersExpanded = !groupMembersExpanded;
        renderGroupMembersControls(activeConv, { isGroupConv: true, isEventConv: false });
        const titleBtn = byId('chat-thread-title');
        if (titleBtn) {
          titleBtn.title = groupMembersExpanded ? 'Hide members' : 'Show members';
          titleBtn.setAttribute('aria-expanded', groupMembersExpanded ? 'true' : 'false');
        }
        return;
      }
      if (getConversationChannelKind(activeConv) === 'dm') {
        openProfileByIdentity({
          peerId: activeConv.partnerPeerId || '',
          rootId: activeConv.partnerRootId || '',
          handle: activeConv.partnerHandle || '',
          displayName: activeConv.title || '',
          avatarDataUrl: activeConv.avatarDataUrl || null,
          avatarColorHex: activeConv.avatarColorHex || null,
        });
      }
    });
    byId('chat-thread-more-btn')?.addEventListener('click', (e) => {
      e.stopPropagation();
      const conv = findConversationById(appState.activeChannel);
      if (conv) {
        openFloatingActionMenu(e.currentTarget, buildConversationMenuItems(conv, {
          isArchived: Boolean(conv.isArchived),
          isDraft: conv === appState.draftConversation,
        }));
      }
    });
    byId('new-chat-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      const selected = Array.from(byId('new-chat-friends-list')?.querySelectorAll('input[type="checkbox"]:checked') || []).map((cb) => appState.peers?.[cb.value]).filter(Boolean);
      if (selected.length === 0) return;
      byId('new-chat-dialog')?.close();
      if (selected.length === 1) { openDirectMessageWithPeer(selected[0]); return; }
      const groupName = (byId('new-chat-group-name')?.value || '').trim();
      const sortedIds = selected
        .map((f) => String(f.rootId || f.id || f.peerId || '').trim().toLowerCase())
        .filter(Boolean)
        .sort();
      const convId = `draft:grp:${sortedIds.join('-')}`;
      const localHandle = appState.localHandle || appState.localProfile?.handle || '@you';
      const localPeerId = appState.localPeerId || appState.localProfile?.peerId || '';
      const participants = [
        {
          peerId: localPeerId || localHandle,
          handle: localHandle,
          displayName: appState.localProfile?.displayName || 'You',
          avatarDataUrl: appState.localProfile?.avatarDataUrl || null,
          avatarColorHex: appState.localProfile?.avatarColorHex || null,
          isOnline: true,
          isMe: true,
        },
        ...selected.map((f) => ({
          peerId: f.id || f.peerId || '',
          handle: f.handle || '',
          displayName: f.displayName || formatHandle(f.handle),
          avatarDataUrl: f.avatarDataUrl || null,
          avatarColorHex: f.avatarColorHex || null,
          isOnline: Boolean(f.isLiveOnline ?? f.isOnline),
          isMe: false,
        })),
      ];
      openConversationThread(convId, {
        id: convId,
        kind: 'group',
        title: groupName || selected.map((f) => f.displayName || formatHandle(f.handle)).join(', '),
        participants,
        participantHandles: participants.map((p) => p.handle).filter(Boolean),
        participantPeerIds: participants.map((p) => p.peerId).filter(Boolean),
        isPinned: false,
        isArchived: false,
        lastMessagePreview: '',
      });
    });

    byId('chat-reply-cancel-btn')?.addEventListener('click', () => {
      activeReplyToId = null;
      if (chatComposerMode.mode === 'replying') {
        chatComposerMode = {
          conversationId: appState.activeChannel || '',
          mode: 'idle',
          targetMessageId: null,
          preEditDraft: null,
        };
      }
      const b = byId('chat-reply-banner');
      if (b) b.hidden = true;
    });
    byId('chat-edit-cancel-btn')?.addEventListener('click', () => exitChatEditMode({ restorePreEditDraft: true }));
    byId('chat-attach-btn')?.addEventListener('click', () => {
      byId('chat-media-input')?.click();
    });
    byId('chat-media-input')?.addEventListener('change', async () => {
      const input = byId('chat-media-input');
      const file = input?.files?.[0];
      if (!file) return;
      const myEpoch = sessionEpoch;
      const targetConv = appState.activeChannel;
      const scrubbed = await readAndScrubMediaFile(file, { allowAnyFile: true });
      if (sessionEpoch !== myEpoch) return;
      if (!scrubbed?.mediaUri) {
        if (input) input.value = '';
        return;
      }
      if (targetConv && appState.activeChannel !== targetConv) {
        const existingDraft = chatDraftsByConversationId.get(targetConv) || { text: '', attachment: null };
        chatDraftsByConversationId.set(targetConv, { ...existingDraft, attachment: scrubbed });
        return;
      }
      pendingChatAttachment = scrubbed;
      renderChatAttachmentPreview();
    });
    const chatForm = byId('chat-composer-form'), chatInput = byId('chat-input');
    chatInput?.addEventListener('keydown', (e) => {
      if (e.defaultPrevented) return;
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        if (isImeComposingKeyEvent(e)) return;
        chatForm?.requestSubmit();
      }
    });
    chatForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const body = (chatInput?.value || '').trim(), channel = appState.activeChannel;
      if (!channel) return;
      const targetConversationId = channel;
      if (activeEditMessageId) {
        if (!body) return;
        const messageId = activeEditMessageId;
        const editActionKey = `chat-edit:${targetConversationId}:${messageId}`;
        if (isActionInFlight(editActionKey)) return;
        const existingMsg = (appState.chatMessages || []).find((m) => m?.id === messageId && ((m.channel || m.channelId) === targetConversationId))
          || (appState.chatMessages || []).find((m) => m?.id === messageId);
        if (existingMsg && (!Boolean(existingMsg.isFromMe) || existingMsg.canEdit !== true)) {
          exitChatEditMode({ restorePreEditDraft: true });
          return;
        }
        const submitBtn = chatForm.querySelector('button[type="submit"]');
        await runExclusiveAction(editActionKey, submitBtn, async (myEpoch) => {
          const res = await invokeIpc('chat_edit', { conversationId: targetConversationId, messageId, body });
          if (sessionEpoch !== myEpoch) return;
          if (!res?.ok) { showToast(sanitizeUserError(res?.error, 'Could not edit message.')); return; }
          if (appState.activeChannel === targetConversationId && activeEditMessageId === messageId) {
            exitChatEditMode({ restorePreEditDraft: true });
          }
          await refreshState();
          if (sessionEpoch === myEpoch) syncFocusState();
        });
        return;
      }
      if (!body && !pendingChatAttachment?.mediaUri) return;
      const myEpoch = sessionEpoch;
      const savedAttachment = pendingChatAttachment ? { ...pendingChatAttachment } : null;
      const savedReplyToId = activeReplyToId;
      const activeConv = findConversationById(targetConversationId);
      const isDraftChannel = String(targetConversationId || '').startsWith('draft:');
      const payload = { body, replyToId: savedReplyToId };
      if (!isDraftChannel && targetConversationId) payload.channel = targetConversationId;
      if (savedAttachment?.mediaUri) {
        payload.mediaUri = savedAttachment.mediaUri;
        payload.mediaMime = savedAttachment.mediaMime;
        if (savedAttachment.mediaFilename) payload.mediaFilename = savedAttachment.mediaFilename;
      }
      if (activeConv) {
        const convKind = getConversationChannelKind(activeConv);
        const parts = Array.isArray(activeConv.participants) ? activeConv.participants : [];
        const alignedHandles = parts.length > 0
          ? parts.map((p) => p.handle).filter(Boolean)
          : (Array.isArray(activeConv.participantHandles) ? [...activeConv.participantHandles] : []);
        const alignedPeerIds = parts.length > 0
          ? parts.map((p) => p.peerId).filter(Boolean)
          : (Array.isArray(activeConv.participantPeerIds) ? [...activeConv.participantPeerIds] : []);
        if (appState.localHandle && !alignedHandles.some((h) => normalizeHandleForLookup(h) === normalizeHandleForLookup(appState.localHandle))) {
          alignedHandles.unshift(appState.localHandle);
        }
        if (appState.localPeerId && !alignedPeerIds.some((id) => String(id).toLowerCase() === appState.localPeerId.toLowerCase())) {
          alignedPeerIds.unshift(appState.localPeerId);
        }
        if (alignedHandles.length > 0) payload.participantHandles = alignedHandles;
        if (alignedPeerIds.length > 0) payload.participantPeerIds = alignedPeerIds;
        if (convKind === 'dm' && (activeConv.partnerPeerId || activeConv.partnerRootId)) {
          payload.recipientPeerId = activeConv.partnerPeerId || activeConv.partnerRootId;
        }
        if (convKind !== 'dm' && activeConv.title && activeConv.title !== activeConv.id) payload.title = activeConv.title;
        if (activeConv.eventId) payload.eventId = activeConv.eventId;
      }

      // <16ms Optimistic append, composer clear, re-render & scroll-to-bottom before IPC
      const nowMs = Date.now();
      optMessageSeq += 1;
      const optId = `opt-${nowMs}-${optMessageSeq}`;
      const repliedTarget = savedReplyToId
        ? (appState.chatMessages || []).find((m) => m?.id === savedReplyToId)
        : null;
      const optMsg = {
        id: optId,
        channel: targetConversationId,
        channelId: targetConversationId,
        isFromMe: true,
        senderPeerId: appState.localPeerId || 'local',
        senderRootId: appState.localRootId || '',
        senderHandle: appState.localHandle || '@you',
        senderDisplayName: appState.localProfile?.displayName || 'You',
        body,
        timestampMs: nowMs,
        displayTimestampMs: nowMs,
        sentTimestampMs: nowMs,
        deliveryStatus: 'sending',
        replyToId: savedReplyToId || null,
        replyPreviewText: repliedTarget ? (repliedTarget.body || repliedTarget.mediaFilename || 'Attachment') : null,
        replySenderDisplayName: repliedTarget
          ? (repliedTarget.isFromMe ? (appState.localProfile?.displayName || 'You') : (repliedTarget.senderDisplayName || formatHandle(repliedTarget.senderHandle)))
          : null,
        mediaUri: savedAttachment?.mediaUri || null,
        mediaDataUrl: savedAttachment?.mediaDataUrl || null,
        mediaFilename: savedAttachment?.mediaFilename || null,
        mediaKind: savedAttachment?.mediaKind || null,
        mediaMime: savedAttachment?.mediaMime || null,
        mediaSizeBytes: savedAttachment?.mediaSizeBytes ?? null,
        reactions: {},
        myReactions: [],
      };
      if (!Array.isArray(appState.chatMessages)) appState.chatMessages = [];
      appState.chatMessages.push(optMsg);
      pendingOptimisticMessages.set(optId, optMsg);
      if (activeConv) {
        activeConv.lastMessagePreview = body || savedAttachment?.mediaFilename || 'Attachment';
        activeConv.relativeTime = 'Just now';
      }
      chatForm.reset();
      clearChatAttachment();
      chatDraftsByConversationId.delete(targetConversationId);
      activeReplyToId = null;
      chatComposerMode = {
        conversationId: targetConversationId,
        mode: 'idle',
        targetMessageId: null,
        preEditDraft: null,
      };
      const replyBanner = byId('chat-reply-banner');
      if (replyBanner) replyBanner.hidden = true;
      renderChat();
      const msgListEl = byId('chat-messages-list');
      const lastChatRow = msgListEl?.lastElementChild;
      lastChatRow?.scrollIntoView?.({ block: 'end' });

      const res = await invokeIpc('chat_send', payload);
      if (sessionEpoch !== myEpoch) return;
      pendingOptimisticMessages.delete(optId);
      if (!res?.ok) {
        appState.chatMessages = (appState.chatMessages || []).filter((m) => m?.id !== optId);
        const stillOnTargetConv = Boolean(
          appState.activeThreadOpen
          && appState.activeChannel === targetConversationId
          && chatComposerMode.mode !== 'editing',
        );
        if (stillOnTargetConv) {
          if (chatInput && !chatInput.value.trim()) {
            chatInput.value = body;
          }
          if (savedAttachment && !pendingChatAttachment) {
            pendingChatAttachment = savedAttachment;
            renderChatAttachmentPreview();
          }
          if (savedReplyToId && !activeReplyToId) {
            if (repliedTarget) setReplyTarget(repliedTarget);
            else activeReplyToId = savedReplyToId;
          }
        } else {
          const existingScoped = chatDraftsByConversationId.get(targetConversationId);
          const existingHasContent = Boolean(
            existingScoped && (String(existingScoped.text || '').trim() || existingScoped.attachment?.mediaUri),
          );
          if (!existingHasContent && (body || savedAttachment?.mediaUri)) {
            chatDraftsByConversationId.set(targetConversationId, {
              text: body,
              attachment: savedAttachment,
            });
          }
        }
        renderChat();
        showToast(sanitizeUserError(res?.error, 'Could not send message.'));
        return;
      }

      const canonical = res?.channel || res?.conversationId || res?.conversation?.id || res?.message?.channel || res?.message?.channelId;
      optMsg.deliveryStatus = res?.message?.deliveryStatus || 'sent';
      if (canonical) {
        optMsg.channel = canonical;
        optMsg.channelId = canonical;
        if (appState.draftConversation?.id === targetConversationId) {
          const promoted = { ...appState.draftConversation, id: canonical };
          appState.draftConversation = null;
          if (!Array.isArray(appState.conversations)) appState.conversations = [];
          if (!appState.conversations.some((c) => c?.id === canonical)) {
            appState.conversations.unshift(promoted);
          }
        }
        if (canonical !== targetConversationId) {
          migrateScopedChatDraft(targetConversationId, canonical);
          replaceNavRouteChannelId(targetConversationId, canonical);
          if (appState.activeChannel === targetConversationId) appState.activeChannel = canonical;
        }
      }
      await refreshState();
      if (sessionEpoch === myEpoch) syncFocusState();
    });

    const contentEditDialog = byId('content-edit-dialog'), contentEditForm = byId('content-edit-form');
    const contentEditTextarea = byId('content-edit-textarea'), contentEditErr = byId('content-edit-error'), contentEditSubmit = byId('content-edit-submit');
    contentEditTextarea?.addEventListener('input', () => { if (contentEditErr) contentEditErr.hidden = true; contentEditTextarea.removeAttribute('aria-invalid'); });
    contentEditDialog?.addEventListener('close', () => {
      const closedToken = Number(contentEditDialog.dataset.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('content-edit-dialog', closedToken)) {
        activeContentEditTarget = null;
        if (contentEditErr) contentEditErr.hidden = true;
        contentEditTextarea?.removeAttribute('aria-invalid');
        contentEditForm?.reset();
      }
      clearModalTokenOnClose('content-edit-dialog', closedToken || null);
      delete contentEditDialog.dataset.modalToken;
    });
    contentEditForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const myModalToken = currentModalToken('content-edit-dialog');
      const target = modalOwnershipByDialogId.get('content-edit-dialog')?.target || activeContentEditTarget;
      if (!target) return;
      const targetId = target.kind === 'wall' ? target.note?.id : target.post?.id;
      const actionKey = `content-edit:${target.kind}:${targetId || ''}`;
      if (isActionInFlight(actionKey)) return;
      const body = (contentEditTextarea?.value || '').trim();
      if (!body) {
        if (contentEditErr) contentEditErr.hidden = false;
        contentEditTextarea?.setAttribute('aria-invalid', 'true');
        contentEditTextarea?.focus();
        return;
      }
      if (contentEditErr) contentEditErr.hidden = true;
      await runExclusiveAction(actionKey, contentEditSubmit, async (myEpoch) => {
        const res = target.kind === 'wall'
          ? await invokeIpc('wall_post_edit', { wallPostId: target.note.id, targetPeerId: target.targetPeerId || '', body })
          : await invokeIpc('feed_edit', { postId: target.post.id, body });
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not save changes.')); return; }
        if (myModalToken) {
          closeDialogIfTokenMatches('content-edit-dialog', myModalToken, () => contentEditForm.reset());
        } else {
          contentEditForm.reset();
          contentEditDialog?.close();
        }
        await refreshState();
      });
    });

    const eventEditDialog = byId('event-edit-dialog'), eventEditForm = byId('event-edit-form');
    const eventEditTitleInput = byId('event-edit-title-input'), eventEditStartsInput = byId('event-edit-starts-input');
    const eventEditLocationInput = byId('event-edit-location-input'), eventEditDescInput = byId('event-edit-desc-input');
    const eventEditErr = byId('event-edit-error'), eventEditSubmit = byId('event-edit-submit');
    byId('event-edit-deadline-mode')?.addEventListener('change', () => syncDeadlineModeControls('event-edit'));
    eventEditStartsInput?.addEventListener('change', () => syncDeadlineModeControls('event-edit'));
    eventEditTitleInput?.addEventListener('input', () => { if (eventEditErr) eventEditErr.hidden = true; eventEditTitleInput.removeAttribute('aria-invalid'); });
    eventEditDialog?.addEventListener('close', () => {
      const closedToken = Number(eventEditDialog.dataset.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('event-edit-dialog', closedToken)) {
        activeEventEditTarget = null;
        if (eventEditErr) eventEditErr.hidden = true;
        eventEditTitleInput?.removeAttribute('aria-invalid');
        eventEditForm?.reset();
      }
      clearModalTokenOnClose('event-edit-dialog', closedToken || null);
      delete eventEditDialog.dataset.modalToken;
    });
    eventEditForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const myModalToken = currentModalToken('event-edit-dialog');
      const ev = modalOwnershipByDialogId.get('event-edit-dialog')?.target || activeEventEditTarget;
      if (!ev) return;
      const eventId = ev.id || ev.resourceId || ev.eventId;
      const actionKey = `event-edit:${eventId}`;
      if (isActionInFlight(actionKey)) return;
      const title = (eventEditTitleInput?.value || '').trim();
      if (!title) {
        if (eventEditErr) { eventEditErr.textContent = 'Please enter an event name.'; eventEditErr.hidden = false; }
        eventEditTitleInput?.setAttribute('aria-invalid', 'true');
        eventEditTitleInput?.focus();
        return;
      }
      const nowUnixS = Math.floor(Date.now() / 1000);
      const val = (eventEditStartsInput?.value || '').trim();
      const parsedMs = val ? new Date(val).getTime() : NaN;
      const hasValidDate = Number.isFinite(parsedMs) && parsedMs > 0;
      const origStartsUnixS = Number(ev.startsUnixS) || 0;
      const startsUnixS = hasValidDate ? Math.floor(parsedMs / 1000) : origStartsUnixS;
      const startsChanged = hasValidDate && Math.floor(startsUnixS / 60) !== Math.floor(origStartsUnixS / 60);
      if (startsChanged && startsUnixS < nowUnixS) {
        if (eventEditErr) { eventEditErr.textContent = 'Event start time must be in the future.'; eventEditErr.hidden = false; }
        return;
      }
      const rawOrigMode = ev.rsvpDeadlineMode;
      const rawOrigModeStr = String(rawOrigMode ?? ev.rsvpDeadlineModeCode ?? 'none').trim().toLowerCase();
      const origMode = (rawOrigMode === 1 || rawOrigModeStr === 'relative' || rawOrigModeStr === '1')
        ? 'relative'
        : ((rawOrigMode === 2 || rawOrigModeStr === 'absolute' || rawOrigModeStr === '2') ? 'absolute' : 'none');
      const nextMode = byId('event-edit-deadline-mode')?.value || 'none';
      let deadlineChanged = nextMode !== origMode;
      if (!deadlineChanged && nextMode === 'relative') {
        const rawVal = Number(byId('event-edit-deadline-rel-value')?.value || 0);
        const unit = byId('event-edit-deadline-rel-unit')?.value || 'hours';
        const mult = unit === 'days' ? 86400 : (unit === 'minutes' ? 60 : 3600);
        const nextOffsetS = Math.floor(rawVal * mult);
        const origOffsetS = Number(ev.rsvpDeadlineOffsetS || 0);
        deadlineChanged = startsChanged || nextOffsetS !== origOffsetS;
      } else if (!deadlineChanged && nextMode === 'absolute') {
        const absVal = (byId('event-edit-deadline-absolute-input')?.value || '').trim();
        const absMs = absVal ? new Date(absVal).getTime() : NaN;
        const nextDlUnixS = Number.isFinite(absMs) && absMs > 0 ? Math.floor(absMs / 1000) : 0;
        const origDlUnixS = Number(ev.rsvpDeadlineUnixS || (ev.rsvpDeadlineMs ? Number(ev.rsvpDeadlineMs) / 1000 : 0) || 0);
        deadlineChanged = Math.floor(nextDlUnixS / 60) !== Math.floor(origDlUnixS / 60);
      }
      const deadline = readDeadlineFields('event-edit', startsUnixS, { requireFuture: true, startsChanged, deadlineChanged });
      if (!deadline.ok) {
        if (eventEditErr) { eventEditErr.textContent = deadline.error; eventEditErr.hidden = false; }
        return;
      }
      if (eventEditErr) eventEditErr.hidden = true;
      const startsLabel = hasValidDate ? formatLocalEventTime(startsUnixS, '') : (ev.startsLabel || ev.startsAt || '');
      const location = (eventEditLocationInput?.value || '').trim();
      const description = (eventEditDescInput?.value || '').trim();
      const checkinEnabled = Boolean(byId('event-edit-checkin-checkbox')?.checked);
      await runExclusiveAction(actionKey, eventEditSubmit, async (myEpoch) => {
        const payload = {
          eventId,
          title,
          description,
          startsAt: startsLabel,
          startsLabel,
          location,
          checkinEnabled,
          rsvpDeadlineMode: deadline.rsvpDeadlineMode,
          rsvpDeadlineOffsetS: deadline.rsvpDeadlineOffsetS,
          rsvpDeadlineUnixS: deadline.rsvpDeadlineUnixS,
        };
        if (startsUnixS > 0) payload.startsUnixS = startsUnixS;
        const res = await invokeIpc('gathering_edit', payload);
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not update event.')); return; }
        if (myModalToken) {
          closeDialogIfTokenMatches('event-edit-dialog', myModalToken, () => eventEditForm.reset());
        } else {
          eventEditForm.reset();
          eventEditDialog?.close();
        }
        await refreshState();
      });
    });

    const inviteDialog = byId('gathering-invite-dialog'), inviteForm = byId('gathering-invite-form');
    const inviteStatusEl = byId('gathering-invite-status'), inviteSubmitBtn = byId('gathering-invite-submit-btn');
    inviteDialog?.addEventListener('close', () => {
      const closedToken = Number(inviteDialog.dataset.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('gathering-invite-dialog', closedToken)) {
        activeInviteTargetEvent = null;
        if (inviteStatusEl) { inviteStatusEl.hidden = true; inviteStatusEl.textContent = ''; }
        inviteForm?.reset();
      }
      clearModalTokenOnClose('gathering-invite-dialog', closedToken || null);
      delete inviteDialog.dataset.modalToken;
    });
    inviteForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const myModalToken = currentModalToken('gathering-invite-dialog');
      const evt = modalOwnershipByDialogId.get('gathering-invite-dialog')?.target || activeInviteTargetEvent;
      if (!evt) return;
      const eventId = evt.eventId || evt.id;
      const actionKey = `event-invite:${eventId}`;
      if (isActionInFlight(actionKey)) return;
      const invitees = [];
      byId('gathering-invite-list')?.querySelectorAll('.event-invitee-row').forEach((row) => {
        const cb = row.querySelector('.event-invitee-cb');
        if (!cb?.checked || !cb.value) return;
        const delCb = row.querySelector('.event-can-invite-cb');
        invitees.push({
          peerId: cb.value,
          handle: cb.dataset.handle || '',
          canInvite: Boolean(evt.isHost && delCb?.checked),
        });
      });
      if (invitees.length === 0) return;
      if (inviteStatusEl) inviteStatusEl.hidden = true;
      await runExclusiveAction(actionKey, inviteSubmitBtn, async (myEpoch) => {
        const res = await invokeIpc('gathering_invite', {
          eventId,
          invitees,
        });
        if (sessionEpoch !== myEpoch) return;
        const tokenStillCurrent = !myModalToken || isModalTokenCurrent('gathering-invite-dialog', myModalToken);
        if (res?.ok === false) {
          if (tokenStillCurrent && inviteStatusEl) {
            inviteStatusEl.textContent = sanitizeUserError(res.error, 'Could not send invites.');
            inviteStatusEl.hidden = false;
          }
          return;
        }
        if (tokenStillCurrent) {
          if (myModalToken) {
            closeDialogIfTokenMatches('gathering-invite-dialog', myModalToken, () => inviteForm.reset());
          } else {
            inviteForm.reset();
            inviteDialog?.close();
          }
        }
        await refreshState();
        if (sessionEpoch === myEpoch) {
          showToast(invitees.length === 1 ? 'Invite sent' : `Invited ${invitees.length} friends`);
        }
      });
    });

    const contentDeleteDialog = byId('content-delete-dialog');
    const contentDeleteErr = byId('content-delete-error');
    const contentDeleteConfirmBtn = byId('content-delete-confirm-btn');
    contentDeleteDialog?.addEventListener('close', () => {
      contentDeleteDialog.returnValue = '';
      const closedToken = Number(contentDeleteDialog.dataset.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('content-delete-dialog', closedToken)) {
        activeContentDeleteTarget = null;
        if (contentDeleteErr) { contentDeleteErr.textContent = ''; contentDeleteErr.hidden = true; }
        if (contentDeleteConfirmBtn) contentDeleteConfirmBtn.disabled = false;
      }
      clearModalTokenOnClose('content-delete-dialog', closedToken || null);
      delete contentDeleteDialog.dataset.modalToken;
    });
    contentDeleteConfirmBtn?.addEventListener('click', async () => {
      const myModalToken = currentModalToken('content-delete-dialog');
      const target = modalOwnershipByDialogId.get('content-delete-dialog')?.target || activeContentDeleteTarget;
      if (!target) return;
      const actionKey = deleteTargetActionKey(target);
      if (isActionInFlight(actionKey)) return;
      if (contentDeleteErr) { contentDeleteErr.textContent = ''; contentDeleteErr.hidden = true; }
      await runExclusiveAction(actionKey, contentDeleteConfirmBtn, async (myEpoch) => {
        try {
          let res = null;
          if (target.kind === 'conversation') {
            res = await invokeIpc('conversation_delete', { conversationId: target.conversationId });
          } else if (target.kind === 'chat') {
            if (!target.message?.id || !Boolean(target.message.isFromMe) || target.message.canDelete !== true) {
              if (myModalToken) closeDialogIfTokenMatches('content-delete-dialog', myModalToken);
              else contentDeleteDialog?.close();
              return;
            }
            res = await invokeIpc('chat_delete', { conversationId: target.conversationId, messageId: target.message.id });
          } else if (target.kind === 'feed') {
            res = await invokeIpc('feed_delete', { postId: target.post.id });
          } else if (target.kind === 'wall') {
            res = await invokeIpc('wall_post_delete', { wallPostId: target.note.id, targetPeerId: target.targetPeerId || '' });
          } else if (target.kind === 'gathering') {
            res = await invokeIpc('gathering_delete', { eventId: target.event.id || target.event.resourceId || target.event.eventId });
          }
          if (sessionEpoch !== myEpoch) return;
          const tokenStillCurrent = !myModalToken || isModalTokenCurrent('content-delete-dialog', myModalToken);
          if (res?.ok === false) {
            if (tokenStillCurrent && contentDeleteErr) {
              contentDeleteErr.textContent = sanitizeUserError(res.error, 'Could not delete item.');
              contentDeleteErr.hidden = false;
            }
            return;
          }
          if (target.kind === 'conversation') {
            chatDraftsByConversationId.delete(target.conversationId);
            if (appState.activeChannel === target.conversationId) {
              appState.activeChannel = '';
              appState.activeThreadOpen = false;
              groupMembersExpanded = false;
              resetChatComposerModeBanners();
              syncChatComposerForActiveRoute('');
            }
            if (appState.draftConversation?.id === target.conversationId) {
              appState.draftConversation = null;
            }
            popNavRoutesMatching((r) => r?.type === 'chatThread' && r.channelId === target.conversationId);
          } else if (target.kind === 'chat') {
            if (activeEditMessageId === target.message.id) exitChatEditMode({ restorePreEditDraft: true });
            if (activeReplyToId === target.message.id) {
              activeReplyToId = null;
              if (chatComposerMode.mode === 'replying') {
                chatComposerMode = {
                  conversationId: appState.activeChannel || '',
                  mode: 'idle',
                  targetMessageId: null,
                  preEditDraft: null,
                };
              }
              const b = byId('chat-reply-banner');
              if (b) b.hidden = true;
            }
            activeChatReactionTargetId = null;
          } else if (target.kind === 'feed') {
            if (activeThreadReplyTargetId === target.post.id) activeThreadReplyTargetId = null;
            threadCacheByPostId.delete(target.post.id);
            failedThreadPostIds.delete(target.post.id);
            popNavRoutesMatching((r) => r?.type === 'postThread' && r.postId === target.post.id);
          } else if (target.kind === 'gathering') {
            const deletedEventId = String(target.event.id || target.event.resourceId || target.event.eventId || '').trim();
            const relatedConvIds = new Set([`evt:${deletedEventId}`, `draft:evt:${deletedEventId}`]);
            if (target.event.conversationId) relatedConvIds.add(target.event.conversationId);
            if (target.event.chatChannelId) relatedConvIds.add(target.event.chatChannelId);
            getAllConversations().forEach((c) => {
              if (c && c.eventId === deletedEventId && c.id) relatedConvIds.add(c.id);
            });
            relatedConvIds.forEach((cid) => chatDraftsByConversationId.delete(cid));
            if (appState.focusedEventId === deletedEventId) appState.focusedEventId = null;
            if (appState.draftConversation?.id && relatedConvIds.has(appState.draftConversation.id)) {
              appState.draftConversation = null;
            }
            popNavRoutesMatching((r) => {
              if (r?.type === 'eventFocus' && r.eventId === deletedEventId) return true;
              if (r?.type === 'chatThread' && relatedConvIds.has(r.channelId)) return true;
              return false;
            });
          }
          if (myModalToken) closeDialogIfTokenMatches('content-delete-dialog', myModalToken);
          else contentDeleteDialog?.close();
          await refreshState();
          if (sessionEpoch !== myEpoch) return;
          if (target.kind === 'chat' || target.kind === 'conversation') syncFocusState();
          if (target.kind === 'conversation') showToast('Conversation deleted');
        } catch (err) {
          if (sessionEpoch === myEpoch && (!myModalToken || isModalTokenCurrent('content-delete-dialog', myModalToken)) && contentDeleteErr) {
            contentDeleteErr.textContent = sanitizeUserError(err, 'Could not delete item.');
            contentDeleteErr.hidden = false;
          }
        }
      });
    });

    const toggleCreateBtn = byId('toggle-create-event-btn'), gatheringForm = byId('gathering-create-form'), gatheringErr = byId('gathering-form-error');
    const gatheringStartsInput = byId('gathering-starts-input');
    const applySmartCreateDeadline = (startsUnixS) => {
      const modeSel = byId('gathering-deadline-mode');
      const valInput = byId('gathering-deadline-rel-value');
      const unitSel = byId('gathering-deadline-rel-unit');
      const smart = smartDefaultRelativeDeadline(startsUnixS);
      if (smart) {
        if (modeSel) modeSel.value = 'relative';
        if (valInput) valInput.value = smart.value;
        if (unitSel) unitSel.value = smart.unit;
      } else {
        if (modeSel) modeSel.value = 'none';
      }
    };
    const resetCreateDefaults = () => {
      const defaultStartLocal = defaultCreateEventDatetimeLocalValue();
      const defaultStartUnixS = Math.floor(new Date(defaultStartLocal).getTime() / 1000);
      if (gatheringStartsInput) {
        gatheringStartsInput.min = currentDatetimeLocalValue();
        gatheringStartsInput.value = defaultStartLocal;
      }
      const absInput = byId('gathering-deadline-absolute-input');
      if (absInput) {
        absInput.min = currentDatetimeLocalValue();
        absInput.max = defaultStartLocal;
        absInput.value = '';
      }
      applySmartCreateDeadline(defaultStartUnixS);
      const dlDetails = byId('gathering-deadline-details');
      if (dlDetails) dlDetails.open = false;
      syncDeadlineModeControls('gathering');
      const listEl = byId('gathering-invitees-list');
      if (listEl) listEl.replaceChildren();
      renderCreateEventInviteesPicker();
    };
    byId('gathering-deadline-mode')?.addEventListener('change', () => syncDeadlineModeControls('gathering'));
    gatheringStartsInput?.addEventListener('change', () => {
      const val = (gatheringStartsInput.value || '').trim();
      const ms = val ? new Date(val).getTime() : NaN;
      if (Number.isFinite(ms) && ms > 0) {
        const startsUnixS = Math.floor(ms / 1000);
        const modeSel = byId('gathering-deadline-mode');
        if (modeSel?.value === 'relative') {
          const rawVal = Number(byId('gathering-deadline-rel-value')?.value || 0);
          const unit = byId('gathering-deadline-rel-unit')?.value || 'hours';
          const mult = unit === 'days' ? 86400 : (unit === 'minutes' ? 60 : 3600);
          const offsetS = Math.floor(rawVal * mult);
          if ((startsUnixS - offsetS) < Math.floor(Date.now() / 1000)) {
            applySmartCreateDeadline(startsUnixS);
          }
        }
      }
      syncDeadlineModeControls('gathering');
    });
    resetCreateDefaults();
    const setCreateOpen = (open, { parentGroupId = null } = {}) => {
      if (!gatheringForm || !toggleCreateBtn) return;
      gatheringForm.hidden = !open; toggleCreateBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open) {
        if (gatheringStartsInput) {
          gatheringStartsInput.min = currentDatetimeLocalValue();
          if (!gatheringStartsInput.value) gatheringStartsInput.value = defaultCreateEventDatetimeLocalValue();
        }
        syncDeadlineModeControls('gathering');
        syncCreateEventScopeControls();
        if (parentGroupId) {
          const groupSel = byId('gathering-group-select');
          const localCb = byId('gathering-local-checkbox');
          if (localCb) localCb.checked = false;
          if (groupSel) groupSel.value = parentGroupId;
          syncCreateEventScopeControls();
        }
        renderCreateEventInviteesPicker();
        byId('gathering-title-input')?.focus();
      }
    };
    openCreateEventForm = (opts = {}) => setCreateOpen(true, opts);
    byId('gathering-group-select')?.addEventListener('change', () => syncCreateEventScopeControls());
    byId('gathering-local-checkbox')?.addEventListener('change', () => syncCreateEventScopeControls());
    toggleCreateBtn?.addEventListener('click', () => setCreateOpen(gatheringForm?.hidden));
    byId('cancel-create-event-btn')?.addEventListener('click', () => setCreateOpen(false));
    gatheringForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isActionInFlight('gathering:create')) return;
      const title = byId('gathering-title-input')?.value.trim() || '', val = gatheringStartsInput?.value.trim() || '', secretVenue = byId('gathering-venue-input')?.value.trim() || '';
      const parsedMs = val ? new Date(val).getTime() : NaN;
      if (!title || !val || !Number.isFinite(parsedMs) || parsedMs <= 0 || !secretVenue) {
        if (gatheringErr) { gatheringErr.textContent = 'Please fill in the event name, date & time, and address.'; gatheringErr.hidden = false; }
        return;
      }
      const startsUnixS = Math.floor(parsedMs / 1000);
      const nowUnixS = Math.floor(Date.now() / 1000);
      if (startsUnixS < nowUnixS) {
        if (gatheringErr) { gatheringErr.textContent = 'Event start time must be in the future.'; gatheringErr.hidden = false; }
        return;
      }
      const deadline = readDeadlineFields('gathering', startsUnixS, { requireFuture: true, startsChanged: true, deadlineChanged: true });
      if (!deadline.ok) {
        if (gatheringErr) { gatheringErr.textContent = deadline.error; gatheringErr.hidden = false; }
        return;
      }
      if (gatheringErr) gatheringErr.hidden = true;
      const parentGroupId = (byId('gathering-group-select')?.value || '').trim();
      const isLocal = Boolean(appState.localBoardOptedIn && byId('gathering-local-checkbox')?.checked && !parentGroupId);
      const checkinEnabled = Boolean(byId('gathering-checkin-checkbox')?.checked);
      const invitees = [];
      if (!parentGroupId && !isLocal) {
        byId('gathering-invitees-list')?.querySelectorAll('.event-invitee-row').forEach((row) => {
          const cb = row.querySelector('.event-invitee-cb');
          if (!cb?.checked || !cb.value) return;
          const delCb = row.querySelector('.event-can-invite-cb');
          invitees.push({
            peerId: cb.value,
            handle: cb.dataset.handle || '',
            canInvite: Boolean(delCb?.checked),
          });
        });
      }
      const startsLabel = formatLocalEventTime(startsUnixS, '');
      const description = byId('gathering-desc-input')?.value.trim() || '';
      const submitBtn = gatheringForm.querySelector('button[type="submit"]');
      await runExclusiveAction('gathering:create', submitBtn, async (myEpoch) => {
        const res = await invokeIpc('gathering_create', {
          title,
          startsLabel,
          startsUnixS,
          secretVenue,
          description,
          invitees,
          parentGroupId: parentGroupId || undefined,
          isLocal,
          checkinEnabled,
          rsvpDeadlineMode: deadline.rsvpDeadlineMode,
          rsvpDeadlineOffsetS: deadline.rsvpDeadlineOffsetS,
          rsvpDeadlineUnixS: deadline.rsvpDeadlineUnixS,
        });
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not create event.')); return; }
        gatheringForm.reset(); resetCreateDefaults(); syncCreateEventScopeControls(); setCreateOpen(false);
        await refreshState();
        if (sessionEpoch === myEpoch) showToast('Event created!');
      });
    });

    byId('event-checkin-qr-copy-btn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      const uriEl = byId('event-checkin-qr-uri');
      if (!uriEl?.value) return;
      const ok = await copyTextWithFallback(uriEl.value);
      reportCopyFeedback(btn, ok, { copiedText: 'Copied', restoreText: 'Copy Link' });
      showToast(ok ? 'Check-in link copied' : 'Could not copy link');
    });
    byId('event-checkin-qr-print-btn')?.addEventListener('click', () => {
      if (!activeCheckinQrData?.qrSvg) return;
      window.print();
    });
    byId('event-checkin-qr-download-btn')?.addEventListener('click', () => {
      if (!activeCheckinQrData?.qrSvg) return;
      const slug = String(activeCheckinQrData.title || 'event').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'event';
      const blob = new Blob([activeCheckinQrData.qrSvg], { type: 'image/svg+xml;charset=utf-8' });
      triggerBlobDownload(blob, `checkin-${slug}.svg`);
      showToast('Check-in QR downloaded');
    });
    byId('event-checkin-qr-dialog')?.addEventListener('close', () => {
      const dlg = byId('event-checkin-qr-dialog');
      const closedToken = Number(dlg?.dataset?.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('event-checkin-qr-dialog', closedToken)) {
        activeCheckinQrData = null;
      }
      clearModalTokenOnClose('event-checkin-qr-dialog', closedToken || null);
      if (dlg) delete dlg.dataset.modalToken;
    });

    byId('event-checkin-scan-dialog')?.addEventListener('close', () => {
      const dlg = byId('event-checkin-scan-dialog');
      const closedToken = Number(dlg?.dataset?.modalToken || 0);
      stopCheckinCamera();
      if (!closedToken || isModalTokenCurrent('event-checkin-scan-dialog', closedToken)) {
        byId('event-checkin-paste-form')?.reset();
        const photoInput = byId('checkin-photo-input');
        if (photoInput) photoInput.value = '';
      }
      clearModalTokenOnClose('event-checkin-scan-dialog', closedToken || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('checkin-camera-toggle-btn')?.addEventListener('click', () => {
      if (checkinCameraStream || checkinCameraStarting) stopCheckinCamera();
      else void startCheckinCamera();
    });
    byId('checkin-photo-input')?.addEventListener('change', async (e) => {
      const file = e.currentTarget.files?.[0];
      e.currentTarget.value = '';
      if (!file) return;
      stopCheckinCamera();
      const myEpoch = sessionEpoch;
      const myModalToken = currentModalToken('event-checkin-scan-dialog');
      const statusEl = byId('event-checkin-scan-status');
      if (statusEl) { statusEl.hidden = false; statusEl.className = 'dialog-status'; statusEl.textContent = 'Reading QR code...'; }
      try {
        let decoded = null;
        if (typeof createImageBitmap === 'function') {
          const bmp = await createImageBitmap(file);
          try {
            decoded = await decodeQrFromCanvasSource(bmp, bmp.width, bmp.height);
          } finally {
            bmp.close?.();
          }
        } else {
          const objUrl = URL.createObjectURL(file);
          try {
            const img = await new Promise((resolve, reject) => {
              const i = new Image();
              i.onload = () => resolve(i);
              i.onerror = () => reject(new Error('load failed'));
              i.src = objUrl;
            });
            decoded = await decodeQrFromCanvasSource(img, img.naturalWidth || img.width, img.naturalHeight || img.height);
          } finally {
            URL.revokeObjectURL(objUrl);
          }
        }
        if (sessionEpoch !== myEpoch || (myModalToken && !isModalTokenCurrent('event-checkin-scan-dialog', myModalToken))) return;
        if (!decoded) {
          if (statusEl) {
            statusEl.hidden = false;
            statusEl.className = 'dialog-status is-error';
            statusEl.textContent = 'No check-in QR code found in that photo. Try another photo or paste the link.';
          }
          return;
        }
        await submitCheckinUri(decoded);
      } catch {
        if (sessionEpoch === myEpoch && (!myModalToken || isModalTokenCurrent('event-checkin-scan-dialog', myModalToken)) && statusEl) {
          statusEl.hidden = false;
          statusEl.className = 'dialog-status is-error';
          statusEl.textContent = 'Could not read that image. Try another photo or paste the check-in link.';
        }
      }
    });
    byId('event-checkin-paste-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const uri = (byId('checkin-uri-input')?.value || '').trim();
      await submitCheckinUri(uri);
    });

    const clearWallMedia = wireMediaPicker('wall-media-input', 'wall-media-preview-row', 'wall-media-clear-btn', (v) => { pendingWallMedia = v; }, 'wall-media-pill', false);
    const wallForm = byId('studio-guestbook-form'), wallInput = byId('studio-guestbook-input');
    wallInput?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
        if (isImeComposingKeyEvent(e)) return;
        e.preventDefault();
        wallForm?.requestSubmit();
      }
    });
    wallForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const targetPeerId = appState.activeRoomPeerId;
      const actionKey = `wall:publish:${targetPeerId || 'local'}`;
      if (isActionInFlight(actionKey)) return;
      const text = (wallInput?.value || '').trim();
      if (!text && !pendingWallMedia?.mediaUri) return;
      const payload = { peerId: targetPeerId, body: text, text };
      if (pendingWallMedia?.mediaUri) {
        payload.mediaUri = pendingWallMedia.mediaUri;
        payload.mediaMime = pendingWallMedia.mediaMime;
        if (pendingWallMedia.mediaFilename) payload.mediaFilename = pendingWallMedia.mediaFilename;
      }
      const submitBtn = wallForm.querySelector('button[type="submit"]');
      await runExclusiveAction(actionKey, submitBtn, async (myEpoch) => {
        const res = await invokeIpc('wall_post_publish', payload);
        if (sessionEpoch !== myEpoch) return;
        if (!res?.ok) { showToast(sanitizeUserError(res?.error, 'Could not post to wall.')); return; }
        wallForm.reset(); clearWallMedia(); await refreshState();
        if (sessionEpoch === myEpoch) showToast('Posted to wall');
      });
    });

    const readFileAsDataUrl = (file) => new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(typeof r.result === 'string' ? r.result : null);
      r.onerror = () => reject(new Error('Could not read image file.'));
      r.readAsDataURL(file);
    });
    const openEditProfileModal = () => {
      bindModalOpenToken('edit-profile-dialog', 'edit_profile', appState.localRootId || 'local', null);
      if (byId('edit-profile-name')) byId('edit-profile-name').value = appState.localProfile?.displayName || '';
      if (byId('edit-profile-bio')) byId('edit-profile-bio').value = appState.localProfile?.bio || '';
      if (byId('edit-profile-avatar-input')) byId('edit-profile-avatar-input').value = '';
      if (byId('edit-profile-banner-input')) byId('edit-profile-banner-input').value = '';
      byId('edit-profile-dialog')?.showModal();
    };
    byId('edit-profile-dialog')?.addEventListener('close', () => {
      const dlg = byId('edit-profile-dialog');
      clearModalTokenOnClose('edit-profile-dialog', Number(dlg?.dataset?.modalToken || 0) || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('profile-edit-btn')?.addEventListener('click', openEditProfileModal);
    byId('edit-profile-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isActionInFlight('profile:update')) return;
      const displayName = (byId('edit-profile-name')?.value || '').trim(), bio = (byId('edit-profile-bio')?.value || '').trim();
      if (!displayName) return;
      const myModalToken = currentModalToken('edit-profile-dialog');
      const avFile = byId('edit-profile-avatar-input')?.files?.[0];
      const bnFile = byId('edit-profile-banner-input')?.files?.[0];
      const submitBtn = byId('edit-profile-form')?.querySelector('button[type="submit"]');
      await runExclusiveAction('profile:update', submitBtn, async (myEpoch) => {
        const payload = { displayName, handle: appState.localHandle || '@you', bio };
        if (avFile) payload.avatarDataUrl = await readFileAsDataUrl(avFile);
        if (bnFile) payload.bannerDataUrl = await readFileAsDataUrl(bnFile);
        if (sessionEpoch !== myEpoch) return;
        const res = await invokeIpc('profile_update', payload);
        if (sessionEpoch !== myEpoch) return;
        if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not update profile.')); return; }
        if (myModalToken) {
          closeDialogIfTokenMatches('edit-profile-dialog', myModalToken, () => byId('edit-profile-form')?.reset());
        } else {
          byId('edit-profile-form')?.reset();
          byId('edit-profile-dialog')?.close();
        }
        await refreshState();
        if (sessionEpoch === myEpoch) showToast('Profile updated');
      });
    });

    byId('studio-revoke-peer-btn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      if (!appState.activeRoomPeerId && appState.activeAuthorProfile) {
        const a = appState.activeAuthorProfile;
        const aKey = `friend-rel:${a.rootId || a.peerId || normalizeHandleForLookup(a.handle || '')}`;
        await runExclusiveAction(aKey, btn, async (myEpoch) => {
          const sf = (appState.followedAuthors || []).some((x) => x.handle === a.handle || (a.rootId && x.rootId === a.rootId));
          const res = await invokeIpc(sf ? 'author_unfollow' : 'author_follow', { rootId: a.rootId || '', peerId: a.peerId || '', handle: a.handle, displayName: a.displayName, avatarDataUrl: a.avatarDataUrl || null });
          if (sessionEpoch !== myEpoch) return;
          if (res?.ok !== false) {
            await refreshState();
            if (sessionEpoch === myEpoch) {
              showToast(sf ? `Unfollowed ${a.displayName || formatHandle(a.handle)}` : `Following ${a.displayName || formatHandle(a.handle)}`);
            }
          }
        });
        return;
      }
      const peer = appState.peers?.[appState.activeRoomPeerId];
      if (!peer) return;
      if (peer.capchainValid === false || peer.following === false) {
        const pKey = `friend-rel:${peer.rootId || peer.id || peer.peerId || ''}`;
        await runExclusiveAction(pKey, btn, async (myEpoch) => {
          const res = await invokeIpc('friend_follow', { peerId: peer.id || peer.peerId });
          if (sessionEpoch !== myEpoch) return;
          if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Could not follow friend.')); return; }
          await refreshState();
          if (sessionEpoch === myEpoch) showToast(`Following ${peer.displayName}`);
        });
      } else {
        showRemoveOrUnfollowDialog(peer, 'unfollow');
      }
    });

    const syncNotificationsPermissionUi = () => {
      const statusEl = byId('settings-notifications-status');
      const enableBtn = byId('settings-notifications-enable-btn');
      if (typeof Notification !== 'function') {
        if (statusEl) statusEl.textContent = 'Not supported in this browser';
        if (enableBtn) enableBtn.hidden = true;
        return;
      }
      const perm = Notification.permission;
      if (perm === 'default') {
        if (statusEl) statusEl.textContent = 'Allow desktop notifications';
        if (enableBtn) enableBtn.hidden = false;
      } else if (perm === 'granted') {
        if (statusEl) statusEl.textContent = 'Managed by browser/system settings';
        if (enableBtn) enableBtn.hidden = true;
      } else {
        if (statusEl) statusEl.textContent = 'Blocked in browser/system settings';
        if (enableBtn) enableBtn.hidden = true;
      }
    };
    const syncSettingsUi = () => {
      applyAppearanceMode(appearanceMode);
      syncNotificationsPermissionUi();
      syncSettingsVersionAndInstallerUi();
    syncPrivacyToggles();
      syncLocalBoardSettingsUi();
      syncEmojiPreferencesUi();
      const curRelay = (appState.localProfile?.relayAddrs || appState.relayAddrs || [])[0] || '';
      if (byId('settings-home-relay-input')) byId('settings-home-relay-input').value = curRelay;
      if (byId('settings-home-relay-clear')) byId('settings-home-relay-clear').hidden = !curRelay;
      renderSettingsMutedAccounts();
      renderSettingsBlockedAccounts();
      syncCommunityReviewSettingsUi();
      renderSettingsLinkedDevices();
    };
    const setOnboardingMode = (mode) => {
      const isSignIn = mode === 'signin';
      const createTab = byId('onboarding-tab-create'), signinTab = byId('onboarding-tab-signin');
      const createPanel = byId('onboarding-create-panel'), signinPanel = byId('onboarding-signin-panel');
      if (createTab) { createTab.classList.toggle('is-active', !isSignIn); createTab.setAttribute('aria-selected', !isSignIn ? 'true' : 'false'); }
      if (signinTab) { signinTab.classList.toggle('is-active', isSignIn); signinTab.setAttribute('aria-selected', isSignIn ? 'true' : 'false'); }
      if (createPanel) createPanel.hidden = isSignIn;
      if (signinPanel) signinPanel.hidden = !isSignIn;
      if (byId('onboarding-create-status')) byId('onboarding-create-status').hidden = true;
      if (byId('onboarding-signin-status')) byId('onboarding-signin-status').hidden = true;
      if (isSignIn) {
        const devInput = byId('onboarding-device-label');
        if (devInput) devInput.placeholder = defaultDeviceLabel();
        byId('onboarding-recovery-code')?.focus();
      } else {
        byId('onboarding-create-name')?.focus();
      }
    };
    const syncOnboardingAvatarUi = () => {
      const previewImg = byId('onboarding-avatar-preview');
      const initialEl = byId('onboarding-avatar-initial');
      const clearBtn = byId('onboarding-avatar-clear-btn');
      const nameVal = (byId('onboarding-create-name')?.value || '').trim();
      const initial = displayInitials('', nameVal || 'Alex', '');
      if (initialEl) {
        initialEl.textContent = initial;
        initialEl.hidden = Boolean(onboardingAvatarDataUrl);
      }
      if (previewImg) {
        if (onboardingAvatarDataUrl) {
          previewImg.src = onboardingAvatarDataUrl;
          previewImg.hidden = false;
        } else {
          previewImg.removeAttribute('src');
          previewImg.hidden = true;
        }
      }
      if (clearBtn) clearBtn.hidden = !onboardingAvatarDataUrl;
    };
    byId('onboarding-create-name')?.addEventListener('input', syncOnboardingAvatarUi);
    byId('onboarding-avatar-input')?.addEventListener('change', async (e) => {
      const file = e.currentTarget.files?.[0];
      if (!file) return;
      if (Number(file.size || 0) > MAX_MEDIA_BYTES) {
        e.currentTarget.value = '';
        showToast('Photo must be 64 MB or smaller.');
        return;
      }
      try {
        const dataUrl = await readFileAsDataUrl(file);
        if (typeof dataUrl === 'string' && dataUrl.startsWith('data:image/')) {
          onboardingAvatarDataUrl = dataUrl;
          syncOnboardingAvatarUi();
        }
      } catch {
        showToast('Could not read image file.');
      }
    });
    byId('onboarding-avatar-clear-btn')?.addEventListener('click', () => {
      onboardingAvatarDataUrl = null;
      const inp = byId('onboarding-avatar-input');
      if (inp) inp.value = '';
      syncOnboardingAvatarUi();
    });

    const wireRecoveryKeyPasteBtn = (btnId, inputId, statusId) => {
      byId(btnId)?.addEventListener('click', async () => {
        const inputEl = byId(inputId);
        const statusEl = byId(statusId);
        if (!inputEl) return;
        try {
          if (typeof navigator.clipboard?.readText !== 'function') {
            showToast('Clipboard paste unavailable — press Ctrl+V or Cmd+V.');
            inputEl.focus();
            return;
          }
          const clip = String(await navigator.clipboard.readText() || '').trim();
          if (!clip) {
            showToast('Clipboard is empty.');
            inputEl.focus();
            return;
          }
          inputEl.value = clip;
          if (statusEl) statusEl.hidden = true;
          inputEl.dispatchEvent(new Event('input', { bubbles: true }));
          inputEl.focus();
        } catch {
          showToast('Allow clipboard access or press Ctrl+V / Cmd+V to paste.');
          inputEl.focus();
        }
      });
    };
    wireRecoveryKeyPasteBtn('recover-paste-btn', 'onboarding-recovery-code', 'onboarding-signin-status');
    wireRecoveryKeyPasteBtn('settings-recover-paste-btn', 'settings-signin-recovery-code', 'settings-signin-status');

    byId('onboarding-tab-create')?.addEventListener('click', () => setOnboardingMode('create'));
    byId('onboarding-tab-signin')?.addEventListener('click', () => setOnboardingMode('signin'));
    byId('onboarding-create-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isActionInFlight('account:create')) return;
      const form = e.currentTarget;
      const nameInput = byId('onboarding-create-name'), statusEl = byId('onboarding-create-status'), submitBtn = byId('onboarding-create-submit');
      const displayName = (nameInput?.value || '').trim();
      if (!displayName) {
        if (statusEl) { statusEl.hidden = false; statusEl.textContent = 'Please enter your name.'; }
        nameInput?.focus();
        return;
      }
      if (statusEl) statusEl.hidden = true;
      const rawHandle = (byId('onboarding-create-handle')?.value || '').trim();
      const derivedSlug = displayName.toLowerCase().replace(/[^a-z0-9]/g, '');
      const normalizedHandle = rawHandle
        ? (rawHandle.startsWith('@') ? rawHandle : `@${rawHandle}`)
        : `@${derivedSlug || 'friend'}`;
      const bio = (byId('onboarding-create-bio')?.value || '').trim();
      const reviewOptIn = Boolean(byId('onboarding-review-opt-in')?.checked);
      const createPayload = {
        displayName,
        handle: normalizedHandle,
        bio,
        reviewOptIn,
      };
      if (onboardingAvatarDataUrl) {
        createPayload.avatarDataUrl = onboardingAvatarDataUrl;
      }
      await runExclusiveAction('account:create', submitBtn, async (myEpoch) => {
        if (submitBtn) submitBtn.textContent = 'Creating account...';
        try {
          const res = await invokeIpc('account_create', createPayload);
          if (sessionEpoch !== myEpoch) return;
          if (!res || res.ok === false) {
            if (statusEl) { statusEl.hidden = false; statusEl.textContent = sanitizeUserError(res?.error, 'Could not create account.'); }
            return;
          }
          form.reset();
          resetPerAccountSessionState();
          syncOnboardingAvatarUi();
          nodeLifecycleStatus = { ...nodeLifecycleStatus, state: 'active', needsOnboarding: false, error: '' };
          applyLifecycleGateUi('active');
          const lc = await checkNodeLifecycle();
          if (lc.state === 'active') {
            await refreshState();
            syncFocusState();
            showToast('Welcome to Mycelium');
            await redeemPendingDeferredInviteIfReady();
          }
        } finally {
          if (submitBtn) submitBtn.textContent = 'Create Account';
        }
      });
    });
    byId('onboarding-signin-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      void submitRecoverySignIn({
        form: e.currentTarget,
        codeInput: byId('onboarding-recovery-code'),
        labelInput: byId('onboarding-device-label'),
        relayInput: byId('onboarding-custom-relay'),
        relayDetails: byId('onboarding-relay-details'),
        statusEl: byId('onboarding-signin-status'),
        submitBtn: byId('onboarding-signin-submit'),
        useAccountRecover: true,
      });
    });
    byId('sign-in-dialog')?.addEventListener('close', () => {
      const dlg = byId('sign-in-dialog');
      clearModalTokenOnClose('sign-in-dialog', Number(dlg?.dataset?.modalToken || 0) || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('settings-sign-in-btn')?.addEventListener('click', () => {
      byId('settings-dialog')?.close();
      bindModalOpenToken('sign-in-dialog', 'sign_in', '', null);
      const form = byId('settings-signin-form'), statusEl = byId('settings-signin-status'), devInput = byId('settings-signin-device-label');
      form?.reset();
      if (statusEl) statusEl.hidden = true;
      if (devInput) devInput.placeholder = defaultDeviceLabel();
      byId('sign-in-dialog')?.showModal();
    });
    const openBackupExportDialog = () => {
      byId('settings-dialog')?.close();
      bindModalOpenToken('backup-export-dialog', 'backup_export', '', null);
      const form = byId('backup-export-form');
      const statusEl = byId('backup-export-status');
      form?.reset();
      if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }
      byId('backup-export-dialog')?.showModal();
      byId('backup-export-password')?.focus();
    };
    const openBackupImportDialog = () => {
      byId('settings-dialog')?.close();
      bindModalOpenToken('backup-import-dialog', 'backup_import', '', null);
      const form = byId('backup-import-form');
      const statusEl = byId('backup-import-status');
      form?.reset();
      if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }
      byId('backup-import-dialog')?.showModal();
    };
    byId('settings-export-backup-btn')?.addEventListener('click', openBackupExportDialog);
    byId('settings-import-backup-btn')?.addEventListener('click', openBackupImportDialog);
    byId('onboarding-import-backup-btn')?.addEventListener('click', openBackupImportDialog);
    byId('backup-export-dialog')?.addEventListener('close', () => {
      const dlg = byId('backup-export-dialog');
      const closedToken = Number(dlg?.dataset?.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('backup-export-dialog', closedToken)) {
        byId('backup-export-form')?.reset();
        const statusEl = byId('backup-export-status');
        if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }
      }
      clearModalTokenOnClose('backup-export-dialog', closedToken || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('backup-import-dialog')?.addEventListener('close', () => {
      const dlg = byId('backup-import-dialog');
      const closedToken = Number(dlg?.dataset?.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('backup-import-dialog', closedToken)) {
        byId('backup-import-form')?.reset();
        const statusEl = byId('backup-import-status');
        if (statusEl) { statusEl.hidden = true; statusEl.textContent = ''; }
      }
      clearModalTokenOnClose('backup-import-dialog', closedToken || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('backup-export-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isActionInFlight('backup:export')) return;
      const form = e.currentTarget;
      const passphrase = byId('backup-export-password')?.value || '';
      const confirmPass = byId('backup-export-confirm')?.value || '';
      const statusEl = byId('backup-export-status');
      const submitBtn = byId('backup-export-submit-btn');
      if (passphrase.length < 8) {
        if (statusEl) { statusEl.hidden = false; statusEl.textContent = 'Password must be at least 8 characters.'; }
        byId('backup-export-password')?.focus();
        return;
      }
      if (passphrase !== confirmPass) {
        if (statusEl) { statusEl.hidden = false; statusEl.textContent = 'Passwords do not match.'; }
        byId('backup-export-confirm')?.focus();
        return;
      }
      if (statusEl) statusEl.hidden = true;
      const myModalToken = currentModalToken('backup-export-dialog');
      await runExclusiveAction('backup:export', submitBtn, async (myEpoch) => {
        if (submitBtn) submitBtn.textContent = 'Exporting...';
        try {
          const res = await invokeIpc('account_backup_export', { passphrase });
          if (sessionEpoch !== myEpoch) return;
          const tokenStillCurrent = !myModalToken || isModalTokenCurrent('backup-export-dialog', myModalToken);
          if (!res || res.ok === false || !res.backupBase64) {
            if (tokenStillCurrent && statusEl) {
              statusEl.hidden = false;
              statusEl.textContent = sanitizeUserError(res?.error, 'Could not export backup file.');
            }
            return;
          }
          const bytes = decodeBase64ToBytes(res.backupBase64);
          const filename = sanitizeDownloadFileName(res.filename, 'account') || 'mycelium-backup.mycbak';
          const blob = new Blob([bytes], { type: 'application/octet-stream' });
          triggerBlobDownload(blob, filename);
          if (tokenStillCurrent) {
            if (myModalToken) {
              closeDialogIfTokenMatches('backup-export-dialog', myModalToken, () => form.reset());
            } else {
              form.reset();
              byId('backup-export-dialog')?.close();
            }
          }
          showToast('Backup file exported');
        } finally {
          if (submitBtn) submitBtn.textContent = 'Export Backup';
        }
      });
    });
    byId('backup-import-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isActionInFlight('backup:import')) return;
      const form = e.currentTarget;
      const file = byId('backup-import-file')?.files?.[0];
      const passphrase = byId('backup-import-password')?.value || '';
      const statusEl = byId('backup-import-status');
      const submitBtn = byId('backup-import-submit-btn');
      if (!file) {
        if (statusEl) { statusEl.hidden = false; statusEl.textContent = 'Please choose an encrypted backup file.'; }
        return;
      }
      if (!passphrase) {
        if (statusEl) { statusEl.hidden = false; statusEl.textContent = 'Please enter your backup password.'; }
        byId('backup-import-password')?.focus();
        return;
      }
      if (statusEl) statusEl.hidden = true;
      const myModalToken = currentModalToken('backup-import-dialog');
      await runExclusiveAction('backup:import', submitBtn, async (myEpoch) => {
        if (submitBtn) submitBtn.textContent = 'Importing...';
        try {
          const buf = await file.arrayBuffer();
          if (sessionEpoch !== myEpoch) return;
          const backupBase64 = encodeBytesToBase64(new Uint8Array(buf));
          const importPayload = { passphrase, backupBase64 };
          if (nodeLifecycleStatus.needsOnboarding) {
            const customRelay = (byId('onboarding-custom-relay')?.value || '').trim();
            if (customRelay) importPayload.relayAddrs = [customRelay];
          }
          const res = await invokeIpc('account_backup_import', importPayload);
          if (sessionEpoch !== myEpoch) return;
          const tokenStillCurrent = !myModalToken || isModalTokenCurrent('backup-import-dialog', myModalToken);
          if (!res || res.ok === false) {
            if (tokenStillCurrent && statusEl) {
              statusEl.hidden = false;
              statusEl.textContent = sanitizeUserError(res?.error, 'Could not import backup. Check the file and password and try again.');
            }
            return;
          }
          if (tokenStillCurrent) {
            if (myModalToken) {
              closeDialogIfTokenMatches('backup-import-dialog', myModalToken, () => form.reset());
            } else {
              form.reset();
              byId('backup-import-dialog')?.close();
            }
          }
          resetPerAccountSessionState();
          nodeLifecycleStatus = { ...nodeLifecycleStatus, state: 'active', needsOnboarding: false, error: '' };
          applyLifecycleGateUi('active');
          const lc = await checkNodeLifecycle();
          if (lc.state === 'active') {
            await refreshState();
            syncFocusState();
            showToast('Account backup imported');
            await redeemPendingDeferredInviteIfReady();
          }
        } catch {
          if (sessionEpoch === myEpoch && (!myModalToken || isModalTokenCurrent('backup-import-dialog', myModalToken)) && statusEl) {
            statusEl.hidden = false;
            statusEl.textContent = 'Could not read that backup file.';
          }
        } finally {
          if (submitBtn) submitBtn.textContent = 'Import Backup';
        }
      });
    });
    byId('settings-signin-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      const myModalToken = currentModalToken('sign-in-dialog');
      void submitRecoverySignIn({
        form: e.currentTarget,
        codeInput: byId('settings-signin-recovery-code'),
        labelInput: byId('settings-signin-device-label'),
        statusEl: byId('settings-signin-status'),
        submitBtn: byId('settings-signin-submit'),
        modalDialogId: 'sign-in-dialog',
        modalToken: myModalToken,
        onSuccess: () => {
          if (myModalToken) closeDialogIfTokenMatches('sign-in-dialog', myModalToken);
          else byId('sign-in-dialog')?.close();
        },
      });
    });
    byId('open-settings-btn')?.addEventListener('click', syncSettingsUi);
    byId('backup-info-btn')?.addEventListener('click', () => { const t = byId('backup-info-tooltip'); if (t) t.hidden = !t.hidden; });
    document.querySelectorAll('.appearance-seg-btn').forEach((b) => b.addEventListener('click', () => setAppearanceMode(b.dataset.appearance || 'system')));
    byId('settings-notifications-enable-btn')?.addEventListener('click', () => {
      if (typeof Notification !== 'function' || Notification.permission !== 'default') {
        syncNotificationsPermissionUi();
        return;
      }
      void Notification.requestPermission().then(() => syncNotificationsPermissionUi()).catch(() => syncNotificationsPermissionUi());
    });
    const sendPrivacyUpdate = async () => {
      const readReceiptsEnabled = Boolean(byId('settings-read-receipts-toggle')?.checked ?? true);
      const prev = { ...appState.privacySettings };
      appState.privacySettings = { readReceiptsEnabled };
      const res = await invokeIpc('privacy_settings_update', { deliveryReceiptsEnabled: true, readReceiptsEnabled });
      if (res?.ok === false) {
        appState.privacySettings = prev;
        syncPrivacyToggles();
        syncEmojiPreferencesUi();
        showToast(sanitizeUserError(res.error, 'Could not update privacy settings.'));
        return;
      }
      if (res?.privacySettings && typeof res.privacySettings === 'object') {
        appState.privacySettings = {
          readReceiptsEnabled: res.privacySettings.readReceiptsEnabled !== false,
        };
        syncPrivacyToggles();
        syncEmojiPreferencesUi();
      }
    };
    byId('settings-read-receipts-toggle')?.addEventListener('change', () => void sendPrivacyUpdate());
    const sendLocalBoardPrefsUpdate = async (patch) => {
      const prevOptIn = Boolean(appState.localBoardOptedIn);
      const prevPseudo = appState.localDefaultPseudonymous !== false;
      if (typeof patch.localBoardOptedIn === 'boolean') appState.localBoardOptedIn = patch.localBoardOptedIn;
      if (typeof patch.localDefaultPseudonymous === 'boolean') appState.localDefaultPseudonymous = patch.localDefaultPseudonymous;
      syncLocalBoardSettingsUi();
      syncFeedTabsAndComposer();
      syncEventsScopeTabs();
      syncCreateEventScopeControls();
      const res = await invokeIpc('local_board_prefs_update', patch);
      if (res?.ok === false) {
        appState.localBoardOptedIn = prevOptIn;
        appState.localDefaultPseudonymous = prevPseudo;
        syncLocalBoardSettingsUi();
        syncFeedTabsAndComposer();
        syncEventsScopeTabs();
        syncCreateEventScopeControls();
        showToast(sanitizeUserError(res.error, 'Could not update Local settings.'));
        return;
      }
      if (typeof res?.localBoardOptedIn === 'boolean') appState.localBoardOptedIn = res.localBoardOptedIn;
      if (typeof res?.localDefaultPseudonymous === 'boolean') appState.localDefaultPseudonymous = res.localDefaultPseudonymous;
      await refreshState();
    };
    byId('settings-local-board-toggle')?.addEventListener('change', (e) => {
      void sendLocalBoardPrefsUpdate({ localBoardOptedIn: Boolean(e.currentTarget.checked) });
    });
    byId('settings-local-pseudo-toggle')?.addEventListener('change', (e) => {
      void sendLocalBoardPrefsUpdate({ localDefaultPseudonymous: Boolean(e.currentTarget.checked) });
    });
    const sendEmojiPreferencesUpdate = async (patch) => {
      const prev = structuredClone(appState.emojiPreferences);
      const res = await invokeIpc('emoji_preferences_update', patch);
      if (res?.ok === false) {
        appState.emojiPreferences = prev;
        syncEmojiPreferencesUi();
        showToast(sanitizeUserError(res.error, 'Could not update emoji preferences.'));
        return;
      }
      if (res?.emojiPreferences && typeof res.emojiPreferences === 'object') {
        appState.emojiPreferences = res.emojiPreferences;
        emojiCatalogCache = res.catalog || null;
        emojiCatalogCacheSlot = Number(res.emojiPreferences.variantSlot ?? -1);
        syncEmojiPreferencesUi();
        renderChat();
      }
    };
    byId('settings-emoji-sex-select')?.addEventListener('change', (e) => {
      void sendEmojiPreferencesUpdate({ sex: e.target.value });
    });
    document.querySelectorAll('.settings-emoji-tone-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.dataset.skinToneIndex ?? 0);
        const hand = btn.dataset.skinToneHand || '🖐️';
        void sendEmojiPreferencesUpdate({ skinToneIndex: idx, skinToneHand: hand });
      });
    });
    let emojiSearchTimer = null;
    byId('emoji-picker-dialog')?.addEventListener('close', () => {
      clearTimeout(emojiSearchTimer);
      const dlg = byId('emoji-picker-dialog');
      const closedToken = Number(dlg?.dataset?.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('emoji-picker-dialog', closedToken)) {
        activeEmojiPickerMessageId = null;
      }
      clearModalTokenOnClose('emoji-picker-dialog', closedToken || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('emoji-picker-search')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        if (isImeComposingKeyEvent(e)) return;
      }
    });
    byId('emoji-picker-search')?.addEventListener('input', (e) => {
      const q = String(e.target.value || '').trim();
      const myEpoch = sessionEpoch;
      const myModalToken = currentModalToken('emoji-picker-dialog');
      clearTimeout(emojiSearchTimer);
      emojiSearchTimer = setTimeout(async () => {
        if (sessionEpoch !== myEpoch || (myModalToken && !isModalTokenCurrent('emoji-picker-dialog', myModalToken))) return;
        if (!q && emojiCatalogCache && emojiCatalogCacheSlot === Number(appState.emojiPreferences?.variantSlot ?? 0)) {
          renderEmojiCatalogDialog(emojiCatalogCache);
          return;
        }
        const res = await invokeIpc('emoji_catalog', q ? { query: q } : {});
        if (sessionEpoch !== myEpoch || (myModalToken && !isModalTokenCurrent('emoji-picker-dialog', myModalToken))) return;
        if (res && res.ok !== false) {
          if (!q) {
            emojiCatalogCache = res;
            emojiCatalogCacheSlot = Number(res.preferences?.variantSlot ?? 0);
          }
          renderEmojiCatalogDialog(res);
        }
      }, 60);
    });
    byId('recovery-code-dialog')?.addEventListener('close', () => {
      const dlg = byId('recovery-code-dialog');
      clearModalTokenOnClose('recovery-code-dialog', Number(dlg?.dataset?.modalToken || 0) || null);
      if (dlg) delete dlg.dataset.modalToken;
    });
    byId('settings-recovery-code-btn')?.addEventListener('click', async () => {
      byId('settings-dialog')?.close();
      const myEpoch = sessionEpoch;
      const modalEntry = bindModalOpenToken('recovery-code-dialog', 'recovery_code', '', null);
      const box = byId('recovery-code-display');
      if (box) box.textContent = 'Loading...';
      byId('recovery-code-dialog')?.showModal();
      let res = await invokeIpc('profile_recovery_code_get', {});
      if (sessionEpoch !== myEpoch || !isModalTokenCurrent('recovery-code-dialog', modalEntry.token)) return;
      let code = res?.recoveryCode || res?.code || '';
      if (!code) {
        res = await invokeIpc('profile_backup_publish', { rotateCode: false });
        if (sessionEpoch !== myEpoch || !isModalTokenCurrent('recovery-code-dialog', modalEntry.token)) return;
        code = res?.recoveryCode || res?.code || '';
      }
      if (box && isModalTokenCurrent('recovery-code-dialog', modalEntry.token)) {
        box.textContent = code || 'Unavailable right now';
      }
    });
    byId('copy-recovery-code-btn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      const code = byId('recovery-code-display')?.textContent || '';
      if (!code || code === 'Loading...' || code === 'Unavailable right now') return;
      const ok = await copyTextWithFallback(code);
      reportCopyFeedback(btn, ok, { copiedText: 'Copied', restoreText: 'Copy Recovery Key' });
      if (ok) showToast('Recovery key copied');
    });
    byId('settings-invite-friend-btn')?.addEventListener('click', (e) => {
      void mintAndSharePairInvite(e.currentTarget);
    });
    byId('settings-send-installer-btn')?.addEventListener('click', async (e) => {
      const installerUrl = String(appState.appInstallerUrl || '').trim();
      if (!installerUrl) {
        void mintAndSharePairInvite(e.currentTarget);
        return;
      }
      if (typeof navigator.share === 'function') {
        try {
          await navigator.share({ title: 'Mycelium', url: installerUrl });
          return;
        } catch (err) {
          if (err && err.name === 'AbortError') return;
        }
      }
      const ok = await copyTextWithFallback(installerUrl);
      reportCopyFeedback(e.currentTarget, ok);
      showToast(ok ? 'App link copied' : installerUrl);
    });
    byId('settings-home-relay-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const val = (byId('settings-home-relay-input')?.value || '').trim();
      const res = await invokeIpc('mesh_update_endpoints', { relayAddrs: val ? [val] : [] });
      if (res?.ok === false) { showToast(sanitizeUserError(res.error, 'Invalid relay address')); return; }
      appState.localProfile.relayAddrs = val ? [val] : []; syncSettingsUi(); showToast(val ? 'Home relay saved' : 'Home relay cleared');
    });
    byId('settings-home-relay-clear')?.addEventListener('click', async () => {
      await invokeIpc('mesh_update_endpoints', { relayAddrs: [] });
      appState.localProfile.relayAddrs = []; syncSettingsUi(); showToast('Home relay cleared');
    });

    // Dialogs & Settings Listeners: Block, Community Notes, 4-Track Report, Blind Review
    const blockDialog = byId('block-account-dialog');
    const blockStatusEl = byId('block-account-status');
    const blockConfirmBtn = byId('block-account-confirm-btn');
    blockDialog?.addEventListener('close', () => {
      blockDialog.returnValue = '';
      const closedToken = Number(blockDialog.dataset.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('block-account-dialog', closedToken)) {
        activeBlockTarget = null;
        if (blockStatusEl) { blockStatusEl.hidden = true; blockStatusEl.textContent = ''; }
        if (blockConfirmBtn) blockConfirmBtn.disabled = false;
      }
      clearModalTokenOnClose('block-account-dialog', closedToken || null);
      delete blockDialog.dataset.modalToken;
    });
    blockConfirmBtn?.addEventListener('click', async () => {
      const myModalToken = currentModalToken('block-account-dialog');
      const target = modalOwnershipByDialogId.get('block-account-dialog')?.target || activeBlockTarget;
      if (!target) return;
      const actionKey = `account-block:${target.rootId || normalizeHandleForLookup(target.handle || '') || target.peerId || ''}`;
      if (isActionInFlight(actionKey)) return;
      if (blockStatusEl) { blockStatusEl.hidden = true; blockStatusEl.textContent = ''; }
      await runExclusiveAction(actionKey, blockConfirmBtn, async (myEpoch) => {
        const res = await invokeIpc('account_block', {
          rootId: target.rootId || '',
          handle: target.handle || '',
        });
        if (sessionEpoch !== myEpoch) return;
        const tokenStillCurrent = !myModalToken || isModalTokenCurrent('block-account-dialog', myModalToken);
        if (res?.ok === false) {
          if (!tokenStillCurrent) return;
          const remFromRes = formatRemainingCooldown(res.reblockAvailableAtMs || target.reblockAvailableAtMs);
          const calmMsg = remFromRes
            ? `You recently unblocked this account. You can block them again in ${remFromRes}.`
            : sanitizeUserError(res.error, 'Please wait 48 hours after unblocking before blocking this account again.');
          if (blockStatusEl) {
            blockStatusEl.textContent = calmMsg;
            blockStatusEl.hidden = false;
          }
          if (announcerEl) announcerEl.textContent = calmMsg;
          return;
        }
        const blockedIds = new Set([target.rootId, target.peerId].filter(Boolean));
        if (myModalToken) closeDialogIfTokenMatches('block-account-dialog', myModalToken);
        else blockDialog?.close();
        if (blockedIds.size > 0) {
          if (blockedIds.has(appState.activeRoomPeerId)) appState.activeRoomPeerId = 'local';
          popNavRoutesMatching((r) => {
            if (r?.type === 'profile') {
              const ap = r.authorProfile;
              return blockedIds.has(r.peerId) || (ap?.peerId && blockedIds.has(ap.peerId)) || (ap?.rootId && blockedIds.has(ap.rootId));
            }
            if (r?.type === 'chatThread') {
              const conv = findConversationById(r.channelId);
              return Boolean(conv && conv.kind === 'dm' && ((conv.partnerRootId && blockedIds.has(conv.partnerRootId)) || (conv.partnerPeerId && blockedIds.has(conv.partnerPeerId))));
            }
            return false;
          });
        }
        await refreshState();
        if (sessionEpoch !== myEpoch) return;
        const label = target.displayName || (target.handle ? formatHandle(target.handle) : 'account');
        showToast(`Blocked ${label}`);
      });
    });

    const contextNoteDialog = byId('context-note-dialog');
    const contextNoteForm = byId('context-note-form');
    const contextNoteBody = byId('context-note-body');
    const contextNoteUrl = byId('context-note-source-url');
    const contextNoteStatus = byId('context-note-status');
    const contextNoteSubmit = byId('context-note-submit-btn');
    contextNoteBody?.addEventListener('input', () => {
      if (contextNoteStatus) contextNoteStatus.hidden = true;
      contextNoteBody.removeAttribute('aria-invalid');
    });
    contextNoteUrl?.addEventListener('input', () => {
      if (contextNoteStatus) contextNoteStatus.hidden = true;
      contextNoteUrl.removeAttribute('aria-invalid');
    });
    contextNoteDialog?.addEventListener('close', () => {
      contextNoteDialog.returnValue = '';
      const closedToken = Number(contextNoteDialog.dataset.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('context-note-dialog', closedToken)) {
        activeContextNoteTargetPost = null;
        if (contextNoteStatus) { contextNoteStatus.hidden = true; contextNoteStatus.textContent = ''; }
        contextNoteBody?.removeAttribute('aria-invalid');
        contextNoteUrl?.removeAttribute('aria-invalid');
        contextNoteForm?.reset();
      }
      clearModalTokenOnClose('context-note-dialog', closedToken || null);
      delete contextNoteDialog.dataset.modalToken;
    });
    contextNoteForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const myModalToken = currentModalToken('context-note-dialog');
      const post = modalOwnershipByDialogId.get('context-note-dialog')?.target || activeContextNoteTargetPost;
      if (!post?.id) return;
      const postId = (post.isPureRepost && post.repostOfId) ? post.repostOfId : post.id;
      const actionKey = `context-note:add:${postId}`;
      if (isActionInFlight(actionKey)) return;
      const body = (contextNoteBody?.value || '').trim();
      const rawUrl = (contextNoteUrl?.value || '').trim();
      if (!body) {
        if (contextNoteStatus) {
          contextNoteStatus.textContent = 'Please write a context note before submitting.';
          contextNoteStatus.hidden = false;
        }
        contextNoteBody?.setAttribute('aria-invalid', 'true');
        contextNoteBody?.focus();
        return;
      }
      let sourceUrl = '';
      if (rawUrl) {
        const cleanHttps = sanitizeHttpsUrl(rawUrl);
        if (!cleanHttps) {
          if (contextNoteStatus) {
            contextNoteStatus.textContent = 'Source link must be a valid https:// address.';
            contextNoteStatus.hidden = false;
          }
          contextNoteUrl?.setAttribute('aria-invalid', 'true');
          contextNoteUrl?.focus();
          return;
        }
        sourceUrl = cleanHttps;
      }
      if (contextNoteStatus) contextNoteStatus.hidden = true;
      await runExclusiveAction(actionKey, contextNoteSubmit, async (myEpoch) => {
        const res = await invokeIpc('context_note_add', { postId, body, sourceUrl });
        if (sessionEpoch !== myEpoch) return;
        const tokenStillCurrent = !myModalToken || isModalTokenCurrent('context-note-dialog', myModalToken);
        if (res?.ok === false) {
          if (tokenStillCurrent && contextNoteStatus) {
            contextNoteStatus.textContent = sanitizeUserError(res.error, 'Could not add context note.');
            contextNoteStatus.hidden = false;
          }
          return;
        }
        if (tokenStillCurrent) {
          if (myModalToken) {
            closeDialogIfTokenMatches('context-note-dialog', myModalToken, () => contextNoteForm.reset());
          } else {
            contextNoteForm.reset();
            contextNoteDialog?.close();
          }
        }
        await refreshState();
        if (sessionEpoch === myEpoch) showToast('Context note added');
      });
    });

    const reportDialog = byId('report-dialog');
    const reportForm = byId('report-form');
    const reportMainView = byId('report-main-view');
    const reportCrisisPanel = byId('report-crisis-panel');
    const reportStatusEl = byId('report-status');
    const reportSubmitBtn = byId('report-submit-btn');
    byId('report-add-context-note-btn')?.addEventListener('click', () => {
      const targetPost = activeReportTarget?.post || (activeReportTarget?.targetKind === 'post' && activeReportTarget?.entityId
        ? ((appState.posts || []).find((p) => p.id === activeReportTarget.entityId) || { id: activeReportTarget.entityId })
        : null);
      if (targetPost?.id) {
        reportDialog?.close();
        openContextNoteDialog(targetPost);
      } else if (reportStatusEl) {
        reportStatusEl.textContent = 'Open a post menu to add a reader context note directly to a post.';
        reportStatusEl.hidden = false;
      }
    });
    reportForm?.addEventListener('change', (e) => {
      if (reportStatusEl) reportStatusEl.hidden = true;
      if (e.target?.name === 'category' && reportSubmitBtn) {
        reportSubmitBtn.textContent = e.target.value === 'self_harm' ? 'Share Support Concern' : 'Submit Report';
      }
    });
    reportDialog?.addEventListener('close', () => {
      reportDialog.returnValue = '';
      const closedToken = Number(reportDialog.dataset.modalToken || 0);
      if (!closedToken || isModalTokenCurrent('report-dialog', closedToken)) {
        activeReportTarget = null;
        reportForm?.reset();
        if (reportMainView) reportMainView.hidden = false;
        if (reportCrisisPanel) reportCrisisPanel.hidden = true;
        if (reportStatusEl) { reportStatusEl.hidden = true; reportStatusEl.textContent = ''; }
        if (reportSubmitBtn) { reportSubmitBtn.disabled = false; reportSubmitBtn.textContent = 'Submit Report'; }
      }
      clearModalTokenOnClose('report-dialog', closedToken || null);
      delete reportDialog.dataset.modalToken;
    });
    reportForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const myModalToken = currentModalToken('report-dialog');
      const target = modalOwnershipByDialogId.get('report-dialog')?.target || activeReportTarget;
      if (!target) return;
      const actionKey = `report:${target.targetKind || 'account'}:${target.entityId || target.actorRootId || ''}`;
      if (isActionInFlight(actionKey)) return;
      const category = reportForm.querySelector('input[name="category"]:checked')?.value || '';
      if (!category) {
        if (reportStatusEl) {
          reportStatusEl.textContent = 'Please select a reason before submitting.';
          reportStatusEl.hidden = false;
        }
        reportForm.querySelector('input[name="category"]')?.focus();
        return;
      }
      if (reportStatusEl) reportStatusEl.hidden = true;
      await runExclusiveAction(actionKey, reportSubmitBtn, async (myEpoch) => {
        const res = await invokeIpc('content_report_submit', {
          targetKind: target.targetKind || 'account',
          entityId: String(target.entityId || ''),
          actorRootId: String(target.actorRootId || ''),
          channelId: String(target.channelId || ''),
          category,
        });
        if (sessionEpoch !== myEpoch) return;
        const tokenStillCurrent = !myModalToken || isModalTokenCurrent('report-dialog', myModalToken);
        if (res?.ok === false) {
          if (tokenStillCurrent && reportStatusEl) {
            reportStatusEl.textContent = sanitizeUserError(res.error, 'Could not submit report.');
            reportStatusEl.hidden = false;
          }
          return;
        }
        await refreshState();
        if (sessionEpoch !== myEpoch) return;
        if (category === 'self_harm' || res?.crisisSupport === true) {
          if (tokenStillCurrent) {
            reportForm.reset();
            if (reportMainView) reportMainView.hidden = true;
            if (reportCrisisPanel) reportCrisisPanel.hidden = false;
            byId('report-crisis-done-btn')?.focus();
          }
          return;
        }
        if (tokenStillCurrent) {
          if (myModalToken) {
            closeDialogIfTokenMatches('report-dialog', myModalToken, () => reportForm.reset());
          } else {
            reportForm.reset();
            reportDialog?.close();
          }
        }
        showToast('Report submitted');
      });
    });

    byId('settings-review-opt-in-toggle')?.addEventListener('change', async (e) => {
      const enabled = Boolean(e.currentTarget.checked);
      const prev = Boolean(appState.reviewOptedIn);
      appState.reviewOptedIn = enabled;
      syncCommunityReviewSettingsUi();
      const myEpoch = sessionEpoch;
      const res = await invokeIpc('review_opt_in_set', { enabled });
      if (sessionEpoch !== myEpoch) return;
      if (res?.ok === false) {
        appState.reviewOptedIn = prev;
        syncCommunityReviewSettingsUi();
        showToast(sanitizeUserError(res.error, 'Could not update community review preference.'));
        return;
      }
      await refreshState();
      if (sessionEpoch === myEpoch) showToast(enabled ? 'Community review enabled' : 'Community review paused');
    });
    byId('settings-open-review-inbox-btn')?.addEventListener('click', () => {
      byId('settings-dialog')?.close();
      void openReviewInboxDialog();
    });
    byId('review-dialog')?.addEventListener('close', () => {
      const dlg = byId('review-dialog');
      if (dlg) {
        dlg.returnValue = '';
        clearModalTokenOnClose('review-dialog', Number(dlg.dataset.modalToken || 0) || null);
        delete dlg.dataset.modalToken;
      }
    });
  }

  function setupMobileKeyboardClearance() {
    const nonTextInputTypes = new Set([
      'checkbox', 'radio', 'file', 'range', 'button', 'submit', 'reset', 'image', 'color', 'hidden',
    ]);
    const isTextEntry = (el) => {
      if (el instanceof HTMLTextAreaElement) return !el.disabled && !el.readOnly;
      if (el instanceof HTMLInputElement) {
        if (el.disabled || el.readOnly) return false;
        return !nonTextInputTypes.has((el.type || 'text').toLowerCase());
      }
      return false;
    };
    const ensureClearance = () => {
      const activeEl = document.activeElement;
      if (!isTextEntry(activeEl)) return;
      const rect = activeEl.getBoundingClientRect();
      const vvBottom = window.visualViewport
        ? (window.visualViewport.offsetTop + window.visualViewport.height)
        : window.innerHeight;
      if (rect.bottom > vvBottom - 18 || rect.top < 0) {
        activeEl.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      }
    };
    document.addEventListener('focusin', ensureClearance);
    document.addEventListener('input', () => {
      if (document.activeElement instanceof HTMLTextAreaElement) ensureClearance();
    });
    window.visualViewport?.addEventListener('resize', ensureClearance);
  }

  async function boot() {
    void myceliumTrustedPolicy;
    applyLifecycleGateUi('loading');
    extractDeferredPairUriFromHash();
    window.addEventListener('hashchange', () => {
      if (extractDeferredPairUriFromHash()) {
        void redeemPendingDeferredInviteIfReady();
      }
    });
    setupThemeToggle();
    setupNavigationTabs();
    setupDialogFallbacks();
    setupMobileKeyboardClearance();
    wireInteractiveControls();
    const status = await checkNodeLifecycle();
    if (status.state === 'active') {
      await refreshState();
      await redeemPendingDeferredInviteIfReady();
    }
    startLiveUpdates();
    if (nodeLifecycleStatus.state === 'active') {
      syncFocusState();
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, { once: true });
  else void boot();
})();
