/* Aegis Vault — Client Interactions v3.3 (Fixed Absolute Timer) */

document.addEventListener('DOMContentLoaded', () => {
  // ---- Count-up animation for [data-count] ----
  document.querySelectorAll('[data-count]').forEach(el => {
    const target = parseInt(el.dataset.count) || 0;
    const start = performance.now();
    const duration = 1000;
    function update(now) {
      const p = Math.min((now - start) / duration, 1);
      el.textContent = Math.round(target * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(update);
    }
    requestAnimationFrame(update);
  });

  // ---- Animate progress bars on load ----
  document.querySelectorAll('.progress-fill').forEach(el => {
    const w = el.style.width;
    el.style.width = '0%';
    setTimeout(() => { el.style.width = w; }, 200);
  });

  // ---- Ctrl/⌘ + K → focus search ----
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
      e.preventDefault();
      const input = document.querySelector('.topbar-search input');
      if (input) input.focus();
    }
  });

  // ---- Mobile sidebar ----
  const sidebar = document.querySelector('.sidebar');
  if (sidebar) {
    sidebar.querySelectorAll('a.sidebar-item').forEach(link => {
      link.addEventListener('click', () => sidebar.classList.remove('open'));
    });
    document.addEventListener('click', (e) => {
      if (!sidebar.classList.contains('open')) return;
      if (sidebar.contains(e.target)) return;
      if (e.target.closest('.mobile-menu-btn')) return;
      sidebar.classList.remove('open');
    });
  }

  // ============================================================
  // SESSION TIMER — ABSOLUTE (Never resets on click/navigation/tab)
  // ============================================================
  (function initSessionManager() {
    const timerEl = document.getElementById('sessionTimer');
    const isAuthPage = !!document.querySelector('.sidebar') || !!timerEl;
    if (!isAuthPage) return;

    const STORAGE_KEY = 'aegis_session_expiry_ms';
    const CHANNEL_NAME = 'aegis_session_channel';

    let expiryMs = 0;
    let intervalId = null;
    let loggingOut = false;
    let channel = null;

    if ('BroadcastChannel' in window) {
      try { channel = new BroadcastChannel(CHANNEL_NAME); } catch (e) {}
    }

    function formatRemaining(secs) {
      if (secs <= 0) return '0s';
      const m = Math.floor(secs / 60);
      const s = secs % 60;
      return m > 0 ? `${m}m ${s}s` : `${s}s`;
    }

    function updateDisplay() {
      if (!timerEl) return;
      const rem = Math.max(0, Math.ceil((expiryMs - Date.now()) / 1000));
      timerEl.textContent = formatRemaining(rem);
    }

    function setExpiryFromRemaining(remainingSecs, broadcast) {
      expiryMs = Date.now() + Math.max(0, remainingSecs) * 1000;
      try { localStorage.setItem(STORAGE_KEY, String(expiryMs)); } catch (e) {}
      if (broadcast && channel) {
        try { channel.postMessage({ type: 'expiry', expiryMs }); } catch (e) {}
      }
      updateDisplay();
    }

    function doLogout() {
      if (loggingOut) return;
      loggingOut = true;
      clearInterval(intervalId);
      try { localStorage.removeItem(STORAGE_KEY); } catch (e) {}
      if (channel) {
        try { channel.postMessage({ type: 'logout' }); } catch (e) {}
      }
      window.location.href = '/logout';
    }

    function tick() {
      if (loggingOut) return;
      const rem = Math.ceil((expiryMs - Date.now()) / 1000);
      if (rem <= 0) {
        doLogout();
        return;
      }
      updateDisplay();
    }

    async function fetchStatus() {
      try {
        const res = await fetch('/api/session/status', {
          credentials: 'same-origin',
          headers: { 'X-Requested-With': 'XMLHttpRequest' }
        });
        if (res.status === 401) {
          doLogout();
          return;
        }
        if (!res.ok) return;
        const data = await res.json();
        if (data.ok && typeof data.remaining === 'number') {
          setExpiryFromRemaining(data.remaining, false);
          tick();
        }
      } catch (e) {}
    }

    // Server-rendered remaining (exact countdown continuing from login)
    if (timerEl) {
      const initial = parseInt(timerEl.dataset.remaining || '0', 10);
      if (!isNaN(initial) && initial > 0) {
        expiryMs = Date.now() + initial * 1000;
        updateDisplay();
      }
    }

    fetchStatus().then(() => {
      if (!expiryMs || expiryMs < Date.now()) {
        const fallback = timerEl ? parseInt(timerEl.dataset.remaining || '0', 10) : 0;
        if (fallback > 0) setExpiryFromRemaining(fallback, false);
      }
      if (!intervalId) intervalId = setInterval(tick, 1000);
    });

    // Cross-tab sync via localStorage
    window.addEventListener('storage', (e) => {
      if (e.key === STORAGE_KEY && e.newValue) {
        const val = parseInt(e.newValue, 10);
        if (!isNaN(val)) {
          expiryMs = val;
          updateDisplay();
        }
      }
    });

    // Cross-tab sync via BroadcastChannel
    if (channel) {
      channel.onmessage = (e) => {
        if (!e.data) return;
        if (e.data.type === 'expiry' && e.data.expiryMs) {
          expiryMs = e.data.expiryMs;
          updateDisplay();
        } else if (e.data.type === 'logout') {
          doLogout();
        }
      };
    }

    // When returning to this tab, sync with server (no reset)
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) fetchStatus();
    });

    // NOTE: No click/mousemove/scroll listeners that reset session.
  })();

  console.log('%c⬢ AEGIS VAULT v3.3 (Absolute Session)', 'color: #4f7cff; font-size: 18px; font-weight: bold;');
});

/* ============================================================
   CREDIT CARD TYPE DETECTION
   ============================================================ */
function detectCardType(number) {
  const num = number.replace(/\D/g, '');
  if (!num) return 'Unknown';

  if (/^(60|65|81|82|508|353|356)/.test(num)) return 'RuPay';
  if (/^4/.test(num)) return 'Visa';
  if (/^5[1-5]/.test(num)) return 'MasterCard';
  if (num.length >= 4) {
    const first4 = parseInt(num.substring(0, 4), 10);
    if (first4 >= 2221 && first4 <= 2720) return 'MasterCard';
  }
  if (/^3[47]/.test(num)) return 'American Express';
  if (/^6011/.test(num) || /^64[4-9]/.test(num)) return 'Discover';
  if (/^35/.test(num)) return 'JCB';
  if (/^3[068]/.test(num)) return 'Diners Club';
  return 'Unknown';
}

function onCardNumberInput(input) {
  const raw = input.value.replace(/\D/g, '');
  input.value = raw.match(/.{1,4}/g)?.join(' ') || '';

  const type = detectCardType(raw);
  const badge = document.getElementById('cardTypeBadge');
  const hintText = document.getElementById('cardHintText');
  const field = document.getElementById('cardTypeField');

  if (badge) {
    if (type !== 'Unknown') {
      badge.textContent = '💳 ' + type;
      badge.style.display = 'inline-flex';
      badge.className = 'pill';
      if (type === 'Visa') badge.classList.add('pill-info');
      else if (type === 'MasterCard') badge.classList.add('pill-warning');
      else if (type === 'American Express') badge.classList.add('pill-success');
      else if (type === 'RuPay') badge.classList.add('pill-success');
      else badge.classList.add('pill-info');
      if (hintText) hintText.style.display = 'none';
    } else {
      badge.style.display = 'none';
      if (hintText) hintText.style.display = 'inline';
    }
  }
  if (field) field.value = type;
}