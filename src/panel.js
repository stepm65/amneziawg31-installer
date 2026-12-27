/* Progressive enhancements. No external dependencies. Pair choices use opaque per-session IDs. */

// 1.16: the server writes monitoring times in this browser's time zone; it learns its name from a cookie.
(() => {
  let zone='';
  try { zone=Intl.DateTimeFormat().resolvedOptions().timeZone||''; } catch {}
  if(/^[A-Za-z0-9_+\-/]{1,60}$/.test(zone)&&!document.cookie.split('; ').includes('awg31_tz='+zone))
    document.cookie='awg31_tz='+zone+'; Path=/; Max-Age=31536000; SameSite=Lax';
})();
// 1.22: dates and times as the server writes them (nice_moment in panelkit.py): 23 дек 22:00, Dec 23, 10:00 PM.
const awgWhen = (date, form = 'dt') => {
  const english = document.documentElement.lang === 'en', two = (n) => String(n).padStart(2, '0');
  const months = english ? ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
    : ['янв', 'фев', 'мар', 'апр', 'мая', 'июн', 'июл', 'авг', 'сен', 'окт', 'ноя', 'дек'];
  let day = '', clock = '';
  if (form[0] === 'd') {
    const month = months[date.getMonth()], year = date.getFullYear() !== new Date().getFullYear() ? date.getFullYear() : '';
    day = english ? `${month} ${date.getDate()}${year && `, ${year}`}` : `${date.getDate()} ${month}${year && ` ${year}`}`;
    if (form !== 'd' && (english || year)) day += ',';
  }
  if (form.includes('t')) {
    const hour = date.getHours(), rest = `:${two(date.getMinutes())}${form.endsWith('s') ? `:${two(date.getSeconds())}` : ''}`;
    clock = english ? `${hour % 12 || 12}${rest} ${hour > 11 ? 'PM' : 'AM'}` : two(hour) + rest;
  }
  return [day, clock].filter(Boolean).join(' ').replaceAll(' ', '\u00a0');
};

function localStamp(date){
  const offset=-date.getTimezoneOffset();
  const rest=Math.abs(offset)%60,hours=Math.floor(Math.abs(offset)/60);
  return awgWhen(date)+' UTC'+(offset?(offset>0?'+':'−')+hours+(rest?':'+String(rest).padStart(2,'0'):''):'');
}

// Server-rendered forms work without JS. Only the server can commit or revert a trial.
// Client-local navigation. Normal links keep history, reload and opening in another tab native.
(() => {
  const panel = document.querySelector('.cp[data-active]');
  if (!panel) return;
  const rail = panel.querySelector('.cp-main');
  const legacy = {'#client-network':'network','#link-settings':'settings','#routing':'network',
    '#device-guard':'profile','#client-traffic':'traffic','#quality':'quality','#mtu':'mtu'};
  // 1.26: an old address may point at what is a row of a section now.
  const rows = key => { for (const row of panel.querySelectorAll('.set-row[data-row]')) if (row.dataset.row.split(' ').includes(key)) row.open = true; };
  const linkFor = tab => Array.from(panel.querySelectorAll('.cp-tabs a'))
    .find(a => a.dataset.cpLink === tab);
  const localLink = tab => {
    const link = linkFor(tab);
    return link && link.pathname === location.pathname ? link : null;
  };
  function render() {
    const url = new URL(location.href);
    const requested = url.searchParams.get('tab') || url.searchParams.get('view');
    const former = {advanced:'config', routing:'network', limits:'profile', devices:'profile'};
    let tab = panel.dataset.active;
    if (requested && localLink(former[requested] || requested)) tab = former[requested] || requested;
    const old = legacy[location.hash];
    if (old && localLink(old) && (!requested || location.hash === '#device-guard' || location.hash === '#routing')) {
      tab = old;
      rows(location.hash === '#device-guard' ? 'devices' : location.hash.slice(1));
      const canonical = new URL(localLink(tab).href);
      canonical.searchParams.forEach((v,k) => url.searchParams.set(k,v));
    }
    if (old) {
      url.hash = '';
      history.replaceState(null,'',url);
      window.scrollTo(0,0);
    }
    panel.querySelectorAll('[data-cp]').forEach(node => {
      node.hidden = !node.dataset.cp.split(' ').includes(tab);
    });
    panel.querySelectorAll('.cp-tabs a[data-cp-link]').forEach(a => {
      if ((a.dataset.cpKeys || a.dataset.cpLink).split(' ').includes(tab)) a.setAttribute('aria-current','page');
      else a.removeAttribute('aria-current');
    });
    for (const bar of panel.querySelectorAll('.cp-tabs:not([hidden])')) {
      const on = bar.querySelector('[aria-current]');
      if (on && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = on.offsetLeft - bar.offsetLeft - (bar.clientWidth - on.offsetWidth) / 2;
    }
    panel.dataset.current = tab;
  }
  render();
  window.addEventListener('hashchange',render);
  {
    const query = new URL(location.href).searchParams, tab = query.get('tab');
    for (const key of [...(query.get('open') || '').split(' '), ...(['advanced','routing','limits','devices'].includes(tab) && !panel.querySelector('.cp-notice.link-ok') ? [tab] : [])]) if (key) rows(key);
  }
  // Refresh the seven server checks, then run only the standard, read-only client probes.
  // Never pick up the advanced MTU form or a previously selected LAN address.
  const suite = panel.querySelector('#cp-suite');
  function issues() {
    const link = rail.querySelector('[data-cp-link="summary"]');
    const count = Number(panel.querySelector('#cp-summary')?.dataset.warnings);
    if (!link || !Number.isFinite(count)) return;
    link.querySelector('.cp-badge')?.remove();
    if (count) {
      const badge = document.createElement('span');
      badge.className = 'cp-badge';
      badge.textContent = count;
      badge.title = panel.dataset.badge;
      link.append(badge);
    }
  }
  issues();
  if (suite) {
    const labels = suite.dataset;
    const run = suite.querySelector('button');
    const box = suite.querySelector('.cp-suite-progress');
    const bar = box.querySelector('progress');
    const steps = ['quality','mtu','udp'];
    const row = key => panel.querySelector('[data-check="'+key+'"]');
    let running = false, stop = false;
    suite.addEventListener('submit',async event => {
      event.preventDefault();
      if (running) {
        stop = true;
        run.disabled = true;
        run.textContent = labels.wait;
        return;
      }
      running = true;
      stop = false;
      box.hidden = false;
      run.textContent = labels.stop;
      const title = box.querySelector('b');
      const counter = box.querySelector('small');
      const started = Date.now();
      const elapsed = () => {
        const sec = Math.floor((Date.now()-started)/1000);
        counter.textContent = labels.count.replace('{n}',bar.value).replace('{total}',bar.max) +
          ' · '+Math.floor(sec/60)+':'+String(sec%60).padStart(2,'0');
      };
      bar.max = panel.querySelectorAll('[data-check]').length;
      bar.value = 0;
      title.textContent = labels.run;
      elapsed();
      const timer = setInterval(elapsed,1000);
      const failure = () => { throw new Error(labels.error); };
      async function refresh() {
        const response = await fetch(suite.action,{cache:'no-store'});
        if (!response.ok) failure();
        const doc = new DOMParser().parseFromString(await response.text(),'text/html');
        if (!doc.querySelector('#cp-suite')) failure();
        for (const curr of panel.querySelectorAll('[data-check],#cp-summary,#cp-attention,#cp-advice,#cp-diagnostics .nm-sub[data-cp]')) {
          const fresh = curr.dataset.check ? doc.querySelector('[data-check="'+curr.dataset.check+'"]') :
            doc.querySelector(curr.id ? '#'+curr.id : '#cp-diagnostics .nm-sub[data-cp]');
          if (!fresh) failure();
          curr.replaceWith(fresh);
        }
        issues();
      }
      try {
        await refresh();
        bar.value = bar.max-steps.length;
        for (const key of steps) row(key).querySelector('small').textContent = labels.queue;
        for (const key of steps) {
          if (stop) break;
          title.textContent = labels.run+' · '+row(key).querySelector('h3').textContent;
          row(key).querySelector('small').textContent = labels.run;
          const body = new URLSearchParams(new FormData(suite));
          if (key==='udp') {
            body.set('phase','start');
            body.set('token',Array.from(crypto.getRandomValues(new Uint8Array(16)),
              n => n.toString(16).padStart(2,'0')).join(''));
          }
          const response = await fetch(suite.action+'/'+key,{method:'POST',body,cache:'no-store',
            headers:{'Accept':'application/json'}});
          if (!response.ok) failure();
          const result = await response.json();
          if (!result.status || (key==='udp' && result.status!=='done')) {
            throw new Error(result.status==='busy' ? labels.busy : labels.error);
          }
          bar.value++;
          await refresh();
          for (const next of steps.slice(steps.indexOf(key)+1)) row(next).querySelector('small').textContent = labels.queue;
        }
        if (stop) await refresh();
        title.textContent = stop ? labels.stopped : labels.done;
      } catch (error) {
        title.textContent = error.message===labels.busy ? labels.busy : labels.error;
        try { await refresh(); } catch { /* Leave the retry button available. */ }
      } finally {
        clearInterval(timer);
        elapsed();
        running = run.disabled = false;
        run.textContent = labels.go;
      }
    });
  }
  const fields = [...panel.querySelectorAll('#net-form,.client-policy form,[data-route-form],#link-settings form')];
  const snapshot = form => new URLSearchParams(new FormData(form)).toString();
  const saved = new Map();
  // The routing and calendar controls normalize the initial fields on startup.
  function remember() {for (const form of fields) saved.set(form,snapshot(form));}
  remember();
  document.addEventListener('DOMContentLoaded',remember,{once:true});
  let leaving = false;
  function dirty() {return fields.some(form => (form.id==='net-form' || !form.closest('[hidden]')) && snapshot(form) !== saved.get(form));}
  window.addEventListener('beforeunload',event => {
    if (!leaving && dirty()) {event.preventDefault(); event.returnValue = true;}
  });
  window.addEventListener('pageshow',() => {leaving = false;});
  const host = panel.querySelector('#cp-monitor-host');
  if (host) {
    const error = panel.querySelector('#cp-host-error');
    const ipv4 = value => {
      const bytes = value.split('.');
      return bytes.length===4 && bytes.every(b => /^(0|[1-9]\d{0,2})$/.test(b) && +b<=255)
        ? bytes.reduce((n,b) => n*256+Number(b),0) : null;
    };
    function validate() {
      const raw = host.value.trim(), value = ipv4(raw);
      const inside = host.dataset.lans.split(/[,\s]+/).some(net => {
        const [addr,mask='32'] = net.split('/');
        const start = ipv4(addr), end = start+2**(32-Number(mask))-1;
        return start!==null && value!==null && +mask>=8 && +mask<=32 && value>=start && value<=end &&
          (+mask>=31 || (value!==start && value!==end));
      });
      const invalid = !!raw && !inside;
      host.setCustomValidity(invalid ? host.dataset.outside : '');
      host.setAttribute('aria-invalid', String(invalid));
      error.hidden = !invalid;
      error.textContent = invalid ? host.dataset.outside+' '+host.dataset.lans : '';
    }
    host.addEventListener('input',validate);
    host.addEventListener('change',validate);
  }
  for (const form of fields) {
    const note = document.createElement('div');
    note.className = 'cp-notice cp-dirty';
    note.hidden = true;
    note.setAttribute('role','status');
    const label = document.createElement('b'), delta = document.createElement('small');
    label.textContent = panel.dataset.dirty;
    note.append(label,delta);
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.className = 'btn btn-secondary btn-small';
    cancel.textContent = panel.dataset.cancel;
    if (form.id!=='net-form') note.append(cancel);
    const error = document.createElement('div');
    error.className = 'cp-notice cp-error';
    error.setAttribute('role','alert');
    error.hidden = true;
    form.prepend(note,error);
    cancel.addEventListener('click',() => {
      leaving = true;
      location.replace(location.href.split('#')[0]);
    });
    function update() {
      const changed = snapshot(form)!==saved.get(form);
      note.hidden = !changed;
      if (!changed) error.hidden = true;
      const diffs = [];
      for (const field of form.querySelectorAll('input:not([type=hidden]),textarea,select')) {
        const choice = field.type==='radio' || field.type==='checkbox';
        const prev = field.tagName==='SELECT' ? [...field.options].find(o=>o.defaultSelected) || field.options[0] : null;
        const edited = choice ? field.checked!==field.defaultChecked :
          field.value!==(prev ? prev.value : field.defaultValue);
        field.classList.toggle('cp-edited',changed && edited);
        // Only non-secret, short monitoring values belong in the change summary.
        if (changed && edited && !choice && form.closest('#link-settings')) {
          const text = field.closest('label')?.querySelector('span')?.textContent;
          const before = prev ? prev.text : field.defaultValue;
          const after = prev ? field.selectedOptions[0].text : field.value;
          diffs.push(text+' · '+(before || '—')+' → '+(after || '—'));
        }
      }
      delta.textContent = diffs.join('  ·  ');
      form.closest('.cp')?.classList.toggle('cp-editing',dirty());
    }
    form.addEventListener('change',() => queueMicrotask(update));
    form.addEventListener('input',() => queueMicrotask(update));
    form.addEventListener('reset',()=>setTimeout(update,0));
    form.addEventListener('invalid',() => {
      error.textContent = panel.dataset.saveError;
      error.hidden = false;
    },true);
    if (form.closest('#link-settings')) form.addEventListener('submit',async event => {
      event.preventDefault();
      const submit = form.querySelector('[type=submit]');
      if (submit.disabled) return;
      const body = new URLSearchParams(new FormData(form));
      submit.disabled = true;
      error.hidden = true;
      try {
        const response = await fetch(form.getAttribute('action'),{method:'POST',body,headers:{'Accept':'application/json'},cache:'no-store'});
        const data = await response.json();
        if (!response.ok || !data.url) {
          error.textContent = data.error || panel.dataset.saveError;
          error.hidden = false;
          submit.disabled = false;
          return;
        }
        leaving = true;
        location.assign(data.url);
      } catch {
        leaving = false;
        error.textContent = panel.dataset.saveError;
        error.hidden = false;
        submit.disabled = false;
      }
    });
  }
  for (const form of fields) {
    form.addEventListener('submit', event => {
      if (!event.defaultPrevented && form.id !== 'net-form') {
        leaving = true;
        setTimeout(() => {leaving = false;}, 0);
      }
    });
  }
  panel.addEventListener('cp-saved',() => {leaving = true;});
  function navigate(destination) {
    if (!dirty()) return location.assign(destination);
    const warning = document.querySelector('.awg-confirm-dialog').cloneNode(true);
    warning.querySelector('p').textContent = panel.dataset.unsaved;
    warning.querySelector('[data-cancel]').onclick = () => warning.close();
    warning.querySelector('[data-accept]').onclick = () => {
      warning.close();
      leaving = true;
      location.assign(destination);
    };
    warning.addEventListener('close', () => warning.remove(), {once:true});
    document.body.append(warning);
    warning.showModal();
  }
  panel.addEventListener('click',event => {
    const link = event.target.closest('a[href]');
    if (!link || link.hasAttribute('download') || event.ctrlKey || event.metaKey || event.shiftKey ||
        link.target || link.search.includes('report=true')) return;
    if (dirty()) {
      event.preventDefault();
      navigate(link.href);
    }
  });
})();

(() => {
  const total = document.querySelector('[data-fw-count]');
  if (total) {
    const form = total.closest('form');
    const boxes = Array.from(form.querySelectorAll('input[data-rules]'));
    const nets = Array.from(form.querySelectorAll('[data-fw-add]'));
    for (const net of nets) net.dataset.original = net.textContent;
    function update() {
      const count = boxes.reduce((n, box) => n + (box.checked ? Number(box.dataset.rules) : 0), 0);
      total.textContent = count ? total.dataset.fwCount + ' · ' + count : total.dataset.empty;
      form.querySelector('button').disabled = !count;
      for (const net of nets) net.textContent = form.elements.panel.checked ? net.dataset.fwAdd : net.dataset.original;
    }
    form.addEventListener('change', update);
    window.addEventListener('pageshow', update);
    update();
  }
  const clock = document.querySelector('[data-fw-clock]');
  if (!clock) return;
  const end = Date.now() + Number(clock.dataset.fwClock) * 1000;
  function tick() {
    const left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
    clock.textContent = [Math.floor(left / 60), left % 60].map(n => String(n).padStart(2, '0')).join(':');
    clock.closest('.dial').style.setProperty('--progress', (left / 1.8) + '%');
    if (left) setTimeout(tick, 500);
    else {
      document.querySelector('#fw-flow button[formaction]').disabled = true;
      if (Number(clock.dataset.fwClock)) setTimeout(() => location.reload(), 2200);
    }
  }
  tick();
})();

// Traffic charts: speeds in bits per second (as the speed limits), a "nice" top of the scale.
const awgChart = {
  units(frame) {
    const d = frame?.dataset || {};
    return [d.unitB || 'bit/s', d.unitK || 'kbit/s', d.unitM || 'Mbit/s', d.unitG || 'Gbit/s'];
  },
  rate(bytesPerSecond, frame) {
    if (!Number.isFinite(bytesPerSecond) || bytesPerSecond < 0) return '—';
    let value = bytesPerSecond * 8, index = 0;
    const units = awgChart.units(frame);
    while (value >= 1000 && index < units.length - 1) { value /= 1000; index++; }
    const digits = value >= 100 || index === 0 ? 0 : value >= 10 ? 1 : 2;
    const locale = document.documentElement.lang === 'en' ? 'en-GB' : 'ru-RU';
    return `${value.toLocaleString(locale, {maximumFractionDigits: digits})} ${units[index]}`;
  },
  // The top of the scale in bytes/s: 1, 2, 2.5 or 5 times a power of ten, in bits.
  niceMax(bytesPerSecond) {
    const bits = Math.max(8000, bytesPerSecond * 8 * 1.1);
    const power = Math.pow(10, Math.floor(Math.log10(bits)));
    const step = [1, 2, 2.5, 5, 10].find(x => x * power >= bits);
    return step * power / 8;
  },
  ticks(frame, max) {
    for (const [key, value] of [['max', max], ['mid', max / 2]]) {
      const tick = frame?.querySelector(`[data-tick="${key}"]`);
      if (tick) tick.textContent = awgChart.rate(value, frame);
    }
  },
  // y in a 190 high view box: the top of the scale at 30, zero at 181 (md3.css puts the axis labels there).
  path(values, max, width = 620) {
    return values.map((value, i) => {
      const x = values.length < 2 ? 0 : (i / (values.length - 1)) * width;
      const y = 181 - Math.min(value / max, 1) * 151;
      return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(' ');
  },
};

(() => {
  'use strict';
  const byId = (id) => document.getElementById(id);
  let redirectedForLogin = false;
  const nativeFetch = window.fetch.bind(window);
  // 1.22: a request that the page makes by itself is marked, and the server does not take it for somebody working.
  const reloaded = document.cookie.includes('awg31_auto=1');
  document.cookie = 'awg31_auto=; Path=/; Max-Age=0; SameSite=Strict';
  let touched = reloaded ? 0 : Date.now(), counted = Date.now(), leaving = '';
  const [every, idleLeft, limitLeft] = (document.body.dataset.session || '').split('|').map((x) => x === '' ? null : Number(x));
  let idleEnd = idleLeft === null || idleLeft === undefined ? 0 : Date.now() + idleLeft * 1000;
  let limitEnd = limitLeft === null || limitLeft === undefined ? 0 : Date.now() + limitLeft * 1000;
  window.fetch = async (input, init = {}) => {
    const automatic = init.automatic ?? Date.now() - touched > 15000;
    const headers = new Headers(init.headers);
    if (automatic) headers.set('X-AWG31-Auto', '1');
    const response = await nativeFetch(input, {...init, headers});
    if (response.status === 401 && !redirectedForLogin) {
      redirectedForLogin = true;
      const next = window.location.pathname + window.location.search;
      window.location.assign('/login?next=' + encodeURIComponent(next) + (leaving && '&why=' + leaving));
    } else if (!automatic && every) { counted = Date.now(); idleEnd = counted + every * 1000; }
    return response;
  };
  if (document.body.dataset.session) {
    const russian = document.documentElement.lang === 'ru';
    const ask = async (automatic) => {
      try {
        const reply = await window.fetch('/api/session', {cache: 'no-store', credentials: 'same-origin', automatic});
        if (!reply.ok) return;
        const left = await reply.json();
        idleEnd = left.idle === null ? 0 : Date.now() + left.idle * 1000;
        limitEnd = left.limit === null ? 0 : Date.now() + left.limit * 1000;
        tick();
      } catch { /* no connection: the next second tries again */ }
    };
    let bar = null, asked = 0, dismissed = false;
    const make = (kind) => {
      bar?.remove();
      bar = document.createElement('div');
      bar.className = 'session-bar'; bar.dataset.kind = kind;
      bar.setAttribute('role', 'alertdialog');
      bar.innerHTML = '<div><strong></strong><small></small></div><div><button type="button" class="btn btn-secondary" data-leave></button><button type="button" class="btn btn-primary" data-stay></button></div>';
      bar.querySelector('small').textContent = kind === 'idle' ? (russian ? 'Вы давно ничего не делали.' : 'You have not done anything for a while.')
        : (russian ? 'Срок сессии подходит к концу. Сохраните то, что набрали.' : 'The session is reaching its limit. Save what you have typed.');
      bar.querySelector('[data-leave]').textContent = russian ? 'Выйти' : 'Sign out';
      bar.querySelector('[data-stay]').textContent = kind === 'idle' ? (russian ? 'Остаться' : 'Stay') : (russian ? 'Понятно' : 'Got it');
      bar.querySelector('[data-leave]').addEventListener('click', () => location.assign('/logout'));
      bar.querySelector('[data-stay]').addEventListener('click', () => { if (kind === 'idle') ask(false); else dismissed = true; bar.remove(); bar = null; });
      document.body.append(bar);
    };
    const tick = () => {
      const now = Date.now(), idle = idleEnd ? idleEnd - now : Infinity, limit = limitEnd ? limitEnd - now : Infinity;
      const kind = limit < 300000 && limit <= idle ? 'limit' : idle < 60000 ? 'idle' : '', left = Math.min(idle, limit);
      // Another tab may have been used since: before the warning and at the end the server is asked.
      if (kind && now - asked > (left > 0 ? 20000 : 3000)) { asked = now; leaving = left <= 0 ? kind : ''; ask(true); return; }
      if (!kind || !('sessionWarn' in document.body.dataset) || (kind === 'limit' && dismissed)) { bar?.remove(); bar = null; return; }
      if (bar?.dataset.kind !== kind) make(kind);
      const seconds = Math.max(0, Math.ceil(left / 1000)), clock = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
      bar.querySelector('strong').textContent = (kind === 'idle' ? (russian ? 'Выход через ' : 'Signing out in ') : (russian ? 'Войти заново нужно через ' : 'Sign in again in ')) + clock;
    };
    // Work on a page that sends nothing: the server hears of it once a minute, and more often when the time is short.
    const worked = (event) => {
      touched = Date.now();
      if (event.target.closest?.('.session-bar') || !every) return;
      if (touched - counted > Math.min(60000, every * 200) || bar?.dataset.kind === 'idle') { counted = touched; ask(false); }
    };
    for (const kind of ['pointerdown', 'keydown', 'wheel', 'touchmove']) document.addEventListener(kind, worked, {passive: true, capture: true});
    document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
    setInterval(tick, 1000);
  }
  byId('refresh-page')?.addEventListener('click', () => window.location.reload());
  // 1.26: while the DNS service gets ready its page looks again by itself, unless somebody is filling in a form.
  if (document.querySelector('[data-dns-wait]')) {
    setInterval(() => { if (!document.hidden && !document.querySelector('.dns-rows details[open]') && !document.querySelector('dialog[open]')) window.location.reload(); }, 5000);
  }
  const attachCalendar = (button) => {
    const field = byId(button.dataset.expiryOpen);
    const calendar = byId(button.getAttribute('aria-controls'));
    const russian = calendar.lang === 'ru';
    const locale = russian ? 'ru-RU' : 'en-GB';
    const weekdays = russian ? ['Пн','Вт','Ср','Чт','Пт','Сб','Вс'] : ['Mo','Tu','We','Th','Fr','Sa','Su'];
    calendar.innerHTML = '<header><button type="button" data-month="-1">‹</button>' +
      '<strong aria-live="polite"></strong><button type="button" data-month="1">›</button></header>' +
      '<div class="expiry-calendar-days"></div><footer><button type="button" data-today>' +
      (russian ? 'Сегодня' : 'Today') + '</button><button type="button" data-clear>' +
      (russian ? 'Очистить' : 'Clear') + '</button></footer>';
    const previous = calendar.querySelector('[data-month="-1"]');
    const next = calendar.querySelector('[data-month="1"]');
    previous.setAttribute('aria-label', russian ? 'Предыдущий месяц' : 'Previous month');
    next.setAttribute('aria-label', russian ? 'Следующий месяц' : 'Next month');
    const days = calendar.querySelector('.expiry-calendar-days');
    let month;
    function parsedDate() {
      const value = field.value.trim();
      const local = /^(\d{2})\.(\d{2})\.(\d{4})$/.exec(value);
      const iso = /^(\d{4})-(\d{2})-(\d{2})(?:$|[T ])/.exec(value);
      if (!local && !iso) return null;
      const [year, monthNumber, day] = local ?
        [Number(local[3]), Number(local[2]), Number(local[1])] : iso.slice(1, 4).map(Number);
      const date = new Date();
      date.setHours(12, 0, 0, 0);
      date.setFullYear(year, monthNumber - 1, day);
      return year > 0 && date.getFullYear() === year && date.getMonth() === monthNumber - 1 &&
        date.getDate() === day ? date : null;
    }
    function closeCalendar() {
      calendar.hidden = true;
      button.setAttribute('aria-expanded', 'false');
    }
    function selectDate(date) {
      const day = String(date?.getDate()).padStart(2, '0');
      const monthNumber = String(date?.getMonth() + 1).padStart(2, '0');
      const year = String(date?.getFullYear()).padStart(4, '0');
      field.value = date ? (russian ? day + '.' + monthNumber + '.' + year : year + '-' + monthNumber + '-' + day) : '';
      closeCalendar();
      field.dispatchEvent(new Event('input', {bubbles: true}));
      field.dispatchEvent(new Event('change', {bubbles: true}));
      field.focus();
    }
    function renderCalendar() {
      calendar.querySelector('strong').textContent = month.toLocaleDateString(locale, {month:'long', year:'numeric'}).replace(/\s*г\.$/, '');
      previous.disabled = month.getFullYear() === 1 && month.getMonth() === 0;
      next.disabled = month.getFullYear() === 9999 && month.getMonth() === 11;
      days.replaceChildren();
      for (const weekday of weekdays) {
        const label = document.createElement('span');
        label.textContent = weekday;
        days.append(label);
      }
      const selected = parsedDate();
      const date = new Date(month);
      while (date.getMonth() === month.getMonth()) {
        const day = document.createElement('button');
        day.type = 'button';
        day.textContent = date.getDate();
        day.dataset.day = date.getDate();
        day.setAttribute('aria-label', date.toLocaleDateString(locale, {day:'numeric', month:'long', year:'numeric'}));
        day.setAttribute('aria-pressed', String(Boolean(selected && selected.toDateString() === date.toDateString())));
        if (date.getDate() === 1) day.style.gridColumnStart = (date.getDay() + 6) % 7 + 1;
        days.append(day);
        date.setDate(date.getDate() + 1);
      }
    }
    function openCalendar() {
      month = parsedDate() || new Date();
      month.setDate(1);
      renderCalendar();
      calendar.hidden = false;
      button.setAttribute('aria-expanded', 'true');
      (days.querySelector('[aria-pressed="true"]') || days.querySelector('button')).focus();
      calendar.scrollIntoView({block: 'nearest'});
    }
    button.addEventListener('click', () => calendar.hidden ? openCalendar() : closeCalendar());
    calendar.addEventListener('click', event => {
      const target = event.target.closest('button');
      if (!target) return;
      if (target.hasAttribute('data-month')) {
        month.setMonth(month.getMonth() + Number(target.dataset.month));
        renderCalendar();
      } else if (target.hasAttribute('data-day')) {
        const date = new Date(month);
        date.setDate(Number(target.dataset.day));
        selectDate(date);
      } else if (target.hasAttribute('data-today')) {
        selectDate(new Date());
      } else if (target.hasAttribute('data-clear')) {
        selectDate(null);
      }
    });
    field.addEventListener('input', () => {
      if (!calendar.hidden) {
        const selected = parsedDate();
        if (selected) { month = selected; month.setDate(1); }
        renderCalendar();
      }
    });
    field.parentElement.addEventListener('keydown', event => {
      const dayOffset = {ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7}[event.key];
      if (dayOffset && event.target.hasAttribute('data-day')) {
        event.preventDefault();
        const date = new Date(month);
        date.setDate(Number(event.target.dataset.day) + dayOffset);
        if (date.getFullYear() < 1 || date.getFullYear() > 9999) return;
        month = new Date(date);
        month.setDate(1);
        renderCalendar();
        days.querySelector('[data-day="' + date.getDate() + '"]').focus();
      }
      if (event.key === 'Escape' && !calendar.hidden) {
        event.preventDefault();
        closeCalendar();
        button.focus();
      }
      if (event.altKey && event.key === 'ArrowDown') {
        event.preventDefault();
        openCalendar();
      }
    });
    document.addEventListener('click', event => {
      if (!field.parentElement.contains(event.target)) closeCalendar();
    });
    field.parentElement.addEventListener('focusout', event => {
      if (event.relatedTarget && !field.parentElement.contains(event.relatedTarget)) closeCalendar();
    });
    button.hidden = false;
  };
  for (const button of document.querySelectorAll('[data-expiry-open]')) attachCalendar(button);

  // 1.22: a browser draws its own time field in its own language, so a Russian page could show AM and PM.
  // The field stays in the form and carries the value; beside it stand a date and lists of hours and minutes
  // in the language of the page. Without scripts the browser's own field works as before.
  const russianPage = document.documentElement.lang === 'ru';
  let clockFields = 0;
  function clockField(source) {
    source.dataset.clock = '1';
    const two = (n) => String(n).padStart(2, '0');
    const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    const dated = source.type !== 'time', timed = source.type !== 'date', needed = source.required;
    const name = source.closest('label')?.querySelector('span')?.textContent || source.getAttribute('aria-label') || '';
    const box = document.createElement('span');
    box.className = 'clock-field';
    let date, hour, minute, half;
    const list = (items, title) => {
      const select = document.createElement('select');
      select.setAttribute('aria-label', name + ', ' + title);
      if (!needed && !dated) select.append(new Option('—', ''));
      for (const [value, text] of items) select.append(new Option(text, value));
      return select;
    };
    if (dated) {
      const holder = document.createElement('span'), id = 'clock-date-' + (++clockFields);
      holder.className = 'expiry-input clock-date';
      holder.innerHTML = `<input id="${id}" autocomplete="off" inputmode="numeric" maxlength="10">` +
        `<button type="button" class="expiry-calendar-button" data-expiry-open="${id}" aria-expanded="false" aria-controls="${id}-calendar" ` +
        `aria-haspopup="dialog" hidden><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" ` +
        `stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 10h18"/></svg></button>` +
        `<span id="${id}-calendar" class="expiry-calendar" role="dialog" hidden></span>`;
      date = holder.querySelector('input');
      date.placeholder = russianPage ? 'ДД.ММ.ГГГГ' : 'YYYY-MM-DD';
      date.required = needed;
      const word = russianPage ? 'Календарь' : 'Calendar';
      holder.querySelector('button').setAttribute('aria-label', word);
      holder.lastElementChild.setAttribute('aria-label', word);
      holder.lastElementChild.lang = document.documentElement.lang;
      box.append(holder);
    }
    if (timed) {
      hour = list(russianPage ? Array.from({length: 24}, (_, n) => [n, two(n)]) : [12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11].map((n) => [n % 12, String(n)]), russianPage ? 'часы' : 'hours');
      minute = list(Array.from({length: 60}, (_, n) => [n, two(n)]), russianPage ? 'минуты' : 'minutes');
      const colon = document.createElement('b');
      colon.textContent = ':';
      box.append(hour, colon, minute);
      if (!russianPage) { half = list([[0, 'AM'], [12, 'PM']], 'AM or PM'); if (half.options.length > 2) half.options[0].remove(); box.append(half); }
    }
    const show = () => {                                   // the form's value -> what is seen
      const found = /^(?:(\d{4})-(\d\d)-(\d\d))?T?(?:(\d\d):(\d\d))?/.exec(native.get.call(source)) || [];
      if (date) { date.value = found[1] ? (russianPage ? `${found[3]}.${found[2]}.${found[1]}` : `${found[1]}-${found[2]}-${found[3]}`) : ''; date.setCustomValidity(''); }
      if (!timed) return;
      const blank = dated ? 0 : '';
      minute.value = found[5] ? Number(found[5]) : blank;
      hour.value = found[4] ? (russianPage ? Number(found[4]) : Number(found[4]) % 12) : blank;
      if (half) half.value = Number(found[4] || 0) > 11 ? 12 : 0;
    };
    const take = () => {                                   // what is chosen -> the form's value
      let day = '', clock = '', wrong = false;
      if (date && date.value.trim()) {
        const local = /^(\d{1,2})\.(\d{1,2})\.(\d{4})$/.exec(date.value.trim()), iso = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(date.value.trim());
        const [y, m, d] = local ? [local[3], local[2], local[1]] : iso ? iso.slice(1) : [];
        const real = y && new Date(Number(y), Number(m) - 1, Number(d));
        wrong = !real || real.getMonth() !== Number(m) - 1 || real.getDate() !== Number(d);
        if (!wrong) day = `${y}-${two(m)}-${two(d)}`;
      }
      if (timed && hour.value !== '' && minute.value !== '') clock = `${two(Number(hour.value) + Number(half?.value || 0))}:${two(minute.value)}`;
      date?.setCustomValidity(wrong ? (russianPage ? 'Введите дату в виде ДД.ММ.ГГГГ' : 'Enter the date as YYYY-MM-DD') : '');
      native.set.call(source, dated && !day ? '' : !timed ? day : dated ? `${day}T${clock || '00:00'}` : clock);
    };
    // A page that sets the field itself (clears a filter, resets a form) changes what is seen too.
    Object.defineProperty(source, 'value', {configurable: true, get: () => native.get.call(source), set: (value) => { native.set.call(source, value); show(); }});
    source.form?.addEventListener('reset', () => setTimeout(show));
    source.required = false;
    source.classList.add('clock-source');
    source.tabIndex = -1;
    source.setAttribute('aria-hidden', 'true');
    source.after(box);
    for (const kind of ['input', 'change']) box.addEventListener(kind, (event) => {
      event.stopPropagation();
      take();
      source.dispatchEvent(new Event(kind, {bubbles: true}));
    });
    show();
    if (date) attachCalendar(box.querySelector('[data-expiry-open]'));
  }
  const clockAll = () => { for (const field of document.querySelectorAll('input[type=time]:not([data-clock]),input[type=date]:not([data-clock]),input[type=datetime-local]:not([data-clock])')) clockField(field); };
  clockAll();
  // Parts of the monitoring pages are fetched again while they are open.
  let clockFrame = 0;
  new MutationObserver(() => { clockFrame ||= requestAnimationFrame(() => { clockFrame = 0; clockAll(); }); }).observe(document.body, {childList: true, subtree: true});
  // The sections are plain links in the top bar (at the bottom of a phone); the server marks the current one.
  const serverScope = document.body.dataset.serverScope || '';
  // Native dialog is part of the panel, not a browser confirm popup.
  const modal = document.createElement('dialog');
  modal.className = 'awg-confirm-dialog';
  modal.innerHTML = '<div class="awg-confirm-content"><h2></h2><p></p><div class="awg-confirm-actions"><button type="button" class="btn btn-secondary" data-cancel></button><button type="button" class="btn btn-primary" data-accept></button></div></div>';
  document.body.append(modal);
  const isRu = document.documentElement.lang === 'ru';
  modal.querySelector('h2').textContent = isRu ? 'Подтверждение действия' : 'Confirm action';
  modal.querySelector('[data-cancel]').textContent = isRu ? 'Отмена' : 'Cancel';
  modal.querySelector('[data-accept]').textContent = isRu ? 'Подтвердить' : 'Confirm';
  const close = () => modal.close();
  modal.querySelector('[data-cancel]').addEventListener('click', close);
  let confirmedForm = null;
  let confirmedSubmitter = null;
  modal.querySelector('[data-accept]').addEventListener('click', () => {
    const form = confirmedForm, submitter = confirmedSubmitter;
    confirmedForm = null; confirmedSubmitter = null;
    close();
    if (!form) return;
    if (form.dataset.confirm) form.dataset.confirmed = '1';    // lets the form's own confirmation pass once
    submitter ? form.requestSubmit(submitter) : form.requestSubmit();
  });
  modal.addEventListener('close', () => { confirmedForm = null; confirmedSubmitter = null; });
  // A single button that needs confirmation (for example "Clear" next to the Telegram token).
  for (const button of document.querySelectorAll('button[data-confirm-submit]')) {
    if (button.dataset.confirmOp) continue;                    // asked together with the password, see 1.22 below
    button.addEventListener('click', (event) => {
      const form = button.form;
      if (!form) return;
      event.preventDefault();
      if (!button.formNoValidate && !form.reportValidity()) return;   // ask only for a form that can go
      confirmedForm = form; confirmedSubmitter = button;
      modal.querySelector('p').textContent = button.dataset.confirmSubmit;
      modal.showModal();
    });
  }
  for (const form of document.querySelectorAll('form[data-confirm]')) {
    form.addEventListener('submit', (event) => {
      if (form.dataset.confirmed === '1') { delete form.dataset.confirmed; return; }
      if (!form.dataset.confirm) return;
      event.preventDefault();
      confirmedForm = form;
      modal.querySelector('p').textContent = form.dataset.confirm;
      modal.showModal();
    });
  }
  const peerCheckboxes = [...document.querySelectorAll('.peer-select')];
  const allPeers = byId('select-all-peers');
  const bulkButton = byId('bulk-delete-button');
  const bulkCount = byId('bulk-selection-count');
  const bulkBar = byId('bulk-toolbar');
  function updatePeerSelection() {
    const selected = peerCheckboxes.filter(x => x.checked).length;
    if (bulkBar) bulkBar.hidden = selected === 0;
    if (bulkButton) bulkButton.disabled = selected === 0;
    for (const button of document.querySelectorAll('[data-needs-selection]')) button.disabled = selected === 0;
    // On the page of every server some actions belong to one of them.
    const servers = new Set(peerCheckboxes.filter(x => x.checked).map(x => x.value.split('/')[0]));
    for (const button of document.querySelectorAll('[data-on-server]')) button.disabled = servers.size !== 1;
    if (bulkCount) bulkCount.textContent = (isRu ? 'Выбрано: ' : 'Selected: ') + selected;
    if (allPeers) {
      allPeers.checked = peerCheckboxes.length > 0 && selected === peerCheckboxes.length;
      allPeers.indeterminate = selected > 0 && selected < peerCheckboxes.length;
    }
  }
  allPeers?.addEventListener('change', () => {
    // "All" means the rows the filter shows: a group can be selected and acted on at once.
    peerCheckboxes.forEach(x => {
      x.checked = allPeers.checked && !x.closest('tr')?.classList.contains('hidden-by-filter');
    });
    updatePeerSelection();
  });
  peerCheckboxes.forEach(x => x.addEventListener('change', updatePeerSelection));
  for (const button of document.querySelectorAll('[data-on-server]')) button.addEventListener('click', () => {
    const picked = peerCheckboxes.filter(x => x.checked).map(x => x.value.split('/'));
    if (picked.length) location.assign(`/servers/${picked[0][0]}/clients?open=${button.dataset.onServer}&pick=${picked.map(x => x[1]).join(',')}`);
  });
  byId('bulk-clear')?.addEventListener('click', () => {
    peerCheckboxes.forEach(x => { x.checked = false; });
    updatePeerSelection();
    allPeers?.focus();
  });

  const search = byId('client-search');
  const statusFilters = [...document.querySelectorAll('[data-client-status]')];
  const groupFilter = byId('client-group-filter');
  const stateFilter = byId('client-state-filter');
  const pickFilters = [...document.querySelectorAll('[data-client-pick]')];
  const noneFound = byId('client-none');
  const chips = [...document.querySelectorAll('[data-client-chip]')];
  const clientCount = byId('client-count');
  let chip = 'all';
  // The four chips are the everyday cut: everyone / online now / enabled but offline / switched off.
  const chipMatch = (row) => chip === 'all' || (chip === 'disabled' ? row.dataset.enabled === '0'
    : row.dataset.enabled === '1' && (row.dataset.presence === 'online') === (chip === 'online'));
  function applyFilter() {
    const text = (search?.value || '').toLowerCase().trim();
    const statuses = statusFilters.filter(input => input.checked).map(input => input.dataset.clientStatus);
    const group = groupFilter ? groupFilter.value : '*';
    const flag = stateFilter ? stateFilter.value : '';
    for (const row of document.querySelectorAll('tr.client-row')) {
      const matches = (!text || row.dataset.name?.includes(text) || row.dataset.ip?.includes(text) || row.dataset.text?.includes(text)) &&
        (!statusFilters.length || statuses.includes(row.dataset.enabled)) &&
        (group === '*' || (row.dataset.group || '') === group) &&
        (!flag || (row.dataset.flags || '').split(' ').includes(flag)) && chipMatch(row) &&
        pickFilters.every(x => x.value === '*' || row.dataset[x.dataset.clientPick] === x.value);
      row.classList.toggle('hidden-by-filter', !matches);
    }
    if (clientCount) {
      const total = Number(clientCount.dataset.total || 0);
      const shown = document.querySelectorAll('tr.client-row:not(.hidden-by-filter)').length;
      clientCount.textContent = shown === total ? `${total} ${isRu ? 'клиентов' : 'peers'}`
        : (isRu ? `${shown} из ${total} клиентов` : `${shown} of ${total} peers`);
      if (noneFound) noneFound.hidden = shown > 0 || total === 0;
    }
  }
  chips.forEach(button => button.addEventListener('click', () => {
    chip = button.dataset.clientChip;
    chips.forEach(x => x.setAttribute('aria-pressed', String(x === button)));
    applyFilter();
  }));
  search?.addEventListener('input', applyFilter);
  statusFilters.forEach(input => input.addEventListener('change', applyFilter));
  groupFilter?.addEventListener('change', applyFilter);
  stateFilter?.addEventListener('change', applyFilter);
  pickFilters.forEach(select => select.addEventListener('change', applyFilter));
  // 0.42: the Status card of the server links here with ?chip= or ?flag= to open the list already filtered.
  const asked = new URLSearchParams(window.location.search);
  const askedChip = chips.find(x => x.dataset.clientChip === asked.get('chip'));
  if (askedChip) { chip = askedChip.dataset.clientChip; chips.forEach(x => x.setAttribute('aria-pressed', String(x === askedChip))); }
  if (stateFilter && [...stateFilter.options].some(o => o.value && o.value === asked.get('flag'))) stateFilter.value = asked.get('flag');
  for (const [select, key] of [[groupFilter, 'group'], ...pickFilters.map(x => [x, x.dataset.clientPick])]) {      // a link from the groups
    if (select && asked.get(key) && [...select.options].some(o => o.value === asked.get(key))) select.value = asked.get(key);
  }
  const picked = new Set((asked.get('pick') || '').split(',').filter(Boolean));                                      // from the page of every server
  if (picked.size) { peerCheckboxes.forEach(x => { x.checked = picked.has(x.value); }); updatePeerSelection(); }
  applyFilter();

  // Row menus: a fixed list, so the table's own scroll area never clips it; it flips up near the bottom edge.
  const rowMenus = () => [...document.querySelectorAll('details.row-menu[open]')];
  const closeRowMenus = (except) => rowMenus().forEach(menu => { if (menu !== except) menu.removeAttribute('open'); });
  const placeRowMenu = (menu) => {
    const list = menu.querySelector('.row-menu-list');
    const anchor = menu.querySelector('summary').getBoundingClientRect();
    // The button scrolled out of sight: the menu goes with it.
    if (anchor.bottom < 0 || anchor.top > window.innerHeight) { menu.removeAttribute('open'); return; }
    const width = list.offsetWidth, height = list.offsetHeight;
    const left = Math.min(window.innerWidth - width - 8, Math.max(8, anchor.right - width));
    const below = anchor.bottom + 6;
    list.style.left = left + 'px';
    list.style.top = (below + height > window.innerHeight - 8 ? Math.max(8, anchor.top - height - 6) : below) + 'px';
  };
  for (const menu of document.querySelectorAll('details.row-menu')) {
    // The event "toggle" comes after the menu has been drawn, at its former place; an observer is called before that.
    new MutationObserver(() => {
      if (!menu.open) return;
      closeRowMenus(menu);
      placeRowMenu(menu);
    }).observe(menu, { attributes: true, attributeFilter: ['open'] });
  }
  document.addEventListener('click', event => {
    for (const menu of rowMenus()) if (!menu.contains(event.target)) menu.removeAttribute('open');
  });
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape') return;
    for (const menu of rowMenus()) {
      menu.removeAttribute('open');
      menu.querySelector('summary')?.focus();
    }
  });
  // Scrolling (the page, or the table sideways) moves an open menu along instead of closing it:
  // opening a menu near the bottom edge scrolls the page a little, and that must not shut it again.
  window.addEventListener('scroll', () => rowMenus().forEach(placeRowMenu), true);
  window.addEventListener('resize', () => closeRowMenus());

  // "12 s ago" keeps counting while the page stays open.
  const agoUnits = isRu ? ['с', 'мин', 'ч', 'д'] : ['s', 'min', 'h', 'd'];
  function refreshAgo() {
    const now = Math.floor(Date.now() / 1000);
    for (const el of document.querySelectorAll('[data-since]')) {
      const seconds = Math.max(0, now - Number(el.dataset.since));
      const [value, unit] = seconds < 60 ? [seconds, 0] : seconds < 3600 ? [Math.floor(seconds / 60), 1]
        : seconds < 86400 ? [Math.floor(seconds / 3600), 2] : [Math.floor(seconds / 86400), 3];
      el.textContent = isRu ? `${value} ${agoUnits[unit]} назад` : `${value} ${agoUnits[unit]} ago`;
    }
  }
  if (document.querySelector('[data-since]')) window.setInterval(refreshAgo, 15000);
  // I1–I5 helpers: a random value per field and ready-made templates for I1.
  for (const box of document.querySelectorAll('[data-cps]')) {
    const enable = box.querySelector('[data-cps-enabled]');
    const fill = async (button, preset) => {
      const target = byId(button.dataset.cpsGenerate || button.dataset.cpsApply);
      if (!target) return;
      button.disabled = true;
      try {
        const host = box.querySelector('[data-cps-host]')?.value.trim() || '';
        const query = 'preset=' + encodeURIComponent(preset) +
          (preset === 'quictls' ? '&host=' + encodeURIComponent(host) : '');
        const reply = await fetch('/api/cps/generate?' + query, {credentials:'same-origin', cache:'no-store'});
        if (reply.status === 422) {
          const problem = await reply.json().catch(() => ({}));
          window.alert(String(problem.detail || box.dataset.cpsError));
          return;
        }
        if (!reply.ok) throw new Error(`HTTP ${reply.status}`);
        const data = await reply.json();
        target.value = String(data.value || '');
        target.dispatchEvent(new Event('input', {bubbles: true}));
        if (enable && target.value) enable.checked = true;
        box.setAttribute('open', '');
        target.focus();
      } catch (_) {
        window.alert(box.dataset.cpsError || 'Unable to generate a value.');
      } finally {button.disabled = false;}
    };
    box.querySelectorAll('[data-cps-generate]').forEach((button) =>
      button.addEventListener('click', () => fill(button, 'random')));
    box.querySelectorAll('[data-cps-apply]').forEach((button) =>
      button.addEventListener('click', () => fill(button, box.querySelector('[data-cps-preset]')?.value || 'random')));
  }
  byId('generate-obf')?.addEventListener('click', async () => {
    const button = byId('generate-obf');
    button.disabled = true;
    try {
      const timingRanges = Boolean(byId('generate-timings')?.checked);
      const reply = await fetch(`${serverScope}/api/obfuscation/generate?timing_ranges=${timingRanges ? 'true' : 'false'}`, {
        credentials:'same-origin', cache:'no-store'
      });
      if (!reply.ok) throw new Error(`HTTP ${reply.status}`);
      const params = await reply.json();
      const area = byId('obfuscation-fields');
      for (const [key,value] of Object.entries(params)) {
        const field = [...area.querySelectorAll('[name]')].find(x => x.name === key);
        if (field) field.value = String(value);
      }
      byId('obfuscation')?.setAttribute('open','');
      document.dispatchEvent(new Event('awg31:generated'));
    } catch (_) {
      window.alert(document.documentElement.lang === 'en' ?
        'Unable to generate parameters.' : 'Не удалось сгенерировать параметры.');
    } finally {button.disabled = false;}
  });
  if (!byId('traffic-chart')) return;

  const frame = byId('live-frame');
  const rxSamples = [], txSamples = [];
  let previous = null;
  let priorAt = null;
  const MAX_SAMPLES = 36;
  const formatRate = (n) => awgChart.rate(n, frame);
  const SAMPLE_SECONDS = 4;
  function draw() {
    const max = awgChart.niceMax(Math.max(0, ...rxSamples, ...txSamples));
    byId('chart-rx').setAttribute('d', awgChart.path(rxSamples, max));
    byId('chart-tx').setAttribute('d', awgChart.path(txSamples, max));
    awgChart.ticks(frame, max);
    const from = byId('live-from');
    if (from) from.textContent = (from.dataset.ago || '{n} s ago').replace('{n}', String((rxSamples.length - 1) * SAMPLE_SECONDS));
  }
  let busy = false;
  async function poll() {
    if (busy || document.hidden) return;
    busy = true;
    try {
      const response = await fetch(`${serverScope}/api/traffic`, {cache:'no-store', credentials:'same-origin'});
      if (!response.ok) throw Error(`HTTP ${response.status}`);
      const value = await response.json();
      const now = performance.now();
      if (previous && priorAt) {
        const seconds = (now - priorAt) / 1000;
        if (seconds > 0) {
          // Counter resets (e.g. VPN restarted) display zero, not a negative rate.
          const rx = Math.max(0, Number(value.rx) - Number(previous.rx)) / seconds;
          const tx = Math.max(0, Number(value.tx) - Number(previous.tx)) / seconds;
          rxSamples.push(rx); txSamples.push(tx);
          if (rxSamples.length > MAX_SAMPLES) rxSamples.shift();
          if (txSamples.length > MAX_SAMPLES) txSamples.shift();
          byId('rx-rate').textContent = formatRate(rx);
          byId('tx-rate').textContent = formatRate(tx);
          draw();
          byId('traffic-chart-message')?.replaceChildren();
        }
      }
      previous = value; priorAt = now;
      if (byId('live-connected')) byId('live-connected').textContent = String(value.connected);
    } catch (_) {
      // Keep last good measurements; avoid displaying invented traffic.
    } finally { busy = false; }
  }
  poll();
  window.setInterval(poll, 4000);
})();

// Config export tabs and local-only copy controls.
(() => {
  'use strict';
  const tabs = [...document.querySelectorAll('[data-tab-target]')];
  const siblings = (tab) => [...(tab.closest('[role="tablist"]') || document).querySelectorAll('[data-tab-target]')];
  const setTab = (tab) => {
    if (!tab || tab.disabled) return;
    for (const button of siblings(tab)) {
      const active = button === tab;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-selected', String(active));
      const panel = document.getElementById(button.dataset.tabTarget);
      if (panel) panel.hidden = !active;
    }
    // Remember the tab: the form sends it back and a reload opens the same one.
    const memory = tab.closest('form')?.querySelector('[data-tab-memory]');
    if (memory && tab.dataset.tabName) {
      memory.value = tab.dataset.tabName;
      const url = new URL(window.location.href);
      url.searchParams.set('sub', tab.dataset.tabName);
      url.searchParams.delete('done');
      window.history.replaceState(null, '', url);
    }
  };
  for (const tab of tabs) {
    tab.addEventListener('click', () => setTab(tab));
    tab.addEventListener('keydown', (event) => {
      if (!['ArrowRight', 'ArrowLeft'].includes(event.key)) return;
      const available = siblings(tab).filter((button) => !button.disabled);
      const i = available.indexOf(tab);
      if (i < 0) return;
      const step = event.key === 'ArrowRight' ? 1 : -1;
      const next = available[(i + step + available.length) % available.length];
      next.focus(); setTab(next); event.preventDefault();
    });
  }
  // Showing and hiding the .conf text is a native <details>; no script is involved.
  const configDetails = document.getElementById('cfgx-config-details');
  for (const btn of document.querySelectorAll('[data-copy-target]')) {
    btn.addEventListener('click', async () => {
      const input = document.getElementById(btn.dataset.copyTarget);
      if (!input) return;
      const status = document.getElementById('copy-status');
      try {
        if (!navigator.clipboard?.writeText) throw Error('Clipboard not available');
        await navigator.clipboard.writeText(input.value);
        if (status) status.textContent = status.dataset.copyOk || 'Copied';
      } catch (_) {
        const details = input.closest('details') || configDetails;
        if (details) details.open = true;
        input.focus(); input.select();
        if (status) status.textContent = status.dataset.copyFailed || 'Select and copy manually';
      }
    });
  }
})();

// Persistent history is collected server-side by the systemd sampler.
// Each point is the traffic of one interval (data.bucket seconds), drawn as its average speed.
(() => {
  'use strict';
  const selector=document.getElementById('history-window');
  if (!selector) return;
  const byId=(id)=>document.getElementById(id);
  const frame=byId('history-frame'), svg=byId('history-chart'), tip=byId('history-tip'), cursor=byId('history-cursor');
  const rx=byId('history-rx'), tx=byId('history-tx'), info=byId('history-info');
  const lang=frame?.dataset.lang==='en' ? 'en-GB' : 'ru-RU';
  let shown=[];
  const when=(ts,win)=>{
    const date=new Date(ts*1000);
    return awgWhen(date, win==='24h' ? 't' : win==='7d' ? 'dt' : 'd');
  };
  const span=(seconds)=>{
    const ru=lang==='ru-RU';
    if (seconds<3600) return `${Math.round(seconds/60)} ${ru?'мин':'min'}`;
    return `${Math.round(seconds/3600)} ${ru?'ч':'h'}`;
  };
  const bytes=(n)=>{
    const units=lang==='ru-RU' ? ['Б','КиБ','МиБ','ГиБ','ТиБ'] : ['B','KiB','MiB','GiB','TiB'];
    let i=0; while(n>=1024 && i<units.length-1){n/=1024;i++;}
    return `${n.toLocaleString(lang,{maximumFractionDigits:i?1:0})} ${units[i]}`;
  };
  async function load() {
    try {
      const response=await fetch(`${document.body.dataset.serverScope || ''}/api/history?window=`+encodeURIComponent(selector.value),
         {cache:'no-store',credentials:'same-origin'});
      if (!response.ok) throw Error('HTTP '+response.status);
      const data=await response.json();
      const points=data.points||[];
      const bucket=Math.max(1, Number(data.bucket)||60);
      if (!points.length) {
        rx.setAttribute('d','');tx.setAttribute('d','');shown=[];
        for (const id of ['history-from','history-mid','history-to','history-note']) byId(id).textContent='';
        for (const tick of frame.querySelectorAll('[data-tick="max"],[data-tick="mid"]')) tick.textContent='';
        info.hidden=false;
        return;
      }
      shown=points.map(p=>({ts:p.ts, rx:p.rx/bucket, tx:p.tx/bucket}));
      const max=awgChart.niceMax(Math.max(0,...shown.map(p=>p.rx),...shown.map(p=>p.tx)));
      rx.setAttribute('d',awgChart.path(shown.map(p=>p.rx),max));
      tx.setAttribute('d',awgChart.path(shown.map(p=>p.tx),max));
      awgChart.ticks(frame,max);
      byId('history-from').textContent=when(shown[0].ts,selector.value);
      byId('history-mid').textContent=shown.length>2 ? when(shown[Math.floor((shown.length-1)/2)].ts,selector.value) : '';
      byId('history-to').textContent=when(shown[shown.length-1].ts,selector.value);
      const total=points.reduce((sum,p)=>({rx:sum.rx+p.rx,tx:sum.tx+p.tx}),{rx:0,tx:0});
      byId('history-note').textContent=(frame.dataset.avg||'').replace('{n}',span(bucket))+' · '
        +(frame.dataset.total||'').replace('{rx}',bytes(total.rx)).replace('{tx}',bytes(total.tx));
      info.hidden=true;
    } catch (_) {info.hidden=false;}
  }
  // Hover: the point under the pointer, its time and both speeds.
  svg?.addEventListener('pointermove', event => {
    if (!shown.length) return;
    const box=svg.getBoundingClientRect();
    const share=Math.min(1,Math.max(0,(event.clientX-box.left)/box.width));
    const index=Math.round(share*(shown.length-1));
    const point=shown[index];
    const x=shown.length<2 ? 0 : index/(shown.length-1)*620;
    cursor.setAttribute('x1',x); cursor.setAttribute('x2',x); cursor.setAttribute('visibility','visible');
    const date=new Date(point.ts*1000);
    tip.replaceChildren();
    const head=document.createElement('strong');
    head.textContent=awgWhen(date,'dt');
    const up=document.createElement('span'); up.className='tip-rx'; up.textContent='↑ '+awgChart.rate(point.rx,frame);
    const down=document.createElement('span'); down.className='tip-tx'; down.textContent='↓ '+awgChart.rate(point.tx,frame);
    tip.append(head,up,down);
    tip.hidden=false;
    const left=Math.min(box.width-tip.offsetWidth-4,Math.max(4,event.clientX-box.left+12));
    tip.style.left=left+'px';
  });
  svg?.addEventListener('pointerleave', () => {tip.hidden=true; cursor.setAttribute('visibility','hidden');});
  selector.addEventListener('change',load);
  load();
})();

// Infrastructure dashboard: host resources + real, isolated per-AWG traffic.
(() => {
  'use strict';
  const main = document.querySelector('.infrastructure-dashboard');
  if (!main) return;
  const byId = (id) => document.getElementById(id);
  const translate = document.documentElement.lang === 'en';
  const windowLength = { '5m':300, '15m':900, '1h':3600 };
  const sampleLimit = 720;
  const instances = [...document.querySelectorAll('[data-awg-instance]')].map(node => node.dataset.awgInstance);
  const previous = new Map();
  const live = new Map([['wan', []], ...instances.map(i => [i, []])]);
  const history = new Map();
  const hostHistory = new Map();
  const historyAt = new Map();
  const plots = [...document.querySelectorAll('[data-plot]')];
  const cpu = [], ram = [], swap = [], disk = [], sockets = [];
  let previousHost = null;
  let previousAt = null;
  let updating = false;
  let historyUpdating = false;
  const strip = document.querySelector('.fleet-status');
  const periodButtons = [...document.querySelectorAll('[data-period-switch] [data-period]')];
  let currentWindow = '15m';
  const tilePct = {};
  const running = new Map();
  let failures = 0;

  const formatBytes = (value) => {
    if (value === null || !Number.isFinite(Number(value)) || Number(value) < 0) return '—';
    const units=['B','KiB','MiB','GiB','TiB']; let n=Number(value), i=0;
    while (n >= 1024 && i < units.length - 1) {n/=1024; i++;}
    return `${n.toFixed(i===0?0:1)} ${units[i]}`;
  };
  // Speeds in bits, as on every other page; the volumes beside them stay in bytes.
  const formatRate = (value) => value===null || !Number.isFinite(value) ? '—' : awgSpeed(Math.max(0,value)*8/1e6,main.dataset).join(' ');
  const formatDuration = (value) => {
    if (!Number.isFinite(value) || value < 0) return '—';
    const d=Math.floor(value/86400),h=Math.floor(value%86400/3600),m=Math.floor(value%3600/60);
    if (d) return `${d}${translate?'d':'д'} ${h}${translate?'h':'ч'}`;
    return `${h}${translate?'h':'ч'} ${m}${translate?'m':'м'}`;
  };
  const text = (id, value) => {const el=byId(id);if(el)el.textContent=String(value);};
  const bounded = (v, fallback=0) => Number.isFinite(v) ? Math.max(0,v) : fallback;
  const safeCounter = (value) => Number.isFinite(Number(value)) && Number(value)>=0 ? Number(value) : null;
  const append = (list, point) => {list.push(point); if(list.length>sampleLimit)list.splice(0,list.length-sampleLimit);};

  // Draw one continuous SVG curve from observed values; no seeded/fake samples.
  function smooth(points) {
    if (!points.length) return '';
    if (points.length===1) return `M${(points[0].x-2).toFixed(1)},${points[0].y.toFixed(1)}h4`;
    let output=`M${points[0].x.toFixed(1)},${points[0].y.toFixed(1)}`;
    for(let i=1;i<points.length;i++) {
      const prev=points[i-1],now=points[i],mid=(prev.x+now.x)/2;
      output+=` C${mid.toFixed(1)},${prev.y.toFixed(1)} ${mid.toFixed(1)},${now.y.toFixed(1)} ${now.x.toFixed(1)},${now.y.toFixed(1)}`;
    }
    return output;
  }
  function fillPath(points, baseline) {
    if(points.length < 2) return '';
    return `${smooth(points)} L${points.at(-1).x.toFixed(1)},${baseline} L${points[0].x.toFixed(1)},${baseline} Z`;
  }
  function setPath(root, selector, d) {const el=root.querySelector(selector);if(el)el.setAttribute('d',d);}

  function drawSmall(key, values) {
    if(!values.length) return;
    // A resource card is filled from the bottom to its current share: the chart spans the whole
    // card on a 0-100 % scale. One sample is enough to show the level as a flat fill.
    if(values.length < 2) {
      if(key==='socket') return;
      values=[values[0],values[0]];
    }
    const max=key==='socket' ? Math.max(1,...values) : 100;
    const width=280,base=key==='socket'?111:100,height=key==='socket'?104:100;
    const scaled=values.map((v,i)=>({x:i*width/(values.length-1),y:base-height*Math.min(1,Math.max(0,v/max))}));
    if(key==='socket') {
      setPath(main,'[data-socket-line]',smooth(scaled));
      setPath(main,'[data-socket-area]',fillPath(scaled,base));
    } else {
      setPath(main,`[data-kpi-line="${key}"]`,smooth(scaled));
      setPath(main,`[data-kpi-area="${key}"]`,fillPath(scaled,base));
    }
  }

  function selectedWindow() {return currentWindow;}
  function historyPoints(name,win) {
    const all=name==='wan' ? (hostHistory.get(win)||[]) : (history.get(win)?.get(name)||[]);
    const size=windowLength[win];
    const now=Date.now()/1000;
    const source=live.get(name) || [];
    const visibleLive=source.filter(p=>p.ts >= now-size);
    // A minute-bin reflects the preceding collection interval, not a 5s rate.
    const edge=visibleLive.length?visibleLive[0].ts-60:Infinity;
    const archived=all.filter(p=>p.ts>=now-size && p.ts<edge && p.rx!==null && p.tx!==null)
      .map(p=>({ts:p.ts,rx:name==='wan'?p.rx:p.rx/60,tx:name==='wan'?p.tx:p.tx/60}));
    return [...archived,...visibleLive].sort((a,b)=>a.ts-b.ts);
  }
  function drawPlot(plot) {
    const name=plot.dataset.plot, win=selectedWindow(plot), values=historyPoints(name,win);
    const available=values.length > 0;
    const placeholder=plot.querySelector('[data-chart-empty]');
    if(placeholder)placeholder.hidden=available;
    const width=680,height=Number(plot.querySelector('svg')?.getAttribute('viewBox')?.split(' ')[3]) || 144;
    const baseline=height-11,top=9,now=Date.now()/1000,min=now-windowLength[win];
    const max=Math.max(1,...values.flatMap(x=>[x.rx,x.tx]))*1.16;
    plot.dataset.max=String(max);plot.dataset.minTime=String(min);plot.dataset.maxTime=String(now);
    for (const kind of ['rx','tx']) {
      const coords=values.map(v=>({x:Math.max(0,Math.min(width,(v.ts-min)/windowLength[win]*width)),
         y:baseline-(baseline-top)*Math.min(1,Math.max(0,v[kind])/max)}));
      setPath(plot,`[data-line="${kind}"]`,smooth(coords));
      setPath(plot,`[data-area="${kind}"]`,fillPath(coords,baseline));
    }
    const peak=values.length?Math.max(...values.flatMap(v=>[v.rx,v.tx])):null;
    const p=plot.querySelector('[data-chart-peak]');
    if(p)p.textContent=(translate?'Peak: ':'Пик: ')+formatRate(peak);
    const l=plot.querySelector('[data-time-left]');
    if(l)l.textContent=win==='1h'?(translate?'−1h':'−1ч'):win==='5m'?(translate?'−5m':'−5м'):(translate?'−15m':'−15м');
    plot._values=values;
  }
  function redraw() {for(const plot of plots)drawPlot(plot);}

  async function refreshHistory(win, force=false) {
    if(!windowLength[win])return;
    if(!force && historyAt.has(win) && Date.now()-historyAt.get(win)<55000)return;
    try {
      const response=await fetch('/api/overview/series?window='+encodeURIComponent(win),
        {cache:'no-store',credentials:'same-origin'});
      if(!response.ok)throw Error('history '+response.status);
      const payload=await response.json();
      const mapped=new Map();
      for(const record of payload.series || []) {
        if(!instances.includes(record.interface))continue;
        const samples=(record.points||[]).filter(p=>[p.ts,p.rx,p.tx].every(Number.isFinite))
             .map(p=>({ts:p.ts,rx:bounded(p.rx),tx:bounded(p.tx)}));
        mapped.set(record.interface,samples);
      }
      history.set(win,mapped);
      if(Array.isArray(payload.host)){
        const host=payload.host.filter(p=>Number.isFinite(p.ts));
        hostHistory.set(win,host);
        if(win==='15m'){
          for(const [key,arr] of [['cpu',cpu],['ram',ram],['swap',swap],['disk',disk],['sockets',sockets]]){
            const recorded=host.map(p=>p[key]).filter(Number.isFinite);
            if(recorded.length>1 && arr.length<recorded.length){
              arr.splice(0,arr.length,...recorded);
              drawSmall(key==='sockets'?'socket':key,arr);
            }
          }
        }
      }
      historyAt.set(win,Date.now());redraw();
    } catch(_) { /* Show recorded live values only; never manufacture a curve. */ }
  }
  periodButtons.forEach(button=>button.addEventListener('click',()=>{
    currentWindow=button.dataset.period;
    periodButtons.forEach(x=>{
      x.classList.toggle('is-active',x===button);x.setAttribute('aria-pressed',String(x===button));
    });
    refreshHistory(currentWindow);
    redraw();
  }));
  for(const plot of plots) {
    const svg=plot.querySelector('svg'), tooltip=plot.querySelector('[data-chart-tip]');
    svg?.addEventListener('pointermove',event=>{
      if(!plot._values?.length || !tooltip)return;
      const rect=svg.getBoundingClientRect(),frac=Math.max(0,Math.min(1,(event.clientX-rect.left)/rect.width));
      const target=Number(plot.dataset.minTime)+frac*(Number(plot.dataset.maxTime)-Number(plot.dataset.minTime));
      const sample=plot._values.reduce((best,point)=>!best||Math.abs(point.ts-target)<Math.abs(best.ts-target)?point:best,null);
      if(!sample)return;
      const stamp=awgWhen(new Date(sample.ts*1000),'ts');
      tooltip.textContent=`${stamp} · ↓ ${formatRate(sample.rx)} · ↑ ${formatRate(sample.tx)}`;
      tooltip.hidden=false;tooltip.style.left=(frac*100).toFixed(1)+'%';
      const cursor=plot.querySelector('[data-cursor]');
      if(cursor){cursor.setAttribute('x1',(frac*680).toFixed(1));cursor.setAttribute('x2',(frac*680).toFixed(1));cursor.setAttribute('visibility','visible');}
    });
    svg?.addEventListener('pointerleave',()=>{
      if(tooltip)tooltip.hidden=true;
      plot.querySelector('[data-cursor]')?.setAttribute('visibility','hidden');
    });
  }

  // Load levels. 70 % and 90 % are the points where a person should start to care about a resource.
  const levelOf = (pct) => pct >= 90 ? 'crit' : pct >= 70 ? 'warn' : 'ok';
  const levelLabel = {ok: translate?'Normal':'Норма', warn: translate?'High':'Высокая', crit: translate?'Critical':'Критично'};
  const rank = {ok:0, warn:1, crit:2};
  function setLevel(key, pct) {
    const tile = main.querySelector(`[data-kpi="${key}"]`);
    if (!tile || !Number.isFinite(pct)) return;
    const level = levelOf(pct);
    tile.dataset.level = level;
    const chip = tile.querySelector('[data-kpi-level]');
    if (chip) chip.textContent = levelLabel[level];
    tilePct[key] = pct;
  }
  function setStatus(state, title, sub) {
    if (!strip) return;
    strip.dataset.state = state;
    // Only touch the text when it changed: the block is a live region and must not repeat itself every 5 s.
    for (const [id, value] of [['fleet-title', title], ['fleet-sub', sub]]) {
      const el = byId(id);
      if (el && value !== null && el.textContent !== value) el.textContent = value;
    }
  }
  const portWarnings = new Map();
  function updateStatus() {
    if (!strip || failures >= 3) return;
    const total = Number(strip.dataset.serversTotal);
    if (!total) return;
    const down = [...running].filter(([, up]) => !up).map(([name]) => name);
    let worst = null;
    for (const [key, pct] of Object.entries(tilePct)) {
      if (!worst || pct > worst.pct) worst = {key, pct, level: levelOf(pct),
        name: main.querySelector(`[data-kpi="${key}"] .host-kpi-heading span`)?.textContent || key};
    }
    const load = byId('fleet-load');
    if (load && worst) {
      load.dataset.level = worst.level;
      load.textContent = worst.level === 'ok' ? (translate?'Normal':'В норме') : `${worst.name} ${Math.round(worst.pct)}%`;
    }
    if (!worst && !down.length && !portWarnings.size) return;
    const parts = [];
    if (down.length) parts.push((translate?'Stopped: ':'Остановлен: ') + down.join(', ') + '.');
    if (worst && worst.level !== 'ok') parts.push(`${worst.name}: ${Math.round(worst.pct)}%.`);
    if (portWarnings.size) parts.push(portWarnings.values().next().value);
    const level = worst ? worst.level : 'ok';
    if (level === 'crit') setStatus('crit', translate?'Critical load':'Критическая нагрузка', parts.join(' '));
    else if (level === 'warn' || down.length || portWarnings.size) setStatus('warn', translate?'Needs attention':'Нужно внимание', parts.join(' '));
    else setStatus('ok', translate?'All good':'Всё работает',
      translate?'All servers are running, load is normal.':'Все серверы запущены, нагрузка в норме.');
  }
  function drawPresence(name, connected, total) {
    const el = byId(name + '-presence');
    if (!el) return;
    if (!Number.isFinite(connected) || !Number.isFinite(total) || total <= 0) {el.hidden = true; return;}
    const shown = Math.min(total, 16);
    const on = total <= 16 ? connected : Math.round(connected / total * shown);
    el.replaceChildren(...Array.from({length: shown}, (_, i) => {
      const mark = document.createElement('i');
      if (i < on) mark.className = 'on';
      return mark;
    }));
    el.setAttribute('aria-label', translate ? `${connected} of ${total} clients online` : `Онлайн ${connected} из ${total} клиентов`);
    el.hidden = false;
  }

  function recordPct(key,used,total,detail) {
    if(!Number.isFinite(total) || total<=0)return;
    const percentage=100*Math.min(1,Math.max(0,used/total));
    text('host-'+key,percentage.toFixed(1)+'%');
    text('host-'+key+'-detail',detail || `${formatBytes(used)} / ${formatBytes(total)}`);
    const buf={ram,swap,disk}[key];append(buf,percentage);drawSmall(key,buf);setLevel(key,percentage);
  }

  async function poll() {
    if(updating || document.hidden)return;
    updating=true;
    try {
      const r=await fetch('/api/overview/telemetry',{cache:'no-store',credentials:'same-origin'});
      if(!r.ok)throw Error('HTTP '+r.status);
      const data=await r.json(),now=Date.now()/1000;
      if(Number.isFinite(data.mem_total)&&Number.isFinite(data.mem_available)&&data.mem_total>0)
        recordPct('ram',data.mem_total-data.mem_available,data.mem_total);
      if(Number.isFinite(data.swap_total)&&data.swap_total>=0&&Number.isFinite(data.swap_free)) {
        if(data.swap_total===0){text('host-swap','0%');text('host-swap-detail',translate?'Not configured':'Не используется');append(swap,0);drawSmall('swap',swap);setLevel('swap',0);}
        else recordPct('swap',data.swap_total-data.swap_free,data.swap_total);
      }
      if(Number.isFinite(data.disk_total)&&data.disk_total>0&&Number.isFinite(data.disk_free))
        recordPct('disk',data.disk_total-data.disk_free,data.disk_total);
      if(Number.isFinite(data.uptime))text('host-uptime',formatDuration(data.uptime));
      if(Number.isFinite(data.panel_rss))text('host-panel-ram',formatBytes(data.panel_rss));
      if(Number.isFinite(data.tcp_established))text('host-tcp',data.tcp_established);
      if(Number.isFinite(data.udp_sockets))text('host-udp',data.udp_sockets);
      if(Number.isFinite(data.tcp_established)&&Number.isFinite(data.udp_sockets)) {
        const value=data.tcp_established+data.udp_sockets;
        text('host-sockets-total',value);append(sockets,value);drawSmall('socket',sockets);
      }
      if(data.uplink){text('wan-interface',data.uplink);}
      if(Number.isFinite(data.wan_rx))text('wan-rx-total',formatBytes(data.wan_rx));
      if(Number.isFinite(data.wan_tx))text('wan-tx-total',formatBytes(data.wan_tx));
      if(previousHost && Number.isFinite(data.cpu_total) && Number.isFinite(data.cpu_idle)) {
        const delta=data.cpu_total-previousHost.cpu_total,idle=data.cpu_idle-previousHost.cpu_idle;
        if(delta>0&&idle>=0){const pct=100*Math.min(1,Math.max(0,1-idle/delta));text('host-cpu',pct.toFixed(1)+'%');
          text('host-cpu-detail',(data.cpu_count||'—')+(translate?' logical CPUs':' логических CPU'));
          append(cpu,pct);drawSmall('cpu',cpu);setLevel('cpu',pct);}
      }
      if(previousHost && previousAt && data.uplink===previousHost.uplink &&
         Number.isFinite(data.wan_rx)&&Number.isFinite(data.wan_tx)) {
        const seconds=now-previousAt;
        if(seconds>0 && data.wan_rx>=previousHost.wan_rx && data.wan_tx>=previousHost.wan_tx) {
          const rx=(data.wan_rx-previousHost.wan_rx)/seconds,tx=(data.wan_tx-previousHost.wan_tx)/seconds;
          text('wan-rx-rate',formatRate(rx));text('wan-tx-rate',formatRate(tx));
          append(live.get('wan'),{ts:now,rx,tx});
        }
      }
      let online=0,known=0,upCount=0;
      for(const value of data.instances || []) {
        const name=value.interface;
        if(!live.has(name))continue;
        running.set(name,Boolean(value.running));
        const warning = main.querySelector(`[data-awg-instance="${name}"] [data-port-warning]`);
        if (warning) {
          const issue = value.running && value.port_warning;
          warning.hidden = !issue;
          warning.querySelector('b').textContent = issue ? issue.label : '';
          if (issue) portWarnings.set(name,issue.detail);
          else portWarnings.delete(name);
        }
        if(value.running)upCount++;
        if(Number.isFinite(value.connected)){online+=value.connected;known+=value.clients;}
        if(Number.isFinite(value.rx))text(name+'-rx-total',formatBytes(value.rx));
        if(Number.isFinite(value.tx))text(name+'-tx-total',formatBytes(value.tx));
        if(Number.isFinite(value.connected)){text(name+'-connected',`${value.connected} / ${value.clients}`);drawPresence(name,value.connected,value.clients);}
        if(Number.isFinite(value.uptime))text(name+'-uptime',formatDuration(value.uptime));
        const old=previous.get(name);
        if(old && Number.isFinite(value.rx)&&Number.isFinite(value.tx) &&
           Number.isFinite(old.rx)&&Number.isFinite(old.tx)&& now>old.ts &&
           value.rx>=old.rx && value.tx>=old.tx) {
          const seconds=now-old.ts,rx=(value.rx-old.rx)/seconds,tx=(value.tx-old.tx)/seconds;
          text(name+'-rx-rate',formatRate(rx));text(name+'-tx-rate',formatRate(tx));
          append(live.get(name),{ts:now,rx,tx});
        }
        previous.set(name,{rx:value.rx,tx:value.tx,ts:now});
      }
      if(strip && running.size){
        strip.dataset.serversUp=String(upCount);
        text('fleet-servers',`${upCount} ${translate?'of':'из'} ${strip.dataset.serversTotal}`);
        if(known)text('fleet-clients',`${online} ${translate?'of':'из'} ${known}`);
      }
      failures=0;updateStatus();
      previousHost=data;previousAt=now;
      redraw();
    } catch(_) {
      /* Keep last known readings, don't substitute demo data. After three misses say so instead of looking healthy. */
      failures++;
      if(failures>=3){
        setStatus('unknown',translate?'No connection to the panel':'Нет связи с панелью',
          translate?'Readings are not updating. Reload the page.':'Данные не обновляются. Обновите страницу.');
        for(const tile of main.querySelectorAll('.host-kpi[data-level=""]'))tile.dataset.level='na';
      }
    }
    finally{updating=false;}
  }
  refreshHistory('15m');
  poll();window.setInterval(poll,5000);
  window.setInterval(()=>refreshHistory(currentWindow),60000);
})();

// Keep the current server tab in view and let the route map use the entire viewport.
(function(){
  for (const bar of document.querySelectorAll('.server-tabs,.maint-tabs,.cp-tabs')) {
    const active = bar.querySelector('.active,.is-active,[aria-current=page]');
    if (active && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = active.offsetLeft - bar.offsetLeft - (bar.clientWidth - active.offsetWidth) / 2;
  }
})();

// Client diagnostics. The server validates the IP, ownership and selected measurement pair again.
(function () {
  const input = document.getElementById('q-ip');
  if (input) {
    const hint = document.getElementById('q-hint');
    const initial = hint.textContent;
    function ipv4(text) {
      const parts = text.split('.');
      if (parts.length !== 4 || parts.some(s => !/^(0|[1-9]\d{0,2})$/.test(s) || +s > 255)) return null;
      return parts.reduce((value, s) => value * 256 + Number(s), 0);
    }
    function checkAddress() {
      const raw = input.value.trim(), value = ipv4(raw);
      const net = input.dataset.lans.split(',').find(cidr => {
        const [addr, bits] = cidr.split('/');
        const start = ipv4(addr), end = start + 2 ** (32 - Number(bits)) - 1;
        return value !== null && +bits >= 8 && start !== null && value >= start && value <= end &&
          (+bits >= 31 || (value !== start && value !== end));
      });
      input.setCustomValidity(!raw || net ? '' : input.dataset.outside);
      hint.textContent = !raw ? initial : net ? input.dataset.inside.replace('{net}', net) : input.dataset.outside;
    }
    input.addEventListener('input', checkAddress);
    checkAddress();
  }
  const dialog = document.getElementById('q-dialog');
  if (!dialog || document.querySelector('#trial-dialog[data-token]:not([data-token=""])')) return;
  const udp = dialog.querySelector('#link-udp');
  if (udp) {
    const button = dialog.querySelector('[form=link-udp]');
    const output = document.getElementById('link-result');
    let active;
    const stop = () => {
      if (!active || active.stopping) return;
      button.disabled = active.stopping = true;
      active.send('stop').catch(() => {});
    };
    window.addEventListener('pagehide',stop);
    udp.addEventListener('submit', async event => {
      event.preventDefault();
      if (active) return stop();
      const body = new URLSearchParams(new FormData(udp));
      body.set('token', Array.from(crypto.getRandomValues(new Uint8Array(16)),
        n => n.toString(16).padStart(2, '0')).join(''));
      const controller = new AbortController();
      async function send(phase) {
        const payload = new URLSearchParams(body);
        payload.set('phase', phase);
        const response = await fetch(udp.action, {method:'POST', body:payload, cache:'no-store',
          signal:controller.signal, keepalive:phase==='stop'});
        if (!response.ok) throw new Error();
        return response.json();
      }
      active = {send,stopping:false};
      const timeout = setTimeout(() => controller.abort(), 44000);
      button.textContent = udp.dataset.stop;
      function display(data) {
        const doc = new DOMParser().parseFromString(data.html, 'text/html');
        output.replaceChildren(...Array.from(doc.body.childNodes));
      }
      let poll;
      async function update() {
        try {
          const data = await send('progress');
          if (!controller.signal.aborted && data.status==='running') {
            display(data);
            if (active.stopping) await send('stop');
          }
        } catch { /* The full check can still finish. */ }
        if (!controller.signal.aborted) poll = setTimeout(update, 1300);
      }
      poll = setTimeout(update, 900);
      try {
        display(await send('start'));
      } catch {
        output.textContent = udp.dataset.fail;
      } finally {
        clearTimeout(poll);
        clearTimeout(timeout);
        controller.abort();
        active = null;
        button.textContent = udp.dataset.again;
        button.disabled = false;
      }
    });
  }
  const form = dialog.querySelector('#q-history');
  if (form) {
    const boxes = Array.from(form.querySelectorAll('input[type=checkbox]'));
    const button = dialog.querySelector('[form=q-history]');
    function choose() {
      const checked = boxes.filter(item => item.checked);
      button.disabled = checked.length !== 2;
      for (const link of dialog.querySelectorAll('.q-pages a')) {
        const url = new URL(link.href);
        if (checked.length === 1) url.searchParams.set('keep', checked[0].value);
        else url.searchParams.delete('keep');
        link.href = url.href;
      }
      for (const box of boxes) {
        box.disabled = !box.checked && (checked.length >= 2 ||
          (checked.length === 1 && checked[0].dataset.group !== box.dataset.group));
      }
    }
    form.addEventListener('change', choose);
    choose();
  }
  const route = dialog.querySelector('#q-route');
  if (route) {
    const from = route.elements.source, to = route.elements.destination;
    function updatePair() {
      if (from.value === to.value) to.value = '';
      for (const option of to.options) option.disabled = option.value === from.value;
    }
    const button = dialog.querySelector('.btn-primary[form=q-route]');
    const extend = dialog.querySelector('#q-more');
    const search = route.querySelector('[type=search]');
    const choices = route.querySelector('.cp-choices');
    function list() {
      choices.replaceChildren();
      for (const option of to.options) {
        if (!option.value || option.disabled || !option.text.toLowerCase().includes(search.value.trim().toLowerCase())) continue;
        const pick = document.createElement('button');
        pick.type = 'button';
        pick.textContent = option.text;
        pick.setAttribute('aria-pressed',String(option.selected));
        pick.addEventListener('click',() => {
          to.value = option.value;
          to.dispatchEvent(new Event('change',{bubbles:true}));
          to.focus();
        });
        choices.append(pick);
      }
      choices.hidden = false;
    }
    search.addEventListener('input',list);
    search.addEventListener('focus',list);
    search.addEventListener('keydown',e => {
      if (e.key === 'Escape') choices.hidden = true;
      if (e.key === 'Enter') {e.preventDefault();choices.firstElementChild?.click();}
    });
    const output = dialog.querySelector('#q-route-results');
    const intro = output.firstElementChild.cloneNode(true);
    const labels = route.dataset;
    const last = route.querySelector('#cp-last');
    const storageKey = 'awg31.pair.' + labels.prefix;
    // Keep selections made before the deferred script loads. Firefox may also
    // restore the last selection itself, in which case we still show its reset link.
    const initialSource = from.value;
    const choice = select => select.selectedOptions[0]?.dataset.choice;
    const url = new URL(location.href);
    if (!url.searchParams.has('destination') && !url.searchParams.has('source')) {
      try {
        const ids = JSON.parse(sessionStorage.getItem(storageKey));
        if (Array.isArray(ids) && ids.length === 2 && ids.every(v => typeof v==='string')) {
          const [a,b] = [from,to].map((select,i) => [...select.options].find(o => o.dataset.choice === ids[i]));
          if (a && b && a.value !== b.value && (!to.value || to.value===b.value) &&
              (a.value===initialSource || dialog.closest('#mx-dialog'))) {
            from.value = a.value;
            to.value = b.value;
            last.hidden = false;
          }
        }
      } catch { /* Storage is optional. */ }
    }
    last.querySelector('button').addEventListener('click',() => {
      if (active) return;
      try { sessionStorage.removeItem(storageKey); } catch { /* Private tab. */ }
      from.value = initialSource;
      to.value = '';
      to.dispatchEvent(new Event('change',{bubbles:true}));
    });
    let active;
    updatePair();
    button.disabled = !from.value || !to.value;
    route.addEventListener('change', event => {
      if (event.target !== from && event.target !== to) return;
      last.hidden = true;
      updatePair();
      choices.hidden = true;
      search.value = '';
      output.replaceChildren(intro.cloneNode(true));
      extend.hidden = true;
      button.disabled = !from.value || !to.value;
      button.textContent = labels.start;
    });
    dialog.closest('dialog')?.addEventListener('close', () => active?.abort());
    route.addEventListener('submit', async event => {
      event.preventDefault();
      if (active || !from.value || !to.value || from.value === to.value) return;
      const token = Array.from(crypto.getRandomValues(new Uint8Array(16)), x => x.toString(16).padStart(2,'0')).join('');
      const observe = event.submitter === extend;
      const duration = observe ? 60 : 15;
      const target = labels.prefix+encodeURIComponent(from.value)+'/diagnostics/path';
      const formData = new URLSearchParams(new FormData(route));
      formData.set('token', token);
      const controller = new AbortController();
      active = controller;
      choices.hidden = extend.hidden = true;
      last.hidden = true;
      try { sessionStorage.setItem(storageKey,JSON.stringify([choice(from),choice(to)])); }
      catch { /* Checking still works without browser storage. */ }
      search.disabled = from.disabled = to.disabled = button.disabled = true;
      button.textContent = labels.busy;
      const progress = dialog.querySelector('#q-progress').content.firstElementChild.cloneNode(true);
      progress.querySelector('progress').max = duration;
      const ips = [from,to].map(s => s.selectedOptions[0].dataset.ip);
      progress.querySelector('small').textContent = labels.only.replace('{a}', ips[0]).replace('{b}', ips[1]);
      if (observe) {
        progress.querySelector('b').textContent = dialog.querySelector('#q-progress').dataset.more;
        output.querySelectorAll('[data-observation]').forEach(node => node.remove());
        output.append(progress);
      } else output.replaceChildren(progress);
      const started = performance.now();
      function tick() {
        const elapsed = Math.min(duration, Math.floor((performance.now() - started)/1000));
        progress.querySelector('progress').value = elapsed;
        progress.querySelector('.q-label').textContent = elapsed === duration ? labels.finish : labels.wait.replace('{n}',duration-elapsed);
      }
      tick();
      const timer = setInterval(tick, 1000);
      const timeout = setTimeout(() => controller.abort(), (duration+20)*1000);
      async function request(phase) {
        const body = new URLSearchParams(formData);
        body.set('phase', phase);
        const response = await fetch(target, {method:'POST', body, cache:'no-store', signal:controller.signal});
        if (!response.ok) throw new Error();
        return response.json();
      }
      function display(data, pending) {
        const doc = new DOMParser().parseFromString(data.html, 'text/html');
        if (observe) {
          progress.remove();
          for (const item of Array.from(doc.body.children)) {
            item.dataset.observation = '';
            output.append(item);
          }
        } else output.replaceChildren(...Array.from(doc.body.children));
        extend.hidden = pending || !data.extend;
        if (pending) output.append(progress);
      }
      let poll;
      async function partial() {
        try {
          const data = await request('progress');
          if (controller.signal.aborted) return;
          if (data.status === 'running') {
            display(data, true);
            return;
          }
        } catch { /* The final response is independent of intermediate updates. */ }
        if (!controller.signal.aborted && performance.now()-started < 14500) poll = setTimeout(partial, 1600);
      }
      if (!observe) poll = setTimeout(partial, 2400);
      try {
        display(await request(observe?'observe':'check'), false);
      } catch {
        output.textContent = labels.error;
      } finally {
        clearTimeout(poll);
        clearInterval(timer);
        clearTimeout(timeout);
        controller.abort();
        active = null;
        search.disabled = from.disabled = to.disabled = button.disabled = false;
        button.textContent = labels.again;
      }
    });
  }
})();

// The controller owns the trial and rollback. This dialog only observes or stops it.
(function () {
  const dialog = document.getElementById('trial-dialog');
  if (!dialog) return;
  const find = selector => dialog.querySelector(selector);
  const confirm = find('#trial-confirm'), start = find('#trial-start'), stop = find('#trial-stop');
  const alert = find('[role=alert]'), data = dialog.dataset;
  let token = data.token, timer, sequence = 0;
  function show() {
    if (!dialog.open) dialog.showModal();
  }
  function progress(state) {
    for (const el of dialog.querySelectorAll('[data-before]')) el.hidden = true;
    for (const el of dialog.querySelectorAll('[data-during]')) el.hidden = false;
    find('#trial-size').textContent = state.size ? data.testing.replace('{size}', state.size) : '…';
    find('progress').value = state.sent || 0;
    find('#trial-sent').textContent = data.of.replace('{n}', state.sent || 0);
    find('#trial-best').textContent = state.best ? data.upto.replace('{size}', state.best) : '—';
    const seconds = state.remaining;
    find('#trial-clock').textContent = Number.isFinite(seconds)
      ? [Math.floor(seconds / 60), seconds % 60].map(n => String(n).padStart(2, '0')).join(':') : '—';
  }
  function warn(message) {
    alert.hidden = false;
    alert.textContent = message;
  }
  async function send(trial) {
    clearTimeout(timer);
    const current = ++sequence;
    const body = new URLSearchParams({trial, token, csrf: find('[name=csrf]').value});
    if (trial === 'start') {
      if (!confirm.checked || token) return;
      start.disabled = confirm.disabled = true;
      body.set('confirmed', 'yes');
      body.set('original', start.dataset.original);
      body.set('ip', start.dataset.ip);
      body.set('peer_id', start.dataset.peer);
    }
    if (trial === 'stop') stop.disabled = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(data.path, {method: 'POST', body, signal: controller.signal, cache: 'no-store'});
      const state = await response.json();
      if (sequence !== current) return;
      if (trial === 'start' && ['busy', 'offline'].includes(state.status)) {
        confirm.disabled = confirm.checked = false;
        warn(data[state.status]);
        return;
      }
      if (!response.ok || !state.id || (token && token !== state.id)) throw new Error();
      token = state.id;
      alert.hidden = true;
      stop.disabled = false;
      if (!['starting', 'running'].includes(state.status)) {
        const url = new URL(location.href);
        url.hash = 'mtu';
        history.replaceState(null, '', url);
        location.reload();
        return;
      }
      progress(state);
      timer = setTimeout(() => send('status'), 1000);
    } catch {
      if (sequence !== current) return;
      warn(data.unknown);
      stop.disabled = false;
      find('#trial-clock').textContent = '—';
      if (token) timer = setTimeout(() => send('status'), 3000);
    } finally {
      clearTimeout(timeout);
    }
  }
  for (const button of document.querySelectorAll('[data-trial-open]')) {
    button.addEventListener('click', show);
  }
  confirm.checked = false;
  confirm.addEventListener('change', () => { start.disabled = !confirm.checked; });
  dialog.addEventListener('close', () => {
    confirm.checked = false;
    start.disabled = true;
  });
  start.addEventListener('click', () => send('start'));
  stop.addEventListener('click', () => send('stop'));
  if (token) {
    progress({});
    show();
    send('status');
  }
})();

// Modal dialogs for adding clients (single and batch) and reserving IPs.
(function(){
  const modals = {};
  for (const dialog of document.querySelectorAll('dialog.awg-modal')) {
    modals[dialog.id] = dialog;
  }
  // Open buttons
  for (const btn of document.querySelectorAll('[data-modal-open]')) {
    btn.addEventListener('click', () => {
      const id = btn.dataset.modalOpen;
      const dialog = modals[id];
      if (dialog) {
        if (id === 'rename-client-modal') {
          const form = dialog.querySelector('form');
          form.elements.namedItem('name').value = btn.dataset.name;
          form.elements.identity.value = btn.dataset.identity;
          form.elements.new_name.value = btn.dataset.name;
          dialog.querySelector('#rename-current').textContent = btn.dataset.name;
          dialog.querySelector('#rename-ip').textContent = btn.dataset.ip;
          dialog.querySelector('#rename-server').textContent = btn.dataset.server;
          form.action = form.getAttribute('action').replace(/^\/servers\/[^/]+/, '/servers/' + btn.dataset.server);
        }
        btn.closest('details')?.removeAttribute('open');      // a menu item: the menu closes behind the dialog
        dialog.showModal();
        const firstInput = dialog.querySelector('input:not([type=hidden]), textarea');
        if (firstInput) firstInput.focus();
      }
    });
  }
  const params = new URLSearchParams(location.search);
  if (params.has('new_ip') && modals['add-client-modal'] && !document.body.classList.contains('role-viewer')) {
    document.querySelector('[data-modal-open="add-client-modal"]')?.click();
  }
  if (['batch-client-modal', 'bulk-routing-modal', 'mon-batch'].includes(params.get('open')) && modals[params.get('open')] && !document.body.classList.contains('role-viewer')) {
    // After every other script: the dialogs read the picked clients when their button is pressed.
    window.addEventListener('load', () => { document.querySelector(`[data-modal-open="${params.get('open')}"]`)?.click(); history.replaceState(null, '', location.pathname); });
  }
  // Close on backdrop click and close button
  for (const dialog of Object.values(modals)) {
    dialog.addEventListener('click', (e) => {
      if (e.target === dialog || e.target.closest('.modal-close')) {
        dialog.close();
      }
    });
  }
})();

// Batch creation answers with a ZIP. A plain form submit would save the file and
// leave the page showing the old client list, so the download is done here and
// the page is reloaded afterwards. Without JavaScript the form still works.
(function(){
  const form=document.querySelector('form[data-batch-download]');
  if(!form||!window.fetch||!window.URL)return;
  form.addEventListener('submit',async event=>{
    if(form.dataset.nativeSubmit==='1') { delete form.dataset.nativeSubmit; return; }
    event.preventDefault();
    const button=form.querySelector('button[type="submit"]');
    if(button)button.disabled=true;
    try{
      const reply=await fetch(form.action,{method:'POST',body:new URLSearchParams(new FormData(form)),credentials:'same-origin'});
      const type=reply.headers.get('content-type')||'';
      if(!reply.ok||!type.startsWith('application/zip')){
        // An error page: show it as it is.
        const text=await reply.text();
        document.open();document.write(text);document.close();
        return;
      }
      const name=((reply.headers.get('content-disposition')||'').match(/filename="([^"]+)"/)||[])[1]||'clients.zip';
      const url=URL.createObjectURL(await reply.blob());
      const link=document.createElement('a');
      link.href=url;link.download=name;document.body.appendChild(link);link.click();link.remove();
      window.setTimeout(()=>{
        URL.revokeObjectURL(url);
        // Reloading the document also destroys the now-inert modal.
        window.location.reload();
      },800);
    }catch(_){
      if(button)button.disabled=false;
      // Keep requestSubmit(): the CSRF/confirmation handlers still run.
      form.dataset.nativeSubmit='1';
      form.requestSubmit();          // network trouble before any answer: plain submit
    }
  });
})();

// Telegram block: token visibility, group switches with counters, custom schedule.
(() => {
  'use strict';
  for (const button of document.querySelectorAll('[data-reveal]')) {
    button.addEventListener('click', () => {
      const input = document.getElementById(button.dataset.reveal);
      if (!input) return;
      input.type = input.type === 'password' ? 'text' : 'password';
      button.classList.toggle('is-active', input.type === 'text');
    });
  }
  for (const card of document.querySelectorAll('[data-tg-group]')) {
    const all = card.querySelector('[data-tg-all]');
    const items = [...card.querySelectorAll('[data-tg-event]')];
    const count = card.querySelector('[data-tg-count]');
    const update = () => {
      const on = items.filter((item) => item.checked).length;
      if (count) count.textContent = `${on}/${items.length}`;
      if (all) { all.checked = on === items.length; all.indeterminate = on > 0 && on < items.length; }
      card.classList.toggle('is-off', on === 0);
    };
    all?.addEventListener('change', () => { items.forEach((item) => { item.checked = all.checked; }); update(); });
    items.forEach((item) => item.addEventListener('change', update));
    update();
  }
  const schedule = document.querySelector('[data-tg-schedule]');
  const custom = document.querySelector('[data-tg-custom]');
  if (schedule && custom) {
    const field = custom.querySelector('input');
    const sync = () => {
      const on = schedule.value === 'custom';
      custom.hidden = !on;
      if (field) field.required = on;
    };
    schedule.addEventListener('change', () => { sync(); if (schedule.value === 'custom') field?.focus(); });
    sync();
  }
})();

// Maintenance → Logs: refresh the journal every 5 seconds while the box is ticked.
(() => {
  'use strict';
  // 1.19: the feed is fetched as the page itself, so the filters and the words stay the panel's own.
  const auto = document.querySelector('[data-logs-auto]');
  if (!auto) return;
  let timer = null;
  const stop = () => { clearInterval(timer); timer = null; };
  const load = async () => {
    const old = document.querySelector('[data-log-live]');
    if (document.hidden || document.querySelector('dialog[open]') || old.querySelector('details[open]')) return;
    try {
      const reply = await fetch(location.href, {cache: 'no-store'});
      const fresh = reply.ok && new DOMParser().parseFromString(await reply.text(), 'text/html').querySelector('[data-log-live]');
      if (!fresh) throw new Error(String(reply.status));
      old.replaceWith(document.adoptNode(fresh));
    } catch { auto.checked = false; stop(); }
  };
  auto.addEventListener('change', () => { stop(); if (auto.checked) { load(); timer = setInterval(load, 10000); } });
})();

// Clients table: sort by any column; a second click reverses; the choice is remembered in this browser.
(() => {
  'use strict';
  const body = document.querySelector('[data-sortable-clients]');
  if (!body) return;
  const table = body.closest('table');
  const buttons = [...table.querySelectorAll('[data-sort-key]')];
  const ipValue = (ip) => (ip || '').split('.').reduce((sum, part) => sum * 256 + (Number(part) || 0), 0);
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
  const value = {
    name: (row) => row.dataset.name || '',
    server: (row) => row.dataset.server || '',
    ip: (row) => ipValue(row.dataset.ip),
    presence: (row) => Number(row.dataset.handshake || 0),
    // Enabled before disabled, then the most recent handshake first.
    status: (row) => Number(row.dataset.enabled || 0) * 1e12 + Number(row.dataset.handshake || 0),
    traffic: (row) => Number(row.dataset.traffic || 0),
  };
  let saved = null;
  try { saved = JSON.parse(window.localStorage.getItem('awg31.clientSort') || 'null'); } catch (error) { saved = null; }
  const apply = (key, direction, remember) => {
    const read = value[key];
    if (!read) return;
    const rows = [...body.querySelectorAll('tr.client-row')];
    rows.sort((a, b) => {
      const x = read(a), y = read(b);
      const order = typeof x === 'string' ? collator.compare(x, y) : x - y;
      return (direction === 'desc' ? -order : order) || collator.compare(a.dataset.name || '', b.dataset.name || '');
    });
    rows.forEach((row) => body.appendChild(row));
    for (const button of buttons) {
      const cell = button.closest('th');
      const active = button.dataset.sortKey === key;
      cell.setAttribute('aria-sort', active ? (direction === 'asc' ? 'ascending' : 'descending') : 'none');
      cell.classList.toggle('is-sorted', active);
      cell.classList.toggle('is-desc', active && direction === 'desc');
    }
    if (remember) {
      try { window.localStorage.setItem('awg31.clientSort', JSON.stringify({ key, direction })); } catch (error) { /* private mode */ }
    }
  };
  for (const button of buttons) {
    button.addEventListener('click', () => {
      const cell = button.closest('th');
      const key = button.dataset.sortKey;
      // Names and addresses start A→Z; presence, access and traffic start with the busiest.
      const first = ['name', 'server', 'ip'].includes(key) ? 'asc' : 'desc';
      const direction = cell.classList.contains('is-sorted') ? (cell.classList.contains('is-desc') ? 'asc' : 'desc') : first;
      apply(key, direction, true);
    });
  }
  if (saved && value[saved.key]) apply(saved.key, saved.direction === 'desc' ? 'desc' : 'asc', false);
})();

// Extra [Interface] lines: the «Insert a template ▾» menu and the bulk form.
(() => {
  for (const item of document.querySelectorAll('[data-extra-target]')) {
    item.addEventListener('click', () => {
      const area = document.getElementById(item.dataset.extraTarget);
      if (!area) return;
      const text = item.dataset.extraText || '';
      const current = area.value.replace(/\s+$/, '');
      // Templates overlap (the gateway already has NAT and MSS clamping):
      // only the commands that are not in the field yet are added.
      const norm = line => {
        const at = line.indexOf('=');
        return at < 0 ? line.trim() : line.slice(0, at).trim().toLowerCase() + '=' + line.slice(at + 1).trim();
      };
      const have = new Set(current.split('\n').filter(l => l.trim() && !l.trim().startsWith('#')).map(norm));
      // A template is blocks set apart by blank lines, each with its own comment: a block goes in with
      // its comment and only its new commands, and a block whose commands are all there is left out.
      const blocks = text.split(/\n\s*\n/).map(block => {
        const lines = block.split('\n');
        const fresh = lines.filter(l => !l.startsWith('#') && !have.has(norm(l)));
        return fresh.length ? [...lines.filter(l => l.startsWith('#')), ...fresh].join('\n') : '';
      }).filter(Boolean);
      if (blocks.length) {
        const added = blocks.join('\n\n');
        area.value = current ? current + '\n\n' + added : added;
      }
      area.rows = Math.min(14, Math.max(area.rows, area.value.split('\n').length + 1));
      item.closest('details')?.removeAttribute('open');
      area.focus();
      area.setSelectionRange(area.value.length, area.value.length);
      area.scrollLeft = 0;   // long commands: keep the start of the lines in view
      area.dispatchEvent(new Event('input', { bubbles: true }));
    });
  }
  document.addEventListener('click', event => {
    for (const menu of document.querySelectorAll('details.extra-menu[open]')) {
      if (!menu.contains(event.target)) menu.removeAttribute('open');
    }
  });
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape') return;
    for (const menu of document.querySelectorAll('details.extra-menu[open]')) {
      menu.removeAttribute('open');
      menu.querySelector('summary')?.focus();
      event.preventDefault();
      event.stopPropagation();
    }
  }, true);
  const isRu = document.documentElement.lang === 'ru';
  const selected = () => [...document.querySelectorAll('.peer-select:checked')].map(x => x.value);
  for (const form of document.querySelectorAll('form[data-bulk-names]')) {
    const count = form.querySelector('[data-bulk-names-count]');
    const dialog = form.closest('dialog');
    const refresh = () => {
      const names = selected();
      if (count) count.textContent = (isRu ? 'Клиенты: ' : 'Clients: ') + (names.join(', ') || '—');
    };
    dialog?.addEventListener('close', refresh);
    document.querySelector(`[data-modal-open="${dialog?.id}"]`)?.addEventListener('click', refresh);
    form.addEventListener('submit', event => {
      form.querySelectorAll('input[data-bulk-name]').forEach(x => x.remove());
      const names = selected();
      if (!names.length) { event.preventDefault(); return; }
      for (const name of names) {
        const input = document.createElement('input');
        input.type = 'hidden'; input.name = 'names'; input.value = name; input.dataset.bulkName = '1';
        form.append(input);
      }
    });
  }
})();

// Update from the panel: follow the run while the panel itself restarts.
(() => {
  const box = document.getElementById('update-progress');
  if (!box) return;
  const log = document.getElementById('update-log');
  const label = box.querySelector('[data-update-label]');
  const reload = box.querySelector('[data-update-reload]');
  const startVersion = box.dataset.updateVersion || '';
  let active = box.dataset.updateRunning === '1' || box.dataset.updateStatus === 'running';
  let misses = 0;
  const show = (status, text) => {
    label.className = 'update-state is-' + status;
    label.textContent = text;
  };
  const scroll = () => { if (log) log.scrollTop = log.scrollHeight; };
  scroll();
  if (!active) return;
  const tick = async () => {
    try {
      // 0.47.2: a request that hangs while the panel restarts (a proxy may hold it for minutes) is given up after 8 s.
      const stop = new AbortController();
      const timer = setTimeout(() => stop.abort(), 8000);
      let reply;
      try {
        reply = await fetch('/api/update-status', { headers: { Accept: 'application/json' }, cache: 'no-store', credentials: 'same-origin', signal: stop.signal });
      } finally { clearTimeout(timer); }
      if (reply.status === 401) { window.location.reload(); return; }
      if (!reply.ok) throw new Error(String(reply.status));
      const data = await reply.json();
      misses = 0;
      if (log && typeof data.log === 'string' && data.log !== log.textContent) { log.textContent = data.log; scroll(); }
      const status = (data.state && data.state.status) || 'running';
      if (data.running || status === 'running') {
        show('running', box.dataset.textRunning);
      } else {
        show(status, status === 'ok' ? box.dataset.textOk : box.dataset.textFailed);
        if (reload) reload.hidden = false;
        // A new version of the panel is serving now: load its page.
        if (status === 'ok' && data.version && data.version !== startVersion) setTimeout(() => window.location.reload(), 2500);
        return;
      }
    } catch (error) {
      misses += 1;
      show('running', box.dataset.textRestarting);         // the panel is restarting: keep asking
      if (misses > 300) return;
    }
    setTimeout(tick, 2000);
  };
  setTimeout(tick, 1500);
})();

// 0.17: save a text field as a file (the router script) and a busy label on long checks.
(() => {
  'use strict';
  for (const btn of document.querySelectorAll('[data-download-from]')) {
    btn.addEventListener('click', () => {
      const source = document.getElementById(btn.dataset.downloadFrom);
      if (!source) return;
      const url = URL.createObjectURL(new Blob([source.value], {type: 'text/x-sh'}));
      const link = document.createElement('a');
      link.href = url; link.download = btn.dataset.downloadName || 'download.txt';
      document.body.appendChild(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }
  for (const form of document.querySelectorAll('.mtu-options form.nm-stack')) {
    form.addEventListener('submit', () => {
      form.querySelector('[role="status"]').hidden = false;
      // Keep the submitter enabled until its mode has been included in the POST.
      setTimeout(() => { for (const button of form.querySelectorAll('button')) button.disabled = true; }, 0);
    });
  }
  for (const btn of document.querySelectorAll('button[data-busy-text]')) {
    const form = btn.form;
    if (!form) continue;
    form.addEventListener('submit', () => {
      // After the submit has started: disabling earlier would drop the button from the request.
      setTimeout(() => { btn.disabled = true; btn.textContent = btn.dataset.busyText; }, 0);
    });
  }
})();

// 0.18: the "random subnet" box (remembered in this browser) and the custom masking profile fields.
(() => {
  'use strict';
  for (const box of document.querySelectorAll('input[data-random-subnet]')) {
    const field = document.getElementById(box.dataset.randomSubnet);
    const sync = () => { if (field) { field.disabled = box.checked; field.required = !box.checked; } };
    try { box.checked = localStorage.getItem('awg31-random-subnet') === '1'; } catch (_) { /* storage blocked */ }
    sync();
    box.addEventListener('change', () => {
      sync();
      try { localStorage.setItem('awg31-random-subnet', box.checked ? '1' : '0'); } catch (_) { /* storage blocked */ }
    });
  }
  for (const select of document.querySelectorAll('select[data-mask-profile]')) {
    const custom = select.form && select.form.querySelector('[data-mask-custom]');
    const sync = () => { if (custom) custom.hidden = select.value !== 'custom'; };
    sync();
    select.addEventListener('change', sync);
  }
})();

// Passkeys (WebAuthn): sign-in on the login page, registration under Maintenance -> Security.
(() => {
  const toB64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const fromB64 = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4)), (c) => c.charCodeAt(0));
  const supported = window.isSecureContext && !!window.PublicKeyCredential && !!navigator.credentials;
  const say = (box, text) => { const out = box.querySelector('[data-passkey-status]'); if (out) { out.textContent = text || ''; out.hidden = !text; } };
  const post = async (url, body) => {
    const reply = await fetch(url, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    let data = {};
    try { data = await reply.json(); } catch (_) { /* not JSON */ }
    if (!reply.ok) throw new Error(data.error || `HTTP ${reply.status}`);
    return data;
  };
  const failed = (error) => error && error.name === 'NotAllowedError' ? '' : (error && error.message) || String(error);

  const login = document.querySelector('[data-passkey-login]');
  if (login && supported) {
    login.hidden = false;
    login.querySelector('[data-passkey-signin]').addEventListener('click', async () => {
      say(login, '');
      try {
        const options = await post(login.dataset.passkeyLogin + '/options', {});
        const credential = await navigator.credentials.get({publicKey: {
          challenge: fromB64(options.challenge), rpId: options.rpId, timeout: options.timeout,
          userVerification: options.userVerification, allowCredentials: []}});
        const response = credential.response;
        const done = await post(login.dataset.passkeyLogin, {
          id: credential.id, authenticatorData: toB64(response.authenticatorData), clientDataJSON: toB64(response.clientDataJSON),
          signature: toB64(response.signature), next: login.dataset.next || '/'});
        window.location.assign(done.next || '/');
      } catch (error) { say(login, failed(error)); }
    });
  }

  // 1.22: an action that needs the administrator's password asks for it in a dialog, where a passkey will do as well.
  // The passkey signs a question that the root helper made for this very action; the answer travels in the password's place.
  // Without scripts the field stays in the form.
  const guarded = [...document.querySelectorAll('form[data-confirm-op]')];
  for (const item of guarded) {
    if (item.querySelector('input[type=password][name=password]')) continue;
    const secret = document.createElement('input');          // the page has the field only for a browser without scripts
    secret.type = 'password'; secret.name = 'password'; secret.autocomplete = 'off';
    item.append(secret);
  }
  if (guarded.length) {
    const ru = document.documentElement.lang === 'ru', state = document.body.dataset.passkey || '';
    const glyph = (inner, size) => `<svg class="icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
    const dialog = document.createElement('dialog');
    dialog.className = 'confirm-dialog';
    dialog.setAttribute('aria-labelledby', 'confirm-dialog-title');
    dialog.innerHTML = `<form method="dialog"><h2 id="confirm-dialog-title">${glyph('<path d="M12 3 5 6v5c0 4.6 2.9 8.2 7 10 4.1-1.8 7-5.4 7-10V6l-7-3Z"/><path d="m9 12 2 2 4-4"/>', 20)}<span></span></h2><p data-text></p>` +
      `<button type="button" class="btn btn-primary" data-key>${glyph('<circle cx="8" cy="15" r="4"/><path d="m11 12 10-10m-5 5 3 3"/>', 16)}<span></span></button><div class="confirm-or"></div>` +
      '<label class="field"><span></span><input type="password" autocomplete="current-password"></label><p class="error-message" role="alert" data-error hidden></p><p data-hint></p>' +
      '<div class="confirm-buttons"><button type="button" class="btn btn-secondary" data-cancel></button><button type="submit" class="btn" data-password></button></div></form>';
    document.body.append(dialog);
    const part = (name) => dialog.querySelector(name), field = part('input'), keyed = state === 'ready' && supported;
    part('[data-key] span').textContent = ru ? 'Подтвердить ключом доступа' : 'Confirm with a passkey';
    part('.confirm-or').textContent = ru ? 'или' : 'or';
    part('.field span').textContent = ru ? 'Пароль администратора' : 'Administrator password';
    part('[data-cancel]').textContent = ru ? 'Отмена' : 'Cancel';
    part('[data-password]').textContent = keyed ? (ru ? 'Подтвердить паролем' : 'Confirm with the password') : (ru ? 'Подтвердить' : 'Confirm');
    part('[data-password]').classList.add(keyed ? 'btn-secondary' : 'btn-primary');
    part('[data-key]').hidden = part('.confirm-or').hidden = !keyed;
    part('[data-key]').classList.toggle('confirm-away', !keyed); part('.confirm-or').classList.toggle('confirm-away', !keyed);
    part('[data-hint]').hidden = state !== 'none' || !supported;
    part('[data-hint]').textContent = ru ? 'Добавьте ключ доступа в разделе «Доступ → Мой вход», и пароль вводить не придётся.' : 'Add a passkey in "Access → My sign-in" and you will not have to type the password.';
    let form = null, submitter = null, op = '';
    const complain = (text) => { part('[data-error]').textContent = text; part('[data-error]').hidden = !text; };
    const go = (secret) => {
      const target = form, button = submitter, input = target.querySelector('input[type=password][name=password]');
      dialog.close();
      input.value = secret;
      target.dataset.proven = '1';
      if (target.dataset.confirm) target.dataset.confirmed = '1';       // its text has been shown in this dialog
      button ? target.requestSubmit(button) : target.requestSubmit();
      setTimeout(() => { input.value = ''; delete target.dataset.proven; delete target.dataset.confirmed; });
    };
    part('form').addEventListener('submit', (event) => { event.preventDefault(); if (field.value) go(field.value); else field.focus(); });
    part('[data-cancel]').addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => { field.value = ''; });
    part('[data-key]').addEventListener('click', async () => {
      complain(''); part('[data-key]').disabled = true;
      try {
        const o = await post('/api/confirm', {csrf: document.body.dataset.csrf, op});
        const credential = await navigator.credentials.get({publicKey: {challenge: fromB64(o.challenge), rpId: o.rpId, timeout: o.timeout,
          userVerification: 'required', allowCredentials: o.keys.map((id) => ({type: 'public-key', id: fromB64(id)}))}});
        const answer = credential.response;
        if (dialog.open) go('awg31-passkey:' + JSON.stringify({id: credential.id, authenticatorData: toB64(answer.authenticatorData),
          clientDataJSON: toB64(answer.clientDataJSON), signature: toB64(answer.signature)}));
      } catch (error) {
        complain(failed(error) || (ru ? 'Ключ не подтвердил действие. Попробуйте ещё раз или введите пароль.' : 'The passkey did not confirm. Try again or type the password.'));
      }
      part('[data-key]').disabled = false;
    });
    for (const item of guarded) {
      const input = item.querySelector('input[type=password][name=password]');
      input.required = false;
      let box = input.closest('.field,.tg-password,.tg-row') || input;
      box.classList.add('confirm-away');
      if (box.parentElement !== item && [...box.parentElement.children].every((child) => child.classList.contains('confirm-away'))) box.parentElement.classList.add('confirm-away');
    }
    document.addEventListener('submit', (event) => {
      const target = event.target, button = event.submitter;
      if (!guarded.includes(target)) return;
      if (target.dataset.proven === '1') { delete target.dataset.proven; return; }
      const wanted = button?.dataset.confirmOp || (button?.hasAttribute('formaction') ? '' : target.dataset.confirmOp);
      const only = target.dataset.confirmWhen?.split(' ');
      if (!wanted || (!button?.dataset.confirmOp && only && !only.some((name) => target.elements[name] && target.elements[name].value !== target.elements[name].defaultValue))) return;
      event.preventDefault(); event.stopImmediatePropagation();
      form = target; submitter = button; op = wanted;
      // "Save" alone does not say what: the name of the section does.
      const said = button?.textContent.trim() || '', heading = target.closest('dialog,section')?.querySelector('h2,h3')?.textContent.trim();
      part('h2 span').textContent = (/^(Сохранить|Save)$/.test(said) || !said) && heading ? heading : said || (ru ? 'Подтверждение действия' : 'Confirm the action');
      part('[data-text]').textContent = button?.dataset.confirmSubmit || target.dataset.confirm || (ru ? 'Подтвердите, что это вы.' : 'Confirm that it is you.');
      complain('');
      dialog.showModal();
      (keyed ? part('[data-key]') : field).focus();
    }, true);
  }

  const register = document.querySelector('[data-passkey-register]');
  if (register) {
    const button = register.querySelector('[data-passkey-create]');
    if (!supported) {
      register.querySelector('.passkey-unsupported').hidden = false;
      if (button) button.disabled = true;
      return;
    }
    button.addEventListener('click', async () => {
      say(register, '');
      const password = register.querySelector('[name=passkey_password]');
      if (!password.value) { password.focus(); return; }
      const csrf = register.dataset.csrf;
      button.disabled = true;
      try {
        const o = await post(register.dataset.passkeyRegister + '/options', {csrf});
        const credential = await navigator.credentials.create({publicKey: {
          challenge: fromB64(o.challenge), rp: o.rp, user: {...o.user, id: fromB64(o.user.id)}, pubKeyCredParams: o.pubKeyCredParams,
          authenticatorSelection: o.authenticatorSelection, attestation: o.attestation, timeout: o.timeout,
          excludeCredentials: o.excludeCredentials.map((c) => ({type: c.type, id: fromB64(c.id)}))}});
        const done = await post(register.dataset.passkeyRegister, {
          csrf, name: register.querySelector('[name=passkey_name]').value, password: password.value,
          attestationObject: toB64(credential.response.attestationObject), clientDataJSON: toB64(credential.response.clientDataJSON)});
        window.location.assign(done.next);
      } catch (error) { say(register, failed(error)); }
      button.disabled = false;
    });
  }
})();

// 0.33.2: the client traffic. The tip and the line follow the pointer; the text was rendered by the server.
(() => {
  for (const chart of document.querySelectorAll('[data-ct]')) {
    const svg = chart.querySelector('svg'), tip = chart.querySelector('[data-ct-tip]');
    const bars = [...chart.querySelectorAll('.ct-bar')];
    if (!svg || !tip || !bars.length) continue;
    let last = null;
    const show = (event) => {
      const rect = svg.getBoundingClientRect();
      const index = Math.max(0, Math.min(bars.length - 1, Math.floor((event.clientX - rect.left) / rect.width * bars.length)));
      const bar = bars[index];
      if (bar !== last) { last?.classList.remove('is-hover'); bar.classList.add('is-hover'); last = bar; }
      tip.textContent = bar.dataset.tip || '';
      tip.hidden = false;
      const half = Math.min(tip.offsetWidth, rect.width) / 2, centre = (index + 0.5) / bars.length * rect.width;
      tip.style.left = `${Math.max(half, Math.min(rect.width - half, centre)).toFixed(1)}px`;
    };
    svg.addEventListener('pointermove', show);
    svg.addEventListener('pointerdown', show);
    svg.addEventListener('pointerleave', () => { tip.hidden = true; last?.classList.remove('is-hover'); last = null; });
  }
})();

// 0.34: client routing — the mode cards, service sets, countries by name, a calculation and an address check.
(() => {
  const form = document.querySelector('[data-route-form]');
  if (!form) return;
  const lang = form.dataset.lang === 'en' ? 'en' : 'ru';
  // The mode decides which fields matter; the CSS hides the rest.
  form.addEventListener('change', (event) => {
    if (event.target.name === 'routing_mode') form.dataset.mode = event.target.value;
  });

  // Service sets: a ticked box adds its sites and its network list, unticking removes them.
  const domains = form.querySelector('[data-route-domains]'), asns = form.querySelector('[data-route-asns]');
  const holder = form.querySelector('[data-service-lists]');
  const lines = (text) => text.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
  const services = [...form.querySelectorAll('[data-route-service]')];
  const serviceLists = () => new Set([...form.querySelectorAll('input[data-service-list]')].map((x) => x.value));
  const setServiceLists = (names) => {
    form.querySelectorAll('input[data-service-list]').forEach((x) => x.remove());
    for (const name of names) {
      const input = document.createElement('input');
      input.type = 'hidden'; input.name = 'routing_lists'; input.value = name; input.dataset.serviceList = '1';
      holder?.prepend(input);
    }
  };
  const syncServices = () => {
    const haveD = new Set(lines(domains.value.toLowerCase())), haveL = serviceLists();
    for (const box of services) {
      box.checked = lines(box.dataset.domains).every((d) => haveD.has(d)) && lines(box.dataset.lists || '').every((l) => haveL.has(l));
    }
  };
  for (const box of services) {
    box.addEventListener('change', () => {
      const d = lines(box.dataset.domains), l = lines(box.dataset.lists || '');
      let curD = lines(domains.value), curL = [...serviceLists()];
      if (box.checked) {
        curD = [...curD, ...d.filter((x) => !curD.map((y) => y.toLowerCase()).includes(x))];
        curL = [...curL, ...l.filter((x) => !curL.includes(x))];
      } else {
        // Leave what another ticked set still needs.
        const keepD = new Set(), keepL = new Set();
        for (const other of services) if (other !== box && other.checked) {
          lines(other.dataset.domains).forEach((x) => keepD.add(x)); lines(other.dataset.lists || '').forEach((x) => keepL.add(x));
        }
        curD = curD.filter((x) => !d.includes(x.toLowerCase()) || keepD.has(x.toLowerCase()));
        curL = curL.filter((x) => !l.includes(x) || keepL.has(x));
      }
      domains.value = curD.join('\n'); setServiceLists(curL);
      syncServices();
    });
  }
  domains?.addEventListener('input', syncServices);

  // Countries: chips found by name; the hidden field keeps the codes, so the form works as before.
  const source = form.querySelector('[data-country-input]');
  if (source) {
    const CODES = ('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ '
      + 'CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE '
      + 'GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP '
      + 'KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE '
      + 'NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL '
      + 'SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS '
      + 'YE YT ZA ZM ZW').split(' ');
    let names, other;
    try { names = new Intl.DisplayNames([lang], {type: 'region'}); other = new Intl.DisplayNames([lang === 'ru' ? 'en' : 'ru'], {type: 'region'}); }
    catch (_) { names = other = {of: (c) => c}; }
    const nameOf = (code) => { try { return names.of(code) || code; } catch (_) { return code; } };
    const index = CODES.map((code) => {
      let alt = ''; try { alt = other.of(code) || ''; } catch (_) { /* no second name */ }
      return {code, name: nameOf(code), key: `${nameOf(code)} ${alt} ${code}`.toLowerCase()};
    }).sort((a, b) => a.name.localeCompare(b.name, lang));
    const picker = document.createElement('div');
    picker.className = 'country-picker';
    const search = document.createElement('input');
    search.type = 'text'; search.autocomplete = 'off'; search.spellcheck = false;
    search.placeholder = source.dataset.search; search.setAttribute('role', 'combobox');
    search.setAttribute('aria-expanded', 'false'); search.setAttribute('aria-autocomplete', 'list');
    search.id = source.id; source.id = '';
    const list = document.createElement('ul');
    list.className = 'country-list'; list.hidden = true; list.setAttribute('role', 'listbox'); list.id = 'country-list';
    search.setAttribute('aria-controls', list.id);
    source.type = 'hidden';
    const box = document.createElement('div');
    box.className = 'country-box';
    box.append(picker, list);
    source.after(box);
    let chosen = lines(source.value.toUpperCase()).filter((c) => /^[A-Z]{2}$/.test(c));
    let active = 0, shown = [];
    const save = () => { source.value = chosen.map((c) => c.toLowerCase()).join(', '); };
    const draw = () => {
      // The chips are redrawn; the search field stays where it is, so it keeps the focus.
      picker.querySelectorAll('.country-chip').forEach((chip) => chip.remove());
      for (const code of chosen) {
        const chip = document.createElement('span');
        chip.className = 'country-chip';
        const label = document.createElement('span'); label.textContent = nameOf(code);
        const tag = document.createElement('b'); tag.textContent = code;
        const remove = document.createElement('button');
        remove.type = 'button'; remove.textContent = '×'; remove.setAttribute('aria-label', `${source.dataset.remove}: ${nameOf(code)}`);
        remove.addEventListener('click', () => { chosen = chosen.filter((c) => c !== code); save(); draw(); search.focus(); });
        chip.append(label, tag, remove);
        picker.insertBefore(chip, search);
      }
    };
    picker.append(search);
    const open = () => {
      const q = search.value.trim().toLowerCase();
      // The code itself first, then names that start with the text, then words that do, then the rest.
      const rank = (c) => c.code.toLowerCase() === q ? 0 : c.name.toLowerCase().startsWith(q) ? 1
        : c.key.split(/[\s-]+/).some((w) => w.startsWith(q)) ? 2 : c.key.includes(q) ? 3 : 9;
      shown = index.filter((c) => !chosen.includes(c.code) && (!q || rank(c) < 9));
      if (q) shown.sort((a, b) => rank(a) - rank(b));
      shown = shown.slice(0, 12);
      active = 0;
      list.replaceChildren(...(shown.length ? shown.map((c, i) => {
        const li = document.createElement('li');
        li.setAttribute('role', 'option'); li.id = `country-${c.code}`;
        li.setAttribute('aria-selected', String(i === active));
        const span = document.createElement('span'); span.textContent = c.name;
        const tag = document.createElement('b'); tag.textContent = c.code;
        li.append(span, tag);
        li.addEventListener('mousedown', (e) => { e.preventDefault(); pick(c.code); });
        return li;
      }) : [Object.assign(document.createElement('li'), {className: 'is-empty', textContent: source.dataset.none})]));
      list.hidden = false; search.setAttribute('aria-expanded', 'true');
      if (shown.length) search.setAttribute('aria-activedescendant', `country-${shown[0].code}`);
    };
    const close = () => { list.hidden = true; search.setAttribute('aria-expanded', 'false'); search.removeAttribute('aria-activedescendant'); };
    const move = (step) => {
      if (!shown.length) return;
      active = (active + step + shown.length) % shown.length;
      [...list.children].forEach((li, i) => li.setAttribute('aria-selected', String(i === active)));
      search.setAttribute('aria-activedescendant', `country-${shown[active].code}`);
      list.children[active].scrollIntoView({block: 'nearest'});
    };
    const pick = (code) => { if (!chosen.includes(code)) chosen.push(code); save(); search.value = ''; draw(); close(); search.focus(); };
    search.addEventListener('input', open);
    search.addEventListener('focus', open);
    search.addEventListener('blur', () => setTimeout(() => { if (document.activeElement !== search) close(); }, 120));
    search.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown') { event.preventDefault(); if (list.hidden) open(); else move(1); }
      else if (event.key === 'ArrowUp') { event.preventDefault(); move(-1); }
      else if (event.key === 'Enter') {
        // Enter here chooses a country; it never sends the form.
        event.preventDefault();
        if (list.hidden) open();
        if (shown[active]) pick(shown[active].code);
      }
      else if (event.key === 'Escape') close();
      else if (event.key === 'Backspace' && !search.value && chosen.length) { chosen.pop(); save(); draw(); }
    });
    picker.addEventListener('click', (event) => { if (event.target === picker) search.focus(); });
    // A template filled the hidden field: show its countries.
    source.addEventListener('country-set', () => { chosen = lines(source.value.toUpperCase()).filter((c) => /^[A-Z]{2}$/.test(c)); draw(); });
    draw();
  }

  // A server template fills the form; the person saves it.
  const templateRow = form.querySelector('[data-route-template]');
  if (templateRow) {
    templateRow.hidden = false;
    const select = templateRow.querySelector('select');
    let templates = {};
    try { templates = JSON.parse(select.dataset.templates || '{}'); } catch (_) { /* none */ }
    select.addEventListener('change', () => {
      const rule = templates[select.value];
      if (!rule) return;
      const radio = form.querySelector(`input[name="routing_mode"][value="${rule.mode}"]`);
      if (radio) { radio.checked = true; form.dataset.mode = rule.mode; }
      const country = form.querySelector('[name="routing_countries"]');
      if (country) { country.value = (rule.countries || []).join(', '); country.dispatchEvent(new Event('country-set')); }
      if (asns) asns.value = (rule.asns || []).map((a) => a.toUpperCase()).join(', ');
      const networks = form.querySelector('[name="routing_networks"]');
      if (networks) networks.value = (rule.networks || []).join('\n');
      if (domains) domains.value = (rule.domains || []).join('\n');
      const limit = form.querySelector('[name="routing_limit"]');
      if (limit) limit.value = String(rule.limit ?? 2000);
      const lan = form.querySelector('[name="routing_lan"]');
      if (lan) lan.checked = Boolean(rule.lan);
      const lists = rule.lists || [];
      form.querySelectorAll('input[type="checkbox"][name="routing_lists"]').forEach((box) => { box.checked = lists.includes(box.value); });
      const blockNames = new Set([...form.querySelectorAll('input[type="checkbox"][name="routing_lists"]')].map((x) => x.value));
      setServiceLists(lists.filter((x) => !blockNames.has(x)));
      syncServices();
    });
  }

  // A calculation before saving: the routes, the QR code, the share of the countries, what was not found.
  const preview = form.querySelector('[data-route-preview]');
  if (preview) {
    preview.hidden = false;
    const run = preview.querySelector('[data-route-preview-run]'), out = preview.querySelector('[data-route-preview-result]');
    const label = run.lastChild.textContent;
    const piece = (text, cls) => Object.assign(document.createElement('span'), {className: cls || '', textContent: text});
    run.addEventListener('click', async () => {
      run.disabled = true; run.lastChild.textContent = run.dataset.busy; out.replaceChildren();
      try {
        const reply = await fetch(form.dataset.previewUrl, {method: 'POST', body: new URLSearchParams(new FormData(form)),
                                                            credentials: 'same-origin', headers: {Accept: 'application/json'}});
        const data = await reply.json();
        if (!reply.ok) throw new Error(data.error || reply.status);
        const info = data.info || {};
        if (!info.count && form.dataset.mode === '') { out.append(piece(out.dataset.same)); return; }
        const routes = piece(''); routes.append(out.dataset.routes.replace('{n}', ''), Object.assign(document.createElement('strong'), {textContent: String(data.allowed)}));
        out.append(routes);
        // A template has no client and no QR code of its own.
        if (data.qr !== null && data.qr !== undefined) out.append(piece(data.qr ? out.dataset.qrYes : out.dataset.qrNo, data.qr ? 'is-good' : 'is-warn'));
        const countries = form.querySelector('[name="routing_countries"]')?.value.trim();
        if (info.accuracy !== null && info.accuracy !== undefined && info.accuracy < 100) {
          out.append(piece((countries ? out.dataset.accuracy : out.dataset.accuracyLists).replace('{p}', info.accuracy), 'is-warn'));
        }
        if (info.missing?.length) out.append(piece(out.dataset.missing.replace('{c}', info.missing.map((x) => x.toUpperCase()).join(', ')), 'is-warn'));
        if (info.unresolved?.length) out.append(piece(out.dataset.unresolved.replace('{d}', info.unresolved.slice(0, 5).join(', ')), 'is-warn'));
      } catch (error) {
        out.append(piece(out.dataset.failed.replace('{e}', String(error.message).slice(0, 220)), 'is-warn'));
      } finally { run.disabled = false; run.lastChild.textContent = label; }
    });
  }

  // Where one address goes for this client, and why.
  const check = document.querySelector('[data-route-check]');
  if (check) {
    const out = check.querySelector('[data-route-check-result]');
    check.addEventListener('submit', async (event) => {
      event.preventDefault();
      const button = check.querySelector('button'); button.disabled = true; out.replaceChildren();
      try {
        const query = new URLSearchParams(new FormData(check));
        const reply = await fetch(`${check.action}?${query}`, {credentials: 'same-origin', headers: {Accept: 'application/json'}});
        const data = await reply.json();
        if (!reply.ok) throw new Error(data.error || reply.status);
        for (const item of data.results || []) {
          const row = document.createElement('p'); row.className = 'route-verdict';
          const why = (check.dataset[`why${item.reason.replace(/(^|_)([a-z])/g, (_, __, c) => c.toUpperCase())}`] || '').replace('{m}', item.match || '');
          row.append(Object.assign(document.createElement('code'), {textContent: item.address}),
                     Object.assign(document.createElement('strong'), {className: item.tunnel ? 'is-tunnel' : 'is-direct',
                                                                     textContent: item.tunnel ? check.dataset.tunnel : check.dataset.direct}),
                     Object.assign(document.createElement('span'), {textContent: why}));
          out.append(row);
        }
      } catch (error) {
        out.append(Object.assign(document.createElement('p'), {className: 'is-error', textContent: check.dataset.failed.replace('{e}', error.message)}));
      } finally { button.disabled = false; }
    });
  }
})();

// 0.37: profile import (source, a dropped file), several snapshots at once, refreshing network lists.
(() => {
  'use strict';
  for (const form of document.querySelectorAll('form[data-profile-form]')) {
    const panels = [...form.querySelectorAll('[data-source-panel]')];
    const file = form.querySelector('[data-profile-file]');
    const text = form.querySelector('textarea[name="profile"]');
    const show = () => {
      const value = form.querySelector('input[name="source"]:checked')?.value || 'file';
      for (const panel of panels) panel.hidden = panel.dataset.sourcePanel !== value;
      if (file) file.required = value === 'file';
      if (text) text.required = value === 'text';
    };
    for (const radio of form.querySelectorAll('input[name="source"]')) radio.addEventListener('change', show);
    show();
    const drop = form.querySelector('[data-profile-drop]');
    const label = form.querySelector('[data-drop-label]');
    if (!drop || !file) continue;
    const named = () => {
      const chosen = file.files && file.files[0];
      drop.classList.toggle('has-file', Boolean(chosen));
      if (chosen) label.textContent = chosen.name;
    };
    file.addEventListener('change', named);
    for (const type of ['dragenter', 'dragover']) drop.addEventListener(type, (event) => { event.preventDefault(); drop.classList.add('is-over'); });
    for (const type of ['dragleave', 'drop']) drop.addEventListener(type, () => drop.classList.remove('is-over'));
    drop.addEventListener('drop', (event) => {
      event.preventDefault();
      if (event.dataTransfer && event.dataTransfer.files.length) { file.files = event.dataTransfer.files; named(); }
    });
  }
  for (const form of document.querySelectorAll('form.profile-apply')) {
    const boxes = [...form.querySelectorAll('input[name="groups"]')];
    const apply = form.querySelector('button[type="submit"]');
    const update = () => { if (apply) apply.disabled = !boxes.some(x => x.checked); };
    for (const box of boxes) {
      box.addEventListener('change', () => { box.closest('.profile-group')?.classList.toggle('is-off', !box.checked); update(); });
      box.closest('.profile-group')?.classList.toggle('is-off', !box.checked);
    }
    update();
  }
  for (const form of document.querySelectorAll('form[data-snap-many]')) {
    const picks = [...form.querySelectorAll('[data-snap-pick]')];
    const all = form.querySelector('[data-snap-all]');
    const submit = form.querySelector('[data-snap-submit]');
    const update = () => {
      const n = picks.filter(x => x.checked).length;
      submit.disabled = !n;
      submit.querySelector('span').textContent = submit.dataset.label.replace('{n}', n);
      all.checked = n > 0 && n === picks.length;
      all.indeterminate = n > 0 && n < picks.length;
    };
    for (const pick of picks) pick.addEventListener('change', update);
    all.addEventListener('change', () => { for (const pick of picks) pick.checked = all.checked; update(); });
    update();
  }
  // Downloading a list takes a while: the pressed button spins and the others wait.
  for (const form of document.querySelectorAll('form[data-busy-form]')) {
    form.addEventListener('submit', (event) => {
      if (event.defaultPrevented) return;                     // the confirmation dialog is still open
      const button = event.submitter || form.querySelector('button[type="submit"]');
      setTimeout(() => {
        button?.classList.add('is-busy');
        for (const other of document.querySelectorAll('form[data-busy-form] button[type="submit"]')) other.disabled = true;
      }, 0);
    });
  }
  // 0.39.1: a drop zone for several files shows how many were chosen and their names.
  for (const drop of document.querySelectorAll('[data-file-drop]')) {
    const input = drop.querySelector('[data-file-input]');
    const label = drop.querySelector('[data-file-label]');
    const list = drop.parentElement.querySelector('[data-file-list]');
    if (!input || !label) continue;
    const first = label.textContent;
    const named = () => {
      const files = [...(input.files || [])];
      drop.classList.toggle('has-file', files.length > 0);
      label.textContent = files.length === 1 ? files[0].name : files.length ? label.dataset.many.replace('{n}', files.length) : first;
      if (!list) return;
      list.replaceChildren(...(files.length > 1 ? files : []).map((file) => {
        const item = document.createElement('li');
        item.textContent = file.name;
        return item;
      }));
      list.hidden = files.length < 2;
    };
    input.addEventListener('change', named);
    for (const type of ['dragenter', 'dragover']) drop.addEventListener(type, (event) => { event.preventDefault(); drop.classList.add('is-over'); });
    for (const type of ['dragleave', 'drop']) drop.addEventListener(type, () => drop.classList.remove('is-over'));
    drop.addEventListener('drop', (event) => {
      event.preventDefault();
      if (event.dataTransfer && event.dataTransfer.files.length) { input.files = event.dataTransfer.files; named(); }
    });
  }
  // 0.47.1: a running restore: wait until the panel has restarted (its start time changes), then show the result.
  const waiting = document.querySelector('[data-restore-wait]');
  if (waiting) {
    const began = Date.now();
    const poll = async () => {
      try {
        const stop = new AbortController();
        const timer = setTimeout(() => stop.abort(), 8000);
        let answer;
        try { answer = await fetch('/health', { cache: 'no-store', credentials: 'same-origin', signal: stop.signal }); }
        finally { clearTimeout(timer); }
        if (answer.ok) {
          const state = await answer.json();
          if (state.started && state.started !== waiting.dataset.started) { window.location.replace(waiting.dataset.done); return; }
        }
      } catch (error) { /* the panel is restarting */ }
      if (Date.now() - began > 90000) { const slow = waiting.querySelector('[data-restore-slow]'); if (slow) slow.hidden = false; return; }
      setTimeout(poll, 1500);
    };
    setTimeout(poll, 1500);
  }
  // 1.1: a running module update: follow its log, reload the page when it has finished.
  const moduleWait = document.querySelector('[data-module-wait]');
  if (moduleWait) {
    const log = moduleWait.querySelector('.update-log');
    const poll = async () => {
      try {
        const stop = new AbortController();
        const timer = setTimeout(() => stop.abort(), 8000);
        let answer;
        try { answer = await fetch('/api/module-status', { headers: { Accept: 'application/json' }, cache: 'no-store', credentials: 'same-origin', signal: stop.signal }); }
        finally { clearTimeout(timer); }
        if (answer.ok) {
          const state = await answer.json();
          if (log && state.log) log.textContent = state.log;
          if (!state.running) { window.location.reload(); return; }
        }
      } catch (error) { /* try again */ }
      setTimeout(poll, 2500);
    };
    setTimeout(poll, 2500);
  }
  // 1.2: the panel's address list: rows to add and remove, "my address", the list shown only for its mode.
  for (const form of document.querySelectorAll('form[data-allow-form]')) {
    const list = form.querySelector('[data-allow-list]');
    const rows = form.querySelector('[data-allow-rows]');
    const template = form.querySelector('[data-allow-template]');
    const max = Number(rows?.dataset.allowMax || 50);
    const sync = () => { const mode = form.querySelector('input[name="mode"]:checked'); if (list) list.hidden = !mode || mode.value !== 'list'; };
    for (const radio of form.querySelectorAll('[data-allow-mode]')) radio.addEventListener('change', sync);
    const addRow = (net = '', label = '') => {
      if (!rows || !template || rows.children.length >= max) return null;
      const row = template.cloneNode(true);
      row.hidden = false; row.removeAttribute('data-allow-template');
      row.querySelector('input[name="net"]').value = net;
      row.querySelector('input[name="label"]').value = label;
      rows.append(row);
      return row;
    };
    if (template) for (const input of template.querySelectorAll('input')) input.disabled = true;
    form.addEventListener('click', (event) => {
      const remove = event.target.closest('[data-allow-remove]');
      if (remove && rows?.contains(remove)) {
        const row = remove.closest('.allow-row');
        if (rows.children.length > 1) row.remove(); else for (const input of row.querySelectorAll('input')) input.value = '';
        return;
      }
      if (event.target.closest('[data-allow-add]')) { addRow()?.querySelector('input')?.focus(); return; }
      const me = event.target.closest('[data-allow-me]');
      if (me) {
        const have = [...rows.querySelectorAll('input[name="net"]')];
        if (have.some((input) => input.value.trim() === me.dataset.allowMe)) return;
        const empty = have.find((input) => !input.value.trim());
        if (empty) { empty.value = me.dataset.allowMe; empty.closest('.allow-row').querySelector('input[name="label"]').value ||= me.dataset.allowMeLabel; }
        else addRow(me.dataset.allowMe, me.dataset.allowMeLabel);
      }
    });
    sync();
  }
  for (const clock of document.querySelectorAll('[data-countdown]')) {
    let left = Number(clock.dataset.countdown || 0);
    const unit = clock.textContent.replace(/^[0-9]+\s*/, '');
    const tick = () => {
      if (left <= 0) { clock.textContent = clock.dataset.countdownDone || '0'; return; }
      clock.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
      left -= 1; setTimeout(tick, 1000);
    };
    if (unit) clock.title = unit;
    tick();
  }
  // Restore goes only after the word is typed as asked.
  for (const form of document.querySelectorAll('form[data-restore-form]')) {
    const word = form.querySelector('[data-restore-word]');
    const go = form.querySelector('[data-restore-submit]');
    if (!word || !go) continue;
    const update = () => { go.disabled = word.value.trim() !== word.dataset.restoreWord; };
    word.addEventListener('input', update);
    update();
  }
  // 0.39.1: the ⋯ menu of a server closes on a click elsewhere and on Escape, and only one stays open.
  const serverMenus = () => [...document.querySelectorAll('details.instance-action-menu[open]')];
  for (const menu of document.querySelectorAll('details.instance-action-menu')) {
    menu.addEventListener('toggle', () => {
      if (menu.open) for (const other of serverMenus()) if (other !== menu) other.removeAttribute('open');
    });
  }
  document.addEventListener('click', (event) => {
    for (const menu of serverMenus()) if (!menu.contains(event.target)) menu.removeAttribute('open');
  });
  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    for (const menu of serverMenus()) { menu.removeAttribute('open'); menu.querySelector('summary')?.focus(); }
  });
  // 0.41: a changed mode or uplink of a server is marked: it restarts the server and changes every client file.
  for (const box of document.querySelectorAll('[data-mode-box]')) {
    const uplink = box.querySelector('input[name="uplink"]');
    const mark = () => {
      const mode = box.querySelector('input[name="mode"]:checked');
      box.classList.toggle('is-changed', (mode && mode.value !== box.dataset.mode) || (uplink && uplink.value.trim() !== box.dataset.uplink));
    };
    box.addEventListener('change', mark);
    uplink?.addEventListener('input', mark);
  }
  // 0.42: the live speed in the Status card of a server, from the same counters as the traffic page.
  for (const box of document.querySelectorAll('[data-live-rate]')) {
    let before = null, at = 0, busy = false;
    const show = (key, value) => { const cell = box.querySelector(`[data-rate-${key}]`); if (cell) cell.textContent = awgChart.rate(value, box); };
    const poll = async () => {
      if (busy || document.hidden) return;
      busy = true;
      try {
        const reply = await fetch(box.dataset.url, {cache: 'no-store', credentials: 'same-origin'});
        if (!reply.ok) return;
        const value = await reply.json();
        const now = performance.now();
        if (before && now > at) {
          const seconds = (now - at) / 1000;
          show('rx', Math.max(0, Number(value.rx) - Number(before.rx)) / seconds);
          show('tx', Math.max(0, Number(value.tx) - Number(before.tx)) / seconds);
        }
        before = value; at = now;
        const live = document.getElementById('live-connected');
        if (live && Number.isFinite(Number(value.connected))) live.textContent = String(value.connected);
      } catch (_) { /* the last good value stays */ } finally { busy = false; }
    };
    poll();
    window.setInterval(poll, 4000);
  }
  // 0.43: several backups deleted at once; the tick boxes sit on the cards and belong to the form by its id.
  for (const form of document.querySelectorAll('form[data-bulk-form]')) {
    const picks = [...document.querySelectorAll(`[data-bulk-pick="${form.id}"]`)];
    const all = form.querySelector('[data-bulk-all]');
    const submit = form.querySelector('[data-bulk-submit]');
    const count = form.querySelector('[data-bulk-count]');
    const update = () => {
      const n = picks.filter(x => x.checked).length;
      submit.disabled = !n;
      if (count) count.textContent = count.dataset.label.replace('{n}', n);
      if (all) { all.checked = n > 0 && n === picks.length; all.indeterminate = n > 0 && n < picks.length; }
      for (const pick of picks) pick.closest('article')?.classList.toggle('is-picked', pick.checked);
    };
    for (const pick of picks) pick.addEventListener('change', update);
    all?.addEventListener('change', () => { for (const pick of picks) pick.checked = all.checked; update(); });
    update();
  }
  // 0.43: the remote storage form shows the fields of the chosen type and asks for those only.
  for (const form of document.querySelectorAll('form[data-remote-form]')) {
    const show = () => {
      const kind = form.querySelector('[data-remote-type]:checked')?.value || 's3';
      for (const group of form.querySelectorAll('[data-remote-kind]')) {
        const on = group.dataset.remoteKind === kind;
        group.hidden = !on;
        for (const input of group.querySelectorAll('input')) {
          input.disabled = !on;
          input.required = on && input.hasAttribute(`data-need-${kind}`);
        }
      }
    };
    form.addEventListener('change', (event) => { if (event.target.matches('[data-remote-type]')) show(); });
    show();
  }
  // On a narrow screen the maintenance group row scrolls: keep the open group in view.
  const groupRow = document.querySelector('.maint-tabs');
  const openGroup = groupRow?.querySelector('.maint-nav-link.is-active');
  if (openGroup && groupRow.scrollWidth > groupRow.clientWidth) {
    const left = openGroup.getBoundingClientRect().left - groupRow.getBoundingClientRect().left + groupRow.scrollLeft;
    groupRow.scrollLeft = left - (groupRow.clientWidth - openGroup.offsetWidth) / 2;
  }
})();

// Keep the editor mounted while reviewing. Only an explicit confirmation sends a write.
(() => {
  const form = document.getElementById('net-form');
  if (!form || document.body.classList.contains('role-viewer')) return;
  const byId = id => document.getElementById(id);
  const editor = byId('net-edit'), preview = byId('net-preview'), error = byId('net-error');
  const address = byId('edit-client-ip'), routes = byId('edit-routed-subnets');
  const submit = form.querySelector('[type=submit]');
  const url = form.action;
  let generation = 0, pending, reviewed;
  const data = () => new URLSearchParams(new FormData(form));
  const initial = data().toString();
  const ipNote = byId('net-ip-note'), routeNote = byId('net-route-note');
  const original = [ipNote.textContent, routeNote.textContent];

  async function send(target, body) {
    const response = await fetch(target, {method: 'POST', body, credentials: 'same-origin', cache: 'no-store'});
    if (!response.headers.get('content-type')?.includes('application/json')) throw new Error(form.dataset.failure);
    const result = await response.json();
    if (!response.ok || result.error) throw new Error(result.error || result.detail || form.dataset.failure);
    return result;
  }
  function hint(field, note, message, invalid) {
    field.setAttribute('aria-invalid', String(!!invalid));
    note.textContent = message;
    note.classList.toggle('net-invalid', !!invalid);
    note.classList.toggle('net-valid', invalid === false);
  }
  function check() {
    clearTimeout(pending);
    const current = ++generation;
    error.textContent = '';
    submit.disabled = true;
    const changed = initial !== data().toString();
    hint(address, ipNote, changed ? form.dataset.wait : original[0]);
    hint(routes, routeNote, original[1]);
    if (!changed) return;
    pending = setTimeout(async () => {
      const body = new URLSearchParams({csrf: form.elements.csrf.value, revision: form.elements.revision.value,
        ip: address.value, routed_subnets: routes.value, check_only: '1'});
      try {
        const info = await send(url, body);
        if (current !== generation) return;
        hint(address, ipNote, info.ip, info.bad_ip);
        hint(routes, routeNote, info.routes, info.bad_routes);
        submit.disabled = info.bad_ip || info.bad_routes;
      } catch (e) {
        if (current !== generation) return;
        hint(address, ipNote, original[0]);
        error.textContent = e.message;
        submit.disabled = false;  // the full preview still validates every field
      }
    }, 350);
  }
  editor.querySelectorAll('[data-ip]').forEach(button => button.addEventListener('click', () => {
    address.value = button.dataset.ip;
    address.focus();
    address.dispatchEvent(new Event('input',{bubbles:true}));
  }));
  form.addEventListener('input', check);
  form.addEventListener('reset', () => setTimeout(check, 0));
  function display(review) {
    editor.hidden = review;
    preview.hidden = !review;
    (review ? preview : submit).focus({preventScroll: true});
    byId('client-network').closest('.cp').scrollIntoView({block:'start'});
  }
  function back() {
    reviewed = null;
    preview.replaceChildren();
    submit.disabled = false;
    display(false);
  }
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (submit.disabled || editor.hidden) return;
    const current = ++generation;
    const body = data();
    submit.disabled = true;
    error.textContent = form.dataset.wait;
    try {
      const result = await send(url, body);
      if (current !== generation) return;
      if (!result.review || !result.html) throw new Error(form.dataset.failure);
      if (result.generated_i1) {
        form.elements.i1.value = result.generated_i1;
        body.set('i1', result.generated_i1);
      }
      body.set('review', result.review);
      reviewed = body;
      const fragment = new DOMParser().parseFromString(result.html, 'text/html');
      preview.replaceChildren(...fragment.body.children);
      error.textContent = '';
      display(true);
    } catch (e) {
      if (current !== generation) return;
      error.textContent = e.message;
      submit.disabled = false;
    }
  });
  preview.addEventListener('click', async event => {
    const button = event.target.closest('button');
    if (!button || !reviewed || button.disabled) return;
    if (button.id === 'net-back') return back();
    if (button.id !== 'net-apply') return;
    button.disabled = byId('net-back').disabled = true;
    try {
      const result = await send(url.slice(0, -'/preview'.length), reviewed);
      if (!result.url) throw new Error(form.dataset.failure);
      const client = form.closest('.cp');
      client.dispatchEvent(new Event('cp-saved'));
      const destination = new URL(result.url,location.origin);
      destination.searchParams.set('tab',client.dataset.current);
      location.assign(destination);
    } catch (e) {
      back();
      error.textContent = e.message;
      error.scrollIntoView({block:'center'});
    }
  });
})();


// Release notes preserve independent native details controls without JavaScript.
(() => {
  const button = document.getElementById('release-toggle');
  if (!button) return;
  const rows = [...document.querySelectorAll('.release-list details')];
  const sync = () => {
    const all = rows.every(row => row.open);
    button.textContent = all ? button.dataset.close : button.dataset.open;
    button.setAttribute('aria-expanded', String(all));
  };
  button.hidden = rows.length < 2;
  rows.forEach(row => row.addEventListener('toggle', sync));
  button.addEventListener('click', () => {
    const open = !rows.every(row => row.open);
    rows.forEach(row => { row.open = open; });
    sync();
  });
  sync();
})();

(() => {
  const byId = id => document.getElementById(id);
  async function send(form, body, url = form.action) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 39000);
    try {
      const response = await fetch(url, {method:'POST', body, signal:controller.signal, cache:'no-store'});
      const data = await response.json();
      if (data.error) return {error:data.error};
      if (!response.ok) throw new Error();
      return data;
    } catch {
      return {error:form.dataset.fail};
    } finally { clearTimeout(timeout); }
  }
  function message(node, text) {
    node.hidden = false;
    node.textContent = text;
  }
  function render(node, html) {
    const doc = new DOMParser().parseFromString(html, 'text/html');
    node.hidden = false;
    node.append(...Array.from(doc.body.childNodes));
  }
  const single = byId('mon-single');
  single?.addEventListener('submit',async e => {
    e.preventDefault();
    const button = document.querySelector('[form="mon-single"]');
    if (button.disabled) return;
    const out = single.querySelector('[role=status]');
    const path = location.href;
    button.disabled = true;
    message(out,single.dataset.wait);
    try {
      const result = await send(single,new URLSearchParams(new FormData(single)));
      if (result.error) return message(out,result.error);
      out.replaceChildren();
      render(out,result.html);
      if (!result.ok) return;
      const response = await fetch(path,{cache:'no-store'});
      const doc = new DOMParser().parseFromString(await response.text(),'text/html');
      const chart = doc.getElementById('mon-chart');
      if (!response.ok || !chart) throw new Error();
      byId('mon-chart').replaceChildren(...Array.from(chart.childNodes));
      byId('mon-chart').dispatchEvent(new Event('chartupdated'));
    } catch { out.append(single.dataset.fail); }
    finally { button.disabled = false; }
  });
  const form = byId('mon-settings');
  if (form) {
    const output = byId('mon-output');
    const test = byId('mon-test');
    const apply = document.querySelector('[form="mon-settings"]');
    let peers = [];
    let generation = 0;
    document.querySelector('[data-modal-open="mon-batch"]').addEventListener('click', () => {
      generation++;
      form.reset();
      peers = [...document.querySelectorAll('.peer-select:checked')].map(x => [x.value,x.dataset.monitor]);
      byId('mon-count').textContent = byId('mon-apply-count').textContent = peers.length;
      byId('mon-peers').replaceChildren(...peers.map(([name]) => {
        const node = document.createElement('span');
        node.className = 'mono';
        node.textContent = name;
        return node;
      }));
      output.hidden = true;
      test.disabled = apply.disabled = !peers.length || peers.length > 256;
      if (apply.disabled) message(output,form.dataset.limit);
    });
    byId('mon-batch').addEventListener('close', () => { generation++; });
    form.addEventListener('submit',async e => {
      e.preventDefault();
      if (apply.disabled) return;
      const body = new URLSearchParams(new FormData(form));
      if (!['enabled','interval','loss','rtt','notify'].some(k => body.get(k))) {
        return message(output,form.dataset.empty);
      }
      body.set('selection',JSON.stringify(Object.fromEntries(peers)));
      test.disabled = apply.disabled = true;
      const result = await send(form,body);
      if (result.ok) location.reload();
      else {
        message(output,result.error || form.dataset.fail);
        test.disabled = apply.disabled = false;
      }
    });
    test.addEventListener('click',async () => {
      const run = generation;
      const selected = peers;
      test.disabled = apply.disabled = true;
      message(output,form.dataset.wait);
      output.scrollIntoView({block:'nearest'});
      for (let i=0; i<selected.length; i+=4) {
        const body = new URLSearchParams({csrf:form.elements.csrf.value,
          selection:JSON.stringify(Object.fromEntries(selected.slice(i,i+4)))});
        const data = await send(form,body,new URL('group',form.action));
        if (generation !== run) return;
        if (!i) output.replaceChildren();
        if (data.error) { output.append(data.error); break; }
        render(output,data.html);
        if (!data.ok) break;
      }
      test.disabled = apply.disabled = false;
    });
  }
  const matrix = byId('mx-form');
  if (!matrix) return;
  const board = byId('mx-board');
  const status = matrix.querySelector('[role=status]');
  const check = document.querySelector('[form="mx-form"]');
  const picked = byId('mx-picked');
  const route = byId('q-route');
  const holder = byId('q-dialog');
  let selected,hasResults = false;
  function switchMode(mode) {
    holder.querySelectorAll('[data-mode]').forEach(el => el.setAttribute('aria-pressed',String(el.dataset.mode===mode)));
    holder.querySelectorAll('[data-connection]').forEach(el => {el.hidden = el.dataset.connection!==mode;});
  }
  holder.querySelectorAll('[data-mode]').forEach(el => el.addEventListener('click',()=>switchMode(el.dataset.mode)));
  picked.querySelector('button').addEventListener('click',() => {
    if (!selected || route.elements.source.disabled) return;
    const [from,to] = selected;
    for (const [field,name] of [['source',from],['destination',to]]) {
      const input = route.elements[field];
      input.value = name;
      input.dispatchEvent(new Event('change',{bubbles:true}));
    }
    switchMode('pair');
    route.elements.destination.focus();
  });
  function draw(data) {
    const flows = new Set(data.flows.map(String));
    const totals = new Map(data.flows.map((key,i) => [String(key),data.counts?.[i]]));
    picked.hidden = true;
    selected = null;
    const blocked = new Set(data.blocked === 'all' ? [] : data.blocked.map(String));
    const legend = matrix.querySelectorAll('.mx-legend span');
    const table = document.createElement('table');
    const head = table.createTHead().insertRow();
    const body = table.createTBody();
    const node = (el,tag,text) => {
      const item = document.createElement(tag);
      item.textContent = text;
      el.append(item);
      return item;
    };
    node(head,'th',matrix.dataset.axis);
    data.peers.forEach(([name],i) => {
      const th = node(head,'th','');
      th.scope = 'col';
      th.title = name;
      node(th,'span',name);
      node(th,'b',i+1);
    });
    // For large networks create only the visible rows, with sticky row and column labels.
    const addRow = i => {
      const [from,ip] = data.peers[i];
      const row = body.insertRow();
      const th = node(row,'th','');
      th.scope = 'row';
      node(th,'em',(i+1)+'. ');
      th.append(from);
      node(th,'small',ip).className = 'mono';
      data.peers.forEach(([to],j) => {
        const td = row.insertCell();
        if (i===j) { td.textContent = '—'; return; }
        const fwd = flows.has([i,j].toString()), rev = flows.has([j,i].toString());
        const deny = data.blocked === 'all' || blocked.has([Math.max(i,j),Math.min(i,j)].toString());
        const kind = fwd && rev ? 0 : fwd || rev ? 1 : deny ? 2 : 3;
        const link = node(td,'a',kind===1 && rev ? '←' : '');
        if (!(kind===1 && rev)) link.append(legend[kind].firstElementChild.cloneNode(true));
        link.className = ['mx-both','mx-one','mx-block','mx-unknown'][kind];
        const description = (kind===1 && rev ? to+' → '+from : from+' → '+to)+' · '+legend[kind].lastChild.textContent;
        const counts = data.counts ? ' · '+matrix.dataset.counts+' '+(totals.get(String([i,j]))||0)+' / '+(totals.get(String([j,i]))||0) : '';
        link.title = description+counts;
        link.setAttribute('aria-label',link.title);
        link.href = matrix.dataset.prefix+encodeURIComponent(from)+'/diagnostics?view=path&destination='+encodeURIComponent(to);
        link.addEventListener('click',event => {
          if (event.ctrlKey || event.metaKey || event.shiftKey) return;
          if (!Array.from(route.elements.source.options).some(o=>o.value===from) ||
              !Array.from(route.elements.destination.options).some(o=>o.value===to)) return;
          event.preventDefault();
          selected = [from,to];
          board.querySelector('[aria-current]')?.removeAttribute('aria-current');
          link.setAttribute('aria-current','true');
          picked.querySelector('b').textContent = link.title;
          picked.hidden = false;
          picked.querySelector('button').focus();
        });
      });
    };
    board.replaceChildren(table);
    board.scrollTop = board.scrollLeft = 0;
    board.hidden = false;
    let next = 0;
    const more = () => {
      const stop = Math.min(next+16,data.peers.length);
      while (next < stop) addRow(next++);
    };
    more();
    board.onscroll = () => {
      if (board.scrollTop+board.clientHeight > board.scrollHeight-120) more();
    };
  }
  const peers = JSON.parse(matrix.dataset.peers);
  byId('mx-count').textContent = peers.length;
  check.disabled = peers.length<2;
  status.textContent = matrix.dataset.empty;
  draw({peers,flows:[],blocked:[]});
  matrix.addEventListener('submit',async e => {
    e.preventDefault();
    if (check.disabled) return;
    check.disabled = true;
    let elapsed = 0;
    const tick = () => { status.textContent = (hasResults ? matrix.dataset.previous+' ' : '')+matrix.dataset.wait+' · '+Math.min(15,elapsed++)+' / 15'; };
    tick();
    const timer = setInterval(tick,1000);
    try {
      const result = await send(matrix,new URLSearchParams(new FormData(matrix)));
      if (result.error) return message(status,result.error);
      byId('mx-count').textContent = result.peers.length;
      status.textContent = matrix.dataset.duration+' · '+result.stamp;
      draw(result);
      hasResults = true;
    } catch { message(status,matrix.dataset.fail); }
    finally { clearInterval(timer); check.disabled = false; }
  });
})();

// Refresh only measurements. Filters, focus and unsaved edits stay in place.
(() => {
  const panel = document.querySelector('[data-mb-refresh]');
  const seconds = Number(panel?.dataset.mbRefresh);
  const batch = document.querySelector('[data-mx-batch]');
  if (panel && batch) {
    const clock = document.querySelector('[data-mb-clock]');
    const picks = () => [...panel.querySelectorAll('[data-mx-pick]:checked')];
    const controls = state => {
      for (const el of document.querySelectorAll('[data-mx-run],[data-mx-pick],[data-mx-batch] button,[data-mx-batch] input')) el.disabled = state;
    };
    const updateCount = (list,scope) => {
      const lan = scope==='vpn'?0:list.reduce((n,p)=>n+JSON.parse(p.value)[3],0);
      batch.querySelector('[data-mx-count]').textContent = list.length+' · VPN '+list.length+' · LAN '+lan;
      return list.length+lan;
    };
    const selection = () => {
      const list = picks();
      batch.hidden = !list.length && !batch.querySelector('[data-mx-results]').childElementCount;
      updateCount(list,batch.querySelector('[name=scope]:checked').value);
      batch.querySelector('[data-mx-start]').hidden = !list.length;
    };
    let busy = false, loading = false, updated = Date.now(), generation = 0;
    const countdown = () => {
      const age = Math.floor((Date.now()-updated)/1000);
      panel.querySelectorAll('[data-mx-due]').forEach(el => {
        const left = Math.max(0,Number(el.dataset.mxDue)-age);
        el.textContent = Math.floor(left/60)+':'+String(left%60).padStart(2,'0');
      });
    };
    countdown();
    setInterval(countdown,1000);
    const paused = () => document.hidden || busy || panel.contains(document.activeElement) || panel.querySelector('details[open]');
    const refresh = async (force=false) => {
      if (!force && (loading || paused())) return;
      const id = ++generation;
      loading = true;
      try {
        const response = await fetch(location.href,{cache:'no-store'});
        const doc = new DOMParser().parseFromString(await response.text(),'text/html');
        const next = doc.querySelector('[data-mb-refresh]');
        if (!response.ok || !next || doc.querySelector('#mb-root .cp-error')) throw new Error();
        if (id!==generation || (!force && paused())) return;
        const chosen = new Set(picks().map(p=>p.value));
        panel.replaceChildren(...next.childNodes);
        for (const box of panel.querySelectorAll('[data-mx-pick]')) box.checked = chosen.has(box.value);
        if (!force) selection();
        updated = Date.now();
        countdown();
        document.querySelector('#mb-root .mb-totals').replaceChildren(...doc.querySelector('#mb-root .mb-totals').childNodes);
        clock.textContent = doc.querySelector('[data-mb-clock]').textContent;
        clock.classList.remove('mb-down');
      } catch {
        clock.classList.add('mb-down');
        clock.textContent = clock.dataset.fail;
      } finally {if (id===generation) loading=false;}
    };
    if (seconds>0) setInterval(()=>refresh(),seconds*1000);
    const result = batch.querySelector('[data-mx-results]');
    const status = batch.querySelector('[role=status]');
    const progress = batch.querySelector('progress');
    const changed = () => {
      result.replaceChildren();
      status.textContent = '';
      progress.hidden = true;
      selection();
    };
    panel.addEventListener('change',ev=>{if(ev.target.matches('[data-mx-pick]')) changed();});
    batch.addEventListener('change',selection);
    let hovering;
    panel.addEventListener('pointerover',ev=>{
      const state = ev.target.closest('.mx-state');
      if (!state || ev.pointerType!=='mouse' || state.open) return;
      clearTimeout(hovering);
      hovering = setTimeout(()=>{if(state.matches(':hover') && !state.open){state.open=true;state.dataset.hover='1';}},400);
    });
    panel.addEventListener('pointerout',ev=>{
      const state = ev.target.closest('.mx-state');
      if (state && !state.contains(ev.relatedTarget)) {
        clearTimeout(hovering);
        if (state.dataset.hover) {state.open=false;delete state.dataset.hover;}
      }
    });
    panel.addEventListener('keydown',ev=>{
      if (ev.key==='Escape') ev.target.closest('.mx-state')?.removeAttribute('open');
    });
    batch.querySelector('[data-mx-clear]').onclick = () => {
      picks().forEach(p=>p.checked=false);
      changed();
    };
    const run = async (list,scope) => {
      if (!list.length || busy) return;
      busy = true;
      controls(true);
      batch.hidden = false;
      progress.hidden = false;
      progress.max = updateCount(list,scope);
      progress.value = 0;
      result.replaceChildren();
      batch.scrollIntoView({block:'nearest'});
      try {
        const rows = list.map(item=>{
          const [iface,name,,hosts] = JSON.parse(item.value);
          const row = document.createElement('div');
          row.textContent = iface+' · '+name+' · VPN'+(scope==='all' && hosts?' + LAN '+hosts:'')+' · '+batch.dataset.pending;
          result.append(row);
          return row;
        });
        let failed = 0;
        for (const [index,item] of list.entries()) {
          const [iface,name,revision,hosts] = JSON.parse(item.value);
          const count = scope==='vpn'?1:1+hosts;
          status.textContent = batch.dataset.wait+' · '+name+' · '+progress.value+' / '+progress.max;
          const row = rows[index];
          let message = clock.dataset.fail;
          try {
            const body = new URLSearchParams({action:'probe',csrf:batch.querySelector('[name=csrf]').value,iface,name,revision,scope});
            const response = await fetch('/monitor',{method:'POST',body,headers:{Accept:'application/json'}});
            const data = await response.json();
            if (response.ok && data.message) message = data.message;
            if (!data.ok) row.className='mb-down';
          } catch {row.className='mb-down';}
          row.textContent = iface+' · '+name+' · '+message;
          if (row.classList.contains('mb-down')) failed+=count;
          progress.value+=count;
        }
        status.textContent = batch.dataset.done+' · '+(progress.value-failed)+' / '+progress.max;
        await refresh(true);
      } finally {busy=false;controls(false);}
    };
    panel.addEventListener('click',ev=>{
      const button = ev.target.closest('[data-mx-run]');
      if (!button || busy) return;
      const pick = button.closest('tr').querySelector('[data-mx-pick]');
      run([pick],'all').then(selection);
    });
    batch.querySelector('[data-mx-start]').onclick = ()=>run(picks(),batch.querySelector('[name=scope]:checked').value);
    document.querySelector('[data-mx-filter]').onclick = ev=>ev.currentTarget.parentElement.classList.toggle('mx-open');
    selection();
  }
  for (const rules of document.querySelectorAll('.mx-rules')) {
    const hint = rules.querySelector('[data-mx-step]');
    const update = () => {
      const step = 100/Number(rules.querySelector('[name=packets]:checked')?.value || 10);
      hint.textContent = hint.dataset.mxStep+' · '+step+' % · '+hint.dataset.threshold+' · '+Math.ceil(Number(rules.querySelector('[name=loss]').value)/step)*step+' %';
    };
    rules.addEventListener('input',update);
    update();
  }
  for (const radio of document.querySelectorAll('#mb-root input[type=radio][name=period]')) {
    radio.addEventListener('click',()=>radio.form.querySelectorAll('input[type=datetime-local]').forEach(field=>field.value=''));
  }
  function setupChart() {
    const chart = document.querySelector('#mon-chart .mx-chart');
    if (!chart) return;
    const svg = chart.querySelector('svg.link-plot');
    const out = chart.querySelector('output');
    const points = [...svg.querySelectorAll('[data-mx-value]')];
    let active = -1;
    const show = i => {
      if (!points.length) return;
      points[active]?.classList.remove('mx-active');
      active = Math.max(0,Math.min(points.length-1,i));
      points[active].classList.add('mx-active');
      out.textContent = points[active].dataset.mxValue;
    };
    const pointAt = ev=>{
      const matrix = svg.getScreenCTM();
      if (!matrix || !points.length) return;
      const x = new DOMPoint(ev.clientX,ev.clientY).matrixTransform(matrix.inverse()).x;
      const dist = p=>Math.abs(p.x1.baseVal.value-x);
      show(points.indexOf(points.reduce((a,b)=>dist(a)<dist(b)?a:b)));
    };
    svg.addEventListener('pointermove',pointAt);
    svg.addEventListener('pointerdown',pointAt);
    svg.addEventListener('keydown',ev=>{
      if (ev.key==='ArrowRight' || ev.key==='ArrowLeft') {
        ev.preventDefault();
        show(active<0?points.length-1:active+(ev.key==='ArrowRight'?1:-1));
      }
    });
    for (const field of chart.querySelectorAll('input[type=checkbox]')) {
      const key = 'awg31.plot.'+field.name;
      const update = () => chart.closest('#mon-chart').classList.toggle('mx-hide-'+field.name,!field.checked);
      try {if(localStorage.getItem(key)!==null) field.checked=localStorage.getItem(key)!=='0';} catch {}
      update();
      field.addEventListener('change',()=>{update();try{localStorage.setItem(key,field.checked?'1':'0');}catch{}});
    }
    const mode = chart.querySelector('[name=mxMeasure]');
    const setMode = () => chart.closest('#mon-chart').dataset.mxMeasure = mode.value;
    try {mode.value = localStorage.getItem('awg31.plot.measure') || 'both';} catch {}
    setMode();
    mode.onchange = () => {setMode();try{localStorage.setItem('awg31.plot.measure',mode.value);}catch{}};
    const period = chart.querySelector('[name=mxPeriod]');
    period.onchange = () => {
      document.cookie='awg31_plot='+period.value+'; Path=/; Max-Age=31536000; SameSite=Lax';
      const url = new URL(location.href);
      url.searchParams.set('period',period.value);
      location.assign(url);
    };
  }
  setupChart();
  document.getElementById('mon-chart')?.addEventListener('chartupdated',setupChart);
  const button = document.querySelector('[data-mb-test]');
  if (button) button.addEventListener('click',async () => {
    const form = button.form;
    const field = form.elements.host;
    if (!field.reportValidity()) return;
    const out = form.querySelector('[data-mb-reply]');
    const data = new URLSearchParams(new FormData(form));
    data.set('action','test');
    button.disabled = true;
    out.hidden = false;
    out.textContent = button.dataset.wait;
    try {
      const r = await fetch(form.getAttribute('action'),{method:'POST',body:data,headers:{'Accept':'application/json'}});
      const result = await r.json();
      out.textContent = field.value===data.get('host') ? result.message || result.error || button.dataset.fail : '';
    } catch {out.textContent = button.dataset.fail;}
    finally {button.disabled = false;}
  });
})();

// Network tools. No polling, storage or event handlers outside these views.
(() => {
  const root=document.querySelector('.nx');
  if (!root) return;
  const one=(s,r=root)=>r.querySelector(s), all=(s,r=root)=>Array.from(r.querySelectorAll(s));
  const read=(key,store=localStorage)=>{try{return JSON.parse(store.getItem('awg31.nx.'+key))||{};}catch{return {};}};
  const save=(key,obj,store=localStorage)=>{try{store.setItem('awg31.nx.'+key,JSON.stringify(obj));}catch{}};
  const pref=one('[data-nx-pref]');
  if (pref) {
    const field=pref.elements, scope=pref.dataset.nxPref, key=scope+location.pathname;
    const restore=()=>{
      const values=read(key);
      for (const el of field) if (Object.hasOwn(values,el.name)) {
        if (el.type==='checkbox') el.checked=values[el.name]; else el.value=values[el.name];
      }
    };
    restore();
    function prefs(){
      for (const el of all('[data-nx-col]')) el.hidden=field[el.dataset.nxCol]?.checked===false;
    }
    prefs();
    if(scope==='sites'){
      const query=one('[data-nx-query]'), params=new URLSearchParams(location.search), original=params.toString();
      const stored=read('site-query',sessionStorage);
      if(!params.has('server')&&stored.keep){
        for(const k of ['server','group','period','keep'])if(stored[k])params.set(k,stored[k]);
      }
      const sync=()=>{
        for(const [k,v] of [['showoff','showoff'],['critical','chronological'],['separate','combined']]){
          if(field[k].checked===(k==='showoff'))params.set(v,'1');else params.delete(v);
        }
      };
      sync();
      if(params.toString()!==original){location.replace('/monitor?'+params);return;}
      query.addEventListener('submit',()=>{
        const fd=new FormData(query);
        save('site-query',fd.has('keep')?Object.fromEntries(fd):{},sessionStorage);
      });
      one('a',query).addEventListener('click',()=>save('site-query',{},sessionStorage));
      const refreshRows=()=>{
        const sections=all('[data-nx-col]');
        sections.forEach(section=>{
          if(section.dataset.nxCol==='tunnels'){
            const rows=all('tr',section);
            for(const row of rows)row.lastElementChild.hidden=!field.uptime.checked;
          }
        });
        const cards=all('.nx > .mb-card > .mb-stats > div');
        ['tunnels',null,'problems','events'].forEach((k,i)=>{if(cards[i]&&k)cards[i].hidden=!field[k].checked;});
      };
      refreshRows();
      const expanded=read('sections'+key,sessionStorage);
      if(Array.isArray(expanded))all('[data-nx-col] details').forEach((d,i)=>{if(i<expanded.length)d.open=expanded[i];});
    }
    pref.addEventListener('submit',e=>{
      e.preventDefault();
      const obj={};
      for (const el of field) if(el.name) obj[el.name]=el.type==='checkbox'?el.checked:el.value;
      save(key,obj);location.reload();
    });
    pref.addEventListener('reset',()=>{save(key,{});setTimeout(()=>location.reload(),0);});
    const interval=Number(field.refresh.value);
    let dirty=false;
    root.addEventListener('input',()=>{dirty=true;});
    if (interval>=15) setInterval(async()=>{
      if (document.hidden||dirty||one('dialog[open]',document)||one('input:focus,select:focus')||document.fullscreenElement) return;
      if (!one('details[open] form')) {
        const sections=all('[data-nx-col] details');
        save('sections'+key,sections.map(d=>d.open),sessionStorage);
        document.cookie='awg31_auto=1; Path=/; Max-Age=20; SameSite=Strict';
        location.reload();
      }
    },interval*1000);
  }
  const ends=one('[data-nx-nets]');
  if(ends){
    const nets=JSON.parse(ends.dataset.nxNets), form=ends.closest('form'), f=form.elements;
    function refresh(values={}){
      for(const k of ['a','b']){
        const select=f[k+'net'],old=values[k]||select.value;
        select.replaceChildren(...(nets[f[k].value]||[]).map(s=>new Option(s,s,false,s===old)));
        select.closest('label').hidden=f.kind.value!=='lan';
        f[k+'ip'].closest('label').hidden=f.kind.value!=='hosts';
        f[k+'ip'].required=f.kind.value==='hosts';
      }
      if(f.ping)f.ping.closest('label').hidden=f.kind.value==='lan';
    }
    ends.onchange=()=>refresh();
    one('[data-nx-swap]').onclick=()=>{
      const values={a:f.bnet.value,b:f.anet.value};
      for(const suffix of ['','ip']){
        const a=f['a'+suffix],b=f['b'+suffix];[a.value,b.value]=[b.value,a.value];
      }
      refresh(values);
    };
    refresh();
    const savePair=one('[data-nx-savepair]');
    if(savePair)savePair.onclick=()=>{
      const query=new URLSearchParams({view:'pairs',new:'1',server:f.iface.value});
      for(const k of ['a','b','aip','bip','anet','bnet','kind'])query.set(k,f[k].value);
      location.href='/monitor?'+query;
    };
  }
  const form=one('[data-nx-op=route],[data-nx-op=smart]');
  if(!form)return;
  const smart=form.dataset.nxOp==='smart', f=form.elements;
  const output=one('[data-nx-result]'),t=JSON.parse(output.dataset.nxResult);
  const progress=one('progress',output),box=one('[role=status]',output);
  const stop=one('[data-nx-do=stop]'),extend=one('[data-nx-do=extend]'),download=one('[data-nx-do=report]');
  const info=smart?JSON.parse(root.dataset.info):{};
  const date=v=>v?localStamp(new Date(v*1000)):'—';
  const platformKey='platform.'+f.iface.value+'.'+f.a.value;
  const flag=name=>one('input[name="'+name+'"]',root)?.checked;
  let data,first,flows,rough,elapsed,report,stopping=false,running=false;
  function platform(){
    all('[data-nx-os]').forEach(p=>{p.hidden=p.dataset.nxOs!==f.platform.value;});
    save(platformKey,{name:f.remember.checked?f.platform.value:''});
  }
  if(smart){
    const os=read(platformKey).name;
    if(os){f.platform.value=os;f.remember.checked=true;}
    platform();
    f.platform.onchange=platform;f.remember.onchange=platform;
  }
  function preview(){
    if(!report)return '';
    const selected={};
    for(const [key,value] of Object.entries(report)){
      if(!smart||key==='time'||(key==='client'?!flag('redact'):flag(key)))selected[key]=value;
    }
    const text=smart&&one('[name=format]').value==='txt'?
      Object.entries(selected).map(([k,v])=>k+' · '+(Array.isArray(v)?v.join('\n'):v)).join('\n'):JSON.stringify(selected,null,2);
    if(smart)one('[data-nx-preview]').textContent=text;
    return text;
  }
  function render(){
    const smartRoute=first.routes||[],echo=first.echoes||[],fw=first.firewall||[];
    const bool=v=>v===true?t.yes:v===false?t.no:t.unknown;
    const directions=data.get('direction')==='out'?[0]:data.get('direction')==='in'?[1]:[0,1];
    let verdict=t.partial;
    const lines=[],checks=[];
    const row=(s,cls='')=>{const el=document.createElement('div');el.className=cls;el.textContent=s;box.append(el);};
    const line=(label,value,tone='')=>{
      const el=document.createElement('div'),name=document.createElement('span'),what=document.createElement('b');
      el.className='tm-line';name.textContent=label;what.textContent=value;if(tone)what.className='tm-c-'+tone;
      el.append(name,what);box.append(el);
    };
    const verdictTone=v=>v===true?'ok':v===false?'down':'unknown';
    box.replaceChildren();
    if(smart&&data.has('hs'))checks.push('VPN · '+info.hs);
    if(smart&&data.has('config'))checks.push('Config · '+info.config);
    const names=smart?[t.vpn,t.host]:[data.get('a'),data.get('b')];
    for(const [i,r] of smartRoute.entries())checks.push(names[i]+' · '+t.routes+' · '+bool(r));
    if('forward' in first)checks.push(t.forward+' · '+bool(first.forward));
    if(data.has('firewall')&&!fw.length)checks.push(t.noactive);
    for(const i of directions){
      if(!fw[i])continue;
      const trace=first.details?.[i];
      checks.push(names[i]+' → '+names[1-i]+' · FORWARD · '+(fw[i]==='unknown'?t.unknown:fw[i].toUpperCase())+
        (trace?.length&&trace[2]===fw[i]?' · '+trace[0]+' № '+trace[1]:''));
    }
    echo.forEach((v,i)=>{
      if(!(data.has(smart&&i===1?'hosts':'ping'))||data.get('kind')==='lan')return;
      lines.push(names[i]+' · ICMP · '+(v?v.received+'/'+first.count+' · '+(v.avg??'—')+' ms · '+t.loss+' '+v.loss+' %':t.none));
    });
    if(!smart&&flows){
      const seen=directions.filter(i=>flows[i][0]>0);
      verdict=seen.length===2?t.both:seen.length?t.one:t.empty;
      if(directions.length===1&&seen.length)verdict=directions[0]===0?t.out:t.in;
      for(const i of directions){
        const [n,bytes,last]=flows[i];
        lines.push(names[i]+' → '+names[1-i]+' · '+t.packets+' '+(rough?'≥ ':'')+n+' · '+t.bytes+' '+(rough?'≥ ':'')+bytes+' · '+date(last));
      }
    }else if(smart){
      if(echo[0]?.received===0)verdict=t.vpnfail;
      else if(echo[0]?.received&&echo[1]?.received===0)verdict=t.lanfail;
      else if(echo[0]?.received&&(!data.get('aip')||!data.has('hosts')||echo[1]?.received))verdict=t.smartok;
      if(smartRoute.includes(false))verdict=t.noroute;
    }
    if(!smart&&smartRoute.includes(false))checks.push(t.noroute);
    if(!smart&&directions.some(i=>['drop','reject'].includes(fw[i])))checks.push(t.blocked);
    row(verdict,'mb-box');
    if(smart)for(const s of [...lines,...checks])row(s);
    else{
      const icmp=i=>{const v=echo[i];line(names[i]+' · ICMP',v?v.received?v.received+' / '+first.count+' · '+Math.round(v.avg)+' ms':t.none:t.unknown,v?v.received?'ok':'down':'unknown');};
      const shown=data.has('ping')&&data.get('kind')!=='lan';
      if(smartRoute.length)line(names[0]+' · AllowedIPs',bool(smartRoute[0]),verdictTone(smartRoute[0]));
      for(const i of directions)if(fw[i])line((i?'← ':'→ ')+f.iface.value+' · FORWARD',fw[i]==='unknown'?t.unknown:fw[i].toUpperCase(),fw[i]==='accept'?'ok':fw[i]==='unknown'?'unknown':'down');
      if(first.forward===false)line(t.forward,t.no,'down');
      if(smartRoute.length>1)line(names[1]+' · AllowedIPs',bool(smartRoute[1]),verdictTone(smartRoute[1]));
      if(shown){icmp(0);icmp(1);}
      if(flows)for(const i of directions)line((i?'← ':'→ ')+t.packets,(rough?'≥ ':'')+flows[i][0],flows[i][0]?'ok':'unknown');
      if(smartRoute.includes(false))row(t.noroute);
      if(directions.some(i=>['drop','reject'].includes(fw[i])))row(t.blocked);
    }
    if(verdict===t.one)row(t.onehint);
    if(verdict===t.empty)row(t.emptyhint);
    report={time:date(first.at),client:smart?[data.get('a'),info.vpn,data.get('aip')]:[...names,data.get('aip'),data.get('bip'),data.get('anet'),data.get('bnet')],
      conclusion:verdict,measure:lines,routes:checks};
    if(smart){
      report.version=info.version;
      report.advice=one('[data-nx-os]:not([hidden])')?.textContent||'';
      report.events=(first.events||[]).map(e=>date(e.start)+' · '+e.kind);
    }else report.seconds=elapsed;
    preview();
  }
  async function run(more){
    if(running)return;
    if(!more){
      data=new FormData(form);elapsed=0;first=null;report=null;
      flows=[[0,0,0],[0,0,0]];rough=false;
      if(smart)data.set('events','1');
      if(smart)one('[data-nx-preview]').textContent='';
    }
    const duration=smart?10:more?60:Number(data.get('seconds'));
    const offset=elapsed;
    running=true;stopping=false;
    const controls=all('input,button,select',form).filter(el=>!el.disabled);
    controls.forEach(el=>{el.disabled=true;});
    output.hidden=false;stop.hidden=smart;extend.hidden=true;download.hidden=true;
    progress.hidden=false;progress.max=duration;progress.value=0;
    box.textContent=t.running;
    const start=Date.now();
    const timer=setInterval(()=>{
      const now=Math.min(duration,Math.floor((Date.now()-start)/1000));
      progress.value=now;
      stop.textContent=t.stop+' · '+now+' / '+duration+' s';
    },300);
    try{
      do{
        const res=await fetch(form.action,{method:'POST',body:data});
        const result=await res.json();
        if(!res.ok||result.status!=='done')throw Error(result.error||t[result.status]||t.error);
        if(!first){first=result;data.set('token',result.token);}
        if(!smart){
          elapsed+=15;
          rough=rough||result.rough;
          if(!result.flows)flows=null;
          else if(flows)result.flows.forEach(([n,b,last],i)=>{
            flows[i][0]+=n;flows[i][1]+=b;flows[i][2]=Math.max(last,flows[i][2]);
          });
        }
        render();
      }while(!smart&&!stopping&&elapsed-offset<duration);
      extend.hidden=smart;download.hidden=false;
    } catch(err){box.textContent=err.message||t.error;}
    finally{
      clearInterval(timer);progress.hidden=true;stop.hidden=true;stop.disabled=false;
      controls.forEach(el=>{el.disabled=false;});running=false;
    }
  }
  form.addEventListener('submit',e=>{e.preventDefault();run(false);});
  form.addEventListener('change',()=>{if(!running){output.hidden=true;report=null;if(smart)one('[data-nx-preview]').textContent='';}});
  root.addEventListener('change',preview);
  stop.onclick=()=>{stopping=true;stop.disabled=true;};
  extend.onclick=()=>run(true);
  download.onclick=()=>{
    const blob=new Blob([preview()],{type:'text/plain;charset=utf-8'});
    const a=document.createElement('a');a.href=URL.createObjectURL(blob);
    a.download='awg31-network.'+(smart?one('[name=format]').value:'json');a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  };
})();

// 1.17: the settings of a server. What was edited is named above the buttons, and leaving with edits asks first.
(() => {
  const root = document.querySelector('[data-conf]');
  if (!root) return;
  const legacy = {'#rotation': 'rotate', '#server-mode': 'access', '#obfuscation': 'obf', '#routing-templates': 'new'}[location.hash];
  if (legacy && !new URLSearchParams(location.search).has('part')) {
    location.replace(location.pathname + '?part=' + legacy);
    return;
  }
  const form = root.querySelector('[data-conf-form]');
  if (!form) return;
  const was = JSON.parse(form.dataset.was || '{}');
  const box = form.querySelector('[data-conf-changes]');
  const key = form.elements.namedItem('HeaderProtectionKey');
  const firstKey = key ? key.defaultValue : '';
  let leaving = false;
  const valueOf = (name) => {
    const field = form.elements.namedItem(name);
    return field ? String(field.value).trim() : was[name];
  };
  const shown = (name, value) => {
    const field = form.elements.namedItem(name);
    if (field && field.tagName === 'SELECT') return [...field.options].find((o) => o.value === value)?.text.split(':')[0] || value;
    if (name === 'mode') return [...form.querySelectorAll('input[name="mode"]')].find((o) => o.value === value)?.closest('label')?.querySelector('strong')?.textContent.trim() || value;
    return value || '—';
  };
  const labelOf = (name) => {
    const field = form.elements.namedItem(name);
    if (name === 'mode') return form.querySelector('.mode-choice legend')?.textContent || name;
    return field?.closest?.('label')?.querySelector('span')?.textContent || name;
  };
  const changes = () => {
    const list = Object.keys(was).filter((name) => valueOf(name) !== was[name]);
    if (key && key.value !== firstKey) list.push('HeaderProtectionKey');
    return list;
  };
  const update = () => {
    const list = changes();
    box.hidden = !list.length;
    box.replaceChildren();
    if (!list.length) return;
    const title = document.createElement('b');
    title.textContent = form.dataset.changed + ' · ' + list.length;
    const text = document.createElement('span');
    text.textContent = list.map((name) => labelOf(name) + (name in was ? ' ' + shown(name, was[name]) + ' → ' + shown(name, valueOf(name)) : '')).join('  ·  ');
    box.append(title, text);
  };
  form.addEventListener('input', update);
  form.addEventListener('change', update);
  document.addEventListener('awg31:generated', update);
  form.addEventListener('submit', () => { leaving = true; });
  form.querySelector('.mb-foot a')?.addEventListener('click', () => { leaving = true; });
  window.addEventListener('pageshow', () => { leaving = false; });
  window.addEventListener('beforeunload', (event) => {
    if (!leaving && changes().length) { event.preventDefault(); event.returnValue = true; }
  });
  update();
})();

// 1.18: the network map. Lines are drawn between the cards as they stand, so filters, folded groups and zoom need no layout maths.
(() => {
  const root = document.getElementById('tm');
  if (!root) return;
  const one = (s, r = root) => r.querySelector(s), all = (s, r = root) => [...r.querySelectorAll(s)];
  const table = root.hasAttribute('data-tm-table');
  const search = one('[data-tm-search]'), group = one('[data-tm-group]'), state = one('[data-tm-state]');
  const onlyNets = one('[data-tm-nets]'), onlyBad = one('[data-tm-bad]');
  const trouble = ['down', 'lan', 'poor'];
  const number = (ip) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip.split('.').every((v) => Number(v) < 256) ? ip.split('.').reduce((n, v) => n * 256 + Number(v), 0) : null;
  const inside = (ip, net) => {
    const [address, prefix] = net.split('/'), a = number(ip), b = number(address);
    if (a === null || b === null) return false;
    const size = 2 ** (32 - Number(prefix));
    return Math.floor(a / size) === Math.floor(b / size);
  };
  const nets = (el) => el.dataset.net ? el.dataset.net.split(',') : [];
  const wanted = (el, groupName) => {
    const term = search.value.trim().toLowerCase(), d = el.dataset;
    return (!group.value || group.value.slice(1) === groupName) && (!state?.value || state.value === d.state) && (!onlyNets?.checked || d.net) &&
      (!onlyBad?.checked || trouble.includes(d.state)) &&
      (!term || (d.name + ' ' + d.ip + ' ' + d.net).toLowerCase().includes(term) || nets(el).some((net) => inside(term, net)));
  };
  const count = (n, total) => root.dataset.shown.replace('{n}', n).replace('{total}', total);

  if (table) {
    const body = one('tbody'), info = one('[data-tm-count]');
    const filter = () => {
      const rows = all('.tm-item');
      for (const row of rows) row.hidden = !wanted(row, row.dataset.group);
      if (info) info.textContent = count(rows.filter((x) => !x.hidden).length, rows.length);
    };
    for (const field of [search, group, state, onlyNets]) field.addEventListener('input', filter);
    for (const button of all('[data-tm-sort]')) button.addEventListener('click', () => {
      const head = button.closest('th'), up = head.getAttribute('aria-sort') !== 'ascending', index = Number(button.dataset.tmSort);
      for (const th of all('th[aria-sort]')) th.setAttribute('aria-sort', 'none');
      head.setAttribute('aria-sort', up ? 'ascending' : 'descending');
      const key = (row) => row.children[index].dataset.key;
      const order = button.dataset.kind === 'num' ? (a, b) => Number(key(a)) - Number(key(b)) : (a, b) => key(a).localeCompare(key(b), undefined, {numeric: true});
      body.append(...all('.tm-item').sort((a, b) => order(a, b) * (up ? 1 : -1)));
    });
    filter();
    return;
  }

  const pan = one('.tm-pan'), side = one('.tm-side'), info = one('[data-tm-panel=info]'), route = one('[data-tm-panel=route]');
  const foldAll = one('[data-tm-fold]'), scaleText = one('[data-tm-scale]');
  let board = one('.tm-board'), pairs = JSON.parse(root.dataset.pairs || '[]'), picked = '', path = null, scale = 1;
  const read = (key) => { try { return JSON.parse(sessionStorage.getItem('awg31.map.' + key + location.pathname)); } catch { return null; } };
  const save = (key, value) => { try { sessionStorage.setItem('awg31.map.' + key + location.pathname, JSON.stringify(value)); } catch { /* the map works without it */ } };
  const rowOf = (name) => all('.tm-row').find((row) => row.dataset.name === name);
  const folded = new Map(Object.entries(read('folded') || {}));
  const many = all('.tm-row').length >= Number(root.dataset.fold);

  function draw() {
    const lines = one('.tm-lines'), box = board.getBoundingClientRect();
    if (!box.width) return;
    const at = (el, right) => {
      const r = el.getBoundingClientRect();
      return [((right ? r.right : r.left) - box.left) / scale, (r.top + r.height / 2 - box.top) / scale];
    };
    lines.replaceChildren();
    for (const label of all('.tm-pair')) label.remove();
    const add = (d, css, tone) => {
      const el = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      el.setAttribute('d', d);
      el.setAttribute('class', 'tm-l tm-l-' + tone + ' ' + css);
      lines.append(el);
      if (['ok', 'pair'].includes(tone) && !css.includes('tm-l-dim')) {              // 1.26: what is connected flows, as in the tree
        const run = el.cloneNode();
        run.setAttribute('class', 'tm-run tm-l-' + tone);
        lines.append(run);
      }
    };
    const curve = ([x1, y1], [x2, y2], css, tone) => {
      const middle = (x1 + x2) / 2;
      add(`M${x1} ${y1}C${middle} ${y1} ${middle} ${y2} ${x2} ${y2}`, css, tone);
    };
    const start = at(one('.tm-server'), true);
    for (const box of all('.tm-group')) {
      if (box.hidden) continue;
      if (box.classList.contains('is-folded')) { curve(start, at(one('.tm-ghead', box), false), 'tm-l-wide', box.dataset.tone); continue; }
      for (const row of all('.tm-row', box)) {
        if (row.hidden) continue;
        const css = path ? path.names.includes(row.dataset.name) ? 'tm-l-on' : 'tm-l-dim' : '';
        curve(start, at(one('.tm-node', row), false), css, row.dataset.tone);
        for (const net of all('.tm-net', row)) curve(at(one('.tm-node', row), true), at(net, false), path && path.nets.includes(net.dataset.net) ? 'tm-l-on' : css && 'tm-l-dim', net.dataset.tone === 'unknown' ? row.dataset.tone : net.dataset.tone);
      }
    }
    const end = (name, net) => {
      const row = rowOf(name);
      if (!row || row.hidden) return null;
      const box = row.closest('.tm-group');
      if (box.hidden) return null;
      if (box.classList.contains('is-folded')) return one('.tm-ghead', box);
      return (net && all('.tm-net', row).find((x) => x.dataset.net === net)) || one('.tm-node', row);
    };
    let step = 0;
    const edge = path || !pairs.length ? 0 : Math.max(...all('.tm-net,.tm-node,.is-folded .tm-ghead').filter((x) => x.offsetParent).map((x) => at(x, true)[0]));
    if (!path) for (const pair of pairs) {
      const a = end(pair.a, pair.an), b = end(pair.b, pair.bn);
      if (!a || !b || a === b) continue;
      const [x1, y1] = at(a, true), [x2, y2] = at(b, true);
      const side = edge + 34 + 14 * (step++ % 4);
      add(`M${x1} ${y1}C${side} ${y1} ${side} ${y1} ${side} ${(y1 + y2) / 2}C${side} ${y2} ${side} ${y2} ${x2} ${y2}`, 'tm-l-pair', pair.tone);
      const label = document.createElement('a');
      label.className = 'tm-pair tm-c-' + pair.tone;
      label.href = pair.url; label.title = pair.title; label.textContent = pair.text;
      label.style.left = side + 6 + 'px'; label.style.top = (y1 + y2) / 2 + 'px';
      board.append(label);
    }
  }
  function zoom(value) {
    scale = Math.min(2, Math.max(.4, value));
    board.style.zoom = String(scale);
    scaleText.textContent = Math.round(scale * 100) + ' %';
    draw();
  }
  const fit = () => { zoom(1); zoom(Math.min(1, (pan.clientWidth - 4) / board.scrollWidth)); };

  function fold() {
    const term = search.value.trim() || onlyBad.checked;
    for (const box of all('.tm-group')) {
      const closed = !term && !path && (folded.has(box.dataset.group) ? folded.get(box.dataset.group) : many);
      box.classList.toggle('is-folded', closed);
      one('.tm-ghead', box).setAttribute('aria-expanded', String(!closed));
    }
    const open = all('.tm-group').some((box) => !box.classList.contains('is-folded'));
    foldAll.textContent = open ? foldAll.dataset.close : foldAll.dataset.open;
  }
  function filter() {
    for (const box of all('.tm-group')) {
      let any = false;
      for (const row of all('.tm-row', box)) {
        row.hidden = !wanted(row, box.dataset.group);
        any ||= !row.hidden;
      }
      box.hidden = !any;
    }
    fold(); draw();
  }
  function select(name, move = false) {
    const card = all('template[data-tm-card]').find((x) => x.dataset.tmCard === name);
    picked = card ? name : '';
    info.replaceChildren((card || one('template[data-tm-summary]')).content.cloneNode(true));
    for (const row of all('.tm-row')) one('.tm-node', row).setAttribute('aria-pressed', String(row.dataset.name === picked));
    rates();
    if (route && !route.hidden) toggleRoute(false);
    if (move && picked) {
      const row = rowOf(picked);
      if (row && row.closest('.is-folded')) { folded.set(row.closest('.tm-group').dataset.group, false); fold(); draw(); }
      row?.scrollIntoView({block: 'nearest', inline: 'nearest'});
    }
    if (picked && window.innerWidth < 1100 && !move) side.scrollIntoView({block: 'nearest', behavior: 'smooth'});
  }
  const speeds = new Map(), counters = new Map();
  function measure() {
    const now = performance.now();
    for (const row of all('.tm-row')) {
      const old = counters.get(row.dataset.name), rx = Number(row.dataset.rx), tx = Number(row.dataset.tx);
      if (old && rx >= old.rx && tx >= old.tx) {
        const mbit = (n, before) => ((n - before) * 8 / (now - old.at) / 1000).toFixed(2);
        speeds.set(row.dataset.name, '↓ ' + mbit(tx, old.tx) + ' · ↑ ' + mbit(rx, old.rx));
      }
      counters.set(row.dataset.name, {rx, tx, at: now});
    }
  }
  function rates() { for (const el of all('[data-tm-rate]', info)) el.textContent = speeds.get(el.dataset.tmRate) || '—'; }

  // ---- the route
  const form = route && one('[data-nx-op=route]');
  function toggleRoute(on) {
    if (!route) return;
    route.hidden = !on; info.hidden = on;
    if (!on && path) { path = null; board.classList.remove('has-route'); for (const el of all('.is-on')) el.classList.remove('is-on'); fold(); draw(); }
  }
  function resolve(text) {
    const value = text.trim().toLowerCase();
    for (const row of all('.tm-row')) {
      if (row.dataset.state === 'off') continue;
      if (value === row.dataset.name.toLowerCase() || value === row.dataset.ip) return {name: row.dataset.name, vpn: row.dataset.ip};
    }
    let best = null;
    for (const row of all('.tm-row')) {
      if (row.dataset.state === 'off') continue;
      for (const net of nets(row)) {
        if (value === net) return {name: row.dataset.name, net};
        if (inside(value, net) && (!best || Number(net.split('/')[1]) > Number(best.net.split('/')[1]))) best = {name: row.dataset.name, net, host: value};
      }
    }
    return best;
  }
  function mark(a, b) {
    path = {names: [a.name, b.name], nets: [a.net, b.net].filter(Boolean)};
    board.classList.add('has-route');
    for (const row of all('.tm-row')) row.classList.toggle('is-on', path.names.includes(row.dataset.name));
    for (const net of all('.tm-net')) net.classList.toggle('is-on', path.nets.includes(net.dataset.net) && path.names.includes(net.closest('.tm-row').dataset.name));
    search.value = ''; group.value = ''; onlyBad.checked = false;
    filter();
  }
  if (form) {
    const wrong = one('.tm-wrong', form), f = form.elements;
    const ends = () => ['a', 'b'].map((key) => one(`[data-tm-end=${key}]`, form));
    const apply = () => {
      const fields = ends(), found = fields.map((x) => resolve(x.value));
      const missing = fields.filter((x, i) => !found[i]);
      wrong.hidden = !missing.length && found[0].name !== found[1].name;
      if (!wrong.hidden) { wrong.textContent = missing.length ? wrong.dataset.text + missing.map((x) => x.value || '—').join(', ') : wrong.dataset.same; return false; }
      const [a, b] = found;
      const kind = a.vpn && b.vpn ? 'vpn' : a.net && b.net && !a.host && !b.host ? 'lan' : 'hosts';
      f.kind.value = kind; f.a.value = a.name; f.b.value = b.name;
      f.kind.dispatchEvent(new Event('change', {bubbles: true}));
      for (const [key, end] of [['a', a], ['b', b]]) {
        if (kind === 'lan') f[key + 'net'].value = end.net;
        // A whole network against one device: its first address stands for it only when the reader names one.
        if (kind === 'hosts') f[key + 'ip'].value = end.host || end.vpn || '';
      }
      if (kind === 'hosts' && !(f.aip.value && f.bip.value)) { wrong.hidden = false; wrong.textContent = wrong.dataset.both; return false; }
      mark(a, b);
      return true;
    };
    form.addEventListener('submit', (event) => { if (!apply()) { event.preventDefault(); event.stopImmediatePropagation(); } }, true);
    const watch = one('[data-nx-savepair]', form);
    watch.addEventListener('click', (event) => { if (!apply()) event.stopImmediatePropagation(); }, true);
    // Chosen by hand in the options: the two fields above follow.
    form.addEventListener('change', (event) => {
      if (!event.isTrusted || !['kind', 'a', 'b', 'anet', 'bnet', 'aip', 'bip'].includes(event.target.name)) return;
      const [a, b] = ends(), kind = f.kind.value;
      for (const [key, field] of [['a', a], ['b', b]]) field.value = kind === 'lan' ? f[key + 'net'].value : kind === 'hosts' ? f[key + 'ip'].value : f[key].value;
    });
    one('[data-tm-route]').addEventListener('click', () => { toggleRoute(true); ends()[0].focus(); });
    one('[data-tm-close]').addEventListener('click', () => { toggleRoute(false); });
  }

  root.addEventListener('click', (event) => {
    const node = event.target.closest('.tm-node'), head = event.target.closest('.tm-ghead');
    const pick = event.target.closest('[data-tm-pick]'), from = event.target.closest('[data-tm-from]');
    if (node) select(node.closest('.tm-row').dataset.name === picked && route?.hidden !== false ? '' : node.closest('.tm-row').dataset.name);
    if (pick) select(pick.dataset.tmPick, true);
    if (from) { toggleRoute(true); one('[data-tm-end=a]').value = from.dataset.tmFrom; one('[data-tm-end=b]').value = ''; one('[data-tm-end=b]').focus(); }
    if (head) {
      const box = head.closest('.tm-group');
      folded.set(box.dataset.group, !box.classList.contains('is-folded'));
      save('folded', Object.fromEntries(folded));
      fold(); draw();
    }
  });
  foldAll.addEventListener('click', () => {
    const close = all('.tm-group').some((box) => !box.classList.contains('is-folded'));
    for (const box of all('.tm-group')) folded.set(box.dataset.group, close);
    save('folded', Object.fromEntries(folded));
    fold(); draw();
  });
  for (const field of [search, group, onlyBad]) field.addEventListener('input', () => { if (path) toggleRoute(false); filter(); });
  for (const button of all('[data-tm-zoom]')) button.addEventListener('click', () => {
    if (button.dataset.tmZoom === 'fit') fit(); else zoom(scale + (button.dataset.tmZoom === 'plus' ? .1 : -.1));
  });
  one('[data-tm-full]').addEventListener('click', () => { if (document.fullscreenElement) document.exitFullscreen(); else root.requestFullscreen?.(); });
  let drag = null;
  pan.addEventListener('pointerdown', (event) => {
    if (event.pointerType !== 'mouse' || event.target.closest('a,button')) return;
    drag = [event.clientX + pan.scrollLeft, event.clientY + pan.scrollTop];
    pan.setPointerCapture(event.pointerId);
  });
  pan.addEventListener('pointermove', (event) => { if (drag) pan.scrollTo(drag[0] - event.clientX, drag[1] - event.clientY); });
  pan.addEventListener('lostpointercapture', () => { drag = null; });

  // The server card stays in sight in a tall diagram, so its lines follow the scroll.
  let frame = 0;
  pan.addEventListener('scroll', () => { frame ||= requestAnimationFrame(() => { frame = 0; draw(); }); }, {passive: true});

  // ---- fresh numbers without a reload: what is open, chosen or typed stays
  const refresh = one('[data-tm-refresh]');
  let timer = 0;
  async function reload() {
    if (document.hidden || path || (route && !route.hidden) || document.querySelector('dialog[open]')) return;
    try {
      const reply = await fetch(location.href, {cache: 'no-store'});
      if (!reply.ok) return;
      const next = new DOMParser().parseFromString(await reply.text(), 'text/html').getElementById('tm');
      if (!next || path || (route && !route.hidden)) return;
      board.replaceWith(document.adoptNode(one('.tm-board', next)));
      board = one('.tm-board');
      one('[data-tm-cards]').replaceWith(document.adoptNode(one('[data-tm-cards]', next)));
      one('template[data-tm-summary]').replaceWith(document.adoptNode(one('template[data-tm-summary]', next)));
      pairs = JSON.parse(next.dataset.pairs || '[]');
      watcher.disconnect(); watcher.observe(board);
      measure();
      board.style.zoom = String(scale);
      const keep = picked, y = side.scrollTop;
      filter(); select(keep, false); side.scrollTop = y;
    } catch { /* the next round tries again */ }
  }
  const every = () => { clearInterval(timer); if (Number(refresh.value)) timer = setInterval(reload, Number(refresh.value) * 1000); };
  try { const kept = localStorage.getItem('awg31.map.refresh'); if (kept && [...refresh.options].some((o) => o.value === kept)) refresh.value = kept; } catch { /* default */ }
  refresh.addEventListener('change', () => { try { localStorage.setItem('awg31.map.refresh', refresh.value); } catch { /* not kept */ } every(); });

  const watcher = new ResizeObserver(() => draw());
  measure(); filter(); fit(); every();
  if (scale < .7) zoom(.7);          // a phone: readable first, the button shows the whole
  watcher.observe(board); window.addEventListener('resize', draw);
  document.fonts?.ready.then(draw);
  if (root.dataset.picked) select(root.dataset.picked, true);
  else if (search.value.trim()) { const found = resolve(search.value); if (found) select(found.name, true); }
  if (root.dataset.route === '1' && route) { toggleRoute(true); }
})();

// 1.24: the map of every server takes fresh numbers by itself; the place, the choice and a half-typed search stay.
{
  const root = document.getElementById('wm'), every = root?.querySelector('[data-wm-refresh]');
  if (every) {
    const key = 'awg31.map.refresh', stale = root.querySelector('[data-wm-stale]');
    let timer = 0, busy = false;
    const reload = async () => {
      if (busy || document.hidden || document.querySelector('dialog[open]') || root.querySelector('.tm-wrap :focus-visible')) return;
      busy = true;
      try {
        const reply = await fetch(location.href, {cache: 'no-store', automatic: true});
        const next = new DOMParser().parseFromString(await reply.text(), 'text/html');
        if (!reply.ok || !next.querySelector('#wm .tm-wrap')) throw new Error();
        if (root.querySelector('.tm-wrap :focus-visible')) return;
        const spots = ['.wm-pan', '.tm-side'].map((s) => [s, root.querySelector(s).scrollLeft, root.querySelector(s).scrollTop]);
        for (const part of ['#wm .tm-wrap', '#wm .tm-legend', '[data-wm-note]']) document.querySelector(part).replaceWith(document.adoptNode(next.querySelector(part)));
        for (const [s, x, y] of spots) root.querySelector(s).scrollTo(x, y);
        stale.textContent = '';
      } catch { stale.textContent = stale.dataset.wmStale; } finally { busy = false; }
    };
    const start = () => { clearInterval(timer); if (Number(every.value)) timer = setInterval(reload, Number(every.value) * 1000); };
    try { const kept = localStorage.getItem(key); if (kept && [...every.options].some((o) => o.value === kept)) every.value = kept; } catch { /* default */ }
    every.addEventListener('change', () => { try { localStorage.setItem(key, every.value); } catch { /* not kept */ } start(); });
    start();
  }
}

// 1.19: filters of the analytics pages apply as soon as they change.
for (const form of document.querySelectorAll('form[data-auto]')) form.addEventListener('change', (event) => { if (!event.target.matches('[data-logs-auto]')) form.requestSubmit(); });

// 1.21.1: a newer release appears at the foot of the page without a reload. Asked when a page opens and when
// somebody returns to it, never by a timer alone: that would keep a forgotten session alive.
{
  const foot = document.querySelector('[data-release-watch]');
  let asked = 0, tries = 0;
  const ask = async () => {
    asked = Date.now();
    try {
      const reply = await fetch('/api/release', { headers: { Accept: 'application/json' }, cache: 'no-store', credentials: 'same-origin' });
      if (!reply.ok || foot.querySelector('.sidebar-update')) return;
      const data = await reply.json();
      if (data.html) {
        foot.prepend(...new DOMParser().parseFromString(data.html, 'text/html').body.childNodes);
        foot.classList.add('has-update');
        const link = document.querySelector('[data-nav-key="maintenance"]');
        if (link) { link.dataset.hasNews = ''; link.setAttribute('aria-label', `${link.textContent.trim()}: ${link.parentElement.dataset.news}`); }
      } else if (data.busy && ++tries < 12) setTimeout(ask, 2000);
    } catch { /* the next page asks again */ }
  };
  if (foot) {
    setTimeout(ask, 1200);
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && Date.now() - asked > 300000 && !foot.querySelector('.sidebar-update')) { tries = 0; ask(); }
    });
  }
}

// 1.26: a speed with the unit that suits it: ["1,4", "Кбит/с"], ["9,6", "Мбит/с"]. A ping is about 1 Kbit/s and must be seen.
// like: the speed whose unit is taken, for numbers that stand together.
function awgSpeed(mbit, words, like = mbit) {
  const [scale, unit] = like >= 1000 ? [.001, words.gbit] : like >= 1 ? [1, words.mbit] : [1000, words.kbit], value = mbit * scale;
  return [value.toLocaleString(document.documentElement.lang === 'ru' ? 'ru' : 'en', { maximumFractionDigits: value < 100 && value >= .05 ? 1 : 0 }), unit];
}
// How fast the light runs along a line; it stands still only when nothing passes.
const awgPace = (mbit) => mbit < .00005 ? 0 : mbit < 1 ? 1 : mbit < 5 ? 2 : mbit < 25 ? 3 : 4;

// 1.26: the network as a tree. The machine is in the middle with its load as three rings, the servers are around it,
// the clients at the ends. Width, size and speed show the traffic between two readings; nothing here is made up.
{
  const box = document.getElementById('net-tree');
  if (box) {
    const NS = 'http://www.w3.org/2000/svg', words = box.dataset;
    const narrow = matchMedia('(max-width:760px)'), calm = matchMedia('(prefers-reduced-motion:reduce)');
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('role', 'group'); svg.setAttribute('aria-label', words.label);
    box.prepend(svg);
    const lost = box.querySelector('.net-lost');
    const el = (name, attrs = {}, parent = svg, text = '') => {
      const node = document.createElementNS(NS, name);
      for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
      if (text !== '') node.textContent = text;
      parent.append(node);
      return node;
    };
    const tone = (name) => 'tone-' + (Number(name.replace(/\D/g, '')) || 0) % 6;
    const speed = (mbit, like) => awgSpeed(mbit, words, like);
    const thick = (mbit) => 2 + Math.min(16, 3.2 * Math.log2(1 + mbit));
    const size = (mbit) => 9 + Math.min(27, 6 * Math.log2(1 + mbit));
    const cut = (name, length) => name.length > length ? name.slice(0, length - 1) + '…' : name;
    let before = null, data = null, drawn = '', parts = null, picked = {}, pickedAt = 0, misses = 0, busy = false;

    const sum = (items, key) => items.reduce((all, item) => all + item[key], 0);

    // Traffic of every client and server between this reading and the one before it, in Mbit/s.
    function rates(next) {
      const now = performance.now() / 1000, seconds = before ? now - before.at : 0, count = new Map();
      for (const s of next.instances) for (const [name, rx, tx] of s.list || []) count.set(s.interface + '/' + name, [rx, tx]);
      const rate = (key, way) => {
        const old = before?.count.get(key)?.[way], value = count.get(key)[way];
        return seconds > .5 && old !== undefined && value >= old ? (value - old) * 8 / seconds / 1e6 : 0;
      };
      const servers = next.instances.map((s) => {
        const clients = (s.list || []).map(([name, , , state]) => ({ name, state: s.running ? state : Math.min(state, 1), rx: rate(s.interface + '/' + name, 0), tx: rate(s.interface + '/' + name, 1) }));
        for (const c of clients) c.rate = c.rx + c.tx;
        return { name: s.interface, up: s.running, clients, rate: sum(clients, 'rate'), rx: sum(clients, 'rx'), tx: sum(clients, 'tx') };
      });
      let cpu = data?.cpu ?? null;
      if (before && next.cpu_total > before.cpu_total) cpu = 100 * (1 - (next.cpu_idle - before.cpu_idle) / (next.cpu_total - before.cpu_total));
      const share = (total, free) => total > 0 && Number.isFinite(free) ? 100 * (1 - free / total) : null;
      before = { at: now, count, cpu_total: next.cpu_total, cpu_idle: next.cpu_idle };
      return { servers, cpu, ram: share(next.mem_total, next.mem_available), disk: share(next.disk_total, next.disk_free) };
    }

    // Who is drawn by name. The choice stays for half a minute, so that the branches do not jump with every reading.
    function choose(room) {
      const at = performance.now(), renew = at - pickedAt > 30000;
      for (const s of data.servers) {
        const alive = new Map(s.clients.map((c) => [c.name, c]));
        const kept = picked[s.name];
        const missed = kept && s.clients.some((c) => c.state === 2 && c.rate > 1 && !kept.includes(c.name));
        if (!kept || renew || missed || kept.length !== Math.min(room, s.clients.length) || kept.some((n) => !alive.has(n)))
          picked[s.name] = [...s.clients].sort((a, b) => b.state - a.state || b.rate - a.rate).slice(0, room).map((c) => c.name)
            .sort((a, b) => s.clients.findIndex((c) => c.name === a) - s.clients.findIndex((c) => c.name === b));
      }
      if (renew) pickedAt = at;
    }
    function ends(s, room) {
      const shown = picked[s.name].map((name) => s.clients.find((c) => c.name === name)), rest = s.clients.filter((c) => !picked[s.name].includes(c.name));
      if (rest.length === 1) return [...shown, rest[0]];
      return rest.length ? [...shown, { more: rest.length, state: Math.max(...rest.map((c) => c.state)), rate: sum(rest, 'rate') }] : shown;
    }

    const url = (s, c) => c && !c.more ? `/servers/${s.name}/clients/${encodeURIComponent(c.name)}` : `/servers/${s.name}/${c ? 'clients' : 'overview'}`;
    function branch(path, d) {
      const g = el('g', { class: 'net-line' }, path);
      return { g, band: el('path', { d, class: 'net-band' }, g), run: el('path', { d, class: 'net-run' }, g) };
    }
    function flow(line, mbit, on, most = 18) {
      line.g.classList.toggle('is-off', !on);
      line.band.setAttribute('stroke-width', on ? Math.min(most, thick(mbit)).toFixed(1) : 3);
      const p = String(on ? awgPace(mbit) : 0);
      if (line.run.dataset.pace !== p) line.run.dataset.pace = p;
    }
    function rings(cx, cy, scale) {
      const g = el('g', { class: 'net-host', transform: `translate(${cx} ${cy}) scale(${scale})` });
      const link = el('a', { href: '/', 'aria-label': [words.cpu, words.ram, words.disk].join(', ') }, g);
      const result = {};
      ['cpu', 'ram', 'disk'].forEach((key, i) => {
        const r = 176 - i * 38, d = `M0 ${-r}A${r} ${r} 0 1 1 ${-r} 0`, length = 1.5 * Math.PI * r;
        el('path', { d, class: 'net-track' }, link);
        const arc = el('path', { d, class: 'net-arc', 'stroke-dasharray': `0 ${length + 60}` }, link);
        const label = el('text', { x: -24, y: 8 - r, 'text-anchor': 'end', class: 'net-soft', 'font-size': 17 }, link, words[key] + ' ');
        const value = el('tspan', { class: 'net-value', dx: 8 }, label, '—');
        result[key] = { arc, value, length };
      });
      result.total = el('text', { y: 12, 'text-anchor': 'middle', class: 'net-total' }, link, '0');
      result.unit = el('text', { y: 36, 'text-anchor': 'middle', class: 'net-soft', 'font-size': 16 }, link, words.kbit);
      result.ways = el('text', { y: 60, 'text-anchor': 'middle', class: 'net-soft', 'font-size': 15 }, link);
      return result;
    }
    function clientNode(layer, s, c, x, y, side, limit, small) {
      const a = el('a', { href: url(s, c), class: 'net-client' }, layer);
      const full = c.more ? words.more.replace('{n}', c.more) : c.name;
      el('title', {}, a, full);
      const dot = el('circle', { cx: x, cy: y, r: 9 }, a);
      const label = el('text', { y: y + 6, 'text-anchor': side < 0 ? 'end' : 'start', 'font-size': 17 }, a, cut(full, limit));
      const rate = el('text', { y: y + 24, 'text-anchor': side < 0 ? 'end' : 'start', class: 'net-soft', 'font-size': 14 }, a);
      return { a, dot, label, rate, x, y, side, small };
    }
    function serverNode(layer, s, x, y, r, rated) {
      const a = el('a', { href: url(s), class: 'net-server' }, layer);
      el('circle', { cx: x, cy: y, r }, a);
      el('text', { x, y: y + (rated ? 1 : r / 6), 'text-anchor': 'middle', 'font-size': r / 2 }, a, s.name);
      return rated ? el('text', { x, y: y + r * .42, 'text-anchor': 'middle', class: 'net-soft', 'font-size': r * .26 }, a) : null;
    }
    const spots = new Map();
    function place(s, x, y) { spots.set(s.name, [x, y]); }                  // the button under a stopped server
    function buttons() {
      const matrix = svg.getScreenCTM(), frame = box.getBoundingClientRect();
      for (const s of data?.servers || []) {
        const form = box.querySelector(`[data-tree-start="${s.name}"]`), spot = spots.get(s.name);
        if (!form || !spot || !matrix) continue;
        form.hidden = s.up;
        const at = new DOMPoint(...spot).matrixTransform(matrix);
        form.style.left = `${at.x - frame.left}px`; form.style.top = `${at.y - frame.top}px`;
      }
    }
    new ResizeObserver(buttons).observe(box);

    function wide(room) {
      const n = data.servers.length, alone = n === 1, rows = Math.ceil(n / 2), step = rows > 2 ? 290 : 350;
      const crowd = alone && ends(data.servers[0], room).length > 5, H = Math.max(crowd ? 560 : 480, rows * step + 40), cx = alone ? 520 : 720, cy = H / 2 + 4, lines = el('g'), nodes = el('g');
      svg.setAttribute('viewBox', `100 0 1240 ${H}`);
      svg.classList.toggle('is-long', rows > 2);
      const result = { servers: [], host: null };
      data.servers.forEach((s, i) => {
        const side = alone || i % 2 ? 1 : -1, inSide = alone ? 1 : side > 0 ? Math.floor(n / 2) : Math.ceil(n / 2), row = alone ? 0 : Math.floor(i / 2);
        const x = alone ? crowd ? 920 : 950 : cx + side * 350, y = H / 2 + (row - (inSide - 1) / 2) * step;
        // The upper left quarter of the rings holds their names, so the branches to the left start below it.
        const spread = inSide === 1 ? .2 : side < 0 ? .12 + .62 * row / (inSide - 1) : -.55 + 1.1 * row / (inSide - 1);
        const ex = cx + side * 196 * Math.cos(spread), ey = cy + 196 * Math.sin(spread), mx = (x + ex) / 2;
        const g = el('g', { class: `${tone(s.name)}${s.up ? '' : ' is-down'}` }, lines), top = el('g', { class: g.getAttribute('class') }, nodes);
        const trunk = branch(g, `M${ex} ${ey}C${mx} ${ey} ${mx} ${y} ${x} ${y}`);
        const list = ends(s, room), fan = Math.min(crowd ? 2.4 : 2.2, .56 * (list.length - 1)), R = crowd ? 240 : step > 300 ? 165 : 130;
        const clients = list.map((c, j) => {
          const angle = list.length > 1 ? (j / (list.length - 1) - .5) * fan : 0;
          const px = x + side * Math.cos(angle) * R, py = y + Math.sin(angle) * R * .94;
          return { line: branch(g, `M${x} ${y}L${px} ${py}`), node: clientNode(top, s, c, px, py, side, 15) };
        });
        const said = serverNode(top, s, x, y, 42, !alone && s.up);
        place(s, x - side * 62, y + 54);
        result.servers.push({ trunk, clients, said });
      });
      result.host = rings(cx, cy, 1);
      return result;
    }
    function tall(room) {                                                    // a phone: the tree grows downwards
      const lines = el('g'), nodes = el('g'), result = { servers: [], host: null }, n = data.servers.length, gap = Math.min(10, 40 / n);
      let Y = 392;
      const at = data.servers.map((s) => {
        const list = ends(s, room), h = Math.max(list.length * 48, s.up ? 92 : 160), y = Y + h / 2;
        Y += h + 24;
        return { list, y };
      });
      data.servers.forEach((s, i) => {
        const { list, y } = at[i], k = n - 1 - i, x = 12 + k * gap, turn = .1 + k * Math.min(.13, .5 / n), sx = 215 - 164 * Math.cos(turn), sy = 190 + 164 * Math.sin(turn);
        const g = el('g', { class: `${tone(s.name)}${s.up ? '' : ' is-down'}` }, lines), top = el('g', { class: g.getAttribute('class') }, nodes);
        const trunk = branch(g, `M${sx} ${sy}Q${x} ${sy} ${x} ${sy + 44}V${y - 26}Q${x} ${y} 68 ${y}`);
        const clients = list.map((c, j) => {
          const py = y + (j - (list.length - 1) / 2) * 48;
          return { line: branch(g, `M116 ${y}C170 ${y} 160 ${py} 226 ${py}`), node: clientNode(top, s, c, 226, py, 1, 14, true) };
        });
        serverNode(top, s, 100, y, 32);
        place(s, 100, y + 42);
        result.servers.push({ trunk, clients });
      });
      svg.setAttribute('viewBox', `0 0 390 ${Y}`);
      result.host = rings(215, 190, .86);
      return result;
    }

    function single(room, phone) {                                          // the page of a server: its clients as rows
      const s = data.servers[0], list = ends(s, room), g = el('g', { class: `${tone(s.name)}${s.up ? '' : ' is-down'}` }), step = phone ? 66 : 80;
      const W = phone ? 354 : 1240, H = Math.max(list.length * step, phone ? 150 : 230) + (s.up ? 0 : 50), y = H / 2, x = phone ? 46 : 110, r = phone ? 43 : 84, dot = phone ? 142 : 430;
      svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.classList.add('is-long');
      const result = { servers: [], host: null };
      const clients = list.map((c, j) => {
        const py = y + (j - (list.length - 1) / 2) * step;
        const line = branch(g, `M${x} ${y}C${(x + dot) / 2 + r / 3} ${y} ${(x + dot) / 2} ${py} ${dot} ${py}`);
        const node = clientNode(g, s, c, dot, py, 1, phone ? 19 : 40);
        node.row = phone ? 172 : 490; node.end = W; node.small = phone;
        node.label.setAttribute('font-size', phone ? 17 : 21);
        return { line, node };
      });
      if (!list.length) el('text', { x: dot, y: y + 7, class: 'net-soft', 'font-size': phone ? 15 : 19 }, g, words.none);
      el('circle', { cx: x, cy: y, r, class: 'path-node' }, g);
      result.total = el('text', { x, y: y + (phone ? 5 : 6), 'text-anchor': 'middle', class: 'net-total', 'font-size': phone ? 22 : 38 }, g, '0');
      result.unit = el('text', { x, y: y + (phone ? 21 : 32), 'text-anchor': 'middle', class: 'net-soft', 'font-size': phone ? 12 : 16 }, g, words.kbit);
      result.total.classList.remove('net-total'); result.total.classList.add('path-rate');
      place(s, x, y + r + 12);
      result.servers.push({ trunk: null, clients });
      return result;
    }

    function draw() {
      const n = data.servers.length, phone = narrow.matches, room = words.only ? 8 : phone ? 4 : n === 1 ? 7 : n > 4 ? 3 : 4;
      if (!n) return;
      choose(room);
      const lists = data.servers.map((s) => ends(s, room));
      const shape = JSON.stringify([phone, data.servers.map((s, i) => [s.name, s.up, lists[i].map((c) => c.more ? 0 : c.name)])]);
      if (shape !== drawn) {
        const focus = svg.contains(document.activeElement) ? document.activeElement.getAttribute('href') : '';
        svg.replaceChildren();
        parts = words.only ? single(room, phone) : phone ? tall(room) : wide(room);
        buttons();
        drawn = shape;
        if (focus) [...svg.querySelectorAll('a')].find((a) => a.getAttribute('href') === focus)?.focus();
      }
      data.servers.forEach((s, i) => {
        const part = parts.servers[i];
        if (part.said) part.said.textContent = speed(s.rate).join(' ');
        if (part.trunk) flow(part.trunk, s.rate, s.up, phone ? 7 : 18);
        lists[i].forEach((c, j) => {
          const { line, node } = part.clients[j], on = c.state === 2;
          flow(line, c.rate, on);
          node.a.classList.toggle('is-off', !on);
          if (node.row) {
            node.dot.setAttribute('r', (on ? size(c.rate) * (phone ? .55 : .8) : 8).toFixed(1));
            node.label.setAttribute('x', node.row);
            // Beside a long name on a phone there is no room for the speed: it stands under the name.
            node.label.setAttribute('y', node.y + (phone ? 0 : 6));
            node.rate.setAttribute('x', phone ? node.row : node.end); node.rate.setAttribute('y', node.y + (phone ? 19 : 7)); node.rate.setAttribute('text-anchor', phone ? 'start' : 'end'); node.rate.setAttribute('font-size', phone ? 14 : 21);
            node.rate.classList.toggle('net-soft', phone);
            node.rate.textContent = on ? speed(c.rate).join(' ') : words.off;
            if (c.more) node.label.textContent = words.more.replace('{n}', c.more);
            return;
          }
          const r = on ? size(c.rate) * (node.small ? .62 : 1) : 8, at = node.small ? node.x + 28 : node.x + node.side * (r + 12);
          node.dot.setAttribute('r', r.toFixed(1));
          node.label.setAttribute('x', at);
          node.label.setAttribute('y', node.y + (on ? 0 : 6));
          if (c.more) node.label.textContent = words.more.replace('{n}', c.more);
          node.rate.setAttribute('x', at); node.rate.setAttribute('y', node.y + 19); node.rate.textContent = on ? speed(c.rate).join(' ') : '';
        });
      });
      const all = sum(data.servers, 'rate'), [number, unit] = speed(all);
      if (!parts.host) { parts.total.textContent = data.servers[0].up ? number : '—'; parts.unit.textContent = data.servers[0].up ? unit : words.down; return; }
      for (const key of ['cpu', 'ram', 'disk']) {
        const ring = parts.host[key], value = data[key];
        if (!Number.isFinite(value)) continue;
        ring.value.textContent = `${Math.round(value)}%`;
        ring.arc.setAttribute('stroke-dasharray', `${Math.max(.1, ring.length * Math.min(100, Math.max(0, value)) / 100).toFixed(1)} ${ring.length + 60}`);
        ring.arc.dataset.level = ring.value.dataset.level = value >= 90 ? 'crit' : value >= 70 ? 'warn' : 'ok';
      }
      parts.host.total.textContent = number; parts.host.unit.textContent = unit;
      parts.host.ways.textContent = `↓ ${speed(sum(data.servers, 'rx'), all)[0]}  ↑ ${speed(sum(data.servers, 'tx'), all)[0]}`;
    }

    async function read() {
      if (busy || document.hidden) return;
      busy = true;
      try {
        const reply = await fetch('/api/overview/telemetry?tree=1' + (words.only ? '&only=' + words.only : ''), { cache: 'no-store', credentials: 'same-origin' });
        if (!reply.ok) throw Error(String(reply.status));
        data = rates(await reply.json());
        draw();
        box.classList.add('is-live'); box.classList.remove('is-lost'); lost.textContent = ''; misses = 0;
      } catch {
        if (++misses >= 3 && !box.classList.contains('is-lost')) { box.classList.add('is-lost'); lost.textContent = words.lost; }
      } finally { busy = false; }
    }
    read().then(() => setTimeout(read, 1500));
    setInterval(read, 5000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) read(); });
    narrow.addEventListener('change', () => { if (data) draw(); });
    // A click goes towards the node before its page opens; the page opens all the same if the motion is not wanted.
    svg.addEventListener('click', (event) => {
      const link = event.target.closest('a');
      if (!link || calm.matches || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      const node = link.getBoundingClientRect(), frame = svg.getBoundingClientRect();
      svg.style.transformOrigin = `${node.left + node.width / 2 - frame.left}px ${node.top + node.height / 2 - frame.top}px`;
      svg.classList.add('is-leaving');
      setTimeout(() => { location.href = link.getAttribute('href'); }, 240);
    });
    window.addEventListener('pageshow', () => svg.classList.remove('is-leaving'));
  }
}

// 1.26: the way of one client's traffic on its page, and the speed of every client in the table.
{
  const path = document.querySelector('[data-client-path]'), every = document.getElementById('clients');
  const watch = (url, take) => {
    let busy = false;
    const read = async () => {
      if (busy || document.hidden) return;
      busy = true;
      try {
        const reply = await fetch(url, { cache: 'no-store', credentials: 'same-origin' });
        if (reply.ok) take(await reply.json(), performance.now() / 1000);
      } catch { /* the last numbers stay */ } finally { busy = false; }
    };
    read().then(() => setTimeout(read, 1500));
    setInterval(read, 5000);
  };
  if (path && path.checkVisibility?.() !== false) {
    let before = null;
    watch(path.dataset.url, (data, now) => {
      if (!data.client) return;
      const sum = data.client[0] + data.client[1], on = data.client[2] === 2 && data.running;
      const mbit = before && sum >= before.sum && now - before.now > .5 ? (sum - before.sum) * 8 / (now - before.now) / 1e6 : 0;
      const [number, unit] = awgSpeed(mbit, path.dataset);
      for (const node of path.querySelectorAll('[data-path-rate]')) node.textContent = on ? number : '—';
      for (const node of path.querySelectorAll('[data-path-unit]')) node.textContent = unit;
      for (const line of path.querySelectorAll('[data-path-line]')) {
        line.classList.toggle('is-off', !on);
        line.querySelector('.net-run').dataset.pace = on ? awgPace(mbit) : 0;
      }
      before = { sum, now };
    });
  }
  if (every) {
    const cells = new Map([...every.querySelectorAll('[data-rate]')].map((cell) => [cell.dataset.rate, cell])), before = new Map();
    watch('/api/overview/telemetry?tree=1', (data, now) => {
      for (const server of data.instances) for (const [name, rx, tx, state] of server.list || []) {
        const key = `${server.interface}/${name}`, old = before.get(key), cell = cells.get(key);
        if (cell && state === 2 && server.running && old && rx + tx >= old.sum && now - old.now > .5) cell.textContent = awgSpeed((rx + tx - old.sum) * 8 / (now - old.now) / 1e6, every.dataset).join(' ');
        before.set(key, { sum: rx + tx, now });
      }
    });
  }
}

// 1.26: the lines of the servers over a day: the time and the speeds under the pointer.
{
  const box = document.getElementById('rivers');
  if (box) {
    const times = JSON.parse(box.dataset.times), time = document.querySelector('[data-river-time]');
    const lanes = [...box.children].map((row) => ({ svg: row.querySelector('svg'), cursor: row.querySelector('.river-cursor'), note: row.querySelector('[data-river-note]'), speeds: JSON.parse(row.dataset.speeds) }));
    for (const lane of lanes) lane.was = lane.note.textContent;
    const show = (event) => {
      const frame = lanes[0].svg.getBoundingClientRect(), n = Math.round((event.clientX - frame.left) / frame.width * (times.length - 1));
      if (n < 0 || n >= times.length) return hide();
      time.textContent = times[n];
      for (const lane of lanes) {
        lane.cursor.setAttribute('d', `M${1000 * n / (times.length - 1)} 0V100`);
        const value = lane.speeds[n];
        lane.note.textContent = value === undefined ? lane.was : awgSpeed(value, box.dataset).join(' ');
      }
    };
    const hide = () => { time.textContent = ''; for (const lane of lanes) { lane.cursor.setAttribute('d', ''); lane.note.textContent = lane.was; } };
    for (const { svg } of lanes) { svg.addEventListener('pointermove', show); svg.addEventListener('pointerdown', show); svg.addEventListener('pointerleave', hide); }
  }
}

// 1.26: search over the whole panel. Ctrl+K works in any keyboard layout, and so does a word typed in the wrong one.
{
  const box = document.getElementById('finder');
  if (box) {
    const input = box.querySelector('.finder-input'), list = box.querySelector('.finder-list'), none = box.querySelector('.finder-none');
    const latin = "qwertyuiop[]asdfghjkl;'zxcvbnm,.`", cyrillic = 'йцукенгшщзхъфывапролджэячсмитьбюё';
    const swap = (text) => [...text].map((c) => { const a = latin.indexOf(c), b = cyrillic.indexOf(c); return a >= 0 ? cyrillic[a] : b >= 0 ? latin[b] : c; }).join('');
    const plain = (text) => text.toLowerCase().replaceAll('ё', 'е');
    let items = null, current = 0;
    const find = (query) => {
      const words = plain(query).split(/\s+/).filter(Boolean);
      const scored = [];
      for (const [order, item] of items.entries()) {
        let score = 0;
        for (const word of words) {
          const one = item.title.startsWith(word) ? 4 : item.title.includes(' ' + word) ? 3 : item.title.includes(word) ? 2 : item.rest.includes(word) ? 1 + 1 / (2 + item.rest.indexOf(word)) : 0;     // what a page is mostly about stands first
          if (!one) { score = -1; break; }
          score += one;
        }
        if (score > 0 && item.title === words.join(' ')) score += 10;
        if (score >= 0) scored.push([score, order, item]);
      }
      return scored.sort((a, b) => b[0] - a[0] || a[1] - b[1]).map((x) => x[2]);
    };
    const mark = (n) => {
      const rows = [...list.children];
      if (!rows.length) { input.removeAttribute('aria-activedescendant'); return; }
      current = (n + rows.length) % rows.length;
      rows.forEach((row, i) => row.setAttribute('aria-selected', String(i === current)));
      input.setAttribute('aria-activedescendant', rows[current].id);
      rows[current].scrollIntoView({ block: 'nearest' });
    };
    const show = () => {
      if (!items) return;
      const query = input.value.trim();
      let found = find(query);
      if (!found.length && query) found = find(swap(query.toLowerCase()));
      list.replaceChildren(...found.slice(0, query ? 30 : 8).map((item, i) => {
        const row = document.createElement('li'), link = document.createElement('a'), name = document.createElement('b'), note = document.createElement('span');
        row.id = 'finder-' + i; row.setAttribute('role', 'option');
        link.href = item.u; link.tabIndex = -1; name.textContent = item.t; note.textContent = item.n;
        link.append(name, note); row.append(link);
        return row;
      }));
      none.hidden = found.length > 0; none.textContent = box.dataset.none;
      mark(0);
    };
    const open = async () => {
      if (box.open) { input.select(); return; }
      if (document.querySelector('dialog[open]')) return;
      box.showModal(); input.value = ''; input.focus();
      if (items) { show(); return; }
      try {
        const reply = await fetch(box.dataset.url, { cache: 'no-store', credentials: 'same-origin' });
        if (reply.status === 401) { window.location.reload(); return; }
        if (!reply.ok) throw new Error(String(reply.status));
        items = (await reply.json()).items.map((item) => ({ ...item, title: plain(item.t), rest: plain(item.w + ' ' + item.n) }));
        show();
      } catch { none.hidden = false; none.textContent = box.dataset.fail; }
    };
    document.querySelector('[data-finder]').addEventListener('click', open);
    box.querySelector('[data-finder-close]').addEventListener('click', () => box.close());
    box.addEventListener('click', (event) => { if (event.target === box || event.target.closest('a')) box.close(); });
    document.addEventListener('keydown', (event) => {
      if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && (event.code === 'KeyK' || event.key.toLowerCase() === 'k')) { event.preventDefault(); open(); }
    });
    input.addEventListener('input', show);
    input.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown') { event.preventDefault(); mark(current + 1); }
      else if (event.key === 'ArrowUp') { event.preventDefault(); mark(current - 1); }
      else if (event.key === 'Escape') { event.preventDefault(); box.close(); }          // a search field would only clear itself
      else if (event.key === 'Enter' && !event.isComposing) { event.preventDefault(); list.children[current]?.querySelector('a').click(); }
    });
    list.addEventListener('pointermove', (event) => { const row = event.target.closest('li'); if (row && row.getAttribute('aria-selected') !== 'true') mark([...list.children].indexOf(row)); });
  }
}

// 1.26: the group of a client: a name field appears for "New group…"; on the groups page a long list of clients is searched.
for (const box of document.querySelectorAll('[data-group-pick]')) {
  const pick = box.querySelector('select'), fresh = box.querySelector('.group-new'), input = fresh.querySelector('input');
  const show = () => { fresh.hidden = pick.value !== '+'; input.required = !fresh.hidden; input.disabled = fresh.hidden; };
  pick.addEventListener('change', () => { show(); if (!fresh.hidden) input.focus(); });
  pick.form?.addEventListener('reset', () => setTimeout(show));
  show();
}
for (const search of document.querySelectorAll('[data-group-search]')) {
  const rows = [...search.closest('form').querySelectorAll('.group-members label')];
  search.addEventListener('input', () => { const text = search.value.trim().toLowerCase(); for (const row of rows) row.hidden = !row.dataset.text.includes(text); });
  search.addEventListener('keydown', (event) => { if (event.key === 'Enter') event.preventDefault(); });
}
