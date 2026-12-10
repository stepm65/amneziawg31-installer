"""Which browser engines the browser tests run in (0.32): AWG31_TEST_BROWSERS=chromium,firefox,webkit.
Chromium alone by default; AWG31_TEST_BROWSER_EXECUTABLE points to a local Chrome or Chromium."""
import os

ENGINES = [name for name in os.environ.get('AWG31_TEST_BROWSERS', 'chromium').replace(' ', '').split(',')
           if name in ('chromium', 'firefox', 'webkit')] or ['chromium']


def launch(runtime, engine):
    if engine == 'chromium':
        return runtime.chromium.launch(executable_path=os.environ.get('AWG31_TEST_BROWSER_EXECUTABLE'))
    return getattr(runtime, engine).launch()


# Text and the background it really sits on (translucent layers mixed down to the page): WCAG contrast.
CONTRAST_AUDIT = """() => {
  const lum = c => { const m = c.match(/[\\d.]+/g); if (!m) return null; const [r, g, b, a] = m.map(Number);
    const f = v => { v /= 255; return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return {L: 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b), a: a === undefined ? 1 : a, rgb: [r, g, b]}; };
  const bgOf = el => { const layers = [];
    for (let e = el; e; e = e.parentElement) { const s = getComputedStyle(e);
      if (s.backgroundImage && s.backgroundImage !== 'none' && !s.backgroundImage.startsWith('url')) return null;
      const c = lum(s.backgroundColor); if (c && c.a > 0) { layers.push(c); if (c.a >= 0.99) break; } }
    let rgb = [255, 255, 255]; for (const l of layers.reverse()) rgb = rgb.map((v, i) => v * (1 - l.a) + l.rgb[i] * l.a);
    return lum(`rgb(${rgb.join(',')})`).L; };
  const bad = [];
  for (const el of document.querySelectorAll('body *')) {
    if (![...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim())) continue;
    const r = el.getBoundingClientRect(), s = getComputedStyle(el);
    if (!r.width || !r.height || s.visibility === 'hidden' || parseFloat(s.opacity) < 0.5) continue;
    if (el.closest('[hidden],dialog:not([open]),button:disabled,[aria-disabled=true],.sr-only')) continue;
    const fg = lum(s.color), bg = bgOf(el); if (!fg || bg === null || fg.a < 0.5) continue;
    const ratio = (Math.max(fg.L, bg) + 0.05) / (Math.min(fg.L, bg) + 0.05);
    const big = parseFloat(s.fontSize) >= 18.6 || (parseFloat(s.fontSize) >= 14 && +s.fontWeight >= 700);
    if (ratio < (big ? 3 : 4.5)) bad.push(`${ratio.toFixed(2)} <${el.tagName.toLowerCase()} class="${el.className}"> "${el.textContent.trim().slice(0, 30)}"`); }
  return bad; }"""


# 0.33: actions. A button keeps at least 12px from the text or fields above it, and cards side by side
# keep their closing buttons on one line. Returns a list of problems, empty when the page is fine.
LAYOUT_AUDIT = """() => {
  const vis = e => { const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && !e.closest('[hidden],dialog:not([open]),details:not([open])>*:not(summary)'); };
  const where = e => { const c = e.closest('section,.card,[class*=block],[class*=card]'); const h = c && c.querySelector('h2,h3,h4');
    return (h ? h.textContent.trim().slice(0, 40) : '') + ' "' + e.textContent.trim().slice(0, 30) + '"'; };
  const problems = [];
  for (const b of document.querySelectorAll('main button, main .btn')) {
    if (!vis(b) || b.closest('table,.row-menu,nav,summary,.segmented,.tabs,.chips,.topbar')) continue;
    let prev = b.previousElementSibling, host = b;
    while (!prev && host.parentElement && host.parentElement.tagName !== 'MAIN') {
      host = host.parentElement;
      if (host.matches('section,.card,[class*=block]')) break;
      prev = host.previousElementSibling;
    }
    while (prev && (!vis(prev) || (prev.tagName === 'INPUT' && prev.type === 'hidden'))) prev = prev.previousElementSibling;
    if (!prev || prev.matches('button,.btn,input,select,textarea,form') || prev.querySelector('button,.btn')) continue;
    // Grid and flex gaps of 12px come out a fraction smaller in Firefox: the check is for "glued", not for 12.
    const gap = b.getBoundingClientRect().top - prev.getBoundingClientRect().bottom;
    if (gap < 11 && gap > -2) problems.push(`button ${Math.round(gap)}px under the text above: ${where(b)}`);
  }
  // The button that closes a form sits at the form's right edge (0.33: one place for actions).
  for (const f of document.querySelectorAll('main form:not(.inline):not(.logs-filter):not(.tg-actions)')) {
    const b = f.lastElementChild;
    if (!b || !b.matches('button, .btn') || !vis(b) || b.closest('table') || b.matches('.action-icon')) continue;
    const fr = f.getBoundingClientRect(), cs = getComputedStyle(f);
    const edge = fr.right - (parseFloat(cs.paddingRight) || 0) - (parseFloat(cs.borderRightWidth) || 0);
    if (Math.abs(b.getBoundingClientRect().right - edge) > 2) problems.push(`form action not at the right edge: ${where(b)}`);
  }
  // 0.42.1: a closing button alone on its row does not sit at the left edge of a wide block (the passkey "Add").
  for (const b of document.querySelectorAll('main .btn, main button[type=submit]')) {
    if (!vis(b) || b.closest('table,.tpl-actions,nav,.server-state-actions,.row-menu,details,.empty-state,.restore-empty,.lib-head,.server-home-top,.config-group-header,.section-title')) continue;
    const r = b.getBoundingClientRect();
    let box = b.parentElement;
    while (box && box.getBoundingClientRect().width < r.width + 200) box = box.parentElement;
    if (!box) continue;
    const peers = [...box.querySelectorAll('*')].filter(e => e !== b && !b.contains(e) && !e.contains(b) && vis(e))
      .map(e => e.getBoundingClientRect()).filter(q => q.top < r.bottom - 4 && q.bottom > r.top + 4);
    const br = box.getBoundingClientRect();
    if (!peers.length && r.left - br.left < 60 && br.right - r.right > 200) problems.push(`lone button at the left edge: ${where(b)}`);
  }
  for (const parent of document.querySelectorAll('main *')) {
    const style = getComputedStyle(parent);
    if (!style.display.includes('grid') && !style.display.includes('flex')) continue;
    const kids = [...parent.children].filter(vis);
    if (kids.length < 2) continue;
    const rows = {};
    for (const k of kids) { const top = Math.round(k.getBoundingClientRect().top); (rows[top] = rows[top] || []).push(k); }
    for (const group of Object.values(rows)) {
      if (group.length < 2) continue;
      // A card's closing action: its last button with nothing readable after it.
      const closing = k => { const bs = [...k.querySelectorAll('button,.btn')].filter(vis).filter(b => !b.closest('table,.row-menu'));
        const b = bs[bs.length - 1]; if (!b) return null;
        const after = [...k.querySelectorAll('p,small,dl,table,ul,.field,.info-line,h3,h4')].filter(vis)
          .some(e => e.getBoundingClientRect().top >= b.getBoundingClientRect().bottom - 1);
        // A header action (top of the card) is not the card's closing action.
        const box = k.getBoundingClientRect(), r = b.getBoundingClientRect();
        if (r.top < box.top + box.height * 0.5) return null;
        return after ? null : b; };
      const ends = group.map(closing).filter(Boolean);
      if (ends.length < 2 || ends.length < group.length) continue;
      const ys = ends.map(b => Math.round(b.getBoundingClientRect().bottom));
      if (Math.max(...ys) - Math.min(...ys) > 3) problems.push(`buttons of cards side by side at ${ys.join('/')}: ${ends.map(where).join(' | ')}`);
    }
  }
  return problems; }"""
