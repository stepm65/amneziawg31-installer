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
