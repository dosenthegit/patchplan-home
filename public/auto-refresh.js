export function canRefreshInBackground() {
  return !document.hidden && !document.querySelector('dialog[open], main details[open]') &&
    !document.activeElement?.matches('input, select, textarea, [contenteditable], button:focus-visible, a:focus-visible');
}

// Schedule only after the previous request has settled. A hidden tab has no timer.
// What becomes of each turn is told to the page ("patchplan-refresh": ok, paused or failed), which shows it next to the
// time of the last refresh. A page that stands still never does so silently.
export function startAutoRefresh(refresh, interval = () => 15000, environment = {
  document, setTimeout, clearTimeout
}) {
  const {document: doc, setTimeout: later, clearTimeout: cancel} = environment;
  let timer, running = false, disposed = false, failures = 0;
  const tell = state => doc.dispatchEvent?.(new CustomEvent('patchplan-refresh', {detail:state}));
  function schedule(immediate = false) {
    cancel(timer);
    if (disposed || doc.hidden || running) return;
    const base = Math.max(1000, Math.min(30000, Number(interval()) || 15000));
    timer = later(tick, immediate ? 0 : Math.min(60000, base * 2 ** failures));
  }
  async function tick() {
    if (disposed || doc.hidden || running) return;
    if (doc.querySelector('dialog[open], main details[open]') ||
        doc.activeElement?.matches('input, select, textarea, [contenteditable], button:focus-visible, a:focus-visible')) {
      tell('paused');
      schedule();
      return;
    }
    running = true;
    try {
      await refresh();
      failures = 0;
      tell('ok');
    } catch {
      failures = Math.min(5, failures + 1);
      tell('failed');
    } finally {
      running = false;
      schedule();
    }
  }
  const visibility = () => schedule(!doc.hidden);
  doc.addEventListener('visibilitychange', visibility);
  schedule();
  return () => { disposed = true; cancel(timer); doc.removeEventListener('visibilitychange', visibility); };
}

// Do not replace an unchanged background view. The page adds tools, sorting and hidden columns to what was drawn, so the
// text of the DOM is no measure. It is ours as long as the nodes that we drew are still there: another renderer replaces them.
const rendered = new WeakMap();
export function refreshMarkup(element, markup) {
  const previous = rendered.get(element);
  if (previous?.markup === markup && previous.nodes.every(node => node.parentNode === element)) return;
  drawMarkup(element, markup);
}
/** Draws anew whatever stands there, and lets the background know what was drawn. */
export function drawMarkup(element, markup) {
  element.innerHTML = markup;
  rendered.set(element, {markup, nodes:[...element.childNodes]});
}
