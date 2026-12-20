export function canRefreshInBackground() {
  return !document.hidden && !document.querySelector('dialog[open], main details[open]') &&
    !document.activeElement?.matches('input, select, textarea, [contenteditable], button:focus-visible, a:focus-visible');
}

// Schedule only after the previous request has settled. A hidden tab has no timer.
export function startAutoRefresh(refresh, interval = () => 15000, environment = {
  document, setTimeout, clearTimeout
}) {
  const {document: doc, setTimeout: later, clearTimeout: cancel} = environment;
  let timer, running = false, disposed = false, failures = 0;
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
      schedule();
      return;
    }
    running = true;
    try {
      await refresh();
      failures = 0;
    } catch {
      failures = Math.min(5, failures + 1);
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

// Do not replace an unchanged background view. Track serialized DOM as well, so
// explicit user edits or other renderers cannot be mistaken for our last render.
const rendered = new WeakMap();
export function refreshMarkup(element, markup) {
  const previous = rendered.get(element);
  if (previous?.markup === markup && previous.dom === element.innerHTML) return;
  if (element.innerHTML !== markup) element.innerHTML = markup;
  rendered.set(element, {markup, dom:element.innerHTML});
}
