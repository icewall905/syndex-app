/* Apply saved appearance before the stylesheets paint. common.js manages theme changes. */
document.documentElement.dataset.awaitingShell = '';
// Release the fallback if a page script could not build the shared header.
addEventListener('DOMContentLoaded', () => { delete document.documentElement.dataset.awaitingShell; }, { once: true });

(() => {
  try {
    const { dataset } = document.documentElement;
    const savedMode = localStorage.getItem('lab-theme');
    const mode = ['light', 'dark'].includes(savedMode)
      ? savedMode
      : matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    dataset.theme = mode;
    const palette = localStorage.getItem('lab-palette-' + mode);
    if (palette) dataset.palette = palette;
  } catch {
    // When storage is unavailable, the stylesheet follows the system preference.
  }
})();

// Capture the incoming view once its shared header exists.
if (!document.querySelector('link[rel="expect"][href="#hub-header"]')) {
  const headerReady = document.createElement('link');
  headerReady.rel = 'expect';
  headerReady.href = '#hub-header';
  headerReady.setAttribute('blocking', 'render');
  document.head.append(headerReady);
}

// A cross-document transition can keep showing the previous page while the next
// workspace prepares its first render. Release promptly to the loading state on slow requests.
const workspace = document.documentElement;
addEventListener('pageswap', event => {
  if (!event.viewTransition) return;
  workspace.dataset.documentTransition = '';
  const clear = () => { delete workspace.dataset.documentTransition; };
  event.viewTransition.finished.then(clear, clear);
});
addEventListener('pagereveal', event => {
  if (!event.viewTransition) return;
  workspace.dataset.documentTransition = '';
  const timer = setTimeout(() => { delete workspace.dataset.workspaceLoading; }, 900);
  const clear = () => {
    clearTimeout(timer);
    delete workspace.dataset.documentTransition;
  };
  event.viewTransition.finished.then(clear, clear);
});

// Chromium can reject its own view transition when either document opts out.
// The navigation still succeeds, so keep this browser notice out of app error reporting.
addEventListener('unhandledrejection', e => {
  const reason = e.reason;
  if (reason instanceof DOMException && reason.name === 'InvalidStateError' &&
      reason.message.startsWith('Transition was aborted') && reason.message.includes('ViewTransition opt-in disabled')) {
    e.preventDefault();
    e.stopImmediatePropagation();
  }
});
