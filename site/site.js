// Install tabs, the copy button and the star count. Without this script the
// page still shows the Claude Code commands and every link works.
const install = document.getElementById('install');
const tabs = [...install.querySelectorAll('[data-tab]')];
const panels = [...install.querySelectorAll('[data-panel]')];
const copy = install.querySelector('.copy');
const thanks = install.querySelector('.thanks');
const idle = copy.textContent;
let timer;

function reset() {
  clearTimeout(timer);
  copy.textContent = idle;
}

for (const tab of tabs) {
  tab.addEventListener('click', () => {
    for (const t of tabs) t.setAttribute('aria-pressed', String(t === tab));
    for (const p of panels) p.hidden = p.dataset.panel !== tab.dataset.tab;
    reset();
  });
}

copy.addEventListener('click', async () => {
  const command = install.querySelector('pre:not([hidden])').textContent;
  reset();
  try {
    await navigator.clipboard.writeText(command);
    copy.textContent = copy.dataset.ok;
    thanks.hidden = false;
  } catch {
    copy.textContent = copy.dataset.fail;
  }
  timer = setTimeout(reset, 2500);
});

// GitHub allows 60 anonymous calls an hour per address, so the count is kept
// for an hour. On any failure the button stays without a number.
const KEY = 'agent-guard-stars';
const HOUR = 3600000;

async function stars() {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY));
    if (saved && Date.now() - saved.at < HOUR) return saved.count;
  } catch { /* storage is blocked or holds something else */ }
  const response = await fetch('https://api.github.com/repos/94soon/agent-guard');
  if (!response.ok) return null;
  const count = (await response.json()).stargazers_count;
  try {
    localStorage.setItem(KEY, JSON.stringify({ at: Date.now(), count }));
  } catch { /* the next visit asks again */ }
  return count;
}

stars().then((count) => {
  if (!Number.isInteger(count)) return;
  const badge = document.querySelector('[data-stars]');
  badge.textContent = count.toLocaleString(document.documentElement.lang);
  badge.hidden = false;
}).catch(() => {});
