'use strict';

// Classic-script view module; loaded before app.js (keymelier_core/page.py SCRIPTS).
// Clean-room OASIS PKCS#11 v2.40 + TC 26 GOST + PC/SC UI for Rutoken, JaCarta & ESMART.
// Uses DOM constructors (uiElement / replaceChildren) exclusively — zero HTML sinks.

{
  const keys = [
    'title', 'hint', 'show', 'not_found', 'error', 'timeout', 'empty', 'partial', 'busy',
    'mod', 'status', 'ver', 'tokens', 'ok', 'readers', 'readerWarn', 'certs', 'crypto',
    'mem', 'pin', 'retiredEcp2', 'security', 'mech', 'kep',
    'drivers', 'driversHint', 'officialPage', 'recheck', 'opensc', 'copy', 'missingMw',
    'self.mw', 'self.meta', 'self.crypto', 'self.certs', 'self.pin', 'self.ops', 'self.opsSkip', 'self.skip',
  ];
  const ru = [
    'Рутокен, JaCarta и ESMART (PKCS#11)',
    'Чтение подключённых токенов через установленные модули PKCS#11 (OASIS v2.40 + ТК 26 ГОСТ) в изолированном процессе. Без ввода PIN и изменений на носителе.',
    'Показывать подключённые токены Рутокен / JaCarta / ESMART в списке устройств и матрице',
    'Библиотека не установлена', 'Ошибка чтения', 'Превышено время ожидания',
    'Токены не подключены', 'Часть слотов недоступна', 'Сканирование…',
    'Модуль PKCS#11', 'Статус', 'Версия', 'Токены', 'Готов',
    'Считыватели PC/SC (USB CCID)',
    'Обнаружен аппаратный считыватель, но библиотека PKCS#11 вендора не установлена.',
    'Сертификаты X.509 / ГОСТ', 'Криптография', 'Память EEPROM', 'Статус PIN',
    'Сертификаты ФСБ на Рутокен ЭЦП 2.0 истекли 01.09.2025 — рекомендуется переход на ЭЦП 3.0.',
    'Проверка CVE/БДУ выполняется вручную по официальным базам.',
    'Механизмы PKCS#11', 'КЭП',
    'Центр драйверов',
    'Драйверы производителей не встраиваются и не устанавливаются автоматически. Используйте официальные загрузки или OpenSC.',
    'Официальная страница', 'Повторить проверку', 'OpenSC (открытый PKCS#11 / CCID)', 'Копировать',
    'Токен обнаружен через PC/SC, но библиотека PKCS#11 не установлена. Откройте Настройки → Центр драйверов.',
    'Библиотека PKCS#11', 'Метаданные носителя', 'Криптомеханизмы и ГОСТ ТК 26',
    'Публичные сертификаты X.509 / КЭП', 'Статус PIN (без расходования попыток)',
    'Криптооперации с авторизацией', 'Пропущено в автоматической read-only диагностике (без ввода PIN и записи).',
    'Пропущено (требуется модуль PKCS#11)',
  ];
  const en = [
    'Rutoken, JaCarta & ESMART (PKCS#11)',
    'Read-only inspection via installed PKCS#11 libraries (OASIS v2.40 + TC 26 GOST) in an isolated worker. No PIN prompts or token writes.',
    'Show connected Rutoken / JaCarta / ESMART tokens in the sidebar and matrix',
    'Library not installed', 'Read error', 'Timed out',
    'No tokens connected', 'Some slots unreadable', 'Scanning…',
    'PKCS#11 module', 'Status', 'Version', 'Tokens', 'Ready',
    'PC/SC readers (USB CCID)',
    'Hardware reader detected, but the vendor PKCS#11 library is not installed.',
    'X.509 / GOST certificates', 'Cryptography', 'EEPROM memory', 'PIN status',
    'FSB certificates for Rutoken ECP 2.0 expired on 2025-09-01; migrate to ECP 3.0.',
    'Check CVE/BDU advisories manually in official databases.',
    'PKCS#11 mechanisms', 'QES',
    'Driver center',
    'Proprietary vendor drivers are neither bundled nor auto-installed. Use official downloads or OpenSC.',
    'Official page', 'Check again', 'OpenSC (open-source PKCS#11 / CCID)', 'Copy',
    'Hardware reader detected via PC/SC, but the PKCS#11 library is not installed. Open Settings → Driver center.',
    'PKCS#11 library', 'Token metadata', 'Crypto mechanisms & TC 26 GOST',
    'Public X.509 / QES certificates', 'PIN status (no retries consumed)',
    'Authenticated crypto operations', 'Skipped in automatic read-only diagnostics (no PIN entry or writes).',
    'Skipped (PKCS#11 library required)',
  ];
  for (const lang of Object.keys(STRINGS)) {
    const src = lang === 'ru' ? ru : en;
    keys.forEach((k, i) => { STRINGS[lang]['vendor.' + k] = src[i]; });
    STRINGS[lang]['pq.notApplicable'] = lang === 'ru' ? 'Не применимо' : 'Not applicable';
    STRINGS[lang]['ff.token-rutoken'] = lang === 'ru' ? 'Рутокен (PKCS#11)' : 'Rutoken (PKCS#11)';
    STRINGS[lang]['ff.token-jacarta'] = lang === 'ru' ? 'JaCarta (PKCS#11)' : 'JaCarta (PKCS#11)';
    STRINGS[lang]['ff.token-esmart'] = lang === 'ru' ? 'ESMART (PKCS#11)' : 'ESMART (PKCS#11)';
  }
}

const VENDOR_DRIVER_PAGES = [
  { vendor: 'Rutoken', label: 'Рутокен (Актив)', url: 'https://www.rutoken.ru/support/download/stable/' },
  { vendor: 'JaCarta', label: 'JaCarta (Аладдин Р.Д.)', url: 'https://www.aladdin-rd.ru/support/downloads/jacarta/' },
  { vendor: 'ESMART', label: 'ESMART (ISBC)', url: 'https://esmart.ru/' },
];

let vendorInventory = null;
let vendorBusy = false;
let vendorFailed = false;

function vendorTokenArtSvg(ff, size) {
  const id = `v${Math.random().toString(36).slice(2, 8)}`;
  const body = ff === 'token-rutoken' ? ['#c81e2b', '#88131d']
    : ff === 'token-jacarta' ? ['#1d4ed8', '#1e3a8a'] : ['#334155', '#0f172a'];
  const accent = ff === 'token-rutoken' ? '#fbbf24' : ff === 'token-jacarta' ? '#2dd4bf' : '#34d399';
  return `<svg class="key-art" width="${size}" height="${size}" viewBox="0 0 64 64" aria-hidden="true">
    <defs>
      <linearGradient id="${id}b" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${body[0]}"/><stop offset="1" stop-color="${body[1]}"/></linearGradient>
    </defs>
    <rect x="22" y="6" width="20" height="12" rx="2" fill="#cbd5e1" stroke="#64748b" stroke-width="1.2"/>
    <rect x="26" y="9" width="4" height="6" rx="1" fill="#475569"/>
    <rect x="34" y="9" width="4" height="6" rx="1" fill="#475569"/>
    <rect x="16" y="17" width="32" height="40" rx="6" fill="url(#${id}b)"/>
    <circle cx="32" cy="36" r="8" fill="none" stroke="${accent}" stroke-width="2.2"/>
    <circle cx="32" cy="36" r="3" fill="${accent}"/>
  </svg>`;
}

async function loadVendorInventory(silent = false) {
  if (vendorBusy) return;
  vendorBusy = true;
  vendorFailed = false;
  if (!silent) renderVendorTokenCard();
  try {
    vendorInventory = await call('vendor_token_inventory');
    await loadTokens();
    await loadHistory();
  } catch {
    vendorFailed = true;
  } finally {
    vendorBusy = false;
    renderVendorTokenCard();
    renderSidebar();
  }
}

function vendorCopyCommand(cmd) {
  if (typeof copyText === 'function') {
    copyText(cmd, 'pk.copied');
  } else if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(cmd).then(() => showToast(t('pk.copied'), 'success')).catch(() => showToast(t('oath.copyFailed'), 'error'));
  }
}

function renderVendorDriverCenter() {
  const mods = vendorInventory?.modules || [];
  const tbody = document.createElement('tbody');
  const td = (cls, ...ch) => {
    const el = document.createElement('td');
    if (cls) el.className = cls;
    for (const c of ch) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    return el;
  };
  for (const item of VENDOR_DRIVER_PAGES) {
    const vMods = mods.filter(m => m.vendor === item.vendor);
    const okMod = vMods.find(m => m.status === 'ok');
    const stText = okMod ? t('vendor.ok')
      : vMods.length ? t('vendor.' + (['not_found', 'timeout'].includes(vMods[0].status) ? vMods[0].status : 'error'))
      : '—';
    const verText = okMod ? `v${okMod.library} (P11 ${okMod.cryptoki})` : '—';
    const btn = uiElement('button', { type: 'button', class: 'btn btn-secondary btn-small', 'data-driver-vendor': item.vendor }, t('vendor.officialPage'));
    btn.addEventListener('click', () => window.pywebview?.api?.open_url(item.url));
    const tr = document.createElement('tr');
    tr.append(
      td('', item.label),
      td('', uiElement('span', { class: `pill ${okMod ? 'ok' : ''}` }, stText)),
      td('mono', verText),
      td('', btn),
    );
    tbody.append(tr);
  }
  const thead = document.createElement('thead');
  const hr = document.createElement('tr');
  [t('vendor.drivers'), t('vendor.status'), t('vendor.ver'), t('vendor.officialPage')].forEach(h => {
    const th = document.createElement('th');
    th.textContent = h;
    hr.append(th);
  });
  thead.append(hr);
  const tbl = document.createElement('table');
  tbl.className = 'bk-table vendor-driver-table';
  tbl.append(thead, tbody);

  const cmdRow = (osLabel, cmd) => {
    const cp = uiElement('button', { type: 'button', class: 'btn btn-secondary btn-small' }, t('vendor.copy'));
    cp.addEventListener('click', () => vendorCopyCommand(cmd));
    return uiElement('li', { class: 'vendor-cmd-row' },
      uiElement('span', { class: 'vendor-cmd-os' }, osLabel),
      uiElement('code', { class: 'mono' }, cmd),
      cp);
  };
  const winOpenSc = uiElement('button', { type: 'button', class: 'btn btn-secondary btn-small' }, 'OpenSC Releases (GitHub)');
  winOpenSc.addEventListener('click', () => window.pywebview?.api?.open_url('https://github.com/OpenSC/OpenSC/releases'));
  const openscList = uiElement('ul', { class: 'vendor-opensc-list' },
    cmdRow('Linux (Debian/Ubuntu):', 'sudo apt install opensc pcscd'),
    cmdRow('macOS (Homebrew):', 'brew install opensc'),
    uiElement('li', { class: 'vendor-cmd-row' }, uiElement('span', { class: 'vendor-cmd-os' }, 'Windows:'), winOpenSc),
  );

  return uiElement('div', { class: 'vendor-driver-center', 'data-testid': 'vendor-driver-center' },
    uiElement('p', { class: 'field-hint bk-hint' }, t('vendor.driversHint')),
    uiElement('div', { class: 'bk-table-wrap vendor-table-wrap' }, tbl),
    uiElement('p', { class: 'field-hint bk-hint' }, t('vendor.opensc')),
    openscList,
  );
}

function renderVendorTokenCard() {
  const host = $('settings-vendor-card');
  if (!host) return;
  const enabled = appSettings.show_pkcs11_tokens !== false;
  const toggle = uiElement('input', { type: 'checkbox', checked: enabled });
  toggle.id = 'show-pkcs11-tokens';
  toggle.addEventListener('change', async ev => {
    try {
      appSettings = await call('set_settings', { values: { show_pkcs11_tokens: ev.target.checked } });
      await loadTokens();
      await loadHistory();
      renderVendorTokenCard();
      renderSidebar();
    } catch (e) {
      ev.target.checked = !ev.target.checked;
      showToast(errorMessage(e), 'error');
    }
  });
  const refresh = uiElement('button', { type: 'button', class: 'btn btn-secondary', disabled: vendorBusy },
    vendorBusy ? t('vendor.busy') : t('vendor.recheck'));
  refresh.addEventListener('click', () => loadVendorInventory(false));

  const links = [
    ['CVE · Rutoken', 'https://nvd.nist.gov/vuln/search/results?query=Rutoken&search_type=all'],
    ['CVE · JaCarta', 'https://nvd.nist.gov/vuln/search/results?query=JaCarta&search_type=all'],
    ['БДУ ФСТЭК', 'https://bdu.fstec.ru/vul'],
  ].map(([label, url]) => {
    const b = uiElement('button', { type: 'button', class: 'btn btn-secondary' }, label);
    b.addEventListener('click', () => window.pywebview?.api?.open_url(url));
    return b;
  });

  const parts = [
    uiElement('h2', {}, t('vendor.title')),
    uiElement('label', { class: 'switch-row' }, toggle, uiElement('span', {}, t('vendor.show'))),
    uiElement('p', { class: 'field-hint bk-hint' }, t('vendor.hint')),
    uiElement('div', { class: 'form-actions att-actions' }, refresh, ...links),
  ];

  if (vendorFailed) {
    parts.push(uiElement('p', { class: 'field-hint' }, t('vendor.error')));
  } else if (vendorInventory?.modules?.length) {
    const labels = {
      'rutoken-ecp': 'Rutoken · rtPKCS11ECP',
      'rutoken-legacy': 'Rutoken · rtPKCS11',
      jacarta: 'JaCarta · jcPKCS11-2',
      esmart: 'ESMART · isbc_pkcs11_main',
    };
    const tbody = document.createElement('tbody');
    for (const mod of vendorInventory.modules) {
      const tr = document.createElement('tr');
      const ok = mod.status === 'ok';
      const stText = ok ? t('vendor.ok') : t('vendor.' + (['not_found', 'timeout'].includes(mod.status) ? mod.status : 'error'));
      const tokSummary = ok
        ? (mod.tokens?.length ? mod.tokens.map(tk => tk.model || tk.label || mod.vendor).join(', ') : t('vendor.empty'))
        : '—';
      const td = (cls, ...ch) => {
        const el = document.createElement('td');
        if (cls) el.className = cls;
        for (const c of ch) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
        return el;
      };
      const cells = [
        td('', labels[mod.id] || mod.id),
        td('', uiElement('span', { class: `pill ${ok ? 'ok' : ''}` }, stText)),
        td('mono', ok ? `v${mod.library} (P11 ${mod.cryptoki})` : '—'),
        td('', tokSummary),
      ];
      cells.forEach(c => tr.append(c));
      tbody.append(tr);
    }
    const thead = document.createElement('thead');
    const hr = document.createElement('tr');
    [t('vendor.mod'), t('vendor.status'), t('vendor.ver'), t('vendor.tokens')].forEach(h => {
      const th = document.createElement('th');
      th.textContent = h;
      hr.append(th);
    });
    thead.append(hr);
    const tbl = document.createElement('table');
    tbl.className = 'bk-table';
    tbl.append(thead, tbody);
    parts.push(uiElement('div', { class: 'bk-table-wrap vendor-table-wrap' }, tbl));

    const readers = vendorInventory.pcsc_readers || [];
    if (readers.length) {
      const okVendors = new Set((vendorInventory.modules || []).filter(m => m.status === 'ok').map(m => m.vendor));
      const missing = readers.some(r => !okVendors.has(r.vendor));
      parts.push(uiElement('p', { class: 'field-hint bk-hint' },
        `${t('vendor.readers')}: ${readers.map(r => `${r.vendor} (${r.reader})`).join('; ')}` +
        (missing ? ` — ${t('vendor.readerWarn')}` : '')));
    }
  }
  parts.push(renderVendorDriverCenter());
  parts.push(uiElement('p', { class: 'field-hint bk-hint' }, t('vendor.security')));
  host.replaceChildren(...parts);
}
