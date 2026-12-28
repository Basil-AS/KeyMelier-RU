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
    'installAuto', 'installing', 'openDrivers',
    'mgr.open', 'mgr.objects', 'mgr.objectsBtn', 'mgr.generate', 'mgr.import',
    'mgr.changeUserPin', 'mgr.changeSoPin', 'mgr.unblockPin', 'mgr.initToken',
    'mgr.initWarn', 'mgr.initConfirm', 'mgr.initLabel', 'mgr.initNewUserPin',
    'mgr.signTest', 'mgr.signOk', 'mgr.deleteObj', 'mgr.deleteConfirm',
    'mgr.defaultPinHint', 'mgr.defaultChip', 'mgr.userPin', 'mgr.soPin',
    'mgr.currentPin', 'mgr.newPin', 'mgr.confirmPin', 'mgr.algo', 'mgr.label', 'mgr.ckaId',
    'mgr.noObjects', 'mgr.saved', 'mgr.generated', 'mgr.imported', 'mgr.deleted', 'mgr.initialized',
  ];
  const ru = [
    'Рутокен, JaCarta и ESMART (PKCS#11)',
    'Работа с подключёнными токенами через установленные модули PKCS#11 (OASIS v2.40 + ТК 26 ГОСТ + OpenSC) в изолированном процессе.',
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
    'Доступна автоматическая установка официального установщика Рутокен (Windows, проверка подписи Authenticode) и OpenSC, либо ручная загрузка с официальных сайтов.',
    'Официальная страница', 'Повторить проверку', 'OpenSC (открытый PKCS#11 / CCID)', 'Копировать',
    'Токен обнаружен через PC/SC, но библиотека PKCS#11 не установлена. Откройте Настройки → Центр драйверов.',
    'Библиотека PKCS#11', 'Метаданные носителя', 'Криптомеханизмы и ГОСТ ТК 26',
    'Публичные сертификаты X.509 / КЭП', 'Статус PIN (без расходования попыток)',
    'Криптооперации с авторизацией', 'Выполняются вручную во вкладке «Сертификаты и PIN» после ввода PIN.',
    'Пропущено (требуется модуль PKCS#11)',
    'Установить автоматически', 'Установка…', 'Открыть Центр драйверов',
    'Управление PIN и ключами', 'Объекты и ключи на токене', 'Объекты и ключи (вход по PIN)',
    'Сгенерировать ключи', 'Импортировать сертификат (PEM)',
    'Сменить User PIN', 'Сменить Admin / SO PIN', 'Разблокировать User PIN (через SO)',
    'Инициализация / форматирование токена',
    'Внимание: инициализация удалит все ключи и сертификаты на токене и сбросит User PIN.',
    'Подтверждаю удаление всех данных на токене', 'Новая метка токена (до 32 символов)',
    'Новый User PIN (необязательно)',
    'Тест подписи', 'Подпись выполнена', 'Удалить объект', 'Подтверждаю удаление объекта',
    'Заводские PIN действуют до первой смены. Клик подставляет значение в поле и не отправляет форму автоматически.',
    'Заводской', 'User PIN', 'Admin / SO PIN',
    'Текущий PIN', 'Новый PIN', 'Повторите новый PIN', 'Алгоритм', 'Метка', 'CKA_ID (hex, необязательно)',
    'Объекты на токене не найдены.', 'PIN-код обновлён.', 'Ключевая пара сгенерирована.',
    'Сертификат импортирован.', 'Объект удалён.', 'Токен инициализирован.',
  ];
  const en = [
    'Rutoken, JaCarta & ESMART (PKCS#11)',
    'Work with connected tokens via installed PKCS#11 libraries (OASIS v2.40 + TC 26 GOST + OpenSC) in an isolated worker.',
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
    'Automatic installation is available for the official Rutoken installer (Windows, Authenticode verified) and OpenSC, alongside official download pages.',
    'Official page', 'Check again', 'OpenSC (open-source PKCS#11 / CCID)', 'Copy',
    'Hardware reader detected via PC/SC, but the PKCS#11 library is not installed. Open Settings → Driver center.',
    'PKCS#11 library', 'Token metadata', 'Crypto mechanisms & TC 26 GOST',
    'Public X.509 / QES certificates', 'PIN status (no retries consumed)',
    'Authenticated crypto operations', 'Run manually in the Certificates & PIN tab after entering PIN.',
    'Skipped (PKCS#11 library required)',
    'Install automatically', 'Installing…', 'Open Driver center',
    'Manage PIN & keys', 'Objects & keys on token', 'Objects & keys (PIN login)',
    'Generate key pair', 'Import certificate (PEM)',
    'Change User PIN', 'Change Admin / SO PIN', 'Unblock User PIN (via SO)',
    'Initialize / format token',
    'Warning: initialization erases all keys and certificates on the token and resets the User PIN.',
    'I confirm erasing all data on this token', 'New token label (up to 32 chars)',
    'New User PIN (optional)',
    'Test signature', 'Signature succeeded', 'Delete object', 'I confirm deleting this object',
    'Factory default PINs apply before first change. Clicking fills the input field and never auto-submits.',
    'Default', 'User PIN', 'Admin / SO PIN',
    'Current PIN', 'New PIN', 'Repeat new PIN', 'Algorithm', 'Label', 'CKA_ID (hex, optional)',
    'No objects found on token.', 'PIN updated.', 'Key pair generated.',
    'Certificate imported.', 'Object deleted.', 'Token initialized.',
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
  { vendor: 'Rutoken', target: 'rutoken', label: 'Рутокен (Актив)', url: 'https://www.rutoken.ru/support/download/stable/' },
  { vendor: 'JaCarta', target: 'jacarta', label: 'JaCarta (Аладдин Р.Д.)', url: 'https://www.aladdin-rd.ru/support/downloads/jacarta/' },
  { vendor: 'ESMART', target: 'esmart', label: 'ESMART (ISBC)', url: 'https://esmart.ru/' },
  { vendor: 'OpenSC', target: 'opensc', label: 'OpenSC (универсальный PKCS#11)', url: 'https://github.com/OpenSC/OpenSC/releases' },
];

let vendorInventory = null;
let vendorBusy = false;
let vendorFailed = false;
let vendorDriverCaps = null;
let vendorInstalling = null;

// PKCS#11 manager UI state (cleared on token switch in view-piv.js)
let pkcs11Form = null;       // 'objects' | 'change-user' | 'change-so' | 'unblock' | 'gen' | 'import' | 'sign' | 'delete' | 'init'
let pkcs11FormCtx = null;    // { obj_class, cka_id, label }
let pkcs11Objects = null;
let pkcs11Error = null;
let pkcs11Busy = false;

function resetPkcs11Ui() {
  pkcs11Form = null;
  pkcs11FormCtx = null;
  pkcs11Objects = null;
  pkcs11Error = null;
  pkcs11Busy = false;
}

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
    try { vendorDriverCaps = await call('vendor_driver_status'); } catch { /* demo or older backend */ }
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

async function installVendorDriver(target) {
  if (vendorInstalling) return;
  vendorInstalling = target;
  renderVendorTokenCard();
  try {
    const res = await call('vendor_driver_install', { target });
    showToast(res?.message || t('vendor.ok'), 'success');
    await loadVendorInventory(true);
  } catch (e) {
    showToast(errorMessage(e), 'error');
  } finally {
    vendorInstalling = null;
    renderVendorTokenCard();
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
  const caps = vendorDriverCaps || {};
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
    const actions = [];
    if (caps[item.target]?.auto) {
      const instBtn = uiElement('button', {
        type: 'button', class: 'btn btn-primary btn-small',
        'data-install-driver': item.target, disabled: !!vendorInstalling,
      }, vendorInstalling === item.target ? t('vendor.installing') : t('vendor.installAuto'));
      instBtn.addEventListener('click', () => installVendorDriver(item.target));
      actions.push(instBtn);
    }
    const btn = uiElement('button', { type: 'button', class: 'btn btn-secondary btn-small', 'data-driver-vendor': item.vendor }, t('vendor.officialPage'));
    btn.addEventListener('click', () => window.pywebview?.api?.open_url(item.url));
    actions.push(btn);
    const tr = document.createElement('tr');
    tr.append(
      td('', item.label),
      td('', uiElement('span', { class: `pill ${okMod ? 'ok' : ''}` }, stText)),
      td('mono', verText),
      td('', uiElement('div', { class: 'vendor-driver-actions' }, ...actions)),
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
    uiElement('div', { class: 'form-actions att-actions pkcs-actions' }, refresh, ...links),
  ];

  if (vendorFailed) {
    parts.push(uiElement('p', { class: 'field-hint' }, t('vendor.error')));
  } else if (vendorInventory?.modules?.length) {
    const labels = {
      'rutoken-ecp': 'Rutoken · rtPKCS11ECP',
      'rutoken-legacy': 'Rutoken · rtPKCS11',
      jacarta: 'JaCarta · jcPKCS11-2',
      esmart: 'ESMART · isbc_pkcs11_main',
      opensc: 'OpenSC · opensc-pkcs11',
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

// ── Full PKCS#11 token manager (Certificates, Objects, PIN User/SO, Init) ───

function defaultPinChipsNode(st, role, inputClass) {
  const list = st.default_pins?.[role] || [];
  if (!list.length) return null;
  const chips = list.map(item => {
    const b = uiElement('button', {
      type: 'button', class: 'btn btn-secondary btn-small vendor-pin-chip',
      title: t('vendor.mgr.defaultChip'),
      'data-default-pin': item.value, 'data-pin-target': inputClass,
    }, `${item.value} · ${item.label}`);
    b.addEventListener('click', ev => {
      const form = ev.target.closest('form');
      const inp = form?.querySelector(`.${inputClass}`);
      if (inp) { inp.value = item.value; inp.focus(); }
    });
    return b;
  });
  return uiElement('div', { class: 'vendor-pin-chips' },
    uiElement('div', { class: 'form-actions att-actions' }, ...chips),
    uiElement('p', { class: 'field-hint' }, t('vendor.mgr.defaultPinHint')));
}

function appendNodes(el, ...nodes) {
  el.append(...nodes.flat().filter(n => n != null && n !== false));
}

function pkcs11FormNode(st, token) {
  const kind = pkcs11Form;
  if (!kind) return null;
  const form = uiElement('form', { class: 'card form-card app-form', autocomplete: 'off' });
  const heading = text => uiElement('h2', {}, text);
  const cancelBtn = uiElement('button', { type: 'button', class: 'btn btn-secondary', disabled: pkcs11Busy }, t('pk.delete.cancel'));
  cancelBtn.addEventListener('click', () => {
    clearSecretInputs(form);
    pkcs11Form = null; pkcs11FormCtx = null; pkcs11Error = null;
    renderPiv();
  });
  const submitBtn = (label, cls = 'btn btn-primary') =>
    uiElement('button', { type: 'submit', class: cls, disabled: pkcs11Busy }, pkcs11Busy ? t('piv.working') : label);
  const errNode = pkcs11Error ? uiElement('p', { class: 'field-error' }, pkcs11Error) : null;

  if (kind === 'objects') {
    appendNodes(form,
      heading(t('vendor.mgr.objectsBtn')),
      fieldNode('p11-pin', t('vendor.mgr.userPin')),
      defaultPinChipsNode(st, 'user', 'p11-pin'),
      errNode,
      uiElement('div', { class: 'form-actions' }, cancelBtn, submitBtn(t('vendor.mgr.objectsBtn'))),
    );
  } else if (kind === 'change-user' || kind === 'change-so') {
    const role = kind === 'change-so' ? 'so' : 'user';
    appendNodes(form,
      heading(t(role === 'so' ? 'vendor.mgr.changeSoPin' : 'vendor.mgr.changeUserPin')),
      fieldNode('p11-current', t('vendor.mgr.currentPin')),
      defaultPinChipsNode(st, role, 'p11-current'),
      fieldNode('p11-new', t('vendor.mgr.newPin')),
      fieldNode('p11-confirm', t('vendor.mgr.confirmPin')),
      errNode,
      uiElement('div', { class: 'form-actions' }, cancelBtn, submitBtn(t(role === 'so' ? 'vendor.mgr.changeSoPin' : 'vendor.mgr.changeUserPin'))),
    );
  } else if (kind === 'unblock') {
    appendNodes(form,
      heading(t('vendor.mgr.unblockPin')),
      fieldNode('p11-so', t('vendor.mgr.soPin')),
      defaultPinChipsNode(st, 'so', 'p11-so'),
      fieldNode('p11-new', t('vendor.mgr.newPin')),
      fieldNode('p11-confirm', t('vendor.mgr.confirmPin')),
      errNode,
      uiElement('div', { class: 'form-actions' }, cancelBtn, submitBtn(t('vendor.mgr.unblockPin'))),
    );
  } else if (kind === 'gen') {
    const algos = st.has_gost
      ? [['GOST-2012-256', 'ГОСТ Р 34.10-2012 (256)'], ['GOST-2012-512', 'ГОСТ Р 34.10-2012 (512)'], ['RSA-2048', 'RSA-2048'], ['EC-P256', 'ECDSA P-256']]
      : [['RSA-2048', 'RSA-2048'], ['EC-P256', 'ECDSA P-256'], ['GOST-2012-256', 'ГОСТ Р 34.10-2012 (256)'], ['GOST-2012-512', 'ГОСТ Р 34.10-2012 (512)']];
    appendNodes(form,
      heading(t('vendor.mgr.generate')),
      selectFieldNode('p11-algo bk-select', t('vendor.mgr.algo'), algos),
      fieldNode('p11-label', t('vendor.mgr.label'), 'text', '', { maxlength: 64, placeholder: 'KeyMelier-Key' }),
      fieldNode('p11-pin', t('vendor.mgr.userPin')),
      defaultPinChipsNode(st, 'user', 'p11-pin'),
      errNode,
      uiElement('div', { class: 'form-actions' }, cancelBtn, submitBtn(t('vendor.mgr.generate'))),
    );
  } else if (kind === 'import') {
    appendNodes(form,
      heading(t('vendor.mgr.import')),
      uiElement('label', { class: 'field' }, uiElement('span', {}, 'PEM'),
        uiElement('textarea', { class: 'p11-pem', rows: 5, spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----' })),
      fieldNode('p11-label', t('vendor.mgr.label'), 'text', '', { maxlength: 64 }),
      fieldNode('p11-ckaid', t('vendor.mgr.ckaId'), 'text', '', { maxlength: 64 }),
      fieldNode('p11-pin', t('vendor.mgr.userPin')),
      defaultPinChipsNode(st, 'user', 'p11-pin'),
      errNode,
      uiElement('div', { class: 'form-actions' }, cancelBtn, submitBtn(t('vendor.mgr.import'))),
    );
  } else if (kind === 'sign') {
    const ctx = pkcs11FormCtx || {};
    appendNodes(form,
      heading(`${t('vendor.mgr.signTest')}${ctx.label ? ` · ${ctx.label}` : ''}`),
      fieldNode('p11-pin', t('vendor.mgr.userPin')),
      defaultPinChipsNode(st, 'user', 'p11-pin'),
      errNode,
      uiElement('div', { class: 'form-actions' }, cancelBtn, submitBtn(t('vendor.mgr.signTest'))),
    );
  } else if (kind === 'delete') {
    const ctx = pkcs11FormCtx || {};
    appendNodes(form,
      heading(`${t('vendor.mgr.deleteObj')} (${ctx.obj_class || ''}${ctx.label ? ` · ${ctx.label}` : ''})`),
      fieldNode('p11-pin', t('vendor.mgr.userPin')),
      defaultPinChipsNode(st, 'user', 'p11-pin'),
      checkFieldNode('p11-confirm-del', t('vendor.mgr.deleteConfirm')),
      errNode,
      uiElement('div', { class: 'form-actions' }, cancelBtn, submitBtn(t('vendor.mgr.deleteObj'), 'btn btn-danger')),
    );
  } else if (kind === 'init') {
    appendNodes(form,
      heading(t('vendor.mgr.initToken')),
      uiElement('p', { class: 'field-hint warn-text' }, t('vendor.mgr.initWarn')),
      fieldNode('p11-so', t('vendor.mgr.soPin')),
      defaultPinChipsNode(st, 'so', 'p11-so'),
      fieldNode('p11-label', t('vendor.mgr.initLabel'), 'text', st.label || '', { maxlength: 32 }),
      fieldNode('p11-new', t('vendor.mgr.initNewUserPin')),
      checkFieldNode('p11-confirm-init', t('vendor.mgr.initConfirm')),
      errNode,
      uiElement('div', { class: 'form-actions' }, cancelBtn, submitBtn(t('vendor.mgr.initToken'), 'btn btn-danger')),
    );
  }

  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    ev.stopPropagation();
    if (pkcs11Busy || !token) return;
    const val = cls => form.querySelector(`.${cls}`)?.value ?? '';
    const checked = cls => !!form.querySelector(`.${cls}`)?.checked;
    pkcs11Error = null;
    if (['change-user', 'change-so', 'unblock'].includes(kind) && val('p11-new') !== val('p11-confirm')) {
      pkcs11Error = t('pin.v.mismatch');
      renderPiv();
      return;
    }
    const vals = {
      pin: val('p11-pin'), current: val('p11-current'), so: val('p11-so'),
      newPin: val('p11-new'), algo: val('p11-algo'), label: val('p11-label'),
      pem: val('p11-pem'), ckaId: val('p11-ckaid'),
      delOk: checked('p11-confirm-del'), initOk: checked('p11-confirm-init'),
    };
    clearSecretInputs(form);
    pkcs11Busy = true;
    renderPiv();
    try {
      if (kind === 'objects') {
        const res = await call('pkcs11_objects', { token_id: token.id, pin: vals.pin });
        pkcs11Objects = res.objects || [];
        pkcs11Form = null;
      } else if (kind === 'change-user' || kind === 'change-so') {
        pivState = await call('pkcs11_change_pin', {
          token_id: token.id, role: kind === 'change-so' ? 'so' : 'user',
          current_pin: vals.current, new_pin: vals.newPin,
        });
        pkcs11Form = null;
        showToast(t('vendor.mgr.saved'), 'success');
      } else if (kind === 'unblock') {
        pivState = await call('pkcs11_unblock_pin', {
          token_id: token.id, so_pin: vals.so, new_user_pin: vals.newPin,
        });
        pkcs11Form = null;
        showToast(t('vendor.mgr.saved'), 'success');
      } else if (kind === 'gen') {
        pivState = await call('pkcs11_generate_keypair', {
          token_id: token.id, pin: vals.pin, algorithm: vals.algo, label: vals.label,
        });
        pkcs11Form = null;
        pkcs11Objects = null;
        showToast(t('vendor.mgr.generated'), 'success');
      } else if (kind === 'import') {
        pivState = await call('pkcs11_import_cert', {
          token_id: token.id, pin: vals.pin, pem: vals.pem, label: vals.label, cka_id: vals.ckaId,
        });
        pkcs11Form = null;
        pkcs11Objects = null;
        showToast(t('vendor.mgr.imported'), 'success');
      } else if (kind === 'sign') {
        const ctx = pkcs11FormCtx || {};
        const res = await call('pkcs11_sign_test', {
          token_id: token.id, pin: vals.pin, cka_id: ctx.cka_id || '', label: ctx.label || '',
        });
        pkcs11Form = null;
        showToast(`${t('vendor.mgr.signOk')}: ${res.mechanism} (${res.signature_len} B)`, 'success');
      } else if (kind === 'delete') {
        const ctx = pkcs11FormCtx || {};
        pivState = await call('pkcs11_delete_object', {
          token_id: token.id, pin: vals.pin, obj_class: ctx.obj_class || 'certificate',
          cka_id: ctx.cka_id || '', label: ctx.label || '', confirm: vals.delOk,
        });
        pkcs11Form = null;
        pkcs11Objects = null;
        showToast(t('vendor.mgr.deleted'), 'success');
      } else if (kind === 'init') {
        pivState = await call('pkcs11_init_token', {
          token_id: token.id, so_pin: vals.so, label: vals.label,
          new_user_pin: vals.newPin, confirm: vals.initOk,
        });
        pkcs11Form = null;
        pkcs11Objects = null;
        showToast(t('vendor.mgr.initialized'), 'success');
      }
      await loadTokens();
    } catch (e) {
      pkcs11Error = wrongSecretMessage(e);
    } finally {
      pkcs11Busy = false;
      renderPiv();
    }
  });
  return form;
}

function formatPinFlagsNode(flags) {
  const list = Array.isArray(flags) ? flags.filter(Boolean) : [];
  if (!list.length) return uiElement('span', { class: 'muted' }, '—');
  const ru = typeof LANG === 'string' && LANG.startsWith('ru');
  const map = {
    CKF_USER_PIN_INITIALIZED: [ru ? 'User PIN установлен' : 'User PIN set', 'pill ok'],
    CKF_TOKEN_INITIALIZED: [ru ? 'Инициализирован' : 'Initialized', 'pill'],
    CKF_LOGIN_REQUIRED: [ru ? 'Требуется вход' : 'Login required', 'pill'],
    CKF_PROTECTED_AUTHENTICATION_PATH: [ru ? 'Аппаратный ввод PIN' : 'Protected auth path', 'pill ok'],
    CKF_USER_PIN_COUNT_LOW: [ru ? 'Мало попыток User PIN' : 'User PIN tries low', 'pill warn'],
    CKF_USER_PIN_FINAL_TRY: [ru ? 'Последняя попытка User PIN' : 'User PIN final try', 'pill bad'],
    CKF_USER_PIN_LOCKED: [ru ? 'User PIN заблокирован' : 'User PIN locked', 'pill bad'],
    CKF_USER_PIN_TO_BE_CHANGED: [ru ? 'Нужна смена User PIN' : 'User PIN must change', 'pill warn'],
    CKF_SO_PIN_COUNT_LOW: [ru ? 'Мало попыток SO PIN' : 'SO PIN tries low', 'pill warn'],
    CKF_SO_PIN_FINAL_TRY: [ru ? 'Последняя попытка SO PIN' : 'SO PIN final try', 'pill bad'],
    CKF_SO_PIN_LOCKED: [ru ? 'SO PIN заблокирован' : 'SO PIN locked', 'pill bad'],
    CKF_SO_PIN_TO_BE_CHANGED: [ru ? 'Нужна смена SO PIN' : 'SO PIN must change', 'pill warn'],
    CKF_WRITE_PROTECTED: [ru ? 'Только чтение' : 'Write-protected', 'pill warn'],
  };
  return uiElement('span', { class: 'pkcs-flag-pills' },
    list.map(f => {
      const [label, cls] = map[f] || [f, 'pill'];
      return uiElement('span', { class: cls, title: f }, label);
    }));
}

function renderPkcs11Manager(el, st) {
  const token = tokens.get(selectedId);
  if (st.middleware === 'missing') {
    const goBtn = uiElement('button', { type: 'button', class: 'btn btn-primary' }, t('vendor.openDrivers'));
    goBtn.addEventListener('click', () => showSettingsView());
    el.replaceChildren(uiElement('section', { class: 'card' },
      uiElement('h2', {}, `${st.vendor || 'PKCS#11'} · ${t('vendor.not_found')}`),
      uiElement('p', { class: 'card-text' }, t('vendor.missingMw')),
      uiElement('div', { class: 'form-actions att-actions pkcs-actions' }, goBtn)));
    return;
  }

  const openForm = (kind, ctx = null) => {
    pkcs11Form = kind;
    pkcs11FormCtx = ctx;
    pkcs11Error = null;
    renderPiv();
  };

  const parts = [];
  if (pkcs11Form) parts.push(pkcs11FormNode(st, token));
  else if (pkcs11Error) parts.push(uiElement('p', { class: 'field-error' }, pkcs11Error));

  // 1. Certificates & objects card
  const certs = st.certificates || [];
  const certCard = uiElement('section', { class: 'card', 'data-testid': 'pkcs11-certs-card' },
    uiElement('h2', {}, `${st.vendor || 'PKCS#11'} · ${t('vendor.certs')}`),
    uiElement('div', { class: 'form-actions att-actions pkcs-actions' },
      ...[['objects', 'vendor.mgr.objectsBtn'], ['gen', 'vendor.mgr.generate'], ['import', 'vendor.mgr.import']].map(([k, lbl]) => {
        const b = uiElement('button', { type: 'button', class: 'btn btn-secondary', 'data-pkcs-form': k }, t(lbl));
        b.addEventListener('click', () => openForm(k));
        return b;
      }),
    ),
  );
  if (!certs.length) {
    certCard.append(uiElement('p', { class: 'muted' }, t('plat.cert.none')));
  } else {
    certCard.append(uiElement('ul', { class: 'pgp-keys' }, certs.map(c => {
      const meta = [
        c.self_signed ? t('piv.selfSigned') : t('piv.issuer', { name: c.issuer }),
        t('piv.validUntil', { date: new Date(c.not_after).toLocaleDateString(LANG) }),
      ].filter(Boolean).join(' · ');
      const delBtn = uiElement('button', { type: 'button', class: 'btn-link danger-link' }, t('pk.delete.do'));
      delBtn.addEventListener('click', () => openForm('delete', { obj_class: 'certificate', label: c.label || c.subject }));
      return uiElement('li', { class: 'pgp-key' },
        uiElement('div', { class: 'pgp-key-head' },
          uiElement('span', { class: 'pgp-slot' }, c.subject || c.slot),
          uiElement('span', { class: 'pill' }, c.algorithm),
          c.kep ? uiElement('span', { class: 'pill ok' }, t('vendor.kep')) : null,
          c.expired ? uiElement('span', { class: 'pill bad' }, t('piv.expired'))
            : c.expires_soon ? uiElement('span', { class: 'pill warn' }, t('piv.expiresSoon')) : null),
        uiElement('div', { class: 'muted pgp-meta' }, meta),
        uiElement('div', { class: 'muted pgp-meta mono' }, `SHA-256: ${c.sha256}`),
        uiElement('div', { class: 'piv-actions' },
          actionButton('export', t('piv.export'), 'btn-link', { 'data-slot': c.slot }),
          delBtn));
    })));
  }

  if (Array.isArray(pkcs11Objects)) {
    certCard.append(uiElement('h2', { class: 'bk-hint' }, t('vendor.mgr.objects')));
    if (!pkcs11Objects.length) {
      certCard.append(uiElement('p', { class: 'muted' }, t('vendor.mgr.noObjects')));
    } else {
      certCard.append(uiElement('ul', { class: 'pgp-keys' }, pkcs11Objects.map(obj => {
        const actions = [];
        if (obj.class === 'private_key') {
          const signBtn = uiElement('button', { type: 'button', class: 'btn-link', 'data-pkcs-sign': obj.cka_id || obj.label }, t('vendor.mgr.signTest'));
          signBtn.addEventListener('click', () => openForm('sign', { cka_id: obj.cka_id, label: obj.label }));
          actions.push(signBtn);
        }
        const delBtn = uiElement('button', { type: 'button', class: 'btn-link danger-link' }, t('pk.delete.do'));
        delBtn.addEventListener('click', () => openForm('delete', { obj_class: obj.class, cka_id: obj.cka_id, label: obj.label }));
        actions.push(delBtn);
        return uiElement('li', { class: 'pgp-key' },
          uiElement('div', { class: 'pgp-key-head' },
            uiElement('span', { class: 'pgp-slot' }, obj.label || obj.subject || obj.class),
            uiElement('span', { class: 'pill' }, obj.class),
            obj.key_type ? uiElement('span', { class: 'pill' }, obj.bits ? `${obj.key_type}-${obj.bits}` : obj.key_type) : null,
            obj.extractable === false ? uiElement('span', { class: 'pill ok' }, 'non-extractable') : null),
          obj.cka_id ? uiElement('div', { class: 'muted pgp-meta mono' }, `CKA_ID: ${obj.cka_id}`) : null,
          uiElement('div', { class: 'piv-actions' }, ...actions));
      })));
    }
  }
  parts.push(certCard);

  // 2. PIN management card (User + SO + Unblock)
  const pinRange = st.min_pin != null || st.max_pin != null ? `${st.min_pin ?? '—'}–${st.max_pin ?? '—'}` : '—';
  const pinCard = uiElement('section', { class: 'card', 'data-testid': 'pkcs11-pin-card' },
    uiElement('h2', {}, t('vendor.pin')),
    uiElement('dl', { class: 'kv' },
      uiElement('dt', {}, t('vendor.status')), uiElement('dd', {}, formatPinFlagsNode(st.pin_flags)),
      uiElement('dt', {}, 'PIN (min–max)'), uiElement('dd', {}, pinRange)),
    uiElement('div', { class: 'form-actions att-actions pkcs-actions' },
      ...[['change-user', 'vendor.mgr.changeUserPin'], ['change-so', 'vendor.mgr.changeSoPin'], ['unblock', 'vendor.mgr.unblockPin']].map(([k, lbl]) => {
        const b = uiElement('button', { type: 'button', class: 'btn btn-secondary', 'data-pkcs-form': k }, t(lbl));
        b.addEventListener('click', () => openForm(k));
        return b;
      }),
    ),
  );
  if (st.default_pins?.user?.length || st.default_pins?.so?.length) {
    const summary = [
      ...(st.default_pins.user || []).map(x => `${x.label}: ${x.value}`),
      ...(st.default_pins.so || []).map(x => `${x.label}: ${x.value}`),
    ].join(' · ');
    pinCard.append(uiElement('p', { class: 'field-hint bk-hint' }, `${t('vendor.mgr.defaultChip')}: ${summary}`));
  }
  parts.push(pinCard);

  // 3. Token initialization / format (danger card)
  const initBtn = uiElement('button', { type: 'button', class: 'btn btn-danger', 'data-pkcs-form': 'init' }, t('vendor.mgr.initToken'));
  initBtn.addEventListener('click', () => openForm('init'));
  parts.push(uiElement('section', { class: 'card danger-card' },
    uiElement('h2', {}, t('vendor.mgr.initToken')),
    uiElement('p', { class: 'card-text' }, t('vendor.mgr.initWarn')),
    uiElement('div', { class: 'form-actions att-actions pkcs-actions' }, initBtn)));

  el.replaceChildren(...parts.filter(Boolean));
  el.querySelector('.app-form input, .app-form textarea')?.focus();
}
