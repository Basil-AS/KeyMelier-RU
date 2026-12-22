'use strict';

// Classic-script view module; loaded before app.js (keymelier_core/page.py SCRIPTS).
// Renders OS Platform Store (Windows Hello / macOS Keychain / Linux Secret Service)
// device artwork, passkey inventory + CSV/JSON importer, read-only OS X.509
// certificate viewer, and the Settings OS Storage Diagnostics card.
// Uses DOM constructors (uiElement / replaceChildren) exclusively — zero HTML sinks.

let platformStatus = null;
let platformAddOpen = false;
let platformAddError = null;
let platformBusy = false;

function platformArtSvg(ff, size) {
  const id = `p${Math.random().toString(36).slice(2, 8)}`;
  const accent = ff === 'platform-windows' ? '#3b82f6' : ff === 'platform-macos' ? '#6366f1' : '#f59e0b';
  return `<svg class="key-art" width="${size}" height="${size}" viewBox="0 0 64 64" aria-hidden="true">
    <defs>
      <linearGradient id="${id}b" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#3a4150"/><stop offset="1" stop-color="#151920"/></linearGradient>
      <linearGradient id="${id}g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ffe89a"/><stop offset="0.5" stop-color="#f5bd12"/><stop offset="1" stop-color="#c47f00"/></linearGradient>
    </defs>
    <rect x="8" y="10" width="48" height="34" rx="5" fill="url(#${id}b)" stroke="${accent}" stroke-width="1.6"/>
    <rect x="4" y="46" width="56" height="6" rx="3" fill="url(#${id}b)"/>
    <path d="M32 17l9 3.6v6.2c0 5.1-3.6 9.6-9 11.2-5.4-1.6-9-6.1-9-11.2v-6.2L32 17z" fill="url(#${id}g)"/>
    <path d="M28.5 27.5l2.3 2.3 4.8-4.8" fill="none" stroke="#151920" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
  </svg>`;
}

function platformKvNode(rows) {
  const dl = uiElement('dl', {class: 'kv'});
  for (const [k, v, mono] of rows) {
    dl.append(uiElement('dt', {}, k), uiElement('dd', mono ? {class: 'mono'} : {}, v ?? '—'));
  }
  return dl;
}

// ── Passkeys tab for OS Platform Store ───────────────────────────────────────

function renderPlatformPasskeys(el, st, token) {
  const parts = [];
  const authKey = st.authenticator === 'windows_hello'
    ? (st.enumeration_supported ? 'plat.pk.winLive' : 'plat.pk.winLegacy')
    : st.authenticator === 'macos_keychain' ? 'plat.pk.macInfo' : 'plat.pk.linuxInfo';
  parts.push(uiElement('div', {class: 'callout'},
    uiElement('div', {class: 'callout-title'}, t('plat.pk.title')),
    uiElement('div', {class: 'callout-text'}, t(authKey))));

  const total = (st.rps || []).reduce((n, rp) => n + (rp.credentials || []).length, 0);
  const actions = uiElement('div', {class: 'form-actions att-actions'},
    actionButton('plat-pk-refresh', t('plat.refresh'), 'btn btn-secondary', {disabled: platformBusy}),
    st.can_manage_inventory ? actionButton('plat-pk-add', t('plat.pk.add'), 'btn btn-secondary', {disabled: platformBusy}) : null,
    st.can_manage_inventory ? actionButton('plat-pk-import', t('plat.pk.import'), 'btn btn-primary', {disabled: platformBusy}) : null);
  parts.push(uiElement('div', {class: 'pk-toolbar'},
    uiElement('span', {class: 'pk-summary'}, t('pk.count', {n: total})), actions));

  if (platformAddOpen && st.can_manage_inventory) {
    const rpField = fieldNode('plat-rp', t('plat.pk.domain'), 'text', '', {placeholder: 'github.com'});
    const rpInput = rpField.querySelector('input');
    if (rpInput) rpInput.required = true;
    const form = uiElement('form', {class: 'card form-card', autocomplete: 'off'},
      uiElement('h2', {}, t('plat.pk.addTitle')),
      uiElement('p', {class: 'card-text'}, t('plat.pk.addHint')),
      rpField,
      fieldNode('plat-user', t('plat.pk.account'), 'text', '', {placeholder: 'user@example.com'}),
      fieldNode('plat-disp', t('pk.rename.display'), 'text', '', {placeholder: ''}),
      platformAddError ? uiElement('p', {class: 'field-error'}, platformAddError) : null,
      uiElement('div', {class: 'form-actions'},
        actionButton('plat-pk-cancel', t('pk.delete.cancel')),
        uiElement('button', {type: 'submit', class: 'btn btn-primary', disabled: platformBusy}, t('fp.save'))));
    form.id = 'plat-pk-form';
    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      if (platformBusy) return;
      const rp_id = form.querySelector('.plat-rp').value.trim();
      const user_name = form.querySelector('.plat-user').value.trim();
      const display_name = form.querySelector('.plat-disp').value.trim();
      platformBusy = true;
      platformAddError = null;
      renderPlatformPasskeys(el, st, token);
      try {
        pkState = await call('platform_passkey_add', {rp_id, user_name, display_name});
        platformAddOpen = false;
        await loadHistory();
        showToast(t('plat.pk.added'), 'success');
      } catch (e) {
        platformAddError = errorMessage(e);
      } finally {
        platformBusy = false;
        renderPasskeys();
        renderSidebar();
      }
    });
    parts.push(form);
  }

  if (!(st.rps || []).length) {
    parts.push(uiElement('div', {class: 'callout'},
      uiElement('div', {class: 'callout-title'}, t('pk.empty.title')),
      uiElement('div', {class: 'callout-text'}, t('plat.pk.emptyHint'))));
  } else {
    const q = pkFilter.toLowerCase().trim();
    const hit = (rp, c) => !q || [rp.rp_id, rp.rp_name, c.user_name, c.display_name].some(v => String(v || '').toLowerCase().includes(q));
    const groups = st.rps.map(rp => ({rp, creds: (rp.credentials || []).filter(c => hit(rp, c))})).filter(g => g.creds.length);
    const searchInput = uiElement('input', {type: 'search', value: pkFilter, placeholder: t('pk.search'), 'aria-label': t('pk.search'), spellcheck: 'false'});
    searchInput.id = 'pk-search';
    const searchRow = uiElement('div', {class: 'pk-search'}, iconNode('search', 16), searchInput,
      q ? uiElement('span', {class: 'muted'}, t('pk.search.count', {n: groups.reduce((n, g) => n + g.creds.length, 0), total})) : null);
    parts.push(searchRow);
    if (!groups.length) {
      parts.push(uiElement('p', {class: 'field-hint'}, t('pk.search.none')));
    } else {
      parts.push(uiElement('section', {class: 'card pk-compact'}, groups.map(({rp, creds}) => {
        const name = rp.rp_id || rp.rp_name || t('pk.unknownSite');
        const head = uiElement('div', {class: 'pk-group-head'}, serviceAvatarNode(rp.rp_id, rp.rp_name),
          uiElement('span', {class: 'pk-rp-name'}, name));
        if (rp.rp_name && rp.rp_name !== name) head.append(uiElement('span', {class: 'pk-rp-sub'}, rp.rp_name));
        if (creds.length > 1) head.append(uiElement('span', {class: 'pill'}, t('pk.accountsN', {n: creds.length})));
        return uiElement('div', {class: 'pk-group'}, head, uiElement('ul', {class: 'pk-list'}, creds.map(c => {
          const main = c.user_name || c.display_name || t('pk.noName');
          const sub = c.display_name && c.user_name && c.user_name !== c.display_name ? c.display_name : '';
          const userName = uiElement('div', {class: 'pk-user-name'}, main);
          if (sub) userName.append(' ', uiElement('span', {class: 'pk-user-sub'}, '· ' + sub));
          const badge = uiElement('span', {class: 'pill'}, t(c.manual ? 'plat.pk.srcManual' : 'plat.pk.srcLive'));
          const meta = uiElement('div', {class: 'pk-user'}, userName, uiElement('div', {class: 'muted pgp-meta'}, badge));
          const row = uiElement('li', {class: 'pk-item'}, meta);
          if (c.manual && st.can_manage_inventory) {
            row.append(uiElement('div', {class: 'pk-actions'},
              actionButton('plat-pk-remove', [iconNode('trash', 14), uiElement('span', {}, t('pk.delete.do'))], 'btn-small danger',
                {'data-rp': rp.rp_id, 'data-user': c.user_name || ''})));
          }
          return row;
        })));
      })));
    }
  }

  el.replaceChildren(...parts.filter(Boolean));
  el.querySelectorAll('[data-act="plat-pk-refresh"]').forEach(b => b.addEventListener('click', async () => {
    if (!token || platformBusy) return;
    platformBusy = true;
    renderPlatformPasskeys(el, st, token);
    try {
      await readContentsNow(token);
      await loadPasskeys(token);
    } finally {
      platformBusy = false;
    }
  }));
  el.querySelectorAll('[data-act="plat-pk-add"]').forEach(b => b.addEventListener('click', () => {
    platformAddOpen = !platformAddOpen;
    platformAddError = null;
    renderPlatformPasskeys(el, st, token);
    el.querySelector('.plat-rp')?.focus();
  }));
  el.querySelectorAll('[data-act="plat-pk-cancel"]').forEach(b => b.addEventListener('click', () => {
    platformAddOpen = false;
    platformAddError = null;
    renderPlatformPasskeys(el, st, token);
  }));
  el.querySelectorAll('[data-act="plat-pk-import"]').forEach(b => b.addEventListener('click', () => importPlatformPasskeys(token)));
  el.querySelectorAll('[data-act="plat-pk-remove"]').forEach(b => b.addEventListener('click', async () => {
    if (platformBusy) return;
    platformBusy = true;
    try {
      pkState = await call('platform_passkey_remove', {rp_id: b.dataset.rp, user_name: b.dataset.user || ''});
      await loadHistory();
      showToast(t('pk.delete.done'), 'success');
    } catch (e) {
      showToast(errorMessage(e), 'error');
    } finally {
      platformBusy = false;
      renderPasskeys();
      renderSidebar();
    }
  }));
}

async function importPlatformPasskeys(token) {
  if (platformBusy) return;
  let opened;
  try { opened = await window.pywebview?.api?.open_text('passkeys'); }
  catch { return showToast(t('err.invalid_input'), 'error'); }
  if (opened == null) return;
  if (typeof opened === 'object' && opened.ok === false) {
    return showToast(errorMessage({data: opened, message: opened.error}), 'error');
  }
  const text = typeof opened === 'string' ? opened : opened.text;
  if (!text) return;
  platformBusy = true;
  try {
    const res = await call('platform_passkey_import', {text});
    pkState = res.passkeys;
    await loadHistory();
    renderPasskeys();
    renderSidebar();
    showToast(t('plat.pk.imported', {n: res.imported_accounts, sites: res.imported_sites}), 'success');
  } catch (e) {
    showToast(errorMessage(e), 'error');
  } finally {
    platformBusy = false;
  }
}

// ── PIV / OS Certificates tab for OS Platform Store ──────────────────────────

function renderPlatformCerts(el, st) {
  const certs = st.certificates || [];
  const storeTitle = st.pkcs11 ? `${st.vendor || 'PKCS#11'} · ${t('vendor.certs')}`
    : st.authenticator === 'windows_hello' ? t('plat.cert.winTitle')
      : st.authenticator === 'macos_keychain' ? t('plat.cert.macTitle') : t('plat.cert.linuxTitle');
  const card = uiElement('section', {class: 'card'},
    uiElement('h2', {}, storeTitle),
    uiElement('p', {class: 'card-text'}, t('plat.cert.hint')));
  if (!certs.length) {
    card.append(uiElement('p', {class: 'muted'}, t(st.certificates_readable ? 'plat.cert.none' : 'plat.cert.unavailable')));
  } else {
    card.append(uiElement('ul', {class: 'pgp-keys'}, certs.map(c => {
      const meta = [
        c.self_signed ? t('piv.selfSigned') : t('piv.issuer', {name: c.issuer}),
        t('piv.validUntil', {date: new Date(c.not_after).toLocaleDateString(LANG)}),
        c.provider ? c.provider : null,
        c.has_private_key === true ? t('plat.cert.hasKey') : null,
      ].filter(Boolean).join(' · ');
      return uiElement('li', {class: 'pgp-key'},
        uiElement('div', {class: 'pgp-key-head'},
          uiElement('span', {class: 'pgp-slot'}, c.subject || c.slot),
          uiElement('span', {class: 'pill'}, c.algorithm),
          c.kep ? uiElement('span', {class: 'pill ok'}, t('vendor.kep')) : null,
          c.expired ? uiElement('span', {class: 'pill bad'}, t('piv.expired'))
            : c.expires_soon ? uiElement('span', {class: 'pill warn'}, t('piv.expiresSoon')) : null),
        uiElement('div', {class: 'muted pgp-meta'}, meta),
        uiElement('div', {class: 'muted pgp-meta mono'}, `SHA-256: ${c.sha256}`),
        uiElement('div', {class: 'piv-actions'},
          actionButton('export', t('piv.export'), 'btn-link', {'data-slot': c.slot})));
    })));
  }
  el.replaceChildren(card);
}

// ── Settings: OS Storage & Diagnostics card ──────────────────────────────────

async function loadPlatformDiagnostics() {
  try { platformStatus = await call('platform_status'); }
  catch { platformStatus = null; }
  renderSettingsPlatformCard();
}

function renderSettingsPlatformCard() {
  const host = $('settings-platform-card');
  if (!host) return;
  const st = platformStatus;
  const info = st?.info || {};
  const enabled = appSettings.show_platform_store === true;
  const toggle = uiElement('input', {type: 'checkbox', checked: enabled});
  toggle.id = 'show-platform-store';
  const check = uiElement('label', {class: 'switch-row'},
    toggle,
    uiElement('span', {}, t('plat.settings.show')));
  const parts = [
    uiElement('h2', {}, t('plat.settings.title')),
    check,
    uiElement('p', {class: 'field-hint bk-hint'}, t('plat.settings.hint')),
  ];
  if (st) {
    const yesNo = v => t(v ? 'det.yes' : 'det.no');
    const rows = [
      [t('plat.diag.keyring'), info.keyring_ready ? `${t('plat.diag.ready')}${info.keyring_backend ? ` (${info.keyring_backend.split('.').pop()})` : ''}` : t('plat.diag.unavailable')],
      [t('plat.diag.auth'), info.available ? `${st.product_name} · ${t('plat.diag.ready')}` : t('plat.diag.unavailable')],
      [t('plat.diag.biometrics'), yesNo(info.biometrics)],
    ];
    if (info.platform === 'win32') {
      rows.push([t('plat.diag.webauthn'), info.webauthn_api_version ? `v${info.webauthn_api_version}` : t('plat.diag.unavailable')]);
      rows.push([t('plat.diag.passkeyApi'), yesNo(info.passkey_list_ok)]);
    } else if (info.platform === 'darwin') {
      rows.push([t('plat.diag.enclave'), yesNo(info.secure_enclave)]);
      if (info.keychain_count != null) rows.push([t('plat.diag.keychains'), String(info.keychain_count)]);
      if (info.ctk_tokens != null) rows.push([t('plat.diag.ctk'), String(info.ctk_tokens)]);
    } else if (info.udev_ready != null) {
      rows.push([t('plat.diag.udev'), yesNo(info.udev_ready)]);
    }
    rows.push([t('plat.diag.certs'), info.certificates_readable ? String(info.certificate_count) : t('plat.diag.unavailable')]);
    rows.push([t('plat.diag.readers'), String(info.smartcard_readers ?? 0)]);
    parts.push(platformKvNode(rows));
    const btns = uiElement('div', {class: 'form-actions att-actions'},
      actionButton('plat-diag-refresh', t('data.check')));
    if (enabled && tokens.has(st.token_id)) {
      btns.append(actionButton('plat-diag-open', t('keys.open'), 'btn btn-primary', {'data-plat-id': st.token_id}));
    }
    parts.push(btns);
  }
  host.replaceChildren(...parts);
}
