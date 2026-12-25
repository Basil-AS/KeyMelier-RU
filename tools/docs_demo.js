// Demo bridge for documentation screenshots (tools/screenshots.py).
// Replaces the Python bridge with fictional data: no real keys, serials,
// accounts or history ever appear in the docs. English UI.
(function () {
  const now = Date.now();
  const iso = (msAgo) => new Date(now - msAgo).toISOString();
  const H = 3600e3, D = 24 * H;

  const verified = {
    ran: true, passed: true, status: 'VERIFIED', format: 'packed', aaguid_match: true,
    aaguid_from_auth_data: 'a4e9fc6d-4cbe-4758-b8ba-37598bb5bbaa', sig_valid: true, chain_valid: true,
    chain_depth: 1, subject_cn: 'Yubico U2F EE Serial 1234567890', error: null, inconclusive: null,
    checks: [
      { name: 'Format', passed: true, detail: 'packed' },
      { name: 'Request binding and user presence', passed: true, detail: 'RP ID hash and user-presence flag must match this test' },
      { name: 'AAGUID consistency', passed: true, detail: 'getInfo and authData agree' },
      { name: 'Signature', passed: true, detail: 'Packed signature and certificate profile verified' },
      { name: 'Cert chain', passed: true, detail: "Chain valid: leaf → root 'Yubico FIDO Root CA Serial 450203556'" },
      { name: 'Certificate matches model', passed: true, detail: 'Certificate AAGUID matches the device' },
    ],
  };

  const yk = {
    id: 'demo-yk5', path: 'demo-1', product_name: 'YubiKey OTP+FIDO+CCID', serial_number: '31415926',
    manufacturer: 'Yubico', aaguid: 'a4e9fc6d-4cbe-4758-b8ba-37598bb5bbaa',
    fido2_versions: ['U2F_V2', 'FIDO_2_0', 'FIDO_2_1'], extensions: ['credProtect', 'hmac-secret', 'largeBlobKey', 'credBlob', 'minPinLength'],
    options: { rk: true, up: true, plat: false, clientPin: true, credMgmt: true, authnrCfg: true, largeBlobs: true, pinUvAuthToken: true, setMinPINLength: true },
    pin_protocols: [2, 1], max_cred_count: 8, firmware_version_raw: 329474, firmware_version_str: '5.7.2',
    first_seen: iso(90 * D), vendor_id: 4176, product_id: 1031, form_factor: 'usb-a-keychain', fips: false, nfc: true,
    min_pin_length: 6, force_pin_change: false, remaining_disc_creds: 96, security_status: 'OK', cve_ids: [], advisories: [],
    mds_description: 'YubiKey 5 Series with NFC', mds_status: 'FIDO_CERTIFIED_L2', mds_authenticator_version: 329474,
    attestation: verified, algorithms: [-7, -8, -257], history_id: 'a1a1a1a1a1a1a1a1',
  };
  const t2 = {
    ...yk, id: 'demo-t2', path: 'demo-2', product_name: 'FIDO2 Security Key', serial_number: null, manufacturer: 'Token2',
    aaguid: 'ab32f0c6-2239-afbb-c470-d2ef4e254db7', firmware_version_str: '3.4', firmware_version_raw: null,
    form_factor: null, vendor_id: 13470, mds_description: 'TOKEN2 PIN+ Release3 FIDO2 Security Key',
    mds_status: 'FIDO_CERTIFIED_L1', algorithms: [-7, -8], history_id: 'b2b2b2b2b2b2b2b2',
    attestation: { ...verified, subject_cn: 'Token2 FIDO2 Attestation' },
  };
  const tokens = [yk, t2];

  const u = (...names) => names.map((name) => ({ name, display: '' }));
  const sites = [
    { rp_id: 'github.com', name: 'GitHub', count: 1, users: u('erika') },
    { rp_id: 'google.com', name: 'Google', count: 1, users: u('erika@example.com') },
    { rp_id: 'login.microsoft.com', name: 'Microsoft', count: 3, users: u('erika@contoso.com', 'admin.erika@contoso.com', 'erika@fabrikam.com') },
    { rp_id: 'bitwarden.com', name: 'Bitwarden', count: 1, users: u('erika@example.com') },
    { rp_id: 'proton.me', name: 'Proton', count: 1, users: u('erika@proton.me') },
  ];
  const oathAccounts = [
    { issuer: 'AWS', name: 'root@example.com' }, { issuer: 'GitHub', name: 'erika' },
    { issuer: 'Hetzner', name: 'erika@example.com' }, { issuer: 'Mastodon', name: '@erika@example.social' },
  ];
  const pgpKeys = [
    { slot: 'sig', algorithm: 'Ed25519', fingerprint: '8C3A 51F2 7D90 44E1 B6A2 0F5C 93D1 7E28 4B6F 0A19' },
    { slot: 'dec', algorithm: 'Curve25519', fingerprint: '2F71 C0A9 55E3 9B18 D46C 7A02 E1F8 36B4 90CD 5E73' },
    { slot: 'aut', algorithm: 'Ed25519', fingerprint: 'A907 3D5E C1B8 62F4 0E9A 7C31 58D2 B6E0 4F19 83AC' },
  ];

  const history = {
    a1a1a1a1a1a1a1a1: {
      key_id: 'a1a1a1a1a1a1a1a1', first_seen: iso(90 * D), last_seen: iso(1 * H), connect_count: 142, label: 'Everyday key',
      snapshot: { ...yk }, sites, sites_updated: iso(2 * D),
      inventory: {
        oath: { items: oathAccounts, updated: iso(1 * D) },
        openpgp: { items: pgpKeys, updated: iso(3 * D) },
        piv: { items: [{ slot: '9a', label: '9A: CN=Erika Mustermann' }], updated: iso(3 * D) },
        otp: { items: [{ otp_slot: 1 }], updated: iso(3 * D) },
      },
      events: [
        { ts: iso(30 * D), type: 'pin_changed' },
        { ts: iso(20 * D), type: 'oath_added', site: 'Hetzner', user: 'erika@example.com' },
        { ts: iso(5 * D), type: 'pgp_generated', site: 'Erika Mustermann <erika@example.com>' },
        { ts: iso(2 * D), type: 'function_test', passed: true },
        { ts: iso(1 * H + 60e3), type: 'connected' },
        { ts: iso(1 * H), type: 'attestation', passed: true, status: 'VERIFIED' },
      ],
    },
    b2b2b2b2b2b2b2b2: {
      key_id: 'b2b2b2b2b2b2b2b2', first_seen: iso(60 * D), last_seen: iso(2 * H), connect_count: 18, label: 'Backup key',
      snapshot: { ...t2 }, sites: [sites[0], sites[1], { ...sites[2], count: 2, users: u('erika@contoso.com', 'erika@fabrikam.com') }],
      sites_updated: iso(10 * D),
      inventory: { oath: { items: oathAccounts.slice(1, 3), updated: iso(10 * D) } },
      events: [{ ts: iso(2 * H), type: 'connected' }],
    },
    c3c3c3c3c3c3c3c3: {
      key_id: 'c3c3c3c3c3c3c3c3', first_seen: iso(400 * D), last_seen: iso(45 * D), connect_count: 63, label: 'Old office key',
      snapshot: { ...yk, serial_number: '27182818', firmware_version_str: '5.2.7', mds_description: 'YubiKey 5C Nano',
                  form_factor: 'usb-c-nano', security_status: 'UNKNOWN', attestation: null },
      sites: [{ rp_id: 'github.com', name: 'GitHub', count: 1 }, { rp_id: 'aws.amazon.com', name: 'AWS', count: 1 }],
      sites_updated: iso(50 * D), lost_since: iso(3 * D), events: [{ ts: iso(3 * D), type: 'marked_lost' }],
    },
  };
  // #stress: many keys and accounts for the load tests (tools/demo_stress.js)
  if (/^#stress/.test(location.hash) && window.__demoStress) window.__demoStressInfo = window.__demoStress(history, yk, now);
  const summary = (e) => { const { events, ...rest } = e; return rest; };

  const piv = {
    version: '5.7.2', pin: { attempts: 3, default: false, puk_attempts: 3, puk_default: false },
    management_key: { protected: true, type: 'AES192', default: false, touch: false },
    slots: [
      { slot: '9a', cert: { subject: 'CN=Erika Mustermann,O=Example GmbH', issuer: 'CN=Example Issuing CA', self_signed: false,
          not_before: iso(200 * D), not_after: new Date(now + 530 * D).toISOString(), expired: false, expires_soon: false,
          algorithm: 'ECC P-256', sha256: '5E0C…' },
        key: { type: 'ECCP256', generated: true, pin_policy: 'once', touch_policy: 'cached' } },
      { slot: '9c', cert: null, key: null }, { slot: '9d', cert: null, key: null }, { slot: '9e', cert: null, key: null },
    ],
    can_delete_key: true, key_types: ['ECCP256', 'ECCP384', 'RSA2048', 'RSA3072', 'RSA4096', 'ED25519'], metadata: true,
  };

  const oathState = () => {
    const period = 30;
    const validTo = Math.ceil(now / 1000 / period) * period;
    const codes = ['482 913', '077 164', '903 552', '615 208'];
    return {
      password: true, unlocked: true, version: '5.7.2', can_rename: true,
      accounts: oathAccounts.map((a, i) => ({ id: `acc${i}`, issuer: a.issuer, name: a.name, type: 'TOTP', period,
        touch: i === 0, code: i === 0 ? null : codes[i].replace(' ', ''), valid_to: i === 0 ? null : validTo })),
    };
  };

  const settings = { history_enabled: true, remember_sites: true, lang: 'en', stateless: false, system_languages: ['en-US'],
    onboarding_done: true, platform: 'darwin', show_platform_store: false, show_pkcs11_tokens: false,
    build: { signed: false, notarized: false, ci: true, commit: '4216033e9d042fa2a010ffeb0374756297418b09', modified: false } };
  const platInfo = {
    platform: 'darwin', authenticator: 'macos_keychain', store_label: 'macOS Keychain & Secure Enclave',
    available: true, biometrics: true, keyring_ready: true, keyring_backend: 'keyring.backends.macOS',
    webauthn_api_version: 0, passkey_list_api: false, passkey_list_ok: false, passkey_list_error: null,
    certificates_readable: true, certificate_count: 1, expired_certificates: 0, expiring_certificates: 0,
    smartcard_readers: 1, keychain_count: 2, ctk_tokens: 1, secure_enclave: true, udev_ready: null,
  };
  const platToken = {
    id: 'platform-macos', path: 'platform://darwin', product_name: 'macOS Keychain & Touch ID',
    serial_number: 'a1b2c3d4', manufacturer: 'Apple', aaguid: 'fbfc3007-154e-4ecc-8c0b-6e020557d7bd',
    fido2_versions: ['WEBAUTHN', 'FIDO_2_0', 'FIDO_2_1'], extensions: ['credProtect'],
    options: { rk: true, up: true, plat: true, uv: true, credMgmt: false }, pin_protocols: [2],
    max_cred_count: null, firmware_version_raw: null, firmware_version_str: 'macOS 15.4',
    first_seen: iso(1 * H), form_factor: 'platform-macos', security_status: 'OK', cve_ids: [], advisories: [],
    mds_state: 'current', algorithms: [-7, -257], history_id: 'p1p1p1p1p1p1p1p1',
    is_platform: true, platform_info: platInfo,
  };
  const platCerts = [{
    slot: 'mac-1', subject: 'CN=Erika Mustermann', issuer: 'CN=Example Corporate CA', self_signed: false,
    not_before: iso(100 * D), not_after: new Date(now + 400 * D).toISOString(), expired: false, expires_soon: false,
    algorithm: 'ECC P-256', sha256: 'A1B2C3D4E5F60708', has_private_key: true, provider: 'macOS Keychain',
  }];
  const rutokenCerts = [{
    slot: 'p11-1', label: 'GOST QES 2026', subject: 'CN=Erika Mustermann,O=Example LLC', issuer: 'CN=Example QES CA',
    self_signed: false, not_before: iso(60 * D), not_after: new Date(now + 305 * D).toISOString(),
    expired: false, expires_soon: false, algorithm: 'ГОСТ Р 34.10-2012 (256)', sha256: '4100ABCD99887766',
    kep: true, pem: '-----BEGIN CERTIFICATE-----\nDEMOGOST\n-----END CERTIFICATE-----\n', provider: 'Rutoken · rtPKCS11ECP',
  }];
  const rutokenToken = {
    id: 'pkcs11-rutoken-ecp-4100abcd', path: 'pkcs11://rutoken-ecp/0', product_name: 'Rutoken ECP 3.0',
    serial_number: '4100abcd', manufacturer: 'Aktiv Co.', aaguid: null,
    fido2_versions: ['PKCS#11 v2.40'], extensions: ['GOST-2012', 'RSA'],
    options: { rk: false, up: false, plat: false, clientPin: true, credMgmt: false }, pin_protocols: [],
    max_cred_count: null, firmware_version_raw: null, firmware_version_str: '30.2',
    first_seen: iso(1 * H), vendor_id: 0x0a89, product_id: 0x0030, form_factor: 'token-rutoken',
    security_status: 'OK', cve_ids: [], advisories: [], mds_state: 'current', algorithms: [],
    history_id: 'r1r1r1r1r1r1r1r1', is_pkcs11: true,
    pkcs11_info: {
      module_id: 'rutoken-ecp', vendor: 'Rutoken', label: 'Rutoken ECP 3.0', model: 'Rutoken ECP 3.0',
      manufacturer: 'Aktiv Co.', serial: '4100abcd', hardware: '2.0', firmware: '30.2',
      reader: 'Aktiv Rutoken ECP 00 00', library: '2.23', cryptoki: '2.40',
      mechanisms: ['ГОСТ Р 34.10-2012 (512 + Стрибог)', 'ГОСТ Р 34.11-2012 (256)', 'RSA PKCS#1'],
      mechanism_count: 3, has_gost: true,
      certificate_count: 1, expired_certificates: 0, expiring_certificates: 0,
      free_private: 48128, total_private: 65536,
      pin_flags: ['CKF_USER_PIN_INITIALIZED', 'CKF_TOKEN_INITIALIZED'], min_pin: 6, max_pin: 32,
      retired_ecp2: false, certificates: rutokenCerts,
      default_pins: {
        user: [{ label: 'Рутокен (User)', value: '12345678' }],
        so: [{ label: 'Рутокен (Admin / SO)', value: '87654321' }],
        doc: 'https://dev.rutoken.ru/',
      },
    },
  };
  const vendorInventoryData = {
    modules: [
      { id: 'rutoken-ecp', vendor: 'Rutoken', status: 'ok', library: '2.23', cryptoki: '2.40',
        tokens: [{ model: 'Rutoken ECP 3.0', label: 'Rutoken ECP 3.0', serial: '4100abcd' }] },
      { id: 'rutoken-legacy', vendor: 'Rutoken', status: 'not_found', library: null, cryptoki: null, tokens: [] },
      { id: 'jacarta', vendor: 'JaCarta', status: 'ok', library: '3.3', cryptoki: '2.40', tokens: [] },
      { id: 'esmart', vendor: 'ESMART', status: 'not_found', library: null, cryptoki: null, tokens: [] },
      { id: 'opensc', vendor: 'OpenSC', status: 'not_found', library: null, cryptoki: null, tokens: [] },
    ],
    pcsc_readers: [{ vendor: 'Rutoken', reader: 'Aktiv Rutoken ECP 00 00' }],
  };
  let platRps = [];
  const syncPlatHistory = () => {
    history.p1p1p1p1p1p1p1p1 = {
      key_id: 'p1p1p1p1p1p1p1p1', first_seen: iso(1 * H), last_seen: iso(0), connect_count: 1, label: '',
      snapshot: { ...platToken },
      sites: platRps.map(rp => ({ rp_id: rp.rp_id, name: rp.rp_name, count: rp.credentials.length, source: 'import',
        users: rp.credentials.map(c => ({ name: c.user_name, display: c.display_name })) })),
      sites_updated: iso(0), inventory: { piv: { items: [{ slot: 'mac-1', label: 'mac-1: CN=Erika Mustermann' }], updated: iso(0) } },
      events: [{ ts: iso(1 * H), type: 'connected' }],
    };
  };
  const syncPkcs11History = () => {
    history.r1r1r1r1r1r1r1r1 = {
      key_id: 'r1r1r1r1r1r1r1r1', first_seen: iso(1 * H), last_seen: iso(0), connect_count: 1, label: '',
      snapshot: { ...rutokenToken }, sites: [], sites_updated: null,
      inventory: { piv: { items: [{ slot: 'p11-1', label: 'GOST QES 2026' }], updated: iso(0) } },
      events: [{ ts: iso(1 * H), type: 'connected' }],
    };
  };
  const api = {
    get_settings: () => ({ ...settings }),
    set_settings: ({ values }) => {
      Object.assign(settings, values);
      if (values && 'show_platform_store' in values) {
        if (values.show_platform_store) syncPlatHistory();
        else delete history.p1p1p1p1p1p1p1p1;
      }
      if (values && 'show_pkcs11_tokens' in values) {
        if (values.show_pkcs11_tokens) syncPkcs11History();
        else delete history.r1r1r1r1r1r1r1r1;
      }
      return { ...settings };
    },
    vendor_token_inventory: () => vendorInventoryData,
    vendor_driver_status: () => ({
      platform: 'windows',
      rutoken: { auto: true, method: 'authenticode-exe', url: 'https://www.rutoken.ru/support/download/stable/' },
      opensc: { auto: true, method: 'winget', url: 'https://github.com/OpenSC/OpenSC/releases' },
      jacarta: { auto: false, method: 'manual', url: 'https://www.aladdin-rd.ru/support/downloads/jacarta/' },
      esmart: { auto: false, method: 'manual', url: 'https://esmart.ru/' },
    }),
    pkcs11_objects: () => ({
      ok: true, op: 'list_objects',
      objects: [{ class: 'private_key', label: 'GOST Key 2026', cka_id: '4100ABCD', key_type: 'ГОСТ Р 34.10-2012 (256)', extractable: false, can_sign: true }],
    }),
    pkcs11_change_pin: () => api.piv({ token_id: rutokenToken.id }),
    pkcs11_sign_test: () => ({ ok: true, op: 'sign_test', mechanism: 'ГОСТ Р 34.10-2012 (256 + Стрибог)', signature_len: 64, signature_preview: 'AABBCCDD' }),
    platform_status: () => ({ enabled: !!settings.show_platform_store, token_id: platToken.id, product_name: platToken.product_name, info: platInfo }),
    platform_passkey_add: ({ rp_id, user_name = '', display_name = '' }) => {
      const clean = String(rp_id || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
      let g = platRps.find(r => r.rp_id === clean);
      if (!g) { g = { rp_id: clean, rp_name: clean, rp_id_hash: '0'.repeat(64), credentials: [] }; platRps.push(g); }
      g.credentials.push({ credential_id: `manual:${clean}:${user_name}`, user_id: '', user_name, display_name, manual: true });
      syncPlatHistory();
      return api.passkeys({ token_id: platToken.id });
    },
    platform_passkey_remove: ({ rp_id, user_name = '' }) => {
      platRps = platRps.map(g => g.rp_id !== rp_id ? g : { ...g, credentials: g.credentials.filter(c => c.user_name !== user_name) }).filter(g => g.credentials.length);
      syncPlatHistory();
      return api.passkeys({ token_id: platToken.id });
    },
    platform_passkey_import: ({ text }) => {
      const lines = String(text || '').trim().split(/\r?\n/).slice(1);
      let n = 0;
      for (const line of lines) {
        const [url, user] = line.split(',');
        if (url) { api.platform_passkey_add({ rp_id: url, user_name: user || '' }); n++; }
      }
      return { imported_sites: n, imported_accounts: n, passkeys: api.passkeys({ token_id: platToken.id }) };
    },
    data_status: () => ({ advisories: { source: 'downloaded', updated: iso(4 * D), count: 14 },
      mds: { cached: true, fetched_at: iso(6 * H), entry_count: 531, serial: 291, current: true, next_update: new Date(now + 20 * D).toISOString().slice(0, 10), revocation_checked: true, verified: true },
      last_check: iso(6 * H), app: { current: '__KEYMELIER_DEMO_VERSION__', latest: '__KEYMELIER_DEMO_VERSION__', newer: false } }),
    mds_status: () => api.data_status().mds,
    // Same shape as keymelier_core/diagnostics.py (demo values only)
    diagnostics: () => ({ format: 'keymelier-diagnostics', created: iso(0).slice(0, 16) + 'Z',
      app: { version: '__KEYMELIER_DEMO_VERSION__', build: { ...settings.build } },
      system: { platform: 'darwin', os: 'Darwin', os_release: '25.0.0', distribution: null, arch: 'arm64', python: '3.12.10', gui: 'cocoa', keyring: 'keyring.backends.macOS' },
      settings: { language: null, history_enabled: true, remember_sites: true, stateless: false, onboarding_done: true },
      keys: { connected: tokens.length, in_history: Object.keys(history).length },
      platform_store: { enabled: !!settings.show_platform_store, authenticator: 'macos_keychain', available: true, biometrics: true,
        passkey_list_api: false, webauthn_api_version: 0, keyring_ready: true, certificates_readable: true, certificate_count: 1, smartcard_readers: 1 },
      sync: { configured: false, active: false, problem: null },
      data: { advisories: { source: 'downloaded', updated: iso(4 * D), count: 14, company_sources: {} },
        metadata: { entries: 531, verified: true, current: true, revocation_checked: true, fetched: iso(6 * H) }, last_check: iso(6 * H) },
      recent_errors: [{ time: iso(H).slice(0, 16) + 'Z', operation: 'pin_update', code: 'pin_invalid' }], ui_script_errors: 0 }),
    check_updates: () => api.data_status(),
    tokens: () => ({
      tokens: [
        ...tokens,
        ...(settings.show_platform_store ? [platToken] : []),
        ...(settings.show_pkcs11_tokens ? [rutokenToken] : []),
      ],
    }),
    history_list: () => ({ keys: Object.values(history).map(summary) }),
    history_get: ({ kid }) => history[kid],
    sync_status: () => ({ available: true, active: true, configured: true, folder: '/Users/erika/Library/Mobile Documents/com~apple~CloudDocs/KeyMelier',
      device: '3f9a1c07b2d84e65', device_name: 'Erikas MacBook Pro', last_sync: iso(2 * 60e3), min_passphrase: 10, problem: null,
      devices: [{ device: 'a', name: 'Office PC', written: iso(20 * 60e3) }, { device: 'b', name: 'Gaming PC', written: iso(3 * H) },
                { device: 'c', name: 'Mac mini', written: iso(1 * D) }], errors: [] }),
    history_replace: ({ kid, new_kid }) => {
      if (!new_kid) delete history[kid].replace;
      else if (history[kid].replace?.new !== new_kid) history[kid].replace = { new: new_kid, since: iso(0), done: [] };
      return summary(history[kid]);
    },
    history_replace_done: ({ kid, item, done }) => {
      if (!history[kid]?.replace) return summary(history[kid]);   // like the backend: nothing to tick
      const list = new Set(history[kid].replace.done);
      if (done) list.add(item); else list.delete(item);
      history[kid].replace.done = [...list];
      return summary(history[kid]);
    },
    pin_update: ({ token_id, current_pin }) => {
      if (current_pin === '000000') throw Object.assign(new Error('Wrong PIN.'), { demo: { code: 'pin_invalid', retries: 7 } });
      return { result: current_pin ? 'changed' : 'set' };
    },
    pin_status: () => ({ supported: true, is_set: true, retries: 8, power_cycle_required: false, min_length: 6, max_bytes: 63, force_change: false, uv: null, uv_retries: null }),
    config: () => ({ supported: true, pin_set: true, uv_unlock: false, min_pin_length: 6, can_set_min_pin: true, force_pin_change: false, always_uv: false, unlocked: true }),
    passkeys: ({ token_id } = {}) => token_id === platToken.id
      ? { supported: true, pin_set: true, unlocked: true, uv_unlock: false, rename: false, platform: true,
          enumeration_supported: false, authenticator: 'macos_keychain', can_manage_inventory: true,
          existing: platRps.reduce((n, r) => n + r.credentials.length, 0), remaining: null, rps: platRps }
      : ({ supported: true, pin_set: true, uv_unlock: false, rename: true, unlocked: true, existing: 5, remaining: 95,
          rps: sites.map((s, i) => ({ rp_id: s.rp_id, rp_name: s.name, rp_id_hash: String(i).repeat(64).slice(0, 64),
            credentials: [{ credential_id: `c${i}`, user_id: `u${i}`, user_name: i === 2 ? 'erika@example.com' : 'erika',
              display_name: 'Erika Mustermann', cred_protect: 2, large_blob: false }] })) }),
    fingerprints: () => ({ supported: false }),
    function_test_info: () => ({ needs_pin: false }),
    card_apps: ({ token_id }) => (token_id === platToken.id || token_id === rutokenToken.id)
      ? { reader: token_id === rutokenToken.id, apps: { oath: false, piv: true, openpgp: false, otp: false } }
      : ({ reader: true, apps: token_id === 'demo-t2'
        ? { oath: false, piv: false, openpgp: true, otp: false }
        : { oath: true, piv: true, openpgp: true, otp: true, interfaces: true } }),
    oath: oathState,
    openpgp: () => ({ spec: '3.4', serial: '31415926', yubikey: true,
      keys: pgpKeys.map((k) => ({ ...k, present: true, created: iso(5 * D), origin: 'generated', touch: k.slot === 'dec' ? 'off' : 'cached' })),
      signature_counter: 37, pin: { user: 3, admin: 3, reset: 0, sign_every_time: false },
      name: 'Erika Mustermann', url: 'https://example.com/erika.asc', can_touch: true, algorithms: ['ed25519', 'p256', 'rsa2048', 'rsa4096'] }),
    piv: ({ token_id } = {}) => token_id === platToken.id
      ? { platform: true, authenticator: 'macos_keychain', certificates_readable: true, certificates: platCerts }
      : token_id === rutokenToken.id
        ? {
            platform: true, pkcs11: true, vendor: 'Rutoken', module_id: 'rutoken-ecp',
            reader: rutokenToken.pkcs11_info.reader, label: rutokenToken.pkcs11_info.label,
            pin_flags: rutokenToken.pkcs11_info.pin_flags, min_pin: 6, max_pin: 32,
            has_gost: true, default_pins: rutokenToken.pkcs11_info.default_pins,
            certificates_readable: true, certificates: rutokenCerts,
          }
        : piv,
    piv_export: ({ token_id } = {}) => token_id === rutokenToken.id
      ? { pem: rutokenCerts[0].pem }
      : ({ pem: '-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n' }),
    otp: () => ({ slots: [{ slot: 1, configured: true, touch: true }, { slot: 2, configured: true, touch: false }], led_inverted: false, input_monitoring: true }),
    // a test can play the key's fingerprint sensor: window.__demoUv(args) returns a promise
    unlock: (a) => (a.method === 'uv' && window.__demoUv ? window.__demoUv(a) : { unlocked: true, ttl: 300 }),
    unlock_cancel: () => { window.__demoUvCancel?.(); return { cancelled: true }; },
    read_contents: ({ token_id } = {}) => token_id === platToken.id
      ? { sites: platRps.length, piv: platCerts.length }
      : token_id === rutokenToken.id
        ? { sites: 0, piv: rutokenCerts.length }
        : ({ sites: 5, oath: 4, openpgp: 3, piv: 1 }),
    lock: () => ({ unlocked: false }),
    interfaces: () => ({ locked: false, transports: {
      usb: { OTP: true, U2F: true, FIDO2: true, OATH: true, PIV: true, OPENPGP: true, HSMAUTH: false },
      nfc: { OTP: false, U2F: true, FIDO2: true, OATH: true, PIV: false, OPENPGP: false, HSMAUTH: false } } }),
  };

  window.__demoCalls = [];
  window.pywebview = {
    api: {
      call: async (method, args) => {
        window.__demoCalls.push(method);   // observed by tests/ui (e.g. no unlock after a cancel)
        const fn = api[method];
        if (!fn) return { ok: false, error: 'Not available in the demo', code: 'demo' };
        try {
          return { ok: true, data: JSON.parse(JSON.stringify(await fn(args || {}))) };
        } catch (e) {   // demo error in the envelope shape of the real bridge
          return { ok: false, error: e.message, ...(e.demo || { code: 'error' }) };
        }
      },
      client_log: async () => true, client_error: async () => true, set_ui_language: async () => true,
      copy_text: async () => true, open_url: async () => true, gpg_available: async () => false,
      open_licenses: async () => true, choose_folder: async () => null,
      get_licenses: async () => ({ bundled: true, documents: [
        { id: 'notices', filename: 'THIRD_PARTY_LICENSES.txt', text: 'KeyMelier – licenses and notices\n\nMIT License\n\nPython · PSF License\n\nThis is a demo of the license reader. The installed app includes the complete original texts.\n\n\x3cscript>window.__licenseInjected = true\x3c/script>\nMIT License' },
        { id: 'app', filename: 'LICENSE', text: 'MIT License\nDemo copyright notice' },
        { id: 'sources', filename: 'THIRD_PARTY_SOURCES.json', text: '{"sources": []}' },
      ] }),
      save_license: async id => {
        const doc = (await window.pywebview.api.get_licenses()).documents.find(d => d.id === id);
        if (doc) window.__lastSave = { name: doc.filename, text: doc.text };
      },
      save_text: async (name, text, priv) => { window.__lastSave = { name, text, priv }; return `/tmp/${name}`; },
    },
  };

  // Scene from the URL hash, run once the UI has loaded its data
  window.__demoScene = decodeURIComponent((location.hash || '#overview').slice(1));
})();
