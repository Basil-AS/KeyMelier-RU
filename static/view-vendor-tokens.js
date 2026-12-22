'use strict';

// These strings are kept next to the experimental view; each shipped locale
// has the same keys. The existing native-dialog dictionary is unaffected.
{
  const keys = ['title', 'hint', 'not_found', 'error', 'timeout', 'empty', 'partial', 'busy', 'mechanisms', 'security'];
  const texts = {
    en: ['Rutoken / JaCarta (experimental)', 'Read-only inventory via installed vendor PKCS#11 libraries. No PIN or token changes.', 'Library not found in supported system locations', 'Probe failed', 'Probe timed out', 'No connected tokens reported', 'Some slots could not be read', 'Scan already running', 'Supported mechanisms', 'CVE / BDU coverage is not verified for these devices. No security verdict is available.'],
    ru: ['Рутокен / JaCarta (экспериментально)', 'Инвентаризация через установленные библиотеки PKCS#11. Только чтение, без PIN и изменений ключа.', 'Библиотека не найдена в поддерживаемых системных каталогах', 'Ошибка проверки', 'Истекло время проверки', 'Подключённые токены не обнаружены', 'Не удалось прочитать некоторые слоты', 'Проверка уже выполняется', 'Поддерживаемые механизмы', 'Покрытие CVE / БДУ для этих устройств не подтверждено. Оценка безопасности недоступна.'],
    de: ['Rutoken / JaCarta (experimentell)', 'Inventarisierung über installierte PKCS#11-Herstellerbibliotheken. Nur Lesen, keine PIN oder Änderungen.', 'Bibliothek an unterstützten Systempfaden nicht gefunden', 'Abfrage fehlgeschlagen', 'Zeitlimit überschritten', 'Keine verbundenen Token gemeldet', 'Einige Slots konnten nicht gelesen werden', 'Abfrage läuft bereits', 'Unterstützte Mechanismen', 'CVE-/BDU-Abdeckung nicht verifiziert. Keine Sicherheitsbewertung verfügbar.'],
    es: ['Rutoken / JaCarta (experimental)', 'Inventario de solo lectura mediante bibliotecas PKCS#11 del fabricante. Sin PIN ni cambios.', 'Biblioteca no encontrada en rutas del sistema admitidas', 'Error de consulta', 'Tiempo de espera agotado', 'No se detectaron tokens conectados', 'No se pudieron leer algunas ranuras', 'Consulta en curso', 'Mecanismos compatibles', 'Cobertura CVE/BDU no verificada. No hay evaluación de seguridad.'],
    fr: ['Rutoken / JaCarta (expérimental)', 'Inventaire en lecture seule via les bibliothèques PKCS#11 installées. Sans PIN ni modification.', 'Bibliothèque absente des emplacements système pris en charge', 'Échec de la lecture', 'Délai dépassé', 'Aucun jeton connecté détecté', 'Certains emplacements sont illisibles', 'Lecture en cours', 'Mécanismes pris en charge', 'Couverture CVE/BDU non vérifiée. Aucune évaluation de sécurité.'],
    it: ['Rutoken / JaCarta (sperimentale)', 'Inventario in sola lettura tramite librerie PKCS#11 installate. Nessun PIN o modifica.', 'Libreria non trovata nei percorsi di sistema supportati', 'Lettura non riuscita', 'Tempo scaduto', 'Nessun token connesso rilevato', 'Alcuni slot non sono leggibili', 'Lettura in corso', 'Meccanismi supportati', 'Copertura CVE/BDU non verificata. Nessuna valutazione di sicurezza.'],
    nl: ['Rutoken / JaCarta (experimenteel)', 'Alleen-lezen inventaris via geïnstalleerde PKCS#11-bibliotheken. Geen PIN of wijzigingen.', 'Bibliotheek niet gevonden op ondersteunde systeempaden', 'Scan mislukt', 'Time-out', 'Geen verbonden tokens gemeld', 'Sommige slots zijn onleesbaar', 'Scan is al bezig', 'Ondersteunde mechanismen', 'CVE/BDU-dekking niet geverifieerd. Geen beveiligingsoordeel.'],
    pl: ['Rutoken / JaCarta (eksperymentalne)', 'Inwentaryzacja tylko do odczytu przez zainstalowane biblioteki PKCS#11. Bez PIN-u i zmian.', 'Brak biblioteki w obsługiwanych lokalizacjach systemu', 'Błąd odczytu', 'Przekroczono limit czasu', 'Nie wykryto podłączonych tokenów', 'Nie udało się odczytać niektórych gniazd', 'Sprawdzanie w toku', 'Obsługiwane mechanizmy', 'Niezweryfikowane pokrycie CVE/BDU. Brak oceny bezpieczeństwa.'],
    pt: ['Rutoken / JaCarta (experimental)', 'Inventário de leitura através das bibliotecas PKCS#11 instaladas. Sem PIN ou alterações.', 'Biblioteca não encontrada nos caminhos de sistema suportados', 'Falha na leitura', 'Tempo esgotado', 'Nenhum token conectado detetado', 'Alguns slots não puderam ser lidos', 'Verificação em andamento', 'Mecanismos suportados', 'Cobertura CVE/BDU não verificada. Sem avaliação de segurança.'],
    ja: ['Rutoken / JaCarta（試験的）', 'インストール済みの PKCS#11 ライブラリで読み取りのみ。PIN 入力や変更は行いません。', '対応するシステムパスにライブラリがありません', '読み取り失敗', 'タイムアウト', '接続されたトークンは検出されませんでした', '一部のスロットを読み取れません', '確認中', '対応メカニズム', 'CVE/BDU の対象範囲は未確認です。安全性の判定はありません。'],
    ko: ['Rutoken / JaCarta (실험적)', '설치된 PKCS#11 라이브러리를 통한 읽기 전용 조회. PIN 입력이나 변경 없음.', '지원하는 시스템 경로에 라이브러리가 없음', '조회 실패', '시간 초과', '연결된 토큰 없음', '일부 슬롯 읽기 실패', '조회 중', '지원 메커니즘', 'CVE/BDU 범위 미확인. 보안 평가를 제공하지 않습니다.'],
    zh: ['Rutoken / JaCarta（实验性）', '通过已安装的 PKCS#11 库进行只读检测，不输入 PIN 或修改令牌。', '在支持的系统路径中未找到库', '读取失败', '读取超时', '未检测到已连接的令牌', '部分插槽无法读取', '正在检查', '支持的机制', 'CVE/BDU 覆盖范围未经验证，暂无安全评估。'],
  };
  for (const [lang, words] of Object.entries(texts)) {
    keys.forEach((key, i) => { STRINGS[lang]['vendor.' + key] = words[i]; });
  }
}

let vendorInventory = null;
let vendorBusy = false;
let vendorFailed = false;

function renderVendorTokenCard() {
  const host = $('settings-vendor-card');
  if (!host) return;
  const refresh = uiElement('button', {type: 'button', class: 'btn btn-secondary',
    disabled: vendorBusy || appSettings.stateless === true}, t('data.check'));
  refresh.addEventListener('click', async () => {
    if (vendorBusy) return;
    vendorBusy = true;
    vendorInventory = null;
    vendorFailed = false;
    renderVendorTokenCard();
    try { vendorInventory = await call('vendor_token_inventory'); }
    catch (_) { vendorFailed = true; }
    finally { vendorBusy = false; renderVendorTokenCard(); }
  });
  const searchButtons = [
    ['CVE · Rutoken', 'https://nvd.nist.gov/vuln/search/results?query=Rutoken&search_type=all'],
    ['CVE · JaCarta', 'https://nvd.nist.gov/vuln/search/results?query=JaCarta&search_type=all'],
    ['BDU · FSTEC', 'https://bdu.fstec.ru/vul'],
  ].map(([label, url]) => {
    const button = uiElement('button', {type: 'button', class: 'btn btn-secondary'}, label);
    button.addEventListener('click', () => window.pywebview?.api?.open_url(url));
    return button;
  });
  const parts = [
    uiElement('h2', {}, t('vendor.title')),
    uiElement('p', {class: 'card-text'}, t('vendor.hint')),
    refresh,
    uiElement('p', {class: 'field-hint'}, t('vendor.security')),
    uiElement('div', {class: 'form-actions att-actions'}, searchButtons),
  ];
  if (vendorBusy || vendorFailed || vendorInventory?.busy) {
    parts.push(uiElement('p', {class: 'field-hint'}, t(vendorBusy || vendorInventory?.busy ? 'vendor.busy' : 'vendor.error')));
  }
  for (const mod of vendorInventory?.modules || []) {
    const section = uiElement('div', {class: 'card'});
    section.append(uiElement('h2', {}, mod.id === 'rutoken-ecp' ? 'Rutoken · rtPKCS11ECP'
      : mod.id === 'rutoken-legacy' ? 'Rutoken · rtPKCS11' : 'JaCarta · jcPKCS11-2'));
    if (mod.status !== 'ok') {
      section.append(uiElement('p', {class: 'field-hint'}, t('vendor.' + (['not_found', 'timeout'].includes(mod.status) ? mod.status : 'error'))));
    } else {
      section.append(uiElement('p', {class: 'field-hint'}, [mod.description, 'v' + mod.library, 'PKCS#11 ' + mod.cryptoki].join(' · ')));
      if (!mod.tokens.length) section.append(uiElement('p', {}, t('vendor.empty')));
      if (mod.errors) section.append(uiElement('p', {}, t('vendor.partial')));
      for (const tok of mod.tokens) {
        const val = x => x == null ? t('unknown') : String(x);
        const info = uiElement('div', {class: 'card'});
        info.append(uiElement('h2', {}, tok.model || tok.label || mod.vendor),
          uiElement('p', {class: 'field-hint'}, [tok.manufacturer, tok.serial, tok.label, tok.reader].filter(Boolean).join(' · ')),
          uiElement('p', {}, t('det.firmware') + ': ' + val(tok.firmware) + ' · HW: ' + val(tok.hardware)),
          uiElement('p', {class: 'field-hint'}, 'PIN: ' + val(tok.min_pin) + '–' + val(tok.max_pin) + ' · CK_FLAGS: ' + tok.flags),
          uiElement('p', {class: 'field-hint'}, 'CK_TOKEN_INFO (public/private): ' +
            val(tok.free_public) + '/' + val(tok.total_public) + ' B · ' + val(tok.free_private) + '/' + val(tok.total_private) + ' B'));
        const details = uiElement('details', {},
          uiElement('summary', {}, t('vendor.mechanisms') + ' (' + val(tok.mechanisms?.length) + ')'),
          uiElement('p', {class: 'field-hint'}, tok.mechanisms?.join(', ') || t('unknown')));
        info.append(details);
        if (tok.pin_flags?.length) info.append(uiElement('p', {class: 'field-hint'}, tok.pin_flags.join(' · ')));
        const certs = tok.certificates;
        info.append(uiElement('details', {},
          uiElement('summary', {}, 'X.509 (' + val(certs?.items.length) + ')' +
            (certs?.limited || certs?.unreadable ? ' · ' + t('vendor.partial') : '')),
          ...(certs?.items || []).map(cert => uiElement('p', {class: 'field-hint'},
            'SHA-256: ' + cert.sha256 + ' · ' + cert.not_before.slice(0, 10) + ' – ' + cert.not_after.slice(0, 10))),
          !certs ? uiElement('p', {}, t('unknown')) : null));

        section.append(info);
      }
    }
    parts.push(section);
  }
  host.replaceChildren(...parts);
}
