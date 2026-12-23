import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/vpn_client.dart';

/// Localized UI strings for English and Russian using only the Flutter SDK.
class AppStrings {
  const AppStrings._({
    required this.locale,
    required this.isRussian,
  });

  final Locale locale;
  final bool isRussian;

  static const List<Locale> supportedLocales = <Locale>[
    Locale('en'),
    Locale('ru'),
  ];

  static const LocalizationsDelegate<AppStrings> delegate =
      _AppStringsDelegate();

  static const AppStrings en = AppStrings._(
    locale: Locale('en'),
    isRussian: false,
  );

  static const AppStrings ru = AppStrings._(
    locale: Locale('ru'),
    isRussian: true,
  );

  /// Selects [AppStrings] for [locale], mapping any `ru*` locale to Russian
  /// and all others to English.
  static AppStrings forLocale(Locale? locale) {
    if (locale != null && locale.languageCode.toLowerCase() == 'ru') {
      return ru;
    }
    return en;
  }

  /// Returns the [AppStrings] for [context], falling back to English if no
  /// delegate is installed above it.
  static AppStrings of(BuildContext context) {
    return Localizations.of<AppStrings>(context, AppStrings) ?? en;
  }

  /// Resolves the best matching supported locale from the system locale.
  static Locale resolveLocale(
    Locale? locale,
    Iterable<Locale> supported,
  ) {
    if (locale != null && locale.languageCode.toLowerCase() == 'ru') {
      return const Locale('ru');
    }
    return const Locale('en');
  }

  /// Resolves the best matching supported locale from the system locale list.
  static Locale resolveLocaleList(
    List<Locale>? locales,
    Iterable<Locale> supported,
  ) {
    if (locales != null && locales.isNotEmpty) {
      return resolveLocale(locales.first, supported);
    }
    return const Locale('en');
  }

  String get appTitle => 'MeshVPN';
  String get appSubtitle => isRussian ? 'Статус клиента' : 'Client status';
  String get readOnlyBadge => isRussian ? 'Только чтение' : 'Read-only';
  String get liveBadge => isRussian ? 'Онлайн' : 'Live';
  String get staleBadge => isRussian ? 'Устарело' : 'Stale';
  String get missingBadge => isRussian ? 'Нет файла' : 'No status';

  String get noneValue => isRussian ? 'Нет' : 'None';
  String get unsetValue => '—';

  String get stateLabel => isRussian ? 'Состояние' : 'State';
  String get currentPathLabel => isRussian ? 'Текущий маршрут' : 'Current path';
  String get transportLabel => isRussian ? 'Транспорт' : 'Transport';
  String get pathStateLabel => isRussian ? 'Состояние пути' : 'Path state';
  String get pathIdLabel => isRussian ? 'ID маршрута' : 'Path ID';
  String get modeLabel => isRussian ? 'Режим' : 'Mode';
  String get uptimeLabel => isRussian ? 'Время работы' : 'Uptime';
  String get bundleSeqLabel => isRussian ? 'Версия бандла' : 'Bundle seq';
  String get lastErrorLabel => isRussian ? 'Последняя ошибка' : 'Last error';

  String get connectAction => isRussian ? 'Подключить' : 'Connect';
  String get disconnectAction => isRussian ? 'Отключить' : 'Disconnect';
  String get stoppingAction => isRussian ? 'Остановка...' : 'Stopping...';

  String get readOnlyReason => isRussian
      ? 'Режим только для чтения: подключение и отключение недоступны (без прав администратора).'
      : 'Read-only mode: Connect/Disconnect is disabled (no elevation).';

  String get apiPermissionDeniedReason => isRussian
      ? 'Нет доступа к локальному API агента. В Linux добавьте пользователя в '
          'группу meshvpn (`sudo usermod -aG meshvpn <user>`) и перезайдите.'
      : 'Local agent access denied. On Linux, add your user to the meshvpn '
          'group and sign in again.';

  String get agentNotRunningReason => isRussian
      ? 'Агент MeshVPN не запущен. Запустите службу, чтобы подключаться и '
          'отключаться.'
      : 'MeshVPN agent is not running. Start the service to connect or '
          'disconnect.';

  String get apiUnsupportedReason => isRussian
      ? 'Локальный API агента не поддерживается; показан статус из CLI '
          '(только чтение).'
      : 'Local agent API is unsupported; showing read-only CLI status.';

  String get detailsTitle => isRussian ? 'Подробности' : 'Details';
  String detailsCount(int count) =>
      isRussian ? '$count полей' : '$count fields';
  String get showDetailsHint =>
      isRussian ? 'Показать все поля JSON' : 'Show all JSON fields';
  String get hideDetailsHint =>
      isRussian ? 'Скрыть поля JSON' : 'Hide JSON fields';

  // Labels for all 14 `meshvpn status --json` fields.
  String get fieldState => isRussian ? 'Состояние' : 'State';
  String get fieldMode => isRussian ? 'Режим' : 'Mode';
  String get fieldPid => isRussian ? 'PID процесса' : 'Process ID';
  String get fieldRunning => isRussian ? 'Запущен' : 'Running';
  String get fieldStartedAt => isRussian ? 'Время запуска' : 'Started at';
  String get fieldUpdatedAt => isRussian ? 'Обновлено' : 'Updated at';
  String get fieldUptimeSeconds =>
      isRussian ? 'Время работы (с)' : 'Uptime (seconds)';
  String get fieldPathId => isRussian ? 'ID маршрута' : 'Path ID';
  String get fieldServer => isRussian ? 'Входной узел' : 'Entry node';
  String get fieldExit => isRussian ? 'Выходной узел' : 'Exit node';
  String get fieldTransport => isRussian ? 'Транспорт' : 'Transport';
  String get fieldPathState => isRussian ? 'Состояние пути' : 'Path state';
  String get fieldLastError => isRussian ? 'Последняя ошибка' : 'Last error';
  String get fieldBundleSeq => isRussian ? 'Версия бандла' : 'Bundle sequence';

  // Navigation labels.
  String get navStatus => isRussian ? 'Статус' : 'Status';
  String get navDiagnostics => isRussian ? 'Диагностика' : 'Diagnostics';
  String get navImportBundle => isRussian ? 'Импорт бандла' : 'Import bundle';
  String get navSettings => isRussian ? 'Настройки' : 'Settings';

  // Diagnostics screen strings.
  String get diagnosticsTitle => isRussian ? 'Диагностика' : 'Diagnostics';
  String get diagnosticsSubtitle => isRussian
      ? 'Только чтение: маршруты, причины выбора и бандл'
      : 'Read-only: paths, selection reasons, and bundle';
  String get diagnosticsPrivacyNotice => isRussian
      ? 'Режим только для чтения: секреты, сырые детали ошибок и копирование в буфер отключены.'
      : 'Read-only view: secrets, raw dial details, and clipboard export are disabled.';
  String get diagnosticsFreshBadge => isRussian ? 'Актуально' : 'Fresh';
  String get diagnosticsEmptyBadge => isRussian ? 'Пусто' : 'Empty';
  String get diagnosticsUnconfiguredBadge =>
      isRussian ? 'Не задано' : 'Not set';
  String get diagnosticsErrorBadge => isRussian ? 'Ошибка' : 'Error';
  String get diagnosticsExpiredBadge => isRussian ? 'Истёк' : 'Expired';
  String get diagnosticsExpiringSoonBadge =>
      isRussian ? 'Скоро истечёт' : 'Expiring soon';
  String get diagnosticsValidBadge => isRussian ? 'Действителен' : 'Valid';
  String get diagnosticsNoDataBadge => isRussian ? 'Нет данных' : 'No data';

  String get explainLogLabel =>
      isRussian ? 'Файл снимка (explain-log)' : 'Snapshot file (explain-log)';
  String get explainLogHint => isRussian
      ? 'Путь к файлу от --explain-log для вызова meshvpn explain --json.'
      : 'Path written by --explain-log passed to meshvpn explain --json.';
  String get explainLogPlaceholder => '/path/to/explain.json';

  String get navRules => isRussian ? 'Правила' : 'Rules';
  String get rulesTitle => isRussian ? 'Локальные правила' : 'Local rules';
  String get rulesSubtitle => isRussian
      ? 'Проверка файла локальных правил без запуска клиента.'
      : 'Check a local rules file without starting the client.';
  String get rulesPathLabel =>
      isRussian ? 'Путь к файлу правил' : 'Rules file path';
  String get rulesPathHint => isRussian
      ? 'Например: /path/to/rules.json'
      : 'For example: /path/to/rules.json';
  String get rulesQueryLabel => isRussian
      ? 'Проверить домен или IP (необязательно)'
      : 'Test a domain or IP (optional)';
  String get rulesQueryHint => isRussian
      ? 'Например: example.com или 192.0.2.10'
      : 'For example: example.com or 192.0.2.10';
  String get rulesCheckAction => isRussian ? 'Проверить' : 'Check';
  String get rulesChecking => isRussian ? 'Проверка…' : 'Checking…';
  String get rulesEmptyHint => isRussian
      ? 'Введите путь к файлу правил и нажмите «Проверить».'
      : 'Enter a rules file path and press Check.';
  String get rulesConnectDisabled => isRussian
      ? 'Подключение на этом экране отключено: выполняется только проверка правил.'
      : 'Connect is disabled on this screen: only rules are checked.';
  String get rulesValidTitle =>
      isRussian ? 'Файл правил корректен' : 'Rules file is valid';
  String get rulesErrorTitle =>
      isRussian ? 'Проверка не пройдена' : 'Rules check failed';
  String get rulesErrorHint => isRussian
      ? 'Файл не принят. Исправьте ошибки ниже и проверьте снова.'
      : 'The file was not accepted. Fix the errors below and check again.';
  String get rulesVersionLabel => isRussian ? 'Версия' : 'Version';
  String get rulesCountLabel => isRussian ? 'Правил' : 'Rules';
  String get rulesDirectLabel => isRussian ? 'Напрямую' : 'Direct';
  String get rulesTunnelLabel => isRussian ? 'Через туннель' : 'Tunnel';
  String get rulesDomainsLabel =>
      isRussian ? 'Суффиксы доменов' : 'Domain suffixes';
  String get rulesCidrsLabel => isRussian ? 'Диапазоны CIDR' : 'CIDR ranges';
  String get rulesTestTitle => isRussian ? 'Результат проверки' : 'Test result';
  String get rulesNoMatch => isRussian
      ? 'Ни одно правило не подошло: действует маршрутизация по умолчанию.'
      : 'No rule matches: default routing applies.';
  String get rulesQueryLabelRow => isRussian ? 'Проверено' : 'Tested';
  String get rulesRuleLabel => isRussian ? 'Правило' : 'Rule';
  String get rulesRuleIdLabel => isRussian ? 'ID правила' : 'Rule ID';
  String get rulesActionLabel => isRussian ? 'Действие' : 'Action';
  String get rulesMatchKindLabel => isRussian ? 'Тип совпадения' : 'Match kind';
  String get rulesSourceLabel => isRussian ? 'Источник' : 'Source';
  String rulesActionName(String action) => switch (action) {
        'direct' => isRussian ? 'напрямую' : 'direct',
        'tunnel' => isRussian ? 'через туннель' : 'tunnel',
        _ => action,
      };
  String get diagnosticsRefreshAction => isRussian ? 'Обновить' : 'Refresh';
  String get diagnosticsLoading =>
      isRussian ? 'Загрузка снимка...' : 'Loading snapshot...';
  String get diagnosticsUnconfiguredTitle => isRussian
      ? 'Файл диагностики не указан'
      : 'No explain snapshot configured';
  String get diagnosticsUnconfiguredBody => isRussian
      ? 'Запустите meshvpn с флагом --explain-log FILE и укажите этот путь выше, чтобы просмотреть маршруты и причины выбора.'
      : 'Start meshvpn with --explain-log FILE and enter that path above to inspect paths and selection reasons.';
  String get diagnosticsEmptyTitle =>
      isRussian ? 'Снимок пуст' : 'Snapshot is empty';
  String get diagnosticsEmptyBody => isRussian
      ? 'Файл прочитан, но в нём нет маршрутов, переключений и истории.'
      : 'The snapshot was read, but contains no paths, switches, or transitions.';
  String get diagnosticsErrorTitle =>
      isRussian ? 'Не удалось прочитать снимок' : 'Could not read snapshot';
  String diagnosticsStaleTitle(Duration age) {
    final formatted = formatDuration(age);
    return isRussian
        ? 'Снимок устарел ($formatted назад)'
        : 'Snapshot is stale ($formatted old)';
  }

  String get diagnosticsStaleBody => isRussian
      ? 'Снимок обновляется работающим клиентом каждые 5 с. Проверьте, запущен ли клиент с --explain-log.'
      : 'The snapshot is refreshed every 5s while running. Check that the client is active with --explain-log.';
  String get snapshotAtLabel => isRussian ? 'Время снимка' : 'Snapshot at';
  String get snapshotAgeLabel => isRussian ? 'Возраст снимка' : 'Snapshot age';

  String get bundleSectionTitle =>
      isRussian ? 'Бандл и срок действия' : 'Bundle & expiry';
  String get bundleSoftExpiryLabel =>
      isRussian ? 'Мягкое истечение' : 'Soft expiry';
  String get bundleOverdueLabel => isRussian ? 'Просрочен на' : 'Overdue by';
  String get bundleExpiresInLabel => isRussian ? 'Истекает через' : 'Expires in';
  String get statusAgeLabel =>
      isRussian ? 'Возраст статуса' : 'Status report age';
  String get bundleNoMetadata => isRussian
      ? 'Клиент не передал метаданные бандла.'
      : 'No bundle metadata reported by status.';
  String get bundleSoftExpiryWarning => isRussian
      ? 'Срок действия активного бандла истёк (soft expiry); выполните «meshvpn bundle update» при появлении сети.'
      : 'Active bundle is past soft expiry; run \'meshvpn bundle update\' when online.';
  String get bundleExpiringSoonWarning => isRussian
      ? 'Срок действия бандла скоро истечёт; обновите его при возможности.'
      : 'Active bundle is approaching soft expiry; update it when online.';

  String get selectionSectionTitle =>
      isRussian ? 'Входы / выходы и выбор' : 'Entries / exits & selection';
  String get entryLabel => isRussian ? 'Вход' : 'Entry';
  String get exitLabel => isRussian ? 'Выход' : 'Exit';
  String get whyChosenLabel => isRussian ? 'Почему выбран' : 'Why chosen';
  String get switchedFromLabel => isRussian ? 'Вместо' : 'Switched from';
  String get noSelectionReported => isRussian
      ? 'Активный вход или выход пока не выбран.'
      : 'No active entry or exit is currently reported.';
  String get noSwitchesRecorded => isRussian
      ? 'Переключений ещё не зафиксировано.'
      : 'No primary switches recorded yet.';

  String get pathsSectionTitle =>
      isRussian ? 'Кандидаты маршрутов' : 'Candidate paths';
  String get verifiedLabel => isRussian ? 'Проверен' : 'Verified';
  String get unverifiedLabel => isRussian ? 'Не проверен' : 'Unverified';
  String get probeInFlightLabel => isRussian ? 'Идёт проба' : 'Probing';
  String get connsLabel => isRussian ? 'Соединения' : 'Conns';
  String get rttLabel => 'RTT';
  String get baselineLabel => isRussian ? 'Базовый RTT' : 'Baseline';
  String get outerRttLabel => isRussian ? 'Внешний RTT' : 'Outer RTT';
  String get costLabel => isRussian ? 'Стоимость' : 'Cost';
  String get dialTimeLabel => isRussian ? 'Время набора' : 'Dial time';
  String get flapsLabel => isRussian ? 'Сбои' : 'Flaps';
  String correlationWarning(int count, String otherPath) => isRussian
      ? 'Общие домены отказа ($count) с $otherPath'
      : 'Shares $count failure domain(s) with $otherPath';

  String get switchesSectionTitle =>
      isRussian ? 'История переключений' : 'Primary switches';
  String get historySectionTitle =>
      isRussian ? 'Переходы состояний' : 'State transitions';
  String get statsSectionTitle =>
      isRussian ? 'Счётчики проб' : 'Probe stats';
  String get probesLabel => isRussian ? 'Пробы' : 'Probes';
  String get deepProbesLabel => isRussian ? 'Глубокие пробы' : 'Deep probes';
  String get newHandshakesLabel =>
      isRussian ? 'Новые рукопожатия' : 'New handshakes';
  String get deepBytesLabel =>
      isRussian ? 'Байт в глубоких пробах' : 'Deep probe bytes';

  String pathReadinessLabel(String canonical) {
    return switch (canonical) {
      'healthy' => isRussian ? 'здоров' : 'healthy',
      'suspect' => isRussian ? 'под подозрением' : 'suspect',
      'failed' => isRussian ? 'отказ' : 'failed',
      'recovering' => isRussian ? 'восстановление' : 'recovering',
      _ => isRussian ? 'неизвестно' : 'unknown',
    };
  }

  String explainReasonLabel(String code) {
    if (code.isEmpty) {
      return unsetValue;
    }
    return switch (code) {
      'primary' => isRussian ? 'Лучший здоровый маршрут' : 'Best healthy path',
      'backup' => isRussian
          ? 'Резерв: основной маршрут нестабилен'
          : 'Backup: primary path degraded',
      'exit-pinned' => isRussian
          ? 'Закреплённый выход для назначения'
          : 'Exit pinned for destination',
      'upgrade' => isRussian
          ? 'Найден более выгодный маршрут'
          : 'Better path held gain',
      'dial-failed' =>
        isRussian ? 'Ошибка подключения' : 'Dial failed',
      'stall' => isRussian ? 'Зависание соединения' : 'Connection stalled',
      'latency' => isRussian ? 'Рост задержки' : 'Latency regression',
      'probe-failed' => isRussian ? 'Проба не прошла' : 'Probe failed',
      'recovered' => isRussian ? 'Стабилен после восстановления' : 'Recovered',
      'no-path' => isRussian ? 'Нет подходящего маршрута' : 'No viable path',
      'paths-changed' =>
        isRussian ? 'Набор маршрутов изменён' : 'Candidate set changed',
      'closed' => isRussian ? 'Соединение закрыто' : 'Connection closed',
      'all-failed' => isRussian
          ? 'Все маршруты в отказе; пробуем лучший из них'
          : 'All paths failed; trying least bad',
      'dial-slow' =>
        isRussian ? 'Выиграл резервный набор' : 'Hedged backup won dial',
      'pin-expired' =>
        isRussian ? 'Срок закрепления выхода истёк' : 'Exit pin expired',
      'exit-down' =>
        isRussian ? 'Закреплённый выход недоступен' : 'Pinned exit down',
      'keepalive' => isRussian ? 'Плановая проверка' : 'Keepalive check',
      'warm-check' =>
        isRussian ? 'Проверка тёплого резерва' : 'Warm standby check',
      'verify' => isRussian ? 'Первичная проверка' : 'Initial verification',
      'rx-gap' => isRussian ? 'Пауза входящего трафика' : 'Receive silence gap',
      'probe-lost' => isRussian ? 'Ответ на пробу потерян' : 'Probe timed out',
      'recovering' =>
        isRussian ? 'Проба после отказа успешна' : 'Probe recovered path',
      'stable-check' =>
        isRussian ? 'Проверка стабильности' : 'Stability check',
      'correlated' =>
        isRussian ? 'Общий домен отказа' : 'Shared failure domain',
      _ => code,
    };
  }

  String formatMillis(Duration? duration) {
    if (duration == null) {
      return unsetValue;
    }
    final ms = duration.inMicroseconds / 1000.0;
    if (ms >= 1000) {
      return '${(ms / 1000.0).toStringAsFixed(2)} ${isRussian ? 'с' : 's'}';
    }
    if (ms >= 10) {
      return '${ms.round()} ${isRussian ? 'мс' : 'ms'}';
    }
    return '${ms.toStringAsFixed(1)} ${isRussian ? 'мс' : 'ms'}';
  }

  String formatBytes(int bytes) {
    if (bytes < 1024) {
      return '$bytes ${isRussian ? 'Б' : 'B'}';
    }
    final kib = bytes / 1024.0;
    if (kib < 1024) {
      return '${kib.toStringAsFixed(1)} ${isRussian ? 'КиБ' : 'KiB'}';
    }
    final mib = kib / 1024.0;
    return '${mib.toStringAsFixed(1)} ${isRussian ? 'МиБ' : 'MiB'}';
  }

  // Settings screen strings.
  String get settingsTitle => isRussian ? 'Настройки' : 'Settings';
  String get settingsSubtitle => isRussian
      ? 'Параметры работы (только в памяти)'
      : 'Runtime preferences (in memory)';
  String get inMemoryBadge => isRussian ? 'В памяти' : 'In memory';
  String get inMemoryNotice => isRussian
      ? 'Настройки хранятся только в памяти и сбрасываются при перезапуске приложения.'
      : 'Settings are held in memory only and reset when the app restarts.';
  String get dataSourceLabel => isRussian ? 'Источник данных' : 'Data source';
  String get dataSourceHint => isRussian
      ? 'Переключение между CLI-клиентом (только чтение) и тестовым клиентом в памяти.'
      : 'Switch between the read-only CLI client and the in-memory fake client.';
  String get dataSourceCli =>
      isRussian ? 'Реальный CLI' : 'Real CLI';
  String get dataSourceFake =>
      isRussian ? 'Тестовый (fake)' : 'Fake';
  String get dataSourceExternalNotice => isRussian
      ? 'Передан внешний клиент; переключение источника недоступно.'
      : 'An external client was provided; switching source is disabled.';
  String get binaryPathLabel =>
      isRussian ? 'Путь к meshvpn' : 'meshvpn binary path';
  String get binaryPathHint => isRussian
      ? 'Имя исполняемого файла или полный путь для status/explain --json.'
      : 'Executable name or full path passed to status/explain --json.';
  String get binaryPathApply => isRussian ? 'Применить' : 'Apply';
  String get binaryPathReset => isRussian ? 'Сбросить' : 'Reset';
  String get languageLabel => isRussian ? 'Язык интерфейса' : 'Language';
  String get languageHint => isRussian
      ? 'Переопределите язык системы или следуйте ему автоматически.'
      : 'Override the system language or follow it automatically.';
  String get languageSystem => isRussian ? 'Системный' : 'System';
  String get languageEnglish => 'English';
  String get languageRussian => 'Русский';

  // Import bundle / enroll screen strings.
  String get importTitle => isRussian ? 'Импорт бандла' : 'Import bundle';
  String get importSubtitle => isRussian
      ? 'Регистрация устройства через meshvpn enroll'
      : 'Enroll device using meshvpn enroll';
  String get importCliBadge => isRussian ? 'CLI' : 'CLI';
  String get importWorkingBadge => isRussian ? 'Выполняется' : 'Working';
  String get importEnrolledBadge => isRussian ? 'Готово' : 'Enrolled';
  String get importErrorBadge => isRussian ? 'Ошибка' : 'Error';
  String get importSecurityNotice => isRussian
      ? 'Приглашения URI/JSON передаются через stdin (не в argv). Секреты не записываются в журналы и тексты ошибок.'
      : 'Inline invites are sent via stdin (never in process argv). Secrets are never logged or shown in errors.';
  String get importKeyCardTitle =>
      isRussian ? 'Ключ устройства' : 'Device key';
  String get importKeyCardHint => isRussian
      ? 'Выполняет meshvpn keygen --json. Показывает только публичный ключ; приватный ключ остаётся в каталоге состояния.'
      : 'Runs meshvpn keygen --json. Displays only the public key; the private key stays in the state directory.';
  String get importKeygenAction =>
      isRussian ? 'Создать ключ устройства' : 'Generate device key';
  String get importKeygenBusy =>
      isRussian ? 'Создание ключа...' : 'Generating key...';
  String get importPublicKeyLabel =>
      isRussian ? 'Публичный ключ' : 'Public key';
  String get importModeLabel =>
      isRussian ? 'Источник приглашения' : 'Invite source';
  String get importModeFile =>
      isRussian ? 'Файл приглашения' : 'Invite file';
  String get importModeInline =>
      isRussian ? 'URI / JSON приглашения' : 'Invite URI / JSON';
  String get importPathLabel =>
      isRussian ? 'Путь к файлу приглашения' : 'Invite file path';
  String get importPathPlaceholder => '/path/to/invite.json';
  String get importPathHint => isRussian
      ? 'Передаётся как meshvpn enroll --json FILE. Если вставить URI или JSON, они автоматически уйдут через stdin.'
      : 'Passed to meshvpn enroll --json FILE. Pasted URI/JSON input is sent over stdin automatically.';
  String get importInlineLabel =>
      isRussian ? 'Приглашение (URI или JSON)' : 'Invite (URI or JSON)';
  String get importInlinePlaceholder => 'meshvpn-invite:...';
  String get importInlineHint => isRussian
      ? 'Передаётся через stdin (meshvpn enroll --stdin --json) и очищается после успешной регистрации.'
      : 'Sent over stdin (meshvpn enroll --stdin --json) and cleared after a successful enroll.';
  String get importRevealShow => isRussian ? 'Показать' : 'Show';
  String get importRevealHide => isRussian ? 'Скрыть' : 'Hide';
  String get importForceLabel => isRussian
      ? 'Заменить текущую регистрацию (--force)'
      : 'Replace existing enrollment (--force)';
  String get importAction =>
      isRussian ? 'Зарегистрировать устройство' : 'Enroll device';
  String get importActionBusy =>
      isRussian ? 'Регистрация...' : 'Enrolling...';
  String get importSuccessTitle =>
      isRussian ? 'Устройство зарегистрировано' : 'Device enrolled';
  String get importErrorTitle =>
      isRussian ? 'Ошибка регистрации' : 'Enrollment failed';
  String get importFieldStatus => isRussian ? 'Статус' : 'Status';
  String get importFieldNetworkId => isRussian ? 'ID сети' : 'Network ID';
  String get importFieldDeviceId => isRussian ? 'ID устройства' : 'Device ID';
  String get importFieldAuthority => isRussian ? 'Authority' : 'Authority';
  String get importFieldBundleHash =>
      isRussian ? 'Хеш бандла' : 'Bundle hash';
  String get importFieldChainHead =>
      isRussian ? 'Голова цепочки' : 'Chain head';

  String visualTitle(VisualStatusKind kind) {
    return switch (kind) {
      VisualStatusKind.connected => isRussian ? 'Подключено' : 'Connected',
      VisualStatusKind.connecting => isRussian ? 'Подключение' : 'Connecting',
      VisualStatusKind.starting => isRussian ? 'Запуск' : 'Starting',
      VisualStatusKind.degraded => isRussian ? 'Нестабильно' : 'Degraded',
      VisualStatusKind.noPath => isRussian ? 'Нет маршрута' : 'No path',
      VisualStatusKind.stopping => isRussian ? 'Остановка' : 'Stopping',
      VisualStatusKind.stopped => isRussian ? 'Остановлено' : 'Stopped',
      VisualStatusKind.error => isRussian ? 'Ошибка' : 'Error',
      VisualStatusKind.stale =>
        isRussian ? 'Устаревший статус' : 'Stale status',
      VisualStatusKind.missing =>
        isRussian ? 'Статус недоступен' : 'Status unavailable',
    };
  }

  String visualSubtitle(
    VisualStatusKind kind, {
    required String rawState,
    Duration? age,
  }) {
    switch (kind) {
      case VisualStatusKind.connected:
        return isRussian
            ? 'Туннель активен и проверен.'
            : 'Tunnel is active and verified.';
      case VisualStatusKind.connecting:
        return isRussian
            ? 'Устанавливается и проверяется маршрут.'
            : 'Establishing and verifying a path.';
      case VisualStatusKind.starting:
        return isRussian
            ? 'Клиент MeshVPN запускается.'
            : 'MeshVPN client is starting up.';
      case VisualStatusKind.degraded:
        return isRussian
            ? 'Соединение активно, но маршрут нестабилен.'
            : 'Connected, but the active path is degraded.';
      case VisualStatusKind.noPath:
        return isRussian
            ? 'Нет доступных рабочих маршрутов.'
            : 'No healthy paths are currently available.';
      case VisualStatusKind.stopping:
        return isRussian
            ? 'Корректное завершение работы клиента.'
            : 'Shutting down the client cleanly.';
      case VisualStatusKind.stopped:
        return isRussian
            ? 'Клиент сейчас не запущен.'
            : 'Client is not currently running.';
      case VisualStatusKind.error:
        return isRussian
            ? 'Обнаружена ошибка клиента или опроса статуса.'
            : 'A client or status polling error occurred.';
      case VisualStatusKind.stale:
        final ageText = age != null ? formatDuration(age) : null;
        if (isRussian) {
          return ageText != null
              ? 'Нет обновлений $ageText (последнее: $rawState).'
              : 'Данные статуса устарели (последнее: $rawState).';
        }
        return ageText != null
            ? 'No updates for $ageText (reported: $rawState).'
            : 'Status report has stopped updating (reported: $rawState).';
      case VisualStatusKind.missing:
        return isRussian
            ? 'Файл статуса не найден — запустите клиент MeshVPN.'
            : 'No status report found yet — start the MeshVPN client.';
    }
  }

  String formatDuration(Duration duration) {
    final totalSeconds = duration.inSeconds;
    if (totalSeconds <= 0) {
      return isRussian ? '0 с' : '0s';
    }
    final days = totalSeconds ~/ 86400;
    final hours = (totalSeconds % 86400) ~/ 3600;
    final minutes = (totalSeconds % 3600) ~/ 60;
    final secs = totalSeconds % 60;

    if (isRussian) {
      if (days > 0) {
        return '$days д $hours ч';
      }
      if (hours > 0) {
        return '$hours ч $minutes мин $secs с';
      }
      if (minutes > 0) {
        return '$minutes мин $secs с';
      }
      return '$secs с';
    }

    if (days > 0) {
      return '${days}d ${hours}h';
    }
    if (hours > 0) {
      return '${hours}h ${minutes}m ${secs}s';
    }
    if (minutes > 0) {
      return '${minutes}m ${secs}s';
    }
    return '${secs}s';
  }
}

class _AppStringsDelegate extends LocalizationsDelegate<AppStrings> {
  const _AppStringsDelegate();

  @override
  bool isSupported(Locale locale) => true;

  @override
  Future<AppStrings> load(Locale locale) {
    return SynchronousFuture<AppStrings>(AppStrings.forLocale(locale));
  }

  @override
  bool shouldReload(covariant LocalizationsDelegate<AppStrings> old) => false;
}
