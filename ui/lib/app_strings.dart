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
  String get navImportBundle => isRussian ? 'Импорт бандла' : 'Import bundle';
  String get navSettings => isRussian ? 'Настройки' : 'Settings';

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
      ? 'Имя исполняемого файла или полный путь для status --json.'
      : 'Executable name or full path passed to status --json.';
  String get binaryPathApply => isRussian ? 'Применить' : 'Apply';
  String get binaryPathReset => isRussian ? 'Сбросить' : 'Reset';
  String get languageLabel => isRussian ? 'Язык интерфейса' : 'Language';
  String get languageHint => isRussian
      ? 'Переопределите язык системы или следуйте ему автоматически.'
      : 'Override the system language or follow it automatically.';
  String get languageSystem => isRussian ? 'Системный' : 'System';
  String get languageEnglish => 'English';
  String get languageRussian => 'Русский';

  // Import bundle placeholder screen strings.
  String get importTitle => isRussian ? 'Импорт бандла' : 'Import bundle';
  String get importSubtitle => isRussian
      ? 'Только интерфейс — интеграция с CLI пока не подключена'
      : 'UI only — CLI integration is not wired yet';
  String get importNotWiredBadge => isRussian ? 'Только UI' : 'UI only';
  String get importCardTitle => isRussian
      ? 'Импорт бандла пока не подключён'
      : 'Bundle import is not wired yet';
  String get importCardBody => isRussian
      ? 'Этот экран — заготовка интерфейса. Выбор файла, проверка и установка бандла через CLI meshvpn ещё не реализованы.'
      : 'This screen is a UI placeholder. File selection, validation, and installation through the meshvpn CLI are not wired yet.';
  String get importPathLabel =>
      isRussian ? 'Файл бандла' : 'Bundle file path';
  String get importPathPlaceholder => '/path/to/bundle.mvb';
  String get importAction => isRussian ? 'Импортировать бандл' : 'Import bundle';
  String get importDisabledReason => isRussian
      ? 'Действие недоступно: импорт бандла из графического клиента пока не подключён.'
      : 'Disabled: bundle import is not wired yet in the desktop UI.';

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
