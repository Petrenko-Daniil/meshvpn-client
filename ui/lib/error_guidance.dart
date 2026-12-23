import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/ui_theme.dart';

/// Recognised failure categories shown with a next step. Classification is
/// done on the text reported by the local agent API or CLI client
/// (`last_error`, `warning`, or control refusal errors).
enum ErrorKind {
  none,
  apiPermissionDenied,
  agentNotRunning,
  connectRefused,
  cliMissing,
  permissionDenied,
  notEnrolled,
  staleBundle,
  staleStatus,
  missingStatus,
  unknown,
}

/// Maps a raw error or warning string to an [ErrorKind]. Matching is
/// case-insensitive; empty text maps to [ErrorKind.none].
ErrorKind classifyErrorText(String text) {
  final lower = text.trim().toLowerCase();
  if (lower.isEmpty) {
    return ErrorKind.none;
  }
  if (lower.contains('meshvpn group') ||
      lower.contains('localapi: permission denied') ||
      lower.contains('localapi: unauthorized') ||
      lower.contains('agent.sock: permission denied') ||
      lower.contains('not authorized to access the local agent')) {
    return ErrorKind.apiPermissionDenied;
  }
  if (lower.contains('agent is not running') ||
      lower.contains('agent not running') ||
      lower.contains('localapi: not running')) {
    return ErrorKind.agentNotRunning;
  }
  if (lower.contains('not enrolled')) {
    return ErrorKind.notEnrolled;
  }
  if (lower.contains('connect refused') ||
      lower.contains('disconnect refused') ||
      lower.contains('connection request refused')) {
    return ErrorKind.connectRefused;
  }
  if (lower.contains('binary not found') ||
      lower.contains('no such file or directory')) {
    return ErrorKind.cliMissing;
  }
  if (lower.contains('permission denied') ||
      lower.contains('access is denied')) {
    return ErrorKind.permissionDenied;
  }
  if (lower.contains('soft expiry') || lower.contains('bundle expired')) {
    return ErrorKind.staleBundle;
  }
  return ErrorKind.unknown;
}

/// Localized titles and next steps for every [ErrorKind]. English is the
/// fallback; Russian is used when [AppStrings.isRussian] is set.
extension ErrorGuidanceStrings on AppStrings {
  String get troubleshootingTitle =>
      isRussian ? 'Если что-то пошло не так' : 'If something goes wrong';

  String get troubleshootingHint => isRussian
      ? 'Эти ошибки могут появиться на экране статуса. Рядом с каждой — что '
          'делать.'
      : 'These errors can appear on the status screen. Each one lists the '
          'next step.';

  String get binaryPathEmptyHint => isRussian
      ? 'Укажите имя бинарника (meshvpn) или полный путь к нему.'
      : 'Enter the binary name (meshvpn) or its full path.';

  String errorTitle(ErrorKind kind) {
    return switch (kind) {
      ErrorKind.none => '',
      ErrorKind.apiPermissionDenied => isRussian
          ? 'Нет доступа к локальному API агента'
          : 'Local agent access denied',
      ErrorKind.agentNotRunning => isRussian
          ? 'Агент MeshVPN не запущен'
          : 'MeshVPN agent is not running',
      ErrorKind.connectRefused =>
        isRussian ? 'Агент отклонил запрос' : 'Agent refused the request',
      ErrorKind.cliMissing =>
        isRussian ? 'CLI meshvpn не найден' : 'meshvpn CLI not found',
      ErrorKind.permissionDenied =>
        isRussian ? 'Доступ запрещён' : 'Permission denied',
      ErrorKind.notEnrolled =>
        isRussian ? 'Клиент не зарегистрирован' : 'Client is not enrolled',
      ErrorKind.staleBundle => isRussian
          ? 'Бандл просрочен (мягкий срок)'
          : 'Bundle is past its soft expiry',
      ErrorKind.staleStatus =>
        isRussian ? 'Отчёт о статусе устарел' : 'Status report is stale',
      ErrorKind.missingStatus =>
        isRussian ? 'Отчёта о статусе пока нет' : 'No status report yet',
      ErrorKind.unknown => isRussian ? 'Неожиданная ошибка' : 'Unexpected error',
    };
  }

  String errorNextStep(ErrorKind kind) {
    return switch (kind) {
      ErrorKind.none => '',
      ErrorKind.apiPermissionDenied => isRussian
          ? 'У вашей учётной записи нет доступа к API агента MeshVPN. В Linux '
              'добавьте пользователя в группу meshvpn '
              '(`sudo usermod -aG meshvpn <user>`) и перезайдите в систему. '
              'В Windows запустите приложение от пользователя, выполнившего '
              '`meshvpn service install`, или от имени администратора.'
          : 'Your account is not allowed to use the MeshVPN agent API. On '
              'Linux, add your user to the meshvpn group '
              '(`sudo usermod -aG meshvpn <user>`) and sign out and back in. '
              'On Windows, run as the user who ran `meshvpn service install` '
              'or as Administrator.',
      ErrorKind.agentNotRunning => isRussian
          ? 'Сначала запустите службу MeshVPN (`sudo systemctl start meshvpn` '
              'в Linux или службу MeshVPN в Windows). Приложение подключится '
              'автоматически.'
          : 'Start the MeshVPN service first (`sudo systemctl start meshvpn` '
              'on Linux, or start the MeshVPN service on Windows). The app '
              'reconnects automatically.',
      ErrorKind.connectRefused => isRussian
          ? 'Агент отклонил запрос на подключение или отключение. Подождите, '
              'если выполняется переход или импорт, проверьте регистрацию в '
              'разделе «Импорт бандла» или посмотрите сообщение выше.'
          : 'The agent refused the connect or disconnect request. Wait if '
              'another transition or import is in progress, check enrollment '
              'in Import bundle, or review the message above.',
      ErrorKind.cliMissing => isRussian
          ? 'Установите бинарник meshvpn или укажите его полный путь в '
              'настройках и нажмите «Применить».'
          : 'Install the meshvpn binary, or set its full path in Settings '
              'and press Apply.',
      ErrorKind.permissionDenied => isRussian
          ? 'Сделайте бинарник meshvpn исполняемым для вашего пользователя и '
              'проверьте доступ к каталогу состояния клиента, затем повторите.'
          : 'Make the meshvpn binary executable for your user and check that '
              'your account can read the client state directory, then retry.',
      ErrorKind.notEnrolled => isRussian
          ? 'Откройте «Импорт бандла», создайте ключ устройства и '
              'зарегистрируйтесь с бандлом от оператора.'
          : 'Open Import bundle, generate the device key and enroll with the '
              'bundle from your operator.',
      ErrorKind.staleBundle => isRussian
          ? 'Выполните `meshvpn bundle update` при наличии сети, чтобы '
              'обновить бандл.'
          : 'Run `meshvpn bundle update` while online to refresh the bundle.',
      ErrorKind.staleStatus => isRussian
          ? 'Клиент перестал обновлять статус. Проверьте `meshvpn status` и '
              'при необходимости перезапустите клиент.'
          : 'The client stopped updating its status. Check `meshvpn status` '
              'and restart the client if needed.',
      ErrorKind.missingStatus => isRussian
          ? 'Зарегистрируйте клиент в «Импорт бандла» и запустите meshvpn. '
              'Отчёт появится после первого запуска.'
          : 'Enroll the client in Import bundle, then start meshvpn. The report '
              'appears after the first run.',
      ErrorKind.unknown => isRussian
          ? 'Скопируйте сообщение выше и запустите `meshvpn doctor` для '
              'подробностей.'
          : 'Copy the message above and run `meshvpn doctor` for details.',
    };
  }
}

/// Card with a title and a next step for one [ErrorKind]. Rendered in a
/// wrapping layout so long Russian text stays readable in narrow windows.
class ErrorGuidanceCard extends StatelessWidget {
  const ErrorGuidanceCard({
    super.key,
    required this.kind,
    this.detail,
  });

  final ErrorKind kind;

  /// Optional raw message shown under the title (for example the CLI error).
  final String? detail;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final showDetail = detail != null && detail!.isNotEmpty;
    return UiCard(
      padding: const EdgeInsets.all(14),
      children: [
        Semantics(
          container: true,
          child: Text(
            s.errorTitle(kind),
            key: const Key('guidance_title'),
            style: const TextStyle(
              fontSize: 13,
              fontWeight: FontWeight.w600,
              color: UiPalette.text,
            ),
          ),
        ),
        if (showDetail) ...[
          const SizedBox(height: 4),
          Text(
            detail!,
            key: const Key('guidance_detail'),
            style: const TextStyle(
              fontSize: 12,
              height: 1.35,
              fontFamily: 'monospace',
              color: UiPalette.secondaryText,
            ),
          ),
        ],
        const SizedBox(height: 6),
        Text(
          s.errorNextStep(kind),
          key: const Key('guidance_next_step'),
          style: const TextStyle(
            fontSize: 12,
            height: 1.35,
            color: UiPalette.muted,
          ),
        ),
      ],
    );
  }
}
