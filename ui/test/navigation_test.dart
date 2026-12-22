import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/fake_vpn_client.dart';
import 'package:meshvpn_ui/main.dart';
import 'package:meshvpn_ui/vpn_client.dart';

CliVpnClient _makeStubCliClient(
  String binaryPath, {
  void Function(String path)? onCreated,
  void Function()? onDisposed,
}) {
  onCreated?.call(binaryPath);
  return _TrackingCliVpnClient(
    binaryPath: binaryPath,
    onDisposed: onDisposed,
  );
}

class _TrackingCliVpnClient extends CliVpnClient {
  _TrackingCliVpnClient({
    required super.binaryPath,
    this.onDisposed,
  }) : super(
          autoStart: false,
          runProcess: (_, _) async => ProcessResult(
            1,
            0,
            '{"state":"stopped","running":false,"server":"","transport":"","last_error":""}',
            '',
          ),
        );

  final void Function()? onDisposed;

  @override
  void dispose() {
    onDisposed?.call();
    super.dispose();
  }
}

void main() {
  group('Navigation and Import bundle placeholder', () {
    testWidgets('navigates between Status, Import bundle, and Settings',
        (WidgetTester tester) async {
      final client = FakeVpnClient(
        initialStatus: const VpnStatus(state: 'connected', running: true),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );

      expect(find.byKey(const Key('status_hero_title')), findsOneWidget);
      expect(find.byKey(const Key('import_title')), findsNothing);
      expect(find.byKey(const Key('settings_title')), findsNothing);

      // Go to Import bundle.
      await tester.tap(find.byKey(const Key('nav_import_tab')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('import_title')), findsOneWidget);
      expect(
        tester.widget<Text>(find.byKey(const Key('import_title'))).data,
        'Import bundle',
      );
      expect(find.byKey(const Key('import_ui_only_badge')), findsOneWidget);
      expect(
        tester.widget<Text>(find.byKey(const Key('import_card_title'))).data,
        'Bundle import is not wired yet',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('import_disabled_reason')))
            .data,
        AppStrings.en.importDisabledReason,
      );

      final semantics = tester.getSemantics(
        find.byKey(const Key('import_bundle_button')),
      );
      expect(semantics.flagsCollection.isEnabled.name, 'isFalse');

      // Tapping the disabled button does nothing.
      await tester.tap(find.byKey(const Key('import_bundle_button')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('import_title')), findsOneWidget);

      // Go to Settings.
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('settings_title')), findsOneWidget);
      expect(
        tester
            .widget<Text>(find.byKey(const Key('settings_in_memory_notice')))
            .data,
        AppStrings.en.inMemoryNotice,
      );
      expect(
        find.byKey(const Key('settings_external_client_notice')),
        findsOneWidget,
      );

      // Return to Status and confirm live status is still shown.
      await tester.tap(find.byKey(const Key('nav_status_tab')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('status_hero_title')), findsOneWidget);
      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'connected',
      );
    });

    testWidgets('localizes navigation, Import bundle, and Settings in Russian',
        (WidgetTester tester) async {
      final client = FakeVpnClient();
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('ru')),
      );

      expect(find.text('Статус'), findsOneWidget);
      expect(find.text('Импорт бандла'), findsOneWidget);
      expect(find.text('Настройки'), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_import_tab')));
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('import_title'))).data,
        'Импорт бандла',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('import_disabled_reason')))
            .data,
        AppStrings.ru.importDisabledReason,
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('import_card_title'))).data,
        'Импорт бандла пока не подключён',
      );

      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('settings_title'))).data,
        'Настройки',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('settings_in_memory_notice')))
            .data,
        AppStrings.ru.inMemoryNotice,
      );
    });
  });

  group('SettingsScreen in-memory behavior', () {
    testWidgets('language override updates all screens and persists across tabs',
        (WidgetTester tester) async {
      tester.platformDispatcher.localesTestValue = const <Locale>[
        Locale('en', 'US'),
      ];
      addTearDown(tester.platformDispatcher.clearLocalesTestValue);

      final client = FakeVpnClient();
      addTearDown(client.dispose);

      await tester.pumpWidget(MeshVpnApp(client: client));

      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('settings_title'))).data,
        'Settings',
      );

      // Override to Russian.
      await tester.tap(find.byKey(const Key('lang_ru_button')));
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('settings_title'))).data,
        'Настройки',
      );

      // Navigate to Import bundle and Status to verify override persists.
      await tester.tap(find.byKey(const Key('nav_import_tab')));
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('import_title'))).data,
        'Импорт бандла',
      );

      await tester.tap(find.byKey(const Key('nav_status_tab')));
      await tester.pumpAndSettle();
      expect(find.text('Статус клиента'), findsOneWidget);

      // Override back to English.
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('lang_en_button')));
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('settings_title'))).data,
        'Settings',
      );

      // Follow system locale (en_US).
      await tester.tap(find.byKey(const Key('lang_system_button')));
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('settings_title'))).data,
        'Settings',
      );
    });

    testWidgets('updates binary path and resets to default for CLI source',
        (WidgetTester tester) async {
      final createdPaths = <String>[];
      var disposeCount = 0;

      await tester.pumpWidget(
        MeshVpnApp(
          locale: const Locale('en'),
          cliClientFactory: (path) => _makeStubCliClient(
            path,
            onCreated: createdPaths.add,
            onDisposed: () => disposeCount++,
          ),
        ),
      );

      expect(createdPaths, <String>[CliVpnClient.defaultBinaryPath]);
      expect(disposeCount, 0);

      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      // Apply a new binary path.
      await tester.enterText(
        find.byKey(const Key('settings_binary_path_input')),
        '  /opt/meshvpn/meshvpn  ',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('settings_binary_path_apply')));
      await tester.pumpAndSettle();

      expect(
        createdPaths,
        <String>[CliVpnClient.defaultBinaryPath, '/opt/meshvpn/meshvpn'],
      );
      expect(disposeCount, 1);

      // Navigating away and back retains the edited path in memory.
      await tester.tap(find.byKey(const Key('nav_status_tab')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      final editable = tester.widget<EditableText>(
        find.byKey(const Key('settings_binary_path_input')),
      );
      expect(editable.controller.text, '/opt/meshvpn/meshvpn');

      // Reset restores the default binary path.
      await tester.tap(find.byKey(const Key('settings_binary_path_reset')));
      await tester.pumpAndSettle();

      expect(
        createdPaths,
        <String>[
          CliVpnClient.defaultBinaryPath,
          '/opt/meshvpn/meshvpn',
          CliVpnClient.defaultBinaryPath,
        ],
      );
      expect(disposeCount, 2);
      expect(
        tester
            .widget<EditableText>(
              find.byKey(const Key('settings_binary_path_input')),
            )
            .controller
            .text,
        CliVpnClient.defaultBinaryPath,
      );
    });

    testWidgets('switches between real CLI and fake data sources',
        (WidgetTester tester) async {
      final createdPaths = <String>[];
      var cliDisposed = 0;

      await tester.pumpWidget(
        MeshVpnApp(
          useFake: false,
          locale: const Locale('en'),
          cliClientFactory: (path) => _makeStubCliClient(
            path,
            onCreated: createdPaths.add,
            onDisposed: () => cliDisposed++,
          ),
        ),
      );

      // Starts in read-only CLI mode.
      expect(find.byKey(const Key('control_disabled_reason')), findsOneWidget);
      expect(createdPaths, <String>[CliVpnClient.defaultBinaryPath]);

      // Switch to Fake source.
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('source_fake_button')));
      await tester.pumpAndSettle();

      expect(cliDisposed, 1);

      // Status screen now uses FakeVpnClient with Connect enabled.
      await tester.tap(find.byKey(const Key('nav_status_tab')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('control_disabled_reason')), findsNothing);
      await tester.tap(find.byKey(const Key('connect_disconnect_button')));
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'connected',
      );

      // Switch back to Real CLI source.
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('source_cli_button')));
      await tester.pumpAndSettle();

      expect(createdPaths.length, 2);

      await tester.tap(find.byKey(const Key('nav_status_tab')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('control_disabled_reason')), findsOneWidget);
    });
  });
}
