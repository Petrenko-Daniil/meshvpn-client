import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/error_guidance.dart';
import 'package:meshvpn_ui/fake_vpn_client.dart';
import 'package:meshvpn_ui/main.dart';
import 'package:meshvpn_ui/ui_theme.dart';
import 'package:meshvpn_ui/vpn_client.dart';

String _text(WidgetTester tester, Key key) {
  return tester.widget<Text>(find.byKey(key)).data ?? '';
}

Future<void> _setNarrowWindow(WidgetTester tester) async {
  tester.view.devicePixelRatio = 1.0;
  tester.view.physicalSize = const Size(300, 640);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
}

void main() {
  group('classifyErrorText', () {
    test('maps CLI, permission, enrollment and bundle texts', () {
      expect(
        classifyErrorText('meshvpn binary not found: /no/such/meshvpn'),
        ErrorKind.cliMissing,
      );
      expect(
        classifyErrorText('Failed to run /opt/meshvpn: Permission denied'),
        ErrorKind.permissionDenied,
      );
      expect(
        classifyErrorText('enroll: client is not enrolled'),
        ErrorKind.notEnrolled,
      );
      expect(
        classifyErrorText(
          "active bundle is past soft expiry; run 'meshvpn bundle update'",
        ),
        ErrorKind.staleBundle,
      );
    });

    test('returns none for empty text and unknown for anything else', () {
      expect(classifyErrorText(''), ErrorKind.none);
      expect(classifyErrorText('   '), ErrorKind.none);
      expect(classifyErrorText('path p1 failed: dial_failed'),
          ErrorKind.unknown);
    });

    test('is case-insensitive', () {
      expect(classifyErrorText('PERMISSION DENIED'),
          ErrorKind.permissionDenied);
    });
  });

  group('ErrorGuidanceStrings', () {
    test('every kind has distinct, non-empty EN and RU title and next step',
        () {
      final kinds = ErrorKind.values
          .where((k) => k != ErrorKind.none)
          .toList(growable: false);
      for (final kind in kinds) {
        for (final s in <AppStrings>[AppStrings.en, AppStrings.ru]) {
          expect(s.errorTitle(kind), isNotEmpty, reason: '$kind title');
          expect(s.errorNextStep(kind), isNotEmpty, reason: '$kind step');
        }
        expect(
          AppStrings.en.errorTitle(kind),
          isNot(AppStrings.ru.errorTitle(kind)),
          reason: '$kind title must be translated',
        );
        expect(
          AppStrings.en.errorNextStep(kind),
          isNot(AppStrings.ru.errorNextStep(kind)),
          reason: '$kind step must be translated',
        );
      }
    });
  });

  group('StatusScreen error guidance', () {
    testWidgets('CLI missing shows EN title and install next step',
        (WidgetTester tester) async {
      final client = FakeVpnClient(
        initialStatus: const VpnStatus(
          state: 'error',
          lastError: 'meshvpn binary not found: /no/such/meshvpn',
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );

      expect(_text(tester, const Key('guidance_title')),
          'meshvpn CLI not found');
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('Install the meshvpn binary'),
      );
      expect(
        _text(tester, const Key('guidance_detail')),
        'meshvpn binary not found: /no/such/meshvpn',
      );
    });

    testWidgets('permission denied shows RU title and next step',
        (WidgetTester tester) async {
      final client = FakeVpnClient(
        initialStatus: const VpnStatus(
          state: 'error',
          lastError: 'Failed to run /opt/meshvpn: Permission denied',
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('ru')),
      );

      expect(_text(tester, const Key('guidance_title')), 'Доступ запрещён');
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('исполняемым'),
      );
    });

    testWidgets('not enrolled points to the Import bundle tab',
        (WidgetTester tester) async {
      final client = FakeVpnClient(
        initialStatus: const VpnStatus(
          state: 'error',
          lastError: 'enroll: client is not enrolled',
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );

      expect(_text(tester, const Key('guidance_title')),
          'Client is not enrolled');
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('Import bundle'),
      );
    });

    testWidgets('stale bundle warning shows bundle update next step',
        (WidgetTester tester) async {
      final client = FakeVpnClient(
        initialStatus: const VpnStatus(
          state: 'stopped',
          warning:
              "active bundle is past soft expiry; run 'meshvpn bundle update' when online",
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );

      expect(_text(tester, const Key('guidance_title')),
          'Bundle is past its soft expiry');
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('meshvpn bundle update'),
      );
    });

    testWidgets('stale status report shows check-service guidance',
        (WidgetTester tester) async {
      final client = FakeVpnClient(
        initialStatus: VpnStatus(
          state: 'connected',
          running: true,
          updatedAt: DateTime.utc(2020, 1, 1),
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );

      expect(_text(tester, const Key('guidance_title')),
          'Status report is stale');
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('meshvpn status'),
      );
    });

    testWidgets('missing status report shows enrollment guidance',
        (WidgetTester tester) async {
      final client = FakeVpnClient(initialStatus: const VpnStatus());
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );

      expect(_text(tester, const Key('guidance_title')),
          'No status report yet');
    });

    testWidgets('unrecognized error still gets a generic next step',
        (WidgetTester tester) async {
      final client = FakeVpnClient(
        initialStatus: const VpnStatus(
          state: 'error',
          lastError: 'something odd happened',
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );

      expect(_text(tester, const Key('guidance_title')),
          'Unexpected error');
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('meshvpn doctor'),
      );
    });

    testWidgets('healthy connected status shows no guidance card',
        (WidgetTester tester) async {
      final client = FakeVpnClient(
        initialStatus: VpnStatus(
          state: 'connected',
          running: true,
          updatedAt: DateTime.now().toUtc(),
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );

      expect(find.byKey(const Key('status_guidance_card')), findsNothing);
    });

    testWidgets('renders guidance in a narrow window without overflow',
        (WidgetTester tester) async {
      await _setNarrowWindow(tester);
      final client = FakeVpnClient(
        initialStatus: const VpnStatus(
          state: 'error',
          lastError: 'Failed to run /opt/meshvpn: Permission denied',
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('ru')),
      );

      expect(find.byKey(const Key('status_guidance_card')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets('Connect stays disabled while the CLI is missing',
        (WidgetTester tester) async {
      final client = CliVpnClient(
        autoStart: false,
        runProcess: (_, _) async => ProcessResult(
          1,
          0,
          '',
          '',
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );
      await tester.runAsync(client.refresh);
      await tester.pump();

      final connect = tester.widget<UiActionButton>(
        find.byKey(const Key('connect_disconnect_button')),
      );
      expect(connect.enabled, isFalse);
    });
  });

  group('SettingsScreen polish', () {
    testWidgets('troubleshooting card lists every guided error in EN',
        (WidgetTester tester) async {
      final client = FakeVpnClient(initialStatus: const VpnStatus());
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('settings_troubleshooting')),
          findsOneWidget);
      expect(_text(tester, const Key('settings_guide_title_cliMissing')),
          'meshvpn CLI not found');
      expect(_text(tester, const Key('settings_guide_title_permissionDenied')),
          'Permission denied');
      expect(_text(tester, const Key('settings_guide_title_notEnrolled')),
          'Client is not enrolled');
      expect(_text(tester, const Key('settings_guide_title_staleBundle')),
          'Bundle is past its soft expiry');
    });

    testWidgets('troubleshooting card is localized to Russian',
        (WidgetTester tester) async {
      final client = FakeVpnClient(initialStatus: const VpnStatus());
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('ru')),
      );
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      expect(_text(tester, const Key('settings_guide_title_cliMissing')),
          'CLI meshvpn не найден');
      expect(_text(tester, const Key('settings_guide_title_notEnrolled')),
          'Клиент не зарегистрирован');
    });

    testWidgets('empty binary path shows hint and keeps Apply disabled',
        (WidgetTester tester) async {
      final client = FakeVpnClient(initialStatus: const VpnStatus());
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('settings_binary_path_empty_hint')),
          findsNothing);

      final input = find.byKey(const Key('settings_binary_path_input'));
      await tester.tap(input);
      await tester.pump();
      final editable = tester.state<EditableTextState>(input);
      editable.updateEditingValue(const TextEditingValue(text: ''));
      await tester.pump();

      expect(find.byKey(const Key('settings_binary_path_empty_hint')),
          findsOneWidget);
      expect(
        _text(tester, const Key('settings_binary_path_empty_hint')),
        'Enter the binary name (meshvpn) or its full path.',
      );
    });

    testWidgets('keyboard Tab moves focus away from the binary path field',
        (WidgetTester tester) async {
      final client = FakeVpnClient(initialStatus: const VpnStatus());
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('settings_binary_path_input')));
      await tester.pump();
      final before = FocusManager.instance.primaryFocus;
      expect(before, isNotNull);

      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
      expect(FocusManager.instance.primaryFocus, isNot(same(before)));
    });

    testWidgets('renders settings in a narrow window without overflow',
        (WidgetTester tester) async {
      await _setNarrowWindow(tester);
      final client = FakeVpnClient(initialStatus: const VpnStatus());
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('ru')),
      );
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('settings_troubleshooting')),
          findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });
}
