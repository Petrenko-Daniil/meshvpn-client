import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/fake_vpn_client.dart';
import 'package:meshvpn_ui/main.dart';
import 'package:meshvpn_ui/vpn_client.dart';

void main() {
  group('VpnStatus JSON contract', () {
    test('round-trips full meshvpn status --json payload', () {
      final json = <String, Object?>{
        'state': 'connected',
        'mode': 'tun',
        'pid': 4242,
        'running': true,
        'started_at': '2026-12-22T10:00:00.000Z',
        'updated_at': '2026-12-22T10:02:05.000Z',
        'uptime_seconds': 125,
        'path_id': 'p1',
        'server': 'entry-a',
        'exit': 'exit-b',
        'transport': 'reality-vision',
        'path_state': 'healthy',
        'last_error': 'transient reload error',
        'bundle_seq': 7,
      };

      final parsed = VpnStatus.fromJson(json);
      expect(parsed.state, 'connected');
      expect(parsed.vpnState, VpnState.connected);
      expect(parsed.mode, 'tun');
      expect(parsed.pid, 4242);
      expect(parsed.running, isTrue);
      expect(parsed.uptimeSeconds, 125);
      expect(parsed.pathId, 'p1');
      expect(parsed.server, 'entry-a');
      expect(parsed.exit, 'exit-b');
      expect(parsed.formattedPath, 'entry-a -> exit-b');
      expect(parsed.transport, 'reality-vision');
      expect(parsed.pathState, 'healthy');
      expect(parsed.lastError, 'transient reload error');
      expect(parsed.bundleSeq, 7);
      expect(parsed.toJson(), json);
    });

    test('always emits required keys and omits empty optional fields', () {
      final encoded = const VpnStatus().toJson();
      expect(encoded.keys.toSet(), <String>{
        'state',
        'running',
        'server',
        'transport',
        'uptime_seconds',
        'last_error',
      });
      expect(encoded['state'], 'stopped');
      expect(encoded['running'], isFalse);
      expect(encoded['uptime_seconds'], 0);
    });

    test('defaults empty state to stopped and maps single-hop path', () {
      final parsed = VpnStatus.fromJson(const <String, Object?>{
        'state': '',
        'server': 'entry-a',
      });
      expect(parsed.state, 'stopped');
      expect(parsed.vpnState, VpnState.stopped);
      expect(parsed.formattedPath, 'entry-a');
    });

    test('detects missing and stale status snapshots', () {
      final now = DateTime.utc(2026, 12, 22, 10, 5, 0);

      expect(const VpnStatus().isMissing, isTrue);
      expect(
        const VpnStatus().visualKind(now: now),
        VisualStatusKind.missing,
      );

      final zeroTimeMissing = VpnStatus.fromJson(const <String, Object?>{
        'state': 'stopped',
        'running': false,
        'started_at': '0001-01-01T00:00:00Z',
        'updated_at': '0001-01-01T00:00:00Z',
        'uptime_seconds': 0,
        'server': '',
        'transport': '',
        'last_error': '',
      });
      expect(zeroTimeMissing.isMissing, isTrue);
      expect(zeroTimeMissing.visualKind(now: now), VisualStatusKind.missing);

      final cleanStopped = VpnStatus(
        state: 'stopped',
        running: false,
        updatedAt: now.subtract(const Duration(hours: 2)),
      );
      expect(cleanStopped.isMissing, isFalse);
      expect(cleanStopped.isStale(now: now), isFalse);
      expect(cleanStopped.visualKind(now: now), VisualStatusKind.stopped);

      final staleConnected = VpnStatus(
        state: 'connected',
        running: true,
        updatedAt: now.subtract(const Duration(seconds: 75)),
      );
      expect(staleConnected.isStale(now: now), isTrue);
      expect(staleConnected.visualKind(now: now), VisualStatusKind.stale);

      final freshConnected = VpnStatus(
        state: 'connected',
        running: true,
        updatedAt: now.subtract(const Duration(seconds: 5)),
      );
      expect(freshConnected.isStale(now: now), isFalse);
      expect(freshConnected.visualKind(now: now), VisualStatusKind.connected);
    });
  });

  group('StatusScreen with FakeVpnClient', () {
    testWidgets('shows stopped state and connects then disconnects',
        (WidgetTester tester) async {
      final client = FakeVpnClient();
      addTearDown(client.dispose);

      await tester.pumpWidget(MeshVpnApp(client: client));

      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'stopped',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('status_path_value'))).data,
        'None',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('status_last_error_value')))
            .data,
        'None',
      );
      expect(find.text('Connect'), findsOneWidget);

      await tester.tap(find.byKey(const Key('connect_disconnect_button')));
      await tester.pumpAndSettle();

      expect(client.connectCalls, 1);
      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'connected',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('status_path_value'))).data,
        'entry-a -> exit-b',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('status_transport_value')))
            .data,
        'reality-vision',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('status_path_state_value')))
            .data,
        'healthy',
      );
      expect(find.text('Disconnect'), findsOneWidget);

      await tester.tap(find.byKey(const Key('connect_disconnect_button')));
      await tester.pumpAndSettle();

      expect(client.disconnectCalls, 1);
      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'stopped',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('status_path_value'))).data,
        'None',
      );
      expect(find.text('Connect'), findsOneWidget);
    });

    testWidgets('displays degraded state and last_error updates from stream',
        (WidgetTester tester) async {
      final client = FakeVpnClient();
      addTearDown(client.dispose);

      await tester.pumpWidget(MeshVpnApp(client: client));

      client.emit(
        const VpnStatus(
          state: 'degraded',
          mode: 'tun',
          running: true,
          uptimeSeconds: 125,
          pathId: 'p-backup',
          server: 'entry-b',
          transport: 'reality-xhttp',
          pathState: 'suspect',
          lastError: 'path p-entry-a failed: dial_failed',
          bundleSeq: 3,
        ),
      );
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'degraded',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('status_path_value'))).data,
        'entry-b',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('status_uptime_value'))).data,
        '2m 5s',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('status_last_error_value')))
            .data,
        'path p-entry-a failed: dial_failed',
      );
      expect(find.text('Disconnect'), findsOneWidget);
    });

    testWidgets('displays connect errors and allows retrying',
        (WidgetTester tester) async {
      final client = FakeVpnClient(connectError: 'authority unavailable');
      addTearDown(client.dispose);

      await tester.pumpWidget(MeshVpnApp(client: client));

      await tester.tap(find.byKey(const Key('connect_disconnect_button')));
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'error',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('status_last_error_value')))
            .data,
        'authority unavailable',
      );
      expect(find.text('Connect'), findsOneWidget);
    });
  });

  group('Visual states, details section, and localization', () {
    testWidgets(
        'renders distinct visual states for connected, connecting, no_path, '
        'error, stale, and missing', (WidgetTester tester) async {
      final now = DateTime.utc(2026, 12, 22, 10, 5, 0);
      final client = FakeVpnClient();
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(
          client: client,
          locale: const Locale('en'),
          now: () => now,
        ),
      );

      // Missing status (initial empty snapshot).
      expect(
        tester.widget<Text>(find.byKey(const Key('status_hero_title'))).data,
        'Status unavailable',
      );
      expect(find.byKey(const Key('status_missing_badge')), findsOneWidget);

      // Connected.
      client.emit(
        VpnStatus(
          state: 'connected',
          running: true,
          updatedAt: now.subtract(const Duration(seconds: 4)),
          server: 'entry-a',
          transport: 'reality-vision',
          uptimeSeconds: 90,
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('status_hero_title'))).data,
        'Connected',
      );
      expect(find.byKey(const Key('status_stale_badge')), findsNothing);
      expect(find.byKey(const Key('status_missing_badge')), findsNothing);

      // Connecting.
      client.emit(
        VpnStatus(
          state: 'connecting',
          running: true,
          updatedAt: now.subtract(const Duration(seconds: 2)),
          server: 'entry-a',
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('status_hero_title'))).data,
        'Connecting',
      );

      // No path.
      client.emit(
        VpnStatus(
          state: 'no_path',
          running: true,
          updatedAt: now.subtract(const Duration(seconds: 3)),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('status_hero_title'))).data,
        'No path',
      );

      // Stale active status.
      client.emit(
        VpnStatus(
          state: 'connected',
          running: true,
          updatedAt: now.subtract(const Duration(seconds: 130)),
          server: 'entry-a',
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('status_hero_title'))).data,
        'Stale status',
      );
      expect(find.byKey(const Key('status_stale_badge')), findsOneWidget);
      expect(
        tester
            .widget<Text>(find.byKey(const Key('status_hero_subtitle')))
            .data,
        contains('2m 10s'),
      );

      // Error.
      client.emit(
        const VpnStatus(
          state: 'error',
          running: false,
          lastError: 'status file unreadable',
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('status_hero_title'))).data,
        'Error',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('status_last_error_value')))
            .data,
        'status file unreadable',
      );
    });

    testWidgets('expands details section showing all 14 status --json fields',
        (WidgetTester tester) async {
      final started = DateTime.utc(2026, 12, 22, 10, 0, 0);
      final updated = DateTime.utc(2026, 12, 22, 10, 2, 5);
      final client = FakeVpnClient(
        initialStatus: VpnStatus(
          state: 'connected',
          mode: 'tun',
          pid: 4242,
          running: true,
          startedAt: started,
          updatedAt: updated,
          uptimeSeconds: 125,
          pathId: 'p1',
          server: 'entry-a',
          exit: 'exit-b',
          transport: 'reality-vision',
          pathState: 'healthy',
          lastError: 'transient reload error',
          bundleSeq: 7,
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(
          client: client,
          locale: const Locale('en'),
          now: () => updated.add(const Duration(seconds: 2)),
        ),
      );

      expect(find.byKey(const Key('details_section')), findsNothing);

      await tester.ensureVisible(find.byKey(const Key('details_toggle')));
      await tester.tap(find.byKey(const Key('details_toggle')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('details_section')), findsOneWidget);

      final expected = <String, String>{
        'state': 'connected',
        'mode': 'tun',
        'pid': '4242',
        'running': 'true',
        'started_at': started.toIso8601String(),
        'updated_at': updated.toIso8601String(),
        'uptime_seconds': '125',
        'path_id': 'p1',
        'server': 'entry-a',
        'exit': 'exit-b',
        'transport': 'reality-vision',
        'path_state': 'healthy',
        'last_error': 'transient reload error',
        'bundle_seq': '7',
      };
      for (final entry in expected.entries) {
        expect(
          tester
              .widget<Text>(find.byKey(Key('detail_${entry.key}')))
              .data,
          entry.value,
          reason: 'Expected detail_${entry.key} to match JSON field',
        );
      }

      // Collapse again.
      await tester.ensureVisible(find.byKey(const Key('details_toggle')));
      await tester.tap(find.byKey(const Key('details_toggle')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('details_section')), findsNothing);
    });

    testWidgets('displays unset placeholder for Go zero timestamps in details',
        (WidgetTester tester) async {
      final client = FakeVpnClient(
        initialStatus: VpnStatus.fromJson(const <String, Object?>{
          'state': 'stopped',
          'running': false,
          'started_at': '0001-01-01T00:00:00Z',
          'updated_at': '0001-01-01T00:00:00Z',
          'uptime_seconds': 0,
        }),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(
          client: client,
          locale: const Locale('en'),
          initiallyExpandedDetails: true,
        ),
      );

      expect(
        tester.widget<Text>(find.byKey(const Key('detail_started_at'))).data,
        '—',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('detail_updated_at'))).data,
        '—',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('detail_pid'))).data,
        '—',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('detail_bundle_seq'))).data,
        '—',
      );
    });

    testWidgets('selects Russian strings from system locale',
        (WidgetTester tester) async {
      tester.platformDispatcher.localesTestValue = const <Locale>[
        Locale('ru', 'RU'),
      ];
      addTearDown(tester.platformDispatcher.clearLocalesTestValue);

      final now = DateTime.utc(2026, 12, 22, 10, 5, 0);
      final client = FakeVpnClient(
        initialStatus: VpnStatus(
          state: 'connected',
          running: true,
          updatedAt: now.subtract(const Duration(seconds: 5)),
          uptimeSeconds: 125,
          server: 'entry-a',
          exit: 'exit-b',
          transport: 'reality-vision',
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(
          client: client,
          now: () => now,
        ),
      );
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('status_hero_title'))).data,
        'Подключено',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('status_uptime_value'))).data,
        '2 мин 5 с',
      );
      expect(find.text('Отключить'), findsOneWidget);
      expect(find.text('Подробности'), findsOneWidget);
      expect(find.text('Статус клиента'), findsOneWidget);
    });

    testWidgets('localizes read-only CLI reason in Russian',
        (WidgetTester tester) async {
      final client = CliVpnClient(autoStart: false);
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(
          client: client,
          locale: const Locale('ru'),
        ),
      );
      await tester.pumpAndSettle();

      expect(
        tester
            .widget<Text>(find.byKey(const Key('control_disabled_reason')))
            .data,
        AppStrings.ru.readOnlyReason,
      );
    });

    testWidgets('falls back to English for unsupported system locales',
        (WidgetTester tester) async {
      tester.platformDispatcher.localesTestValue = const <Locale>[
        Locale('de', 'DE'),
      ];
      addTearDown(tester.platformDispatcher.clearLocalesTestValue);

      final client = FakeVpnClient();
      addTearDown(client.dispose);

      await tester.pumpWidget(MeshVpnApp(client: client));
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('status_hero_title'))).data,
        'Status unavailable',
      );
      expect(find.text('Connect'), findsOneWidget);
      expect(find.text('Details'), findsOneWidget);
    });
  });
}
