import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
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
}
