import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/main.dart';
import 'package:meshvpn_ui/vpn_client.dart';

void main() {
  group('CliVpnClient', () {
    test('parses real meshvpn status --json payload and uses configured binary',
        () async {
      String? seenExe;
      List<String>? seenArgs;
      final payload = jsonEncode(<String, Object?>{
        'state': 'connected',
        'mode': 'tun',
        'pid': 1234,
        'running': true,
        'started_at': '2026-12-22T07:00:00Z',
        'updated_at': '2026-12-22T07:02:05Z',
        'uptime_seconds': 125,
        'path_id': 'p1',
        'server': 'entry-a',
        'exit': 'exit-b',
        'transport': 'reality-vision',
        'path_state': 'healthy',
        'last_error': '',
        'bundle_seq': 4,
      });

      final client = CliVpnClient(
        binaryPath: '/opt/meshvpn/bin/meshvpn',
        autoStart: false,
        runProcess: (exe, args) async {
          seenExe = exe;
          seenArgs = args;
          return ProcessResult(1, 0, payload, '');
        },
      );
      addTearDown(client.dispose);

      await client.refresh();

      expect(seenExe, '/opt/meshvpn/bin/meshvpn');
      expect(seenArgs, <String>['status', '--json']);
      expect(client.currentStatus.state, 'connected');
      expect(client.currentStatus.mode, 'tun');
      expect(client.currentStatus.pid, 1234);
      expect(client.currentStatus.running, isTrue);
      expect(client.currentStatus.uptimeSeconds, 125);
      expect(client.currentStatus.formattedPath, 'entry-a -> exit-b');
      expect(client.currentStatus.transport, 'reality-vision');
      expect(client.currentStatus.pathState, 'healthy');
      expect(client.currentStatus.bundleSeq, 4);
      expect(client.currentStatus.lastError, isEmpty);
    });

    test('parses stopped output with Go zero time.Time fields', () async {
      final payload = jsonEncode(<String, Object?>{
        'state': 'stopped',
        'running': false,
        'started_at': '0001-01-01T00:00:00Z',
        'updated_at': '0001-01-01T00:00:00Z',
        'uptime_seconds': 0,
        'server': '',
        'transport': '',
        'last_error': '',
      });

      final client = CliVpnClient(
        autoStart: false,
        runProcess: (exe, args) async => ProcessResult(1, 0, payload, ''),
      );
      addTearDown(client.dispose);

      await client.refresh();

      expect(client.currentStatus.state, 'stopped');
      expect(client.currentStatus.running, isFalse);
      expect(client.currentStatus.uptimeSeconds, 0);
      expect(client.currentStatus.formattedPath, isEmpty);
      expect(client.currentStatus.lastError, isEmpty);
    });

    test('is read-only and rejects connect/disconnect', () async {
      var calls = 0;
      final client = CliVpnClient(
        autoStart: false,
        runProcess: (exe, args) async {
          calls++;
          return ProcessResult(1, 0, '{}', '');
        },
      );
      addTearDown(client.dispose);

      expect(client.canControl, isFalse);
      expect(client.controlDisabledReason, isNotNull);
      expect(client.controlDisabledReason, isNotEmpty);
      expect(client.connect, throwsUnsupportedError);
      expect(client.disconnect, throwsUnsupportedError);
      expect(calls, 0);
    });

    test('reports missing binary on ENOENT ProcessException', () async {
      final client = CliVpnClient(
        binaryPath: '/no/such/meshvpn',
        autoStart: false,
        runProcess: (exe, args) async {
          throw ProcessException(exe, args, 'No such file or directory', 2);
        },
      );
      addTearDown(client.dispose);

      await client.refresh();

      expect(client.currentStatus.vpnState, VpnState.error);
      expect(client.currentStatus.running, isFalse);
      expect(
        client.currentStatus.lastError,
        'meshvpn binary not found: /no/such/meshvpn',
      );
    });

    test('reports other ProcessException messages', () async {
      final client = CliVpnClient(
        binaryPath: '/opt/meshvpn',
        autoStart: false,
        runProcess: (exe, args) async {
          throw ProcessException(exe, args, 'Permission denied\n', 13);
        },
      );
      addTearDown(client.dispose);

      await client.refresh();

      expect(client.currentStatus.vpnState, VpnState.error);
      expect(
        client.currentStatus.lastError,
        'Failed to run /opt/meshvpn: Permission denied',
      );
    });

    test('handles non-zero exit using stderr, stdout fallback, and empty',
        () async {
      var result = ProcessResult(1, 2, '', 'cannot read status.json\n  denied');
      final client = CliVpnClient(
        autoStart: false,
        runProcess: (exe, args) async => result,
      );
      addTearDown(client.dispose);

      await client.refresh();
      expect(client.currentStatus.vpnState, VpnState.error);
      expect(client.currentStatus.running, isFalse);
      expect(
        client.currentStatus.lastError,
        'meshvpn exited with code 2: cannot read status.json   denied',
      );

      result = ProcessResult(1, 1, 'flag provided but not defined\n', '');
      await client.refresh();
      expect(
        client.currentStatus.lastError,
        'meshvpn exited with code 1: flag provided but not defined',
      );

      result = ProcessResult(1, 3, '', '');
      await client.refresh();
      expect(client.currentStatus.lastError, 'meshvpn exited with code 3');
    });

    test('handles malformed, empty, and non-object JSON', () async {
      var stdout = '{not json';
      final client = CliVpnClient(
        autoStart: false,
        runProcess: (exe, args) async => ProcessResult(1, 0, stdout, ''),
      );
      addTearDown(client.dispose);

      await client.refresh();
      expect(client.currentStatus.vpnState, VpnState.error);
      expect(
        client.currentStatus.lastError,
        startsWith('Invalid JSON from meshvpn status:'),
      );

      stdout = '';
      await client.refresh();
      expect(client.currentStatus.vpnState, VpnState.error);
      expect(
        client.currentStatus.lastError,
        startsWith('Invalid JSON from meshvpn status:'),
      );

      stdout = '["stopped"]';
      await client.refresh();
      expect(
        client.currentStatus.lastError,
        'Invalid JSON from meshvpn status: expected JSON object',
      );
    });

    test('coalesces overlapping refresh calls', () async {
      final completer = Completer<ProcessResult>();
      var calls = 0;
      final client = CliVpnClient(
        autoStart: false,
        runProcess: (exe, args) {
          calls++;
          return completer.future;
        },
      );
      addTearDown(client.dispose);

      final first = client.refresh();
      final second = client.refresh();
      expect(calls, 1);

      completer.complete(
        ProcessResult(1, 0, '{"state":"stopped","running":false}', ''),
      );
      await Future.wait<void>(<Future<void>>[first, second]);
      expect(client.currentStatus.state, 'stopped');
    });

    test('polls periodically and stops after dispose', () async {
      var calls = 0;
      final client = CliVpnClient(
        pollInterval: const Duration(milliseconds: 25),
        runProcess: (exe, args) async {
          calls++;
          final state = calls == 1 ? 'connecting' : 'connected';
          return ProcessResult(
            1,
            0,
            '{"state":"$state","running":true,"server":"entry-a"}',
            '',
          );
        },
      );

      final seenStates = <String>[];
      final sub = client.statusStream.listen((s) => seenStates.add(s.state));
      addTearDown(sub.cancel);

      await Future<void>.delayed(const Duration(milliseconds: 90));
      final callsBeforeDispose = calls;
      expect(callsBeforeDispose, greaterThanOrEqualTo(2));
      expect(seenStates, containsAll(<String>['connecting', 'connected']));

      client.dispose();
      await Future<void>.delayed(const Duration(milliseconds: 60));
      expect(calls, callsBeforeDispose);
    });
  });

  group('StatusScreen read-only CLI integration', () {
    testWidgets('shows live CLI status with disabled button and explanation',
        (WidgetTester tester) async {
      final payload = jsonEncode(<String, Object?>{
        'state': 'connected',
        'mode': 'tun',
        'running': true,
        'uptime_seconds': 65,
        'path_id': 'p1',
        'server': 'entry-a',
        'transport': 'reality-vision',
        'path_state': 'healthy',
        'last_error': '',
      });
      final client = CliVpnClient(
        autoStart: false,
        runProcess: (exe, args) async => ProcessResult(1, 0, payload, ''),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(MeshVpnApp(client: client));
      await client.refresh();
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'connected',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('status_path_value'))).data,
        'entry-a',
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('control_disabled_reason')))
            .data,
        CliVpnClient.readOnlyReason,
      );

      final buttonSemantics = tester.getSemantics(
        find.byKey(const Key('connect_disconnect_button')),
      );
      expect(
        buttonSemantics.flagsCollection.isEnabled.name,
        'isFalse',
      );

      // Tapping the disabled button must not throw or change state.
      await tester.tap(find.byKey(const Key('connect_disconnect_button')));
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'connected',
      );
    });

    testWidgets('keeps FakeVpnClient selectable via MeshVpnApp(useFake: true)',
        (WidgetTester tester) async {
      await tester.pumpWidget(const MeshVpnApp(useFake: true));

      expect(find.byKey(const Key('control_disabled_reason')), findsNothing);
      expect(find.text('Connect'), findsOneWidget);

      await tester.tap(find.byKey(const Key('connect_disconnect_button')));
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('status_state_value'))).data,
        'connected',
      );
      expect(find.text('Disconnect'), findsOneWidget);
    });
  });
}
