import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/app_settings.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/explain_client.dart';
import 'package:meshvpn_ui/explain_snapshot.dart';
import 'package:meshvpn_ui/fake_vpn_client.dart';
import 'package:meshvpn_ui/main.dart';
import 'package:meshvpn_ui/vpn_client.dart';

String _sampleExplainJson({
  required DateTime at,
  String detail = '',
  Map<String, Object?> extra = const <String, Object?>{},
}) {
  return jsonEncode(<String, Object?>{
    'at': at.toUtc().toIso8601String(),
    'paths': <Map<String, Object?>>[
      <String, Object?>{
        'Path': 'p-entry-a',
        'State': 0,
        'Since': at.subtract(const Duration(minutes: 5)).toUtc().toIso8601String(),
        'Reason': 'primary',
        'Detail': detail,
        'Verified': true,
        'Conns': 3,
        'RTT': 45000000,
        'Baseline': 40000000,
        'OuterRTT': 12000000,
        'Cost': 50000000,
        'DialTime': 180000000,
        'Flaps': 1,
        'ProbeInFlight': true,
        'Correlated': 0,
        'CorrelatedWith': '',
        if (extra.isNotEmpty) ...extra,
      },
      <String, Object?>{
        'Path': 'p-entry-b',
        'State': 1,
        'Since': at.subtract(const Duration(minutes: 2)).toUtc().toIso8601String(),
        'Reason': 'correlated',
        'Detail': detail,
        'Verified': false,
        'Conns': 0,
        'RTT': 120000000,
        'Baseline': 0,
        'OuterRTT': 0,
        'Cost': 180000000,
        'DialTime': 0,
        'Flaps': 2,
        'ProbeInFlight': false,
        'Correlated': 2,
        'CorrelatedWith': 'p-entry-a',
      },
    ],
    'switches': <Map<String, Object?>>[
      <String, Object?>{
        'At': at.subtract(const Duration(minutes: 1)).toUtc().toIso8601String(),
        'Key': 'tcp',
        'From': 'p-entry-b',
        'To': 'p-entry-a',
        'Reason': 'upgrade',
      },
    ],
    'history': <Map<String, Object?>>[
      <String, Object?>{
        'At': at.subtract(const Duration(minutes: 2)).toUtc().toIso8601String(),
        'Path': 'p-entry-a',
        'From': 1,
        'To': 0,
        'Reason': 'recovering',
        'Detail': detail,
      },
    ],
    'stats': <String, Object?>{
      'Probes': 5,
      'DeepProbes': 1,
      'NewHandshakes': 2,
      'DeepBytes': 65536,
    },
    if (extra.isNotEmpty) ...extra,
  });
}

void main() {
  group('ExplainSnapshot and VpnStatus bundle expiry parsing', () {
    test('parses real Go agent.Snapshot JSON shape and drops secrets/Detail',
        () {
      final at = DateTime.utc(2026, 12, 22, 12, 0, 0);
      const fakeSecret = 'SUPER_SECRET_PASSWORD_123';
      const fakeIP = '198.51.100.77:443';
      const fakeKey = 'FAKE_PRIVATE_KEY_MATERIAL';
      final decoded = jsonDecode(
        _sampleExplainJson(
          at: at,
          detail: 'dial tcp $fakeIP: password=$fakeSecret',
          extra: const <String, Object?>{
            'private_key': fakeKey,
            'token': 'FAKE_TOKEN_VALUE',
          },
        ),
      )! as Map<String, Object?>;

      final snap = ExplainSnapshot.fromJson(decoded);
      expect(snap.at, at);
      expect(snap.isEmpty, isFalse);
      expect(snap.paths.length, 2);

      final p0 = snap.paths[0];
      expect(p0.path, 'p-entry-a');
      expect(p0.state, PathReadiness.healthy);
      expect(p0.reason, 'primary');
      expect(p0.verified, isTrue);
      expect(p0.conns, 3);
      expect(p0.rtt, const Duration(milliseconds: 45));
      expect(p0.baseline, const Duration(milliseconds: 40));
      expect(p0.outerRtt, const Duration(milliseconds: 12));
      expect(p0.cost, const Duration(milliseconds: 50));
      expect(p0.dialTime, const Duration(milliseconds: 180));
      expect(p0.flaps, 1);
      expect(p0.probeInFlight, isTrue);

      final p1 = snap.paths[1];
      expect(p1.state, PathReadiness.suspect);
      expect(p1.correlated, 2);
      expect(p1.correlatedWith, 'p-entry-a');

      expect(snap.switches.single.key, 'tcp');
      expect(snap.switches.single.from, 'p-entry-b');
      expect(snap.switches.single.to, 'p-entry-a');
      expect(snap.switches.single.reason, 'upgrade');
      expect(snap.latestSwitchByKey()['tcp']?.to, 'p-entry-a');

      expect(snap.history.single.from, PathReadiness.suspect);
      expect(snap.history.single.to, PathReadiness.healthy);
      expect(snap.history.single.reason, 'recovering');

      expect(snap.stats.probes, 5);
      expect(snap.stats.deepProbes, 1);
      expect(snap.stats.newHandshakes, 2);
      expect(snap.stats.deepBytes, 65536);

      final asText = snap.toString();
      expect(asText, isNot(contains(fakeSecret)));
      expect(asText, isNot(contains(fakeIP)));
      expect(asText, isNot(contains(fakeKey)));
      expect(asText, isNot(contains('FAKE_TOKEN_VALUE')));
    });

    test('treats Go null slices as empty snapshot and detects staleness', () {
      final at = DateTime.utc(2026, 12, 22, 12, 0, 0);
      final snap = ExplainSnapshot.fromJson(<String, Object?>{
        'at': at.toIso8601String(),
        'paths': null,
        'history': null,
        'switches': null,
        'stats': null,
      });

      expect(snap.isEmpty, isTrue);
      expect(snap.paths, isEmpty);
      expect(snap.history, isEmpty);
      expect(snap.switches, isEmpty);
      expect(snap.stats.isZero, isTrue);
      expect(
        snap.isStale(now: at.add(const Duration(seconds: 10))),
        isFalse,
      );
      expect(
        snap.isStale(now: at.add(const Duration(seconds: 45))),
        isTrue,
      );
    });

    test('parses bundle soft expiry fields on VpnStatus', () {
      final expiry = DateTime.utc(2026, 12, 22, 11, 0, 0);
      final now = DateTime.utc(2026, 12, 22, 12, 0, 0);
      final parsed = VpnStatus.fromJson(<String, Object?>{
        'state': 'connected',
        'running': true,
        'bundle_seq': 9,
        'bundle_soft_expired': true,
        'bundle_soft_expiry_at': expiry.toIso8601String(),
        'warning': 'active bundle is past soft expiry',
      });

      expect(parsed.bundleSeq, 9);
      expect(parsed.bundleSoftExpired, isTrue);
      expect(parsed.bundleSoftExpiryAt, expiry);
      expect(parsed.warning, 'active bundle is past soft expiry');
      expect(parsed.isBundleSoftExpiredAt(now: now), isTrue);
      expect(parsed.toJson()['bundle_soft_expired'], isTrue);
      expect(
        parsed.toJson()['bundle_soft_expiry_at'],
        expiry.toIso8601String(),
      );
    });

    test('redacts secret-like key/values and bearer tokens', () {
      const raw = 'err token=abc123 password="my secret" '
          'Bearer xyz.jwt.tok uuid=0000-1111 sni=decoy.example.invalid';
      final cleaned = sanitizeDiagnosticText(raw);
      expect(cleaned, isNot(contains('abc123')));
      expect(cleaned, isNot(contains('my secret')));
      expect(cleaned, isNot(contains('xyz.jwt.tok')));
      expect(cleaned, isNot(contains('0000-1111')));
      expect(cleaned, isNot(contains('decoy.example.invalid')));
      expect(cleaned, contains('[redacted]'));
    });
  });

  group('ExplainClient with fake ProcessRunner', () {
    test('runs explain --json FILE with configured binary path', () async {
      String? seenExe;
      List<String>? seenArgs;
      final at = DateTime.utc(2026, 12, 22, 12, 0, 0);

      final client = ExplainClient(
        binaryPath: '/opt/meshvpn/meshvpn',
        runProcess: (exe, args) async {
          seenExe = exe;
          seenArgs = args;
          return ProcessResult(1, 0, _sampleExplainJson(at: at), '');
        },
      );

      final res = await client.fetch('/var/lib/meshvpn/explain.json');
      expect(seenExe, '/opt/meshvpn/meshvpn');
      expect(
        seenArgs,
        <String>['explain', '--json', '/var/lib/meshvpn/explain.json'],
      );
      expect(res.kind, ExplainStateKind.ready);
      expect(res.snapshot?.paths.length, 2);
    });

    test('returns idle without spawning when path is empty', () async {
      var calls = 0;
      final client = ExplainClient(
        runProcess: (_, _) async {
          calls++;
          return ProcessResult(1, 0, '{}', '');
        },
      );

      final res = await client.fetch('   ');
      expect(res.kind, ExplainStateKind.idle);
      expect(calls, 0);
    });

    test('handles missing binary, exit errors, and invalid JSON', () async {
      final missing = ExplainClient(
        binaryPath: '/no/such/meshvpn',
        runProcess: (exe, args) async {
          throw ProcessException(exe, args, 'No such file or directory', 2);
        },
      );
      final missingRes = await missing.fetch('/tmp/explain.json');
      expect(missingRes.kind, ExplainStateKind.error);
      expect(
        missingRes.errorMessage,
        'meshvpn binary not found: /no/such/meshvpn',
      );

      final exitErr = ExplainClient(
        runProcess: (_, _) async => ProcessResult(
          1,
          1,
          '',
          'cannot open file token=SECRET_ERR_TOKEN\n',
        ),
      );
      final exitRes = await exitErr.fetch('/tmp/explain.json');
      expect(exitRes.kind, ExplainStateKind.error);
      expect(exitRes.errorMessage, contains('exited with code 1'));
      expect(exitRes.errorMessage, isNot(contains('SECRET_ERR_TOKEN')));

      final badJson = ExplainClient(
        runProcess: (_, _) async => ProcessResult(1, 0, '{bad', ''),
      );
      final badRes = await badJson.fetch('/tmp/explain.json');
      expect(badRes.kind, ExplainStateKind.error);
      expect(
        badRes.errorMessage,
        startsWith('Invalid JSON from meshvpn explain:'),
      );

      final arrayJson = ExplainClient(
        runProcess: (_, _) async => ProcessResult(1, 0, '[]', ''),
      );
      final arrayRes = await arrayJson.fetch('/tmp/explain.json');
      expect(arrayRes.kind, ExplainStateKind.error);
      expect(
        arrayRes.errorMessage,
        'Invalid JSON from meshvpn explain: expected JSON object',
      );
    });
  });

  group('DiagnosticsScreen widget tests', () {
    testWidgets('shows entries/exits, why chosen, bundle expiry, and no secrets',
        (WidgetTester tester) async {
      final now = DateTime.utc(2026, 12, 22, 12, 0, 10);
      final snapAt = DateTime.utc(2026, 12, 22, 12, 0, 0);
      final expiredAt = DateTime.utc(2026, 12, 22, 10, 0, 0);
      const fakeSecret = 'DO_NOT_SHOW_SECRET_42';
      const fakeIP = '198.51.100.99:443';

      final vpnClient = FakeVpnClient(
        initialStatus: VpnStatus(
          state: 'connected',
          running: true,
          updatedAt: now.subtract(const Duration(seconds: 4)),
          pathId: 'p-entry-a',
          server: 'entry-a',
          exit: 'exit-b',
          transport: 'reality-vision',
          bundleSeq: 12,
          bundleSoftExpired: true,
          bundleSoftExpiryAt: expiredAt,
          warning:
              "active bundle is past soft expiry; run 'meshvpn bundle update' when online",
        ),
      );
      addTearDown(vpnClient.dispose);

      final explainClient = ExplainClient(
        runProcess: (_, args) async => ProcessResult(
          1,
          0,
          _sampleExplainJson(
            at: snapAt,
            detail: 'dial tcp $fakeIP password=$fakeSecret',
            extra: const <String, Object?>{'private_key': 'FAKE_KEY_HEX'},
          ),
          '',
        ),
      );

      await tester.pumpWidget(
        MeshVpnApp(
          client: vpnClient,
          explainClient: explainClient,
          explainLogPath: '/tmp/explain.json',
          initialPage: AppPage.diagnostics,
          locale: const Locale('en'),
          now: () => now,
        ),
      );
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('diagnostics_entry_value'))).data,
        'entry-a',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('diagnostics_exit_value'))).data,
        'exit-b',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('diagnostics_why_chosen'))).data,
        contains('primary'),
      );
      expect(
        tester
            .widget<Text>(find.byKey(const Key('diagnostics_switch_reason_tcp')))
            .data,
        contains('upgrade'),
      );
      expect(find.byKey(const Key('diagnostics_bundle_warning')), findsOneWidget);
      expect(
        tester.widget<Text>(find.byKey(const Key('diagnostics_bundle_seq'))).data,
        '12',
      );
      expect(find.text('Expired'), findsOneWidget);
      expect(find.text('Fresh'), findsOneWidget);
      expect(find.byKey(const Key('diagnostics_paths_card')), findsOneWidget);
      expect(find.byKey(const Key('diagnostics_switches_card')), findsOneWidget);
      expect(find.byKey(const Key('diagnostics_history_card')), findsOneWidget);
      expect(find.byKey(const Key('diagnostics_stats_card')), findsOneWidget);

      // Secrets and raw Detail must never appear in the widget tree.
      expect(find.textContaining(fakeSecret), findsNothing);
      expect(find.textContaining(fakeIP), findsNothing);
      expect(find.textContaining('FAKE_KEY_HEX'), findsNothing);
      // No copy-to-clipboard button should exist.
      expect(find.textContaining('Copy'), findsNothing);
    });

    testWidgets('shows unconfigured and empty snapshot states',
        (WidgetTester tester) async {
      final now = DateTime.utc(2026, 12, 22, 12, 0, 0);
      final vpnClient = FakeVpnClient();
      addTearDown(vpnClient.dispose);

      var calls = 0;
      final explainClient = ExplainClient(
        runProcess: (_, args) async {
          calls++;
          return ProcessResult(
            1,
            0,
            jsonEncode(<String, Object?>{
              'at': now.toIso8601String(),
              'paths': null,
              'history': null,
              'switches': null,
              'stats': null,
            }),
            '',
          );
        },
      );

      await tester.pumpWidget(
        MeshVpnApp(
          client: vpnClient,
          explainClient: explainClient,
          initialPage: AppPage.diagnostics,
          locale: const Locale('en'),
          now: () => now,
        ),
      );
      await tester.pumpAndSettle();

      expect(calls, 0);
      expect(
        find.byKey(const Key('diagnostics_unconfigured_state')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('diagnostics_no_selection')), findsOneWidget);
      expect(find.byKey(const Key('diagnostics_bundle_empty')), findsOneWidget);

      // Enter a path and refresh to load an empty snapshot.
      await tester.enterText(
        find.byKey(const Key('diagnostics_log_path_input')),
        '/tmp/empty.json',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('diagnostics_refresh_button')));
      await tester.pumpAndSettle();

      expect(calls, 1);
      expect(find.byKey(const Key('diagnostics_empty_state')), findsOneWidget);
      expect(find.text('Empty'), findsOneWidget);
    });

    testWidgets('shows stale banner and error state with fake runner',
        (WidgetTester tester) async {
      final now = DateTime.utc(2026, 12, 22, 12, 5, 0);
      final staleAt = now.subtract(const Duration(minutes: 2, seconds: 10));
      final vpnClient = FakeVpnClient();
      addTearDown(vpnClient.dispose);

      var shouldFail = false;
      final explainClient = ExplainClient(
        runProcess: (_, _) async {
          if (shouldFail) {
            return ProcessResult(
              1,
              1,
              '',
              'meshvpn explain: permission denied password=HIDDEN',
            );
          }
          return ProcessResult(1, 0, _sampleExplainJson(at: staleAt), '');
        },
      );

      await tester.pumpWidget(
        MeshVpnApp(
          client: vpnClient,
          explainClient: explainClient,
          explainLogPath: '/tmp/stale.json',
          initialPage: AppPage.diagnostics,
          locale: const Locale('en'),
          now: () => now,
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('diagnostics_stale_banner')), findsOneWidget);
      expect(find.text('Stale'), findsOneWidget);
      expect(find.textContaining('2m 10s'), findsWidgets);

      // Refresh into an error result.
      shouldFail = true;
      await tester.tap(find.byKey(const Key('diagnostics_refresh_button')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('diagnostics_error_card')), findsOneWidget);
      final errText = tester
          .widget<Text>(find.byKey(const Key('diagnostics_error_message')))
          .data;
      expect(errText, contains('exited with code 1'));
      expect(errText, isNot(contains('HIDDEN')));
    });

    testWidgets('localizes Diagnostics screen and navigation in Russian',
        (WidgetTester tester) async {
      final now = DateTime.utc(2026, 12, 22, 12, 5, 0);
      final staleAt = now.subtract(const Duration(seconds: 95));
      final vpnClient = FakeVpnClient(
        initialStatus: VpnStatus(
          state: 'connected',
          running: true,
          bundleSeq: 4,
          bundleSoftExpired: true,
          bundleSoftExpiryAt: now.subtract(const Duration(hours: 1)),
          warning:
              "active bundle is past soft expiry; run 'meshvpn bundle update' when online",
        ),
      );
      addTearDown(vpnClient.dispose);

      final explainClient = ExplainClient(
        runProcess: (_, _) async =>
            ProcessResult(1, 0, _sampleExplainJson(at: staleAt), ''),
      );

      await tester.pumpWidget(
        MeshVpnApp(
          client: vpnClient,
          explainClient: explainClient,
          explainLogPath: '/tmp/explain.json',
          locale: const Locale('ru'),
          now: () => now,
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('nav_diagnostics_tab')));
      await tester.pumpAndSettle();

      expect(
        tester.widget<Text>(find.byKey(const Key('diagnostics_title'))).data,
        'Диагностика',
      );
      expect(find.text('Устарело'), findsOneWidget);
      expect(find.text('Истёк'), findsOneWidget);
      expect(
        tester
            .widget<Text>(find.byKey(const Key('diagnostics_privacy_notice')))
            .data,
        AppStrings.ru.diagnosticsPrivacyNotice,
      );
      expect(
        find.textContaining(AppStrings.ru.bundleSoftExpiryWarning),
        findsOneWidget,
      );
    });
  });
}
