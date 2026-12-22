import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/app_settings.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/enroll_client.dart';
import 'package:meshvpn_ui/fake_vpn_client.dart';
import 'package:meshvpn_ui/main.dart';

String _makeTestInviteUri(String token) {
  final payload = jsonEncode(<String, Object?>{
    'version': 1,
    'network_id': '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    'device_id': '64657669636531',
    'bundle_token': token,
    'authorities': <Map<String, Object?>>[
      <String, Object?>{'url': 'https://192.0.2.10:8443', 'webpki': true},
    ],
  });
  return 'meshvpn-invite:${base64Url.encode(utf8.encode(payload)).replaceAll('=', '')}';
}

String _enrollSuccessJson() {
  return jsonEncode(<String, Object?>{
    'status': 'updated',
    'network_id': '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    'device_id': '6465766963636531',
    'seq': 3,
    'bundle_hash': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'chain_head': 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    'authority': 'https://192.0.2.10:8443',
  });
}

void main() {
  group('EnrollClient', () {
    test('runs keygen --json and returns only public key', () async {
      String? seenExe;
      List<String>? seenArgs;
      String? seenStdin;

      final client = EnrollClient(
        binaryPath: '/opt/meshvpn/meshvpn',
        runProcess: (exe, args, {stdinData}) async {
          seenExe = exe;
          seenArgs = args;
          seenStdin = stdinData;
          return ProcessResult(
            1,
            0,
            jsonEncode(<String, Object?>{
              'box_public_key': 'deadbeef01020304',
            }),
            '',
          );
        },
      );

      final res = await client.generateKey();
      expect(seenExe, '/opt/meshvpn/meshvpn');
      expect(seenArgs, <String>['keygen', '--json']);
      expect(seenStdin, isNull);
      expect(res.ok, isTrue);
      expect(res.boxPublicKey, 'deadbeef01020304');
      expect(res.toString(), isNot(contains('deadbeef01020304')));
    });

    test('enrolls from file path without stdin', () async {
      List<String>? seenArgs;
      String? seenStdin;

      final client = EnrollClient(
        runProcess: (exe, args, {stdinData}) async {
          seenArgs = args;
          seenStdin = stdinData;
          return ProcessResult(1, 0, _enrollSuccessJson(), '');
        },
      );

      final res = await client.enroll(
        mode: InviteInputMode.file,
        input: '  /tmp/invite.json  ',
        force: true,
      );

      expect(seenArgs, <String>['enroll', '--json', '--force', '/tmp/invite.json']);
      expect(seenStdin, isNull);
      expect(res.ok, isTrue);
      expect(res.summary?.status, 'updated');
      expect(res.summary?.seq, 3);
      expect(res.summary?.authority, 'https://192.0.2.10:8443');
    });

    test('rejects bare dash in file mode without spawning process', () async {
      var calls = 0;
      final client = EnrollClient(
        runProcess: (exe, args, {stdinData}) async {
          calls++;
          return ProcessResult(1, 0, '{}', '');
        },
      );

      final res = await client.enroll(mode: InviteInputMode.file, input: '-');
      expect(res.ok, isFalse);
      expect(calls, 0);
    });

    test('sends inline invite URI via stdin and never in argv', () async {
      const token = 'FAKE_TOKEN_FOR_TEST_0123456789AB';
      final uri = _makeTestInviteUri(token);
      List<String>? seenArgs;
      String? seenStdin;

      final client = EnrollClient(
        runProcess: (exe, args, {stdinData}) async {
          seenArgs = args;
          seenStdin = stdinData;
          return ProcessResult(1, 0, _enrollSuccessJson(), '');
        },
      );

      final res = await client.enroll(
        mode: InviteInputMode.inline,
        input: '  $uri\n',
      );

      expect(seenArgs, <String>['enroll', '--stdin', '--json']);
      expect(seenArgs!.join(' '), isNot(contains(uri)));
      expect(seenArgs!.join(' '), isNot(contains(token)));
      expect(seenStdin, uri);
      expect(res.ok, isTrue);
    });

    test('routes pasted URI in file mode through stdin automatically',
        () async {
      const token = 'ANOTHER_FAKE_TOKEN_9876543210XYZ';
      final uri = _makeTestInviteUri(token);
      List<String>? seenArgs;
      String? seenStdin;

      final client = EnrollClient(
        runProcess: (exe, args, {stdinData}) async {
          seenArgs = args;
          seenStdin = stdinData;
          return ProcessResult(1, 0, _enrollSuccessJson(), '');
        },
      );

      final res = await client.enroll(
        mode: InviteInputMode.file,
        input: uri,
      );

      expect(seenArgs, <String>['enroll', '--stdin', '--json']);
      expect(seenArgs!.join(' '), isNot(contains(uri)));
      expect(seenArgs!.join(' '), isNot(contains(token)));
      expect(seenStdin, uri);
      expect(res.ok, isTrue);
    });

    test('redacts invite URI, bundle_token, and private key from errors',
        () async {
      const token = 'SECRET_TEST_TOKEN_ABCDEF12345678';
      const privKey = 'aaaa0000bbbb1111aaaa0000bbbb1111';
      final uri = _makeTestInviteUri(token);

      final client = EnrollClient(
        runProcess: (exe, args, {stdinData}) async {
          return ProcessResult(
            1,
            1,
            '',
            'failed: $uri token=$token "box_private_key":"$privKey"\n',
          );
        },
      );

      final res = await client.enroll(
        mode: InviteInputMode.inline,
        input: uri,
      );

      expect(res.ok, isFalse);
      expect(res.errorMessage, isNot(contains(uri)));
      expect(res.errorMessage, isNot(contains(token)));
      expect(res.errorMessage, isNot(contains(privKey)));
      expect(res.errorMessage, contains('[redacted]'));
    });

    test('does not leak ProcessException arguments in error text', () async {
      const token = 'PROC_EX_SECRET_TOKEN_11223344556';
      final uri = _makeTestInviteUri(token);

      final client = EnrollClient(
        binaryPath: '/opt/meshvpn',
        runProcess: (exe, args, {stdinData}) async {
          throw ProcessException(
            exe,
            <String>['enroll', uri],
            'Permission denied $token',
            13,
          );
        },
      );

      final res = await client.enroll(
        mode: InviteInputMode.inline,
        input: uri,
      );

      expect(res.ok, isFalse);
      expect(res.errorMessage, isNot(contains(uri)));
      expect(res.errorMessage, isNot(contains(token)));
      expect(res.errorMessage, contains('Permission denied'));
    });
  });

  group('ImportBundleScreen widget tests', () {
    testWidgets('generates key and enrolls via inline stdin, clearing secret',
        (WidgetTester tester) async {
      const token = 'WIDGET_SECRET_TOKEN_0123456789AB';
      final uri = _makeTestInviteUri(token);
      final calls = <({List<String> args, String? stdinData})>[];

      final enrollClient = EnrollClient(
        runProcess: (exe, args, {stdinData}) async {
          calls.add((args: args, stdinData: stdinData));
          if (args.first == 'keygen') {
            return ProcessResult(
              1,
              0,
              '{"box_public_key":"abcd1234publickey"}',
              '',
            );
          }
          return ProcessResult(1, 0, _enrollSuccessJson(), '');
        },
      );
      final vpnClient = FakeVpnClient();
      addTearDown(vpnClient.dispose);

      await tester.pumpWidget(
        MeshVpnApp(
          client: vpnClient,
          enrollClient: enrollClient,
          initialPage: AppPage.importBundle,
          locale: const Locale('en'),
        ),
      );

      // Generate key.
      await tester.tap(find.byKey(const Key('import_keygen_button')));
      await tester.pumpAndSettle();

      expect(
        tester
            .widget<Text>(find.byKey(const Key('import_public_key_value')))
            .data,
        'abcd1234publickey',
      );
      expect(calls.single.args, <String>['keygen', '--json']);

      // Switch to inline invite mode; input is obscured by default.
      await tester.tap(find.byKey(const Key('import_mode_inline_button')));
      await tester.pumpAndSettle();

      final beforeToggle = tester.widget<EditableText>(
        find.byKey(const Key('import_inline_input')),
      );
      expect(beforeToggle.obscureText, isTrue);

      await tester.tap(find.byKey(const Key('import_reveal_toggle')));
      await tester.pump();
      expect(
        tester
            .widget<EditableText>(find.byKey(const Key('import_inline_input')))
            .obscureText,
        isFalse,
      );

      // Enter URI, toggle --force, and submit.
      await tester.enterText(find.byKey(const Key('import_inline_input')), uri);
      await tester.ensureVisible(find.byKey(const Key('import_force_toggle')));
      await tester.tap(find.byKey(const Key('import_force_toggle')));
      await tester.pump();
      await tester.ensureVisible(find.byKey(const Key('import_bundle_button')));
      await tester.tap(find.byKey(const Key('import_bundle_button')));
      await tester.pumpAndSettle();

      expect(calls.length, 2);
      expect(calls[1].args, <String>['enroll', '--stdin', '--json', '--force']);
      expect(calls[1].args.join(' '), isNot(contains(uri)));
      expect(calls[1].args.join(' '), isNot(contains(token)));
      expect(calls[1].stdinData, uri);

      // Success summary shown and inline secret cleared.
      expect(
        tester.widget<Text>(find.byKey(const Key('import_result_status'))).data,
        'updated',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('import_result_seq'))).data,
        '3',
      );
      expect(
        tester
            .widget<EditableText>(find.byKey(const Key('import_inline_input')))
            .controller
            .text,
        isEmpty,
      );
      expect(
        tester
            .widget<EditableText>(find.byKey(const Key('import_inline_input')))
            .obscureText,
        isTrue,
      );
    });

    testWidgets('shows working state while in-flight and redacted error',
        (WidgetTester tester) async {
      const token = 'INFLIGHT_SECRET_TOKEN_AABBCCDDEE';
      final uri = _makeTestInviteUri(token);
      final completer = Completer<ProcessResult>();

      final enrollClient = EnrollClient(
        runProcess: (exe, args, {stdinData}) => completer.future,
      );
      final vpnClient = FakeVpnClient();
      addTearDown(vpnClient.dispose);

      await tester.pumpWidget(
        MeshVpnApp(
          client: vpnClient,
          enrollClient: enrollClient,
          initialPage: AppPage.importBundle,
          locale: const Locale('ru'),
        ),
      );

      expect(find.text(AppStrings.ru.importModeFile), findsOneWidget);
      await tester.tap(find.byKey(const Key('import_mode_inline_button')));
      await tester.pump();
      await tester.enterText(find.byKey(const Key('import_inline_input')), uri);
      await tester.pump();

      await tester.ensureVisible(find.byKey(const Key('import_bundle_button')));
      await tester.tap(find.byKey(const Key('import_bundle_button')));
      await tester.pump();

      expect(find.text(AppStrings.ru.importActionBusy), findsOneWidget);
      expect(
        tester
            .getSemantics(find.byKey(const Key('import_bundle_button')))
            .flagsCollection
            .isEnabled
            .name,
        'isFalse',
      );

      completer.complete(
        ProcessResult(1, 1, '', 'enroll failed: $uri ($token)'),
      );
      await tester.pumpAndSettle();

      final errText =
          tester.widget<Text>(find.byKey(const Key('import_error_text'))).data!;
      expect(errText, isNot(contains(uri)));
      expect(errText, isNot(contains(token)));
      expect(errText, contains('[redacted]'));
      expect(find.text(AppStrings.ru.importErrorTitle), findsOneWidget);
    });

    testWidgets('enrolls from file path in EN and recreates client on bin edit',
        (WidgetTester tester) async {
      final createdBins = <String>[];
      final enrollCalls = <List<String>>[];

      await tester.pumpWidget(
        MeshVpnApp(
          useFake: true,
          locale: const Locale('en'),
          enrollClientFactory: (binaryPath) {
            createdBins.add(binaryPath);
            return EnrollClient(
              binaryPath: binaryPath,
              runProcess: (exe, args, {stdinData}) async {
                enrollCalls.add(args);
                return ProcessResult(1, 0, _enrollSuccessJson(), '');
              },
            );
          },
        ),
      );

      // Change binary path in Settings.
      await tester.tap(find.byKey(const Key('nav_settings_tab')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('settings_binary_path_input')),
        '/custom/meshvpn',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('settings_binary_path_apply')));
      await tester.pumpAndSettle();

      // Navigate to Import bundle and enroll via file.
      await tester.tap(find.byKey(const Key('nav_import_tab')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('import_file_input')),
        '/etc/meshvpn/invite.json',
      );
      await tester.pump();
      await tester.ensureVisible(find.byKey(const Key('import_bundle_button')));
      await tester.tap(find.byKey(const Key('import_bundle_button')));
      await tester.pumpAndSettle();

      expect(createdBins, contains('/custom/meshvpn'));
      expect(
        enrollCalls.single,
        <String>['enroll', '--json', '/etc/meshvpn/invite.json'],
      );
      expect(find.byKey(const Key('import_result_card')), findsOneWidget);
    });
  });
}
