import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/app_settings.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/enroll_client.dart';
import 'package:meshvpn_ui/fake_vpn_client.dart';
import 'package:meshvpn_ui/import_bundle_screen.dart';
import 'package:meshvpn_ui/local_api_client.dart';
import 'package:meshvpn_ui/local_api_import.dart';
import 'package:meshvpn_ui/local_api_transport.dart';
import 'package:meshvpn_ui/main.dart';
import 'package:meshvpn_ui/ui_theme.dart';

typedef _CapturedRequest = ({
  String rawJson,
  Map<String, Object?> json,
  Duration timeout,
  int? maxRequestBytes,
});

typedef _ImportHandler = Future<String> Function(_CapturedRequest request);

class _FakeImportTransport implements LocalApiTransport {
  _FakeImportTransport(this.handler);

  _ImportHandler handler;
  final List<_CapturedRequest> requests = <_CapturedRequest>[];

  @override
  Future<String> sendRequest(
    String requestJson, {
    Duration timeout = localApiDefaultFrameTimeout,
    int? maxRequestBytes,
  }) async {
    final decoded = jsonDecode(requestJson) as Map<String, Object?>;
    final req = (
      rawJson: requestJson,
      json: decoded,
      timeout: timeout,
      maxRequestBytes: maxRequestBytes,
    );
    requests.add(req);
    return handler(req);
  }
}

String _okImportResponse(
  String id, {
  required String kind,
  required String result,
  required int bundleSeq,
  String? bundleSoftExpiryAt,
  bool includeUnknownField = false,
}) {
  return jsonEncode(<String, Object?>{
    'v': localApiProtocolVersion,
    'id': id,
    'ok': true,
    'result': <String, Object?>{
      'kind': kind,
      'result': result,
      'bundle_seq': bundleSeq,
      if (bundleSoftExpiryAt != null)
        'bundle_soft_expiry_at': bundleSoftExpiryAt,
      if (includeUnknownField) 'future_optional_field': 'ignored',
    },
  });
}

String _errResponse(
  String id,
  String code,
  String message, {
  bool retryable = false,
  Map<String, Object?>? details,
}) {
  return jsonEncode(<String, Object?>{
    'v': localApiProtocolVersion,
    'id': id,
    'ok': false,
    'error': <String, Object?>{
      'code': code,
      'message': message,
      'retryable': retryable,
      if (details != null) 'details': details,
    },
  });
}

String _makeTestInviteUri(String token) {
  final payload = jsonEncode(<String, Object?>{
    'version': 1,
    'network_id':
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    'device_id': '64657669636531',
    'bundle_token': token,
    'authorities': <Map<String, Object?>>[
      <String, Object?>{'url': 'https://192.0.2.10:8443', 'webpki': true},
    ],
  });
  return 'meshvpn-invite:${base64Url.encode(utf8.encode(payload)).replaceAll('=', '')}';
}

String _text(WidgetTester tester, Key key) {
  final widget = tester.widget(find.byKey(key));
  if (widget is UiPill) return widget.label;
  return (widget as Text).data ?? '';
}

Future<void> _setNarrowWindow(WidgetTester tester) async {
  tester.view.devicePixelRatio = 1.0;
  tester.view.physicalSize = const Size(300, 720);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
}

Widget _wrapScreen({
  required LocalApiClient localApiClient,
  BundleFileReader? readBundleFile,
  BundleFilePicker? pickBundleFile,
  VoidCallback? onImportSuccess,
  Locale locale = const Locale('en'),
}) {
  return WidgetsApp(
    color: UiPalette.background,
    locale: locale,
    supportedLocales: AppStrings.supportedLocales,
    localeListResolutionCallback: AppStrings.resolveLocaleList,
    localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
      AppStrings.delegate,
      DefaultWidgetsLocalizations.delegate,
    ],
    pageRouteBuilder: <T>(RouteSettings settings, WidgetBuilder builder) {
      return PageRouteBuilder<T>(
        settings: settings,
        pageBuilder: (context, _, _) => builder(context),
      );
    },
    home: Directionality(
      textDirection: TextDirection.ltr,
      child: ColoredBox(
        color: UiPalette.background,
        child: SingleChildScrollView(
          child: ImportBundleScreen(
            enrollClient: EnrollClient(
              runProcess: (_, _, {stdinData}) async =>
                  ProcessResult(1, 0, '{}', ''),
            ),
            localApiClient: localApiClient,
            readBundleFile: readBundleFile,
            pickBundleFile: pickBundleFile,
            onImportSuccess: onImportSuccess,
          ),
        ),
      ),
    ),
  );
}

void main() {
  group('LocalApiClient import protocol', () {
    test('sends invite inline with 128 KiB cap and 60s timeout', () async {
      const token = 'IPC_INVITE_TOKEN_0123456789ABCDEF';
      final uri = _makeTestInviteUri(token);
      final transport = _FakeImportTransport((req) async {
        final id = req.json['id']! as String;
        return _okImportResponse(
          id,
          kind: LocalApiImportKind.invite,
          result: LocalApiImportOutcome.enrolled,
          bundleSeq: 12,
          bundleSoftExpiryAt: '2027-01-15T00:00:00Z',
          includeUnknownField: true,
        );
      });

      final client = LocalApiClient(transport: transport);
      final res = await client.importInvite('  $uri\n');

      expect(res.kind, LocalApiImportKind.invite);
      expect(res.result, LocalApiImportOutcome.enrolled);
      expect(res.bundleSeq, 12);
      expect(res.bundleSoftExpiryAt, '2027-01-15T00:00:00Z');
      expect(res.toString(), isNot(contains(token)));

      expect(transport.requests.length, 1);
      final req = transport.requests.single;
      expect(req.json['v'], 1);
      expect(req.json['cmd'], 'import');
      expect(req.timeout, localApiImportTimeout);
      expect(req.maxRequestBytes, localApiDefaultMaxRequestBytes);
      final params = req.json['params']! as Map<String, Object?>;
      expect(params['kind'], 'invite');
      expect(params['payload'], uri);
      expect(params.containsKey('replace'), isFalse);
    });

    test('passes replace: true when explicitly requested', () async {
      final transport = _FakeImportTransport((req) async {
        final id = req.json['id']! as String;
        return _errResponse(
          id,
          LocalApiErrorCode.unauthorized,
          'replace is not allowed over IPC',
        );
      });

      final client = LocalApiClient(transport: transport);
      await expectLater(
        client.importInvite('{"version":1}', replace: true),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.unauthorized),
        ),
      );
      final params = transport.requests.single.json['params']!
          as Map<String, Object?>;
      expect(params['replace'], isTrue);
    });

    test('sends bundle bytes as strict base64 with 12 MiB cap', () async {
      final rawBytes = Uint8List.fromList(<int>[0xA2, 0x01, 0x02, 0xFF, 0x00]);
      final expectedBase64 = base64Encode(rawBytes);
      final transport = _FakeImportTransport((req) async {
        final id = req.json['id']! as String;
        return _okImportResponse(
          id,
          kind: LocalApiImportKind.bundle,
          result: LocalApiImportOutcome.updated,
          bundleSeq: 43,
        );
      });

      final client = LocalApiClient(transport: transport);
      final res = await client.importBundleBytes(rawBytes);

      expect(res.kind, LocalApiImportKind.bundle);
      expect(res.result, LocalApiImportOutcome.updated);
      expect(res.bundleSeq, 43);
      expect(res.bundleSoftExpiryAt, isNull);

      final req = transport.requests.single;
      expect(req.json['cmd'], 'import');
      expect(req.timeout, localApiImportTimeout);
      expect(req.maxRequestBytes, localApiMaxBundleRequestBytes);
      final params = req.json['params']! as Map<String, Object?>;
      expect(params['kind'], 'bundle');
      expect(params['payload'], expectedBase64);
      expect(params.containsKey('replace'), isFalse);
    });

    test('accepts exact 8 MiB bundle under 12 MiB frame cap', () async {
      final bigBundle = Uint8List(localApiMaxBundleDecodedBytes);
      final transport = _FakeImportTransport((req) async {
        final id = req.json['id']! as String;
        expect(req.rawJson.length, lessThanOrEqualTo(localApiMaxBundleRequestBytes));
        return _okImportResponse(
          id,
          kind: LocalApiImportKind.bundle,
          result: LocalApiImportOutcome.notModified,
          bundleSeq: 99,
        );
      });

      final client = LocalApiClient(transport: transport);
      final res = await client.importBundleBytes(bigBundle);

      expect(res.result, LocalApiImportOutcome.notModified);
      expect(res.bundleSeq, 99);
      expect(
        transport.requests.single.maxRequestBytes,
        localApiMaxBundleRequestBytes,
      );
    });

    test('rejects oversized invite (>64 KiB) and bundle (>8 MiB) before sending',
        () async {
      var calls = 0;
      final transport = _FakeImportTransport((req) async {
        calls++;
        return _okImportResponse(
          req.json['id']! as String,
          kind: LocalApiImportKind.invite,
          result: LocalApiImportOutcome.enrolled,
          bundleSeq: 1,
        );
      });

      final client = LocalApiClient(transport: transport);
      final hugeInvite = 'x' * (localApiMaxInvitePayloadBytes + 1);
      await expectLater(
        client.importInvite(hugeInvite),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.payloadTooLarge),
        ),
      );

      final hugeBundle = Uint8List(localApiMaxBundleDecodedBytes + 1);
      await expectLater(
        client.importBundleBytes(hugeBundle),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.payloadTooLarge),
        ),
      );

      final hugeBase64 = 'A' * (((localApiMaxBundleDecodedBytes + 2) ~/ 3) * 4 + 4);
      await expectLater(
        client.importBundleBase64(hugeBase64),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.payloadTooLarge),
        ),
      );

      expect(calls, 0);
    });

    test('enforces strict standard base64 validation', () async {
      var calls = 0;
      final transport = _FakeImportTransport((req) async {
        calls++;
        return _okImportResponse(
          req.json['id']! as String,
          kind: LocalApiImportKind.bundle,
          result: LocalApiImportOutcome.updated,
          bundleSeq: 1,
        );
      });

      final client = LocalApiClient(transport: transport);
      for (final bad in const <String>[
        '',
        '   ',
        'YW\nJj',
        'YW Jj',
        'YW\tJj',
        'YWJ',
        'YR==', // non-zero trailing pad bits
        'YWJ=', // non-zero trailing pad bits
        '***=',
        'YWJj-',
      ]) {
        await expectLater(
          client.importBundleBase64(bad),
          throwsA(
            isA<LocalApiException>()
                .having((e) => e.code, 'code', LocalApiErrorCode.invalidInput),
          ),
          reason: 'Expected invalid_input for "$bad"',
        );
      }
      expect(calls, 0);

      // Valid canonical standard base64 (with optional outer whitespace) succeeds.
      final res = await client.importBundleBase64('  YQ==\n');
      expect(res.result, LocalApiImportOutcome.updated);
      expect(calls, 1);
    });

    test('scrubs echoed invite and bundle secrets from error messages',
        () async {
      const token = 'ECHOED_SECRET_TOKEN_XYZ987654321';
      const privKey = '1111aaaa2222bbbb3333cccc4444dddd';
      final uri = _makeTestInviteUri(token);
      const bundleB64 = 'AAECAwQFBgcICQoLDA0ODw==';

      final transport = _FakeImportTransport((req) async {
        final id = req.json['id']! as String;
        final params = req.json['params']! as Map<String, Object?>;
        if (params['kind'] == 'invite') {
          return _errResponse(
            id,
            LocalApiErrorCode.invalidInput,
            'rejected $uri token=$token "box_private_key":"$privKey"',
          );
        }
        return _errResponse(
          id,
          LocalApiErrorCode.invalidInput,
          'bad bundle $bundleB64',
        );
      });

      final client = LocalApiClient(transport: transport);

      await expectLater(
        client.importInvite(uri),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.invalidInput)
              .having((e) => e.message, 'message', isNot(contains(uri)))
              .having((e) => e.message, 'message', isNot(contains(token)))
              .having((e) => e.message, 'message', isNot(contains(privKey))),
        ),
      );

      await expectLater(
        client.importBundleBase64(bundleB64),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.invalidInput)
              .having((e) => e.message, 'message', isNot(contains(bundleB64))),
        ),
      );
    });

    test('rejects malformed import result payloads', () async {
      final transport = _FakeImportTransport((req) async {
        return jsonEncode(<String, Object?>{
          'v': localApiProtocolVersion,
          'id': req.json['id']! as String,
          'ok': true,
          'result': <String, Object?>{
            'kind': 'invite',
            'result': 'bogus',
            'bundle_seq': 1,
          },
        });
      });

      final client = LocalApiClient(transport: transport);
      await expectLater(
        client.importInvite('{"version":1}'),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.protocolError),
        ),
      );
    });
  });

  group('Bundle file reading helper', () {
    test('normalizes quotes and file:// URIs and rejects remote hosts', () {
      expect(normalizeLocalFilePath('  "/tmp/a.bundle"  '), '/tmp/a.bundle');
      expect(normalizeLocalFilePath("'/tmp/b.bundle'"), '/tmp/b.bundle');
      expect(
        normalizeLocalFilePath('file:///tmp/my%20bundle.bin'),
        Platform.isWindows ? r'\tmp\my bundle.bin' : '/tmp/my bundle.bin',
      );
      expect(
        () => normalizeLocalFilePath('file://evil.example/share/a.bundle'),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.invalidInput),
        ),
      );
      expect(
        () => normalizeLocalFilePath('   '),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.invalidInput),
        ),
      );
    });

    test('reads regular file bytes and rejects missing, empty, dir, oversized',
        () async {
      final dir = Directory.systemTemp.createTempSync('meshvpn_import_test_');
      addTearDown(() => dir.deleteSync(recursive: true));

      final validFile = File('${dir.path}/secret-name.bundle')
        ..writeAsBytesSync(<int>[1, 2, 3, 4]);
      final bytes = await readLocalBundleFile(validFile.path);
      expect(bytes, Uint8List.fromList(<int>[1, 2, 3, 4]));

      final missingPath = '${dir.path}/does-not-exist-secret.bundle';
      await expectLater(
        readLocalBundleFile(missingPath),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.invalidInput)
              .having((e) => e.message, 'message', isNot(contains(missingPath))),
        ),
      );

      final emptyFile = File('${dir.path}/empty.bundle')..writeAsBytesSync(<int>[]);
      await expectLater(
        readLocalBundleFile(emptyFile.path),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.invalidInput),
        ),
      );

      await expectLater(
        readLocalBundleFile(dir.path),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.invalidInput),
        ),
      );

      final smallCapFile = File('${dir.path}/big.bundle')
        ..writeAsBytesSync(<int>[1, 2, 3, 4, 5]);
      await expectLater(
        readLocalBundleFile(smallCapFile.path, maxBytes: 4),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.payloadTooLarge),
        ),
      );
    });
  });

  group('Native file dialog helper', () {
    test('invokes openFile and handles path, cancel, missing, and error',
        () async {
      final binding = TestWidgetsFlutterBinding.ensureInitialized();
      const channel = MethodChannel('meshvpn/file_dialog_test');
      addTearDown(
        () => binding.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null),
      );

      String? seenMethod;
      binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        (MethodCall call) async {
          seenMethod = call.method;
          return '/tmp/chosen.bundle';
        },
      );
      expect(await pickLocalBundleFile(channel: channel), '/tmp/chosen.bundle');
      expect(seenMethod, 'openFile');

      binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        (MethodCall call) async => null,
      );
      expect(await pickLocalBundleFile(channel: channel), isNull);

      binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        (MethodCall call) async {
          throw PlatformException(code: 'unavailable', message: 'no dialog');
        },
      );
      expect(await pickLocalBundleFile(channel: channel), isNull);

      binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, null);
      expect(await pickLocalBundleFile(channel: channel), isNull);
    });
  });

  group('ImportBundleScreen IPC widget tests', () {
    testWidgets('pastes invite, sends inline, clears secret immediately',
        (WidgetTester tester) async {
      const token = 'WIDGET_IPC_SECRET_0123456789ABCD';
      final uri = _makeTestInviteUri(token);
      final completer = Completer<String>();
      String? pendingId;
      var refreshed = 0;

      final transport = _FakeImportTransport((req) {
        pendingId = req.json['id']! as String;
        return completer.future;
      });
      final api = LocalApiClient(transport: transport);

      await tester.pumpWidget(
        _wrapScreen(
          localApiClient: api,
          onImportSuccess: () => refreshed++,
        ),
      );

      final initialEditable = tester.widget<EditableText>(
        find.byKey(const Key('ipc_import_invite_input')),
      );
      expect(initialEditable.obscureText, isTrue);

      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_reveal_toggle')),
      );
      await tester.tap(find.byKey(const Key('ipc_import_reveal_toggle')));
      await tester.pump();
      expect(
        tester
            .widget<EditableText>(
              find.byKey(const Key('ipc_import_invite_input')),
            )
            .obscureText,
        isFalse,
      );

      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_invite_input')),
      );
      await tester.enterText(
        find.byKey(const Key('ipc_import_invite_input')),
        uri,
      );
      await tester.pump();
      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_submit_button')),
      );
      await tester.tap(find.byKey(const Key('ipc_import_submit_button')));
      await tester.pump();

      // Input is cleared and re-obscured BEFORE the IPC call even completes.
      final inFlightEditable = tester.widget<EditableText>(
        find.byKey(const Key('ipc_import_invite_input')),
      );
      expect(inFlightEditable.controller.text, isEmpty);
      expect(inFlightEditable.obscureText, isTrue);
      expect(find.text(AppStrings.en.ipcImportSubmitBusy), findsOneWidget);

      completer.complete(
        _okImportResponse(
          pendingId!,
          kind: LocalApiImportKind.invite,
          result: LocalApiImportOutcome.enrolled,
          bundleSeq: 7,
          bundleSoftExpiryAt: '2027-02-01T00:00:00Z',
        ),
      );
      await tester.pumpAndSettle();

      expect(refreshed, 1);
      expect(
        _text(tester, const Key('ipc_import_result_title')),
        AppStrings.en.ipcImportSuccessTitle,
      );
      expect(_text(tester, const Key('ipc_import_result_seq')), '7');
      expect(
        _text(tester, const Key('ipc_import_result_expiry')),
        '2027-02-01T00:00:00Z',
      );
      expect(
        _text(tester, const Key('ipc_import_result_outcome')),
        AppStrings.en.ipcImportOutcomeLabel('enrolled'),
      );
    });

    testWidgets('sends bundle file contents as base64 and never sends the path',
        (WidgetTester tester) async {
      const secretPath = '/home/user/private-dir/my-network.bundle';
      final bundleBytes = Uint8List.fromList(<int>[0xCA, 0xFE, 0xBA, 0xBE]);
      final expectedBase64 = base64Encode(bundleBytes);
      String? readPath;

      final transport = _FakeImportTransport((req) async {
        final id = req.json['id']! as String;
        return _okImportResponse(
          id,
          kind: LocalApiImportKind.bundle,
          result: LocalApiImportOutcome.updated,
          bundleSeq: 19,
        );
      });
      final api = LocalApiClient(transport: transport);

      await tester.pumpWidget(
        _wrapScreen(
          localApiClient: api,
          readBundleFile: (path) async {
            readPath = path;
            return bundleBytes;
          },
        ),
      );

      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_mode_bundle_file_button')),
      );
      await tester.tap(find.byKey(const Key('ipc_import_mode_bundle_file_button')));
      await tester.pumpAndSettle();

      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_bundle_file_input')),
      );
      await tester.enterText(
        find.byKey(const Key('ipc_import_bundle_file_input')),
        secretPath,
      );
      await tester.pump();
      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_submit_button')),
      );
      await tester.tap(find.byKey(const Key('ipc_import_submit_button')));
      await tester.pumpAndSettle();

      expect(readPath, secretPath);
      expect(transport.requests.length, 1);
      final req = transport.requests.single;
      expect(req.rawJson, isNot(contains(secretPath)));
      expect(req.rawJson, isNot(contains('private-dir')));
      expect(req.rawJson, isNot(contains('my-network.bundle')));
      expect(req.maxRequestBytes, localApiMaxBundleRequestBytes);
      final params = req.json['params']! as Map<String, Object?>;
      expect(params['kind'], 'bundle');
      expect(params['payload'], expectedBase64);

      expect(
        tester
            .widget<EditableText>(
              find.byKey(const Key('ipc_import_bundle_file_input')),
            )
            .controller
            .text,
        isEmpty,
      );
      expect(_text(tester, const Key('ipc_import_result_seq')), '19');
    });

    testWidgets(
        'chooses bundle file path via injectable picker and preserves fallback on cancel',
        (WidgetTester tester) async {
      const pickedPath = '/home/user/selected.bundle';
      const fallbackPath = '/home/user/manual.bundle';
      final bundleBytes = Uint8List.fromList(<int>[0x01, 0x02, 0x03]);
      final responses = <String?>[pickedPath, null];
      var pickCalls = 0;
      String? readPath;

      final transport = _FakeImportTransport((req) async {
        final id = req.json['id']! as String;
        return _okImportResponse(
          id,
          kind: LocalApiImportKind.bundle,
          result: LocalApiImportOutcome.updated,
          bundleSeq: 21,
        );
      });
      final api = LocalApiClient(transport: transport);

      await tester.pumpWidget(
        _wrapScreen(
          localApiClient: api,
          pickBundleFile: () async => responses[pickCalls++],
          readBundleFile: (path) async {
            readPath = path;
            return bundleBytes;
          },
        ),
      );

      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_mode_bundle_file_button')),
      );
      await tester.tap(find.byKey(const Key('ipc_import_mode_bundle_file_button')));
      await tester.pumpAndSettle();

      expect(
        find.text(AppStrings.en.ipcImportChooseFileAction),
        findsOneWidget,
      );
      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_choose_file_button')),
      );
      await tester.tap(find.byKey(const Key('ipc_import_choose_file_button')));
      await tester.pumpAndSettle();

      expect(pickCalls, 1);
      expect(
        tester
            .widget<EditableText>(
              find.byKey(const Key('ipc_import_bundle_file_input')),
            )
            .controller
            .text,
        pickedPath,
      );

      // Cancelling leaves an existing pasted path intact.
      await tester.enterText(
        find.byKey(const Key('ipc_import_bundle_file_input')),
        fallbackPath,
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('ipc_import_choose_file_button')));
      await tester.pumpAndSettle();

      expect(pickCalls, 2);
      expect(
        tester
            .widget<EditableText>(
              find.byKey(const Key('ipc_import_bundle_file_input')),
            )
            .controller
            .text,
        fallbackPath,
      );

      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_submit_button')),
      );
      await tester.tap(find.byKey(const Key('ipc_import_submit_button')));
      await tester.pumpAndSettle();

      expect(readPath, fallbackPath);
      expect(transport.requests.single.rawJson, isNot(contains(fallbackPath)));
      expect(_text(tester, const Key('ipc_import_result_seq')), '21');
    });

    testWidgets('shows every refusal code clearly and clears secret on error',
        (WidgetTester tester) async {
      final cases = <({
        String code,
        String expectedTitle,
        bool isTransportThrow,
        bool retryable,
      })>[
        (
          code: LocalApiErrorCode.alreadyEnrolled,
          expectedTitle: AppStrings.en.ipcImportErrAlreadyEnrolledTitle,
          isTransportThrow: false,
          retryable: false,
        ),
        (
          code: LocalApiErrorCode.notEnrolled,
          expectedTitle: AppStrings.en.ipcImportErrNotEnrolledTitle,
          isTransportThrow: false,
          retryable: false,
        ),
        (
          code: LocalApiErrorCode.staleBundle,
          expectedTitle: AppStrings.en.ipcImportErrStaleBundleTitle,
          isTransportThrow: false,
          retryable: false,
        ),
        (
          code: LocalApiErrorCode.invalidInput,
          expectedTitle: AppStrings.en.ipcImportErrInvalidInputTitle,
          isTransportThrow: false,
          retryable: false,
        ),
        (
          code: LocalApiErrorCode.busy,
          expectedTitle: AppStrings.en.ipcImportErrBusyTitle,
          isTransportThrow: false,
          retryable: true,
        ),
        (
          code: LocalApiErrorCode.timeout,
          expectedTitle: AppStrings.en.ipcImportErrTimeoutTitle,
          isTransportThrow: true,
          retryable: true,
        ),
        (
          code: LocalApiErrorCode.unauthorized,
          expectedTitle: AppStrings.en.ipcImportErrUnauthorizedTitle,
          isTransportThrow: false,
          retryable: false,
        ),
        (
          code: LocalApiErrorCode.permissionDenied,
          expectedTitle: AppStrings.en.ipcImportErrPermissionDeniedTitle,
          isTransportThrow: true,
          retryable: false,
        ),
        (
          code: LocalApiErrorCode.notRunning,
          expectedTitle: AppStrings.en.ipcImportErrNotRunningTitle,
          isTransportThrow: true,
          retryable: false,
        ),
      ];

      const token = 'REFUSAL_SECRET_TOKEN_AABBCCDDEEFF';
      final uri = _makeTestInviteUri(token);

      for (final c in cases) {
        final transport = _FakeImportTransport((req) async {
          if (c.isTransportThrow) {
            throw LocalApiException(
              code: c.code,
              message: 'transport error ${c.code} $token',
              retryable: c.retryable,
            );
          }
          return _errResponse(
            req.json['id']! as String,
            c.code,
            'refused ${c.code} $token',
            retryable: c.retryable,
          );
        });
        final api = LocalApiClient(transport: transport);

        await tester.pumpWidget(_wrapScreen(localApiClient: api));
        await tester.ensureVisible(
          find.byKey(const Key('ipc_import_invite_input')),
        );
        await tester.enterText(
          find.byKey(const Key('ipc_import_invite_input')),
          uri,
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(const Key('ipc_import_submit_button')),
        );
        await tester.tap(find.byKey(const Key('ipc_import_submit_button')));
        await tester.pumpAndSettle();

        expect(
          _text(tester, const Key('ipc_import_error_title')),
          c.expectedTitle,
          reason: 'Title mismatch for ${c.code}',
        );
        expect(
          _text(tester, const Key('ipc_import_error_code')),
          c.code,
        );
        expect(
          find.byKey(const Key('ipc_import_error_retryable')),
          c.retryable ? findsOneWidget : findsNothing,
        );
        expect(
          _text(tester, const Key('ipc_import_error_detail')),
          isNot(contains(token)),
        );
        expect(
          tester
              .widget<EditableText>(
                find.byKey(const Key('ipc_import_invite_input')),
              )
              .controller
              .text,
          isEmpty,
        );
      }
    });

    testWidgets('renders Russian refusal card on narrow window without overflow',
        (WidgetTester tester) async {
      await _setNarrowWindow(tester);
      final transport = _FakeImportTransport((req) async {
        return _errResponse(
          req.json['id']! as String,
          LocalApiErrorCode.alreadyEnrolled,
          'already enrolled',
        );
      });
      final api = LocalApiClient(transport: transport);

      await tester.pumpWidget(
        _wrapScreen(localApiClient: api, locale: const Locale('ru')),
      );
      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_invite_input')),
      );
      await tester.enterText(
        find.byKey(const Key('ipc_import_invite_input')),
        'meshvpn-invite:ZmFrZQ',
      );
      await tester.pump();
      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_submit_button')),
      );
      await tester.tap(find.byKey(const Key('ipc_import_submit_button')));
      await tester.pumpAndSettle();

      expect(
        _text(tester, const Key('ipc_import_error_title')),
        AppStrings.ru.ipcImportErrAlreadyEnrolledTitle,
      );
      expect(
        _text(tester, const Key('ipc_import_error_code')),
        LocalApiErrorCode.alreadyEnrolled,
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets('MeshVpnApp wires LocalApiVpnClient into ImportBundleScreen',
        (WidgetTester tester) async {
      var statusCalls = 0;
      var importCalls = 0;
      final transport = _FakeImportTransport((req) async {
        final id = req.json['id']! as String;
        if (req.json['cmd'] == 'status') {
          statusCalls++;
          return jsonEncode(<String, Object?>{
            'v': localApiProtocolVersion,
            'id': id,
            'ok': true,
            'result': <String, Object?>{
              'state': 'stopped',
              'pid': 42,
              'running': false,
              'uptime_seconds': 0,
              'server': '',
              'transport': '',
              'last_error': '',
              'bundle_seq': importCalls > 0 ? 5 : 0,
            },
          });
        }
        importCalls++;
        return _okImportResponse(
          id,
          kind: LocalApiImportKind.bundle,
          result: LocalApiImportOutcome.updated,
          bundleSeq: 5,
        );
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(
          client: client,
          initialPage: AppPage.importBundle,
          locale: const Locale('en'),
        ),
      );
      await tester.runAsync(client.refresh);
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('ipc_import_card')), findsOneWidget);
      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_mode_bundle_base64_button')),
      );
      await tester.tap(
        find.byKey(const Key('ipc_import_mode_bundle_base64_button')),
      );
      await tester.pumpAndSettle();
      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_bundle_base64_input')),
      );
      await tester.enterText(
        find.byKey(const Key('ipc_import_bundle_base64_input')),
        'YQ==',
      );
      await tester.pump();
      await tester.ensureVisible(
        find.byKey(const Key('ipc_import_submit_button')),
      );
      await tester.tap(find.byKey(const Key('ipc_import_submit_button')));
      await tester.pumpAndSettle();

      expect(importCalls, 1);
      expect(statusCalls, greaterThanOrEqualTo(2));
      expect(_text(tester, const Key('ipc_import_result_seq')), '5');
    });
  });

  group('ImportBundleScreen fake client compatibility', () {
    testWidgets('hides IPC card when no localApiClient is provided',
        (WidgetTester tester) async {
      final client = FakeVpnClient();
      addTearDown(client.dispose);
      await tester.pumpWidget(
        MeshVpnApp(
          client: client,
          initialPage: AppPage.importBundle,
          locale: const Locale('en'),
        ),
      );
      expect(find.byKey(const Key('ipc_import_card')), findsNothing);
      expect(find.byKey(const Key('import_title')), findsOneWidget);
    });
  });
}
