import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/error_guidance.dart';
import 'package:meshvpn_ui/local_api_client.dart';
import 'package:meshvpn_ui/local_api_transport.dart';
import 'package:meshvpn_ui/main.dart';
import 'package:meshvpn_ui/ui_theme.dart';

typedef _RequestHandler = Future<String> Function(
  Map<String, Object?> request,
);

class _FakeLocalApiTransport implements LocalApiTransport {
  _FakeLocalApiTransport(this.handler);

  _RequestHandler handler;
  final List<Map<String, Object?>> requests = <Map<String, Object?>>[];

  @override
  Future<String> sendRequest(
    String requestJson, {
    Duration timeout = localApiDefaultFrameTimeout,
    int? maxRequestBytes,
  }) async {
    final decoded = jsonDecode(requestJson) as Map<String, Object?>;
    requests.add(decoded);
    return handler(decoded);
  }
}

String _okResponse(String id, Map<String, Object?> result) {
  return jsonEncode(<String, Object?>{
    'v': localApiProtocolVersion,
    'id': id,
    'ok': true,
    'result': result,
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
  group('Local API framing and error mapping', () {
    test('encodes 4-byte big-endian length prefix and decodes fragmented input',
        () {
      const payload = '{"v":1,"id":"req-1","ok":true,"result":{}}';
      final frame = encodeLocalApiFrame(payload);
      final header = ByteData.sublistView(frame, 0, localApiFrameHeaderBytes);
      expect(
        header.getUint32(0, Endian.big),
        utf8.encode(payload).length,
      );

      final singleReader = LocalApiFrameReader();
      expect(singleReader.addChunk(frame), payload);
      expect(singleReader.isDone, isTrue);

      final fragReader = LocalApiFrameReader();
      String? result;
      for (var i = 0; i < frame.length; i++) {
        result = fragReader.addChunk(Uint8List.fromList(<int>[frame[i]]));
        if (i < frame.length - 1) {
          expect(result, isNull);
        }
      }
      expect(result, payload);
    });

    test('rejects zero-length, oversized, trailing bytes, and invalid UTF-8',
        () {
      expect(
        () => encodeLocalApiFrame(''),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.invalidRequest),
        ),
      );
      expect(
        () => encodeLocalApiFrame('{"a":"bbbb"}', maxBytes: 4),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.payloadTooLarge),
        ),
      );

      final zeroReader = LocalApiFrameReader();
      expect(
        () => zeroReader.addChunk(Uint8List.fromList(<int>[0, 0, 0, 0])),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.protocolError),
        ),
      );

      final bigReader = LocalApiFrameReader(maxBytes: 8);
      expect(
        () => bigReader.addChunk(Uint8List.fromList(<int>[0, 0, 0, 9])),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.payloadTooLarge),
        ),
      );

      final trailingReader = LocalApiFrameReader();
      final validFrame = encodeLocalApiFrame('{}');
      final withTrailing = Uint8List(validFrame.length + 1)
        ..setRange(0, validFrame.length, validFrame)
        ..[validFrame.length] = 0x20;
      expect(
        () => trailingReader.addChunk(withTrailing),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.protocolError),
        ),
      );

      final badUtf8Reader = LocalApiFrameReader();
      expect(
        () => badUtf8Reader.addChunk(
          Uint8List.fromList(<int>[0, 0, 0, 2, 0xff, 0xfe]),
        ),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.protocolError),
        ),
      );
    });

    test('maps Linux socket errno codes accurately', () {
      expect(
        mapLinuxSocketError(13, defaultLinuxSocketPath, 'Permission denied')
            .isPermissionDenied,
        isTrue,
      );
      expect(
        mapLinuxSocketError(1, defaultLinuxSocketPath, 'Operation not permitted')
            .isPermissionDenied,
        isTrue,
      );
      expect(
        mapLinuxSocketError(2, defaultLinuxSocketPath, 'No such file')
            .isAgentNotRunning,
        isTrue,
      );
      expect(
        mapLinuxSocketError(111, defaultLinuxSocketPath, 'Connection refused')
            .isAgentNotRunning,
        isTrue,
      );
      expect(
        mapLinuxSocketError(104, defaultLinuxSocketPath, 'Reset')
            .isUnavailable,
        isTrue,
      );
    });

    test('rejects symlink and regular file in validateSocketPathSafety', () {
      final dir = Directory.systemTemp.createTempSync('meshvpn_ui_test_');
      addTearDown(() => dir.deleteSync(recursive: true));

      final regular = File('${dir.path}/agent.sock')..writeAsStringSync('x');
      expect(
        () => validateSocketPathSafety(regular.path),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.unavailable),
        ),
      );

      final link = Link('${dir.path}/link.sock')..createSync(regular.path);
      expect(
        () => validateSocketPathSafety(link.path),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.unavailable),
        ),
      );
    }, skip: !Platform.isLinux);

    test('Windows pipe transport maps MissingPluginException to unavailable',
        () async {
      final binding = TestWidgetsFlutterBinding.ensureInitialized();
      const channel = MethodChannel('meshvpn/localapi_test_missing');
      binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, null);

      final transport = WindowsPipeLocalApiTransport(channel: channel);
      await expectLater(
        transport.sendRequest('{"v":1,"id":"req-1","cmd":"status","params":{}}'),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.unavailable),
        ),
      );
    });
  });

  group('LocalApiClient protocol', () {
    test('sends v1 status, ignores unknown fields, and handles connect/disconnect',
        () async {
      final transport = _FakeLocalApiTransport((req) async {
        final id = req['id']! as String;
        final cmd = req['cmd']! as String;
        if (cmd == 'status') {
          return _okResponse(id, <String, Object?>{
            'state': 'connected',
            'mode': 'tun',
            'pid': 777,
            'running': true,
            'uptime_seconds': 42,
            'server': 'entry-a',
            'exit': 'exit-b',
            'transport': 'reality-vision',
            'path_state': 'healthy',
            'last_error': '',
            'api_min': 1,
            'api_max': 1,
            'future_optional_field': 'ignored',
          });
        }
        return _okResponse(id, <String, Object?>{
          'accepted': true,
          'status': <String, Object?>{
            'state': cmd == 'disconnect' ? 'stopping' : 'starting',
            'running': true,
            'uptime_seconds': 0,
            'server': '',
            'transport': '',
            'last_error': '',
          },
        });
      });

      final client = LocalApiClient(transport: transport);
      final status = await client.status();
      expect(status.state, 'connected');
      expect(status.pid, 777);
      expect(status.running, isTrue);
      expect(status.formattedPath, 'entry-a -> exit-b');

      final disc = await client.disconnect();
      expect(disc.accepted, isTrue);
      expect(disc.status.state, 'stopping');

      final conn = await client.connect();
      expect(conn.accepted, isTrue);
      expect(conn.status.state, 'starting');

      expect(transport.requests.length, 3);
      for (final req in transport.requests) {
        expect(req['v'], 1);
        expect(req['params'], isA<Map<String, Object?>>());
      }
      expect(transport.requests[0]['cmd'], 'status');
      expect(transport.requests[1]['cmd'], 'disconnect');
      expect(transport.requests[2]['cmd'], 'connect');
    });

    test('maps wire error responses and rejects mismatched correlation id',
        () async {
      final transport = _FakeLocalApiTransport((req) async {
        final id = req['id']! as String;
        if (req['cmd'] == 'connect') {
          return _errResponse(
            id,
            LocalApiErrorCode.notEnrolled,
            'device is not enrolled\ntoken=secret123',
          );
        }
        return _okResponse('wrong-id', <String, Object?>{'state': 'stopped'});
      });

      final client = LocalApiClient(transport: transport);
      await expectLater(
        client.connect(),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.notEnrolled)
              .having((e) => e.message, 'message', isNot(contains('secret123'))),
        ),
      );
      await expectLater(
        client.status(),
        throwsA(
          isA<LocalApiException>()
              .having((e) => e.code, 'code', LocalApiErrorCode.protocolError),
        ),
      );
    });
  });

  group('LocalApiVpnClient', () {
    test('uses API for status, disconnect to idle stopped, then connect back',
        () async {
      var cliCalls = 0;
      var agentState = 'connected';
      var agentRunning = true;

      final transport = _FakeLocalApiTransport((req) async {
        final id = req['id']! as String;
        final cmd = req['cmd']! as String;
        if (cmd == 'disconnect') {
          agentState = 'stopped';
          agentRunning = false;
          return _okResponse(id, <String, Object?>{
            'accepted': true,
            'status': <String, Object?>{
              'state': 'stopping',
              'pid': 100,
              'running': true,
              'uptime_seconds': 0,
              'server': '',
              'transport': '',
              'last_error': '',
            },
          });
        }
        if (cmd == 'connect') {
          agentState = 'connected';
          agentRunning = true;
          return _okResponse(id, <String, Object?>{
            'accepted': true,
            'status': <String, Object?>{
              'state': 'starting',
              'pid': 100,
              'running': true,
              'uptime_seconds': 0,
              'server': '',
              'transport': '',
              'last_error': '',
            },
          });
        }
        return _okResponse(id, <String, Object?>{
          'state': agentState,
          'mode': 'tun',
          'pid': 100,
          'running': agentRunning,
          'uptime_seconds': agentRunning ? 30 : 0,
          'server': agentRunning ? 'entry-a' : '',
          'transport': agentRunning ? 'reality-vision' : '',
          'last_error': '',
          'api_min': 1,
          'api_max': 1,
        });
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
        fallbackClientFactory: (path) => CliVpnClient(
          binaryPath: path,
          autoStart: false,
          runProcess: (_, _) async {
            cliCalls++;
            return ProcessResult(1, 0, '{"state":"stopped"}', '');
          },
        ),
      );
      addTearDown(client.dispose);

      await client.refresh();
      expect(client.mode, LocalApiSourceMode.api);
      expect(client.canControl, isTrue);
      expect(client.currentStatus.state, 'connected');
      expect(cliCalls, 0);

      await client.disconnect();
      expect(client.currentStatus.state, 'stopping');

      await client.refresh();
      expect(client.mode, LocalApiSourceMode.api);
      expect(client.canControl, isTrue);
      expect(client.currentStatus.state, 'stopped');
      expect(client.currentStatus.running, isFalse);

      await client.connect();
      expect(client.currentStatus.state, 'starting');

      await client.refresh();
      expect(client.currentStatus.state, 'connected');
      expect(client.currentStatus.running, isTrue);
      expect(cliCalls, 0);
    });

    test('falls back to CLI only when API is unavailable or unsupported',
        () async {
      var cliCalls = 0;
      final transport = _FakeLocalApiTransport((_) async {
        throw const LocalApiException(
          code: LocalApiErrorCode.unavailable,
          message: 'localapi: unavailable',
        );
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
        fallbackClientFactory: (path) => CliVpnClient(
          binaryPath: path,
          autoStart: false,
          runProcess: (_, _) async {
            cliCalls++;
            return ProcessResult(
              1,
              0,
              '{"state":"connected","running":true,"server":"entry-cli"}',
              '',
            );
          },
        ),
      );
      addTearDown(client.dispose);

      await client.refresh();
      expect(client.mode, LocalApiSourceMode.cliFallback);
      expect(client.canControl, isFalse);
      expect(client.controlDisabledReason, CliVpnClient.readOnlyReason);
      expect(client.currentStatus.server, 'entry-cli');
      expect(cliCalls, 1);

      transport.handler = (req) async => _errResponse(
            req['id']! as String,
            LocalApiErrorCode.unsupported,
            'unsupported',
          );
      await client.refresh();
      expect(client.mode, LocalApiSourceMode.cliFallback);
      expect(client.canControl, isFalse);
      expect(
        client.controlDisabledReason,
        LocalApiVpnClient.apiUnsupportedReason,
      );
      expect(cliCalls, 2);
    });

    test('permission denied does not fall back to CLI and names meshvpn group',
        () async {
      var cliCalls = 0;
      final transport = _FakeLocalApiTransport((_) async {
        throw const LocalApiException(
          code: LocalApiErrorCode.permissionDenied,
          message:
              'localapi: permission denied (user is not in the meshvpn group)',
        );
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
        fallbackClientFactory: (path) => CliVpnClient(
          binaryPath: path,
          autoStart: false,
          runProcess: (_, _) async {
            cliCalls++;
            return ProcessResult(1, 0, '{"state":"stopped"}', '');
          },
        ),
      );
      addTearDown(client.dispose);

      await client.refresh();
      expect(client.mode, LocalApiSourceMode.permissionDenied);
      expect(client.canControl, isFalse);
      expect(client.controlDisabledReason, contains('meshvpn'));
      expect(client.currentStatus.state, 'error');
      expect(client.currentStatus.lastError, contains('meshvpn group'));
      expect(cliCalls, 0);
    });

    test('agent not running reports clearly and recovers when agent starts',
        () async {
      var running = false;
      final transport = _FakeLocalApiTransport((req) async {
        if (!running) {
          throw const LocalApiException(
            code: LocalApiErrorCode.notRunning,
            message: 'localapi: agent is not running (/run/meshvpn/agent.sock)',
          );
        }
        return _okResponse(req['id']! as String, <String, Object?>{
          'state': 'stopped',
          'pid': 200,
          'running': false,
          'uptime_seconds': 0,
          'server': '',
          'transport': '',
          'last_error': '',
        });
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
        fallbackClientFactory: (path) => CliVpnClient(
          binaryPath: path,
          autoStart: false,
          runProcess: (_, _) async => ProcessResult(
            1,
            0,
            '{"state":"stopped","running":false}',
            '',
          ),
        ),
      );
      addTearDown(client.dispose);

      await client.refresh();
      expect(client.mode, LocalApiSourceMode.notRunning);
      expect(client.canControl, isFalse);
      expect(
        client.controlDisabledReason,
        LocalApiVpnClient.agentNotRunningReason,
      );
      expect(
        classifyErrorText(client.currentStatus.lastError),
        ErrorKind.agentNotRunning,
      );

      running = true;
      await client.refresh();
      expect(client.mode, LocalApiSourceMode.api);
      expect(client.canControl, isTrue);
      expect(client.controlDisabledReason, isNull);
      expect(client.currentStatus.lastError, isEmpty);
    });

    test('reports refused connect errors clearly', () async {
      var errorCode = LocalApiErrorCode.notEnrolled;
      final transport = _FakeLocalApiTransport((req) async {
        final id = req['id']! as String;
        if (req['cmd'] == 'status') {
          return _okResponse(id, <String, Object?>{
            'state': 'stopped',
            'pid': 300,
            'running': false,
            'uptime_seconds': 0,
            'server': '',
            'transport': '',
            'last_error': '',
          });
        }
        return _errResponse(id, errorCode, 'refused');
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
      );
      addTearDown(client.dispose);

      await client.refresh();

      await expectLater(
        client.connect(),
        throwsA(
          isA<LocalApiException>().having(
            (e) => classifyErrorText(e.toString()),
            'kind',
            ErrorKind.notEnrolled,
          ),
        ),
      );

      errorCode = LocalApiErrorCode.busy;
      await expectLater(
        client.connect(),
        throwsA(
          isA<LocalApiException>().having(
            (e) => classifyErrorText(e.toString()),
            'kind',
            ErrorKind.connectRefused,
          ),
        ),
      );

      errorCode = LocalApiErrorCode.unsupported;
      await expectLater(
        client.connect(),
        throwsA(
          isA<LocalApiException>().having(
            (e) => e.toString(),
            'message',
            contains('not supported'),
          ),
        ),
      );
    });
  });

  group('StatusScreen with fake local API', () {
    testWidgets('disconnect leaves agent idle and connect restarts tunnel',
        (WidgetTester tester) async {
      var state = 'connected';
      var running = true;
      final transport = _FakeLocalApiTransport((req) async {
        final id = req['id']! as String;
        final cmd = req['cmd']! as String;
        if (cmd == 'disconnect') {
          state = 'stopped';
          running = false;
          return _okResponse(id, <String, Object?>{
            'accepted': true,
            'status': <String, Object?>{
              'state': 'stopped',
              'pid': 42,
              'running': false,
              'uptime_seconds': 0,
              'server': '',
              'transport': '',
              'last_error': '',
            },
          });
        }
        if (cmd == 'connect') {
          state = 'connected';
          running = true;
          return _okResponse(id, <String, Object?>{
            'accepted': true,
            'status': <String, Object?>{
              'state': 'connected',
              'pid': 42,
              'running': true,
              'uptime_seconds': 1,
              'server': 'entry-a',
              'transport': 'reality-vision',
              'last_error': '',
            },
          });
        }
        return _okResponse(id, <String, Object?>{
          'state': state,
          'pid': 42,
          'running': running,
          'uptime_seconds': running ? 10 : 0,
          'server': running ? 'entry-a' : '',
          'transport': running ? 'reality-vision' : '',
          'last_error': '',
        });
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );
      await tester.runAsync(client.refresh);
      await tester.pumpAndSettle();

      expect(_text(tester, const Key('status_state_value')), 'connected');
      expect(find.text('Disconnect'), findsOneWidget);

      await tester.tap(find.byKey(const Key('connect_disconnect_button')));
      await tester.pumpAndSettle();

      expect(_text(tester, const Key('status_state_value')), 'stopped');
      expect(find.text('Connect'), findsOneWidget);
      expect(find.byKey(const Key('control_disabled_reason')), findsNothing);

      await tester.tap(find.byKey(const Key('connect_disconnect_button')));
      await tester.pumpAndSettle();

      expect(_text(tester, const Key('status_state_value')), 'connected');
      expect(find.text('Disconnect'), findsOneWidget);
    });

    testWidgets('refused connect stays visible across identical idle polls',
        (WidgetTester tester) async {
      final transport = _FakeLocalApiTransport((req) async {
        final id = req['id']! as String;
        if (req['cmd'] == 'connect') {
          return _errResponse(
            id,
            LocalApiErrorCode.busy,
            'another state transition is in progress',
          );
        }
        return _okResponse(id, <String, Object?>{
          'state': 'stopped',
          'pid': 42,
          'running': false,
          'uptime_seconds': 0,
          'server': '',
          'transport': '',
          'last_error': '',
        });
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );
      await tester.runAsync(client.refresh);
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('connect_disconnect_button')));
      await tester.pumpAndSettle();

      expect(
        _text(tester, const Key('guidance_title')),
        'Agent refused the request',
      );
      expect(
        _text(tester, const Key('status_last_error_value')),
        contains('connect refused'),
      );

      // An identical stopped poll must not erase the refusal immediately.
      await tester.runAsync(client.refresh);
      await tester.pumpAndSettle();

      expect(
        _text(tester, const Key('guidance_title')),
        'Agent refused the request',
      );
    });

    testWidgets('shows permission denied guidance for meshvpn group in EN and RU',
        (WidgetTester tester) async {
      final transport = _FakeLocalApiTransport((_) async {
        throw const LocalApiException(
          code: LocalApiErrorCode.permissionDenied,
          message:
              'localapi: permission denied (user is not in the meshvpn group)',
        );
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );
      await tester.runAsync(client.refresh);
      await tester.pumpAndSettle();

      expect(
        _text(tester, const Key('guidance_title')),
        'Local agent access denied',
      );
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('meshvpn'),
      );
      expect(
        _text(tester, const Key('control_disabled_reason')),
        AppStrings.en.apiPermissionDeniedReason,
      );
      expect(
        tester
            .widget<UiActionButton>(
              find.byKey(const Key('connect_disconnect_button')),
            )
            .enabled,
        isFalse,
      );

      await _setNarrowWindow(tester);
      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('ru')),
      );
      await tester.pumpAndSettle();

      expect(
        _text(tester, const Key('guidance_title')),
        'Нет доступа к локальному API агента',
      );
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('meshvpn'),
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets('shows agent not running guidance in EN and RU',
        (WidgetTester tester) async {
      final transport = _FakeLocalApiTransport((_) async {
        throw const LocalApiException(
          code: LocalApiErrorCode.notRunning,
          message: 'localapi: agent is not running (/run/meshvpn/agent.sock)',
        );
      });

      final client = LocalApiVpnClient(
        transport: transport,
        autoStart: false,
        fallbackClientFactory: (path) => CliVpnClient(
          binaryPath: path,
          autoStart: false,
          runProcess: (_, _) async => ProcessResult(
            1,
            0,
            '{"state":"stopped","running":false}',
            '',
          ),
        ),
      );
      addTearDown(client.dispose);

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('en')),
      );
      await tester.runAsync(client.refresh);
      await tester.pumpAndSettle();

      expect(
        _text(tester, const Key('guidance_title')),
        'MeshVPN agent is not running',
      );
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('systemctl start meshvpn'),
      );
      expect(
        _text(tester, const Key('control_disabled_reason')),
        AppStrings.en.agentNotRunningReason,
      );

      await tester.pumpWidget(
        MeshVpnApp(client: client, locale: const Locale('ru')),
      );
      await tester.pumpAndSettle();

      expect(
        _text(tester, const Key('guidance_title')),
        'Агент MeshVPN не запущен',
      );
      expect(
        _text(tester, const Key('control_disabled_reason')),
        AppStrings.ru.agentNotRunningReason,
      );
    });
  });
}
