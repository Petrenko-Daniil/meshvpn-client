import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/local_api_client.dart';
import 'package:meshvpn_ui/local_api_transport.dart';
import 'package:meshvpn_ui/main.dart';
import 'package:meshvpn_ui/ui_theme.dart';

const Duration _pollInterval = Duration(milliseconds: 200);
const Duration _frameLatency = Duration(milliseconds: 10);

final RegExp _validIdPattern = RegExp(r'^[A-Za-z0-9._-]{1,64}$');
const Set<String> _allowedRequestKeys = <String>{'v', 'id', 'cmd', 'params'};

class _RefusalSpec {
  const _RefusalSpec({
    required this.code,
    required this.message,
    this.retryable = false,
  });

  final String code;
  final String message;
  final bool retryable;
}

/// Fake [LocalApiTransport] that models the real ADR-0039 wire protocol:
/// 4-byte big-endian length-prefixed framing with fragmented reads in both
/// directions, strict request-envelope validation, per-frame latency, and
/// asynchronous `connect`/`disconnect` transitions observed via `status` polls.
class _ProtocolAgentTransport implements LocalApiTransport {
  _ProtocolAgentTransport({
    required this.now,
    this.latency = _frameLatency,
    this.connectRefusal,
    this.connectAccepted = true,
  });

  final DateTime Function() now;
  final Duration latency;

  /// When non-null, `connect` fails with this ADR-0039 error envelope.
  _RefusalSpec? connectRefusal;

  /// When false (and [connectRefusal] is null), `connect` returns `ok: true`
  /// with `accepted: false`.
  bool connectAccepted;

  final List<Map<String, Object?>> requests = <Map<String, Object?>>[];
  final List<String> commands = <String>[];
  final List<String> requestIds = <String>[];
  final List<String> protocolErrors = <String>[];
  int requestFramesDecoded = 0;
  int responseFramesDecoded = 0;

  Map<String, Object?> _current = <String, Object?>{};
  final List<Map<String, Object?>> _pendingStatuses = <Map<String, Object?>>[];

  void initStopped() {
    _current = _stoppedStatus();
    _pendingStatuses.clear();
  }

  Map<String, Object?> _stoppedStatus() => <String, Object?>{
        'state': 'stopped',
        'pid': 1001,
        'running': false,
        'updated_at': now().toUtc().toIso8601String(),
        'uptime_seconds': 0,
        'server': '',
        'transport': '',
        'last_error': '',
        'api_min': 1,
        'api_max': 1,
      };

  Map<String, Object?> _startingStatus() => <String, Object?>{
        'state': 'starting',
        'mode': 'tun',
        'pid': 1001,
        'running': true,
        'started_at': now().toUtc().toIso8601String(),
        'updated_at': now().toUtc().toIso8601String(),
        'uptime_seconds': 0,
        'server': '',
        'transport': '',
        'last_error': '',
        'api_min': 1,
        'api_max': 1,
      };

  Map<String, Object?> _connectingStatus() => <String, Object?>{
        'state': 'connecting',
        'mode': 'tun',
        'pid': 1001,
        'running': true,
        'started_at': now().toUtc().toIso8601String(),
        'updated_at': now().toUtc().toIso8601String(),
        'uptime_seconds': 0,
        'server': 'entry-a',
        'transport': 'reality-vision',
        'path_state': 'probing',
        'last_error': '',
        'api_min': 1,
        'api_max': 1,
      };

  Map<String, Object?> _connectedStatus() => <String, Object?>{
        'state': 'connected',
        'mode': 'tun',
        'pid': 1001,
        'running': true,
        'started_at':
            now().toUtc().subtract(const Duration(seconds: 12)).toIso8601String(),
        'updated_at': now().toUtc().toIso8601String(),
        'uptime_seconds': 12,
        'path_id': 'p1',
        'server': 'entry-a',
        'exit': 'exit-b',
        'transport': 'reality-vision',
        'path_state': 'healthy',
        'last_error': '',
        'bundle_seq': 7,
        'api_min': 1,
        'api_max': 1,
        'future_optional_field': 'ignored',
      };

  Map<String, Object?> _stoppingStatus() => <String, Object?>{
        'state': 'stopping',
        'mode': 'tun',
        'pid': 1001,
        'running': true,
        'started_at':
            now().toUtc().subtract(const Duration(seconds: 14)).toIso8601String(),
        'updated_at': now().toUtc().toIso8601String(),
        'uptime_seconds': 14,
        'path_id': 'p1',
        'server': 'entry-a',
        'exit': 'exit-b',
        'transport': 'reality-vision',
        'path_state': 'healthy',
        'last_error': '',
        'bundle_seq': 7,
        'api_min': 1,
        'api_max': 1,
      };

  @override
  Future<String> sendRequest(
    String requestJson, {
    Duration timeout = localApiDefaultFrameTimeout,
    int? maxRequestBytes,
  }) async {
    final rawLimit = maxRequestBytes ?? localApiDefaultMaxRequestBytes;
    final effectiveCap = rawLimit > localApiMaxBundleRequestBytes
        ? localApiMaxBundleRequestBytes
        : rawLimit;

    // Frame the outgoing request just like UnixSocket/WindowsPipe transports do,
    // then reassemble it on the fake agent side in fragmented chunks.
    final reqFrame = encodeLocalApiFrame(requestJson, maxBytes: effectiveCap);
    final reqHeader = ByteData.sublistView(
      reqFrame,
      0,
      localApiFrameHeaderBytes,
    );
    final reqBodyLen = utf8.encode(requestJson).length;
    if (reqHeader.getUint32(0, Endian.big) != reqBodyLen) {
      protocolErrors.add('request frame header length mismatch');
    }
    final decodedRequestJson = _decodeFragmentedFrame(
      reqFrame,
      maxBytes: effectiveCap,
      protocolErrors: protocolErrors,
    );
    requestFramesDecoded++;

    if (latency > Duration.zero) {
      await Future<void>.delayed(latency);
    }

    final responseJson = _handleRequest(decodedRequestJson);

    // Frame the agent response and decode it back through LocalApiFrameReader
    // in fragmented chunks (splitting inside the 4-byte length prefix and body).
    final respFrame = encodeLocalApiFrame(
      responseJson,
      maxBytes: localApiMaxAgentFrameBytes,
    );
    final respHeader = ByteData.sublistView(
      respFrame,
      0,
      localApiFrameHeaderBytes,
    );
    final respBodyLen = utf8.encode(responseJson).length;
    if (respHeader.getUint32(0, Endian.big) != respBodyLen) {
      protocolErrors.add('response frame header length mismatch');
    }
    final decodedResponseJson = _decodeFragmentedFrame(
      respFrame,
      maxBytes: localApiMaxAgentFrameBytes,
      protocolErrors: protocolErrors,
    );
    responseFramesDecoded++;
    return decodedResponseJson;
  }

  String _handleRequest(String requestJson) {
    final Object? decoded;
    try {
      decoded = jsonDecode(requestJson);
    } on FormatException {
      return _errEnvelope(
        'unknown',
        LocalApiErrorCode.invalidRequest,
        'invalid request',
      );
    }
    if (decoded is! Map<String, Object?>) {
      return _errEnvelope(
        'unknown',
        LocalApiErrorCode.invalidRequest,
        'invalid request',
      );
    }

    final rawId = decoded['id'];
    final id = rawId is String && _validIdPattern.hasMatch(rawId)
        ? rawId
        : 'unknown';

    // ADR-0039 §5: agents reject unknown fields in requests.
    for (final key in decoded.keys) {
      if (!_allowedRequestKeys.contains(key)) {
        return _errEnvelope(
          id,
          LocalApiErrorCode.invalidRequest,
          'invalid request',
        );
      }
    }

    final version = decoded['v'];
    if (version is! int || version != localApiProtocolVersion) {
      return _errEnvelope(
        id,
        LocalApiErrorCode.unsupportedVersion,
        'unsupported protocol version',
        details: const <String, Object?>{'min_v': 1, 'max_v': 1},
      );
    }

    if (id == 'unknown') {
      return _errEnvelope(
        id,
        LocalApiErrorCode.invalidRequest,
        'invalid request',
      );
    }

    final cmd = decoded['cmd'];
    if (cmd is! String || cmd.isEmpty) {
      return _errEnvelope(
        id,
        LocalApiErrorCode.invalidRequest,
        'invalid request',
      );
    }

    final params = decoded['params'];
    if (params != null && params is! Map<String, Object?>) {
      return _errEnvelope(
        id,
        LocalApiErrorCode.invalidRequest,
        'invalid request',
      );
    }
    if ((cmd == 'status' || cmd == 'connect' || cmd == 'disconnect') &&
        params is Map<String, Object?> &&
        params.isNotEmpty) {
      return _errEnvelope(
        id,
        LocalApiErrorCode.invalidRequest,
        'invalid request',
      );
    }

    requests.add(decoded);
    commands.add(cmd);
    requestIds.add(id);

    switch (cmd) {
      case 'status':
        if (_pendingStatuses.isNotEmpty) {
          _current = _pendingStatuses.removeAt(0);
        } else {
          _current = Map<String, Object?>.from(_current)
            ..['updated_at'] = now().toUtc().toIso8601String();
        }
        return _okEnvelope(id, _current);

      case 'connect':
        final refusal = connectRefusal;
        if (refusal != null) {
          return _errEnvelope(
            id,
            refusal.code,
            refusal.message,
            retryable: refusal.retryable,
          );
        }
        if (!connectAccepted) {
          return _okEnvelope(id, <String, Object?>{
            'accepted': false,
            'status': _current,
          });
        }
        final currentState = _current['state'];
        if (currentState == 'starting' ||
            currentState == 'connecting' ||
            currentState == 'stopping') {
          return _errEnvelope(
            id,
            LocalApiErrorCode.busy,
            'another state transition is in progress',
            retryable: true,
          );
        }
        _current = _startingStatus();
        _pendingStatuses
          ..clear()
          ..add(_connectingStatus())
          ..add(_connectedStatus());
        return _okEnvelope(id, <String, Object?>{
          'accepted': true,
          'status': _current,
        });

      case 'disconnect':
        _current = _stoppingStatus();
        _pendingStatuses
          ..clear()
          ..add(_stoppingStatus())
          ..add(_stoppedStatus());
        return _okEnvelope(id, <String, Object?>{
          'accepted': true,
          'status': _current,
        });

      default:
        return _errEnvelope(
          id,
          LocalApiErrorCode.unknownCommand,
          'unknown command',
        );
    }
  }
}

/// Decodes a framed message in fragmented chunks: 1 byte at a time across the
/// 4-byte length prefix header, then 17-byte slices across the JSON body.
String _decodeFragmentedFrame(
  Uint8List frame, {
  required int maxBytes,
  required List<String> protocolErrors,
}) {
  final reader = LocalApiFrameReader(maxBytes: maxBytes);
  String? decoded;
  var offset = 0;
  while (offset < frame.length) {
    final step = offset < localApiFrameHeaderBytes ? 1 : 17;
    final end = (offset + step) < frame.length ? offset + step : frame.length;
    decoded = reader.addChunk(Uint8List.sublistView(frame, offset, end));
    if (end < frame.length && decoded != null) {
      protocolErrors.add('frame completed before final chunk');
    }
    offset = end;
  }
  if (!reader.isDone) {
    protocolErrors.add('frame reader did not finish');
  }
  if (decoded == null) {
    throw const LocalApiException(
      code: LocalApiErrorCode.protocolError,
      message: 'localapi: incomplete frame in test transport',
    );
  }
  return decoded;
}

String _okEnvelope(String id, Map<String, Object?> result) {
  return jsonEncode(<String, Object?>{
    'v': localApiProtocolVersion,
    'id': id,
    'ok': true,
    'result': result,
  });
}

String _errEnvelope(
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

UiActionButton _actionButton(WidgetTester tester) {
  return tester.widget<UiActionButton>(
    find.byKey(const Key('connect_disconnect_button')),
  );
}

Future<void> _tapConnectDisconnect(WidgetTester tester) async {
  final button = find.byKey(const Key('connect_disconnect_button'));
  await tester.ensureVisible(button);
  await tester.pump();
  await tester.tap(button);
}

Widget _buildApp({
  required _ProtocolAgentTransport transport,
  required DateTime Function() now,
  Locale locale = const Locale('en'),
}) {
  return MeshVpnApp(
    useFake: false,
    locale: locale,
    now: now,
    localApiClientFactory: (_) => LocalApiVpnClient(
      transport: transport,
      pollInterval: _pollInterval,
    ),
  );
}

void main() {
  group('MeshVpnApp + LocalApiVpnClient framed end-to-end', () {
    testWidgets(
        'drives connect -> status polling -> connected -> disconnect -> stopped',
        (WidgetTester tester) async {
      final now = DateTime.utc(2026, 12, 23, 12, 0, 0);
      final transport = _ProtocolAgentTransport(now: () => now)..initStopped();

      await tester.pumpWidget(_buildApp(transport: transport, now: () => now));
      // Initial status poll completes after frame latency.
      await tester.pump(_frameLatency);

      expect(_text(tester, const Key('status_hero_title')), 'Stopped');
      expect(_text(tester, const Key('status_state_value')), 'stopped');
      expect(_text(tester, const Key('status_path_value')), 'None');
      expect(_text(tester, const Key('status_last_error_value')), 'None');
      expect(find.text('Live'), findsOneWidget);
      expect(find.byKey(const Key('control_disabled_reason')), findsNothing);
      expect(_actionButton(tester).label, 'Connect');
      expect(_actionButton(tester).enabled, isTrue);
      expect(_actionButton(tester).primary, isTrue);

      // Tap Connect: button disables while the framed request is in flight.
      await _tapConnectDisconnect(tester);
      await tester.pump();
      expect(_actionButton(tester).enabled, isFalse);

      // Agent accepts connect asynchronously with state `starting`.
      await tester.pump(_frameLatency);
      expect(_text(tester, const Key('status_hero_title')), 'Starting');
      expect(_text(tester, const Key('status_state_value')), 'starting');
      expect(_actionButton(tester).label, 'Disconnect');
      expect(_actionButton(tester).enabled, isTrue);
      expect(_actionButton(tester).primary, isFalse);

      // Next periodic poll observes `connecting`.
      await tester.pump(_pollInterval);
      expect(_text(tester, const Key('status_hero_title')), 'Connecting');
      expect(_text(tester, const Key('status_state_value')), 'connecting');
      expect(_text(tester, const Key('status_path_value')), 'entry-a');
      expect(
        _text(tester, const Key('status_transport_value')),
        'reality-vision',
      );
      expect(_text(tester, const Key('status_path_state_value')), 'probing');

      // Following periodic poll observes `connected` (unknown optional field ignored).
      await tester.pump(_pollInterval);
      expect(_text(tester, const Key('status_hero_title')), 'Connected');
      expect(_text(tester, const Key('status_state_value')), 'connected');
      expect(_text(tester, const Key('status_path_value')), 'entry-a -> exit-b');
      expect(
        _text(tester, const Key('status_transport_value')),
        'reality-vision',
      );
      expect(_text(tester, const Key('status_path_state_value')), 'healthy');
      expect(_text(tester, const Key('status_bundle_seq_value')), '7');
      expect(_text(tester, const Key('status_uptime_value')), '12s');
      expect(_text(tester, const Key('status_last_error_value')), 'None');
      expect(_actionButton(tester).label, 'Disconnect');
      expect(_actionButton(tester).enabled, isTrue);

      // Tap Disconnect: button disables while the framed request is in flight.
      await _tapConnectDisconnect(tester);
      await tester.pump();
      expect(_actionButton(tester).enabled, isFalse);

      // Agent accepts disconnect asynchronously with state `stopping`.
      await tester.pump(_frameLatency);
      expect(_text(tester, const Key('status_hero_title')), 'Stopping');
      expect(_text(tester, const Key('status_state_value')), 'stopping');
      expect(_actionButton(tester).label, 'Stopping...');
      expect(_actionButton(tester).enabled, isFalse);

      // First poll after disconnect is still tearing down (`stopping`).
      await tester.pump(_pollInterval);
      expect(_text(tester, const Key('status_hero_title')), 'Stopping');
      expect(_text(tester, const Key('status_state_value')), 'stopping');
      expect(_actionButton(tester).label, 'Stopping...');
      expect(_actionButton(tester).enabled, isFalse);

      // Second poll after disconnect reaches idle `stopped` (disconnected).
      await tester.pump(_pollInterval);
      expect(_text(tester, const Key('status_hero_title')), 'Stopped');
      expect(_text(tester, const Key('status_state_value')), 'stopped');
      expect(_text(tester, const Key('status_path_value')), 'None');
      expect(_text(tester, const Key('status_last_error_value')), 'None');
      expect(_actionButton(tester).label, 'Connect');
      expect(_actionButton(tester).enabled, isTrue);
      expect(_actionButton(tester).primary, isTrue);

      // Verify exact wire sequence, framing round-trips, and correlation IDs.
      expect(
        transport.commands,
        <String>[
          'status',
          'connect',
          'status',
          'status',
          'disconnect',
          'status',
          'status',
        ],
      );
      expect(
        transport.requestIds,
        <String>[
          'req-1',
          'req-2',
          'req-3',
          'req-4',
          'req-5',
          'req-6',
          'req-7',
        ],
      );
      expect(transport.protocolErrors, isEmpty);
      expect(transport.requestFramesDecoded, 7);
      expect(transport.responseFramesDecoded, 7);
      expect(tester.takeException(), isNull);

      // Unmount so MeshVpnApp disposes LocalApiVpnClient and cancels polling.
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump();
    });

    testWidgets(
        'shows not_enrolled error text and guidance for refused connect across '
        'polling', (WidgetTester tester) async {
      final now = DateTime.utc(2026, 12, 23, 12, 5, 0);
      final transport = _ProtocolAgentTransport(
        now: () => now,
        connectRefusal: const _RefusalSpec(
          code: LocalApiErrorCode.notEnrolled,
          message: 'device is not enrolled',
        ),
      )..initStopped();

      await tester.pumpWidget(_buildApp(transport: transport, now: () => now));
      await tester.pump(_frameLatency);

      expect(_text(tester, const Key('status_state_value')), 'stopped');
      expect(_actionButton(tester).label, 'Connect');
      expect(_actionButton(tester).enabled, isTrue);

      await _tapConnectDisconnect(tester);
      await tester.pump(_frameLatency);

      expect(_text(tester, const Key('status_hero_title')), 'Stopped');
      expect(_text(tester, const Key('status_state_value')), 'stopped');
      expect(
        _text(tester, const Key('status_last_error_value')),
        'connect refused: device is not enrolled',
      );
      expect(
        _text(tester, const Key('guidance_title')),
        'Client is not enrolled',
      );
      expect(
        _text(tester, const Key('guidance_detail')),
        'connect refused: device is not enrolled',
      );
      expect(
        _text(tester, const Key('guidance_next_step')),
        contains('Import bundle'),
      );
      expect(_actionButton(tester).label, 'Connect');
      expect(_actionButton(tester).enabled, isTrue);

      // Identical idle status poll must not clear the refusal error.
      await tester.pump(_pollInterval);
      expect(
        _text(tester, const Key('status_last_error_value')),
        'connect refused: device is not enrolled',
      );
      expect(
        _text(tester, const Key('guidance_title')),
        'Client is not enrolled',
      );
      expect(
        transport.commands,
        <String>['status', 'connect', 'status'],
      );
      expect(transport.protocolErrors, isEmpty);
      expect(transport.requestFramesDecoded, 3);
      expect(transport.responseFramesDecoded, 3);
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump();
    });

    testWidgets(
        'shows busy refusal error, keeps it across idle poll, and clears on '
        'retry success', (WidgetTester tester) async {
      final now = DateTime.utc(2026, 12, 23, 12, 10, 0);
      final transport = _ProtocolAgentTransport(
        now: () => now,
        connectRefusal: const _RefusalSpec(
          code: LocalApiErrorCode.busy,
          message: 'another state transition is in progress',
          retryable: true,
        ),
      )..initStopped();

      await tester.pumpWidget(_buildApp(transport: transport, now: () => now));
      await tester.pump(_frameLatency);

      await _tapConnectDisconnect(tester);
      await tester.pump(_frameLatency);

      expect(
        _text(tester, const Key('status_last_error_value')),
        'connect refused: another state transition is in progress',
      );
      expect(
        _text(tester, const Key('guidance_title')),
        'Agent refused the request',
      );
      expect(_actionButton(tester).label, 'Connect');
      expect(_actionButton(tester).enabled, isTrue);

      // Identical stopped poll keeps the refusal visible.
      await tester.pump(_pollInterval);
      expect(
        _text(tester, const Key('status_last_error_value')),
        'connect refused: another state transition is in progress',
      );
      expect(
        _text(tester, const Key('guidance_title')),
        'Agent refused the request',
      );

      // Retry after transition finishes: reaches connected and clears error.
      transport.connectRefusal = null;
      await _tapConnectDisconnect(tester);
      await tester.pump(_frameLatency);

      expect(_text(tester, const Key('status_state_value')), 'starting');
      expect(_text(tester, const Key('status_last_error_value')), 'None');
      expect(find.byKey(const Key('status_guidance_card')), findsNothing);

      await tester.pump(_pollInterval);
      expect(_text(tester, const Key('status_state_value')), 'connecting');

      await tester.pump(_pollInterval);
      expect(_text(tester, const Key('status_hero_title')), 'Connected');
      expect(_text(tester, const Key('status_state_value')), 'connected');
      expect(_text(tester, const Key('status_last_error_value')), 'None');
      expect(find.byKey(const Key('status_guidance_card')), findsNothing);
      expect(transport.protocolErrors, isEmpty);
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump();
    });

    testWidgets('shows refusal error when agent answers accepted: false',
        (WidgetTester tester) async {
      final now = DateTime.utc(2026, 12, 23, 12, 15, 0);
      final transport = _ProtocolAgentTransport(
        now: () => now,
        connectAccepted: false,
      )..initStopped();

      await tester.pumpWidget(_buildApp(transport: transport, now: () => now));
      await tester.pump(_frameLatency);

      await _tapConnectDisconnect(tester);
      await tester.pump(_frameLatency);

      expect(_text(tester, const Key('status_hero_title')), 'Stopped');
      expect(_text(tester, const Key('status_state_value')), 'stopped');
      expect(
        _text(tester, const Key('status_last_error_value')),
        contains('connect refused by agent'),
      );
      expect(
        _text(tester, const Key('guidance_title')),
        'Agent refused the request',
      );
      expect(transport.protocolErrors, isEmpty);
      expect(_actionButton(tester).label, 'Connect');
      expect(_actionButton(tester).enabled, isTrue);
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump();
    });
  });
}
