import 'dart:async';
import 'dart:convert';

import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/local_api_transport.dart';
import 'package:meshvpn_ui/vpn_client.dart';

/// Maximum base64 length for an `8 MiB` decoded bundle payload.
const int _maxBundleBase64Bytes = ((localApiMaxBundleDecodedBytes + 2) ~/ 3) * 4;

/// Import payload kinds defined by ADR-0039 §7.6.
abstract final class LocalApiImportKind {
  static const String invite = 'invite';
  static const String bundle = 'bundle';
}

/// Import outcome values defined by ADR-0039 §7.6.
abstract final class LocalApiImportOutcome {
  static const String enrolled = 'enrolled';
  static const String updated = 'updated';
  static const String notModified = 'not_modified';
}

/// Parsed result payload for `import` (ADR-0039 §7.6).
class LocalApiImportResult {
  const LocalApiImportResult({
    required this.kind,
    required this.result,
    required this.bundleSeq,
    this.bundleSoftExpiryAt,
  });

  /// Strictly parses the `result` object of a successful `import` response,
  /// ignoring unknown optional fields (ADR-0039 §5).
  factory LocalApiImportResult.fromJson(Map<String, Object?> json) {
    final kind = json['kind'];
    final result = json['result'];
    final bundleSeq = json['bundle_seq'];
    final rawExpiry = json['bundle_soft_expiry_at'];
    if (kind is! String ||
        (kind != LocalApiImportKind.invite &&
            kind != LocalApiImportKind.bundle)) {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: invalid import result kind',
      );
    }
    if (result is! String ||
        (result != LocalApiImportOutcome.enrolled &&
            result != LocalApiImportOutcome.updated &&
            result != LocalApiImportOutcome.notModified)) {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: invalid import result status',
      );
    }
    if (bundleSeq is! int || bundleSeq < 0) {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: invalid import result bundle_seq',
      );
    }
    String? expiry;
    if (rawExpiry != null) {
      if (rawExpiry is! String) {
        throw const LocalApiException(
          code: LocalApiErrorCode.protocolError,
          message: 'localapi: invalid import result bundle_soft_expiry_at',
        );
      }
      final cleanExpiry = sanitizeLocalApiMessage(rawExpiry);
      if (cleanExpiry.isNotEmpty) {
        expiry = cleanExpiry;
      }
    }
    return LocalApiImportResult(
      kind: kind,
      result: result,
      bundleSeq: bundleSeq,
      bundleSoftExpiryAt: expiry,
    );
  }

  final String kind;
  final String result;
  final int bundleSeq;
  final String? bundleSoftExpiryAt;

  @override
  String toString() =>
      'LocalApiImportResult(kind: $kind, result: $result, '
      'bundleSeq: $bundleSeq)';
}

/// Parsed result payload for `connect` and `disconnect` (ADR-0039 §7.3, §7.4).
class LocalApiControlResult {
  const LocalApiControlResult({
    required this.accepted,
    required this.status,
  });

  final bool accepted;
  final VpnStatus status;
}

/// Typed request/response client for the v1 local agent IPC API (ADR-0039).
class LocalApiClient {
  LocalApiClient({
    required this.transport,
    this.frameTimeout = localApiDefaultFrameTimeout,
    this.importTimeout = localApiImportTimeout,
  });

  final LocalApiTransport transport;
  final Duration frameTimeout;
  final Duration importTimeout;
  int _nextId = 1;

  String _allocateId() => 'req-${_nextId++}';

  /// Calls the `status` command (ADR-0039 §7.2).
  ///
  /// Unknown optional fields (such as `api_min`, `api_max`, or future additive
  /// v1 fields) are ignored.
  Future<VpnStatus> status() async {
    final result = await _call('status');
    return VpnStatus.fromJson(result);
  }

  /// Calls the `connect` command (ADR-0039 §7.3).
  Future<LocalApiControlResult> connect() async {
    final result = await _call('connect');
    return _parseControlResult('connect', result);
  }

  /// Calls the `disconnect` command (ADR-0039 §7.4).
  Future<LocalApiControlResult> disconnect() async {
    final result = await _call('disconnect');
    return _parseControlResult('disconnect', result);
  }

  /// Calls the `import` command with `kind: "invite"` (ADR-0039 §7.6).
  ///
  /// Sends the invite URI or JSON inline over the authenticated local IPC
  /// endpoint (never as a file path) and scrubs any echoed secret from errors.
  /// Per ADR-0039 §12 (D3), `replace: true` is refused by the agent with
  /// `unauthorized`.
  Future<LocalApiImportResult> importInvite(
    String invitePayload, {
    bool replace = false,
  }) async {
    final trimmed = invitePayload.trim();
    if (trimmed.isEmpty) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: invite payload is empty',
      );
    }
    final payloadBytes = _utf8ByteLength(trimmed);
    if (payloadBytes > localApiMaxInvitePayloadBytes) {
      throw const LocalApiException(
        code: LocalApiErrorCode.payloadTooLarge,
        message: 'localapi: invite payload exceeds 64 KiB limit',
        details: <String, Object?>{'max_bytes': localApiMaxInvitePayloadBytes},
      );
    }
    final params = <String, Object?>{
      'kind': LocalApiImportKind.invite,
      'payload': trimmed,
      if (replace) 'replace': true,
    };
    try {
      final result = await _call(
        'import',
        params: params,
        timeout: importTimeout,
        maxRequestBytes: localApiDefaultMaxRequestBytes,
      );
      return LocalApiImportResult.fromJson(result);
    } on LocalApiException catch (err) {
      throw _scrubImportException(err, trimmed, isInvite: true);
    }
  }

  /// Calls the `import` command with `kind: "bundle"` from raw bundle bytes
  /// (ADR-0039 §7.6).
  ///
  /// Encodes [bundleBytes] as strict standard base64 and enforces the `8 MiB`
  /// decoded and `12 MiB` request-frame limits. The caller's list is never
  /// modified.
  Future<LocalApiImportResult> importBundleBytes(List<int> bundleBytes) async {
    if (bundleBytes.isEmpty) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: bundle payload is empty',
      );
    }
    if (bundleBytes.length > localApiMaxBundleDecodedBytes) {
      throw const LocalApiException(
        code: LocalApiErrorCode.payloadTooLarge,
        message: 'localapi: bundle payload exceeds 8 MiB limit',
        details: <String, Object?>{'max_bytes': localApiMaxBundleDecodedBytes},
      );
    }
    final encoded = base64Encode(bundleBytes);
    return _sendBundlePayload(encoded);
  }

  /// Calls the `import` command with `kind: "bundle"` from a strict standard
  /// base64 string (ADR-0039 §7.6).
  ///
  /// Rejects embedded whitespace, invalid padding, non-zero trailing pad bits,
  /// decoded sizes above `8 MiB`, and frames above `12 MiB`.
  Future<LocalApiImportResult> importBundleBase64(String base64Payload) async {
    final trimmed = base64Payload.trim();
    if (trimmed.isEmpty) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: bundle payload is empty',
      );
    }
    if (_containsWhitespace(trimmed)) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message:
            'localapi: bundle payload must be unformatted standard base64',
      );
    }
    if (trimmed.length > _maxBundleBase64Bytes) {
      throw const LocalApiException(
        code: LocalApiErrorCode.payloadTooLarge,
        message: 'localapi: bundle payload exceeds 8 MiB decoded limit',
        details: <String, Object?>{'max_bytes': localApiMaxBundleDecodedBytes},
      );
    }
    if (trimmed.length % 4 != 0) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: bundle payload is not valid strict standard base64',
      );
    }
    if (!_hasCanonicalBase64PaddingBits(trimmed)) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: bundle payload is not valid strict standard base64',
      );
    }
    final List<int> decoded;
    try {
      decoded = base64Decode(trimmed);
    } on FormatException {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: bundle payload is not valid strict standard base64',
      );
    }
    if (decoded.isEmpty) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: bundle payload is empty',
      );
    }
    if (decoded.length > localApiMaxBundleDecodedBytes) {
      throw const LocalApiException(
        code: LocalApiErrorCode.payloadTooLarge,
        message: 'localapi: bundle payload exceeds 8 MiB decoded limit',
        details: <String, Object?>{'max_bytes': localApiMaxBundleDecodedBytes},
      );
    }
    return _sendBundlePayload(trimmed);
  }

  Future<LocalApiImportResult> _sendBundlePayload(String encodedBase64) async {
    final params = <String, Object?>{
      'kind': LocalApiImportKind.bundle,
      'payload': encodedBase64,
    };
    try {
      final result = await _call(
        'import',
        params: params,
        timeout: importTimeout,
        maxRequestBytes: localApiMaxBundleRequestBytes,
      );
      return LocalApiImportResult.fromJson(result);
    } on LocalApiException catch (err) {
      throw _scrubImportException(err, encodedBase64, isInvite: false);
    }
  }

  LocalApiControlResult _parseControlResult(
    String command,
    Map<String, Object?> result,
  ) {
    final accepted = result['accepted'];
    final statusObj = result['status'];
    if (accepted is! bool || statusObj is! Map<String, Object?>) {
      throw LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: invalid $command result payload',
      );
    }
    return LocalApiControlResult(
      accepted: accepted,
      status: VpnStatus.fromJson(statusObj),
    );
  }

  Future<Map<String, Object?>> _call(
    String command, {
    Map<String, Object?> params = const <String, Object?>{},
    Duration? timeout,
    int maxRequestBytes = localApiDefaultMaxRequestBytes,
  }) async {
    final id = _allocateId();
    final requestJson = jsonEncode(<String, Object?>{
      'v': localApiProtocolVersion,
      'id': id,
      'cmd': command,
      'params': params,
    });

    final effectiveCap = maxRequestBytes > localApiMaxBundleRequestBytes
        ? localApiMaxBundleRequestBytes
        : maxRequestBytes;
    final requestBytes = _utf8ByteLength(requestJson);
    if (requestBytes > effectiveCap) {
      throw LocalApiException(
        code: LocalApiErrorCode.payloadTooLarge,
        message: 'localapi: request exceeds size limit ($effectiveCap bytes)',
        details: <String, Object?>{'max_bytes': effectiveCap},
      );
    }

    final rawResponse = await transport.sendRequest(
      requestJson,
      timeout: timeout ?? frameTimeout,
      maxRequestBytes: effectiveCap,
    );

    final Object? decoded;
    try {
      decoded = jsonDecode(rawResponse);
    } on FormatException {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: invalid JSON response from agent',
      );
    }

    if (decoded is! Map<String, Object?>) {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: response must be a JSON object',
      );
    }

    final version = decoded['v'];
    if (version is! int || version != localApiProtocolVersion) {
      throw LocalApiException(
        code: LocalApiErrorCode.unsupportedVersion,
        message: 'localapi: unsupported protocol version: $version',
      );
    }

    final ok = decoded['ok'];
    if (ok is! bool) {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: response missing boolean ok field',
      );
    }

    final responseId = decoded['id'];
    if (responseId is! String || responseId != id) {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: response correlation id mismatch',
      );
    }

    if (!ok) {
      throw _parseErrorEnvelope(decoded['error']);
    }

    final result = decoded['result'];
    if (result is! Map<String, Object?>) {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: response missing result object',
      );
    }
    return result;
  }

  static LocalApiException _parseErrorEnvelope(Object? rawError) {
    if (rawError is! Map<String, Object?>) {
      return const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: error response missing error object',
      );
    }
    final code = rawError['code'];
    final message = rawError['message'];
    final retryable = rawError['retryable'];
    final rawDetails = rawError['details'];
    if (code is! String || code.isEmpty) {
      return const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: error response missing error code',
      );
    }
    final cleanMessage =
        message is String ? sanitizeLocalApiMessage(message) : '';
    final details = rawDetails is Map<String, Object?> ? rawDetails : null;
    return LocalApiException(
      code: code,
      message: cleanMessage.isEmpty ? 'localapi: $code' : cleanMessage,
      retryable: retryable is bool ? retryable : false,
      details: details,
    );
  }
}

/// Active data source state inside [LocalApiVpnClient].
enum LocalApiSourceMode {
  probing,
  api,
  permissionDenied,
  notRunning,
  cliFallback,
}

/// [VpnClient] driven by the v1 local agent IPC API (`ADR-0039`), falling back
/// to the read-only [CliVpnClient] only when the API is unavailable or answers
/// `unsupported`.
class LocalApiVpnClient implements VpnClient {
  LocalApiVpnClient({
    this.binaryPath = CliVpnClient.defaultBinaryPath,
    this.socketPath,
    this.pollInterval = CliVpnClient.defaultPollInterval,
    LocalApiTransport? transport,
    LocalApiClient? apiClient,
    CliVpnClient Function(String binaryPath)? fallbackClientFactory,
    bool autoStart = true,
  })  : _api = apiClient ??
            LocalApiClient(
              transport: transport ??
                  createDefaultLocalApiTransport(socketPath: socketPath),
            ),
        _fallbackClientFactory = fallbackClientFactory ??
            ((path) => CliVpnClient(binaryPath: path, autoStart: false)) {
    if (autoStart) {
      start();
    }
  }

  /// User-facing disabled reason when access to the IPC endpoint is denied.
  static const String permissionDeniedReason =
      'Local agent access denied. On Linux, add your user to the meshvpn group '
      'and sign in again.';

  /// User-facing disabled reason when the agent service is not running.
  static const String agentNotRunningReason =
      'MeshVPN agent is not running. Start the service to connect or disconnect.';

  /// User-facing disabled reason when the agent API reports unsupported.
  static const String apiUnsupportedReason =
      'Local agent API is unsupported; showing read-only CLI status.';

  static const String _permissionDeniedErrorText =
      'localapi: permission denied (user is not in the meshvpn group)';

  final String binaryPath;
  final String? socketPath;
  final Duration pollInterval;
  final LocalApiClient _api;
  final CliVpnClient Function(String binaryPath) _fallbackClientFactory;

  final StreamController<VpnStatus> _controller =
      StreamController<VpnStatus>.broadcast();

  CliVpnClient? _fallbackCli;
  VpnStatus _status = const VpnStatus();
  LocalApiSourceMode _mode = LocalApiSourceMode.probing;
  String? _disabledReason;
  Timer? _timer;
  Future<void>? _inFlight;
  bool _started = false;
  bool _disposed = false;

  /// Current active mode of this client.
  LocalApiSourceMode get mode => _mode;

  /// Underlying typed IPC client (for `import`, `status`, and control calls).
  LocalApiClient get apiClient => _api;

  @override
  VpnStatus get currentStatus => _status;

  @override
  Stream<VpnStatus> get statusStream => _controller.stream;

  @override
  bool get canControl => _mode == LocalApiSourceMode.api;

  @override
  String? get controlDisabledReason => canControl ? null : _disabledReason;

  /// Begins polling immediately and schedules periodic refreshes.
  void start() {
    if (_disposed || _started) {
      return;
    }
    _started = true;
    unawaited(refresh());
    _timer = Timer.periodic(pollInterval, (_) {
      unawaited(refresh());
    });
  }

  /// Polls the local API once, coalescing overlapping calls.
  Future<void> refresh() {
    if (_disposed) {
      return Future<void>.value();
    }
    final existing = _inFlight;
    if (existing != null) {
      return existing;
    }
    final future = _pollOnce();
    _inFlight = future;
    future.whenComplete(() {
      if (identical(_inFlight, future)) {
        _inFlight = null;
      }
    });
    return future;
  }

  Future<void> _pollOnce() async {
    try {
      final status = await _api.status();
      if (_disposed) {
        return;
      }
      _mode = LocalApiSourceMode.api;
      _disabledReason = null;
      _emit(status);
      return;
    } on LocalApiException catch (err) {
      if (_disposed) {
        return;
      }
      await _handleStatusError(err);
    } on Object catch (err) {
      if (_disposed) {
        return;
      }
      _mode = LocalApiSourceMode.cliFallback;
      _disabledReason = CliVpnClient.readOnlyReason;
      await _refreshFallbackCli(fallbackError: sanitizeLocalApiMessage(err.toString()));
    }
  }

  Future<void> _handleStatusError(LocalApiException err) async {
    if (err.isPermissionDenied) {
      _mode = LocalApiSourceMode.permissionDenied;
      _disabledReason = permissionDeniedReason;
      _emit(
        const VpnStatus(
          state: 'error',
          running: false,
          lastError: _permissionDeniedErrorText,
        ),
      );
      return;
    }

    if (err.isAgentNotRunning) {
      _mode = LocalApiSourceMode.notRunning;
      _disabledReason = agentNotRunningReason;
      final notRunningText = sanitizeLocalApiMessage(
        err.message.isEmpty ? 'localapi: agent is not running' : err.message,
      );
      await _refreshFallbackCli(
        notRunningText: notRunningText,
      );
      return;
    }

    if (err.isUnsupported || err.isUnavailable) {
      _mode = LocalApiSourceMode.cliFallback;
      _disabledReason = err.isUnsupported
          ? apiUnsupportedReason
          : CliVpnClient.readOnlyReason;
      await _refreshFallbackCli();
      return;
    }

    if (_mode == LocalApiSourceMode.api && err.retryable) {
      _emit(_status.copyWith(lastError: sanitizeLocalApiMessage(err.message)));
      return;
    }

    _mode = LocalApiSourceMode.probing;
    _disabledReason = sanitizeLocalApiMessage(err.message);
    _emit(
      VpnStatus(
        state: VpnState.error.wireValue,
        running: false,
        lastError: sanitizeLocalApiMessage(err.message),
      ),
    );
  }

  Future<void> _refreshFallbackCli({
    String? notRunningText,
    String? fallbackError,
  }) async {
    final cli = _fallbackCli ??= _fallbackClientFactory(binaryPath);
    await cli.refresh();
    if (_disposed) {
      return;
    }
    var next = cli.currentStatus;
    if (notRunningText != null) {
      if (next.lastError.isEmpty) {
        next = next.copyWith(lastError: notRunningText);
      }
    } else if (fallbackError != null && next.lastError.isEmpty) {
      next = next.copyWith(lastError: fallbackError);
    }
    _emit(next);
  }

  @override
  Future<void> connect() async {
    if (!canControl) {
      throw UnsupportedError(_disabledReason ?? CliVpnClient.readOnlyReason);
    }
    try {
      final result = await _api.connect();
      if (!result.accepted) {
        throw const LocalApiException(
          code: 'connect_refused',
          message: 'connect refused by agent',
        );
      }
      if (!_disposed) {
        _emit(result.status);
      }
    } on LocalApiException catch (err) {
      throw _handleControlError('connect', err);
    }
  }

  @override
  Future<void> disconnect() async {
    if (!canControl) {
      throw UnsupportedError(_disabledReason ?? CliVpnClient.readOnlyReason);
    }
    try {
      final result = await _api.disconnect();
      if (!result.accepted) {
        throw const LocalApiException(
          code: 'disconnect_refused',
          message: 'disconnect refused by agent',
        );
      }
      if (!_disposed) {
        _emit(result.status);
      }
    } on LocalApiException catch (err) {
      throw _handleControlError('disconnect', err);
    }
  }

  LocalApiException _handleControlError(String action, LocalApiException err) {
    if (err.isPermissionDenied) {
      _mode = LocalApiSourceMode.permissionDenied;
      _disabledReason = permissionDeniedReason;
      if (!_disposed) {
        _emit(_status.copyWith(lastError: _permissionDeniedErrorText));
      }
      return const LocalApiException(
        code: LocalApiErrorCode.permissionDenied,
        message: _permissionDeniedErrorText,
      );
    }

    if (err.isAgentNotRunning) {
      _mode = LocalApiSourceMode.notRunning;
      _disabledReason = agentNotRunningReason;
      final message = sanitizeLocalApiMessage(
        err.message.isEmpty ? 'localapi: agent is not running' : err.message,
      );
      if (!_disposed) {
        _emit(_status.copyWith(lastError: message));
      }
      return LocalApiException(
        code: LocalApiErrorCode.notRunning,
        message: message,
      );
    }

    if (err.code == LocalApiErrorCode.notEnrolled) {
      return LocalApiException(
        code: err.code,
        message: '$action refused: device is not enrolled',
      );
    }

    if (err.code == LocalApiErrorCode.busy) {
      return LocalApiException(
        code: err.code,
        message: '$action refused: another state transition is in progress',
        retryable: true,
      );
    }

    if (err.isUnsupported) {
      return LocalApiException(
        code: err.code,
        message: '$action refused: command is not supported in this mode',
      );
    }

    final clean = sanitizeLocalApiMessage(err.message);
    return LocalApiException(
      code: err.code,
      message: clean.isEmpty ? '$action refused by agent' : '$action refused: $clean',
      retryable: err.retryable,
      details: err.details,
    );
  }

  void _emit(VpnStatus status) {
    _status = status;
    if (!_disposed && !_controller.isClosed) {
      _controller.add(status);
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _timer?.cancel();
    _timer = null;
    _fallbackCli?.dispose();
    _fallbackCli = null;
    unawaited(_controller.close());
  }
}

int _utf8ByteLength(String s) {
  var count = 0;
  final len = s.length;
  for (var i = 0; i < len; i++) {
    final cu = s.codeUnitAt(i);
    if (cu < 0x80) {
      count += 1;
    } else if (cu < 0x800) {
      count += 2;
    } else if (cu >= 0xD800 && cu <= 0xDBFF && i + 1 < len) {
      final next = s.codeUnitAt(i + 1);
      if (next >= 0xDC00 && next <= 0xDFFF) {
        count += 4;
        i++;
      } else {
        count += 3;
      }
    } else {
      count += 3;
    }
  }
  return count;
}

bool _containsWhitespace(String s) {
  for (var i = 0; i < s.length; i++) {
    final cu = s.codeUnitAt(i);
    if (cu == 0x20 || cu == 0x09 || cu == 0x0A || cu == 0x0D) {
      return true;
    }
  }
  return false;
}

const String _base64Alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

bool _hasCanonicalBase64PaddingBits(String encoded) {
  final len = encoded.length;
  if (len < 4) {
    return false;
  }
  if (encoded.codeUnitAt(len - 1) == 0x3D) {
    if (encoded.codeUnitAt(len - 2) == 0x3D) {
      final idx = _base64Alphabet.indexOf(encoded[len - 3]);
      return idx >= 0 && (idx & 0x0F) == 0;
    }
    final idx = _base64Alphabet.indexOf(encoded[len - 2]);
    return idx >= 0 && (idx & 0x03) == 0;
  }
  return true;
}

LocalApiException _scrubImportException(
  LocalApiException err,
  String secret, {
  required bool isInvite,
}) {
  var msg = err.message;
  if (isInvite) {
    final secrets = _collectInviteSecrets(secret);
    for (final s in secrets) {
      if (s.length >= 4 && msg.contains(s)) {
        msg = msg.replaceAll(s, '[redacted]');
      }
    }
    msg = msg.replaceAll(
      RegExp(r'meshvpn-invite:\S+', caseSensitive: false),
      'meshvpn-invite:[redacted]',
    );
    msg = msg.replaceAll(
      RegExp(r'"bundle_token"\s*:\s*"[^"]*"', caseSensitive: false),
      '"bundle_token":"[redacted]"',
    );
    msg = msg.replaceAll(
      RegExp(r'"box_private_key"\s*:\s*"[^"]*"', caseSensitive: false),
      '"box_private_key":"[redacted]"',
    );
    if (secret.startsWith('meshvpn-invite:')) {
      final body = secret.substring('meshvpn-invite:'.length).trim();
      if (body.length >= 16 && msg.contains(body.substring(0, 16))) {
        msg = 'localapi: ${err.code} ([redacted])';
      }
    }
  } else {
    if (secret.length >= 4 && msg.contains(secret)) {
      msg = msg.replaceAll(secret, '[redacted]');
    }
    if (secret.length >= 16 && msg.contains(secret.substring(0, 16))) {
      msg = 'localapi: ${err.code} ([redacted])';
    }
  }
  final clean = sanitizeLocalApiMessage(msg);
  Map<String, Object?>? safeDetails;
  final rawDetails = err.details;
  if (rawDetails != null) {
    final kept = <String, Object?>{};
    for (final key in const <String>['max_bytes', 'min_v', 'max_v']) {
      final value = rawDetails[key];
      if (value is int) {
        kept[key] = value;
      }
    }
    if (kept.isNotEmpty) {
      safeDetails = kept;
    }
  }
  return LocalApiException(
    code: err.code,
    message: clean.isEmpty ? 'localapi: ${err.code}' : clean,
    retryable: err.retryable,
    details: safeDetails,
  );
}

List<String> _collectInviteSecrets(String trimmed) {
  final secrets = <String>[];
  if (trimmed.isNotEmpty) {
    secrets.add(trimmed);
  }
  String? jsonText;
  if (trimmed.startsWith('meshvpn-invite:')) {
    final payload = trimmed.substring('meshvpn-invite:'.length).trim();
    if (payload.isNotEmpty) {
      secrets.add(payload);
      try {
        final padded = base64Url.normalize(payload);
        jsonText = utf8.decode(base64Url.decode(padded));
      } on FormatException {
        // Raw URI and payload are still added above.
      }
    }
  } else if (trimmed.startsWith('{')) {
    jsonText = trimmed;
  }
  if (jsonText != null) {
    try {
      final decoded = jsonDecode(jsonText);
      if (decoded is Map<String, Object?>) {
        final token = decoded['bundle_token'];
        if (token is String && token.isNotEmpty) {
          secrets.add(token);
        }
      }
    } on FormatException {
      // Ignore malformed JSON; full trimmed input is already scrubbed.
    }
  }
  return secrets;
}
