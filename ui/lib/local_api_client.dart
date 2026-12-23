import 'dart:async';
import 'dart:convert';

import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/local_api_transport.dart';
import 'package:meshvpn_ui/vpn_client.dart';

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
  });

  final LocalApiTransport transport;
  final Duration frameTimeout;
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

  Future<Map<String, Object?>> _call(String command) async {
    final id = _allocateId();
    final requestJson = jsonEncode(<String, Object?>{
      'v': localApiProtocolVersion,
      'id': id,
      'cmd': command,
      'params': const <String, Object?>{},
    });

    final rawResponse = await transport.sendRequest(
      requestJson,
      timeout: frameTimeout,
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
