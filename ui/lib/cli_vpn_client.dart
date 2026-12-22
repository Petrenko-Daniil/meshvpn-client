import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:meshvpn_ui/vpn_client.dart';

/// Function signature matching [Process.run] for injecting a fake runner in
/// tests.
typedef ProcessRunner = Future<ProcessResult> Function(
  String executable,
  List<String> arguments,
);

/// Read-only [VpnClient] that periodically executes `meshvpn status --json`.
///
/// This client never elevates privileges and never invokes mutating commands.
/// [connect] and [disconnect] throw [UnsupportedError] while [canControl] is
/// `false`.
class CliVpnClient implements VpnClient {
  CliVpnClient({
    this.binaryPath = defaultBinaryPath,
    this.pollInterval = defaultPollInterval,
    ProcessRunner? runProcess,
    bool autoStart = true,
  }) : _runProcess = runProcess ?? _defaultRunProcess {
    if (autoStart) {
      start();
    }
  }

  /// Default executable name resolved via `PATH`.
  static const String defaultBinaryPath = 'meshvpn';

  /// Default polling interval between status checks.
  static const Duration defaultPollInterval = Duration(seconds: 2);

  /// User-facing reason explaining why Connect/Disconnect are disabled.
  static const String readOnlyReason =
      'Read-only mode: Connect/Disconnect is disabled (no elevation).';

  static const int _maxErrorLength = 512;

  static Future<ProcessResult> _defaultRunProcess(
    String executable,
    List<String> arguments,
  ) {
    return Process.run(executable, arguments);
  }

  /// Path or executable name of the `meshvpn` CLI binary.
  final String binaryPath;

  /// Interval between periodic `meshvpn status --json` invocations.
  final Duration pollInterval;

  final ProcessRunner _runProcess;
  final StreamController<VpnStatus> _controller =
      StreamController<VpnStatus>.broadcast();

  VpnStatus _status = const VpnStatus();
  Timer? _timer;
  Future<void>? _inFlight;
  bool _started = false;
  bool _disposed = false;

  @override
  VpnStatus get currentStatus => _status;

  @override
  Stream<VpnStatus> get statusStream => _controller.stream;

  @override
  bool get canControl => false;

  @override
  String? get controlDisabledReason => readOnlyReason;

  /// Begins polling immediately and schedules periodic refreshes.
  ///
  /// Calling [start] more than once or after [dispose] is a no-op.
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

  /// Runs `meshvpn status --json` once and emits the resulting status.
  ///
  /// If a poll is already running, returns the in-flight future instead of
  /// spawning a second process.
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
    final next = await _fetchStatus();
    if (_disposed) {
      return;
    }
    _emit(next);
  }

  Future<VpnStatus> _fetchStatus() async {
    final ProcessResult result;
    try {
      result = await _runProcess(binaryPath, const <String>['status', '--json']);
    } on ProcessException catch (err) {
      if (err.errorCode == 2 || err.errorCode == 3) {
        return _errorStatus('meshvpn binary not found: $binaryPath');
      }
      final detail = _sanitizeError(err.message);
      return _errorStatus(
        detail.isEmpty
            ? 'Failed to run $binaryPath'
            : 'Failed to run $binaryPath: $detail',
      );
    } on Object catch (err) {
      final detail = _sanitizeError(err.toString());
      return _errorStatus(
        detail.isEmpty
            ? 'Failed to run $binaryPath'
            : 'Failed to run $binaryPath: $detail',
      );
    }

    if (result.exitCode != 0) {
      final stderrText = _sanitizeError(result.stderr?.toString() ?? '');
      final stdoutText = _sanitizeError(result.stdout?.toString() ?? '');
      final detail = stderrText.isNotEmpty ? stderrText : stdoutText;
      return _errorStatus(
        detail.isEmpty
            ? 'meshvpn exited with code ${result.exitCode}'
            : 'meshvpn exited with code ${result.exitCode}: $detail',
      );
    }

    final rawStdout = result.stdout?.toString() ?? '';
    final Object? decoded;
    try {
      decoded = jsonDecode(rawStdout);
    } on FormatException catch (err) {
      final detail = _sanitizeError(err.message);
      return _errorStatus(
        detail.isEmpty
            ? 'Invalid JSON from meshvpn status'
            : 'Invalid JSON from meshvpn status: $detail',
      );
    }

    if (decoded is! Map<String, Object?>) {
      return _errorStatus(
        'Invalid JSON from meshvpn status: expected JSON object',
      );
    }

    return VpnStatus.fromJson(decoded);
  }

  VpnStatus _errorStatus(String message) {
    return VpnStatus(
      state: VpnState.error.wireValue,
      running: false,
      lastError: _sanitizeError(message),
    );
  }

  void _emit(VpnStatus status) {
    _status = status;
    if (!_disposed && !_controller.isClosed) {
      _controller.add(status);
    }
  }

  static String _sanitizeError(String input) {
    var s = input.replaceAll(RegExp(r'[\r\n\t]+'), ' ').trim();
    if (s.length > _maxErrorLength) {
      s = s.substring(0, _maxErrorLength);
    }
    return s;
  }

  @override
  Future<void> connect() {
    throw UnsupportedError(readOnlyReason);
  }

  @override
  Future<void> disconnect() {
    throw UnsupportedError(readOnlyReason);
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _timer?.cancel();
    _timer = null;
    unawaited(_controller.close());
  }
}
