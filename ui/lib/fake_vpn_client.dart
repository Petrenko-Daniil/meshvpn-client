import 'dart:async';

import 'package:meshvpn_ui/vpn_client.dart';

/// In-memory [VpnClient] for UI development and widget tests.
///
/// Uses documentation-safe logical identifiers and never touches the network,
/// filesystem, or real credentials.
class FakeVpnClient implements VpnClient {
  FakeVpnClient({
    VpnStatus initialStatus = const VpnStatus(),
    this.mode = 'tun',
    this.pathId = 'p-entry-a',
    this.server = 'entry-a',
    this.exit = 'exit-b',
    this.transport = 'reality-vision',
    this.bundleSeq = 1,
    this.connectError,
    this.disconnectError,
    DateTime Function()? now,
  })  : _status = initialStatus,
        _now = now ?? _defaultNow;

  static DateTime _defaultNow() => DateTime.now().toUtc();

  final String mode;
  final String pathId;
  final String server;
  final String exit;
  final String transport;
  final int bundleSeq;
  final String? connectError;
  final String? disconnectError;
  final DateTime Function() _now;

  final StreamController<VpnStatus> _controller =
      StreamController<VpnStatus>.broadcast();

  VpnStatus _status;
  bool _disposed = false;

  /// Number of times [connect] has been invoked.
  int connectCalls = 0;

  /// Number of times [disconnect] has been invoked.
  int disconnectCalls = 0;

  @override
  VpnStatus get currentStatus => _status;

  @override
  Stream<VpnStatus> get statusStream => _controller.stream;

  @override
  bool get canControl => true;

  @override
  String? get controlDisabledReason => null;

  /// Emits an arbitrary status snapshot to listeners.
  void emit(VpnStatus status) {
    _status = status;
    if (!_disposed && !_controller.isClosed) {
      _controller.add(status);
    }
  }

  @override
  Future<void> connect() async {
    connectCalls++;
    final ts = _now().toUtc();
    emit(
      VpnStatus(
        state: VpnState.connecting.wireValue,
        mode: mode,
        running: true,
        startedAt: ts,
        updatedAt: ts,
        uptimeSeconds: 0,
        pathId: pathId,
        server: server,
        exit: exit,
        transport: transport,
        pathState: 'probing',
        bundleSeq: bundleSeq,
      ),
    );

    if (connectError != null && connectError!.isNotEmpty) {
      emit(
        VpnStatus(
          state: VpnState.error.wireValue,
          mode: mode,
          running: false,
          updatedAt: ts,
          uptimeSeconds: 0,
          lastError: connectError!,
          bundleSeq: bundleSeq,
        ),
      );
      return;
    }

    emit(
      VpnStatus(
        state: VpnState.connected.wireValue,
        mode: mode,
        running: true,
        startedAt: ts,
        updatedAt: ts,
        uptimeSeconds: 0,
        pathId: pathId,
        server: server,
        exit: exit,
        transport: transport,
        pathState: 'healthy',
        bundleSeq: bundleSeq,
      ),
    );
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    final ts = _now().toUtc();
    emit(
      _status.copyWith(
        state: VpnState.stopping.wireValue,
        updatedAt: ts,
      ),
    );

    if (disconnectError != null && disconnectError!.isNotEmpty) {
      emit(
        _status.copyWith(
          state: VpnState.error.wireValue,
          running: false,
          uptimeSeconds: 0,
          updatedAt: ts,
          lastError: disconnectError!,
        ),
      );
      return;
    }

    emit(
      VpnStatus(
        state: VpnState.stopped.wireValue,
        mode: mode,
        running: false,
        updatedAt: ts,
        uptimeSeconds: 0,
        bundleSeq: bundleSeq,
      ),
    );
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    unawaited(_controller.close());
  }
}
