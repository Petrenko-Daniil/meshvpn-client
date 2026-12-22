import 'dart:async';

/// Coarse client lifecycle states emitted by `meshvpn status --json`
/// (`client/cmd/meshvpn/status.go`).
enum VpnState {
  starting('starting', 'Starting'),
  connecting('connecting', 'Connecting'),
  connected('connected', 'Connected'),
  degraded('degraded', 'Degraded'),
  noPath('no_path', 'No path'),
  stopping('stopping', 'Stopping'),
  stopped('stopped', 'Stopped'),
  error('error', 'Error');

  const VpnState(this.wireValue, this.label);

  /// Exact JSON string emitted by `meshvpn status --json`.
  final String wireValue;

  /// Human-readable label for display.
  final String label;

  /// Maps a wire state string to [VpnState]. Empty or unknown values map to
  /// [stopped] (matching `readStatus` empty-state fallback) or [error].
  static VpnState fromWire(String value) {
    if (value.isEmpty) {
      return VpnState.stopped;
    }
    for (final state in VpnState.values) {
      if (state.wireValue == value) {
        return state;
      }
    }
    return VpnState.error;
  }

  /// Whether the client is currently in an active session where Disconnect is
  /// the primary action.
  bool get isActive =>
      this == VpnState.starting ||
      this == VpnState.connecting ||
      this == VpnState.connected ||
      this == VpnState.degraded;
}

/// Visual state presented by the status screen, extending [VpnState] with
/// freshness indicators for stale and missing status reports.
enum VisualStatusKind {
  starting,
  connecting,
  connected,
  degraded,
  noPath,
  stopping,
  stopped,
  error,
  stale,
  missing,
}

/// Secret-free runtime status matching `statusReport` in
/// `client/cmd/meshvpn/status.go` (`meshvpn status --json`).
///
/// Only logical node IDs, transport profile IDs, lifecycle state, uptime, and
/// sanitized error messages are represented.
class VpnStatus {
  /// Default threshold after which an active status report whose `updated_at`
  /// timestamp has stopped advancing is treated as stale (`meshvpn` refreshes
  /// `status.json` every 5 s in `waitForSignal`).
  static const Duration defaultStaleThreshold = Duration(seconds: 30);

  /// Returns whether [value] is null or represents Go's zero `time.Time`
  /// (`0001-01-01T00:00:00Z`).
  static bool isZeroTime(DateTime? value) =>
      value == null || value.toUtc().year <= 1;

  const VpnStatus({
    this.state = 'stopped',
    this.mode = '',
    this.pid,
    this.running = false,
    this.startedAt,
    this.updatedAt,
    this.uptimeSeconds = 0,
    this.pathId = '',
    this.server = '',
    this.exit = '',
    this.transport = '',
    this.pathState = '',
    this.lastError = '',
    this.bundleSeq,
    this.bundleSoftExpired = false,
    this.bundleSoftExpiryAt,
    this.warning = '',
  });

  /// Constructs a [VpnStatus] from decoded `meshvpn status --json` output.
  factory VpnStatus.fromJson(Map<String, Object?> json) {
    final rawState = _readString(json['state']);
    return VpnStatus(
      state: rawState.isEmpty ? VpnState.stopped.wireValue : rawState,
      mode: _readString(json['mode']),
      pid: _readInt(json['pid']),
      running: json['running'] is bool ? json['running']! as bool : false,
      startedAt: _readDateTime(json['started_at']),
      updatedAt: _readDateTime(json['updated_at']),
      uptimeSeconds: _readInt(json['uptime_seconds']) ?? 0,
      pathId: _readString(json['path_id']),
      server: _readString(json['server']),
      exit: _readString(json['exit']),
      transport: _readString(json['transport']),
      pathState: _readString(json['path_state']),
      lastError: _readString(json['last_error']),
      bundleSeq: _readInt(json['bundle_seq']),
      bundleSoftExpired: json['bundle_soft_expired'] is bool
          ? json['bundle_soft_expired']! as bool
          : false,
      bundleSoftExpiryAt: _readDateTime(json['bundle_soft_expiry_at']),
      warning: _readString(json['warning']),
    );
  }

  /// Lifecycle state (`"state"`).
  final String state;

  /// Runtime mode, e.g. `"tun"` or `"proxy"` (`"mode"`, omitted when empty).
  final String mode;

  /// Client process ID (`"pid"`, omitted when unset).
  final int? pid;

  /// Whether the client process is running (`"running"`).
  final bool running;

  /// Process start timestamp in UTC (`"started_at"`, omitted when unset).
  final DateTime? startedAt;

  /// Last status update timestamp in UTC (`"updated_at"`, omitted when unset).
  final DateTime? updatedAt;

  /// Elapsed uptime in whole seconds (`"uptime_seconds"`).
  final int uptimeSeconds;

  /// Selected logical path identifier (`"path_id"`, omitted when empty).
  final String pathId;

  /// Selected entry node logical ID (`"server"`).
  final String server;

  /// Selected exit node logical ID (`"exit"`, omitted when empty or same as entry).
  final String exit;

  /// Transport profile identifier (`"transport"`).
  final String transport;

  /// Selected path kernel state (`"path_state"`, omitted when empty).
  final String pathState;

  /// Sanitized last error message (`"last_error"`).
  final String lastError;

  /// Applied bundle sequence number (`"bundle_seq"`, omitted when unset or zero).
  final int? bundleSeq;

  /// Whether the active bundle is past its soft expiry (`"bundle_soft_expired"`).
  final bool bundleSoftExpired;

  /// Active bundle soft expiry timestamp in UTC (`"bundle_soft_expiry_at"`).
  final DateTime? bundleSoftExpiryAt;

  /// Non-fatal runtime warning such as soft expiry (`"warning"`).
  final String warning;

  /// Parsed enum form of [state].
  VpnState get vpnState => VpnState.fromWire(state);

  /// Whether the active bundle should be treated as past soft expiry at [now].
  bool isBundleSoftExpiredAt({required DateTime now}) {
    if (bundleSoftExpired) {
      return true;
    }
    if (isZeroTime(bundleSoftExpiryAt)) {
      return false;
    }
    return now.toUtc().isAfter(bundleSoftExpiryAt!.toUtc());
  }

  /// Whether this report represents an absent `status.json` (no runtime data
  /// recorded yet, matching `readStatus` returning `statusReport{State: "stopped"}`
  /// on `os.ErrNotExist`).
  bool get isMissing =>
      !running &&
      vpnState == VpnState.stopped &&
      isZeroTime(updatedAt) &&
      isZeroTime(startedAt) &&
      (pid == null || pid! <= 0) &&
      mode.isEmpty &&
      pathId.isEmpty &&
      server.isEmpty &&
      exit.isEmpty &&
      transport.isEmpty &&
      pathState.isEmpty &&
      lastError.isEmpty &&
      (bundleSeq == null || bundleSeq! <= 0) &&
      !bundleSoftExpired &&
      isZeroTime(bundleSoftExpiryAt) &&
      warning.isEmpty;

  /// Elapsed time since [updatedAt], or `null` when [updatedAt] is unset/zero.
  Duration? statusAge({required DateTime now}) {
    if (isZeroTime(updatedAt)) {
      return null;
    }
    final diff = now.toUtc().difference(updatedAt!.toUtc());
    return diff.isNegative ? Duration.zero : diff;
  }

  /// Whether an active or running status report has stopped updating beyond
  /// [threshold].
  bool isStale({
    required DateTime now,
    Duration threshold = defaultStaleThreshold,
  }) {
    if (!running && vpnState == VpnState.stopped) {
      return false;
    }
    final age = statusAge(now: now);
    if (age == null) {
      return false;
    }
    return age > threshold;
  }

  /// Resolves the prominent visual state, prioritizing errors, missing reports,
  /// and stale active reports.
  VisualStatusKind visualKind({
    required DateTime now,
    Duration staleThreshold = defaultStaleThreshold,
  }) {
    final parsed = vpnState;
    if (parsed == VpnState.error) {
      return VisualStatusKind.error;
    }
    if (isMissing) {
      return VisualStatusKind.missing;
    }
    if (isStale(now: now, threshold: staleThreshold)) {
      return VisualStatusKind.stale;
    }
    return switch (parsed) {
      VpnState.starting => VisualStatusKind.starting,
      VpnState.connecting => VisualStatusKind.connecting,
      VpnState.connected => VisualStatusKind.connected,
      VpnState.degraded => VisualStatusKind.degraded,
      VpnState.noPath => VisualStatusKind.noPath,
      VpnState.stopping => VisualStatusKind.stopping,
      VpnState.stopped => VisualStatusKind.stopped,
      VpnState.error => VisualStatusKind.error,
    };
  }

  /// Display form matching `formatStatus` in `client/cmd/meshvpn/status.go`.
  String get formattedPath {
    if (server.isEmpty) {
      return pathId;
    }
    if (exit.isNotEmpty) {
      return '$server -> $exit';
    }
    return server;
  }

  /// Serializes using the exact JSON keys of `meshvpn status --json`.
  Map<String, Object?> toJson() {
    final out = <String, Object?>{
      'state': state,
      if (mode.isNotEmpty) 'mode': mode,
      if (pid != null && pid! > 0) 'pid': pid,
      'running': running,
      if (startedAt != null) 'started_at': startedAt!.toUtc().toIso8601String(),
      if (updatedAt != null) 'updated_at': updatedAt!.toUtc().toIso8601String(),
      'uptime_seconds': uptimeSeconds,
      if (pathId.isNotEmpty) 'path_id': pathId,
      'server': server,
      if (exit.isNotEmpty) 'exit': exit,
      'transport': transport,
      if (pathState.isNotEmpty) 'path_state': pathState,
      'last_error': lastError,
      if (bundleSeq != null && bundleSeq! > 0) 'bundle_seq': bundleSeq,
      if (bundleSoftExpired) 'bundle_soft_expired': bundleSoftExpired,
      if (!isZeroTime(bundleSoftExpiryAt))
        'bundle_soft_expiry_at': bundleSoftExpiryAt!.toUtc().toIso8601String(),
      if (warning.isNotEmpty) 'warning': warning,
    };
    return out;
  }

  VpnStatus copyWith({
    String? state,
    String? mode,
    int? pid,
    bool clearPid = false,
    bool? running,
    DateTime? startedAt,
    bool clearStartedAt = false,
    DateTime? updatedAt,
    bool clearUpdatedAt = false,
    int? uptimeSeconds,
    String? pathId,
    String? server,
    String? exit,
    String? transport,
    String? pathState,
    String? lastError,
    int? bundleSeq,
    bool clearBundleSeq = false,
    bool? bundleSoftExpired,
    DateTime? bundleSoftExpiryAt,
    bool clearBundleSoftExpiryAt = false,
    String? warning,
  }) {
    return VpnStatus(
      state: state ?? this.state,
      mode: mode ?? this.mode,
      pid: clearPid ? null : (pid ?? this.pid),
      running: running ?? this.running,
      startedAt: clearStartedAt ? null : (startedAt ?? this.startedAt),
      updatedAt: clearUpdatedAt ? null : (updatedAt ?? this.updatedAt),
      uptimeSeconds: uptimeSeconds ?? this.uptimeSeconds,
      pathId: pathId ?? this.pathId,
      server: server ?? this.server,
      exit: exit ?? this.exit,
      transport: transport ?? this.transport,
      pathState: pathState ?? this.pathState,
      lastError: lastError ?? this.lastError,
      bundleSeq: clearBundleSeq ? null : (bundleSeq ?? this.bundleSeq),
      bundleSoftExpired: bundleSoftExpired ?? this.bundleSoftExpired,
      bundleSoftExpiryAt: clearBundleSoftExpiryAt
          ? null
          : (bundleSoftExpiryAt ?? this.bundleSoftExpiryAt),
      warning: warning ?? this.warning,
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    return other is VpnStatus &&
        other.state == state &&
        other.mode == mode &&
        other.pid == pid &&
        other.running == running &&
        other.startedAt == startedAt &&
        other.updatedAt == updatedAt &&
        other.uptimeSeconds == uptimeSeconds &&
        other.pathId == pathId &&
        other.server == server &&
        other.exit == exit &&
        other.transport == transport &&
        other.pathState == pathState &&
        other.lastError == lastError &&
        other.bundleSeq == bundleSeq &&
        other.bundleSoftExpired == bundleSoftExpired &&
        other.bundleSoftExpiryAt == bundleSoftExpiryAt &&
        other.warning == warning;
  }

  @override
  int get hashCode => Object.hash(
        state,
        mode,
        pid,
        running,
        startedAt,
        updatedAt,
        uptimeSeconds,
        pathId,
        server,
        exit,
        transport,
        pathState,
        lastError,
        bundleSeq,
        bundleSoftExpired,
        bundleSoftExpiryAt,
        warning,
      );

  @override
  String toString() =>
      'VpnStatus(state: $state, running: $running, path: $formattedPath, '
      'transport: $transport, lastError: $lastError)';

  static String _readString(Object? value) => value is String ? value : '';

  static int? _readInt(Object? value) {
    if (value is int) {
      return value;
    }
    if (value is num) {
      return value.toInt();
    }
    return null;
  }

  static DateTime? _readDateTime(Object? value) {
    if (value is String && value.isNotEmpty) {
      return DateTime.tryParse(value);
    }
    return null;
  }
}

/// Narrow interface between the UI and the underlying MeshVPN client service
/// or CLI.
abstract class VpnClient {
  /// Latest known client status snapshot.
  VpnStatus get currentStatus;

  /// Broadcast stream of status updates.
  Stream<VpnStatus> get statusStream;

  /// Whether [connect] and [disconnect] are supported by this client.
  bool get canControl;

  /// Short user-facing explanation shown when [canControl] is false.
  String? get controlDisabledReason;

  /// Starts or reconnects the VPN client.
  Future<void> connect();

  /// Stops the VPN client.
  Future<void> disconnect();

  /// Releases any stream or IPC resources owned by this client.
  void dispose();
}
