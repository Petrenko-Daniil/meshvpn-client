import 'package:meshvpn_ui/vpn_client.dart';

/// Go `core/path.State` enum values serialized by `meshvpn explain --json`.
enum PathReadiness {
  healthy(0, 'healthy'),
  suspect(1, 'suspect'),
  failed(2, 'failed'),
  recovering(3, 'recovering'),
  unknown(-1, 'unknown');

  const PathReadiness(this.wireValue, this.label);

  /// Integer serialized by Go's `encoding/json` for `core/path.State`.
  final int wireValue;

  /// Canonical lowercase name matching `State.String()` in `core/path/engine.go`.
  final String label;

  /// Parses either Go's integer encoding or a defensive string representation.
  static PathReadiness fromJson(Object? value) {
    if (value is num) {
      final code = value.toInt();
      for (final state in PathReadiness.values) {
        if (state.wireValue == code) {
          return state;
        }
      }
      return PathReadiness.unknown;
    }
    if (value is String) {
      final normalized = value.trim().toLowerCase();
      for (final state in PathReadiness.values) {
        if (state.label == normalized) {
          return state;
        }
      }
    }
    return PathReadiness.unknown;
  }
}

/// Sanitizes diagnostic text so control characters are flattened, secret-like
/// key/value pairs and bearer tokens are redacted, and output length is capped.
String sanitizeDiagnosticText(String input, {int maxLength = 512}) {
  var s = input.replaceAll(RegExp(r'[\r\n\t]+'), ' ').trim();
  s = s.replaceAllMapped(
    RegExp(r'\b(Bearer)\s+\S+', caseSensitive: false),
    (match) => '${match.group(1)} [redacted]',
  );
  s = s.replaceAllMapped(
    RegExp(
      r'\b(password|passwd|secret|token|private_?key|public_?key|pre_?shared_?key|psk|uuid|short_?id|api_?key|authorization|sni)(\s*[:=]\s*)(?:"[^"]*"|\x27[^\x27]*\x27|\S+)',
      caseSensitive: false,
    ),
    (match) => '${match.group(1)}${match.group(2)}[redacted]',
  );
  if (s.length > maxLength) {
    s = s.substring(0, maxLength);
  }
  return s;
}

/// Safe subset of `core/path.Info` emitted by `meshvpn explain --json`.
///
/// `Detail` is intentionally omitted because it may contain raw dial errors or
/// addresses.
class ExplainPathInfo {
  const ExplainPathInfo({
    this.path = '',
    this.state = PathReadiness.unknown,
    this.since,
    this.reason = '',
    this.verified = false,
    this.conns = 0,
    this.rtt,
    this.baseline,
    this.outerRtt,
    this.cost,
    this.dialTime,
    this.flaps = 0,
    this.probeInFlight = false,
    this.correlated = 0,
    this.correlatedWith = '',
  });

  factory ExplainPathInfo.fromJson(Map<String, Object?> json) {
    return ExplainPathInfo(
      path: _readToken(json['Path']),
      state: PathReadiness.fromJson(json['State']),
      since: _readDateTime(json['Since']),
      reason: _readToken(json['Reason']),
      verified: json['Verified'] is bool ? json['Verified']! as bool : false,
      conns: _readInt(json['Conns']),
      rtt: _readDurationNanos(json['RTT']),
      baseline: _readDurationNanos(json['Baseline']),
      outerRtt: _readDurationNanos(json['OuterRTT']),
      cost: _readDurationNanos(json['Cost']),
      dialTime: _readDurationNanos(json['DialTime']),
      flaps: _readInt(json['Flaps']),
      probeInFlight: json['ProbeInFlight'] is bool
          ? json['ProbeInFlight']! as bool
          : false,
      correlated: _readInt(json['Correlated']),
      correlatedWith: _readToken(json['CorrelatedWith']),
    );
  }

  final String path;
  final PathReadiness state;
  final DateTime? since;
  final String reason;
  final bool verified;
  final int conns;
  final Duration? rtt;
  final Duration? baseline;
  final Duration? outerRtt;
  final Duration? cost;
  final Duration? dialTime;
  final int flaps;
  final bool probeInFlight;
  final int correlated;
  final String correlatedWith;

  @override
  String toString() =>
      'ExplainPathInfo(path: $path, state: ${state.label}, reason: $reason, '
      'verified: $verified, conns: $conns)';
}

/// Safe representation of `core/path.Switch` emitted by `meshvpn explain --json`.
class ExplainSwitch {
  const ExplainSwitch({
    this.at,
    this.key = '',
    this.from = '',
    this.to = '',
    this.reason = '',
  });

  factory ExplainSwitch.fromJson(Map<String, Object?> json) {
    return ExplainSwitch(
      at: _readDateTime(json['At']),
      key: _readToken(json['Key']),
      from: _readToken(json['From']),
      to: _readToken(json['To']),
      reason: _readToken(json['Reason']),
    );
  }

  final DateTime? at;
  final String key;
  final String from;
  final String to;
  final String reason;

  @override
  String toString() =>
      'ExplainSwitch(key: $key, from: $from, to: $to, reason: $reason)';
}

/// Safe subset of `core/path.Transition` emitted by `meshvpn explain --json`.
///
/// `Detail` is intentionally omitted because it may contain raw dial errors or
/// addresses.
class ExplainTransition {
  const ExplainTransition({
    this.at,
    this.path = '',
    this.from = PathReadiness.unknown,
    this.to = PathReadiness.unknown,
    this.reason = '',
  });

  factory ExplainTransition.fromJson(Map<String, Object?> json) {
    return ExplainTransition(
      at: _readDateTime(json['At']),
      path: _readToken(json['Path']),
      from: PathReadiness.fromJson(json['From']),
      to: PathReadiness.fromJson(json['To']),
      reason: _readToken(json['Reason']),
    );
  }

  final DateTime? at;
  final String path;
  final PathReadiness from;
  final PathReadiness to;
  final String reason;

  @override
  String toString() =>
      'ExplainTransition(path: $path, from: ${from.label}, to: ${to.label}, '
      'reason: $reason)';
}

/// Representation of `core/path.Stats` emitted by `meshvpn explain --json`.
class ExplainStats {
  const ExplainStats({
    this.probes = 0,
    this.deepProbes = 0,
    this.newHandshakes = 0,
    this.deepBytes = 0,
  });

  factory ExplainStats.fromJson(Map<String, Object?> json) {
    return ExplainStats(
      probes: _readInt(json['Probes']),
      deepProbes: _readInt(json['DeepProbes']),
      newHandshakes: _readInt(json['NewHandshakes']),
      deepBytes: _readInt(json['DeepBytes']),
    );
  }

  final int probes;
  final int deepProbes;
  final int newHandshakes;
  final int deepBytes;

  bool get isZero =>
      probes == 0 && deepProbes == 0 && newHandshakes == 0 && deepBytes == 0;

  @override
  String toString() =>
      'ExplainStats(probes: $probes, deepProbes: $deepProbes, '
      'newHandshakes: $newHandshakes, deepBytes: $deepBytes)';
}

/// Secret-free diagnostic snapshot matching `agent.Snapshot` in
/// `client/agent/agent.go` (`meshvpn explain --json FILE`).
///
/// Only allow-listed structural fields are parsed; `Detail` and any unknown
/// keys are ignored so secrets and raw dial addresses cannot reach the UI.
class ExplainSnapshot {
  /// Matches `VpnStatus.defaultStaleThreshold` because `waitForSignalSet`
  /// writes the explain snapshot on the same 5 s cadence as `status.json`.
  static const Duration defaultStaleThreshold = VpnStatus.defaultStaleThreshold;

  const ExplainSnapshot({
    this.at,
    this.paths = const <ExplainPathInfo>[],
    this.history = const <ExplainTransition>[],
    this.switches = const <ExplainSwitch>[],
    this.stats = const ExplainStats(),
  });

  factory ExplainSnapshot.fromJson(Map<String, Object?> json) {
    return ExplainSnapshot(
      at: _readDateTime(json['at']),
      paths: _readList(json['paths'], ExplainPathInfo.fromJson),
      history: _readList(json['history'], ExplainTransition.fromJson),
      switches: _readList(json['switches'], ExplainSwitch.fromJson),
      stats: json['stats'] is Map<String, Object?>
          ? ExplainStats.fromJson(json['stats']! as Map<String, Object?>)
          : const ExplainStats(),
    );
  }

  final DateTime? at;
  final List<ExplainPathInfo> paths;
  final List<ExplainTransition> history;
  final List<ExplainSwitch> switches;
  final ExplainStats stats;

  bool get isEmpty =>
      paths.isEmpty && history.isEmpty && switches.isEmpty && stats.isZero;

  /// Age of the snapshot relative to [now], or `null` when [at] is unset/zero.
  Duration? snapshotAge({required DateTime now}) {
    if (VpnStatus.isZeroTime(at)) {
      return null;
    }
    final diff = now.toUtc().difference(at!.toUtc());
    return diff.isNegative ? Duration.zero : diff;
  }

  /// Whether [at] is older than [threshold] relative to [now].
  bool isStale({
    required DateTime now,
    Duration threshold = defaultStaleThreshold,
  }) {
    final age = snapshotAge(now: now);
    if (age == null) {
      return false;
    }
    return age > threshold;
  }

  /// Returns the latest primary switch recorded for each class key
  /// (`"tcp"`, `"udp"`, ...).
  Map<String, ExplainSwitch> latestSwitchByKey() {
    final latest = <String, ExplainSwitch>{};
    for (final sw in switches) {
      if (sw.key.isEmpty) {
        continue;
      }
      latest[sw.key] = sw;
    }
    return latest;
  }

  @override
  String toString() =>
      'ExplainSnapshot(at: $at, paths: ${paths.length}, '
      'switches: ${switches.length}, history: ${history.length}, stats: $stats)';
}

String _readToken(Object? value) {
  if (value is! String) {
    return '';
  }
  return value.replaceAll(RegExp(r'[\r\n\t]+'), ' ').trim();
}

int _readInt(Object? value) {
  if (value is int) {
    return value;
  }
  if (value is num) {
    return value.toInt();
  }
  return 0;
}

Duration? _readDurationNanos(Object? value) {
  if (value is! num) {
    return null;
  }
  final nanos = value.toInt();
  if (nanos <= 0) {
    return null;
  }
  return Duration(microseconds: (nanos / 1000).round());
}

DateTime? _readDateTime(Object? value) {
  if (value is String && value.isNotEmpty) {
    return DateTime.tryParse(value);
  }
  return null;
}

List<T> _readList<T>(
  Object? raw,
  T Function(Map<String, Object?>) fromJson,
) {
  if (raw is! List<Object?>) {
    return <T>[];
  }
  final out = <T>[];
  for (final item in raw) {
    if (item is Map<String, Object?>) {
      out.add(fromJson(item));
    }
  }
  return List<T>.unmodifiable(out);
}
