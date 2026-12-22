import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/explain_snapshot.dart';

/// Function signature matching process execution with optional stdin data for
/// injecting a fake runner in tests.
typedef StdinProcessRunner = Future<ProcessResult> Function(
  String executable,
  List<String> arguments, {
  String? stdinData,
});

/// Input source used when enrolling a device via `meshvpn enroll`.
enum InviteInputMode {
  file,
  inline,
}

/// Safe public-key-only result from `meshvpn keygen --json`.
class KeygenResult {
  const KeygenResult({
    this.ok = false,
    this.boxPublicKey = '',
    this.errorMessage = '',
  });

  final bool ok;
  final String boxPublicKey;
  final String errorMessage;

  @override
  String toString() =>
      'KeygenResult(ok: $ok, hasPublicKey: ${boxPublicKey.isNotEmpty})';
}

/// Secret-free enrollment summary matching `meshvpn enroll --json` in
/// `client/cmd/meshvpn/enroll.go`.
class EnrollSummary {
  const EnrollSummary({
    this.status = '',
    this.networkId = '',
    this.deviceId = '',
    this.seq = 0,
    this.bundleHash = '',
    this.chainHead = '',
    this.authority = '',
  });

  factory EnrollSummary.fromJson(Map<String, Object?> json) {
    return EnrollSummary(
      status: _readString(json['status']),
      networkId: _readString(json['network_id']),
      deviceId: _readString(json['device_id']),
      seq: _readInt(json['seq']),
      bundleHash: _readString(json['bundle_hash']),
      chainHead: _readString(json['chain_head']),
      authority: _readString(json['authority']),
    );
  }

  final String status;
  final String networkId;
  final String deviceId;
  final int seq;
  final String bundleHash;
  final String chainHead;
  final String authority;

  @override
  String toString() =>
      'EnrollSummary(status: $status, networkId: $networkId, '
      'deviceId: $deviceId, seq: $seq, authority: $authority)';

  static String _readString(Object? value) =>
      value is String ? sanitizeEnrollText(value) : '';

  static int _readInt(Object? value) {
    if (value is int) {
      return value;
    }
    if (value is num) {
      return value.toInt();
    }
    return 0;
  }
}

/// Outcome of running `meshvpn enroll --json`.
class EnrollResult {
  const EnrollResult({
    this.ok = false,
    this.summary,
    this.errorMessage = '',
  });

  final bool ok;
  final EnrollSummary? summary;
  final String errorMessage;

  @override
  String toString() =>
      'EnrollResult(ok: $ok, hasSummary: ${summary != null})';
}

/// Sanitizes enrollment CLI messages so invite URIs, bundle tokens, private
/// keys, bearer tokens, and raw control characters never reach the UI.
String sanitizeEnrollText(
  String input, {
  Iterable<String> secrets = const <String>[],
  int maxLength = 512,
}) {
  var s = input.replaceAll(RegExp(r'[\r\n\t]+'), ' ').trim();
  for (final secret in secrets) {
    final normalized = secret.replaceAll(RegExp(r'[\r\n\t]+'), ' ').trim();
    if (normalized.length >= 4 && s.contains(normalized)) {
      s = s.replaceAll(normalized, '[redacted]');
    }
  }
  s = s.replaceAll(
    RegExp(r'meshvpn-invite:\S+', caseSensitive: false),
    'meshvpn-invite:[redacted]',
  );
  s = s.replaceAll(
    RegExp(r'"bundle_token"\s*:\s*"[^"]*"', caseSensitive: false),
    '"bundle_token":"[redacted]"',
  );
  s = s.replaceAll(
    RegExp(r'"box_private_key"\s*:\s*"[^"]*"', caseSensitive: false),
    '"box_private_key":"[redacted]"',
  );
  return sanitizeDiagnosticText(s, maxLength: maxLength);
}

List<String> _extractInviteSecrets(String trimmed) {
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
        // Leave jsonText null; raw URI/payload are still redacted.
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
      // Ignore malformed JSON; full trimmed input is already redacted.
    }
  }
  return secrets;
}

/// CLI wrapper for `meshvpn keygen --json` and `meshvpn enroll --json`.
///
/// Inline invite URIs and JSON are always piped over stdin (`--stdin`) so
/// secrets never appear in process argv. Secrets are also redacted from every
/// error message and omitted from `toString()`.
class EnrollClient {
  EnrollClient({
    this.binaryPath = CliVpnClient.defaultBinaryPath,
    StdinProcessRunner? runProcess,
  }) : _runProcess = runProcess ?? _defaultRunProcess;

  static Future<ProcessResult> _defaultRunProcess(
    String executable,
    List<String> arguments, {
    String? stdinData,
  }) async {
    if (stdinData == null) {
      return Process.run(executable, arguments);
    }
    final process = await Process.start(executable, arguments);
    final stdoutFuture = process.stdout.transform(utf8.decoder).join();
    final stderrFuture = process.stderr.transform(utf8.decoder).join();
    try {
      process.stdin.add(utf8.encode(stdinData));
      await process.stdin.flush();
      await process.stdin.close();
    } on IOException {
      // Child may exit before reading all of stdin; still capture exit/stderr.
    }
    final results = await Future.wait<Object>(<Future<Object>>[
      process.exitCode,
      stdoutFuture,
      stderrFuture,
    ]);
    return ProcessResult(
      process.pid,
      results[0] as int,
      results[1] as String,
      results[2] as String,
    );
  }

  /// Path or executable name of the `meshvpn` CLI binary.
  final String binaryPath;

  final StdinProcessRunner _runProcess;

  /// Runs `meshvpn keygen --json` and returns only the generated public key.
  Future<KeygenResult> generateKey({bool force = false}) async {
    final args = <String>[
      'keygen',
      '--json',
      if (force) '--force',
    ];
    final result = await _runCommand(args);
    if (result.error != null) {
      return KeygenResult(ok: false, errorMessage: result.error!);
    }
    final proc = result.processResult!;
    if (proc.exitCode != 0) {
      return KeygenResult(
        ok: false,
        errorMessage: _formatExitError('keygen', proc, const <String>[]),
      );
    }
    final decoded = _decodeJsonObject(proc.stdout?.toString() ?? '');
    if (decoded == null) {
      return const KeygenResult(
        ok: false,
        errorMessage: 'Invalid JSON from meshvpn keygen',
      );
    }
    final pub = decoded['box_public_key'];
    if (pub is! String || pub.trim().isEmpty) {
      return const KeygenResult(
        ok: false,
        errorMessage: 'Invalid JSON from meshvpn keygen: missing box_public_key',
      );
    }
    return KeygenResult(
      ok: true,
      boxPublicKey: sanitizeEnrollText(pub),
    );
  }

  /// Runs `meshvpn enroll --json`.
  ///
  /// When [mode] is [InviteInputMode.inline] — or if [input] looks like an
  /// inline `meshvpn-invite:...` URI or JSON object even in file mode — the
  /// invite is sent over stdin using `--stdin` so it never enters process argv.
  Future<EnrollResult> enroll({
    required InviteInputMode mode,
    required String input,
    bool force = false,
  }) async {
    final trimmed = input.trim();
    if (trimmed.isEmpty) {
      return const EnrollResult(
        ok: false,
        errorMessage: 'Invite input is empty',
      );
    }
    final looksInline =
        trimmed.startsWith('meshvpn-invite:') || trimmed.startsWith('{');
    final useStdin = mode == InviteInputMode.inline || looksInline;
    if (mode == InviteInputMode.file && !useStdin && trimmed == '-') {
      return const EnrollResult(
        ok: false,
        errorMessage: 'Enter a file path or switch to Invite URI / JSON',
      );
    }

    final secrets = useStdin ? _extractInviteSecrets(trimmed) : const <String>[];
    final args = useStdin
        ? <String>[
            'enroll',
            '--stdin',
            '--json',
            if (force) '--force',
          ]
        : <String>[
            'enroll',
            '--json',
            if (force) '--force',
            trimmed,
          ];

    final result = await _runCommand(
      args,
      stdinData: useStdin ? trimmed : null,
      secrets: secrets,
    );
    if (result.error != null) {
      return EnrollResult(ok: false, errorMessage: result.error!);
    }
    final proc = result.processResult!;
    if (proc.exitCode != 0) {
      return EnrollResult(
        ok: false,
        errorMessage: _formatExitError('enroll', proc, secrets),
      );
    }
    final decoded = _decodeJsonObject(proc.stdout?.toString() ?? '');
    if (decoded == null) {
      return const EnrollResult(
        ok: false,
        errorMessage: 'Invalid JSON from meshvpn enroll',
      );
    }
    return EnrollResult(
      ok: true,
      summary: EnrollSummary.fromJson(decoded),
    );
  }

  Future<_CommandOutcome> _runCommand(
    List<String> args, {
    String? stdinData,
    Iterable<String> secrets = const <String>[],
  }) async {
    try {
      final proc = await _runProcess(binaryPath, args, stdinData: stdinData);
      return _CommandOutcome(processResult: proc);
    } on ProcessException catch (err) {
      if (err.errorCode == 2 || err.errorCode == 3) {
        return _CommandOutcome(
          error: sanitizeEnrollText(
            'meshvpn binary not found: $binaryPath',
            secrets: secrets,
          ),
        );
      }
      // Never use err.toString(), which includes ProcessException.arguments.
      final detail = sanitizeEnrollText(err.message, secrets: secrets);
      return _CommandOutcome(
        error: detail.isEmpty
            ? sanitizeEnrollText('Failed to run $binaryPath', secrets: secrets)
            : sanitizeEnrollText(
                'Failed to run $binaryPath: $detail',
                secrets: secrets,
              ),
      );
    } on Object catch (err) {
      final detail = sanitizeEnrollText(err.toString(), secrets: secrets);
      return _CommandOutcome(
        error: detail.isEmpty
            ? sanitizeEnrollText('Failed to run $binaryPath', secrets: secrets)
            : sanitizeEnrollText(
                'Failed to run $binaryPath: $detail',
                secrets: secrets,
              ),
      );
    }
  }

  static String _formatExitError(
    String subcommand,
    ProcessResult proc,
    Iterable<String> secrets,
  ) {
    final stderrText = sanitizeEnrollText(
      proc.stderr?.toString() ?? '',
      secrets: secrets,
    );
    final stdoutText = sanitizeEnrollText(
      proc.stdout?.toString() ?? '',
      secrets: secrets,
    );
    final detail = stderrText.isNotEmpty ? stderrText : stdoutText;
    if (detail.isEmpty) {
      return 'meshvpn $subcommand exited with code ${proc.exitCode}';
    }
    return 'meshvpn $subcommand exited with code ${proc.exitCode}: $detail';
  }

  static Map<String, Object?>? _decodeJsonObject(String raw) {
    final Object? decoded;
    try {
      decoded = jsonDecode(raw);
    } on FormatException {
      return null;
    }
    if (decoded is! Map<String, Object?>) {
      return null;
    }
    return decoded;
  }
}

class _CommandOutcome {
  const _CommandOutcome({this.processResult, this.error});

  final ProcessResult? processResult;
  final String? error;
}
