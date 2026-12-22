import 'dart:convert';
import 'dart:io';

import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/explain_snapshot.dart';

/// Lifecycle state of an `meshvpn explain --json FILE` read.
enum ExplainStateKind {
  idle,
  loading,
  ready,
  error,
}

/// Immutable result of running `meshvpn explain --json FILE`.
class ExplainResult {
  const ExplainResult({
    this.kind = ExplainStateKind.idle,
    this.snapshot,
    this.errorMessage = '',
    this.filePath = '',
  });

  final ExplainStateKind kind;
  final ExplainSnapshot? snapshot;
  final String errorMessage;
  final String filePath;
}

/// Read-only client that runs `meshvpn explain --json FILE` without elevation.
///
/// No mutating commands, network calls, or clipboard writes are performed.
class ExplainClient {
  ExplainClient({
    this.binaryPath = CliVpnClient.defaultBinaryPath,
    ProcessRunner? runProcess,
  }) : _runProcess = runProcess ?? _defaultRunProcess;

  static Future<ProcessResult> _defaultRunProcess(
    String executable,
    List<String> arguments,
  ) {
    return Process.run(executable, arguments);
  }

  /// Path or executable name of the `meshvpn` CLI binary.
  final String binaryPath;

  final ProcessRunner _runProcess;

  /// Runs `meshvpn explain --json <filePath>` and decodes the allow-listed
  /// snapshot fields.
  ///
  /// When [filePath] is blank, returns [ExplainStateKind.idle] without spawning
  /// a subprocess.
  Future<ExplainResult> fetch(String filePath) async {
    final trimmed = filePath.trim();
    if (trimmed.isEmpty) {
      return const ExplainResult(kind: ExplainStateKind.idle);
    }

    final ProcessResult result;
    try {
      result = await _runProcess(
        binaryPath,
        <String>['explain', '--json', trimmed],
      );
    } on ProcessException catch (err) {
      if (err.errorCode == 2 || err.errorCode == 3) {
        return ExplainResult(
          kind: ExplainStateKind.error,
          filePath: trimmed,
          errorMessage: sanitizeDiagnosticText(
            'meshvpn binary not found: $binaryPath',
          ),
        );
      }
      final detail = sanitizeDiagnosticText(err.message);
      return ExplainResult(
        kind: ExplainStateKind.error,
        filePath: trimmed,
        errorMessage: detail.isEmpty
            ? 'Failed to run $binaryPath'
            : 'Failed to run $binaryPath: $detail',
      );
    } on Object catch (err) {
      final detail = sanitizeDiagnosticText(err.toString());
      return ExplainResult(
        kind: ExplainStateKind.error,
        filePath: trimmed,
        errorMessage: detail.isEmpty
            ? 'Failed to run $binaryPath'
            : 'Failed to run $binaryPath: $detail',
      );
    }

    if (result.exitCode != 0) {
      final stderrText = sanitizeDiagnosticText(result.stderr?.toString() ?? '');
      final stdoutText = sanitizeDiagnosticText(result.stdout?.toString() ?? '');
      final detail = stderrText.isNotEmpty ? stderrText : stdoutText;
      return ExplainResult(
        kind: ExplainStateKind.error,
        filePath: trimmed,
        errorMessage: detail.isEmpty
            ? 'meshvpn explain exited with code ${result.exitCode}'
            : 'meshvpn explain exited with code ${result.exitCode}: $detail',
      );
    }

    final rawStdout = result.stdout?.toString() ?? '';
    final Object? decoded;
    try {
      decoded = jsonDecode(rawStdout);
    } on FormatException catch (err) {
      final detail = sanitizeDiagnosticText(err.message);
      return ExplainResult(
        kind: ExplainStateKind.error,
        filePath: trimmed,
        errorMessage: detail.isEmpty
            ? 'Invalid JSON from meshvpn explain'
            : 'Invalid JSON from meshvpn explain: $detail',
      );
    }

    if (decoded is! Map<String, Object?>) {
      return ExplainResult(
        kind: ExplainStateKind.error,
        filePath: trimmed,
        errorMessage: 'Invalid JSON from meshvpn explain: expected JSON object',
      );
    }

    return ExplainResult(
      kind: ExplainStateKind.ready,
      filePath: trimmed,
      snapshot: ExplainSnapshot.fromJson(decoded),
    );
  }
}
