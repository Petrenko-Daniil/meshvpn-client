import 'dart:convert';
import 'dart:io';

import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/explain_snapshot.dart';

/// Outcome kind of a `meshvpn rules check FILE --json` run.
enum RulesCheckKind { idle, ready, error }

/// Match decision returned by `meshvpn rules check` when a domain or IP is
/// given (`match` object in `client/cmd/meshvpn/rules.go`).
class RulesCheckMatch {
  const RulesCheckMatch({
    required this.ruleIndex,
    required this.ruleId,
    required this.source,
    required this.action,
    required this.matchKind,
    required this.matched,
  });

  final int ruleIndex;
  final String ruleId;
  final String source;
  final String action;
  final String matchKind;
  final String matched;
}

/// Decoded `meshvpn rules check --json` report. Only the fields that the CLI
/// emits are read; unknown fields are ignored.
class RulesCheckReport {
  const RulesCheckReport({
    required this.file,
    required this.version,
    required this.rules,
    required this.direct,
    required this.tunnel,
    required this.domains,
    required this.cidrs,
    this.queryDomain = '',
    this.queryIp = '',
    this.matched,
    this.match,
  });

  factory RulesCheckReport.fromJson(Map<String, Object?> json) {
    final query = json['query'];
    final queryMap = query is Map<String, Object?> ? query : null;
    final matchJson = json['match'];
    RulesCheckMatch? match;
    if (matchJson is Map<String, Object?>) {
      match = RulesCheckMatch(
        ruleIndex: _int(matchJson['rule_index']),
        ruleId: _str(matchJson['rule_id']),
        source: _str(matchJson['source']),
        action: _str(matchJson['action']),
        matchKind: _str(matchJson['match_kind']),
        matched: _str(matchJson['matched']),
      );
    }
    final matchedValue = json['matched'];
    return RulesCheckReport(
      file: _str(json['file']),
      version: _int(json['version']),
      rules: _int(json['rules']),
      direct: _int(json['direct']),
      tunnel: _int(json['tunnel']),
      domains: _int(json['domains']),
      cidrs: _int(json['cidrs']),
      queryDomain: queryMap == null ? '' : _str(queryMap['domain']),
      queryIp: queryMap == null ? '' : _str(queryMap['ip']),
      matched: matchedValue is bool ? matchedValue : null,
      match: match,
    );
  }

  final String file;
  final int version;
  final int rules;
  final int direct;
  final int tunnel;
  final int domains;
  final int cidrs;
  final String queryDomain;
  final String queryIp;

  /// Null when no domain or IP was given to the check.
  final bool? matched;
  final RulesCheckMatch? match;

  /// True when the check was run with a domain or IP to test.
  bool get hasQuery => queryDomain.isNotEmpty || queryIp.isNotEmpty;

  static int _int(Object? v) => v is num ? v.toInt() : 0;

  static String _str(Object? v) => v is String ? v : '';
}

/// Immutable result of a rules check.
class RulesCheckResult {
  const RulesCheckResult({
    this.kind = RulesCheckKind.idle,
    this.report,
    this.errorMessage = '',
  });

  final RulesCheckKind kind;
  final RulesCheckReport? report;
  final String errorMessage;
}

/// Read-only client that runs `meshvpn rules check FILE --json` through the
/// configured CLI binary. It never starts the client, touches the OS or the
/// network, and never writes the rules file.
class RulesClient {
  RulesClient({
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

  /// Checks [filePath]. [query] is an optional domain or IP: an IP literal is
  /// passed as `--ip`, anything else as `--domain`. A blank [filePath] returns
  /// [RulesCheckKind.idle] without spawning a subprocess.
  Future<RulesCheckResult> check(String filePath, {String query = ''}) async {
    final path = filePath.trim();
    if (path.isEmpty) {
      return const RulesCheckResult(kind: RulesCheckKind.idle);
    }
    final q = query.trim();
    final args = <String>['rules', 'check', path, '--json'];
    if (q.isNotEmpty) {
      if (InternetAddress.tryParse(q) != null) {
        args.addAll(<String>['--ip', q]);
      } else {
        args.addAll(<String>['--domain', q]);
      }
    }

    final ProcessResult result;
    try {
      result = await _runProcess(binaryPath, args);
    } on ProcessException catch (err) {
      if (err.errorCode == 2 || err.errorCode == 3) {
        return RulesCheckResult(
          kind: RulesCheckKind.error,
          errorMessage: sanitizeDiagnosticText(
            'meshvpn binary not found: $binaryPath',
          ),
        );
      }
      final detail = sanitizeDiagnosticText(err.message);
      return RulesCheckResult(
        kind: RulesCheckKind.error,
        errorMessage: detail.isEmpty
            ? 'Failed to run $binaryPath'
            : 'Failed to run $binaryPath: $detail',
      );
    } on Object catch (err) {
      final detail = sanitizeDiagnosticText(err.toString());
      return RulesCheckResult(
        kind: RulesCheckKind.error,
        errorMessage: detail.isEmpty
            ? 'Failed to run $binaryPath'
            : 'Failed to run $binaryPath: $detail',
      );
    }

    if (result.exitCode != 0) {
      // The CLI reports validation errors on stderr with a non-zero exit code.
      final stderrText = sanitizeDiagnosticText(
        result.stderr?.toString() ?? '',
      );
      final stdoutText = sanitizeDiagnosticText(
        result.stdout?.toString() ?? '',
      );
      final detail = stderrText.isNotEmpty ? stderrText : stdoutText;
      return RulesCheckResult(
        kind: RulesCheckKind.error,
        errorMessage: detail.isEmpty
            ? 'meshvpn rules check exited with code ${result.exitCode}'
            : detail,
      );
    }

    final rawStdout = result.stdout?.toString() ?? '';
    final Object? decoded;
    try {
      decoded = jsonDecode(rawStdout);
    } on FormatException catch (err) {
      final detail = sanitizeDiagnosticText(err.message);
      return RulesCheckResult(
        kind: RulesCheckKind.error,
        errorMessage: detail.isEmpty
            ? 'Invalid JSON from meshvpn rules check'
            : 'Invalid JSON from meshvpn rules check: $detail',
      );
    }

    if (decoded is! Map<String, Object?>) {
      return const RulesCheckResult(
        kind: RulesCheckKind.error,
        errorMessage:
            'Invalid JSON from meshvpn rules check: expected JSON object',
      );
    }
    if (decoded['valid'] != true) {
      return const RulesCheckResult(
        kind: RulesCheckKind.error,
        errorMessage: 'meshvpn rules check reported the file as invalid',
      );
    }

    return RulesCheckResult(
      kind: RulesCheckKind.ready,
      report: RulesCheckReport.fromJson(decoded),
    );
  }
}
