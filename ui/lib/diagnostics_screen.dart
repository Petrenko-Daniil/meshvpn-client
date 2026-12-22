import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/explain_client.dart';
import 'package:meshvpn_ui/explain_snapshot.dart';
import 'package:meshvpn_ui/status_glyph.dart';
import 'package:meshvpn_ui/ui_theme.dart';
import 'package:meshvpn_ui/vpn_client.dart';

/// Read-only diagnostics screen combining `meshvpn explain --json FILE` with
/// bundle metadata and entry/exit context from `meshvpn status --json`.
///
/// Secrets, raw `Detail` strings, and clipboard copy controls are intentionally
/// absent.
class DiagnosticsScreen extends StatefulWidget {
  const DiagnosticsScreen({
    super.key,
    required this.client,
    required this.explainClient,
    required this.explainLogPath,
    this.onExplainLogPathChanged,
    this.now,
    this.staleThreshold = ExplainSnapshot.defaultStaleThreshold,
  });

  final VpnClient client;
  final ExplainClient explainClient;
  final String explainLogPath;
  final ValueChanged<String>? onExplainLogPathChanged;

  /// Optional clock override for deterministic stale/expiry tests.
  final DateTime Function()? now;

  /// Age after which a snapshot's `at` timestamp is flagged as stale.
  final Duration staleThreshold;

  @override
  State<DiagnosticsScreen> createState() => _DiagnosticsScreenState();
}

class _DiagnosticsScreenState extends State<DiagnosticsScreen> {
  static const String _goSoftExpiryWarning =
      "active bundle is past soft expiry; run 'meshvpn bundle update' when online";
  static const Duration _expiringSoonThreshold = Duration(hours: 24);

  StreamSubscription<VpnStatus>? _statusSub;
  late VpnStatus _status;
  late final TextEditingController _logPathController;
  late final FocusNode _logPathFocusNode;
  bool _logPathFocused = false;
  ExplainResult _result = const ExplainResult();
  int _requestSeq = 0;

  @override
  void initState() {
    super.initState();
    _status = widget.client.currentStatus;
    _statusSub = widget.client.statusStream.listen(_onStatus);
    _logPathController = TextEditingController(text: widget.explainLogPath);
    _logPathFocusNode = FocusNode()..addListener(_handleFocusChange);
    unawaited(_loadExplain(widget.explainLogPath));
  }

  @override
  void didUpdateWidget(covariant DiagnosticsScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.client, widget.client)) {
      unawaited(_statusSub?.cancel());
      _status = widget.client.currentStatus;
      _statusSub = widget.client.statusStream.listen(_onStatus);
    }
    if (oldWidget.explainLogPath != widget.explainLogPath &&
        _logPathController.text.trim() != widget.explainLogPath.trim()) {
      _logPathController.value = TextEditingValue(
        text: widget.explainLogPath,
        selection: TextSelection.collapsed(
          offset: widget.explainLogPath.length,
        ),
      );
      unawaited(_loadExplain(widget.explainLogPath));
    } else if (!identical(oldWidget.explainClient, widget.explainClient)) {
      unawaited(_loadExplain(_logPathController.text));
    }
  }

  void _onStatus(VpnStatus next) {
    if (!mounted) {
      return;
    }
    setState(() => _status = next);
  }

  void _handleFocusChange() {
    if (mounted) {
      setState(() => _logPathFocused = _logPathFocusNode.hasFocus);
    }
  }

  @override
  void dispose() {
    unawaited(_statusSub?.cancel());
    _logPathFocusNode
      ..removeListener(_handleFocusChange)
      ..dispose();
    _logPathController.dispose();
    super.dispose();
  }

  DateTime _currentTime() => (widget.now?.call() ?? DateTime.now()).toUtc();

  Future<void> _loadExplain(String rawPath) async {
    final trimmed = rawPath.trim();
    final seq = ++_requestSeq;
    if (trimmed.isEmpty) {
      if (mounted) {
        setState(() => _result = const ExplainResult(kind: ExplainStateKind.idle));
      }
      return;
    }
    if (mounted) {
      setState(
        () => _result = ExplainResult(
          kind: ExplainStateKind.loading,
          filePath: trimmed,
        ),
      );
    }
    final next = await widget.explainClient.fetch(trimmed);
    if (!mounted || seq != _requestSeq) {
      return;
    }
    setState(() => _result = next);
  }

  void _submitAndRefresh() {
    final trimmed = _logPathController.text.trim();
    if (trimmed != widget.explainLogPath) {
      widget.onExplainLogPathChanged?.call(trimmed);
    }
    unawaited(_loadExplain(trimmed));
  }

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final now = _currentTime();
    final snapshot = _result.snapshot;
    final snapshotAge = snapshot?.snapshotAge(now: now);
    final isStale = snapshot != null &&
        snapshot.isStale(now: now, threshold: widget.staleThreshold);
    final isEmpty = snapshot != null && snapshot.isEmpty;

    final badge = _resolveHeaderBadge(s, isStale: isStale, isEmpty: isEmpty);

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    s.diagnosticsTitle,
                    key: const Key('diagnostics_title'),
                    style: const TextStyle(
                      fontSize: 22,
                      fontWeight: FontWeight.w700,
                      color: UiPalette.text,
                      letterSpacing: -0.3,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    s.diagnosticsSubtitle,
                    style: const TextStyle(
                      fontSize: 12,
                      color: UiPalette.muted,
                    ),
                  ),
                ],
              ),
            ),
            UiPill(
              key: const Key('diagnostics_state_badge'),
              label: badge.label,
              dotColor: badge.color,
              backgroundColor: badge.surface,
              borderColor: badge.border,
              textColor: badge.color,
            ),
          ],
        ),
        const SizedBox(height: 12),
        UiCard(
          padding: const EdgeInsets.all(14),
          children: [
            Text(
              s.explainLogLabel,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: UiPalette.text,
              ),
            ),
            const SizedBox(height: 3),
            Text(
              s.explainLogHint,
              style: const TextStyle(
                fontSize: 12,
                height: 1.35,
                color: UiPalette.muted,
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: GestureDetector(
                    behavior: HitTestBehavior.opaque,
                    onTap: _logPathFocusNode.requestFocus,
                    child: DecoratedBox(
                      decoration: BoxDecoration(
                        color: UiPalette.surfaceInset,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(
                          color:
                              _logPathFocused ? UiPalette.sky : UiPalette.border,
                          width: _logPathFocused ? 1.5 : 1,
                        ),
                      ),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 9,
                        ),
                        child: Stack(
                          alignment: Alignment.centerLeft,
                          children: [
                            if (_logPathController.text.isEmpty)
                              Text(
                                s.explainLogPlaceholder,
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontFamily: 'monospace',
                                  color: UiPalette.muted,
                                ),
                              ),
                            EditableText(
                              key: const Key('diagnostics_log_path_input'),
                              controller: _logPathController,
                              focusNode: _logPathFocusNode,
                              style: const TextStyle(
                                fontSize: 12,
                                fontFamily: 'monospace',
                                color: UiPalette.text,
                              ),
                              cursorColor: UiPalette.sky,
                              backgroundCursorColor: UiPalette.muted,
                              selectionColor:
                                  UiPalette.sky.withValues(alpha: 0.3),
                              maxLines: 1,
                              onChanged: (_) => setState(() {}),
                              onSubmitted: (_) => _submitAndRefresh(),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                SizedBox(
                  width: 108,
                  child: UiActionButton(
                    key: const Key('diagnostics_refresh_button'),
                    label: s.diagnosticsRefreshAction,
                    primary: true,
                    enabled: _result.kind != ExplainStateKind.loading,
                    verticalPadding: 9,
                    fontSize: 12,
                    onPressed: _submitAndRefresh,
                  ),
                ),
              ],
            ),
          ],
        ),
        const SizedBox(height: 12),
        _BundleCard(
          strings: s,
          status: _status,
          now: now,
          expiringSoonThreshold: _expiringSoonThreshold,
          goSoftExpiryWarning: _goSoftExpiryWarning,
        ),
        const SizedBox(height: 12),
        _SelectionCard(
          strings: s,
          status: _status,
          snapshot: snapshot,
        ),
        const SizedBox(height: 12),
        ..._buildExplainSection(
          s: s,
          now: now,
          snapshot: snapshot,
          snapshotAge: snapshotAge,
          isStale: isStale,
          isEmpty: isEmpty,
        ),
        const SizedBox(height: 10),
        Text(
          s.diagnosticsPrivacyNotice,
          key: const Key('diagnostics_privacy_notice'),
          textAlign: TextAlign.center,
          style: const TextStyle(
            fontSize: 11,
            height: 1.35,
            color: UiPalette.muted,
          ),
        ),
      ],
    );
  }

  _BadgeSpec _resolveHeaderBadge(
    AppStrings s, {
    required bool isStale,
    required bool isEmpty,
  }) {
    return switch (_result.kind) {
      ExplainStateKind.idle => _BadgeSpec(
          label: s.diagnosticsUnconfiguredBadge,
          color: UiPalette.muted,
          surface: UiPalette.surface,
          border: UiPalette.border,
        ),
      ExplainStateKind.loading => _BadgeSpec(
          label: s.readOnlyBadge,
          color: UiPalette.sky,
          surface: UiPalette.skySurface,
          border: UiPalette.skyBorder,
        ),
      ExplainStateKind.error => _BadgeSpec(
          label: s.diagnosticsErrorBadge,
          color: UiPalette.red,
          surface: UiPalette.errorSurface,
          border: UiPalette.errorBorder,
        ),
      ExplainStateKind.ready => isStale
          ? _BadgeSpec(
              label: s.staleBadge,
              color: UiPalette.yellow,
              surface: UiPalette.yellowSurface,
              border: UiPalette.yellowBorder,
            )
          : isEmpty
              ? _BadgeSpec(
                  label: s.diagnosticsEmptyBadge,
                  color: UiPalette.slateLight,
                  surface: UiPalette.missingSurface,
                  border: UiPalette.missingBorder,
                )
              : _BadgeSpec(
                  label: s.diagnosticsFreshBadge,
                  color: UiPalette.green,
                  surface: UiPalette.greenSurface,
                  border: UiPalette.greenBorder,
                ),
    };
  }

  List<Widget> _buildExplainSection({
    required AppStrings s,
    required DateTime now,
    required ExplainSnapshot? snapshot,
    required Duration? snapshotAge,
    required bool isStale,
    required bool isEmpty,
  }) {
    switch (_result.kind) {
      case ExplainStateKind.idle:
        return <Widget>[
          _NoticeCard(
            key: const Key('diagnostics_unconfigured_state'),
            accent: UiPalette.slateLight,
            surface: UiPalette.missingSurface,
            border: UiPalette.missingBorder,
            glyph: VisualStatusKind.missing,
            title: s.diagnosticsUnconfiguredTitle,
            body: s.diagnosticsUnconfiguredBody,
          ),
        ];

      case ExplainStateKind.loading:
        return <Widget>[
          UiCard(
            padding: const EdgeInsets.all(14),
            children: [
              Text(
                s.diagnosticsLoading,
                key: const Key('diagnostics_loading_state'),
                textAlign: TextAlign.center,
                style: const TextStyle(
                  fontSize: 13,
                  color: UiPalette.secondaryText,
                ),
              ),
            ],
          ),
        ];

      case ExplainStateKind.error:
        return <Widget>[
          _NoticeCard(
            key: const Key('diagnostics_error_card'),
            accent: UiPalette.red,
            surface: UiPalette.errorSurface,
            border: UiPalette.errorBorder,
            glyph: VisualStatusKind.error,
            title: s.diagnosticsErrorTitle,
            body: _result.errorMessage,
            bodyKey: const Key('diagnostics_error_message'),
            monospaceBody: true,
          ),
        ];

      case ExplainStateKind.ready:
        if (snapshot == null) {
          return const <Widget>[];
        }
        final widgets = <Widget>[];
        if (isStale && snapshotAge != null) {
          widgets.add(
            _NoticeCard(
              key: const Key('diagnostics_stale_banner'),
              accent: UiPalette.yellow,
              surface: UiPalette.yellowSurface,
              border: UiPalette.yellowBorder,
              glyph: VisualStatusKind.stale,
              title: s.diagnosticsStaleTitle(snapshotAge),
              body: s.diagnosticsStaleBody,
            ),
          );
          widgets.add(const SizedBox(height: 12));
        }

        if (!VpnStatus.isZeroTime(snapshot.at)) {
          widgets.add(
            UiCard(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
              children: [
                _KeyValueRow(
                  label: s.snapshotAtLabel,
                  value: snapshot.at!.toUtc().toIso8601String(),
                  monospace: true,
                ),
                if (snapshotAge != null) ...[
                  const UiDivider(),
                  _KeyValueRow(
                    label: s.snapshotAgeLabel,
                    value: s.formatDuration(snapshotAge),
                    valueKey: const Key('diagnostics_snapshot_age'),
                    valueColor: isStale ? UiPalette.yellow : UiPalette.text,
                  ),
                ],
              ],
            ),
          );
          widgets.add(const SizedBox(height: 12));
        }

        if (isEmpty) {
          widgets.add(
            _NoticeCard(
              key: const Key('diagnostics_empty_state'),
              accent: UiPalette.slateLight,
              surface: UiPalette.missingSurface,
              border: UiPalette.missingBorder,
              glyph: VisualStatusKind.missing,
              title: s.diagnosticsEmptyTitle,
              body: s.diagnosticsEmptyBody,
            ),
          );
          return widgets;
        }

        if (snapshot.paths.isNotEmpty) {
          widgets.add(
            _PathsCard(
              strings: s,
              status: _status,
              paths: snapshot.paths,
            ),
          );
          widgets.add(const SizedBox(height: 12));
        }

        if (snapshot.switches.isNotEmpty) {
          widgets.add(
            _SwitchesCard(
              strings: s,
              switches: snapshot.switches,
            ),
          );
          widgets.add(const SizedBox(height: 12));
        }

        if (snapshot.history.isNotEmpty) {
          widgets.add(
            _HistoryCard(
              strings: s,
              history: snapshot.history,
            ),
          );
          widgets.add(const SizedBox(height: 12));
        }

        widgets.add(
          _StatsCard(
            strings: s,
            stats: snapshot.stats,
          ),
        );
        return widgets;
    }
  }
}

class _BadgeSpec {
  const _BadgeSpec({
    required this.label,
    required this.color,
    required this.surface,
    required this.border,
  });

  final String label;
  final Color color;
  final Color surface;
  final Color border;
}

class _BundleCard extends StatelessWidget {
  const _BundleCard({
    required this.strings,
    required this.status,
    required this.now,
    required this.expiringSoonThreshold,
    required this.goSoftExpiryWarning,
  });

  final AppStrings strings;
  final VpnStatus status;
  final DateTime now;
  final Duration expiringSoonThreshold;
  final String goSoftExpiryWarning;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    final hasSeq = status.bundleSeq != null && status.bundleSeq! > 0;
    final hasExpiry = !VpnStatus.isZeroTime(status.bundleSoftExpiryAt);
    final isExpired = status.isBundleSoftExpiredAt(now: now);
    final remaining = hasExpiry
        ? status.bundleSoftExpiryAt!.toUtc().difference(now.toUtc())
        : null;
    final isExpiringSoon =
        !isExpired && remaining != null && remaining <= expiringSoonThreshold;
    final statusAge = status.statusAge(now: now);

    final String? warningText;
    if (status.warning.isNotEmpty) {
      warningText = status.warning == goSoftExpiryWarning
          ? s.bundleSoftExpiryWarning
          : sanitizeDiagnosticText(status.warning);
    } else if (isExpired) {
      warningText = s.bundleSoftExpiryWarning;
    } else if (isExpiringSoon) {
      warningText = s.bundleExpiringSoonWarning;
    } else {
      warningText = null;
    }

    final hasMetadata = hasSeq || hasExpiry || warningText != null;

    final (badgeLabel, badgeColor, badgeSurface, badgeBorder) = isExpired
        ? (
            s.diagnosticsExpiredBadge,
            UiPalette.red,
            UiPalette.errorSurface,
            UiPalette.errorBorder,
          )
        : isExpiringSoon
            ? (
                s.diagnosticsExpiringSoonBadge,
                UiPalette.yellow,
                UiPalette.yellowSurface,
                UiPalette.yellowBorder,
              )
            : hasMetadata
                ? (
                    s.diagnosticsValidBadge,
                    UiPalette.green,
                    UiPalette.greenSurface,
                    UiPalette.greenBorder,
                  )
                : (
                    s.diagnosticsNoDataBadge,
                    UiPalette.muted,
                    UiPalette.surfaceInset,
                    UiPalette.border,
                  );

    return UiCard(
      key: const Key('diagnostics_bundle_card'),
      padding: const EdgeInsets.all(14),
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                s.bundleSectionTitle,
                style: const TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                  color: UiPalette.text,
                ),
              ),
            ),
            UiPill(
              key: const Key('diagnostics_bundle_badge'),
              label: badgeLabel,
              dotColor: badgeColor,
              backgroundColor: badgeSurface,
              borderColor: badgeBorder,
              textColor: badgeColor,
            ),
          ],
        ),
        const SizedBox(height: 8),
        if (!hasMetadata)
          Text(
            s.bundleNoMetadata,
            key: const Key('diagnostics_bundle_empty'),
            style: const TextStyle(
              fontSize: 12,
              color: UiPalette.muted,
            ),
          )
        else ...[
          if (hasSeq)
            _KeyValueRow(
              label: s.bundleSeqLabel,
              value: '${status.bundleSeq}',
              valueKey: const Key('diagnostics_bundle_seq'),
              monospace: true,
            ),
          if (hasExpiry) ...[
            if (hasSeq) const UiDivider(),
            _KeyValueRow(
              label: s.bundleSoftExpiryLabel,
              value: status.bundleSoftExpiryAt!.toUtc().toIso8601String(),
              valueKey: const Key('diagnostics_bundle_expiry_at'),
              monospace: true,
            ),
            const UiDivider(),
            _KeyValueRow(
              label: remaining!.isNegative
                  ? s.bundleOverdueLabel
                  : s.bundleExpiresInLabel,
              value: s.formatDuration(remaining.abs()),
              valueKey: const Key('diagnostics_bundle_remaining'),
              valueColor: isExpired
                  ? UiPalette.red
                  : isExpiringSoon
                      ? UiPalette.yellow
                      : UiPalette.text,
            ),
          ],
        ],
        if (statusAge != null) ...[
          const UiDivider(),
          _KeyValueRow(
            label: s.statusAgeLabel,
            value: s.formatDuration(statusAge),
            valueKey: const Key('diagnostics_status_age'),
          ),
        ],
        if (warningText != null) ...[
          const SizedBox(height: 8),
          DecoratedBox(
            key: const Key('diagnostics_bundle_warning'),
            decoration: BoxDecoration(
              color: isExpired
                  ? UiPalette.errorSurface
                  : UiPalette.yellowSurface,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: isExpired
                    ? UiPalette.errorBorder
                    : UiPalette.yellowBorder,
              ),
            ),
            child: Padding(
              padding: const EdgeInsets.all(10),
              child: Text(
                warningText,
                style: const TextStyle(
                  fontSize: 12,
                  height: 1.35,
                  color: UiPalette.text,
                ),
              ),
            ),
          ),
        ],
      ],
    );
  }
}

class _SelectionCard extends StatelessWidget {
  const _SelectionCard({
    required this.strings,
    required this.status,
    required this.snapshot,
  });

  final AppStrings strings;
  final VpnStatus status;
  final ExplainSnapshot? snapshot;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    final latestSwitches = snapshot?.latestSwitchByKey() ??
        const <String, ExplainSwitch>{};
    ExplainPathInfo? activePath;
    if (snapshot != null) {
      for (final p in snapshot!.paths) {
        if (status.pathId.isNotEmpty && p.path == status.pathId) {
          activePath = p;
          break;
        }
      }
      if (activePath == null) {
        for (final p in snapshot!.paths) {
          if (p.reason == 'primary') {
            activePath = p;
            break;
          }
        }
      }
    }

    final hasStatusPath = status.server.isNotEmpty ||
        status.exit.isNotEmpty ||
        status.pathId.isNotEmpty;
    final hasAnySelection =
        hasStatusPath || latestSwitches.isNotEmpty || activePath != null;

    return UiCard(
      key: const Key('diagnostics_selection_card'),
      padding: const EdgeInsets.all(14),
      children: [
        Text(
          s.selectionSectionTitle,
          style: const TextStyle(
            fontSize: 13,
            fontWeight: FontWeight.w600,
            color: UiPalette.text,
          ),
        ),
        const SizedBox(height: 8),
        if (!hasAnySelection)
          Text(
            s.noSelectionReported,
            key: const Key('diagnostics_no_selection'),
            style: const TextStyle(
              fontSize: 12,
              color: UiPalette.muted,
            ),
          )
        else ...[
          if (status.server.isNotEmpty)
            _KeyValueRow(
              label: s.entryLabel,
              value: status.server,
              valueKey: const Key('diagnostics_entry_value'),
              monospace: true,
            ),
          if (status.exit.isNotEmpty) ...[
            if (status.server.isNotEmpty) const UiDivider(),
            _KeyValueRow(
              label: s.exitLabel,
              value: status.exit,
              valueKey: const Key('diagnostics_exit_value'),
              monospace: true,
            ),
          ],
          if (status.transport.isNotEmpty) ...[
            const UiDivider(),
            _KeyValueRow(
              label: s.transportLabel,
              value: status.transport,
              valueKey: const Key('diagnostics_transport_value'),
              monospace: true,
            ),
          ],
          if (status.pathId.isNotEmpty || activePath != null) ...[
            const UiDivider(),
            _KeyValueRow(
              label: s.pathIdLabel,
              value: status.pathId.isNotEmpty
                  ? status.pathId
                  : activePath!.path,
              valueKey: const Key('diagnostics_active_path_id'),
              monospace: true,
            ),
          ],
          if (activePath != null && activePath.reason.isNotEmpty) ...[
            const UiDivider(),
            _KeyValueRow(
              label: s.whyChosenLabel,
              value:
                  '${s.explainReasonLabel(activePath.reason)} (${activePath.reason})',
              valueKey: const Key('diagnostics_why_chosen'),
              valueColor: UiPalette.sky,
            ),
          ],
          if (latestSwitches.isNotEmpty) ...[
            for (final entry in latestSwitches.entries) ...[
              const UiDivider(),
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 5),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        UiPill(
                          label: entry.key,
                          backgroundColor: UiPalette.skySurface,
                          borderColor: UiPalette.skyBorder,
                          textColor: UiPalette.sky,
                          monospace: true,
                          uppercase: true,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            entry.value.from.isEmpty
                                ? entry.value.to
                                : '${entry.value.from} -> ${entry.value.to}',
                            style: const TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              fontFamily: 'monospace',
                              color: UiPalette.text,
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 3),
                    Text(
                      '${s.whyChosenLabel}: ${s.explainReasonLabel(entry.value.reason)} (${entry.value.reason})',
                      key: Key('diagnostics_switch_reason_${entry.key}'),
                      style: const TextStyle(
                        fontSize: 11,
                        color: UiPalette.secondaryText,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ] else if (snapshot != null) ...[
            const UiDivider(),
            Padding(
              padding: const EdgeInsets.only(top: 5),
              child: Text(
                s.noSwitchesRecorded,
                style: const TextStyle(
                  fontSize: 11,
                  color: UiPalette.muted,
                ),
              ),
            ),
          ],
        ],
      ],
    );
  }
}

class _PathsCard extends StatelessWidget {
  const _PathsCard({
    required this.strings,
    required this.status,
    required this.paths,
  });

  final AppStrings strings;
  final VpnStatus status;
  final List<ExplainPathInfo> paths;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    return UiCard(
      key: const Key('diagnostics_paths_card'),
      padding: const EdgeInsets.all(14),
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                s.pathsSectionTitle,
                style: const TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                  color: UiPalette.text,
                ),
              ),
            ),
            UiPill(
              label: '${paths.length}',
              backgroundColor: UiPalette.surfaceInset,
              borderColor: UiPalette.border,
              textColor: UiPalette.muted,
              monospace: true,
            ),
          ],
        ),
        const SizedBox(height: 8),
        for (var i = 0; i < paths.length; i++) ...[
          if (i > 0) const UiDivider(),
          _PathRow(
            strings: s,
            info: paths[i],
            activeLabel: status.pathId.isNotEmpty &&
                    paths[i].path == status.pathId &&
                    status.formattedPath.isNotEmpty
                ? status.formattedPath
                : null,
          ),
        ],
      ],
    );
  }
}

class _PathRow extends StatelessWidget {
  const _PathRow({
    required this.strings,
    required this.info,
    this.activeLabel,
  });

  final AppStrings strings;
  final ExplainPathInfo info;
  final String? activeLabel;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    final (color, surface, border) = _readinessColors(info.state);
    final metrics = <String>[
      '${s.connsLabel}: ${info.conns}',
      '${s.rttLabel}: ${s.formatMillis(info.rtt)}',
      '${s.costLabel}: ${s.formatMillis(info.cost)}',
      '${s.flapsLabel}: ${info.flaps}',
      if (info.baseline != null)
        '${s.baselineLabel}: ${s.formatMillis(info.baseline)}',
      if (info.outerRtt != null)
        '${s.outerRttLabel}: ${s.formatMillis(info.outerRtt)}',
      if (info.dialTime != null)
        '${s.dialTimeLabel}: ${s.formatMillis(info.dialTime)}',
    ];

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 6,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(
                info.path,
                style: const TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w700,
                  fontFamily: 'monospace',
                  color: UiPalette.text,
                ),
              ),
              UiPill(
                label: s.pathReadinessLabel(info.state.label),
                dotColor: color,
                backgroundColor: surface,
                borderColor: border,
                textColor: color,
              ),
              UiPill(
                label: info.verified ? s.verifiedLabel : s.unverifiedLabel,
                backgroundColor: UiPalette.surfaceInset,
                borderColor: UiPalette.border,
                textColor:
                    info.verified ? UiPalette.green : UiPalette.muted,
              ),
              if (info.probeInFlight)
                UiPill(
                  label: s.probeInFlightLabel,
                  backgroundColor: UiPalette.skySurface,
                  borderColor: UiPalette.skyBorder,
                  textColor: UiPalette.sky,
                ),
            ],
          ),
          if (activeLabel != null) ...[
            const SizedBox(height: 4),
            Text(
              activeLabel!,
              style: const TextStyle(
                fontSize: 11,
                fontFamily: 'monospace',
                color: UiPalette.sky,
              ),
            ),
          ],
          if (info.reason.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(
              '${s.explainReasonLabel(info.reason)} (${info.reason})',
              style: const TextStyle(
                fontSize: 12,
                color: UiPalette.secondaryText,
              ),
            ),
          ],
          const SizedBox(height: 4),
          Text(
            metrics.join(' · '),
            style: const TextStyle(
              fontSize: 11,
              color: UiPalette.muted,
            ),
          ),
          if (info.correlated > 0 && info.correlatedWith.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(
              s.correlationWarning(info.correlated, info.correlatedWith),
              style: const TextStyle(
                fontSize: 11,
                color: UiPalette.amber,
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _SwitchesCard extends StatelessWidget {
  const _SwitchesCard({
    required this.strings,
    required this.switches,
  });

  final AppStrings strings;
  final List<ExplainSwitch> switches;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    return UiCard(
      key: const Key('diagnostics_switches_card'),
      padding: const EdgeInsets.all(14),
      children: [
        Text(
          s.switchesSectionTitle,
          style: const TextStyle(
            fontSize: 13,
            fontWeight: FontWeight.w600,
            color: UiPalette.text,
          ),
        ),
        const SizedBox(height: 8),
        for (var i = 0; i < switches.length; i++) ...[
          if (i > 0) const UiDivider(),
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 6),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '${switches[i].key}  ${switches[i].from.isEmpty ? '—' : switches[i].from} -> ${switches[i].to}',
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    fontFamily: 'monospace',
                    color: UiPalette.text,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  '${s.explainReasonLabel(switches[i].reason)} (${switches[i].reason})'
                  '${VpnStatus.isZeroTime(switches[i].at) ? '' : ' · ${_shortTime(switches[i].at!)}'}',
                  style: const TextStyle(
                    fontSize: 11,
                    color: UiPalette.muted,
                  ),
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }
}

class _HistoryCard extends StatelessWidget {
  const _HistoryCard({
    required this.strings,
    required this.history,
  });

  final AppStrings strings;
  final List<ExplainTransition> history;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    return UiCard(
      key: const Key('diagnostics_history_card'),
      padding: const EdgeInsets.all(14),
      children: [
        Text(
          s.historySectionTitle,
          style: const TextStyle(
            fontSize: 13,
            fontWeight: FontWeight.w600,
            color: UiPalette.text,
          ),
        ),
        const SizedBox(height: 8),
        for (var i = 0; i < history.length; i++) ...[
          if (i > 0) const UiDivider(),
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 6),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '${history[i].path}  ${s.pathReadinessLabel(history[i].from.label)} -> ${s.pathReadinessLabel(history[i].to.label)}',
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: UiPalette.text,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  '${s.explainReasonLabel(history[i].reason)} (${history[i].reason})'
                  '${VpnStatus.isZeroTime(history[i].at) ? '' : ' · ${_shortTime(history[i].at!)}'}',
                  style: const TextStyle(
                    fontSize: 11,
                    color: UiPalette.muted,
                  ),
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }
}

class _StatsCard extends StatelessWidget {
  const _StatsCard({
    required this.strings,
    required this.stats,
  });

  final AppStrings strings;
  final ExplainStats stats;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    return UiCard(
      key: const Key('diagnostics_stats_card'),
      padding: const EdgeInsets.all(14),
      children: [
        Text(
          s.statsSectionTitle,
          style: const TextStyle(
            fontSize: 13,
            fontWeight: FontWeight.w600,
            color: UiPalette.text,
          ),
        ),
        const SizedBox(height: 6),
        _KeyValueRow(
          label: s.probesLabel,
          value: '${stats.probes}',
          valueKey: const Key('diagnostics_stat_probes'),
          monospace: true,
        ),
        const UiDivider(),
        _KeyValueRow(
          label: s.deepProbesLabel,
          value: '${stats.deepProbes}',
          valueKey: const Key('diagnostics_stat_deep_probes'),
          monospace: true,
        ),
        const UiDivider(),
        _KeyValueRow(
          label: s.newHandshakesLabel,
          value: '${stats.newHandshakes}',
          valueKey: const Key('diagnostics_stat_handshakes'),
          monospace: true,
        ),
        const UiDivider(),
        _KeyValueRow(
          label: s.deepBytesLabel,
          value: s.formatBytes(stats.deepBytes),
          valueKey: const Key('diagnostics_stat_deep_bytes'),
          monospace: true,
        ),
      ],
    );
  }
}

class _NoticeCard extends StatelessWidget {
  const _NoticeCard({
    super.key,
    required this.accent,
    required this.surface,
    required this.border,
    required this.glyph,
    required this.title,
    required this.body,
    this.bodyKey,
    this.monospaceBody = false,
  });

  final Color accent;
  final Color surface;
  final Color border;
  final VisualStatusKind glyph;
  final String title;
  final String body;
  final Key? bodyKey;
  final bool monospaceBody;

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: BoxDecoration(
        color: surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: border),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            DecoratedBox(
              decoration: BoxDecoration(
                color: accent.withValues(alpha: 0.14),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: accent.withValues(alpha: 0.35)),
              ),
              child: Padding(
                padding: const EdgeInsets.all(8),
                child: StatusGlyph(kind: glyph, color: accent, size: 18),
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                      color: UiPalette.text,
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    body,
                    key: bodyKey,
                    style: TextStyle(
                      fontSize: 12,
                      height: 1.35,
                      fontFamily: monospaceBody ? 'monospace' : null,
                      color: UiPalette.secondaryText,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _KeyValueRow extends StatelessWidget {
  const _KeyValueRow({
    required this.label,
    required this.value,
    this.valueKey,
    this.valueColor = UiPalette.text,
    this.monospace = false,
  });

  final String label;
  final String value;
  final Key? valueKey;
  final Color valueColor;
  final bool monospace;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 138,
            child: Text(
              label,
              style: const TextStyle(
                fontSize: 12,
                color: UiPalette.muted,
              ),
            ),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              value,
              key: valueKey,
              textAlign: TextAlign.right,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: valueColor,
                fontFamily: monospace ? 'monospace' : null,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

(Color, Color, Color) _readinessColors(PathReadiness state) {
  return switch (state) {
    PathReadiness.healthy => (
        UiPalette.green,
        UiPalette.greenSurface,
        UiPalette.greenBorder,
      ),
    PathReadiness.suspect => (
        UiPalette.amber,
        UiPalette.amberSurface,
        UiPalette.amberBorder,
      ),
    PathReadiness.failed => (
        UiPalette.red,
        UiPalette.errorSurface,
        UiPalette.errorBorder,
      ),
    PathReadiness.recovering => (
        UiPalette.sky,
        UiPalette.skySurface,
        UiPalette.skyBorder,
      ),
    PathReadiness.unknown => (
        UiPalette.muted,
        UiPalette.surfaceInset,
        UiPalette.border,
      ),
  };
}

String _shortTime(DateTime value) {
  final utc = value.toUtc();
  final hh = utc.hour.toString().padLeft(2, '0');
  final mm = utc.minute.toString().padLeft(2, '0');
  final ss = utc.second.toString().padLeft(2, '0');
  return '$hh:$mm:${ss}Z';
}
