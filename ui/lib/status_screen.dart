import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/error_guidance.dart';
import 'package:meshvpn_ui/local_api_client.dart';
import 'package:meshvpn_ui/status_glyph.dart';
import 'package:meshvpn_ui/ui_theme.dart';
import 'package:meshvpn_ui/vpn_client.dart';

/// Main desktop status screen displaying clear visual runtime states, key
/// connection summary, last error, Connect/Disconnect control, and a
/// collapsible details section covering every `meshvpn status --json` field.
class StatusScreen extends StatefulWidget {
  const StatusScreen({
    super.key,
    required this.client,
    this.now,
    this.staleThreshold = VpnStatus.defaultStaleThreshold,
    this.initiallyExpandedDetails = false,
  });

  final VpnClient client;

  /// Optional clock override for deterministic stale-status tests.
  final DateTime Function()? now;

  /// Age after which an active report's `updated_at` is flagged as stale.
  final Duration staleThreshold;

  /// Whether the all-fields JSON details section starts expanded.
  final bool initiallyExpandedDetails;

  @override
  State<StatusScreen> createState() => _StatusScreenState();
}

class _StatusScreenState extends State<StatusScreen> {
  StreamSubscription<VpnStatus>? _subscription;
  late VpnStatus _status;
  late bool _detailsExpanded;
  bool _actionInFlight = false;
  String? _actionError;

  @override
  void initState() {
    super.initState();
    _detailsExpanded = widget.initiallyExpandedDetails;
    _subscribe(widget.client);
  }

  @override
  void didUpdateWidget(covariant StatusScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.client, widget.client)) {
      unawaited(_subscription?.cancel());
      _actionInFlight = false;
      _actionError = null;
      _subscribe(widget.client);
    }
  }

  void _subscribe(VpnClient client) {
    _status = client.currentStatus;
    _subscription = client.statusStream.listen((next) {
      if (!mounted) {
        return;
      }
      setState(() {
        final stateChanged = next.state != _status.state;
        _status = next;
        if (stateChanged || next.lastError.isNotEmpty) {
          _actionError = null;
        }
      });
    });
  }

  @override
  void dispose() {
    unawaited(_subscription?.cancel());
    super.dispose();
  }

  DateTime _currentTime() => (widget.now?.call() ?? DateTime.now()).toUtc();

  Future<void> _toggleConnection() async {
    if (!widget.client.canControl ||
        _actionInFlight ||
        _status.vpnState == VpnState.stopping) {
      return;
    }
    final shouldDisconnect = _status.vpnState.isActive;
    setState(() {
      _actionInFlight = true;
      _actionError = null;
    });
    try {
      if (shouldDisconnect) {
        await widget.client.disconnect();
      } else {
        await widget.client.connect();
      }
    } on Object catch (err) {
      if (mounted) {
        setState(() {
          _actionError = err.toString();
        });
      }
    } finally {
      if (mounted) {
        setState(() {
          _actionInFlight = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final now = _currentTime();
    final visualKind = _status.visualKind(
      now: now,
      staleThreshold: widget.staleThreshold,
    );
    final statusAge = _status.statusAge(now: now);
    final visualTheme = _themeFor(visualKind);

    final vpnState = _status.vpnState;
    final pathDisplay =
        _status.formattedPath.isEmpty ? s.noneValue : _status.formattedPath;
    final rawError = _actionError ?? _status.lastError;
    final hasError = rawError.isNotEmpty;
    final lastErrorDisplay = hasError ? rawError : s.noneValue;

    final canControl = widget.client.canControl;
    final disabledReason = _localizeDisabledReason(
      s,
      widget.client.controlDisabledReason,
    );
    final isStopping = vpnState == VpnState.stopping;
    final buttonDisabled = !canControl || _actionInFlight || isStopping;
    final buttonLabel = isStopping
        ? s.stoppingAction
        : vpnState.isActive
            ? s.disconnectAction
            : s.connectAction;

    final uptimeSeconds = _status.running ? _status.uptimeSeconds : 0;
    final guidanceKind = _guidanceKind(visualKind, rawError, _status, now);
    final guidanceDetail = hasError
        ? rawError
        : (_status.warning.isNotEmpty ? _status.warning : null);

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _Header(
          title: s.appTitle,
          subtitle: s.appSubtitle,
          canControl: canControl,
          readOnlyLabel: s.readOnlyBadge,
          liveLabel: s.liveBadge,
        ),
        const SizedBox(height: 12),
        _HeroStatusCard(
          kind: visualKind,
          theme: visualTheme,
          title: s.visualTitle(visualKind),
          subtitle: s.visualSubtitle(
            visualKind,
            rawState: _status.state,
            age: statusAge,
          ),
          rawState: _status.state,
          staleBadgeLabel:
              visualKind == VisualStatusKind.stale ? s.staleBadge : null,
          missingBadgeLabel:
              visualKind == VisualStatusKind.missing ? s.missingBadge : null,
        ),
        const SizedBox(height: 10),
        UiCard(
          children: [
            _StatusRow(
              label: s.stateLabel,
              value: _status.state,
              valueKey: const Key('status_state_value'),
              valueColor: visualTheme.accent,
              monospace: true,
            ),
            const UiDivider(),
            _StatusRow(
              label: s.currentPathLabel,
              value: pathDisplay,
              valueKey: const Key('status_path_value'),
            ),
            if (_status.transport.isNotEmpty) ...[
              const UiDivider(),
              _StatusRow(
                label: s.transportLabel,
                value: _status.transport,
                valueKey: const Key('status_transport_value'),
              ),
            ],
            if (_status.pathState.isNotEmpty) ...[
              const UiDivider(),
              _StatusRow(
                label: s.pathStateLabel,
                value: _status.pathState,
                valueKey: const Key('status_path_state_value'),
              ),
            ],
            if (_status.pathId.isNotEmpty) ...[
              const UiDivider(),
              _StatusRow(
                label: s.pathIdLabel,
                value: _status.pathId,
                valueKey: const Key('status_path_id_value'),
                monospace: true,
              ),
            ],
            if (_status.mode.isNotEmpty) ...[
              const UiDivider(),
              _StatusRow(
                label: s.modeLabel,
                value: _status.mode,
                valueKey: const Key('status_mode_value'),
                monospace: true,
              ),
            ],
            const UiDivider(),
            _StatusRow(
              label: s.uptimeLabel,
              value: s.formatDuration(Duration(seconds: uptimeSeconds)),
              valueKey: const Key('status_uptime_value'),
            ),
            if (_status.bundleSeq != null && _status.bundleSeq! > 0) ...[
              const UiDivider(),
              _StatusRow(
                label: s.bundleSeqLabel,
                value: '${_status.bundleSeq}',
                valueKey: const Key('status_bundle_seq_value'),
                monospace: true,
              ),
            ],
          ],
        ),
        const SizedBox(height: 10),
        _ErrorBox(
          label: s.lastErrorLabel,
          message: lastErrorDisplay,
          hasError: hasError,
        ),
        if (guidanceKind != ErrorKind.none) ...[
          const SizedBox(height: 10),
          ErrorGuidanceCard(
            key: const Key('status_guidance_card'),
            kind: guidanceKind,
            detail: guidanceDetail,
          ),
        ],
        const SizedBox(height: 12),
        UiActionButton(
          key: const Key('connect_disconnect_button'),
          label: buttonLabel,
          primary: !vpnState.isActive,
          enabled: !buttonDisabled,
          onPressed: () {
            unawaited(_toggleConnection());
          },
        ),
        if (!canControl &&
            disabledReason != null &&
            disabledReason.isNotEmpty) ...[
          const SizedBox(height: 8),
          Text(
            disabledReason,
            key: const Key('control_disabled_reason'),
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 12,
              height: 1.35,
              color: UiPalette.muted,
            ),
          ),
        ],
        const SizedBox(height: 14),
        _DetailsSection(
          strings: s,
          status: _status,
          expanded: _detailsExpanded,
          onToggle: () {
            setState(() => _detailsExpanded = !_detailsExpanded);
          },
        ),
      ],
    );
  }

  /// Picks the single most useful guidance card: explicit errors first, then
  /// bundle soft expiry, then stale or missing status reports.
  static ErrorKind _guidanceKind(
    VisualStatusKind visualKind,
    String rawError,
    VpnStatus status,
    DateTime now,
  ) {
    final fromError = classifyErrorText(rawError);
    if (fromError != ErrorKind.none) {
      return fromError;
    }
    if (visualKind == VisualStatusKind.error) {
      return ErrorKind.unknown;
    }
    if (status.warning.isNotEmpty || status.isBundleSoftExpiredAt(now: now)) {
      return ErrorKind.staleBundle;
    }
    return switch (visualKind) {
      VisualStatusKind.stale => ErrorKind.staleStatus,
      VisualStatusKind.missing => ErrorKind.missingStatus,
      _ => ErrorKind.none,
    };
  }

  static String? _localizeDisabledReason(AppStrings s, String? reason) {
    if (reason == null || reason.isEmpty) {
      return null;
    }
    if (reason == CliVpnClient.readOnlyReason) {
      return s.readOnlyReason;
    }
    if (reason == LocalApiVpnClient.permissionDeniedReason) {
      return s.apiPermissionDeniedReason;
    }
    if (reason == LocalApiVpnClient.agentNotRunningReason) {
      return s.agentNotRunningReason;
    }
    if (reason == LocalApiVpnClient.apiUnsupportedReason) {
      return s.apiUnsupportedReason;
    }
    return reason;
  }

  static _VisualTheme _themeFor(VisualStatusKind kind) {
    return switch (kind) {
      VisualStatusKind.connected => const _VisualTheme(
          accent: UiPalette.green,
          surface: UiPalette.greenSurface,
          border: UiPalette.greenBorder,
        ),
      VisualStatusKind.connecting ||
      VisualStatusKind.starting ||
      VisualStatusKind.stopping =>
        const _VisualTheme(
          accent: UiPalette.sky,
          surface: UiPalette.skySurface,
          border: UiPalette.skyBorder,
        ),
      VisualStatusKind.noPath => const _VisualTheme(
          accent: UiPalette.amber,
          surface: UiPalette.amberSurface,
          border: UiPalette.amberBorder,
        ),
      VisualStatusKind.degraded => const _VisualTheme(
          accent: UiPalette.orange,
          surface: UiPalette.orangeSurface,
          border: UiPalette.orangeBorder,
        ),
      VisualStatusKind.error => const _VisualTheme(
          accent: UiPalette.red,
          surface: UiPalette.errorSurface,
          border: UiPalette.errorBorder,
        ),
      VisualStatusKind.stale => const _VisualTheme(
          accent: UiPalette.yellow,
          surface: UiPalette.yellowSurface,
          border: UiPalette.yellowBorder,
        ),
      VisualStatusKind.missing => const _VisualTheme(
          accent: UiPalette.slateLight,
          surface: UiPalette.missingSurface,
          border: UiPalette.missingBorder,
        ),
      VisualStatusKind.stopped => const _VisualTheme(
          accent: UiPalette.muted,
          surface: UiPalette.surface,
          border: UiPalette.border,
        ),
    };
  }
}

class _VisualTheme {
  const _VisualTheme({
    required this.accent,
    required this.surface,
    required this.border,
  });

  final Color accent;
  final Color surface;
  final Color border;
}

class _Header extends StatelessWidget {
  const _Header({
    required this.title,
    required this.subtitle,
    required this.canControl,
    required this.readOnlyLabel,
    required this.liveLabel,
  });

  final String title;
  final String subtitle;
  final bool canControl;
  final String readOnlyLabel;
  final String liveLabel;

  @override
  Widget build(BuildContext context) {
    final badgeLabel = canControl ? liveLabel : readOnlyLabel;
    final badgeColor = canControl ? UiPalette.sky : UiPalette.muted;
    return Row(
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: const TextStyle(
                  fontSize: 22,
                  fontWeight: FontWeight.w700,
                  color: UiPalette.text,
                  letterSpacing: -0.3,
                ),
              ),
              const SizedBox(height: 2),
              Text(
                subtitle,
                style: const TextStyle(
                  fontSize: 12,
                  color: UiPalette.muted,
                ),
              ),
            ],
          ),
        ),
        UiPill(
          label: badgeLabel,
          dotColor: badgeColor,
          backgroundColor: UiPalette.surface,
          borderColor: UiPalette.border,
          textColor: UiPalette.secondaryText,
        ),
      ],
    );
  }
}

class _HeroStatusCard extends StatelessWidget {
  const _HeroStatusCard({
    required this.kind,
    required this.theme,
    required this.title,
    required this.subtitle,
    required this.rawState,
    this.staleBadgeLabel,
    this.missingBadgeLabel,
  });

  final VisualStatusKind kind;
  final _VisualTheme theme;
  final String title;
  final String subtitle;
  final String rawState;
  final String? staleBadgeLabel;
  final String? missingBadgeLabel;

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      key: const Key('status_hero_card'),
      decoration: BoxDecoration(
        color: theme.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: theme.border),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            DecoratedBox(
              decoration: BoxDecoration(
                color: theme.accent.withValues(alpha: 0.14),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(
                  color: theme.accent.withValues(alpha: 0.35),
                ),
              ),
              child: Padding(
                padding: const EdgeInsets.all(10),
                child: StatusGlyph(
                  kind: kind,
                  color: theme.accent,
                  size: 26,
                ),
              ),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        title,
                        key: const Key('status_hero_title'),
                        style: const TextStyle(
                          fontSize: 18,
                          fontWeight: FontWeight.w700,
                          color: UiPalette.text,
                          letterSpacing: -0.2,
                        ),
                      ),
                      if (staleBadgeLabel != null)
                        UiPill(
                          key: const Key('status_stale_badge'),
                          label: staleBadgeLabel!,
                          backgroundColor:
                              UiPalette.yellow.withValues(alpha: 0.16),
                          borderColor: UiPalette.yellow.withValues(alpha: 0.45),
                          textColor: UiPalette.yellow,
                          uppercase: true,
                        ),
                      if (missingBadgeLabel != null)
                        UiPill(
                          key: const Key('status_missing_badge'),
                          label: missingBadgeLabel!,
                          backgroundColor:
                              UiPalette.slateLight.withValues(alpha: 0.14),
                          borderColor:
                              UiPalette.slateLight.withValues(alpha: 0.35),
                          textColor: UiPalette.secondaryText,
                          uppercase: true,
                        ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Text(
                    subtitle,
                    key: const Key('status_hero_subtitle'),
                    style: const TextStyle(
                      fontSize: 13,
                      height: 1.35,
                      color: UiPalette.secondaryText,
                    ),
                  ),
                  const SizedBox(height: 8),
                  UiPill(
                    label: rawState,
                    dotColor: theme.accent,
                    backgroundColor:
                        UiPalette.surfaceInset.withValues(alpha: 0.7),
                    borderColor: theme.border,
                    textColor: UiPalette.secondaryText,
                    monospace: true,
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

class _StatusRow extends StatelessWidget {
  const _StatusRow({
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
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 132,
            child: Text(
              label,
              style: const TextStyle(
                fontSize: 13,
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
                fontSize: 13,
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

class _ErrorBox extends StatelessWidget {
  const _ErrorBox({
    required this.label,
    required this.message,
    required this.hasError,
  });

  final String label;
  final String message;
  final bool hasError;

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: BoxDecoration(
        color: hasError ? UiPalette.errorSurface : UiPalette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: hasError ? UiPalette.errorBorder : UiPalette.border,
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              label,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: hasError ? UiPalette.red : UiPalette.muted,
              ),
            ),
            const SizedBox(height: 5),
            Text(
              message,
              key: const Key('status_last_error_value'),
              style: TextStyle(
                fontSize: 13,
                height: 1.35,
                color: hasError ? UiPalette.text : UiPalette.secondaryText,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _DetailsSection extends StatelessWidget {
  const _DetailsSection({
    required this.strings,
    required this.status,
    required this.expanded,
    required this.onToggle,
  });

  final AppStrings strings;
  final VpnStatus status;
  final bool expanded;
  final VoidCallback onToggle;

  static String _formatTimestamp(DateTime? value, String unset) {
    if (VpnStatus.isZeroTime(value)) {
      return unset;
    }
    return value!.toUtc().toIso8601String();
  }

  static String _formatString(String value, String unset) =>
      value.isEmpty ? unset : value;

  static String _formatPositiveInt(int? value, String unset) =>
      (value != null && value > 0) ? '$value' : unset;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    final unset = s.unsetValue;
    final fields = <({String key, String label, String value})>[
      (
        key: 'state',
        label: s.fieldState,
        value: status.state,
      ),
      (
        key: 'mode',
        label: s.fieldMode,
        value: _formatString(status.mode, unset),
      ),
      (
        key: 'pid',
        label: s.fieldPid,
        value: _formatPositiveInt(status.pid, unset),
      ),
      (
        key: 'running',
        label: s.fieldRunning,
        value: '${status.running}',
      ),
      (
        key: 'started_at',
        label: s.fieldStartedAt,
        value: _formatTimestamp(status.startedAt, unset),
      ),
      (
        key: 'updated_at',
        label: s.fieldUpdatedAt,
        value: _formatTimestamp(status.updatedAt, unset),
      ),
      (
        key: 'uptime_seconds',
        label: s.fieldUptimeSeconds,
        value: '${status.uptimeSeconds}',
      ),
      (
        key: 'path_id',
        label: s.fieldPathId,
        value: _formatString(status.pathId, unset),
      ),
      (
        key: 'server',
        label: s.fieldServer,
        value: _formatString(status.server, unset),
      ),
      (
        key: 'exit',
        label: s.fieldExit,
        value: _formatString(status.exit, unset),
      ),
      (
        key: 'transport',
        label: s.fieldTransport,
        value: _formatString(status.transport, unset),
      ),
      (
        key: 'path_state',
        label: s.fieldPathState,
        value: _formatString(status.pathState, unset),
      ),
      (
        key: 'last_error',
        label: s.fieldLastError,
        value: _formatString(status.lastError, unset),
      ),
      (
        key: 'bundle_seq',
        label: s.fieldBundleSeq,
        value: _formatPositiveInt(status.bundleSeq, unset),
      ),
    ];

    return DecoratedBox(
      decoration: BoxDecoration(
        color: UiPalette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: UiPalette.border),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _DetailsToggleHeader(
            key: const Key('details_toggle'),
            title: s.detailsTitle,
            countLabel: s.detailsCount(fields.length),
            hint: expanded ? s.hideDetailsHint : s.showDetailsHint,
            expanded: expanded,
            onToggle: onToggle,
          ),
          if (expanded) ...[
            const UiDivider(),
            Padding(
              key: const Key('details_section'),
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  for (var i = 0; i < fields.length; i++) ...[
                    if (i > 0) const UiDivider(),
                    _DetailRow(
                      jsonKey: fields[i].key,
                      label: fields[i].label,
                      value: fields[i].value,
                      valueKey: Key('detail_${fields[i].key}'),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _DetailsToggleHeader extends StatefulWidget {
  const _DetailsToggleHeader({
    super.key,
    required this.title,
    required this.countLabel,
    required this.hint,
    required this.expanded,
    required this.onToggle,
  });

  final String title;
  final String countLabel;
  final String hint;
  final bool expanded;
  final VoidCallback onToggle;

  @override
  State<_DetailsToggleHeader> createState() => _DetailsToggleHeaderState();
}

class _DetailsToggleHeaderState extends State<_DetailsToggleHeader> {
  bool _hovered = false;
  bool _focused = false;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      button: true,
      expanded: widget.expanded,
      label: '${widget.title}, ${widget.hint}',
      child: FocusableActionDetector(
        mouseCursor: SystemMouseCursors.click,
        onShowHoverHighlight: (value) => setState(() => _hovered = value),
        onShowFocusHighlight: (value) => setState(() => _focused = value),
        shortcuts: const <ShortcutActivator, Intent>{
          SingleActivator(LogicalKeyboardKey.enter): ActivateIntent(),
          SingleActivator(LogicalKeyboardKey.space): ActivateIntent(),
        },
        actions: <Type, Action<Intent>>{
          ActivateIntent: CallbackAction<ActivateIntent>(
            onInvoke: (_) {
              widget.onToggle();
              return null;
            },
          ),
        },
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: widget.onToggle,
          child: DecoratedBox(
            decoration: BoxDecoration(
              color: _hovered
                  ? const Color(0xFFFFFFFF).withValues(alpha: 0.04)
                  : const Color(0x00000000),
              borderRadius: BorderRadius.vertical(
                top: const Radius.circular(12),
                bottom: Radius.circular(widget.expanded ? 0 : 12),
              ),
              border: _focused
                  ? Border.all(color: UiPalette.sky, width: 1.5)
                  : null,
            ),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
              child: Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Flexible(
                              child: Text(
                                widget.title,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 13,
                                  fontWeight: FontWeight.w600,
                                  color: UiPalette.text,
                                ),
                              ),
                            ),
                            const SizedBox(width: 8),
                            UiPill(
                              label: widget.countLabel,
                              backgroundColor: UiPalette.surfaceInset,
                              borderColor: UiPalette.border,
                              textColor: UiPalette.muted,
                            ),
                          ],
                        ),
                        const SizedBox(height: 2),
                        Text(
                          widget.hint,
                          style: const TextStyle(
                            fontSize: 11,
                            color: UiPalette.muted,
                          ),
                        ),
                      ],
                    ),
                  ),
                  ChevronGlyph(
                    expanded: widget.expanded,
                    color: UiPalette.secondaryText,
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _DetailRow extends StatelessWidget {
  const _DetailRow({
    required this.jsonKey,
    required this.label,
    required this.value,
    required this.valueKey,
  });

  final String jsonKey;
  final String label;
  final String value;
  final Key valueKey;

  @override
  Widget build(BuildContext context) {
    final isUnset = value == '—';
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 7),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 152,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  label,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w500,
                    color: UiPalette.secondaryText,
                  ),
                ),
                const SizedBox(height: 1),
                Text(
                  jsonKey,
                  style: const TextStyle(
                    fontSize: 10,
                    fontFamily: 'monospace',
                    color: UiPalette.muted,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              value,
              key: valueKey,
              textAlign: TextAlign.right,
              style: TextStyle(
                fontSize: 12,
                fontWeight: isUnset ? FontWeight.w400 : FontWeight.w600,
                fontFamily: 'monospace',
                color: isUnset ? UiPalette.muted : UiPalette.text,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
