import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/status_glyph.dart';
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
        _status = next;
        _actionError = null;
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

    return ColoredBox(
      color: _Palette.background,
      child: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 20),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 480),
            child: Column(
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
                const SizedBox(height: 16),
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
                  missingBadgeLabel: visualKind == VisualStatusKind.missing
                      ? s.missingBadge
                      : null,
                ),
                const SizedBox(height: 12),
                _Card(
                  children: [
                    _StatusRow(
                      label: s.stateLabel,
                      value: _status.state,
                      valueKey: const Key('status_state_value'),
                      valueColor: visualTheme.accent,
                      monospace: true,
                    ),
                    const _Divider(),
                    _StatusRow(
                      label: s.currentPathLabel,
                      value: pathDisplay,
                      valueKey: const Key('status_path_value'),
                    ),
                    if (_status.transport.isNotEmpty) ...[
                      const _Divider(),
                      _StatusRow(
                        label: s.transportLabel,
                        value: _status.transport,
                        valueKey: const Key('status_transport_value'),
                      ),
                    ],
                    if (_status.pathState.isNotEmpty) ...[
                      const _Divider(),
                      _StatusRow(
                        label: s.pathStateLabel,
                        value: _status.pathState,
                        valueKey: const Key('status_path_state_value'),
                      ),
                    ],
                    if (_status.pathId.isNotEmpty) ...[
                      const _Divider(),
                      _StatusRow(
                        label: s.pathIdLabel,
                        value: _status.pathId,
                        valueKey: const Key('status_path_id_value'),
                        monospace: true,
                      ),
                    ],
                    if (_status.mode.isNotEmpty) ...[
                      const _Divider(),
                      _StatusRow(
                        label: s.modeLabel,
                        value: _status.mode,
                        valueKey: const Key('status_mode_value'),
                        monospace: true,
                      ),
                    ],
                    const _Divider(),
                    _StatusRow(
                      label: s.uptimeLabel,
                      value: s.formatDuration(Duration(seconds: uptimeSeconds)),
                      valueKey: const Key('status_uptime_value'),
                    ),
                    if (_status.bundleSeq != null &&
                        _status.bundleSeq! > 0) ...[
                      const _Divider(),
                      _StatusRow(
                        label: s.bundleSeqLabel,
                        value: '${_status.bundleSeq}',
                        valueKey: const Key('status_bundle_seq_value'),
                        monospace: true,
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 12),
                _ErrorBox(
                  label: s.lastErrorLabel,
                  message: lastErrorDisplay,
                  hasError: hasError,
                ),
                const SizedBox(height: 16),
                _ActionButton(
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
                      color: _Palette.muted,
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
            ),
          ),
        ),
      ),
    );
  }

  static String? _localizeDisabledReason(AppStrings s, String? reason) {
    if (reason == null || reason.isEmpty) {
      return null;
    }
    if (reason == CliVpnClient.readOnlyReason) {
      return s.readOnlyReason;
    }
    return reason;
  }

  static _VisualTheme _themeFor(VisualStatusKind kind) {
    return switch (kind) {
      VisualStatusKind.connected => const _VisualTheme(
          accent: _Palette.green,
          surface: _Palette.greenSurface,
          border: _Palette.greenBorder,
        ),
      VisualStatusKind.connecting ||
      VisualStatusKind.starting ||
      VisualStatusKind.stopping =>
        const _VisualTheme(
          accent: _Palette.sky,
          surface: _Palette.skySurface,
          border: _Palette.skyBorder,
        ),
      VisualStatusKind.noPath => const _VisualTheme(
          accent: _Palette.amber,
          surface: _Palette.amberSurface,
          border: _Palette.amberBorder,
        ),
      VisualStatusKind.degraded => const _VisualTheme(
          accent: _Palette.orange,
          surface: _Palette.orangeSurface,
          border: _Palette.orangeBorder,
        ),
      VisualStatusKind.error => const _VisualTheme(
          accent: _Palette.red,
          surface: _Palette.errorSurface,
          border: _Palette.errorBorder,
        ),
      VisualStatusKind.stale => const _VisualTheme(
          accent: _Palette.yellow,
          surface: _Palette.yellowSurface,
          border: _Palette.yellowBorder,
        ),
      VisualStatusKind.missing => const _VisualTheme(
          accent: _Palette.slateLight,
          surface: _Palette.missingSurface,
          border: _Palette.missingBorder,
        ),
      VisualStatusKind.stopped => const _VisualTheme(
          accent: _Palette.muted,
          surface: _Palette.surface,
          border: _Palette.border,
        ),
    };
  }
}

class _Palette {
  static const Color background = Color(0xFF0B1120);
  static const Color surface = Color(0xFF131C2E);
  static const Color surfaceInset = Color(0xFF0E1626);
  static const Color border = Color(0xFF243248);
  static const Color divider = Color(0xFF1E2B40);

  static const Color text = Color(0xFFF8FAFC);
  static const Color secondaryText = Color(0xFFCBD5E1);
  static const Color muted = Color(0xFF8B9BB4);
  static const Color slateLight = Color(0xFF94A3B8);

  static const Color green = Color(0xFF22C55E);
  static const Color greenSurface = Color(0xFF0D2418);
  static const Color greenBorder = Color(0xFF1C4F33);

  static const Color sky = Color(0xFF38BDF8);
  static const Color skySurface = Color(0xFF0C2032);
  static const Color skyBorder = Color(0xFF1B4A6D);

  static const Color amber = Color(0xFFF59E0B);
  static const Color amberSurface = Color(0xFF291C0B);
  static const Color amberBorder = Color(0xFF664413);

  static const Color orange = Color(0xFFFB923C);
  static const Color orangeSurface = Color(0xFF2A190E);
  static const Color orangeBorder = Color(0xFF6B3C1A);

  static const Color yellow = Color(0xFFEAB308);
  static const Color yellowSurface = Color(0xFF28210A);
  static const Color yellowBorder = Color(0xFF634E13);

  static const Color red = Color(0xFFEF4444);
  static const Color errorSurface = Color(0xFF2E1216);
  static const Color errorBorder = Color(0xFF70242C);

  static const Color missingSurface = Color(0xFF151F30);
  static const Color missingBorder = Color(0xFF33435C);

  static const Color primaryButton = Color(0xFF2563EB);
  static const Color secondaryButton = Color(0xFF273449);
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
    final badgeColor = canControl ? _Palette.sky : _Palette.muted;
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
                  color: _Palette.text,
                  letterSpacing: -0.3,
                ),
              ),
              const SizedBox(height: 2),
              Text(
                subtitle,
                style: const TextStyle(
                  fontSize: 12,
                  color: _Palette.muted,
                ),
              ),
            ],
          ),
        ),
        _Pill(
          label: badgeLabel,
          dotColor: badgeColor,
          backgroundColor: _Palette.surface,
          borderColor: _Palette.border,
          textColor: _Palette.secondaryText,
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
        padding: const EdgeInsets.all(16),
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
                          color: _Palette.text,
                          letterSpacing: -0.2,
                        ),
                      ),
                      if (staleBadgeLabel != null)
                        _Pill(
                          key: const Key('status_stale_badge'),
                          label: staleBadgeLabel!,
                          backgroundColor:
                              _Palette.yellow.withValues(alpha: 0.16),
                          borderColor: _Palette.yellow.withValues(alpha: 0.45),
                          textColor: _Palette.yellow,
                          uppercase: true,
                        ),
                      if (missingBadgeLabel != null)
                        _Pill(
                          key: const Key('status_missing_badge'),
                          label: missingBadgeLabel!,
                          backgroundColor:
                              _Palette.slateLight.withValues(alpha: 0.14),
                          borderColor:
                              _Palette.slateLight.withValues(alpha: 0.35),
                          textColor: _Palette.secondaryText,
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
                      color: _Palette.secondaryText,
                    ),
                  ),
                  const SizedBox(height: 8),
                  _Pill(
                    label: rawState,
                    dotColor: theme.accent,
                    backgroundColor: _Palette.surfaceInset.withValues(alpha: 0.7),
                    borderColor: theme.border,
                    textColor: _Palette.secondaryText,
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

class _Pill extends StatelessWidget {
  const _Pill({
    super.key,
    required this.label,
    required this.backgroundColor,
    required this.borderColor,
    required this.textColor,
    this.dotColor,
    this.monospace = false,
    this.uppercase = false,
  });

  final String label;
  final Color backgroundColor;
  final Color borderColor;
  final Color textColor;
  final Color? dotColor;
  final bool monospace;
  final bool uppercase;

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: BoxDecoration(
        color: backgroundColor,
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: borderColor),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 3),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (dotColor != null) ...[
              DecoratedBox(
                decoration: BoxDecoration(
                  color: dotColor,
                  shape: BoxShape.circle,
                ),
                child: const SizedBox(width: 6, height: 6),
              ),
              const SizedBox(width: 6),
            ],
            Text(
              uppercase ? label.toUpperCase() : label,
              style: TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w600,
                color: textColor,
                fontFamily: monospace ? 'monospace' : null,
                letterSpacing: uppercase ? 0.5 : 0,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _Card extends StatelessWidget {
  const _Card({required this.children});

  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: BoxDecoration(
        color: _Palette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: _Palette.border),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: children,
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
    this.valueColor = _Palette.text,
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
      padding: const EdgeInsets.symmetric(vertical: 7),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 132,
            child: Text(
              label,
              style: const TextStyle(
                fontSize: 13,
                color: _Palette.muted,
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

class _Divider extends StatelessWidget {
  const _Divider();

  @override
  Widget build(BuildContext context) {
    return const DecoratedBox(
      decoration: BoxDecoration(color: _Palette.divider),
      child: SizedBox(height: 1),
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
        color: hasError ? _Palette.errorSurface : _Palette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: hasError ? _Palette.errorBorder : _Palette.border,
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              label,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: hasError ? _Palette.red : _Palette.muted,
              ),
            ),
            const SizedBox(height: 5),
            Text(
              message,
              key: const Key('status_last_error_value'),
              style: TextStyle(
                fontSize: 13,
                height: 1.35,
                color: hasError ? _Palette.text : _Palette.secondaryText,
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
        color: _Palette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: _Palette.border),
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
            const _Divider(),
            Padding(
              key: const Key('details_section'),
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  for (var i = 0; i < fields.length; i++) ...[
                    if (i > 0) const _Divider(),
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
                  ? Border.all(color: _Palette.sky, width: 1.5)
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
                            Text(
                              widget.title,
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                                color: _Palette.text,
                              ),
                            ),
                            const SizedBox(width: 8),
                            _Pill(
                              label: widget.countLabel,
                              backgroundColor: _Palette.surfaceInset,
                              borderColor: _Palette.border,
                              textColor: _Palette.muted,
                            ),
                          ],
                        ),
                        const SizedBox(height: 2),
                        Text(
                          widget.hint,
                          style: const TextStyle(
                            fontSize: 11,
                            color: _Palette.muted,
                          ),
                        ),
                      ],
                    ),
                  ),
                  ChevronGlyph(
                    expanded: widget.expanded,
                    color: _Palette.secondaryText,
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
                    color: _Palette.secondaryText,
                  ),
                ),
                const SizedBox(height: 1),
                Text(
                  jsonKey,
                  style: const TextStyle(
                    fontSize: 10,
                    fontFamily: 'monospace',
                    color: _Palette.muted,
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
                color: isUnset ? _Palette.muted : _Palette.text,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _ActionButton extends StatefulWidget {
  const _ActionButton({
    super.key,
    required this.label,
    required this.primary,
    required this.enabled,
    required this.onPressed,
  });

  final String label;
  final bool primary;
  final bool enabled;
  final VoidCallback onPressed;

  @override
  State<_ActionButton> createState() => _ActionButtonState();
}

class _ActionButtonState extends State<_ActionButton> {
  bool _hovered = false;
  bool _focused = false;

  @override
  Widget build(BuildContext context) {
    final baseColor =
        widget.primary ? _Palette.primaryButton : _Palette.secondaryButton;
    final background = !widget.enabled
        ? baseColor.withValues(alpha: 0.42)
        : _hovered
            ? Color.lerp(baseColor, const Color(0xFFFFFFFF), 0.1)!
            : baseColor;

    return Semantics(
      button: true,
      enabled: widget.enabled,
      label: widget.label,
      child: FocusableActionDetector(
        enabled: widget.enabled,
        mouseCursor: widget.enabled
            ? SystemMouseCursors.click
            : SystemMouseCursors.basic,
        onShowHoverHighlight: (value) {
          setState(() => _hovered = value);
        },
        onShowFocusHighlight: (value) {
          setState(() => _focused = value);
        },
        shortcuts: const <ShortcutActivator, Intent>{
          SingleActivator(LogicalKeyboardKey.enter): ActivateIntent(),
          SingleActivator(LogicalKeyboardKey.space): ActivateIntent(),
        },
        actions: <Type, Action<Intent>>{
          ActivateIntent: CallbackAction<ActivateIntent>(
            onInvoke: (_) {
              if (widget.enabled) {
                widget.onPressed();
              }
              return null;
            },
          ),
        },
        child: GestureDetector(
          onTap: widget.enabled ? widget.onPressed : null,
          child: DecoratedBox(
            decoration: BoxDecoration(
              color: background,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(
                color: _focused ? _Palette.sky : const Color(0x00000000),
                width: 2,
              ),
            ),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 13),
              child: Center(
                child: Text(
                  widget.label,
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                    color: widget.enabled
                        ? _Palette.text
                        : _Palette.text.withValues(alpha: 0.58),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
