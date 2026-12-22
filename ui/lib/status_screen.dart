import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/vpn_client.dart';

/// Main desktop status screen displaying runtime state, selected path, last
/// error, and a Connect/Disconnect action backed by [VpnClient].
class StatusScreen extends StatefulWidget {
  const StatusScreen({super.key, required this.client});

  final VpnClient client;

  @override
  State<StatusScreen> createState() => _StatusScreenState();
}

class _StatusScreenState extends State<StatusScreen> {
  StreamSubscription<VpnStatus>? _subscription;
  late VpnStatus _status;
  bool _actionInFlight = false;
  String? _actionError;

  @override
  void initState() {
    super.initState();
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
    final vpnState = _status.vpnState;
    final stateColor = _stateColor(vpnState);
    final pathDisplay = _status.formattedPath.isEmpty
        ? 'None'
        : _status.formattedPath;
    final lastErrorDisplay = _actionError ??
        (_status.lastError.isNotEmpty ? _status.lastError : 'None');
    final hasError = lastErrorDisplay != 'None';
    final canControl = widget.client.canControl;
    final disabledReason = widget.client.controlDisabledReason;
    final isStopping = vpnState == VpnState.stopping;
    final buttonDisabled = !canControl || _actionInFlight || isStopping;
    final buttonLabel = isStopping
        ? 'Stopping...'
        : vpnState.isActive
            ? 'Disconnect'
            : 'Connect';

    return ColoredBox(
      color: _Palette.background,
      child: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _Header(state: _status.state, color: stateColor),
                const SizedBox(height: 20),
                _Card(
                  children: [
                    _StatusRow(
                      label: 'State',
                      value: _status.state,
                      valueKey: const Key('status_state_value'),
                      valueColor: stateColor,
                    ),
                    const _Divider(),
                    _StatusRow(
                      label: 'Current path',
                      value: pathDisplay,
                      valueKey: const Key('status_path_value'),
                    ),
                    if (_status.transport.isNotEmpty) ...[
                      const _Divider(),
                      _StatusRow(
                        label: 'Transport',
                        value: _status.transport,
                        valueKey: const Key('status_transport_value'),
                      ),
                    ],
                    if (_status.pathState.isNotEmpty) ...[
                      const _Divider(),
                      _StatusRow(
                        label: 'Path state',
                        value: _status.pathState,
                        valueKey: const Key('status_path_state_value'),
                      ),
                    ],
                    if (_status.pathId.isNotEmpty) ...[
                      const _Divider(),
                      _StatusRow(
                        label: 'Path ID',
                        value: _status.pathId,
                        valueKey: const Key('status_path_id_value'),
                      ),
                    ],
                    if (_status.mode.isNotEmpty) ...[
                      const _Divider(),
                      _StatusRow(
                        label: 'Mode',
                        value: _status.mode,
                        valueKey: const Key('status_mode_value'),
                      ),
                    ],
                    const _Divider(),
                    _StatusRow(
                      label: 'Uptime',
                      value: _formatUptime(
                        _status.running ? _status.uptimeSeconds : 0,
                      ),
                      valueKey: const Key('status_uptime_value'),
                    ),
                    if (_status.bundleSeq != null && _status.bundleSeq! > 0) ...[
                      const _Divider(),
                      _StatusRow(
                        label: 'Bundle seq',
                        value: '${_status.bundleSeq}',
                        valueKey: const Key('status_bundle_seq_value'),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 16),
                _ErrorBox(
                  message: lastErrorDisplay,
                  hasError: hasError,
                ),
                const SizedBox(height: 20),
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
                      color: _Palette.muted,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }

  static Color _stateColor(VpnState state) {
    return switch (state) {
      VpnState.connected => _Palette.green,
      VpnState.starting ||
      VpnState.connecting ||
      VpnState.stopping =>
        _Palette.blue,
      VpnState.degraded || VpnState.noPath => _Palette.amber,
      VpnState.error => _Palette.red,
      VpnState.stopped => _Palette.muted,
    };
  }

  static String _formatUptime(int seconds) {
    if (seconds <= 0) {
      return '0s';
    }
    final hours = seconds ~/ 3600;
    final minutes = (seconds % 3600) ~/ 60;
    final secs = seconds % 60;
    if (hours > 0) {
      return '${hours}h ${minutes}m ${secs}s';
    }
    if (minutes > 0) {
      return '${minutes}m ${secs}s';
    }
    return '${secs}s';
  }
}

class _Palette {
  static const Color background = Color(0xFF0F172A);
  static const Color surface = Color(0xFF1E293B);
  static const Color border = Color(0xFF334155);
  static const Color text = Color(0xFFF1F5F9);
  static const Color muted = Color(0xFF94A3B8);
  static const Color green = Color(0xFF22C55E);
  static const Color blue = Color(0xFF38BDF8);
  static const Color amber = Color(0xFFF59E0B);
  static const Color red = Color(0xFFEF4444);
  static const Color errorSurface = Color(0xFF3B1219);
  static const Color errorBorder = Color(0xFF7F1D1D);
  static const Color primaryButton = Color(0xFF2563EB);
  static const Color secondaryButton = Color(0xFF334155);
}

class _Header extends StatelessWidget {
  const _Header({required this.state, required this.color});

  final String state;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        const Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'MeshVPN',
                style: TextStyle(
                  fontSize: 24,
                  fontWeight: FontWeight.w700,
                  color: _Palette.text,
                  letterSpacing: -0.3,
                ),
              ),
              SizedBox(height: 2),
              Text(
                'Client status',
                style: TextStyle(
                  fontSize: 13,
                  color: _Palette.muted,
                ),
              ),
            ],
          ),
        ),
        DecoratedBox(
          decoration: BoxDecoration(
            color: _Palette.surface,
            borderRadius: BorderRadius.circular(999),
            border: Border.all(color: _Palette.border),
          ),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                DecoratedBox(
                  decoration: BoxDecoration(
                    color: color,
                    shape: BoxShape.circle,
                  ),
                  child: const SizedBox(width: 8, height: 8),
                ),
                const SizedBox(width: 8),
                Text(
                  state,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: _Palette.text,
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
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
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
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
  });

  final String label;
  final String value;
  final Key? valueKey;
  final Color valueColor;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 112,
            child: Text(
              label,
              style: const TextStyle(
                fontSize: 13,
                color: _Palette.muted,
              ),
            ),
          ),
          Expanded(
            child: Text(
              value,
              key: valueKey,
              textAlign: TextAlign.right,
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: valueColor,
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
      decoration: BoxDecoration(color: _Palette.border),
      child: SizedBox(height: 1),
    );
  }
}

class _ErrorBox extends StatelessWidget {
  const _ErrorBox({
    required this.message,
    required this.hasError,
  });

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
            const Text(
              'Last error',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: _Palette.muted,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              message,
              key: const Key('status_last_error_value'),
              style: TextStyle(
                fontSize: 13,
                color: hasError ? _Palette.red : _Palette.text,
              ),
            ),
          ],
        ),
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
    final baseColor = widget.primary
        ? _Palette.primaryButton
        : _Palette.secondaryButton;
    final background = !widget.enabled
        ? baseColor.withValues(alpha: 0.45)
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
                color: _focused ? _Palette.blue : const Color(0x00000000),
                width: 2,
              ),
            ),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 14),
              child: Center(
                child: Text(
                  widget.label,
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                    color: widget.enabled
                        ? _Palette.text
                        : _Palette.text.withValues(alpha: 0.6),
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
