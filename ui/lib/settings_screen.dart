import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_settings.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/error_guidance.dart';
import 'package:meshvpn_ui/ui_theme.dart';

/// Error categories listed in the troubleshooting card, in the order a user is
/// most likely to hit them.
const List<ErrorKind> _troubleshootingKinds = <ErrorKind>[
  ErrorKind.cliMissing,
  ErrorKind.permissionDenied,
  ErrorKind.apiPermissionDenied,
  ErrorKind.agentNotRunning,
  ErrorKind.connectRefused,
  ErrorKind.notEnrolled,
  ErrorKind.staleBundle,
];

/// In-memory settings screen for binary path, language override, and fake/real
/// data source selection.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({
    super.key,
    required this.settings,
    required this.onSettingsChanged,
    this.sourceSwitchEnabled = true,
  });

  final AppSettings settings;
  final ValueChanged<AppSettings> onSettingsChanged;

  /// False when the caller injected an external `VpnClient` instance that the
  /// app does not own and cannot replace.
  final bool sourceSwitchEnabled;

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  late final TextEditingController _binaryPathController;
  late final FocusNode _binaryPathFocusNode;
  bool _binaryPathFocused = false;

  @override
  void initState() {
    super.initState();
    _binaryPathController =
        TextEditingController(text: widget.settings.binaryPath);
    _binaryPathFocusNode = FocusNode()..addListener(_handleFocusChange);
  }

  @override
  void didUpdateWidget(covariant SettingsScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.settings.binaryPath != widget.settings.binaryPath &&
        _binaryPathController.text.trim() != widget.settings.binaryPath) {
      _binaryPathController.value = TextEditingValue(
        text: widget.settings.binaryPath,
        selection: TextSelection.collapsed(
          offset: widget.settings.binaryPath.length,
        ),
      );
    }
  }

  void _handleFocusChange() {
    if (mounted) {
      setState(() => _binaryPathFocused = _binaryPathFocusNode.hasFocus);
    }
  }

  @override
  void dispose() {
    _binaryPathFocusNode
      ..removeListener(_handleFocusChange)
      ..dispose();
    _binaryPathController.dispose();
    super.dispose();
  }

  void _applyBinaryPath() {
    final trimmed = _binaryPathController.text.trim();
    if (trimmed.isEmpty) {
      return;
    }
    if (trimmed != widget.settings.binaryPath) {
      widget.onSettingsChanged(widget.settings.copyWith(binaryPath: trimmed));
    }
  }

  void _resetBinaryPath() {
    const defaultPath = CliVpnClient.defaultBinaryPath;
    _binaryPathController.value = const TextEditingValue(
      text: defaultPath,
      selection: TextSelection.collapsed(offset: defaultPath.length),
    );
    if (widget.settings.binaryPath != defaultPath) {
      widget.onSettingsChanged(
        widget.settings.copyWith(binaryPath: defaultPath),
      );
    } else {
      setState(() {});
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final settings = widget.settings;
    final trimmedPath = _binaryPathController.text.trim();
    final canApplyPath =
        trimmedPath.isNotEmpty && trimmedPath != settings.binaryPath;
    final canResetPath =
        _binaryPathController.text != CliVpnClient.defaultBinaryPath ||
            settings.binaryPath != CliVpnClient.defaultBinaryPath;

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
                    s.settingsTitle,
                    key: const Key('settings_title'),
                    style: const TextStyle(
                      fontSize: 22,
                      fontWeight: FontWeight.w700,
                      color: UiPalette.text,
                      letterSpacing: -0.3,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    s.settingsSubtitle,
                    style: const TextStyle(
                      fontSize: 12,
                      color: UiPalette.muted,
                    ),
                  ),
                ],
              ),
            ),
            UiPill(
              label: s.inMemoryBadge,
              dotColor: UiPalette.sky,
              backgroundColor: UiPalette.surface,
              borderColor: UiPalette.border,
              textColor: UiPalette.secondaryText,
            ),
          ],
        ),
        const SizedBox(height: 16),
        UiCard(
          padding: const EdgeInsets.all(16),
          children: [
            Text(
              s.dataSourceLabel,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: UiPalette.text,
              ),
            ),
            const SizedBox(height: 3),
            Text(
              s.dataSourceHint,
              style: const TextStyle(
                fontSize: 12,
                height: 1.35,
                color: UiPalette.muted,
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: _SegmentButton(
                    key: const Key('source_cli_button'),
                    label: s.dataSourceCli,
                    selected: settings.dataSource == DataSource.cli,
                    enabled: widget.sourceSwitchEnabled,
                    onPressed: () {
                      if (settings.dataSource != DataSource.cli) {
                        widget.onSettingsChanged(
                          settings.copyWith(dataSource: DataSource.cli),
                        );
                      }
                    },
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: _SegmentButton(
                    key: const Key('source_fake_button'),
                    label: s.dataSourceFake,
                    selected: settings.dataSource == DataSource.fake,
                    enabled: widget.sourceSwitchEnabled,
                    onPressed: () {
                      if (settings.dataSource != DataSource.fake) {
                        widget.onSettingsChanged(
                          settings.copyWith(dataSource: DataSource.fake),
                        );
                      }
                    },
                  ),
                ),
              ],
            ),
            if (!widget.sourceSwitchEnabled) ...[
              const SizedBox(height: 8),
              Text(
                s.dataSourceExternalNotice,
                key: const Key('settings_external_client_notice'),
                style: const TextStyle(
                  fontSize: 12,
                  height: 1.35,
                  color: UiPalette.muted,
                ),
              ),
            ],
          ],
        ),
        const SizedBox(height: 12),
        UiCard(
          padding: const EdgeInsets.all(16),
          children: [
            Text(
              s.binaryPathLabel,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: UiPalette.text,
              ),
            ),
            const SizedBox(height: 3),
            Text(
              s.binaryPathHint,
              style: const TextStyle(
                fontSize: 12,
                height: 1.35,
                color: UiPalette.muted,
              ),
            ),
            const SizedBox(height: 10),
            GestureDetector(
              behavior: HitTestBehavior.opaque,
              onTap: _binaryPathFocusNode.requestFocus,
              child: DecoratedBox(
                decoration: BoxDecoration(
                  color: UiPalette.surfaceInset,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(
                    color:
                        _binaryPathFocused ? UiPalette.sky : UiPalette.border,
                    width: _binaryPathFocused ? 1.5 : 1,
                  ),
                ),
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
                  child: EditableText(
                    key: const Key('settings_binary_path_input'),
                    controller: _binaryPathController,
                    focusNode: _binaryPathFocusNode,
                    style: const TextStyle(
                      fontSize: 13,
                      fontFamily: 'monospace',
                      color: UiPalette.text,
                    ),
                    cursorColor: UiPalette.sky,
                    backgroundCursorColor: UiPalette.muted,
                    selectionColor: UiPalette.sky.withValues(alpha: 0.3),
                    maxLines: 1,
                    onChanged: (_) => setState(() {}),
                    onSubmitted: (_) => _applyBinaryPath(),
                  ),
                ),
              ),
            ),
            if (trimmedPath.isEmpty) ...[
              const SizedBox(height: 8),
              Text(
                s.binaryPathEmptyHint,
                key: const Key('settings_binary_path_empty_hint'),
                style: const TextStyle(
                  fontSize: 12,
                  height: 1.35,
                  color: UiPalette.red,
                ),
              ),
            ],
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: UiActionButton(
                    key: const Key('settings_binary_path_apply'),
                    label: s.binaryPathApply,
                    primary: true,
                    enabled: canApplyPath,
                    verticalPadding: 10,
                    fontSize: 13,
                    onPressed: _applyBinaryPath,
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: UiActionButton(
                    key: const Key('settings_binary_path_reset'),
                    label: s.binaryPathReset,
                    primary: false,
                    enabled: canResetPath,
                    verticalPadding: 10,
                    fontSize: 13,
                    onPressed: _resetBinaryPath,
                  ),
                ),
              ],
            ),
          ],
        ),
        const SizedBox(height: 12),
        UiCard(
          padding: const EdgeInsets.all(16),
          children: [
            Text(
              s.languageLabel,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: UiPalette.text,
              ),
            ),
            const SizedBox(height: 3),
            Text(
              s.languageHint,
              style: const TextStyle(
                fontSize: 12,
                height: 1.35,
                color: UiPalette.muted,
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: _SegmentButton(
                    key: const Key('lang_system_button'),
                    label: s.languageSystem,
                    selected:
                        settings.languageOverride == LanguageOverride.system,
                    onPressed: () {
                      if (settings.languageOverride !=
                          LanguageOverride.system) {
                        widget.onSettingsChanged(
                          settings.copyWith(
                            languageOverride: LanguageOverride.system,
                          ),
                        );
                      }
                    },
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: _SegmentButton(
                    key: const Key('lang_en_button'),
                    label: s.languageEnglish,
                    selected: settings.languageOverride == LanguageOverride.en,
                    onPressed: () {
                      if (settings.languageOverride != LanguageOverride.en) {
                        widget.onSettingsChanged(
                          settings.copyWith(
                            languageOverride: LanguageOverride.en,
                          ),
                        );
                      }
                    },
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: _SegmentButton(
                    key: const Key('lang_ru_button'),
                    label: s.languageRussian,
                    selected: settings.languageOverride == LanguageOverride.ru,
                    onPressed: () {
                      if (settings.languageOverride != LanguageOverride.ru) {
                        widget.onSettingsChanged(
                          settings.copyWith(
                            languageOverride: LanguageOverride.ru,
                          ),
                        );
                      }
                    },
                  ),
                ),
              ],
            ),
          ],
        ),
        const SizedBox(height: 12),
        UiCard(
          key: const Key('settings_troubleshooting'),
          padding: const EdgeInsets.all(16),
          children: [
            Text(
              s.troubleshootingTitle,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: UiPalette.text,
              ),
            ),
            const SizedBox(height: 3),
            Text(
              s.troubleshootingHint,
              style: const TextStyle(
                fontSize: 12,
                height: 1.35,
                color: UiPalette.muted,
              ),
            ),
            for (final kind in _troubleshootingKinds) ...[
              const UiDivider(),
              Text(
                s.errorTitle(kind),
                key: Key('settings_guide_title_${kind.name}'),
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: UiPalette.secondaryText,
                ),
              ),
              const SizedBox(height: 2),
              Text(
                s.errorNextStep(kind),
                style: const TextStyle(
                  fontSize: 12,
                  height: 1.35,
                  color: UiPalette.muted,
                ),
              ),
            ],
          ],
        ),
        const SizedBox(height: 12),
        Text(
          s.inMemoryNotice,
          key: const Key('settings_in_memory_notice'),
          textAlign: TextAlign.center,
          style: const TextStyle(
            fontSize: 12,
            height: 1.35,
            color: UiPalette.muted,
          ),
        ),
      ],
    );
  }
}

class _SegmentButton extends StatefulWidget {
  const _SegmentButton({
    super.key,
    required this.label,
    required this.selected,
    required this.onPressed,
    this.enabled = true,
  });

  final String label;
  final bool selected;
  final VoidCallback onPressed;
  final bool enabled;

  @override
  State<_SegmentButton> createState() => _SegmentButtonState();
}

class _SegmentButtonState extends State<_SegmentButton> {
  bool _hovered = false;
  bool _focused = false;

  @override
  Widget build(BuildContext context) {
    final background = widget.selected
        ? UiPalette.skySurface
        : _hovered && widget.enabled
            ? UiPalette.surface.withValues(alpha: 0.9)
            : UiPalette.surfaceInset;
    final borderColor = _focused
        ? UiPalette.sky
        : widget.selected
            ? UiPalette.skyBorder
            : UiPalette.border;
    final textColor = !widget.enabled
        ? UiPalette.muted.withValues(alpha: 0.65)
        : widget.selected
            ? UiPalette.sky
            : UiPalette.secondaryText;

    return Semantics(
      button: true,
      selected: widget.selected,
      enabled: widget.enabled,
      label: widget.label,
      child: FocusableActionDetector(
        enabled: widget.enabled,
        mouseCursor: widget.enabled
            ? SystemMouseCursors.click
            : SystemMouseCursors.basic,
        onShowHoverHighlight: (value) => setState(() => _hovered = value),
        onShowFocusHighlight: (value) => setState(() => _focused = value),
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
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: borderColor,
                width: _focused ? 1.5 : 1,
              ),
            ),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
              child: Center(
                child: Text(
                  widget.label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight:
                        widget.selected ? FontWeight.w600 : FontWeight.w500,
                    color: textColor,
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
