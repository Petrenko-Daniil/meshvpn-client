import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/enroll_client.dart';
import 'package:meshvpn_ui/ui_theme.dart';

/// Device enrollment screen wired to `meshvpn keygen --json` and
/// `meshvpn enroll --json`.
///
/// Inline invite URIs/JSON are piped over stdin (`--stdin`) so secrets never
/// appear in process argv.
class ImportBundleScreen extends StatefulWidget {
  const ImportBundleScreen({
    super.key,
    required this.enrollClient,
  });

  final EnrollClient enrollClient;

  @override
  State<ImportBundleScreen> createState() => _ImportBundleScreenState();
}

class _ImportBundleScreenState extends State<ImportBundleScreen> {
  final TextEditingController _fileController = TextEditingController();
  final TextEditingController _inlineController = TextEditingController();
  final FocusNode _fileFocusNode = FocusNode();
  final FocusNode _inlineFocusNode = FocusNode();

  InviteInputMode _mode = InviteInputMode.file;
  bool _fileFocused = false;
  bool _inlineFocused = false;
  bool _revealInline = false;
  bool _force = false;

  bool _keygenBusy = false;
  KeygenResult? _keygenResult;

  bool _enrollBusy = false;
  EnrollResult? _enrollResult;

  @override
  void initState() {
    super.initState();
    _fileFocusNode.addListener(_onFocusChange);
    _inlineFocusNode.addListener(_onFocusChange);
  }

  void _onFocusChange() {
    if (mounted) {
      setState(() {
        _fileFocused = _fileFocusNode.hasFocus;
        _inlineFocused = _inlineFocusNode.hasFocus;
      });
    }
  }

  @override
  void dispose() {
    _fileFocusNode
      ..removeListener(_onFocusChange)
      ..dispose();
    _inlineFocusNode
      ..removeListener(_onFocusChange)
      ..dispose();
    _fileController.dispose();
    _inlineController.dispose();
    super.dispose();
  }

  TextEditingController get _activeController =>
      _mode == InviteInputMode.file ? _fileController : _inlineController;

  bool get _canSubmit =>
      !_enrollBusy && !_keygenBusy && _activeController.text.trim().isNotEmpty;

  Future<void> _runKeygen() async {
    if (_keygenBusy || _enrollBusy) {
      return;
    }
    setState(() {
      _keygenBusy = true;
      _keygenResult = null;
    });
    final res = await widget.enrollClient.generateKey();
    if (!mounted) {
      return;
    }
    setState(() {
      _keygenBusy = false;
      _keygenResult = res;
    });
  }

  Future<void> _runEnroll() async {
    if (!_canSubmit) {
      return;
    }
    final mode = _mode;
    final rawInput = _activeController.text;
    final force = _force;

    setState(() {
      _enrollBusy = true;
      _enrollResult = null;
    });

    final res = await widget.enrollClient.enroll(
      mode: mode,
      input: rawInput,
      force: force,
    );
    if (!mounted) {
      return;
    }
    setState(() {
      _enrollBusy = false;
      _enrollResult = res;
      if (res.ok && mode == InviteInputMode.inline) {
        _inlineController.clear();
        _revealInline = false;
      } else if (res.ok &&
          mode == InviteInputMode.file &&
          (rawInput.trim().startsWith('meshvpn-invite:') ||
              rawInput.trim().startsWith('{'))) {
        _fileController.clear();
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final badge = _buildBadge(s);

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
                    s.importTitle,
                    key: const Key('import_title'),
                    style: const TextStyle(
                      fontSize: 22,
                      fontWeight: FontWeight.w700,
                      color: UiPalette.text,
                      letterSpacing: -0.3,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    s.importSubtitle,
                    style: const TextStyle(
                      fontSize: 12,
                      color: UiPalette.muted,
                    ),
                  ),
                ],
              ),
            ),
            badge,
          ],
        ),
        const SizedBox(height: 14),
        DecoratedBox(
          decoration: BoxDecoration(
            color: UiPalette.skySurface,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: UiPalette.skyBorder),
          ),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            child: Text(
              s.importSecurityNotice,
              key: const Key('import_security_notice'),
              style: const TextStyle(
                fontSize: 12,
                height: 1.35,
                color: UiPalette.secondaryText,
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        _buildKeygenCard(s),
        const SizedBox(height: 12),
        _buildEnrollCard(s),
        if (_enrollResult != null) ...[
          const SizedBox(height: 12),
          if (_enrollResult!.ok && _enrollResult!.summary != null)
            _buildSuccessCard(s, _enrollResult!.summary!)
          else
            _buildErrorCard(s, _enrollResult!.errorMessage),
        ],
      ],
    );
  }

  Widget _buildBadge(AppStrings s) {
    if (_keygenBusy || _enrollBusy) {
      return UiPill(
        key: const Key('import_cli_badge'),
        label: s.importWorkingBadge,
        dotColor: UiPalette.amber,
        backgroundColor: UiPalette.amberSurface,
        borderColor: UiPalette.amberBorder,
        textColor: UiPalette.amber,
        uppercase: true,
      );
    }
    if (_enrollResult != null) {
      if (_enrollResult!.ok) {
        return UiPill(
          key: const Key('import_cli_badge'),
          label: s.importEnrolledBadge,
          dotColor: UiPalette.green,
          backgroundColor: UiPalette.greenSurface,
          borderColor: UiPalette.greenBorder,
          textColor: UiPalette.green,
          uppercase: true,
        );
      }
      return UiPill(
        key: const Key('import_cli_badge'),
        label: s.importErrorBadge,
        dotColor: UiPalette.red,
        backgroundColor: UiPalette.errorSurface,
        borderColor: UiPalette.errorBorder,
        textColor: UiPalette.red,
        uppercase: true,
      );
    }
    return UiPill(
      key: const Key('import_cli_badge'),
      label: s.importCliBadge,
      dotColor: UiPalette.sky,
      backgroundColor: UiPalette.skySurface,
      borderColor: UiPalette.skyBorder,
      textColor: UiPalette.sky,
      uppercase: true,
    );
  }

  Widget _buildKeygenCard(AppStrings s) {
    final res = _keygenResult;
    return UiCard(
      padding: const EdgeInsets.all(16),
      children: [
        Text(
          s.importKeyCardTitle,
          style: const TextStyle(
            fontSize: 13,
            fontWeight: FontWeight.w600,
            color: UiPalette.text,
          ),
        ),
        const SizedBox(height: 3),
        Text(
          s.importKeyCardHint,
          style: const TextStyle(
            fontSize: 12,
            height: 1.35,
            color: UiPalette.muted,
          ),
        ),
        const SizedBox(height: 10),
        UiActionButton(
          key: const Key('import_keygen_button'),
          label: _keygenBusy ? s.importKeygenBusy : s.importKeygenAction,
          primary: false,
          enabled: !_keygenBusy && !_enrollBusy,
          verticalPadding: 10,
          fontSize: 13,
          onPressed: () => unawaited(_runKeygen()),
        ),
        if (res != null && res.ok) ...[
          const SizedBox(height: 10),
          DecoratedBox(
            decoration: BoxDecoration(
              color: UiPalette.surfaceInset,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: UiPalette.border),
            ),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    s.importPublicKeyLabel,
                    style: const TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w600,
                      color: UiPalette.muted,
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    res.boxPublicKey,
                    key: const Key('import_public_key_value'),
                    style: const TextStyle(
                      fontSize: 12,
                      fontFamily: 'monospace',
                      color: UiPalette.text,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
        if (res != null && !res.ok) ...[
          const SizedBox(height: 8),
          Text(
            res.errorMessage,
            key: const Key('import_keygen_error'),
            style: const TextStyle(
              fontSize: 12,
              height: 1.35,
              color: UiPalette.red,
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildEnrollCard(AppStrings s) {
    final isFile = _mode == InviteInputMode.file;
    final activeFocus = isFile ? _fileFocusNode : _inlineFocusNode;
    final isFocused = isFile ? _fileFocused : _inlineFocused;
    final controller = _activeController;

    return UiCard(
      padding: const EdgeInsets.all(16),
      children: [
        Text(
          s.importModeLabel,
          style: const TextStyle(
            fontSize: 13,
            fontWeight: FontWeight.w600,
            color: UiPalette.text,
          ),
        ),
        const SizedBox(height: 8),
        Row(
          children: [
            Expanded(
              child: _ModeButton(
                key: const Key('import_mode_file_button'),
                label: s.importModeFile,
                selected: isFile,
                enabled: !_enrollBusy && !_keygenBusy,
                onPressed: () {
                  if (!isFile) {
                    setState(() => _mode = InviteInputMode.file);
                  }
                },
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: _ModeButton(
                key: const Key('import_mode_inline_button'),
                label: s.importModeInline,
                selected: !isFile,
                enabled: !_enrollBusy && !_keygenBusy,
                onPressed: () {
                  if (isFile) {
                    setState(() => _mode = InviteInputMode.inline);
                  }
                },
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: Text(
                isFile ? s.importPathLabel : s.importInlineLabel,
                style: const TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                  color: UiPalette.secondaryText,
                ),
              ),
            ),
            if (!isFile)
              _InlineToggleTextButton(
                key: const Key('import_reveal_toggle'),
                label: _revealInline ? s.importRevealHide : s.importRevealShow,
                onPressed: () =>
                    setState(() => _revealInline = !_revealInline),
              ),
          ],
        ),
        const SizedBox(height: 6),
        GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: activeFocus.requestFocus,
          child: DecoratedBox(
            decoration: BoxDecoration(
              color: UiPalette.surfaceInset,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: isFocused ? UiPalette.sky : UiPalette.border,
                width: isFocused ? 1.5 : 1,
              ),
            ),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              child: Stack(
                alignment: Alignment.centerLeft,
                children: [
                  if (controller.text.isEmpty)
                    IgnorePointer(
                      child: Text(
                        isFile
                            ? s.importPathPlaceholder
                            : s.importInlinePlaceholder,
                        style: const TextStyle(
                          fontSize: 13,
                          fontFamily: 'monospace',
                          color: UiPalette.muted,
                        ),
                      ),
                    ),
                  EditableText(
                    key: Key(isFile ? 'import_file_input' : 'import_inline_input'),
                    controller: controller,
                    focusNode: activeFocus,
                    obscureText: !isFile && !_revealInline,
                    obscuringCharacter: '•',
                    autocorrect: false,
                    enableSuggestions: false,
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
                    onSubmitted: (_) => unawaited(_runEnroll()),
                  ),
                ],
              ),
            ),
          ),
        ),
        const SizedBox(height: 6),
        Text(
          isFile ? s.importPathHint : s.importInlineHint,
          style: const TextStyle(
            fontSize: 12,
            height: 1.35,
            color: UiPalette.muted,
          ),
        ),
        const SizedBox(height: 10),
        _ForceToggleRow(
          key: const Key('import_force_toggle'),
          label: s.importForceLabel,
          checked: _force,
          enabled: !_enrollBusy && !_keygenBusy,
          onChanged: (next) => setState(() => _force = next),
        ),
        const SizedBox(height: 14),
        UiActionButton(
          key: const Key('import_bundle_button'),
          label: _enrollBusy ? s.importActionBusy : s.importAction,
          primary: true,
          enabled: _canSubmit,
          onPressed: () => unawaited(_runEnroll()),
        ),
      ],
    );
  }

  Widget _buildSuccessCard(AppStrings s, EnrollSummary summary) {
    return DecoratedBox(
      key: const Key('import_result_card'),
      decoration: BoxDecoration(
        color: UiPalette.greenSurface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: UiPalette.greenBorder),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              s.importSuccessTitle,
              style: const TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.w700,
                color: UiPalette.green,
              ),
            ),
            const SizedBox(height: 8),
            _SummaryRow(
              label: s.importFieldStatus,
              value: summary.status,
              valueKey: const Key('import_result_status'),
            ),
            const UiDivider(),
            _SummaryRow(
              label: s.importFieldNetworkId,
              value: summary.networkId,
              monospace: true,
            ),
            const UiDivider(),
            _SummaryRow(
              label: s.importFieldDeviceId,
              value: summary.deviceId,
              monospace: true,
            ),
            const UiDivider(),
            _SummaryRow(
              label: s.bundleSeqLabel,
              value: '${summary.seq}',
              valueKey: const Key('import_result_seq'),
              monospace: true,
            ),
            if (summary.authority.isNotEmpty) ...[
              const UiDivider(),
              _SummaryRow(
                label: s.importFieldAuthority,
                value: summary.authority,
                monospace: true,
              ),
            ],
            if (summary.bundleHash.isNotEmpty) ...[
              const UiDivider(),
              _SummaryRow(
                label: s.importFieldBundleHash,
                value: summary.bundleHash,
                monospace: true,
              ),
            ],
            if (summary.chainHead.isNotEmpty) ...[
              const UiDivider(),
              _SummaryRow(
                label: s.importFieldChainHead,
                value: summary.chainHead,
                monospace: true,
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildErrorCard(AppStrings s, String message) {
    return DecoratedBox(
      key: const Key('import_error_card'),
      decoration: BoxDecoration(
        color: UiPalette.errorSurface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: UiPalette.errorBorder),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              s.importErrorTitle,
              style: const TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.w700,
                color: UiPalette.red,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              message,
              key: const Key('import_error_text'),
              style: const TextStyle(
                fontSize: 12,
                height: 1.35,
                color: UiPalette.secondaryText,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _SummaryRow extends StatelessWidget {
  const _SummaryRow({
    required this.label,
    required this.value,
    this.valueKey,
    this.monospace = false,
  });

  final String label;
  final String value;
  final Key? valueKey;
  final bool monospace;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 120,
            child: Text(
              label,
              style: const TextStyle(
                fontSize: 12,
                color: UiPalette.muted,
              ),
            ),
          ),
          Expanded(
            child: Text(
              value.isEmpty ? '—' : value,
              key: valueKey,
              style: TextStyle(
                fontSize: 12,
                fontFamily: monospace ? 'monospace' : null,
                color: UiPalette.text,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _ModeButton extends StatefulWidget {
  const _ModeButton({
    super.key,
    required this.label,
    required this.selected,
    required this.enabled,
    required this.onPressed,
  });

  final String label;
  final bool selected;
  final bool enabled;
  final VoidCallback onPressed;

  @override
  State<_ModeButton> createState() => _ModeButtonState();
}

class _ModeButtonState extends State<_ModeButton> {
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

class _ForceToggleRow extends StatelessWidget {
  const _ForceToggleRow({
    super.key,
    required this.label,
    required this.checked,
    required this.enabled,
    required this.onChanged,
  });

  final String label;
  final bool checked;
  final bool enabled;
  final ValueChanged<bool> onChanged;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      checked: checked,
      enabled: enabled,
      label: label,
      child: FocusableActionDetector(
        enabled: enabled,
        mouseCursor:
            enabled ? SystemMouseCursors.click : SystemMouseCursors.basic,
        shortcuts: const <ShortcutActivator, Intent>{
          SingleActivator(LogicalKeyboardKey.enter): ActivateIntent(),
          SingleActivator(LogicalKeyboardKey.space): ActivateIntent(),
        },
        actions: <Type, Action<Intent>>{
          ActivateIntent: CallbackAction<ActivateIntent>(
            onInvoke: (_) {
              if (enabled) {
                onChanged(!checked);
              }
              return null;
            },
          ),
        },
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: enabled ? () => onChanged(!checked) : null,
          child: Row(
            children: [
              DecoratedBox(
                decoration: BoxDecoration(
                  color:
                      checked ? UiPalette.skySurface : UiPalette.surfaceInset,
                  borderRadius: BorderRadius.circular(5),
                  border: Border.all(
                    color: checked ? UiPalette.sky : UiPalette.border,
                  ),
                ),
                child: SizedBox(
                  width: 18,
                  height: 18,
                  child: checked
                      ? const Center(
                          child: DecoratedBox(
                            decoration: BoxDecoration(
                              color: UiPalette.sky,
                              shape: BoxShape.circle,
                            ),
                            child: SizedBox(width: 8, height: 8),
                          ),
                        )
                      : null,
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  label,
                  style: TextStyle(
                    fontSize: 12,
                    color: enabled ? UiPalette.secondaryText : UiPalette.muted,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _InlineToggleTextButton extends StatelessWidget {
  const _InlineToggleTextButton({
    super.key,
    required this.label,
    required this.onPressed,
  });

  final String label;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      button: true,
      label: label,
      child: FocusableActionDetector(
        mouseCursor: SystemMouseCursors.click,
        shortcuts: const <ShortcutActivator, Intent>{
          SingleActivator(LogicalKeyboardKey.enter): ActivateIntent(),
          SingleActivator(LogicalKeyboardKey.space): ActivateIntent(),
        },
        actions: <Type, Action<Intent>>{
          ActivateIntent: CallbackAction<ActivateIntent>(
            onInvoke: (_) {
              onPressed();
              return null;
            },
          ),
        },
        child: GestureDetector(
          onTap: onPressed,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
            child: Text(
              label,
              style: const TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: UiPalette.sky,
              ),
            ),
          ),
        ),
      ),
    );
  }
}
