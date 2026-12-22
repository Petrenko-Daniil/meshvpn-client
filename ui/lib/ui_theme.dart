import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

/// Shared dark color palette for all MeshVPN desktop UI screens.
abstract final class UiPalette {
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

/// Compact badge pill used for states, read-only indicators, and counts.
class UiPill extends StatelessWidget {
  const UiPill({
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

/// Bordered surface card used across Status, Import bundle, and Settings.
class UiCard extends StatelessWidget {
  const UiCard({
    super.key,
    required this.children,
    this.padding = const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
  });

  final List<Widget> children;
  final EdgeInsetsGeometry padding;

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: BoxDecoration(
        color: UiPalette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: UiPalette.border),
      ),
      child: Padding(
        padding: padding,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: children,
        ),
      ),
    );
  }
}

/// Thin horizontal divider separating rows inside a [UiCard].
class UiDivider extends StatelessWidget {
  const UiDivider({super.key});

  @override
  Widget build(BuildContext context) {
    return const DecoratedBox(
      decoration: BoxDecoration(color: UiPalette.divider),
      child: SizedBox(height: 1),
    );
  }
}

/// Keyboard- and mouse-accessible button implemented with pure Flutter widgets.
class UiActionButton extends StatefulWidget {
  const UiActionButton({
    super.key,
    required this.label,
    required this.primary,
    required this.enabled,
    required this.onPressed,
    this.verticalPadding = 13,
    this.fontSize = 14,
  });

  final String label;
  final bool primary;
  final bool enabled;
  final VoidCallback onPressed;
  final double verticalPadding;
  final double fontSize;

  @override
  State<UiActionButton> createState() => _UiActionButtonState();
}

class _UiActionButtonState extends State<UiActionButton> {
  bool _hovered = false;
  bool _focused = false;

  @override
  Widget build(BuildContext context) {
    final baseColor =
        widget.primary ? UiPalette.primaryButton : UiPalette.secondaryButton;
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
                color: _focused ? UiPalette.sky : const Color(0x00000000),
                width: 2,
              ),
            ),
            child: Padding(
              padding: EdgeInsets.symmetric(
                horizontal: 14,
                vertical: widget.verticalPadding,
              ),
              child: Center(
                child: Text(
                  widget.label,
                  style: TextStyle(
                    fontSize: widget.fontSize,
                    fontWeight: FontWeight.w600,
                    color: widget.enabled
                        ? UiPalette.text
                        : UiPalette.text.withValues(alpha: 0.58),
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
