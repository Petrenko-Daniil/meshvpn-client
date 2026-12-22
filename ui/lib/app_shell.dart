import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_settings.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/status_glyph.dart';
import 'package:meshvpn_ui/ui_theme.dart';

/// Persistent top navigation shell shared by Status, Diagnostics, Import
/// bundle, and Settings screens.
class AppShell extends StatelessWidget {
  const AppShell({
    super.key,
    required this.activePage,
    required this.onPageSelected,
    required this.child,
  });

  final AppPage activePage;
  final ValueChanged<AppPage> onPageSelected;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);

    return ColoredBox(
      color: UiPalette.background,
      child: Column(
        children: [
          DecoratedBox(
            decoration: const BoxDecoration(
              color: UiPalette.surfaceInset,
              border: Border(
                bottom: BorderSide(color: UiPalette.divider),
              ),
            ),
            child: SafeArea(
              bottom: false,
              child: Center(
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 600),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 6,
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          child: _NavTab(
                            key: const Key('nav_status_tab'),
                            label: s.navStatus,
                            glyphKind: NavGlyphKind.status,
                            selected: activePage == AppPage.status,
                            onPressed: () => onPageSelected(AppPage.status),
                          ),
                        ),
                        const SizedBox(width: 6),
                        Expanded(
                          child: _NavTab(
                            key: const Key('nav_diagnostics_tab'),
                            label: s.navDiagnostics,
                            glyphKind: NavGlyphKind.diagnostics,
                            selected: activePage == AppPage.diagnostics,
                            onPressed: () =>
                                onPageSelected(AppPage.diagnostics),
                          ),
                        ),
                        const SizedBox(width: 6),
                        Expanded(
                          child: _NavTab(
                            key: const Key('nav_import_tab'),
                            label: s.navImportBundle,
                            glyphKind: NavGlyphKind.importBundle,
                            selected: activePage == AppPage.importBundle,
                            onPressed: () =>
                                onPageSelected(AppPage.importBundle),
                          ),
                        ),
                        const SizedBox(width: 6),
                        Expanded(
                          child: _NavTab(
                            key: const Key('nav_rules_tab'),
                            label: s.navRules,
                            glyphKind: NavGlyphKind.diagnostics,
                            selected: activePage == AppPage.rules,
                            onPressed: () => onPageSelected(AppPage.rules),
                          ),
                        ),
                        const SizedBox(width: 6),
                        Expanded(
                          child: _NavTab(
                            key: const Key('nav_settings_tab'),
                            label: s.navSettings,
                            glyphKind: NavGlyphKind.settings,
                            selected: activePage == AppPage.settings,
                            onPressed: () => onPageSelected(AppPage.settings),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
          ),
          Expanded(
            child: SingleChildScrollView(
              padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 14),
              child: Align(
                alignment: Alignment.topCenter,
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 520),
                  child: child,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _NavTab extends StatefulWidget {
  const _NavTab({
    super.key,
    required this.label,
    required this.glyphKind,
    required this.selected,
    required this.onPressed,
  });

  final String label;
  final NavGlyphKind glyphKind;
  final bool selected;
  final VoidCallback onPressed;

  @override
  State<_NavTab> createState() => _NavTabState();
}

class _NavTabState extends State<_NavTab> {
  bool _hovered = false;
  bool _focused = false;

  @override
  Widget build(BuildContext context) {
    final background = widget.selected
        ? UiPalette.surface
        : _hovered
            ? UiPalette.surface.withValues(alpha: 0.5)
            : const Color(0x00000000);
    final borderColor = _focused
        ? UiPalette.sky
        : widget.selected
            ? UiPalette.border
            : const Color(0x00000000);
    final foreground = widget.selected
        ? UiPalette.text
        : _hovered
            ? UiPalette.secondaryText
            : UiPalette.muted;

    return Semantics(
      button: true,
      selected: widget.selected,
      label: widget.label,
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
              widget.onPressed();
              return null;
            },
          ),
        },
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: widget.onPressed,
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
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  NavGlyph(
                    kind: widget.glyphKind,
                    color: widget.selected ? UiPalette.sky : foreground,
                    size: 14,
                  ),
                  const SizedBox(width: 6),
                  Flexible(
                    child: Text(
                      widget.label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: widget.selected
                            ? FontWeight.w600
                            : FontWeight.w500,
                        color: foreground,
                      ),
                    ),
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
