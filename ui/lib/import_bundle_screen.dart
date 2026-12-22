import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/status_glyph.dart';
import 'package:meshvpn_ui/ui_theme.dart';

/// Clearly labelled UI-only placeholder screen for bundle import.
///
/// No filesystem, CLI, or network operations are performed here; the import
/// action stays disabled with an explanation until CLI integration is wired.
class ImportBundleScreen extends StatelessWidget {
  const ImportBundleScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);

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
            UiPill(
              key: const Key('import_ui_only_badge'),
              label: s.importNotWiredBadge,
              dotColor: UiPalette.amber,
              backgroundColor: UiPalette.amberSurface,
              borderColor: UiPalette.amberBorder,
              textColor: UiPalette.amber,
              uppercase: true,
            ),
          ],
        ),
        const SizedBox(height: 16),
        DecoratedBox(
          decoration: BoxDecoration(
            color: UiPalette.amberSurface,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: UiPalette.amberBorder),
          ),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                DecoratedBox(
                  decoration: BoxDecoration(
                    color: UiPalette.amber.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(
                      color: UiPalette.amber.withValues(alpha: 0.35),
                    ),
                  ),
                  child: const Padding(
                    padding: EdgeInsets.all(10),
                    child: NavGlyph(
                      kind: NavGlyphKind.importBundle,
                      color: UiPalette.amber,
                      size: 24,
                    ),
                  ),
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        s.importCardTitle,
                        key: const Key('import_card_title'),
                        style: const TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w700,
                          color: UiPalette.text,
                          letterSpacing: -0.2,
                        ),
                      ),
                      const SizedBox(height: 5),
                      Text(
                        s.importCardBody,
                        style: const TextStyle(
                          fontSize: 13,
                          height: 1.4,
                          color: UiPalette.secondaryText,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        UiCard(
          padding: const EdgeInsets.all(16),
          children: [
            Text(
              s.importPathLabel,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: UiPalette.secondaryText,
              ),
            ),
            const SizedBox(height: 8),
            DecoratedBox(
              key: const Key('import_path_placeholder'),
              decoration: BoxDecoration(
                color: UiPalette.surfaceInset,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: UiPalette.border),
              ),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 11,
                ),
                child: Text(
                  s.importPathPlaceholder,
                  style: const TextStyle(
                    fontSize: 13,
                    fontFamily: 'monospace',
                    color: UiPalette.muted,
                  ),
                ),
              ),
            ),
            const SizedBox(height: 14),
            UiActionButton(
              key: const Key('import_bundle_button'),
              label: s.importAction,
              primary: true,
              enabled: false,
              onPressed: () {},
            ),
            const SizedBox(height: 8),
            Text(
              s.importDisabledReason,
              key: const Key('import_disabled_reason'),
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontSize: 12,
                height: 1.35,
                color: UiPalette.muted,
              ),
            ),
          ],
        ),
      ],
    );
  }
}
