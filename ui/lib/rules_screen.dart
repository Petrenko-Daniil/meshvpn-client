import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/rules_client.dart';
import 'package:meshvpn_ui/ui_theme.dart';

/// Read-only screen that checks a local rules file through
/// `meshvpn rules check FILE --json`. Connect is intentionally absent.
class RulesScreen extends StatefulWidget {
  const RulesScreen({super.key, required this.client, this.initialPath = ''});

  final RulesClient client;
  final String initialPath;

  @override
  State<RulesScreen> createState() => _RulesScreenState();
}

class _RulesScreenState extends State<RulesScreen> {
  late final TextEditingController _pathController = TextEditingController(
    text: widget.initialPath,
  );
  final TextEditingController _queryController = TextEditingController();
  final FocusNode _pathFocus = FocusNode();
  final FocusNode _queryFocus = FocusNode();

  RulesCheckResult _result = const RulesCheckResult();
  bool _busy = false;
  int _requestSeq = 0;

  @override
  void dispose() {
    _pathController.dispose();
    _queryController.dispose();
    _pathFocus.dispose();
    _queryFocus.dispose();
    super.dispose();
  }

  Future<void> _check() async {
    if (_busy) {
      return;
    }
    final seq = ++_requestSeq;
    setState(() => _busy = true);
    final result = await widget.client.check(
      _pathController.text,
      query: _queryController.text,
    );
    if (!mounted || seq != _requestSeq) {
      return;
    }
    setState(() {
      _busy = false;
      _result = result;
    });
  }

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                s.rulesTitle,
                key: const Key('rules_title'),
                style: const TextStyle(
                  fontSize: 20,
                  fontWeight: FontWeight.w600,
                  color: UiPalette.text,
                ),
              ),
            ),
            Text(
              s.readOnlyBadge,
              key: const Key('rules_readonly_badge'),
              style: const TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w600,
                color: UiPalette.sky,
              ),
            ),
          ],
        ),
        const SizedBox(height: 4),
        Text(
          s.rulesSubtitle,
          style: const TextStyle(fontSize: 13, color: UiPalette.secondaryText),
        ),
        const SizedBox(height: 16),
        _Label(text: s.rulesPathLabel),
        const SizedBox(height: 6),
        _Field(
          fieldKey: const Key('rules_path_input'),
          controller: _pathController,
          focusNode: _pathFocus,
          hint: s.rulesPathHint,
          onChanged: () => setState(() {}),
        ),
        const SizedBox(height: 12),
        _Label(text: s.rulesQueryLabel),
        const SizedBox(height: 6),
        _Field(
          fieldKey: const Key('rules_query_input'),
          controller: _queryController,
          focusNode: _queryFocus,
          hint: s.rulesQueryHint,
          onChanged: () => setState(() {}),
        ),
        const SizedBox(height: 12),
        _ActionButton(
          buttonKey: const Key('rules_check_button'),
          label: _busy ? s.rulesChecking : s.rulesCheckAction,
          enabled: !_busy && _pathController.text.trim().isNotEmpty,
          onPressed: _check,
        ),
        const SizedBox(height: 12),
        DecoratedBox(
          decoration: BoxDecoration(
            color: UiPalette.amberSurface,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: UiPalette.amberBorder),
          ),
          child: Padding(
            padding: const EdgeInsets.all(10),
            child: Text(
              s.rulesConnectDisabled,
              key: const Key('rules_connect_disabled'),
              style: const TextStyle(fontSize: 12, color: UiPalette.amber),
            ),
          ),
        ),
        const SizedBox(height: 16),
        _ResultView(result: _result, strings: s),
      ],
    );
  }
}

class _ResultView extends StatelessWidget {
  const _ResultView({required this.result, required this.strings});

  final RulesCheckResult result;
  final AppStrings strings;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    switch (result.kind) {
      case RulesCheckKind.idle:
        return Text(
          s.rulesEmptyHint,
          key: const Key('rules_idle'),
          style: const TextStyle(fontSize: 13, color: UiPalette.muted),
        );
      case RulesCheckKind.error:
        return DecoratedBox(
          key: const Key('rules_error'),
          decoration: BoxDecoration(
            color: UiPalette.orangeSurface,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: UiPalette.orangeBorder),
          ),
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  s.rulesErrorTitle,
                  style: const TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                    color: UiPalette.orange,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  s.rulesErrorHint,
                  style: const TextStyle(
                    fontSize: 12,
                    color: UiPalette.secondaryText,
                  ),
                ),
                const SizedBox(height: 8),
                Text(
                  result.errorMessage,
                  key: const Key('rules_error_message'),
                  style: const TextStyle(
                    fontSize: 12,
                    fontFamily: 'monospace',
                    color: UiPalette.text,
                  ),
                ),
              ],
            ),
          ),
        );
      case RulesCheckKind.ready:
        final report = result.report;
        if (report == null) {
          return const SizedBox.shrink();
        }
        return Column(
          key: const Key('rules_result'),
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            DecoratedBox(
              decoration: BoxDecoration(
                color: UiPalette.greenSurface,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: UiPalette.greenBorder),
              ),
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      s.rulesValidTitle,
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w600,
                        color: UiPalette.green,
                      ),
                    ),
                    const SizedBox(height: 8),
                    _Row(
                      label: s.rulesVersionLabel,
                      value: '${report.version}',
                    ),
                    _Row(label: s.rulesCountLabel, value: '${report.rules}'),
                    _Row(label: s.rulesDirectLabel, value: '${report.direct}'),
                    _Row(label: s.rulesTunnelLabel, value: '${report.tunnel}'),
                    _Row(
                      label: s.rulesDomainsLabel,
                      value: '${report.domains}',
                    ),
                    _Row(label: s.rulesCidrsLabel, value: '${report.cidrs}'),
                  ],
                ),
              ),
            ),
            if (report.hasQuery) ...[
              const SizedBox(height: 12),
              _QueryResult(report: report, strings: s),
            ],
          ],
        );
    }
  }
}

class _QueryResult extends StatelessWidget {
  const _QueryResult({required this.report, required this.strings});

  final RulesCheckReport report;
  final AppStrings strings;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    final match = report.match;
    final tested = report.queryDomain.isNotEmpty
        ? report.queryDomain
        : report.queryIp;
    return DecoratedBox(
      key: const Key('rules_query_result'),
      decoration: BoxDecoration(
        color: UiPalette.surface,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: UiPalette.border),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              s.rulesTestTitle,
              style: const TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.w600,
                color: UiPalette.text,
              ),
            ),
            const SizedBox(height: 8),
            _Row(label: s.rulesQueryLabelRow, value: tested),
            if (match == null)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text(
                  s.rulesNoMatch,
                  key: const Key('rules_no_match'),
                  style: const TextStyle(
                    fontSize: 12,
                    color: UiPalette.secondaryText,
                  ),
                ),
              )
            else ...[
              _Row(label: s.rulesRuleLabel, value: '#${match.ruleIndex}'),
              if (match.ruleId.isNotEmpty)
                _Row(label: s.rulesRuleIdLabel, value: match.ruleId),
              _Row(
                label: s.rulesActionLabel,
                value: s.rulesActionName(match.action),
              ),
              _Row(label: s.rulesMatchKindLabel, value: match.matchKind),
              _Row(label: s.rulesSourceLabel, value: match.source),
            ],
          ],
        ),
      ),
    );
  }
}

class _Row extends StatelessWidget {
  const _Row({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 150,
            child: Text(
              label,
              style: const TextStyle(fontSize: 12, color: UiPalette.muted),
            ),
          ),
          Expanded(
            child: Text(
              value,
              style: const TextStyle(
                fontSize: 12,
                fontFamily: 'monospace',
                color: UiPalette.text,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _Label extends StatelessWidget {
  const _Label({required this.text});

  final String text;

  @override
  Widget build(BuildContext context) {
    return Text(
      text,
      style: const TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w600,
        color: UiPalette.secondaryText,
      ),
    );
  }
}

class _Field extends StatefulWidget {
  const _Field({
    required this.fieldKey,
    required this.controller,
    required this.focusNode,
    required this.hint,
    required this.onChanged,
  });

  final Key fieldKey;
  final TextEditingController controller;
  final FocusNode focusNode;
  final String hint;
  final VoidCallback onChanged;

  @override
  State<_Field> createState() => _FieldState();
}

class _FieldState extends State<_Field> {
  bool _focused = false;

  @override
  void initState() {
    super.initState();
    widget.focusNode.addListener(_onFocus);
  }

  @override
  void dispose() {
    widget.focusNode.removeListener(_onFocus);
    super.dispose();
  }

  void _onFocus() => setState(() => _focused = widget.focusNode.hasFocus);

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      behavior: HitTestBehavior.opaque,
      onTap: widget.focusNode.requestFocus,
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: UiPalette.surfaceInset,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(
            color: _focused ? UiPalette.sky : UiPalette.border,
            width: _focused ? 1.5 : 1,
          ),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
          child: EditableText(
            key: widget.fieldKey,
            controller: widget.controller,
            focusNode: widget.focusNode,
            style: const TextStyle(
              fontSize: 13,
              fontFamily: 'monospace',
              color: UiPalette.text,
            ),
            cursorColor: UiPalette.sky,
            backgroundCursorColor: UiPalette.muted,
            selectionColor: UiPalette.sky.withValues(alpha: 0.3),
            maxLines: 1,
            onChanged: (_) => widget.onChanged(),
          ),
        ),
      ),
    );
  }
}

class _ActionButton extends StatelessWidget {
  const _ActionButton({
    required this.buttonKey,
    required this.label,
    required this.enabled,
    required this.onPressed,
  });

  final Key buttonKey;
  final String label;
  final bool enabled;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      key: buttonKey,
      behavior: HitTestBehavior.opaque,
      onTap: enabled ? onPressed : null,
      child: MouseRegion(
        cursor: enabled ? SystemMouseCursors.click : MouseCursor.defer,
        child: DecoratedBox(
          decoration: BoxDecoration(
            color: enabled ? UiPalette.skySurface : UiPalette.surfaceInset,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(
              color: enabled ? UiPalette.skyBorder : UiPalette.divider,
            ),
          ),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            child: Text(
              label,
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: enabled ? UiPalette.sky : UiPalette.muted,
              ),
            ),
          ),
        ),
      ),
    );
  }
}
