import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/rules_client.dart';
import 'package:meshvpn_ui/rules_screen.dart';
import 'package:meshvpn_ui/ui_theme.dart';

Map<String, Object?> _validJson({bool withMatch = false}) {
  return <String, Object?>{
    'valid': true,
    'file': '/path/to/rules.json',
    'version': 1,
    'rules': 2,
    'direct': 1,
    'tunnel': 1,
    'domains': 3,
    'cidrs': 2,
    if (withMatch) 'query': <String, Object?>{'domain': 'example.com'},
    if (withMatch) 'matched': true,
    if (withMatch)
      'match': <String, Object?>{
        'rule_index': 0,
        'rule_id': 'local-direct',
        'source': 'local',
        'action': 'direct',
        'match_kind': 'domain_suffix',
        'matched': 'example.com',
      },
  };
}

void main() {
  group('RulesClient', () {
    test(
      'runs rules check --json with the configured binary and parses output',
      () async {
        String? seenExe;
        List<String>? seenArgs;
        final client = RulesClient(
          binaryPath: '/opt/meshvpn',
          runProcess: (exe, args) async {
            seenExe = exe;
            seenArgs = args;
            return ProcessResult(1, 0, jsonEncode(_validJson()), '');
          },
        );

        final result = await client.check('/path/to/rules.json');

        expect(seenExe, '/opt/meshvpn');
        expect(seenArgs, <String>[
          'rules',
          'check',
          '/path/to/rules.json',
          '--json',
        ]);
        expect(result.kind, RulesCheckKind.ready);
        final report = result.report!;
        expect(report.version, 1);
        expect(report.rules, 2);
        expect(report.direct, 1);
        expect(report.tunnel, 1);
        expect(report.domains, 3);
        expect(report.cidrs, 2);
        expect(report.hasQuery, isFalse);
        expect(report.matched, isNull);
      },
    );

    test('passes a domain query as --domain and parses the match', () async {
      List<String>? seenArgs;
      final client = RulesClient(
        runProcess: (exe, args) async {
          seenArgs = args;
          return ProcessResult(
            1,
            0,
            jsonEncode(_validJson(withMatch: true)),
            '',
          );
        },
      );

      final result = await client.check('/r.json', query: ' example.com ');

      expect(seenArgs, <String>[
        'rules',
        'check',
        '/r.json',
        '--json',
        '--domain',
        'example.com',
      ]);
      final report = result.report!;
      expect(report.hasQuery, isTrue);
      expect(report.queryDomain, 'example.com');
      expect(report.matched, isTrue);
      expect(report.match!.ruleId, 'local-direct');
      expect(report.match!.action, 'direct');
      expect(report.match!.matchKind, 'domain_suffix');
    });

    test('passes an IP query as --ip', () async {
      List<String>? seenArgs;
      final client = RulesClient(
        runProcess: (exe, args) async {
          seenArgs = args;
          return ProcessResult(
            1,
            0,
            jsonEncode(<String, Object?>{
              'valid': true,
              'file': '/r.json',
              'version': 1,
              'rules': 0,
              'direct': 0,
              'tunnel': 0,
              'domains': 0,
              'cidrs': 0,
              'query': <String, Object?>{'ip': '192.0.2.10'},
              'matched': false,
            }),
            '',
          );
        },
      );

      final result = await client.check('/r.json', query: '192.0.2.10');

      expect(seenArgs, contains('--ip'));
      expect(seenArgs, isNot(contains('--domain')));
      expect(result.report!.matched, isFalse);
      expect(result.report!.match, isNull);
    });

    test(
      'reports CLI validation errors from stderr with non-zero exit',
      () async {
        final client = RulesClient(
          runProcess: (exe, args) async => ProcessResult(
            1,
            1,
            '',
            'rules: rule[0]: unknown action "block"\n',
          ),
        );

        final result = await client.check('/bad.json');

        expect(result.kind, RulesCheckKind.error);
        expect(result.errorMessage, contains('unknown action'));
        expect(result.report, isNull);
      },
    );

    test('blank path is idle and spawns no process', () async {
      var calls = 0;
      final client = RulesClient(
        runProcess: (exe, args) async {
          calls++;
          return ProcessResult(1, 0, '', '');
        },
      );

      final result = await client.check('   ');

      expect(result.kind, RulesCheckKind.idle);
      expect(calls, 0);
    });

    test('missing binary yields a readable error', () async {
      final client = RulesClient(
        binaryPath: '/nope/meshvpn',
        runProcess: (exe, args) async =>
            throw const ProcessException('meshvpn', <String>[], 'x', 2),
      );

      final result = await client.check('/r.json');

      expect(result.kind, RulesCheckKind.error);
      expect(result.errorMessage, contains('/nope/meshvpn'));
    });
  });

  group('RulesScreen', () {
    Widget app({required RulesClient client, required Locale locale}) {
      return WidgetsApp(
        color: UiPalette.background,
        locale: locale,
        supportedLocales: AppStrings.supportedLocales,
        localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
          AppStrings.delegate,
          DefaultWidgetsLocalizations.delegate,
        ],
        builder: (context, child) => Directionality(
          textDirection: TextDirection.ltr,
          child: SingleChildScrollView(child: RulesScreen(client: client)),
        ),
        pageRouteBuilder: <T>(settings, builder) =>
            PageRouteBuilder<T>(pageBuilder: (c, a, b) => builder(c)),
      );
    }

    testWidgets(
      'shows read-only title, disabled connect note, and no Connect',
      (tester) async {
        await tester.pumpWidget(
          app(
            client: RulesClient(
              runProcess: (e, a) async => ProcessResult(1, 0, '', ''),
            ),
            locale: const Locale('en'),
          ),
        );

        expect(find.byKey(const Key('rules_title')), findsOneWidget);
        expect(find.byKey(const Key('rules_readonly_badge')), findsOneWidget);
        expect(find.byKey(const Key('rules_connect_disabled')), findsOneWidget);
        expect(find.text('Connect'), findsNothing);
        expect(find.text('Подключить'), findsNothing);
        expect(find.byKey(const Key('rules_idle')), findsOneWidget);
      },
    );

    testWidgets('renders valid summary and a domain match', (tester) async {
      String? seenFile;
      final client = RulesClient(
        runProcess: (exe, args) async {
          seenFile = args[2];
          return ProcessResult(
            1,
            0,
            jsonEncode(_validJson(withMatch: true)),
            '',
          );
        },
      );
      await tester.pumpWidget(app(client: client, locale: const Locale('en')));

      await tester.enterText(
        find.byKey(const Key('rules_path_input')),
        '/path/to/rules.json',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('rules_check_button')));
      await tester.pumpAndSettle();

      expect(seenFile, '/path/to/rules.json');
      expect(find.byKey(const Key('rules_result')), findsOneWidget);
      expect(find.text('Rules file is valid'), findsOneWidget);
      expect(find.byKey(const Key('rules_error')), findsNothing);
    });

    testWidgets('shows CLI errors in Russian', (tester) async {
      final client = RulesClient(
        runProcess: (exe, args) async =>
            ProcessResult(1, 1, '', 'rules: bad CIDR\n'),
      );
      await tester.pumpWidget(app(client: client, locale: const Locale('ru')));

      await tester.enterText(
        find.byKey(const Key('rules_path_input')),
        '/bad.json',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('rules_check_button')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('rules_error')), findsOneWidget);
      expect(find.text('Проверка не пройдена'), findsOneWidget);
      expect(find.textContaining('bad CIDR'), findsOneWidget);
      expect(find.byKey(const Key('rules_result')), findsNothing);
    });

    testWidgets('no match shows default routing text', (tester) async {
      final client = RulesClient(
        runProcess: (exe, args) async => ProcessResult(
          1,
          0,
          jsonEncode(<String, Object?>{
            ..._validJson(),
            'query': <String, Object?>{'domain': 'other.test'},
            'matched': false,
          }),
          '',
        ),
      );
      await tester.pumpWidget(app(client: client, locale: const Locale('en')));

      await tester.enterText(
        find.byKey(const Key('rules_path_input')),
        '/r.json',
      );
      await tester.enterText(
        find.byKey(const Key('rules_query_input')),
        'other.test',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('rules_check_button')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('rules_query_result')), findsOneWidget);
      expect(find.byKey(const Key('rules_no_match')), findsOneWidget);
    });

    testWidgets('blank path keeps Check disabled and runs nothing', (
      tester,
    ) async {
      var calls = 0;
      final client = RulesClient(
        runProcess: (exe, args) async {
          calls++;
          return ProcessResult(1, 0, '', '');
        },
      );
      await tester.pumpWidget(app(client: client, locale: const Locale('en')));

      await tester.tap(find.byKey(const Key('rules_check_button')));
      await tester.pumpAndSettle();

      expect(calls, 0);
      expect(find.byKey(const Key('rules_idle')), findsOneWidget);
    });
  });
}
