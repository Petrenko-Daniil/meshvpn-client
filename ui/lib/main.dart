import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_settings.dart';
import 'package:meshvpn_ui/app_shell.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/diagnostics_screen.dart';
import 'package:meshvpn_ui/enroll_client.dart';
import 'package:meshvpn_ui/local_api_client.dart';
import 'package:meshvpn_ui/local_api_import.dart';
import 'package:meshvpn_ui/rules_client.dart';
import 'package:meshvpn_ui/rules_screen.dart';
import 'package:meshvpn_ui/explain_client.dart';
import 'package:meshvpn_ui/fake_vpn_client.dart';
import 'package:meshvpn_ui/import_bundle_screen.dart';
import 'package:meshvpn_ui/settings_screen.dart';
import 'package:meshvpn_ui/status_screen.dart';
import 'package:meshvpn_ui/ui_theme.dart';
import 'package:meshvpn_ui/vpn_client.dart';

const bool _defaultUseFake = bool.fromEnvironment('MESHVPN_USE_FAKE');
const String _defaultBinaryPath = String.fromEnvironment(
  'MESHVPN_BIN',
  defaultValue: CliVpnClient.defaultBinaryPath,
);
const String _defaultExplainLogPath = String.fromEnvironment(
  'MESHVPN_EXPLAIN_LOG',
);

void main(List<String> args) {
  var useFake = _defaultUseFake;
  var binaryPath = _defaultBinaryPath;
  var explainLogPath = _defaultExplainLogPath;
  for (var i = 0; i < args.length; i++) {
    final arg = args[i];
    if (arg == '--fake') {
      useFake = true;
    } else if (arg.startsWith('--meshvpn-bin=')) {
      final value = arg.substring('--meshvpn-bin='.length);
      if (value.isNotEmpty) {
        binaryPath = value;
      }
    } else if (arg == '--meshvpn-bin' && i + 1 < args.length) {
      final value = args[++i];
      if (value.isNotEmpty) {
        binaryPath = value;
      }
    } else if (arg.startsWith('--explain-log=')) {
      final value = arg.substring('--explain-log='.length);
      if (value.isNotEmpty) {
        explainLogPath = value;
      }
    } else if (arg == '--explain-log' && i + 1 < args.length) {
      final value = args[++i];
      if (value.isNotEmpty) {
        explainLogPath = value;
      }
    }
  }
  runApp(
    MeshVpnApp(
      useFake: useFake,
      binaryPath: binaryPath,
      explainLogPath: explainLogPath,
    ),
  );
}

/// Root widget for the MeshVPN desktop UI.
///
/// Uses [LocalApiVpnClient] by default to control and observe the permanent
/// agent service over the local IPC API (falling back to read-only
/// [CliVpnClient] only when the API is unavailable or unsupported). Pass
/// [useFake] (or `--fake` / `--dart-define=MESHVPN_USE_FAKE=true`) to run with
/// [FakeVpnClient] for demos. Settings are held in memory only.
class MeshVpnApp extends StatefulWidget {
  const MeshVpnApp({
    super.key,
    this.client,
    this.explainClient,
    this.enrollClient,
    this.localApiClient,
    this.bundleFileReader,
    this.useFake = _defaultUseFake,
    this.binaryPath = _defaultBinaryPath,
    this.explainLogPath = _defaultExplainLogPath,
    this.locale,
    this.now,
    this.initiallyExpandedDetails = false,
    this.initialPage = AppPage.status,
    this.localApiClientFactory,
    this.cliClientFactory,
    this.explainClientFactory,
    this.enrollClientFactory,
  });

  final VpnClient? client;
  final ExplainClient? explainClient;
  final EnrollClient? enrollClient;
  final LocalApiClient? localApiClient;
  final BundleFileReader? bundleFileReader;
  final bool useFake;
  final String binaryPath;
  final String explainLogPath;

  /// Optional locale override for tests; defaults to system locale.
  final Locale? locale;

  /// Optional clock override for deterministic stale-status tests.
  final DateTime Function()? now;

  /// Whether the all-fields JSON details section starts expanded.
  final bool initiallyExpandedDetails;

  /// Starting top-level navigation page.
  final AppPage initialPage;

  /// Optional factory for creating [LocalApiVpnClient] instances when
  /// settings use the real agent source or change binary path.
  final VpnClient Function(String binaryPath)? localApiClientFactory;

  /// Optional factory for creating [CliVpnClient] instances when settings
  /// switch to the real CLI source or change binary path.
  final VpnClient Function(String binaryPath)? cliClientFactory;

  /// Optional factory for creating [ExplainClient] instances when binary path
  /// changes.
  final ExplainClient Function(String binaryPath)? explainClientFactory;

  /// Optional factory for creating [EnrollClient] instances when binary path
  /// changes.
  final EnrollClient Function(String binaryPath)? enrollClientFactory;

  @override
  State<MeshVpnApp> createState() => _MeshVpnAppState();
}

class _MeshVpnAppState extends State<MeshVpnApp> {
  VpnClient? _ownedClient;
  ExplainClient? _ownedExplainClient;
  EnrollClient? _ownedEnrollClient;
  late AppPage _activePage;
  late AppSettings _settings;

  @override
  void initState() {
    super.initState();
    _activePage = widget.initialPage;
    _settings = AppSettings(
      binaryPath: widget.binaryPath,
      explainLogPath: widget.explainLogPath,
      dataSource: widget.useFake ? DataSource.fake : DataSource.cli,
    );
  }

  @override
  void didUpdateWidget(covariant MeshVpnApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.client != widget.client && widget.client != null) {
      _disposeOwnedClient();
    }
    if (oldWidget.explainClient != widget.explainClient &&
        widget.explainClient != null) {
      _ownedExplainClient = null;
    }
    if (oldWidget.enrollClient != widget.enrollClient &&
        widget.enrollClient != null) {
      _ownedEnrollClient = null;
    }
    if (oldWidget.useFake != widget.useFake ||
        oldWidget.binaryPath != widget.binaryPath ||
        oldWidget.explainLogPath != widget.explainLogPath) {
      final nextSource = widget.useFake ? DataSource.fake : DataSource.cli;
      _applySettings(
        _settings.copyWith(
          binaryPath: widget.binaryPath,
          explainLogPath: widget.explainLogPath,
          dataSource: nextSource,
        ),
      );
    }
  }

  VpnClient get _client => widget.client ?? (_ownedClient ??= _createClient());

  ExplainClient get _explainClient =>
      widget.explainClient ??
      (_ownedExplainClient ??= _createExplainClient());

  EnrollClient get _enrollClient =>
      widget.enrollClient ?? (_ownedEnrollClient ??= _createEnrollClient());

  LocalApiClient? get _localApiClient {
    if (widget.localApiClient != null) {
      return widget.localApiClient;
    }
    final activeClient = _client;
    if (activeClient is LocalApiVpnClient) {
      return activeClient.apiClient;
    }
    return null;
  }

  VpnClient _createClient() {
    return switch (_settings.dataSource) {
      DataSource.fake => FakeVpnClient(),
      DataSource.cli => widget.localApiClientFactory != null
          ? widget.localApiClientFactory!(_settings.binaryPath)
          : widget.cliClientFactory != null
              ? widget.cliClientFactory!(_settings.binaryPath)
              : LocalApiVpnClient(binaryPath: _settings.binaryPath),
    };
  }

  ExplainClient _createExplainClient() {
    return widget.explainClientFactory?.call(_settings.binaryPath) ??
        ExplainClient(binaryPath: _settings.binaryPath);
  }

  EnrollClient _createEnrollClient() {
    return widget.enrollClientFactory?.call(_settings.binaryPath) ??
        EnrollClient(binaryPath: _settings.binaryPath);
  }

  void _disposeOwnedClient() {
    _ownedClient?.dispose();
    _ownedClient = null;
  }

  void _applySettings(AppSettings next) {
    final sourceChanged = next.dataSource != _settings.dataSource;
    final binaryChanged = next.binaryPath != _settings.binaryPath;
    setState(() {
      _settings = next;
      if (widget.client == null &&
          (sourceChanged ||
              (binaryChanged && next.dataSource == DataSource.cli))) {
        _disposeOwnedClient();
        _ownedClient = _createClient();
      }
      if (widget.explainClient == null && binaryChanged) {
        _ownedExplainClient = _createExplainClient();
      }
      if (widget.enrollClient == null && binaryChanged) {
        _ownedEnrollClient = _createEnrollClient();
      }
    });
  }

  @override
  void dispose() {
    _disposeOwnedClient();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final effectiveLocale = _settings.languageOverride.locale ?? widget.locale;
    final pageContent = switch (_activePage) {
      AppPage.status => StatusScreen(
          client: _client,
          now: widget.now,
          initiallyExpandedDetails: widget.initiallyExpandedDetails,
        ),
      AppPage.diagnostics => DiagnosticsScreen(
          client: _client,
          explainClient: _explainClient,
          explainLogPath: _settings.explainLogPath,
          now: widget.now,
          onExplainLogPathChanged: (nextPath) {
            _applySettings(_settings.copyWith(explainLogPath: nextPath));
          },
        ),
      AppPage.importBundle => ImportBundleScreen(
          enrollClient: _enrollClient,
          localApiClient: _localApiClient,
          readBundleFile: widget.bundleFileReader,
          onImportSuccess: () {
            final activeClient = _client;
            if (activeClient is LocalApiVpnClient) {
              unawaited(activeClient.refresh());
            }
          },
        ),
      AppPage.rules => RulesScreen(
          client: RulesClient(binaryPath: _settings.binaryPath),
        ),
      AppPage.settings => SettingsScreen(
          settings: _settings,
          sourceSwitchEnabled: widget.client == null,
          onSettingsChanged: _applySettings,
        ),
    };

    return WidgetsApp(
      title: 'MeshVPN',
      color: UiPalette.background,
      debugShowCheckedModeBanner: false,
      locale: effectiveLocale,
      supportedLocales: AppStrings.supportedLocales,
      localeListResolutionCallback: AppStrings.resolveLocaleList,
      localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
        AppStrings.delegate,
        DefaultWidgetsLocalizations.delegate,
      ],
      pageRouteBuilder: <T>(RouteSettings settings, WidgetBuilder builder) {
        return PageRouteBuilder<T>(
          settings: settings,
          pageBuilder: (context, _, _) => builder(context),
        );
      },
      home: Directionality(
        textDirection: TextDirection.ltr,
        child: AppShell(
          activePage: _activePage,
          onPageSelected: (page) {
            if (page != _activePage) {
              setState(() => _activePage = page);
            }
          },
          child: pageContent,
        ),
      ),
    );
  }
}
