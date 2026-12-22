import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_settings.dart';
import 'package:meshvpn_ui/app_shell.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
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

void main(List<String> args) {
  var useFake = _defaultUseFake;
  var binaryPath = _defaultBinaryPath;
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
    }
  }
  runApp(MeshVpnApp(useFake: useFake, binaryPath: binaryPath));
}

/// Root widget for the MeshVPN desktop UI.
///
/// Uses the read-only [CliVpnClient] by default to poll `meshvpn status --json`.
/// Pass [useFake] (or `--fake` / `--dart-define=MESHVPN_USE_FAKE=true`) to run
/// with [FakeVpnClient] for demos. Settings are held in memory only.
class MeshVpnApp extends StatefulWidget {
  const MeshVpnApp({
    super.key,
    this.client,
    this.useFake = _defaultUseFake,
    this.binaryPath = _defaultBinaryPath,
    this.locale,
    this.now,
    this.initiallyExpandedDetails = false,
    this.initialPage = AppPage.status,
    this.cliClientFactory,
  });

  final VpnClient? client;
  final bool useFake;
  final String binaryPath;

  /// Optional locale override for tests; defaults to system locale.
  final Locale? locale;

  /// Optional clock override for deterministic stale-status tests.
  final DateTime Function()? now;

  /// Whether the all-fields JSON details section starts expanded.
  final bool initiallyExpandedDetails;

  /// Starting top-level navigation page.
  final AppPage initialPage;

  /// Optional factory for creating [CliVpnClient] instances when settings
  /// switch to the real CLI source or change binary path.
  final VpnClient Function(String binaryPath)? cliClientFactory;

  @override
  State<MeshVpnApp> createState() => _MeshVpnAppState();
}

class _MeshVpnAppState extends State<MeshVpnApp> {
  VpnClient? _ownedClient;
  late AppPage _activePage;
  late AppSettings _settings;

  @override
  void initState() {
    super.initState();
    _activePage = widget.initialPage;
    _settings = AppSettings(
      binaryPath: widget.binaryPath,
      dataSource: widget.useFake ? DataSource.fake : DataSource.cli,
    );
  }

  @override
  void didUpdateWidget(covariant MeshVpnApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.client != widget.client && widget.client != null) {
      _disposeOwnedClient();
    }
    if (oldWidget.useFake != widget.useFake ||
        oldWidget.binaryPath != widget.binaryPath) {
      final nextSource = widget.useFake ? DataSource.fake : DataSource.cli;
      _applySettings(
        _settings.copyWith(
          binaryPath: widget.binaryPath,
          dataSource: nextSource,
        ),
      );
    }
  }

  VpnClient get _client => widget.client ?? (_ownedClient ??= _createClient());

  VpnClient _createClient() {
    return switch (_settings.dataSource) {
      DataSource.fake => FakeVpnClient(),
      DataSource.cli => widget.cliClientFactory?.call(_settings.binaryPath) ??
          CliVpnClient(binaryPath: _settings.binaryPath),
    };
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
      AppPage.importBundle => const ImportBundleScreen(),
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
