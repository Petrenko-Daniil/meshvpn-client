import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';
import 'package:meshvpn_ui/fake_vpn_client.dart';
import 'package:meshvpn_ui/status_screen.dart';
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
/// with [FakeVpnClient] for demos.
class MeshVpnApp extends StatefulWidget {
  const MeshVpnApp({
    super.key,
    this.client,
    this.useFake = _defaultUseFake,
    this.binaryPath = _defaultBinaryPath,
    this.locale,
    this.now,
    this.initiallyExpandedDetails = false,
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

  @override
  State<MeshVpnApp> createState() => _MeshVpnAppState();
}

class _MeshVpnAppState extends State<MeshVpnApp> {
  VpnClient? _ownedClient;

  VpnClient get _client =>
      widget.client ??
      (_ownedClient ??= widget.useFake
          ? FakeVpnClient()
          : CliVpnClient(binaryPath: widget.binaryPath));

  @override
  void dispose() {
    _ownedClient?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return WidgetsApp(
      title: 'MeshVPN',
      color: const Color(0xFF0B1120),
      debugShowCheckedModeBanner: false,
      locale: widget.locale,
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
        child: StatusScreen(
          client: _client,
          now: widget.now,
          initiallyExpandedDetails: widget.initiallyExpandedDetails,
        ),
      ),
    );
  }
}
