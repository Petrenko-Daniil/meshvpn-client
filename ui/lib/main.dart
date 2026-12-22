import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/fake_vpn_client.dart';
import 'package:meshvpn_ui/status_screen.dart';
import 'package:meshvpn_ui/vpn_client.dart';

void main() {
  runApp(const MeshVpnApp());
}

/// Root widget for the MeshVPN desktop UI.
///
/// Uses [FakeVpnClient] by default until IPC wiring to the local `meshvpn`
/// service/CLI is implemented.
class MeshVpnApp extends StatefulWidget {
  const MeshVpnApp({super.key, this.client});

  final VpnClient? client;

  @override
  State<MeshVpnApp> createState() => _MeshVpnAppState();
}

class _MeshVpnAppState extends State<MeshVpnApp> {
  FakeVpnClient? _ownedClient;

  VpnClient get _client => widget.client ?? (_ownedClient ??= FakeVpnClient());

  @override
  void dispose() {
    _ownedClient?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return WidgetsApp(
      title: 'MeshVPN',
      color: const Color(0xFF0F172A),
      debugShowCheckedModeBanner: false,
      pageRouteBuilder: <T>(RouteSettings settings, WidgetBuilder builder) {
        return PageRouteBuilder<T>(
          settings: settings,
          pageBuilder: (context, _, _) => builder(context),
        );
      },
      home: Directionality(
        textDirection: TextDirection.ltr,
        child: StatusScreen(client: _client),
      ),
    );
  }
}
