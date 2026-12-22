import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';

/// Top-level pages exposed by the desktop UI navigation bar.
enum AppPage {
  status,
  importBundle,
  settings,
}

/// Runtime data source backing the Status screen.
enum DataSource {
  cli,
  fake,
}

/// In-memory UI language override.
enum LanguageOverride {
  system,
  en,
  ru;

  /// Explicit [Locale] when overriding the system locale, or `null` to follow
  /// the system default.
  Locale? get locale => switch (this) {
        LanguageOverride.system => null,
        LanguageOverride.en => const Locale('en'),
        LanguageOverride.ru => const Locale('ru'),
      };
}

/// Immutable in-memory UI settings. Values are not persisted across restarts.
class AppSettings {
  const AppSettings({
    this.binaryPath = CliVpnClient.defaultBinaryPath,
    this.languageOverride = LanguageOverride.system,
    this.dataSource = DataSource.cli,
  });

  final String binaryPath;
  final LanguageOverride languageOverride;
  final DataSource dataSource;

  AppSettings copyWith({
    String? binaryPath,
    LanguageOverride? languageOverride,
    DataSource? dataSource,
  }) {
    return AppSettings(
      binaryPath: binaryPath ?? this.binaryPath,
      languageOverride: languageOverride ?? this.languageOverride,
      dataSource: dataSource ?? this.dataSource,
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    return other is AppSettings &&
        other.binaryPath == binaryPath &&
        other.languageOverride == languageOverride &&
        other.dataSource == dataSource;
  }

  @override
  int get hashCode => Object.hash(binaryPath, languageOverride, dataSource);

  @override
  String toString() =>
      'AppSettings(binaryPath: $binaryPath, languageOverride: $languageOverride, '
      'dataSource: $dataSource)';
}
