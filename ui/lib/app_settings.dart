import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/cli_vpn_client.dart';

/// Top-level pages exposed by the desktop UI navigation bar.
enum AppPage {
  status,
  diagnostics,
  importBundle,
  rules,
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
    this.explainLogPath = '',
    this.languageOverride = LanguageOverride.system,
    this.dataSource = DataSource.cli,
  });

  final String binaryPath;
  final String explainLogPath;
  final LanguageOverride languageOverride;
  final DataSource dataSource;

  AppSettings copyWith({
    String? binaryPath,
    String? explainLogPath,
    LanguageOverride? languageOverride,
    DataSource? dataSource,
  }) {
    return AppSettings(
      binaryPath: binaryPath ?? this.binaryPath,
      explainLogPath: explainLogPath ?? this.explainLogPath,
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
        other.explainLogPath == explainLogPath &&
        other.languageOverride == languageOverride &&
        other.dataSource == dataSource;
  }

  @override
  int get hashCode =>
      Object.hash(binaryPath, explainLogPath, languageOverride, dataSource);

  @override
  String toString() =>
      'AppSettings(binaryPath: $binaryPath, explainLogPath: $explainLogPath, '
      'languageOverride: $languageOverride, dataSource: $dataSource)';
}
