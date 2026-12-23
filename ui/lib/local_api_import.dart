import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:meshvpn_ui/app_strings.dart';
import 'package:meshvpn_ui/local_api_transport.dart';

/// Opens a native OS file-open dialog and returns the selected local file path,
/// or `null` when the user cancels or no native dialog is available.
typedef BundleFilePicker = Future<String?> Function();

/// Method channel implemented by the Linux and Windows native runners for
/// selecting a local bundle file path (never executing or sending the path over
/// IPC).
const MethodChannel fileDialogChannel = MethodChannel('meshvpn/file_dialog');

/// Default [BundleFilePicker] backed by `MethodChannel('meshvpn/file_dialog')`.
///
/// Returns `null` on cancel, missing platform handler, or platform failure so
/// the user can fall back to pasting a path or `file://` URI.
Future<String?> pickLocalBundleFile({
  MethodChannel channel = fileDialogChannel,
}) async {
  try {
    return await channel.invokeMethod<String>('openFile');
  } on MissingPluginException {
    return null;
  } on PlatformException {
    return null;
  }
}

/// Reads local bundle file bytes on the unprivileged UI side so only file
/// contents (never paths) are sent to the privileged agent over IPC.
typedef BundleFileReader = Future<Uint8List> Function(String path);

/// Input source selected inside the local IPC `import` card.
enum IpcImportSourceKind {
  invite,
  bundleFile,
  bundleBase64,
}

/// Normalizes a user-pasted or dropped local file path or `file://` URI.
///
/// Rejects empty strings and non-local `file://` hosts. The returned path is
/// strictly for reading in the unprivileged UI process and must never be sent
/// over IPC or logged.
String normalizeLocalFilePath(String rawInput) {
  var value = rawInput.trim();
  if (value.isEmpty) {
    throw const LocalApiException(
      code: LocalApiErrorCode.invalidInput,
      message: 'localapi: bundle file path is empty',
    );
  }
  if (value.length >= 2) {
    final first = value.codeUnitAt(0);
    final last = value.codeUnitAt(value.length - 1);
    if ((first == 0x22 && last == 0x22) || (first == 0x27 && last == 0x27)) {
      value = value.substring(1, value.length - 1).trim();
    }
  }
  if (value.isEmpty) {
    throw const LocalApiException(
      code: LocalApiErrorCode.invalidInput,
      message: 'localapi: bundle file path is empty',
    );
  }
  if (value.toLowerCase().startsWith('file://')) {
    final uri = Uri.tryParse(value);
    if (uri == null || uri.scheme.toLowerCase() != 'file') {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: invalid file URI',
      );
    }
    if (uri.host.isNotEmpty && uri.host.toLowerCase() != 'localhost') {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: remote file URIs are not supported',
      );
    }
    try {
      return uri.toFilePath(windows: Platform.isWindows);
    } on Object {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'localapi: invalid file URI',
      );
    }
  }
  return value;
}

/// Reads a local bundle file into memory while enforcing [maxBytes] (defaults
/// to `8 MiB`, matching `spec/localapi` `MaxBundleDecodedBytes`).
///
/// Error messages never echo the filesystem path or file contents.
Future<Uint8List> readLocalBundleFile(
  String rawPath, {
  int maxBytes = localApiMaxBundleDecodedBytes,
}) async {
  final path = normalizeLocalFilePath(rawPath);
  final file = File(path);
  try {
    final entityType =
        await FileSystemEntity.type(path, followLinks: true);
    if (entityType == FileSystemEntityType.notFound) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'bundle file not found',
      );
    }
    if (entityType != FileSystemEntityType.file) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'bundle path is not a regular file',
      );
    }

    final stat = await file.stat();
    if (stat.size == 0) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'bundle file is empty',
      );
    }
    if (stat.size > maxBytes) {
      throw LocalApiException(
        code: LocalApiErrorCode.payloadTooLarge,
        message: 'bundle file exceeds maximum decoded size ($maxBytes bytes)',
        details: <String, Object?>{'max_bytes': maxBytes},
      );
    }

    final builder = BytesBuilder(copy: false);
    var total = 0;
    await for (final chunk in file.openRead()) {
      total += chunk.length;
      if (total > maxBytes) {
        throw LocalApiException(
          code: LocalApiErrorCode.payloadTooLarge,
          message: 'bundle file exceeds maximum decoded size ($maxBytes bytes)',
          details: <String, Object?>{'max_bytes': maxBytes},
        );
      }
      builder.add(chunk);
    }
    if (total == 0) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'bundle file is empty',
      );
    }
    return builder.takeBytes();
  } on LocalApiException {
    rethrow;
  } on FileSystemException catch (err) {
    final code = err.osError?.errorCode;
    if (code == 1 || code == 13) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'permission denied reading bundle file',
      );
    }
    if (code == 2 || code == 20) {
      throw const LocalApiException(
        code: LocalApiErrorCode.invalidInput,
        message: 'bundle file not found',
      );
    }
    throw const LocalApiException(
      code: LocalApiErrorCode.invalidInput,
      message: 'could not read bundle file',
    );
  } on Object {
    throw const LocalApiException(
      code: LocalApiErrorCode.invalidInput,
      message: 'could not read bundle file',
    );
  }
}

/// Structured, localized presentation of a local IPC `import` refusal.
class IpcImportErrorInfo {
  const IpcImportErrorInfo({
    required this.code,
    required this.title,
    required this.explanation,
    required this.detail,
    required this.retryable,
  });

  final String code;
  final String title;
  final String explanation;
  final String detail;
  final bool retryable;
}

/// Maps every ADR-0039 §8 / client transport error code to a clear, distinct
/// localized title and next step.
IpcImportErrorInfo classifyIpcImportError(
  AppStrings s,
  LocalApiException err,
) {
  final maxBytes = _readIntDetail(err.details, 'max_bytes');
  final retryable = err.retryable ||
      err.code == LocalApiErrorCode.busy ||
      err.code == LocalApiErrorCode.timeout ||
      err.code == LocalApiErrorCode.rateLimited;
  final (title, explanation) = switch (err.code) {
    LocalApiErrorCode.alreadyEnrolled => (
        s.ipcImportErrAlreadyEnrolledTitle,
        s.ipcImportErrAlreadyEnrolledBody,
      ),
    LocalApiErrorCode.notEnrolled => (
        s.ipcImportErrNotEnrolledTitle,
        s.ipcImportErrNotEnrolledBody,
      ),
    LocalApiErrorCode.staleBundle => (
        s.ipcImportErrStaleBundleTitle,
        s.ipcImportErrStaleBundleBody,
      ),
    LocalApiErrorCode.invalidInput => (
        s.ipcImportErrInvalidInputTitle,
        s.ipcImportErrInvalidInputBody,
      ),
    LocalApiErrorCode.busy => (
        s.ipcImportErrBusyTitle,
        s.ipcImportErrBusyBody,
      ),
    LocalApiErrorCode.timeout => (
        s.ipcImportErrTimeoutTitle,
        s.ipcImportErrTimeoutBody,
      ),
    LocalApiErrorCode.unauthorized => (
        s.ipcImportErrUnauthorizedTitle,
        s.ipcImportErrUnauthorizedBody,
      ),
    LocalApiErrorCode.permissionDenied => (
        s.ipcImportErrPermissionDeniedTitle,
        s.ipcImportErrPermissionDeniedBody,
      ),
    LocalApiErrorCode.notRunning => (
        s.ipcImportErrNotRunningTitle,
        s.ipcImportErrNotRunningBody,
      ),
    LocalApiErrorCode.payloadTooLarge => (
        s.ipcImportErrPayloadTooLargeTitle,
        s.ipcImportErrPayloadTooLargeBody(maxBytes),
      ),
    LocalApiErrorCode.rateLimited => (
        s.ipcImportErrRateLimitedTitle,
        s.ipcImportErrRateLimitedBody,
      ),
    LocalApiErrorCode.unsupported ||
    LocalApiErrorCode.unknownCommand ||
    LocalApiErrorCode.unsupportedVersion => (
        s.ipcImportErrUnsupportedTitle,
        s.ipcImportErrUnsupportedBody,
      ),
    LocalApiErrorCode.invalidRequest ||
    LocalApiErrorCode.protocolError => (
        s.ipcImportErrProtocolTitle,
        s.ipcImportErrProtocolBody,
      ),
    LocalApiErrorCode.unavailable => (
        s.ipcImportErrUnavailableTitle,
        s.ipcImportErrUnavailableBody,
      ),
    _ => (
        s.ipcImportErrGenericTitle,
        s.ipcImportErrGenericBody,
      ),
  };

  return IpcImportErrorInfo(
    code: err.code,
    title: title,
    explanation: explanation,
    detail: sanitizeLocalApiMessage(err.message),
    retryable: retryable,
  );
}

int? _readIntDetail(Map<String, Object?>? details, String key) {
  final value = details?[key];
  return value is int ? value : null;
}
