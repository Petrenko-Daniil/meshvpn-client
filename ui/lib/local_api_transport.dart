import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:meshvpn_ui/explain_snapshot.dart';

/// Protocol version supported by the v1 local agent IPC API (ADR-0039 §5).
const int localApiProtocolVersion = 1;

/// Default Linux Unix domain socket path (ADR-0039 §3.1, §12 D1).
const String defaultLinuxSocketPath = '/run/meshvpn/agent.sock';

/// Default Windows named pipe path (ADR-0039 §3.1, §12 D2).
const String defaultWindowsPipePath = r'\\.\pipe\meshvpn-agent';

/// Number of bytes in the big-endian uint32 frame length prefix.
const int localApiFrameHeaderBytes = 4;

/// Default maximum request frame body size (`128 KiB`, ADR-0039 §3.2).
const int localApiDefaultMaxRequestBytes = 128 << 10;

/// Elevated maximum request frame body size for `import` with `kind: "bundle"`
/// (`12 MiB`, ADR-0039 §3.2).
const int localApiMaxBundleRequestBytes = 12 << 20;

/// Maximum UTF-8 length of `import.payload` for `kind: "invite"`
/// (`64 KiB`, ADR-0039 §7.6).
const int localApiMaxInvitePayloadBytes = 64 << 10;

/// Maximum decoded byte length of `import.payload` for `kind: "bundle"`
/// (`8 MiB`, ADR-0039 §7.6).
const int localApiMaxBundleDecodedBytes = 8 << 20;

/// Maximum agent response/event frame body size (`64 KiB`, ADR-0039 §3.2).
const int localApiMaxAgentFrameBytes = 64 << 10;

/// Default per-frame read/write deadline (ADR-0039 §3.2).
const Duration localApiDefaultFrameTimeout = Duration(seconds: 10);

/// Default overall deadline for `import` requests (`CLIENT.md` §12.5).
const Duration localApiImportTimeout = Duration(seconds: 60);

/// Maximum UTF-8 byte length of sanitized error messages (ADR-0039 §8).
const int localApiMaxMessageBytes = 512;

/// Machine-readable error codes from ADR-0039 §8 plus local transport codes.
abstract final class LocalApiErrorCode {
  static const String invalidRequest = 'invalid_request';
  static const String unknownCommand = 'unknown_command';
  static const String unsupportedVersion = 'unsupported_version';
  static const String unauthorized = 'unauthorized';
  static const String payloadTooLarge = 'payload_too_large';
  static const String rateLimited = 'rate_limited';
  static const String busy = 'busy';
  static const String notEnrolled = 'not_enrolled';
  static const String alreadyEnrolled = 'already_enrolled';
  static const String invalidInput = 'invalid_input';
  static const String staleBundle = 'stale_bundle';
  static const String unsupported = 'unsupported';
  static const String timeout = 'timeout';
  static const String internalError = 'internal_error';

  // Client-side transport codes.
  static const String permissionDenied = 'permission_denied';
  static const String notRunning = 'not_running';
  static const String unavailable = 'unavailable';
  static const String protocolError = 'protocol_error';
}

/// Structured error returned by the local agent IPC API or its transport.
class LocalApiException implements Exception {
  const LocalApiException({
    required this.code,
    required this.message,
    this.retryable = false,
    this.details,
  });

  final String code;
  final String message;
  final bool retryable;
  final Map<String, Object?>? details;

  /// Whether the caller lacks OS or policy permission to talk to the agent.
  bool get isPermissionDenied =>
      code == LocalApiErrorCode.permissionDenied ||
      code == LocalApiErrorCode.unauthorized;

  /// Whether the agent IPC endpoint is absent or refusing connections.
  bool get isAgentNotRunning => code == LocalApiErrorCode.notRunning;

  /// Whether the agent or protocol version does not support the request.
  bool get isUnsupported =>
      code == LocalApiErrorCode.unsupported ||
      code == LocalApiErrorCode.unknownCommand ||
      code == LocalApiErrorCode.unsupportedVersion;

  /// Whether the local IPC transport itself is unavailable on this platform or
  /// failed endpoint validation.
  bool get isUnavailable => code == LocalApiErrorCode.unavailable;

  @override
  String toString() => message.isEmpty ? 'localapi: $code' : message;
}

/// Sanitizes an IPC error message (collapses control characters, redacts
/// secret-like tokens, and caps UTF-8 length to [localApiMaxMessageBytes]).
String sanitizeLocalApiMessage(String input) {
  var s = sanitizeDiagnosticText(input, maxLength: localApiMaxMessageBytes);
  if (utf8.encode(s).length > localApiMaxMessageBytes) {
    final buf = StringBuffer();
    var bytes = 0;
    for (final rune in s.runes) {
      final chunk = String.fromCharCode(rune);
      final chunkBytes = utf8.encode(chunk).length;
      if (bytes + chunkBytes > localApiMaxMessageBytes) {
        break;
      }
      buf.write(chunk);
      bytes += chunkBytes;
    }
    s = buf.toString();
  }
  return s;
}

/// Wraps a non-empty UTF-8 JSON body in a 4-byte big-endian length prefix
/// (ADR-0039 §3.2).
Uint8List encodeLocalApiFrame(
  String jsonBody, {
  int maxBytes = localApiDefaultMaxRequestBytes,
}) {
  final body = Uint8List.fromList(utf8.encode(jsonBody));
  if (body.isEmpty) {
    throw const LocalApiException(
      code: LocalApiErrorCode.invalidRequest,
      message: 'localapi: zero-length request frame',
    );
  }
  if (body.length > maxBytes) {
    throw LocalApiException(
      code: LocalApiErrorCode.payloadTooLarge,
      message: 'localapi: request frame length ${body.length} exceeds max $maxBytes',
      details: <String, Object?>{'max_bytes': maxBytes},
    );
  }
  final out = Uint8List(localApiFrameHeaderBytes + body.length);
  final header = ByteData.sublistView(out, 0, localApiFrameHeaderBytes);
  header.setUint32(0, body.length, Endian.big);
  out.setRange(localApiFrameHeaderBytes, out.length, body);
  return out;
}

/// Incremental decoder for a single 4-byte big-endian length-prefixed UTF-8
/// JSON frame (ADR-0039 §3.2).
///
/// Validates frame bounds before allocating the body buffer and rejects
/// zero-length frames, trailing bytes, and invalid UTF-8.
class LocalApiFrameReader {
  LocalApiFrameReader({this.maxBytes = localApiMaxAgentFrameBytes});

  final int maxBytes;
  final List<int> _header = <int>[];
  int? _expectedLength;
  BytesBuilder? _body;
  String? _completed;

  /// Whether a complete frame has already been decoded.
  bool get isDone => _completed != null;

  /// Feeds [chunk] into the decoder and returns the decoded UTF-8 JSON string
  /// once the full frame arrives, or `null` if more bytes are needed.
  String? addChunk(Uint8List chunk) {
    if (_completed != null) {
      if (chunk.isNotEmpty) {
        throw const LocalApiException(
          code: LocalApiErrorCode.protocolError,
          message: 'localapi: trailing bytes after response frame',
        );
      }
      return _completed;
    }

    var offset = 0;
    while (_expectedLength == null && offset < chunk.length) {
      _header.add(chunk[offset++]);
      if (_header.length == localApiFrameHeaderBytes) {
        final len = (_header[0] << 24) |
            (_header[1] << 16) |
            (_header[2] << 8) |
            _header[3];
        if (len == 0) {
          throw const LocalApiException(
            code: LocalApiErrorCode.protocolError,
            message: 'localapi: zero-length response frame',
          );
        }
        if (len > maxBytes) {
          throw LocalApiException(
            code: LocalApiErrorCode.payloadTooLarge,
            message: 'localapi: response frame length $len exceeds max $maxBytes',
            details: <String, Object?>{'max_bytes': maxBytes},
          );
        }
        _expectedLength = len;
        _body = BytesBuilder(copy: false);
      }
    }

    final expected = _expectedLength;
    final body = _body;
    if (expected != null && body != null && offset < chunk.length) {
      final remaining = expected - body.length;
      final available = chunk.length - offset;
      if (available > remaining) {
        throw const LocalApiException(
          code: LocalApiErrorCode.protocolError,
          message: 'localapi: trailing bytes after response frame',
        );
      }
      body.add(Uint8List.sublistView(chunk, offset, offset + available));
      if (body.length == expected) {
        final bytes = body.takeBytes();
        try {
          _completed = utf8.decode(bytes, allowMalformed: false);
        } on FormatException {
          throw const LocalApiException(
            code: LocalApiErrorCode.protocolError,
            message: 'localapi: response frame is not valid UTF-8',
          );
        }
        return _completed;
      }
    }
    return null;
  }
}

/// Narrow single-request/response transport for the local agent IPC API.
abstract class LocalApiTransport {
  /// Sends one UTF-8 JSON request object and returns the UTF-8 JSON response
  /// object.
  ///
  /// When [maxRequestBytes] is omitted, the transport uses its default limit
  /// (`128 KiB`). Bundle imports pass [localApiMaxBundleRequestBytes] (`12 MiB`).
  Future<String> sendRequest(
    String requestJson, {
    Duration timeout = localApiDefaultFrameTimeout,
    int? maxRequestBytes,
  });
}

/// Creates the platform-default [LocalApiTransport].
LocalApiTransport createDefaultLocalApiTransport({String? socketPath}) {
  if (Platform.isLinux) {
    return UnixSocketLocalApiTransport(
      socketPath: socketPath ?? defaultLinuxSocketPath,
    );
  }
  if (Platform.isWindows) {
    return WindowsPipeLocalApiTransport(
      pipePath: socketPath ?? defaultWindowsPipePath,
    );
  }
  return const UnsupportedLocalApiTransport();
}

/// Transport used on platforms without a local agent IPC endpoint.
class UnsupportedLocalApiTransport implements LocalApiTransport {
  const UnsupportedLocalApiTransport();

  @override
  Future<String> sendRequest(
    String requestJson, {
    Duration timeout = localApiDefaultFrameTimeout,
    int? maxRequestBytes,
  }) {
    return Future<String>.error(
      const LocalApiException(
        code: LocalApiErrorCode.unavailable,
        message: 'localapi: local IPC transport is unavailable on this platform',
      ),
    );
  }
}

/// Maps a Linux `errno` from Unix socket access to a [LocalApiException].
LocalApiException mapLinuxSocketError(
  int? osErrorCode,
  String socketPath,
  String fallbackMessage,
) {
  switch (osErrorCode) {
    case 1: // EPERM
    case 13: // EACCES
      return const LocalApiException(
        code: LocalApiErrorCode.permissionDenied,
        message:
            'localapi: permission denied (user is not in the meshvpn group)',
      );
    case 2: // ENOENT
    case 20: // ENOTDIR
    case 111: // ECONNREFUSED
      return LocalApiException(
        code: LocalApiErrorCode.notRunning,
        message: 'localapi: agent is not running ($socketPath)',
      );
    default:
      final detail = sanitizeLocalApiMessage(fallbackMessage);
      return LocalApiException(
        code: LocalApiErrorCode.unavailable,
        message: detail.isEmpty
            ? 'localapi: unavailable ($socketPath)'
            : 'localapi: unavailable: $detail',
      );
  }
}

/// Linux `AF_UNIX` stream socket transport using `dart:io` (ADR-0039 §3.1, §4.1).
class UnixSocketLocalApiTransport implements LocalApiTransport {
  UnixSocketLocalApiTransport({
    this.socketPath = defaultLinuxSocketPath,
    this.maxRequestBytes = localApiDefaultMaxRequestBytes,
    this.maxResponseBytes = localApiMaxAgentFrameBytes,
    this.verifyPathSafety = true,
  });

  final String socketPath;
  final int maxRequestBytes;
  final int maxResponseBytes;

  /// Verifies that the socket and its parent directory are not symlinks and do
  /// not grant untrusted write/world permissions (ADR-0039 §4.1).
  final bool verifyPathSafety;

  @override
  Future<String> sendRequest(
    String requestJson, {
    Duration timeout = localApiDefaultFrameTimeout,
    int? maxRequestBytes,
  }) async {
    final rawLimit = maxRequestBytes ?? this.maxRequestBytes;
    final effectiveMaxBytes = rawLimit > localApiMaxBundleRequestBytes
        ? localApiMaxBundleRequestBytes
        : rawLimit;
    final frame = encodeLocalApiFrame(
      requestJson,
      maxBytes: effectiveMaxBytes,
    );
    if (socketPath.isEmpty || !socketPath.startsWith('/')) {
      throw LocalApiException(
        code: LocalApiErrorCode.unavailable,
        message: 'localapi: invalid Unix socket path: $socketPath',
      );
    }

    if (verifyPathSafety) {
      validateSocketPathSafety(socketPath);
    }

    final Socket socket;
    try {
      final address = InternetAddress(
        socketPath,
        type: InternetAddressType.unix,
      );
      socket = await Socket.connect(address, 0, timeout: timeout);
    } on SocketException catch (err) {
      throw mapLinuxSocketError(err.osError?.errorCode, socketPath, err.message);
    } on TimeoutException {
      throw const LocalApiException(
        code: LocalApiErrorCode.timeout,
        message: 'localapi: connection timed out',
        retryable: true,
      );
    } on FileSystemException catch (err) {
      throw mapLinuxSocketError(err.osError?.errorCode, socketPath, err.message);
    }

    final reader = LocalApiFrameReader(maxBytes: maxResponseBytes);
    final completer = Completer<String>();
    // Prevent an uncaught async error if flush throws after onError fired.
    completer.future.ignore();

    final sub = socket.listen(
      (Uint8List chunk) {
        if (completer.isCompleted) {
          return;
        }
        try {
          final decoded = reader.addChunk(chunk);
          if (decoded != null && !completer.isCompleted) {
            completer.complete(decoded);
          }
        } on Object catch (err) {
          if (!completer.isCompleted) {
            completer.completeError(err);
          }
        }
      },
      onError: (Object err) {
        if (completer.isCompleted) {
          return;
        }
        if (err is SocketException) {
          completer.completeError(
            mapLinuxSocketError(err.osError?.errorCode, socketPath, err.message),
          );
          return;
        }
        completer.completeError(
          LocalApiException(
            code: LocalApiErrorCode.unavailable,
            message: 'localapi: socket error: ${sanitizeLocalApiMessage(err.toString())}',
          ),
        );
      },
      onDone: () {
        if (!completer.isCompleted) {
          completer.completeError(
            const LocalApiException(
              code: LocalApiErrorCode.protocolError,
              message: 'localapi: connection closed before response completed',
            ),
          );
        }
      },
      cancelOnError: true,
    );

    final timer = Timer(timeout, () {
      if (!completer.isCompleted) {
        completer.completeError(
          const LocalApiException(
            code: LocalApiErrorCode.timeout,
            message: 'localapi: request timed out',
            retryable: true,
          ),
        );
      }
    });

    try {
      try {
        socket.add(frame);
        await socket.flush();
      } on SocketException catch (err) {
        throw mapLinuxSocketError(
          err.osError?.errorCode,
          socketPath,
          err.message,
        );
      }
      return await completer.future;
    } finally {
      timer.cancel();
      await sub.cancel();
      socket.destroy();
    }
  }
}

/// Checks parent directory and socket path for symlinks, unexpected file types,
/// and overly broad modes before connecting (ADR-0039 §4.1).
///
/// Note: `dart:io` [FileStat] does not expose numeric owner UID, so full UID
/// ownership checks remain enforced by the kernel VFS permissions and the
/// agent's `SO_PEERCRED` verification.
void validateSocketPathSafety(String socketPath) {
  final parentPath = File(socketPath).parent.path;
  try {
    final parentType =
        FileSystemEntity.typeSync(parentPath, followLinks: false);
    if (parentType == FileSystemEntityType.link) {
      throw const LocalApiException(
        code: LocalApiErrorCode.unavailable,
        message: 'localapi: IPC socket directory must not be a symlink',
      );
    }
    if (parentType == FileSystemEntityType.directory) {
      final parentStat = FileStat.statSync(parentPath);
      if (parentStat.type == FileSystemEntityType.directory &&
          (parentStat.mode & 0x12) != 0) {
        throw const LocalApiException(
          code: LocalApiErrorCode.unavailable,
          message:
              'localapi: IPC socket directory is group- or world-writable',
        );
      }
    }

    final sockType = FileSystemEntity.typeSync(socketPath, followLinks: false);
    if (sockType == FileSystemEntityType.link) {
      throw const LocalApiException(
        code: LocalApiErrorCode.unavailable,
        message: 'localapi: IPC socket must not be a symlink',
      );
    }
    if (sockType == FileSystemEntityType.file ||
        sockType == FileSystemEntityType.directory ||
        sockType == FileSystemEntityType.pipe) {
      throw const LocalApiException(
        code: LocalApiErrorCode.unavailable,
        message: 'localapi: IPC socket path is not a Unix domain socket',
      );
    }
    if (sockType != FileSystemEntityType.notFound) {
      final sockStat = FileStat.statSync(socketPath);
      if (sockStat.type != FileSystemEntityType.notFound &&
          (sockStat.mode & 0x07) != 0) {
        throw const LocalApiException(
          code: LocalApiErrorCode.unavailable,
          message: 'localapi: IPC socket is world-accessible',
        );
      }
    }
  } on FileSystemException catch (err) {
    throw mapLinuxSocketError(err.osError?.errorCode, socketPath, err.message);
  }
}

/// Windows named-pipe transport delegating to the native runner channel
/// (`meshvpn/localapi`) so Win32 pipe flags and server-identity checks are
/// enforced (ADR-0039 §3.1, §4.2).
///
/// When the native runner handler is not registered, [MissingPluginException] is
/// mapped to [LocalApiErrorCode.unavailable] so the app falls back to the CLI.
class WindowsPipeLocalApiTransport implements LocalApiTransport {
  WindowsPipeLocalApiTransport({
    this.pipePath = defaultWindowsPipePath,
    this.maxRequestBytes = localApiDefaultMaxRequestBytes,
    this.maxResponseBytes = localApiMaxAgentFrameBytes,
    MethodChannel channel = defaultChannel,
  }) : _channel = channel;

  /// Method channel implemented by the Windows native runner.
  static const MethodChannel defaultChannel = MethodChannel('meshvpn/localapi');

  final String pipePath;
  final int maxRequestBytes;
  final int maxResponseBytes;
  final MethodChannel _channel;

  @override
  Future<String> sendRequest(
    String requestJson, {
    Duration timeout = localApiDefaultFrameTimeout,
    int? maxRequestBytes,
  }) async {
    final rawLimit = maxRequestBytes ?? this.maxRequestBytes;
    final effectiveMaxBytes = rawLimit > localApiMaxBundleRequestBytes
        ? localApiMaxBundleRequestBytes
        : rawLimit;
    final frame = encodeLocalApiFrame(
      requestJson,
      maxBytes: effectiveMaxBytes,
    );
    final Uint8List? responseFrame;
    try {
      responseFrame = await _channel.invokeMethod<Uint8List>(
        'request',
        <String, Object?>{
          'path': pipePath,
          'frame': frame,
          'timeoutMs': timeout.inMilliseconds,
          'maxResponseBytes': maxResponseBytes,
        },
      );
    } on MissingPluginException {
      throw const LocalApiException(
        code: LocalApiErrorCode.unavailable,
        message: 'localapi: Windows named-pipe adapter is unavailable',
      );
    } on PlatformException catch (err) {
      throw _mapPlatformException(err, pipePath);
    }

    if (responseFrame == null || responseFrame.isEmpty) {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: empty response from Windows named-pipe adapter',
      );
    }

    final reader = LocalApiFrameReader(maxBytes: maxResponseBytes);
    final decoded = reader.addChunk(responseFrame);
    if (decoded == null) {
      throw const LocalApiException(
        code: LocalApiErrorCode.protocolError,
        message: 'localapi: incomplete frame from Windows named-pipe adapter',
      );
    }
    return decoded;
  }

  static LocalApiException _mapPlatformException(
    PlatformException err,
    String pipePath,
  ) {
    final detail = sanitizeLocalApiMessage(err.message ?? '');
    return switch (err.code) {
      LocalApiErrorCode.permissionDenied ||
      LocalApiErrorCode.unauthorized =>
        LocalApiException(
          code: LocalApiErrorCode.permissionDenied,
          message: detail.isEmpty
              ? 'localapi: permission denied accessing $pipePath'
              : detail,
        ),
      LocalApiErrorCode.notRunning => LocalApiException(
          code: LocalApiErrorCode.notRunning,
          message: detail.isEmpty
              ? 'localapi: agent is not running ($pipePath)'
              : detail,
        ),
      LocalApiErrorCode.timeout => LocalApiException(
          code: LocalApiErrorCode.timeout,
          message: detail.isEmpty ? 'localapi: request timed out' : detail,
          retryable: true,
        ),
      LocalApiErrorCode.payloadTooLarge => LocalApiException(
          code: LocalApiErrorCode.payloadTooLarge,
          message:
              detail.isEmpty ? 'localapi: response frame too large' : detail,
        ),
      LocalApiErrorCode.protocolError => LocalApiException(
          code: LocalApiErrorCode.protocolError,
          message: detail.isEmpty ? 'localapi: protocol error' : detail,
        ),
      _ => LocalApiException(
          code: LocalApiErrorCode.unavailable,
          message: detail.isEmpty
              ? 'localapi: unavailable ($pipePath)'
              : 'localapi: unavailable: $detail',
        ),
    };
  }
}
