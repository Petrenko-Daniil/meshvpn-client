#include "local_api_bridge.h"

#include <aclapi.h>
#include <flutter/standard_method_codec.h>

#include <limits>
#include <utility>
#include <variant>

namespace {

constexpr char kChannelName[] = "meshvpn/localapi";
constexpr char kMethodRequest[] = "request";

constexpr char kPipePrefix[] = R"(\\.\pipe\)";
constexpr size_t kPipePrefixLen = sizeof(kPipePrefix) - 1;
constexpr size_t kMaxPipePathLen = 256;

constexpr size_t kFrameHeaderBytes = 4;
// ADR-0039 §3.2: default max request is 128 KiB; elevated import max is 12 MiB.
constexpr uint32_t kMaxRequestBytes = 12u << 20;
// ADR-0039 §3.2: maximum agent response/event frame body size.
constexpr uint32_t kHardMaxResponseBytes = 64u << 10;
constexpr uint32_t kDefaultTimeoutMs = 10000u;
constexpr uint32_t kMaxTimeoutMs = 300000u;
constexpr DWORD kPipeBusyWaitSliceMs = 50u;
constexpr DWORD kWriteChunkBytes = 64u << 10;
constexpr size_t kMaxConcurrentRequests = 16;

// Error codes mapped by WindowsPipeLocalApiTransport._mapPlatformException.
constexpr char kErrPermissionDenied[] = "permission_denied";
constexpr char kErrNotRunning[] = "not_running";
constexpr char kErrTimeout[] = "timeout";
constexpr char kErrPayloadTooLarge[] = "payload_too_large";
constexpr char kErrProtocolError[] = "protocol_error";
constexpr char kErrUnavailable[] = "unavailable";

struct PipeOutcome {
  bool ok = false;
  std::vector<uint8_t> response;
  std::string error_code;
  std::string error_message;
};

class ScopedSrwLock {
 public:
  explicit ScopedSrwLock(SRWLOCK* lock) noexcept : lock_(lock) {
    ::AcquireSRWLockExclusive(lock_);
  }
  ~ScopedSrwLock() { ::ReleaseSRWLockExclusive(lock_); }

  ScopedSrwLock(const ScopedSrwLock&) = delete;
  ScopedSrwLock& operator=(const ScopedSrwLock&) = delete;

 private:
  SRWLOCK* lock_;
};

class ScopedHandle {
 public:
  ScopedHandle() = default;
  explicit ScopedHandle(HANDLE handle) noexcept : handle_(handle) {}
  ~ScopedHandle() { reset(); }

  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;

  ScopedHandle(ScopedHandle&& other) noexcept : handle_(other.release()) {}
  ScopedHandle& operator=(ScopedHandle&& other) noexcept {
    if (this != &other) {
      reset(other.release());
    }
    return *this;
  }

  HANDLE get() const noexcept { return handle_; }
  bool valid() const noexcept {
    return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
  }

  HANDLE release() noexcept {
    HANDLE old = handle_;
    handle_ = INVALID_HANDLE_VALUE;
    return old;
  }

  void reset(HANDLE handle = INVALID_HANDLE_VALUE) noexcept {
    if (valid()) {
      ::CloseHandle(handle_);
    }
    handle_ = handle;
  }

 private:
  HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class ScopedLocalFree {
 public:
  explicit ScopedLocalFree(HLOCAL ptr) noexcept : ptr_(ptr) {}
  ~ScopedLocalFree() {
    if (ptr_ != nullptr) {
      ::LocalFree(ptr_);
    }
  }

  ScopedLocalFree(const ScopedLocalFree&) = delete;
  ScopedLocalFree& operator=(const ScopedLocalFree&) = delete;

 private:
  HLOCAL ptr_;
};

PipeOutcome MakeError(const char* code, std::string message) {
  PipeOutcome out;
  out.ok = false;
  out.error_code = code;
  out.error_message = std::move(message);
  return out;
}

PipeOutcome MakeWin32Error(const char* code, const char* context, DWORD err) {
  return MakeError(code,
                   std::string("localapi: ") + context + " (error " +
                       std::to_string(err) + ")");
}

PipeOutcome MapOpenPipeError(DWORD err) {
  switch (err) {
    case ERROR_ACCESS_DENIED:
    case ERROR_PRIVILEGE_NOT_HELD:
      return MakeError(kErrPermissionDenied,
                       "localapi: permission denied opening agent pipe");
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_PIPE_NOT_CONNECTED:
      return MakeError(kErrNotRunning, "localapi: agent is not running");
    case ERROR_SEM_TIMEOUT:
      return MakeError(kErrTimeout, "localapi: connection timed out");
    default:
      return MakeWin32Error(kErrUnavailable, "failed to open agent pipe", err);
  }
}

uint32_t ReadBigEndianU32(const uint8_t* bytes) {
  return (static_cast<uint32_t>(bytes[0]) << 24) |
         (static_cast<uint32_t>(bytes[1]) << 16) |
         (static_cast<uint32_t>(bytes[2]) << 8) |
         static_cast<uint32_t>(bytes[3]);
}

bool IsValidPipePath(const std::string& path) {
  if (path.size() <= kPipePrefixLen || path.size() > kMaxPipePathLen) {
    return false;
  }
  if (path.compare(0, kPipePrefixLen, kPipePrefix) != 0) {
    return false;
  }
  if (path.find('\0') != std::string::npos ||
      path.find('/') != std::string::npos) {
    return false;
  }
  return true;
}

bool Utf8ToWide(const std::string& utf8, std::wstring* out) {
  if (out == nullptr || utf8.empty()) {
    return false;
  }
  if (utf8.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return false;
  }
  if (utf8.find('\0') != std::string::npos) {
    return false;
  }
  const int input_len = static_cast<int>(utf8.size());
  const int needed = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), input_len, nullptr, 0);
  if (needed <= 0) {
    return false;
  }
  std::wstring wide(static_cast<size_t>(needed), L'\0');
  const int converted = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), input_len, wide.data(),
      needed);
  if (converted != needed) {
    return false;
  }
  *out = std::move(wide);
  return true;
}

const flutter::EncodableValue* FindMapValue(const flutter::EncodableMap& map,
                                            const char* key) {
  auto it = map.find(flutter::EncodableValue(key));
  if (it == map.end()) {
    return nullptr;
  }
  return &it->second;
}

bool TryGetInt64(const flutter::EncodableMap& map, const char* key,
                 int64_t* out) {
  const flutter::EncodableValue* value = FindMapValue(map, key);
  if (value == nullptr || out == nullptr) {
    return false;
  }
  if (const auto* i32 = std::get_if<int32_t>(value)) {
    *out = *i32;
    return true;
  }
  if (const auto* i64 = std::get_if<int64_t>(value)) {
    *out = *i64;
    return true;
  }
  return false;
}

bool IsCancelled(HANDLE cancel_event) {
  return ::WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0;
}

bool RemainingMs(uint64_t deadline, DWORD* out_ms) {
  const uint64_t now = ::GetTickCount64();
  if (now >= deadline) {
    *out_ms = 0;
    return false;
  }
  const uint64_t diff = deadline - now;
  const uint64_t cap = static_cast<uint64_t>(kMaxTimeoutMs);
  *out_ms = static_cast<DWORD>(diff > cap ? cap : diff);
  return true;
}

PipeOutcome OpenPipe(const std::wstring& wide_path, uint64_t deadline,
                     HANDLE cancel_event, ScopedHandle* out_pipe) {
  // Match client/platform/windows/localapi/policy.go: operatorAccessMask does
  // not grant GENERIC_WRITE (which includes FILE_CREATE_PIPE_INSTANCE).
  // FILE_GENERIC_READ includes READ_CONTROL for the pipe owner SID check.
  const DWORD desired_access = FILE_GENERIC_READ | FILE_WRITE_DATA;
  const DWORD flags_and_attributes =
      FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

  for (;;) {
    if (IsCancelled(cancel_event)) {
      return MakeError(kErrUnavailable, "localapi: request cancelled");
    }

    HANDLE raw = ::CreateFileW(wide_path.c_str(), desired_access, 0, nullptr,
                               OPEN_EXISTING, flags_and_attributes, nullptr);
    if (raw != INVALID_HANDLE_VALUE) {
      out_pipe->reset(raw);
      PipeOutcome ok;
      ok.ok = true;
      return ok;
    }

    const DWORD err = ::GetLastError();
    if (err != ERROR_PIPE_BUSY) {
      return MapOpenPipeError(err);
    }

    DWORD remaining = 0;
    if (!RemainingMs(deadline, &remaining) || remaining == 0) {
      return MakeError(kErrTimeout, "localapi: connection timed out");
    }

    const DWORD slice =
        remaining > kPipeBusyWaitSliceMs ? kPipeBusyWaitSliceMs : remaining;
    if (!::WaitNamedPipeW(wide_path.c_str(), slice)) {
      const DWORD werr = ::GetLastError();
      if (werr == ERROR_FILE_NOT_FOUND || werr == ERROR_PATH_NOT_FOUND ||
          werr == ERROR_PIPE_NOT_CONNECTED || werr == ERROR_ACCESS_DENIED) {
        return MapOpenPipeError(werr);
      }
      if (werr != ERROR_SEM_TIMEOUT) {
        if (::WaitForSingleObject(cancel_event, slice) == WAIT_OBJECT_0) {
          return MakeError(kErrUnavailable, "localapi: request cancelled");
        }
      }
    }
  }
}

// Verifies the opened handle is a pipe owned by SYSTEM or Administrators
// before transmitting any request bytes (ADR-0039 §4.2).
PipeOutcome VerifyPipeServer(HANDLE pipe) {
  if (::GetFileType(pipe) != FILE_TYPE_PIPE) {
    return MakeError(kErrUnavailable,
                     "localapi: target handle is not a named pipe");
  }

  PSID owner_sid = nullptr;
  PSECURITY_DESCRIPTOR raw_sd = nullptr;
  const DWORD sec_err =
      ::GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                        &owner_sid, nullptr, nullptr, nullptr, &raw_sd);
  ScopedLocalFree sd_guard(raw_sd);
  if (sec_err != ERROR_SUCCESS) {
    if (sec_err == ERROR_ACCESS_DENIED ||
        sec_err == ERROR_PRIVILEGE_NOT_HELD) {
      return MakeError(kErrPermissionDenied,
                       "localapi: cannot read agent pipe owner");
    }
    return MakeWin32Error(kErrUnavailable, "failed to read agent pipe owner",
                          sec_err);
  }
  if (owner_sid == nullptr || !::IsValidSid(owner_sid)) {
    return MakeError(kErrUnavailable,
                     "localapi: agent pipe owner SID is invalid");
  }

  BYTE system_sid[SECURITY_MAX_SID_SIZE] = {};
  DWORD system_sid_size = sizeof(system_sid);
  BYTE admin_sid[SECURITY_MAX_SID_SIZE] = {};
  DWORD admin_sid_size = sizeof(admin_sid);
  if (!::CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid,
                            &system_sid_size) ||
      !::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin_sid,
                            &admin_sid_size)) {
    return MakeWin32Error(kErrUnavailable, "failed to create well-known SID",
                          ::GetLastError());
  }

  const bool trusted = ::EqualSid(owner_sid, system_sid) != FALSE ||
                       ::EqualSid(owner_sid, admin_sid) != FALSE;
  if (!trusted) {
    return MakeError(
        kErrUnavailable,
        "localapi: agent pipe owner is not SYSTEM or Administrators");
  }

  PipeOutcome ok;
  ok.ok = true;
  return ok;
}

PipeOutcome WaitOverlapped(HANDLE pipe, OVERLAPPED* ov, uint64_t deadline,
                           HANDLE cancel_event, HANDLE io_event,
                           DWORD* transferred, bool is_read) {
  DWORD remaining = 0;
  if (!RemainingMs(deadline, &remaining) || remaining == 0) {
    ::CancelIoEx(pipe, ov);
    DWORD unused = 0;
    ::GetOverlappedResult(pipe, ov, &unused, TRUE);
    return MakeError(kErrTimeout, "localapi: request timed out");
  }

  HANDLE handles[2] = {io_event, cancel_event};
  const DWORD wait_res =
      ::WaitForMultipleObjects(2, handles, FALSE, remaining);
  if (wait_res == WAIT_OBJECT_0) {
    if (!::GetOverlappedResult(pipe, ov, transferred, FALSE)) {
      const DWORD err = ::GetLastError();
      if (is_read &&
          (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF)) {
        return MakeError(kErrProtocolError,
                         "localapi: connection closed before response completed");
      }
      if (err == ERROR_PIPE_NOT_CONNECTED) {
        return MakeError(kErrNotRunning, "localapi: agent is not running");
      }
      if (err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA) {
        return MakeError(kErrProtocolError,
                         "localapi: connection closed by agent");
      }
      return MakeWin32Error(kErrUnavailable,
                            is_read ? "pipe read failed" : "pipe write failed",
                            err);
    }
    PipeOutcome ok;
    ok.ok = true;
    return ok;
  }

  // Always wait for kernel cancellation before returning so |ov| and the I/O
  // buffer remain valid until the pending operation finishes.
  ::CancelIoEx(pipe, ov);
  DWORD unused = 0;
  ::GetOverlappedResult(pipe, ov, &unused, TRUE);

  if (wait_res == WAIT_OBJECT_0 + 1) {
    return MakeError(kErrUnavailable, "localapi: request cancelled");
  }
  if (wait_res == WAIT_TIMEOUT) {
    return MakeError(kErrTimeout, "localapi: request timed out");
  }
  return MakeWin32Error(kErrUnavailable, "pipe wait failed", ::GetLastError());
}

PipeOutcome WriteAllOverlapped(HANDLE pipe, const uint8_t* data, size_t size,
                               uint64_t deadline, HANDLE cancel_event,
                               HANDLE io_event) {
  size_t offset = 0;
  while (offset < size) {
    if (IsCancelled(cancel_event)) {
      return MakeError(kErrUnavailable, "localapi: request cancelled");
    }
    ::ResetEvent(io_event);
    OVERLAPPED ov{};
    ov.hEvent = io_event;

    const size_t remaining = size - offset;
    const DWORD chunk = remaining > static_cast<size_t>(kWriteChunkBytes)
                            ? kWriteChunkBytes
                            : static_cast<DWORD>(remaining);
    DWORD written = 0;
    if (!::WriteFile(pipe, data + offset, chunk, &written, &ov)) {
      const DWORD err = ::GetLastError();
      if (err == ERROR_IO_PENDING) {
        PipeOutcome wait_out = WaitOverlapped(pipe, &ov, deadline, cancel_event,
                                              io_event, &written, false);
        if (!wait_out.ok) {
          return wait_out;
        }
      } else if (err == ERROR_PIPE_NOT_CONNECTED) {
        return MakeError(kErrNotRunning, "localapi: agent is not running");
      } else if (err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA) {
        return MakeError(kErrProtocolError,
                         "localapi: connection closed by agent");
      } else {
        return MakeWin32Error(kErrUnavailable, "pipe write failed", err);
      }
    }
    if (written == 0) {
      return MakeError(kErrProtocolError,
                       "localapi: zero-byte write on agent pipe");
    }
    offset += static_cast<size_t>(written);
  }
  PipeOutcome ok;
  ok.ok = true;
  return ok;
}

PipeOutcome ReadExactOverlapped(HANDLE pipe, uint8_t* out, size_t size,
                                uint64_t deadline, HANDLE cancel_event,
                                HANDLE io_event) {
  size_t offset = 0;
  while (offset < size) {
    if (IsCancelled(cancel_event)) {
      return MakeError(kErrUnavailable, "localapi: request cancelled");
    }
    ::ResetEvent(io_event);
    OVERLAPPED ov{};
    ov.hEvent = io_event;

    const DWORD chunk = static_cast<DWORD>(size - offset);
    DWORD bytes_read = 0;
    if (!::ReadFile(pipe, out + offset, chunk, &bytes_read, &ov)) {
      const DWORD err = ::GetLastError();
      if (err == ERROR_IO_PENDING) {
        PipeOutcome wait_out = WaitOverlapped(pipe, &ov, deadline, cancel_event,
                                              io_event, &bytes_read, true);
        if (!wait_out.ok) {
          return wait_out;
        }
      } else if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) {
        return MakeError(
            kErrProtocolError,
            "localapi: connection closed before response completed");
      } else if (err == ERROR_PIPE_NOT_CONNECTED) {
        return MakeError(kErrNotRunning, "localapi: agent is not running");
      } else {
        return MakeWin32Error(kErrUnavailable, "pipe read failed", err);
      }
    }
    if (bytes_read == 0) {
      return MakeError(kErrProtocolError,
                       "localapi: connection closed before response completed");
    }
    offset += static_cast<size_t>(bytes_read);
  }
  PipeOutcome ok;
  ok.ok = true;
  return ok;
}

PipeOutcome ExchangePipeFrame(const std::string& path,
                              const std::vector<uint8_t>& request_frame,
                              uint32_t timeout_ms, uint32_t max_response_bytes,
                              HANDLE cancel_event) {
  std::wstring wide_path;
  if (!Utf8ToWide(path, &wide_path)) {
    return MakeError(kErrUnavailable, "localapi: invalid Windows pipe path");
  }

  const uint64_t deadline =
      ::GetTickCount64() + static_cast<uint64_t>(timeout_ms);

  ScopedHandle pipe;
  PipeOutcome open_out = OpenPipe(wide_path, deadline, cancel_event, &pipe);
  if (!open_out.ok) {
    return open_out;
  }

  PipeOutcome verify_out = VerifyPipeServer(pipe.get());
  if (!verify_out.ok) {
    return verify_out;
  }

  ScopedHandle io_event(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!io_event.valid()) {
    return MakeWin32Error(kErrUnavailable, "failed to create I/O event",
                          ::GetLastError());
  }

  PipeOutcome write_out = WriteAllOverlapped(pipe.get(), request_frame.data(),
                                             request_frame.size(), deadline,
                                             cancel_event, io_event.get());
  if (!write_out.ok) {
    return write_out;
  }

  uint8_t header[kFrameHeaderBytes] = {};
  PipeOutcome header_out = ReadExactOverlapped(
      pipe.get(), header, kFrameHeaderBytes, deadline, cancel_event,
      io_event.get());
  if (!header_out.ok) {
    return header_out;
  }

  const uint32_t body_len = ReadBigEndianU32(header);
  if (body_len == 0) {
    return MakeError(kErrProtocolError, "localapi: zero-length response frame");
  }
  if (body_len > max_response_bytes) {
    return MakeError(kErrPayloadTooLarge,
                     "localapi: response frame exceeds max size");
  }

  std::vector<uint8_t> response_frame(kFrameHeaderBytes +
                                      static_cast<size_t>(body_len));
  for (size_t i = 0; i < kFrameHeaderBytes; ++i) {
    response_frame[i] = header[i];
  }
  PipeOutcome body_out = ReadExactOverlapped(
      pipe.get(), response_frame.data() + kFrameHeaderBytes,
      static_cast<size_t>(body_len), deadline, cancel_event, io_event.get());
  if (!body_out.ok) {
    return body_out;
  }

  PipeOutcome ok;
  ok.ok = true;
  ok.response = std::move(response_frame);
  return ok;
}

}  // namespace

LocalApiBridge::LocalApiBridge() = default;

LocalApiBridge::~LocalApiBridge() {
  Shutdown();
}

bool LocalApiBridge::Initialize(flutter::BinaryMessenger* messenger,
                                HWND hwnd) {
  if (messenger == nullptr || hwnd == nullptr) {
    return false;
  }
  cancel_event_ = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (cancel_event_ == nullptr) {
    return false;
  }
  hwnd_ = hwnd;
  active_threads_.reserve(kMaxConcurrentRequests);
  channel_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      messenger, kChannelName, &flutter::StandardMethodCodec::GetInstance());
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
                 result) {
        HandleMethodCall(call, std::move(result));
      });
  return true;
}

void LocalApiBridge::HandleMethodCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  if (call.method_name() != kMethodRequest) {
    result->NotImplemented();
    return;
  }

  const auto* args = call.arguments();
  if (args == nullptr) {
    result->Error(kErrProtocolError, "localapi: missing request arguments");
    return;
  }
  const auto* map = std::get_if<flutter::EncodableMap>(args);
  if (map == nullptr) {
    result->Error(kErrProtocolError, "localapi: arguments must be a map");
    return;
  }

  const flutter::EncodableValue* path_val = FindMapValue(*map, "path");
  const auto* path =
      path_val != nullptr ? std::get_if<std::string>(path_val) : nullptr;
  if (path == nullptr || !IsValidPipePath(*path)) {
    result->Error(kErrUnavailable, "localapi: invalid Windows pipe path");
    return;
  }

  const flutter::EncodableValue* frame_val = FindMapValue(*map, "frame");
  const auto* frame = frame_val != nullptr
                          ? std::get_if<std::vector<uint8_t>>(frame_val)
                          : nullptr;
  if (frame == nullptr || frame->size() < kFrameHeaderBytes) {
    result->Error(kErrProtocolError, "localapi: invalid request frame");
    return;
  }
  const uint32_t req_body_len = ReadBigEndianU32(frame->data());
  if (req_body_len > kMaxRequestBytes) {
    result->Error(kErrPayloadTooLarge,
                  "localapi: request frame exceeds max size");
    return;
  }
  if (req_body_len == 0 ||
      frame->size() != kFrameHeaderBytes + static_cast<size_t>(req_body_len)) {
    result->Error(kErrProtocolError, "localapi: invalid request frame length");
    return;
  }

  uint32_t timeout_ms = kDefaultTimeoutMs;
  int64_t raw_timeout_ms = 0;
  if (FindMapValue(*map, "timeoutMs") != nullptr) {
    if (!TryGetInt64(*map, "timeoutMs", &raw_timeout_ms)) {
      result->Error(kErrProtocolError, "localapi: invalid timeoutMs");
      return;
    }
    if (raw_timeout_ms <= 0) {
      result->Error(kErrTimeout, "localapi: request timed out");
      return;
    }
    timeout_ms = raw_timeout_ms > static_cast<int64_t>(kMaxTimeoutMs)
                     ? kMaxTimeoutMs
                     : static_cast<uint32_t>(raw_timeout_ms);
  }

  uint32_t max_response_bytes = kHardMaxResponseBytes;
  int64_t raw_max_response = 0;
  if (FindMapValue(*map, "maxResponseBytes") != nullptr) {
    if (!TryGetInt64(*map, "maxResponseBytes", &raw_max_response) ||
        raw_max_response <= 0) {
      result->Error(kErrProtocolError, "localapi: invalid maxResponseBytes");
      return;
    }
    max_response_bytes =
        raw_max_response > static_cast<int64_t>(kHardMaxResponseBytes)
            ? kHardMaxResponseBytes
            : static_cast<uint32_t>(raw_max_response);
  }

  auto ctx = std::make_unique<WorkerContext>();
  ctx->bridge = this;
  ctx->path = *path;
  ctx->request_frame = *frame;
  ctx->timeout_ms = timeout_ms;
  ctx->max_response_bytes = max_response_bytes;
  ctx->result = std::move(result);

  {
    ScopedSrwLock guard(&lock_);
    ReapFinishedThreadsLocked();
    if (shutting_down_) {
      ctx->result->Error(kErrUnavailable, "localapi: window is closing");
      return;
    }
    if (active_threads_.size() >= kMaxConcurrentRequests) {
      ctx->result->Error(kErrUnavailable,
                         "localapi: too many concurrent IPC requests");
      return;
    }

    WorkerContext* raw_ctx = ctx.get();
    HANDLE thread = ::CreateThread(nullptr, 0, WorkerThreadProc, raw_ctx,
                                   CREATE_SUSPENDED, nullptr);
    if (thread == nullptr) {
      ctx->result->Error(kErrUnavailable,
                         "localapi: failed to start IPC worker thread");
      return;
    }
    // Ownership transfers to WorkerThreadProc once resumed.
    ctx.release();
    active_threads_.push_back(thread);
    ::ResumeThread(thread);
  }
}

// static
DWORD WINAPI LocalApiBridge::WorkerThreadProc(LPVOID param) {
  std::unique_ptr<WorkerContext> ctx(static_cast<WorkerContext*>(param));
  LocalApiBridge* bridge = ctx->bridge;
  bridge->RunWorker(std::move(ctx));
  return 0;
}

void LocalApiBridge::RunWorker(std::unique_ptr<WorkerContext> ctx) {
  PipeOutcome outcome =
      ExchangePipeFrame(ctx->path, ctx->request_frame, ctx->timeout_ms,
                        ctx->max_response_bytes, cancel_event_);

  PendingReply reply;
  reply.result = std::move(ctx->result);
  if (outcome.ok) {
    reply.response = std::move(outcome.response);
  } else {
    reply.error_code = std::move(outcome.error_code);
    reply.error_message = std::move(outcome.error_message);
  }
  EnqueueReply(std::move(reply));
}

void LocalApiBridge::EnqueueReply(PendingReply reply) {
  HWND target_hwnd = nullptr;
  {
    ScopedSrwLock guard(&lock_);
    if (shutting_down_) {
      // Keep the MethodResult alive for Shutdown() to fail on the platform
      // thread rather than destroying it on a worker thread.
      reply.response.clear();
      reply.error_code = kErrUnavailable;
      reply.error_message = "localapi: window is closing";
      completed_replies_.push_back(std::move(reply));
      return;
    }
    completed_replies_.push_back(std::move(reply));
    target_hwnd = hwnd_;
  }
  if (target_hwnd != nullptr) {
    ::PostMessageW(target_hwnd, kReplyMessage, 0, 0);
  }
}

void LocalApiBridge::DrainReplies() {
  std::vector<PendingReply> replies;
  {
    ScopedSrwLock guard(&lock_);
    ReapFinishedThreadsLocked();
    replies.swap(completed_replies_);
  }
  for (auto& reply : replies) {
    if (!reply.result) {
      continue;
    }
    if (reply.error_code.empty()) {
      reply.result->Success(flutter::EncodableValue(reply.response));
    } else {
      reply.result->Error(reply.error_code, reply.error_message);
    }
  }
}

void LocalApiBridge::ReapFinishedThreadsLocked() {
  size_t write_idx = 0;
  for (size_t i = 0; i < active_threads_.size(); ++i) {
    HANDLE thread = active_threads_[i];
    if (::WaitForSingleObject(thread, 0) == WAIT_OBJECT_0) {
      ::CloseHandle(thread);
    } else {
      active_threads_[write_idx++] = thread;
    }
  }
  active_threads_.resize(write_idx);
}

void LocalApiBridge::Shutdown() {
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
    channel_.reset();
  }

  std::vector<HANDLE> threads_to_join;
  {
    ScopedSrwLock guard(&lock_);
    shutting_down_ = true;
    threads_to_join.swap(active_threads_);
  }

  if (cancel_event_ != nullptr) {
    ::SetEvent(cancel_event_);
  }

  for (HANDLE thread : threads_to_join) {
    ::WaitForSingleObject(thread, INFINITE);
    ::CloseHandle(thread);
  }

  std::vector<PendingReply> remaining_replies;
  {
    ScopedSrwLock guard(&lock_);
    remaining_replies.swap(completed_replies_);
  }
  for (auto& reply : remaining_replies) {
    if (reply.result) {
      reply.result->Error(kErrUnavailable, "localapi: window is closing");
    }
  }

  if (cancel_event_ != nullptr) {
    ::CloseHandle(cancel_event_);
    cancel_event_ = nullptr;
  }
  hwnd_ = nullptr;
}
