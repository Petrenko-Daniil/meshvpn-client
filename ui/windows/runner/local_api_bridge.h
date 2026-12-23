#ifndef RUNNER_LOCAL_API_BRIDGE_H_
#define RUNNER_LOCAL_API_BRIDGE_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

// Implements MethodChannel("meshvpn/localapi") for the Windows runner
// (ADR-0039 §3.1, §3.2, §4.2).
//
// Each request runs on a short-lived Win32 worker thread so the UI/platform
// thread is never blocked by pipe I/O. Completed replies are queued and posted
// back to the runner window via kReplyMessage, where DrainReplies() delivers
// them on the platform thread.
class LocalApiBridge {
 public:
  static constexpr UINT kReplyMessage = WM_APP + 1;

  LocalApiBridge();
  ~LocalApiBridge();

  LocalApiBridge(const LocalApiBridge&) = delete;
  LocalApiBridge& operator=(const LocalApiBridge&) = delete;

  // Registers the method channel handler on |messenger| and posts worker
  // completions to |hwnd|. Must be called on the platform thread.
  bool Initialize(flutter::BinaryMessenger* messenger, HWND hwnd);

  // Delivers all completed replies on the platform thread and reaps finished
  // worker thread handles.
  void DrainReplies();

  // Unregisters the channel handler, cancels and joins all in-flight worker
  // threads, and fails any remaining pending replies. Safe to call more than
  // once. Must be called on the platform thread before the Flutter engine is
  // destroyed.
  void Shutdown();

 private:
  struct PendingReply {
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result;
    std::vector<uint8_t> response;
    std::string error_code;
    std::string error_message;
  };

  struct WorkerContext {
    LocalApiBridge* bridge = nullptr;
    std::string path;
    std::vector<uint8_t> request_frame;
    uint32_t timeout_ms = 0;
    uint32_t max_response_bytes = 0;
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result;
  };

  void HandleMethodCall(
      const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  void RunWorker(std::unique_ptr<WorkerContext> ctx);
  void EnqueueReply(PendingReply reply);
  void ReapFinishedThreadsLocked();

  static DWORD WINAPI WorkerThreadProc(LPVOID param);

  HWND hwnd_ = nullptr;
  HANDLE cancel_event_ = nullptr;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;

  SRWLOCK lock_ = SRWLOCK_INIT;
  bool shutting_down_ = false;
  std::vector<HANDLE> active_threads_;
  std::vector<PendingReply> completed_replies_;
};

#endif  // RUNNER_LOCAL_API_BRIDGE_H_
