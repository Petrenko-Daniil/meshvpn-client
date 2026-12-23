#ifndef RUNNER_FILE_DIALOG_BRIDGE_H_
#define RUNNER_FILE_DIALOG_BRIDGE_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <memory>

// Implements MethodChannel("meshvpn/file_dialog") for the Windows runner.
//
// Displays a modal IFileOpenDialog parented to the runner window and returns
// the selected filesystem path as a UTF-8 string, or null when cancelled.
class FileDialogBridge {
 public:
  FileDialogBridge();
  ~FileDialogBridge();

  FileDialogBridge(const FileDialogBridge&) = delete;
  FileDialogBridge& operator=(const FileDialogBridge&) = delete;

  // Registers the method channel handler on |messenger|, parenting dialogs to
  // |hwnd|. Must be called on the platform thread.
  bool Initialize(flutter::BinaryMessenger* messenger, HWND hwnd);

  // Unregisters the channel handler. Safe to call more than once.
  void Shutdown();

 private:
  void HandleMethodCall(
      const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  HWND hwnd_ = nullptr;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
  std::shared_ptr<bool> dialog_open_;
};

#endif  // RUNNER_FILE_DIALOG_BRIDGE_H_
