#include "file_dialog_bridge.h"

#include <objbase.h>
#include <shobjidl.h>

#include <flutter/standard_method_codec.h>

#include <string>
#include <utility>

#include "utils.h"

namespace {

constexpr char kChannelName[] = "meshvpn/file_dialog";
constexpr char kMethodOpenFile[] = "openFile";

template <typename T>
class ScopedComPtr {
 public:
  ScopedComPtr() = default;
  ~ScopedComPtr() { Reset(); }

  ScopedComPtr(const ScopedComPtr&) = delete;
  ScopedComPtr& operator=(const ScopedComPtr&) = delete;

  T* operator->() const noexcept { return ptr_; }
  T** put() noexcept {
    Reset();
    return &ptr_;
  }

  void Reset() noexcept {
    if (ptr_ != nullptr) {
      ptr_->Release();
      ptr_ = nullptr;
    }
  }

 private:
  T* ptr_ = nullptr;
};

class ScopedCoTaskMem {
 public:
  ScopedCoTaskMem() = default;
  ~ScopedCoTaskMem() { Reset(); }

  ScopedCoTaskMem(const ScopedCoTaskMem&) = delete;
  ScopedCoTaskMem& operator=(const ScopedCoTaskMem&) = delete;

  wchar_t* get() const noexcept { return ptr_; }
  wchar_t** put() noexcept {
    Reset();
    return &ptr_;
  }

  void Reset() noexcept {
    if (ptr_ != nullptr) {
      ::CoTaskMemFree(ptr_);
      ptr_ = nullptr;
    }
  }

 private:
  wchar_t* ptr_ = nullptr;
};

class ScopedSharedFlag {
 public:
  explicit ScopedSharedFlag(std::shared_ptr<bool> flag) noexcept
      : flag_(std::move(flag)) {
    *flag_ = true;
  }
  ~ScopedSharedFlag() { *flag_ = false; }

  ScopedSharedFlag(const ScopedSharedFlag&) = delete;
  ScopedSharedFlag& operator=(const ScopedSharedFlag&) = delete;

 private:
  std::shared_ptr<bool> flag_;
};

}  // namespace

FileDialogBridge::FileDialogBridge()
    : dialog_open_(std::make_shared<bool>(false)) {}

FileDialogBridge::~FileDialogBridge() { Shutdown(); }

bool FileDialogBridge::Initialize(flutter::BinaryMessenger* messenger,
                                  HWND hwnd) {
  if (messenger == nullptr || hwnd == nullptr) {
    return false;
  }
  hwnd_ = hwnd;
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

void FileDialogBridge::Shutdown() {
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
    channel_.reset();
  }
  hwnd_ = nullptr;
}

void FileDialogBridge::HandleMethodCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  if (call.method_name() != kMethodOpenFile) {
    result->NotImplemented();
    return;
  }

  const std::shared_ptr<bool> dialog_open = dialog_open_;
  if (*dialog_open) {
    result->Error("busy", "A file dialog is already open");
    return;
  }
  const HWND owner = hwnd_;
  ScopedSharedFlag flag_guard(dialog_open);

  ScopedComPtr<IFileOpenDialog> dialog;
  HRESULT hr = ::CoCreateInstance(
      CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_IFileOpenDialog,
      reinterpret_cast<void**>(dialog.put()));
  if (FAILED(hr)) {
    result->Error("unavailable", "Failed to create file dialog");
    return;
  }

  FILEOPENDIALOGOPTIONS options = 0;
  hr = dialog->GetOptions(&options);
  if (FAILED(hr)) {
    result->Error("unavailable", "Failed to read file dialog options");
    return;
  }
  options |= static_cast<FILEOPENDIALOGOPTIONS>(
      FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR);
  hr = dialog->SetOptions(options);
  if (FAILED(hr)) {
    result->Error("unavailable", "Failed to configure file dialog options");
    return;
  }
  (void)dialog->SetTitle(L"Choose bundle file");

  // Do not access |this| after Show() returns in case the window closes while
  // the modal dialog pumps messages.
  hr = dialog->Show(owner);
  if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
    result->Success(flutter::EncodableValue());
    return;
  }
  if (FAILED(hr)) {
    result->Error("unavailable", "Failed to show file dialog");
    return;
  }

  ScopedComPtr<IShellItem> item;
  hr = dialog->GetResult(item.put());
  if (FAILED(hr)) {
    result->Error("unavailable", "Failed to read selected file");
    return;
  }

  ScopedCoTaskMem file_path;
  hr = item->GetDisplayName(SIGDN_FILESYSPATH, file_path.put());
  if (FAILED(hr) || file_path.get() == nullptr) {
    result->Error("unavailable", "Selected file has no filesystem path");
    return;
  }

  const std::string utf8_path = Utf8FromUtf16(file_path.get());
  if (utf8_path.empty() && file_path.get()[0] != L'\0') {
    result->Error("invalid_encoding",
                  "Failed to convert selected file path to UTF-8");
    return;
  }

  result->Success(flutter::EncodableValue(utf8_path));
}
