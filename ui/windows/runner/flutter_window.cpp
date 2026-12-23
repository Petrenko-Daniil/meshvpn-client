#include "flutter_window.h"

#include <optional>

#include "file_dialog_bridge.h"
#include "flutter/generated_plugin_registrant.h"
#include "local_api_bridge.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  local_api_bridge_ = std::make_unique<LocalApiBridge>();
  if (!local_api_bridge_->Initialize(flutter_controller_->engine()->messenger(),
                                     GetHandle())) {
    local_api_bridge_.reset();
  }
  file_dialog_bridge_ = std::make_unique<FileDialogBridge>();
  if (!file_dialog_bridge_->Initialize(
          flutter_controller_->engine()->messenger(), GetHandle())) {
    file_dialog_bridge_.reset();
  }
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  if (file_dialog_bridge_) {
    file_dialog_bridge_->Shutdown();
    file_dialog_bridge_ = nullptr;
  }
  if (local_api_bridge_) {
    local_api_bridge_->Shutdown();
    local_api_bridge_ = nullptr;
  }
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  if (message == LocalApiBridge::kReplyMessage) {
    if (local_api_bridge_) {
      local_api_bridge_->DrainReplies();
    }
    return 0;
  }

  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
