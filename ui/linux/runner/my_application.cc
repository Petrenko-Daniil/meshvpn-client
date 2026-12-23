#include "my_application.h"

#include <flutter_linux/flutter_linux.h>

#include "flutter/generated_plugin_registrant.h"

struct _MyApplication {
  GtkApplication parent_instance;
  char** dart_entrypoint_arguments;
  FlMethodChannel* file_dialog_channel;
  gboolean file_dialog_open;
};

G_DEFINE_TYPE(MyApplication, my_application, GTK_TYPE_APPLICATION)

// Handles MethodChannel("meshvpn/file_dialog") calls from Dart.
static void file_dialog_method_call_cb(FlMethodChannel* /*channel*/,
                                       FlMethodCall* method_call,
                                       gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  g_autoptr(GError) respond_error = nullptr;

  if (g_strcmp0(fl_method_call_get_name(method_call), "openFile") != 0) {
    if (!fl_method_call_respond_not_implemented(method_call, &respond_error)) {
      g_warning("Failed to send not-implemented response: %s",
                respond_error->message);
    }
    return;
  }

  if (self->file_dialog_open) {
    if (!fl_method_call_respond_error(method_call, "busy",
                                      "A file dialog is already open", nullptr,
                                      &respond_error)) {
      g_warning("Failed to send busy response: %s", respond_error->message);
    }
    return;
  }

  GtkWindow* parent = gtk_application_get_active_window(GTK_APPLICATION(self));
  if (parent == nullptr) {
    GList* windows = gtk_application_get_windows(GTK_APPLICATION(self));
    if (windows != nullptr) {
      parent = GTK_WINDOW(windows->data);
    }
  }

  GtkFileChooserNative* dialog = gtk_file_chooser_native_new(
      "Choose bundle file", parent, GTK_FILE_CHOOSER_ACTION_OPEN, "Open",
      "Cancel");
  if (dialog == nullptr) {
    if (!fl_method_call_respond_error(
            method_call, "unavailable", "Failed to create file chooser dialog",
            nullptr, &respond_error)) {
      g_warning("Failed to send error response: %s", respond_error->message);
    }
    return;
  }

  g_object_ref(self);
  self->file_dialog_open = TRUE;
  const gint response = gtk_native_dialog_run(GTK_NATIVE_DIALOG(dialog));
  self->file_dialog_open = FALSE;
  g_object_unref(self);

  g_autoptr(FlValue) result = nullptr;
  const gchar* error_code = nullptr;
  g_autofree gchar* error_message = nullptr;

  if (response == GTK_RESPONSE_ACCEPT) {
    g_autofree gchar* filename =
        gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dialog));
    if (filename != nullptr) {
      g_autoptr(GError) utf8_error = nullptr;
      g_autofree gchar* utf8_path =
          g_filename_to_utf8(filename, -1, nullptr, nullptr, &utf8_error);
      if (utf8_path != nullptr) {
        result = fl_value_new_string(utf8_path);
      } else {
        error_code = "invalid_encoding";
        error_message = g_strdup(
            utf8_error != nullptr
                ? utf8_error->message
                : "Failed to convert selected file path to UTF-8");
      }
    }
  }

  gtk_native_dialog_destroy(GTK_NATIVE_DIALOG(dialog));
  g_object_unref(dialog);

  if (error_code != nullptr) {
    if (!fl_method_call_respond_error(method_call, error_code, error_message,
                                      nullptr, &respond_error)) {
      g_warning("Failed to send error response: %s", respond_error->message);
    }
    return;
  }

  if (result == nullptr) {
    result = fl_value_new_null();
  }
  if (!fl_method_call_respond_success(method_call, result, &respond_error)) {
    g_warning("Failed to send success response: %s", respond_error->message);
  }
}

static void clear_file_dialog_channel(MyApplication* self) {
  if (self->file_dialog_channel != nullptr) {
    fl_method_channel_set_method_call_handler(self->file_dialog_channel,
                                              nullptr, nullptr, nullptr);
    g_clear_object(&self->file_dialog_channel);
  }
}

// Called when first Flutter frame received.
static void first_frame_cb(MyApplication* self, FlView* view) {
  gtk_widget_show(gtk_widget_get_toplevel(GTK_WIDGET(view)));
}

// Implements GApplication::activate.
static void my_application_activate(GApplication* application) {
  MyApplication* self = MY_APPLICATION(application);

  GtkWindow* window =
      GTK_WINDOW(gtk_application_window_new(GTK_APPLICATION(application)));
  gtk_window_set_default_size(window, 520, 560);

  // If you want to use a header bar, uncomment the following lines.
  // Header bars are commonly used in GNOME based desktop environments and
  // allow additional widgets to be added to the title bar.
  // See https://docs.gtk.org/gtk3/class.HeaderBar.html
  // GtkHeaderBar* header_bar = GTK_HEADER_BAR(gtk_header_bar_new());
  // gtk_widget_show(GTK_WIDGET(header_bar));
  // gtk_header_bar_set_show_close_button(header_bar, TRUE);
  // gtk_window_set_titlebar(window, GTK_WIDGET(header_bar));

  gtk_window_set_title(window, "MeshVPN");

  g_autoptr(FlDartProject) project = fl_dart_project_new();
  fl_dart_project_set_dart_entrypoint_arguments(
      project, self->dart_entrypoint_arguments);

  FlView* view = fl_view_new(project);
  GdkRGBA background_color;
  // Background defaults to black, override it here if necessary, e.g. #00000000
  // for transparent.
  gdk_rgba_parse(&background_color, "#000000");
  fl_view_set_background_color(view, &background_color);
  gtk_widget_show(GTK_WIDGET(view));
  gtk_container_add(GTK_CONTAINER(window), GTK_WIDGET(view));

  // Show the window when Flutter renders.
  // Requires the view to be realized so we can start rendering.
  g_signal_connect_swapped(view, "first-frame", G_CALLBACK(first_frame_cb),
                           self);
  gtk_widget_realize(GTK_WIDGET(view));

  fl_register_plugins(FL_PLUGIN_REGISTRY(view));

  clear_file_dialog_channel(self);
  FlBinaryMessenger* messenger =
      fl_engine_get_binary_messenger(fl_view_get_engine(view));
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  self->file_dialog_channel = fl_method_channel_new(
      messenger, "meshvpn/file_dialog", FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(
      self->file_dialog_channel, file_dialog_method_call_cb, self, nullptr);

  gtk_widget_grab_focus(GTK_WIDGET(view));
}

// Implements GApplication::local_command_line.
static gboolean my_application_local_command_line(GApplication* application,
                                                  gchar*** arguments,
                                                  int* exit_status) {
  MyApplication* self = MY_APPLICATION(application);
  // Strip out the first argument as it is the binary name.
  self->dart_entrypoint_arguments = g_strdupv(*arguments + 1);

  g_autoptr(GError) error = nullptr;
  if (!g_application_register(application, nullptr, &error)) {
    g_warning("Failed to register: %s", error->message);
    *exit_status = 1;
    return TRUE;
  }

  g_application_activate(application);
  *exit_status = 0;

  return TRUE;
}

// Implements GApplication::startup.
static void my_application_startup(GApplication* application) {
  // MyApplication* self = MY_APPLICATION(object);

  // Perform any actions required at application startup.

  G_APPLICATION_CLASS(my_application_parent_class)->startup(application);
}

// Implements GApplication::shutdown.
static void my_application_shutdown(GApplication* application) {
  // MyApplication* self = MY_APPLICATION(object);

  // Perform any actions required at application shutdown.

  G_APPLICATION_CLASS(my_application_parent_class)->shutdown(application);
}

// Implements GObject::dispose.
static void my_application_dispose(GObject* object) {
  MyApplication* self = MY_APPLICATION(object);
  clear_file_dialog_channel(self);
  g_clear_pointer(&self->dart_entrypoint_arguments, g_strfreev);
  G_OBJECT_CLASS(my_application_parent_class)->dispose(object);
}

static void my_application_class_init(MyApplicationClass* klass) {
  G_APPLICATION_CLASS(klass)->activate = my_application_activate;
  G_APPLICATION_CLASS(klass)->local_command_line =
      my_application_local_command_line;
  G_APPLICATION_CLASS(klass)->startup = my_application_startup;
  G_APPLICATION_CLASS(klass)->shutdown = my_application_shutdown;
  G_OBJECT_CLASS(klass)->dispose = my_application_dispose;
}

static void my_application_init(MyApplication* self) {}

MyApplication* my_application_new() {
  // Set the program name to the application ID, which helps various systems
  // like GTK and desktop environments map this running application to its
  // corresponding .desktop file. This ensures better integration by allowing
  // the application to be recognized beyond its binary name.
  g_set_prgname(APPLICATION_ID);

  return MY_APPLICATION(g_object_new(my_application_get_type(),
                                     "application-id", APPLICATION_ID, "flags",
                                     G_APPLICATION_NON_UNIQUE, nullptr));
}
