package org.meshvpn.android

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.meshvpn.android.logic.ImportValidator
import org.meshvpn.android.logic.LockdownStatus
import org.meshvpn.android.logic.StatusMapper
import org.meshvpn.android.logic.UiStatus
import org.meshvpn.android.logic.VpnState

class MainActivity : AppCompatActivity() {

    private lateinit var storage: ConfigStorage

    private lateinit var statusTitle: TextView
    private lateinit var statusDetails: TextView
    private lateinit var statusError: TextView
    private lateinit var killSwitchText: TextView
    private lateinit var configSummary: TextView
    private lateinit var feedbackText: TextView
    private lateinit var btnConnect: Button
    private lateinit var btnDisconnect: Button
    private lateinit var btnClearPaths: Button

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService(MeshVpnService.ACTION_CONNECT)
        } else {
            showFeedback(getString(R.string.msg_vpn_permission_denied))
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        // Foreground VPN service still starts even if notification permission is denied.
    }

    private val importFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            handleImportedFile(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        storage = ConfigStorage(this)

        statusTitle = findViewById(R.id.statusTitle)
        statusDetails = findViewById(R.id.statusDetails)
        statusError = findViewById(R.id.statusError)
        killSwitchText = findViewById(R.id.killSwitchText)
        configSummary = findViewById(R.id.configSummary)
        feedbackText = findViewById(R.id.feedbackText)
        btnConnect = findViewById(R.id.btnConnect)
        btnDisconnect = findViewById(R.id.btnDisconnect)
        btnClearPaths = findViewById(R.id.btnClearPaths)

        btnConnect.setOnClickListener { onConnectClicked() }
        btnDisconnect.setOnClickListener { startVpnService(MeshVpnService.ACTION_DISCONNECT) }
        findViewById<Button>(R.id.btnOpenVpnSettings).setOnClickListener { openVpnSettings() }
        findViewById<Button>(R.id.btnImportFile).setOnClickListener {
            importFileLauncher.launch(arrayOf("*/*"))
        }
        findViewById<Button>(R.id.btnImportInvite).setOnClickListener { showInviteDialog() }
        btnClearPaths.setOnClickListener {
            storage.clearPathsFile()
            refreshConfigSummary()
            showFeedback(getString(R.string.msg_paths_cleared))
        }

        requestNotificationPermissionIfNeeded()

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                RuntimeStateStore.status.collect { status ->
                    renderStatus(status)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshConfigSummary()
    }

    private fun onConnectClicked() {
        if (!storage.summary().canConnect()) {
            showFeedback(getString(R.string.msg_no_config_before_connect))
            return
        }
        val consentIntent = VpnService.prepare(this)
        if (consentIntent != null) {
            vpnConsentLauncher.launch(consentIntent)
        } else {
            startVpnService(MeshVpnService.ACTION_CONNECT)
        }
    }

    private fun startVpnService(action: String) {
        val intent = Intent(this, MeshVpnService::class.java).apply {
            this.action = action
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun openVpnSettings() {
        try {
            startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        } catch (_: Exception) {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    private fun handleImportedFile(uri: Uri) {
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                storage.importDocument(uri)
            }
            refreshConfigSummary()
            when (result) {
                ConfigStorage.FileImportResult.PathsSaved -> {
                    showFeedback(getString(R.string.msg_import_paths_ok))
                }
                is ConfigStorage.FileImportResult.BundleInstalled -> {
                    showFeedback(getString(R.string.msg_import_bundle_installed, result.seq))
                }
                is ConfigStorage.FileImportResult.InviteSaved -> {
                    showFeedback(getString(R.string.msg_import_invite_saved))
                }
                is ConfigStorage.FileImportResult.Failed -> {
                    showFeedback(getString(R.string.msg_import_error, result.reason))
                }
            }
        }
    }

    private fun showInviteDialog() {
        val input = EditText(this).apply {
            hint = getString(R.string.dialog_invite_hint)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minLines = 3
            maxLines = 8
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.dialog_invite_title)
            .setView(input)
            .setPositiveButton(R.string.dialog_ok) { _, _ ->
                val raw = input.text?.toString().orEmpty()
                lifecycleScope.launch {
                    val res = withContext(Dispatchers.IO) {
                        storage.savePendingInvite(raw)
                    }
                    refreshConfigSummary()
                    res.fold(
                        onSuccess = {
                            showFeedback(getString(R.string.msg_import_invite_saved))
                        },
                        onFailure = { err ->
                            val msg = ImportValidator.redactSecret(
                                err.message ?: "invalid invite",
                                listOf(raw),
                            )
                            showFeedback(getString(R.string.msg_import_error, msg))
                        },
                    )
                }
            }
            .setNegativeButton(R.string.dialog_cancel, null)
            .show()
    }

    private fun refreshConfigSummary() {
        val s = storage.summary()
        val lines = mutableListOf<String>()
        if (s.hasActiveBundle) {
            lines.add(getString(R.string.config_active_bundle))
        }
        if (s.hasPathsFile) {
            lines.add(getString(R.string.config_paths_file, storage.pathsFile.name))
        }
        if (s.hasStagedBundle) {
            lines.add(getString(R.string.config_staged_bundle))
        }
        s.pendingInvite?.let { inv ->
            lines.add(
                getString(
                    R.string.config_pending_invite,
                    inv.networkIdPrefix,
                    inv.deviceIdPrefix,
                    inv.authorityCount,
                )
            )
        }
        configSummary.text = if (lines.isEmpty()) {
            getString(R.string.config_none)
        } else {
            lines.joinToString("\n\n")
        }
        btnClearPaths.visibility = if (s.hasPathsFile) View.VISIBLE else View.GONE
    }

    private fun renderStatus(status: UiStatus) {
        val (titleRes, colorRes) = when (status.state) {
            VpnState.STOPPED -> R.string.status_stopped to R.color.state_stopped
            VpnState.STARTING -> R.string.status_starting to R.color.state_connecting
            VpnState.CONNECTING -> R.string.status_connecting to R.color.state_connecting
            VpnState.CONNECTED -> R.string.status_connected to R.color.state_connected
            VpnState.DEGRADED -> R.string.status_degraded to R.color.state_degraded
            VpnState.NO_PATH -> R.string.status_no_path to R.color.state_error
            VpnState.STOPPING -> R.string.status_stopping to R.color.state_connecting
            VpnState.ERROR_LOCKED -> R.string.status_error to R.color.state_error
            VpnState.REVOKED -> R.string.status_revoked to R.color.state_error
        }
        statusTitle.setText(titleRes)
        statusTitle.setTextColor(ContextCompat.getColor(this, colorRes))

        val none = getString(R.string.detail_none)
        statusDetails.text = listOf(
            getString(R.string.detail_server, status.server.ifEmpty { none }),
            getString(R.string.detail_exit, status.exit.ifEmpty { none }),
            getString(R.string.detail_transport, status.transport.ifEmpty { none }),
            getString(R.string.detail_path_state, status.pathState.ifEmpty { none }),
            getString(R.string.detail_bundle_seq, status.bundleSeq),
            getString(R.string.detail_uptime, StatusMapper.formatUptime(status.uptimeSeconds)),
            getString(R.string.detail_dropped, status.droppedEvents),
        ).joinToString("\n")

        if (status.lastError.isNotEmpty()) {
            statusError.visibility = View.VISIBLE
            statusError.text = getString(R.string.detail_error, status.lastError)
        } else {
            statusError.visibility = View.GONE
            statusError.text = ""
        }

        killSwitchText.setText(
            when (status.lockdownStatus) {
                LockdownStatus.ACTIVE -> R.string.killswitch_active
                LockdownStatus.ALWAYS_ON_ONLY -> R.string.killswitch_always_on_only
                LockdownStatus.OFF -> R.string.killswitch_off
                LockdownStatus.UNKNOWN -> R.string.killswitch_unknown
            }
        )

        val activeOrLocked = status.state != VpnState.STOPPED && status.state != VpnState.REVOKED
        btnConnect.isEnabled = !activeOrLocked || status.state == VpnState.ERROR_LOCKED
        btnDisconnect.isEnabled = activeOrLocked
    }

    private fun showFeedback(message: String) {
        feedbackText.visibility = View.VISIBLE
        feedbackText.text = message
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
}
