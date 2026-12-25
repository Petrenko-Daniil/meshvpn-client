package org.meshvpn.android

import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.ServiceCompat
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import org.meshvpn.android.logic.ConnectPlan
import org.meshvpn.android.logic.KillSwitchAction
import org.meshvpn.android.logic.KillSwitchMachine
import org.meshvpn.android.logic.LockdownStatus
import org.meshvpn.android.logic.RawStatus
import org.meshvpn.android.logic.StatusMapper
import org.meshvpn.android.logic.TunConfigValidator
import org.meshvpn.android.logic.UiStatus
import org.meshvpn.android.logic.VpnState
import org.meshvpn.android.logic.evaluateLockdown
import org.meshvpn.android.logic.planConnect
import org.meshvpn.android.logic.sanitizeEnrollError

/**
 * Android VpnService wrapping the gomobile-bound androidvpn.Runner API.
 *
 * Fail-closed behaviour:
 * - Never calls Builder.allowBypass() or Builder.allowFamily(AF_INET6).
 * - Never excludes this app via addDisallowedApplication(); only outbound engine
 *   sockets passed to Protector.protect(fd) bypass the TUN.
 * - Routes 0.0.0.0/0 and ::/0 into the TUN and sets DNS to a subnet address
 *   (default 198.18.0.3) hijacked inside the tunnel by sing-box.
 * - Keeps the established TUN fd open (ERROR_LOCKED) on runner start failure or
 *   runtime error until the user explicitly disconnects or Android calls onRevoke().
 * - Process death, force-stop, pre-connect startup, and onRevoke() can only be
 *   kept fail-closed by the user enabling Android's Always-on VPN with
 *   "Block connections without VPN" (see android/README.md).
 */
class MeshVpnService : VpnService() {

    private val lifecycleExec = Executors.newSingleThreadExecutor()
    private val pollExec = Executors.newSingleThreadScheduledExecutor()
    private val stateLock = Any()
    private val killSwitch = KillSwitchMachine()
    private val generation = AtomicLong(0L)

    private lateinit var storage: ConfigStorage
    private lateinit var networkMonitor: NetworkChangeMonitor

    private var bridge: EngineBridge = GomobileEngineBridge()
    private var tunPfd: ParcelFileDescriptor? = null
    private var pollFuture: ScheduledFuture<*>? = null

    override fun onCreate() {
        super.onCreate()
        storage = ConfigStorage(this)
        networkMonitor = NetworkChangeMonitor(this) { networks ->
            // Passing an empty array (not null) tells Android there is no physical
            // transport available instead of falling back to the system default.
            setUnderlyingNetworks(networks)
        }
        ServiceNotifier.ensureChannel(this)
        publishStatus(RawStatus(state = "stopped", running = false), holdLocked = false)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Call startForeground immediately to satisfy Android 8+/14+ FGS timing.
        val initial = RuntimeStateStore.current()
        promoteForeground(initial)

        val action = intent?.action
        when (action) {
            ACTION_DISCONNECT -> {
                disconnectAsync(revoked = false)
                return START_NOT_STICKY
            }
            // null intent or android.net.VpnService is how the OS starts Always-on VPN.
            null, SERVICE_INTERFACE, ACTION_CONNECT -> {
                connectAsync()
                return START_STICKY
            }
            else -> {
                return START_NOT_STICKY
            }
        }
    }

    override fun onRevoke() {
        // OS has already torn down the VPN interface; stop the Go runner and close
        // our copy of the fd cleanly. Cannot hold TUN open after revoke.
        disconnectAsync(revoked = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        stopPolling()
        networkMonitor.stop()
        try {
            bridge.stop()
        } catch (_: Exception) {
            // Best effort during process teardown.
        }
        closeTun()
        lifecycleExec.shutdownNow()
        pollExec.shutdownNow()
        super.onDestroy()
    }

    private fun connectAsync() {
        val gen = generation.incrementAndGet()
        val startUi = StatusMapper.map(
            RawStatus(state = "starting", running = false),
            holdLocked = false,
            lockdownStatus = currentLockdownStatus(),
        )
        RuntimeStateStore.update(startUi)
        promoteForeground(startUi)

        lifecycleExec.execute {
            runConnect(gen)
        }
    }

    private fun runConnect(gen: Long) {
        if (generation.get() != gen) return

        // Stop any previous Go session cleanly before establishing or re-using TUN.
        try {
            bridge.stop()
        } catch (_: Exception) {
            // Ignored; validated below when restarting.
        }
        if (generation.get() != gen) return

        val tunCfg = TunConfigValidator.validate().getOrElse { err ->
            failConnect(err.message ?: "invalid TUN configuration")
            return
        }

        try {
            storage.ensureDirs()
        } catch (_: IOException) {
            failConnect("failed to prepare state directory")
            return
        }

        val tunAlreadyOpen = synchronized(stateLock) { tunPfd != null }
        val plan = planConnect(
            hasPathsFile = storage.pathsFile.isFile,
            pathsFilePath = storage.pathsFile.absolutePath,
            hasActiveBundle = storage.hasCompleteActiveBundle(),
            pendingInvite = storage.readPendingInvite(),
            tunAlreadyOpen = tunAlreadyOpen,
            noConfigMessage = getString(R.string.msg_no_config_before_connect),
            tunLockedInviteMessage = getString(R.string.msg_enroll_blocked_tun_locked),
        )

        val pathsFileArg = when (plan) {
            is ConnectPlan.UsePathsFile -> plan.path
            ConnectPlan.UseActiveBundle -> ""
            is ConnectPlan.EnrollAndConnect -> {
                // Enrollment runs strictly before establishTun() so no invite
                // traffic depends on an unconfigured tunnel.
                try {
                    bridge.enroll(
                        stateDir = storage.stateDir.absolutePath,
                        invite = plan.invite.normalizedJson,
                        force = false,
                        timeoutSeconds = ENROLL_TIMEOUT_SECONDS,
                    )
                } catch (e: Exception) {
                    if (generation.get() != gen) return
                    val errMsg = sanitizeEnrollError(
                        rawMessage = e.message,
                        secrets = listOf(plan.invite.normalizedJson),
                    )
                    failWithoutTun(errMsg)
                    return
                }
                storage.clearPendingInvite()
                if (generation.get() != gen) return
                ""
            }
            is ConnectPlan.Fail -> {
                failConnect(plan.reason)
                return
            }
        }

        val pfd = synchronized(stateLock) {
            if (generation.get() != gen) return
            killSwitch.onStartRequested()
            val existing = tunPfd
            if (existing != null) {
                existing
            } else {
                establishTun(tunCfg)?.also { established ->
                    tunPfd = established
                    killSwitch.onTunEstablished()
                }
            }
        }

        if (pfd == null) {
            val action = synchronized(stateLock) { killSwitch.onTunEstablishFailed() }
            if (action == KillSwitchAction.STOP_WITHOUT_TUN) {
                failWithoutTun("VpnService.Builder.establish() returned null")
            }
            return
        }

        if (generation.get() != gen) return

        networkMonitor.start()

        val engineCfg = EngineStartConfig(
            tunFd = pfd.fd,
            tunName = tunCfg.tunName,
            tunAddress = tunCfg.tunAddressCidr,
            mtu = tunCfg.mtu,
            dnsServer = tunCfg.dnsUpstream,
            ipv4Only = tunCfg.ipv4Only,
            stateDir = storage.stateDir.absolutePath,
            cacheDir = storage.cacheDir.absolutePath,
            pathsFile = pathsFileArg,
            logLevel = tunCfg.logLevel,
        )

        try {
            bridge.start(engineCfg) { fd ->
                protect(fd)
            }
        } catch (e: Exception) {
            if (generation.get() != gen) return
            val errMsg = StatusMapper.sanitizeError(e.message ?: "engine start failed")
            enterHoldLocked(errMsg)
            return
        }

        if (generation.get() != gen) {
            // A disconnect arrived while Start() was finishing; shut down immediately.
            try {
                bridge.stop()
            } catch (_: Exception) {
                // Best effort.
            }
            return
        }

        synchronized(stateLock) {
            killSwitch.onRunnerStarted()
        }
        startPolling()
        pollOnce()
    }

    private fun establishTun(cfg: TunConfigValidator.ValidatedTunConfig): ParcelFileDescriptor? {
        return try {
            val builder = Builder()
                .setSession(cfg.tunName.ifEmpty { "MeshVPN" })
                .addAddress(cfg.tunHostIp, cfg.prefixLength)
                .addRoute("0.0.0.0", 0)
                // Capture IPv6 into the TUN so it cannot bypass the tunnel when
                // IPv4Only is enabled; allowFamily(AF_INET6) is intentionally omitted.
                .addRoute("::", 0)
                .addDnsServer(cfg.tunDnsServer)
                .setBlocking(false)

            if (cfg.mtu > 0) {
                builder.setMtu(cfg.mtu)
            }
            // allowBypass() and addDisallowedApplication() are intentionally not called.
            // Do not call allowFamily(OsConstants.AF_INET6) while IPv4Only is active.
            builder.establish()
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: IllegalStateException) {
            null
        }
    }

    private fun disconnectAsync(revoked: Boolean) {
        val gen = generation.incrementAndGet()
        stopPolling()

        val targetState = if (revoked) "revoked" else "stopping"
        publishStatus(RawStatus(state = targetState, running = false), holdLocked = false)

        // Call bridge.stop() immediately (outside lifecycleExec) because Go
        // Runner.Stop() is safe to call concurrently to cancel an in-flight Start().
        Executors.newSingleThreadExecutor().let { stopper ->
            stopper.execute {
                try {
                    bridge.stop()
                } catch (_: Exception) {
                    // Continue tearing down OS tunnel on explicit disconnect / revoke.
                } finally {
                    stopper.shutdown()
                }
                lifecycleExec.execute {
                    if (generation.get() != gen) return@execute
                    networkMonitor.stop()
                    synchronized(stateLock) {
                        if (revoked) {
                            killSwitch.onRevoked()
                        } else {
                            killSwitch.onUserDisconnect()
                        }
                    }
                    closeTun()
                    val finalState = if (revoked) "revoked" else "stopped"
                    val finalUi = publishStatus(
                        RawStatus(state = finalState, running = false),
                        holdLocked = false,
                    )
                    ServiceNotifier.update(this, finalUi)
                    val stopMode = if (revoked) {
                        ServiceCompat.STOP_FOREGROUND_DETACH
                    } else {
                        ServiceCompat.STOP_FOREGROUND_REMOVE
                    }
                    ServiceCompat.stopForeground(this, stopMode)
                    stopSelf()
                }
            }
        }
    }

    private fun enterHoldLocked(errorMessage: String) {
        stopPolling()
        val action = synchronized(stateLock) { killSwitch.onRunnerStartFailed() }
        val holdLocked = action == KillSwitchAction.HOLD_TUN_LOCKED
        val ui = publishStatus(
            RawStatus(state = "error", running = false, lastError = errorMessage),
            holdLocked = holdLocked,
        )
        ServiceNotifier.update(this, ui)
    }

    private fun failConnect(errorMessage: String) {
        val hasTun = synchronized(stateLock) { tunPfd != null }
        if (hasTun) {
            // Keep an already-established TUN blackhole open across failed retries.
            enterHoldLocked(errorMessage)
        } else {
            failWithoutTun(errorMessage)
        }
    }

    private fun failWithoutTun(errorMessage: String) {
        stopPolling()
        networkMonitor.stop()
        val ui = publishStatus(
            RawStatus(state = "error", running = false, lastError = errorMessage),
            holdLocked = false,
        )
        ServiceNotifier.update(this, ui)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_DETACH)
        stopSelf()
    }

    private fun startPolling() {
        stopPolling()
        pollFuture = pollExec.scheduleWithFixedDelay(
            { pollOnce() },
            0L,
            POLL_INTERVAL_SECONDS,
            TimeUnit.SECONDS,
        )
    }

    private fun stopPolling() {
        pollFuture?.cancel(false)
        pollFuture = null
    }

    private fun pollOnce() {
        val raw = try {
            bridge.status()
        } catch (e: Exception) {
            RawStatus(state = "error", running = false, lastError = e.message.orEmpty())
        }

        val holdLocked = if (raw.state == "error") {
            val action = synchronized(stateLock) { killSwitch.onRunnerError() }
            if (action == KillSwitchAction.HOLD_TUN_LOCKED) {
                stopPolling()
                true
            } else {
                synchronized(stateLock) { killSwitch.snapshot.holdLocked }
            }
        } else {
            synchronized(stateLock) { killSwitch.snapshot.holdLocked }
        }

        val ui = publishStatus(raw, holdLocked = holdLocked)
        ServiceNotifier.update(this, ui)
    }

    private fun publishStatus(raw: RawStatus, holdLocked: Boolean): UiStatus {
        val ui = StatusMapper.map(
            raw = raw,
            holdLocked = holdLocked,
            lockdownStatus = currentLockdownStatus(),
        )
        RuntimeStateStore.update(ui)
        return ui
    }

    private fun currentLockdownStatus(): LockdownStatus {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            evaluateLockdown(
                apiLevel = Build.VERSION.SDK_INT,
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
            )
        } else {
            LockdownStatus.UNKNOWN
        }
    }

    private fun promoteForeground(status: UiStatus) {
        val notification = ServiceNotifier.build(this, status)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceCompat.startForeground(
                this,
                ServiceNotifier.NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(ServiceNotifier.NOTIFICATION_ID, notification)
        }
    }

    private fun closeTun() {
        val pfd = synchronized(stateLock) {
            tunPfd.also { tunPfd = null }
        }
        if (pfd != null) {
            try {
                pfd.close()
            } catch (_: IOException) {
                // Best effort on teardown.
            }
        }
    }

    companion object {
        const val ACTION_CONNECT = "org.meshvpn.android.action.CONNECT"
        const val ACTION_DISCONNECT = "org.meshvpn.android.action.DISCONNECT"
        private const val POLL_INTERVAL_SECONDS = 1L
        private const val ENROLL_TIMEOUT_SECONDS = 30L
    }
}
