package org.meshvpn.android

import org.meshvpn.android.logic.RawStatus
import org.meshvpn.core.androidvpn.Androidvpn
import org.meshvpn.core.androidvpn.Config
import org.meshvpn.core.androidvpn.EnrollResult
import org.meshvpn.core.androidvpn.Protector
import org.meshvpn.core.androidvpn.Runner
import org.meshvpn.core.androidvpn.Status

/**
 * Secret-free summary mapped from org.meshvpn.core.androidvpn.EnrollResult.
 */
data class EnrollOutcome(
    val status: String,
    val networkId: String,
    val deviceId: String,
    val seq: Long,
    val createdKey: Boolean,
)

/**
 * Parameters mapped directly onto org.meshvpn.core.androidvpn.Config.
 */
data class EngineStartConfig(
    val tunFd: Int,
    val tunName: String,
    val tunAddress: String,
    val mtu: Int,
    val dnsServer: String,
    val ipv4Only: Boolean,
    val stateDir: String,
    val cacheDir: String,
    val pathsFile: String,
    val logLevel: String,
)

/**
 * Thin wrapper around the gomobile-bound androidvpn API so lifecycle code does
 * not scatter JNI bindings across the service and UI.
 */
interface EngineBridge {
    @Throws(Exception::class)
    fun start(config: EngineStartConfig, protectFd: (Int) -> Boolean)

    @Throws(Exception::class)
    fun stop()

    fun status(): RawStatus

    @Throws(Exception::class)
    fun generateKey(stateDir: String, force: Boolean): String

    @Throws(Exception::class)
    fun enroll(stateDir: String, invite: String, force: Boolean, timeoutSeconds: Long): EnrollOutcome

    @Throws(Exception::class)
    fun installBundle(stateDir: String, raw: ByteArray): Long
}

class GomobileEngineBridge(
    private val runner: Runner = Androidvpn.newRunner(),
) : EngineBridge {

    @Throws(Exception::class)
    override fun start(config: EngineStartConfig, protectFd: (Int) -> Boolean) {
        val goConfig = Config()
        // Explicit Java setter calls avoid Kotlin acronym decapitalization ambiguities
        // on gomobile-generated names (TunFD, MTU, DNSServer, IPv4Only).
        goConfig.setTunFD(config.tunFd)
        goConfig.setTunName(config.tunName)
        goConfig.setTunAddress(config.tunAddress)
        goConfig.setMTU(config.mtu)
        goConfig.setDNSServer(config.dnsServer)
        goConfig.setIPv4Only(config.ipv4Only)
        goConfig.setStateDir(config.stateDir)
        goConfig.setCacheDir(config.cacheDir)
        goConfig.setPathsFile(config.pathsFile)
        goConfig.setLogLevel(config.logLevel)

        val protector = object : Protector {
            override fun protect(fd: Int) {
                if (!protectFd(fd)) {
                    // Throwing maps back to a non-nil Go error so outbound sockets fail closed.
                    throw IllegalStateException("VpnService.protect failed for fd $fd")
                }
            }
        }
        runner.start(goConfig, protector)
    }

    @Throws(Exception::class)
    override fun stop() {
        runner.stop()
    }

    override fun status(): RawStatus {
        val st: Status = runner.status() ?: return RawStatus(state = "stopped", running = false)
        return RawStatus(
            state = st.getState().orEmpty(),
            running = st.getRunning(),
            pathId = st.getPathID().orEmpty(),
            server = st.getServer().orEmpty(),
            exit = st.getExit().orEmpty(),
            transport = st.getTransport().orEmpty(),
            pathState = st.getPathState().orEmpty(),
            lastError = st.getLastError().orEmpty(),
            bundleSeq = st.getBundleSeq(),
            uptimeSeconds = st.getUptimeSeconds(),
            droppedEvents = st.getDroppedEvents(),
        )
    }

    @Throws(Exception::class)
    override fun generateKey(stateDir: String, force: Boolean): String {
        return Androidvpn.generateKey(stateDir, force)
    }

    @Throws(Exception::class)
    override fun enroll(stateDir: String, invite: String, force: Boolean, timeoutSeconds: Long): EnrollOutcome {
        val res: EnrollResult = Androidvpn.enroll(stateDir, invite, force, timeoutSeconds)
            ?: throw IllegalStateException("enroll returned empty result")
        return EnrollOutcome(
            status = res.getStatus().orEmpty(),
            networkId = res.getNetworkID().orEmpty(),
            deviceId = res.getDeviceID().orEmpty(),
            seq = res.getSeq(),
            createdKey = res.getCreatedKey(),
        )
    }

    @Throws(Exception::class)
    override fun installBundle(stateDir: String, raw: ByteArray): Long {
        return Androidvpn.installBundle(stateDir, raw)
    }
}
