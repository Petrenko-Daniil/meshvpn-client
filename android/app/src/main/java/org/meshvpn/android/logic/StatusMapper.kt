package org.meshvpn.android.logic

/**
 * Pure Kotlin representation and mapping of androidvpn.Status.
 */
enum class VpnState {
    STOPPED,
    STARTING,
    CONNECTING,
    CONNECTED,
    DEGRADED,
    NO_PATH,
    STOPPING,
    ERROR_LOCKED,
    REVOKED,
}

data class RawStatus(
    val state: String = "stopped",
    val running: Boolean = false,
    val pathId: String = "",
    val server: String = "",
    val exit: String = "",
    val transport: String = "",
    val pathState: String = "",
    val lastError: String = "",
    val bundleSeq: Long = 0L,
    val uptimeSeconds: Long = 0L,
    val droppedEvents: Long = 0L,
)

data class UiStatus(
    val state: VpnState = VpnState.STOPPED,
    val running: Boolean = false,
    val holdLocked: Boolean = false,
    val pathId: String = "",
    val server: String = "",
    val exit: String = "",
    val transport: String = "",
    val pathState: String = "",
    val lastError: String = "",
    val bundleSeq: Long = 0L,
    val uptimeSeconds: Long = 0L,
    val droppedEvents: Long = 0L,
    val lockdownStatus: LockdownStatus = LockdownStatus.UNKNOWN,
)

object StatusMapper {
    const val MAX_ERROR_LEN = 512

    fun map(raw: RawStatus, holdLocked: Boolean, lockdownStatus: LockdownStatus): UiStatus {
        val state = mapState(raw.state, holdLocked)
        return UiStatus(
            state = state,
            running = raw.running,
            holdLocked = holdLocked,
            pathId = raw.pathId,
            server = raw.server,
            exit = raw.exit,
            transport = raw.transport,
            pathState = raw.pathState,
            lastError = sanitizeError(raw.lastError),
            bundleSeq = maxOf(0L, raw.bundleSeq),
            uptimeSeconds = maxOf(0L, raw.uptimeSeconds),
            droppedEvents = maxOf(0L, raw.droppedEvents),
            lockdownStatus = lockdownStatus,
        )
    }

    fun mapState(rawState: String, holdLocked: Boolean): VpnState {
        if (holdLocked && (rawState == "error" || rawState == "stopped" || rawState.isEmpty())) {
            return VpnState.ERROR_LOCKED
        }
        return when (rawState) {
            "starting" -> VpnState.STARTING
            "connecting" -> VpnState.CONNECTING
            "connected" -> VpnState.CONNECTED
            "degraded" -> VpnState.DEGRADED
            "no_path" -> VpnState.NO_PATH
            "stopping" -> VpnState.STOPPING
            "error" -> VpnState.ERROR_LOCKED
            "revoked" -> VpnState.REVOKED
            else -> VpnState.STOPPED
        }
    }

    fun sanitizeError(raw: String?, maxLen: Int = MAX_ERROR_LEN): String {
        if (raw.isNullOrBlank()) return ""
        val collapsed = raw.trim().replace(Regex("\\s+"), " ")
        return if (collapsed.length > maxLen) collapsed.substring(0, maxLen) else collapsed
    }

    fun formatUptime(seconds: Long): String {
        val safe = maxOf(0L, seconds)
        val h = safe / 3600
        val m = (safe % 3600) / 60
        val s = safe % 60
        return if (h > 0) {
            String.format("%d:%02d:%02d", h, m, s)
        } else {
            String.format("%d:%02d", m, s)
        }
    }
}
