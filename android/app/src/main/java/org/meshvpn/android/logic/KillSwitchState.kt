package org.meshvpn.android.logic

/**
 * Pure Kotlin state machine for MeshVpnService fail-closed kill-switch policy.
 *
 * Design rule: once the app has established a TUN interface, any unexpected
 * failure (runner start failure or runtime error) keeps the TUN fd open as a
 * blackhole (ERROR_LOCKED) until the user explicitly disconnects or the OS
 * revokes VPN consent via onRevoke().
 */
enum class LockdownStatus {
    /** API 29+: both isAlwaysOn and isLockdownEnabled are true. */
    ACTIVE,

    /** API 29+: isAlwaysOn is true, isLockdownEnabled is false. */
    ALWAYS_ON_ONLY,

    /** API 29+: isAlwaysOn is false. */
    OFF,

    /** Pre-API 29 or service has not reported status yet. */
    UNKNOWN,
}

fun evaluateLockdown(
    apiLevel: Int,
    isAlwaysOn: Boolean?,
    isLockdownEnabled: Boolean?,
): LockdownStatus {
    if (apiLevel < 29 || isAlwaysOn == null || isLockdownEnabled == null) {
        return LockdownStatus.UNKNOWN
    }
    return when {
        isAlwaysOn && isLockdownEnabled -> LockdownStatus.ACTIVE
        isAlwaysOn -> LockdownStatus.ALWAYS_ON_ONLY
        else -> LockdownStatus.OFF
    }
}

enum class KillSwitchAction {
    ESTABLISH_TUN_AND_START,
    HOLD_TUN_LOCKED,
    STOP_RUNNER_AND_CLOSE_TUN,
    STOP_WITHOUT_TUN,
    NO_OP,
}

data class KillSwitchSnapshot(
    val tunOpen: Boolean = false,
    val holdLocked: Boolean = false,
    val state: VpnState = VpnState.STOPPED,
)

class KillSwitchMachine(
    initial: KillSwitchSnapshot = KillSwitchSnapshot(),
) {
    var snapshot: KillSwitchSnapshot = initial
        private set

    fun onStartRequested(): KillSwitchAction {
        snapshot = snapshot.copy(state = VpnState.STARTING, holdLocked = false)
        return KillSwitchAction.ESTABLISH_TUN_AND_START
    }

    fun onTunEstablished() {
        snapshot = snapshot.copy(tunOpen = true, state = VpnState.STARTING)
    }

    fun onTunEstablishFailed(): KillSwitchAction {
        snapshot = KillSwitchSnapshot(
            tunOpen = false,
            holdLocked = false,
            state = VpnState.ERROR_LOCKED,
        )
        return KillSwitchAction.STOP_WITHOUT_TUN
    }

    fun onRunnerStarted() {
        snapshot = snapshot.copy(
            tunOpen = true,
            holdLocked = false,
            state = VpnState.CONNECTING,
        )
    }

    fun onRunnerStartFailed(): KillSwitchAction {
        return if (snapshot.tunOpen) {
            snapshot = snapshot.copy(holdLocked = true, state = VpnState.ERROR_LOCKED)
            KillSwitchAction.HOLD_TUN_LOCKED
        } else {
            snapshot = snapshot.copy(holdLocked = false, state = VpnState.ERROR_LOCKED)
            KillSwitchAction.STOP_WITHOUT_TUN
        }
    }

    fun onRunnerError(): KillSwitchAction {
        return if (snapshot.tunOpen) {
            snapshot = snapshot.copy(holdLocked = true, state = VpnState.ERROR_LOCKED)
            KillSwitchAction.HOLD_TUN_LOCKED
        } else {
            KillSwitchAction.NO_OP
        }
    }

    fun onUserDisconnect(): KillSwitchAction {
        snapshot = KillSwitchSnapshot(
            tunOpen = false,
            holdLocked = false,
            state = VpnState.STOPPED,
        )
        return KillSwitchAction.STOP_RUNNER_AND_CLOSE_TUN
    }

    fun onRevoked(): KillSwitchAction {
        snapshot = KillSwitchSnapshot(
            tunOpen = false,
            holdLocked = false,
            state = VpnState.REVOKED,
        )
        return KillSwitchAction.STOP_RUNNER_AND_CLOSE_TUN
    }
}
