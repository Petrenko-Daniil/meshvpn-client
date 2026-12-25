package org.meshvpn.android.logic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KillSwitchStateTest {
    @Test
    fun evaluatesLockdownAcrossApiLevels() {
        assertEquals(LockdownStatus.UNKNOWN, evaluateLockdown(28, true, true))
        assertEquals(LockdownStatus.UNKNOWN, evaluateLockdown(34, null, true))
        assertEquals(LockdownStatus.UNKNOWN, evaluateLockdown(34, true, null))
        assertEquals(LockdownStatus.ACTIVE, evaluateLockdown(29, true, true))
        assertEquals(LockdownStatus.ALWAYS_ON_ONLY, evaluateLockdown(34, true, false))
        assertEquals(LockdownStatus.OFF, evaluateLockdown(34, false, false))
    }

    @Test
    fun holdsTunOpenOnRunnerStartFailure() {
        val m = KillSwitchMachine()
        assertEquals(KillSwitchAction.ESTABLISH_TUN_AND_START, m.onStartRequested())
        m.onTunEstablished()
        assertTrue(m.snapshot.tunOpen)

        assertEquals(KillSwitchAction.HOLD_TUN_LOCKED, m.onRunnerStartFailed())
        assertTrue(m.snapshot.tunOpen)
        assertTrue(m.snapshot.holdLocked)
        assertEquals(VpnState.ERROR_LOCKED, m.snapshot.state)

        // Only explicit disconnect releases the TUN blackhole.
        assertEquals(KillSwitchAction.STOP_RUNNER_AND_CLOSE_TUN, m.onUserDisconnect())
        assertFalse(m.snapshot.tunOpen)
        assertFalse(m.snapshot.holdLocked)
        assertEquals(VpnState.STOPPED, m.snapshot.state)
    }

    @Test
    fun holdsTunOpenOnRuntimeErrorUntilRevoked() {
        val m = KillSwitchMachine()
        m.onStartRequested()
        m.onTunEstablished()
        m.onRunnerStarted()

        assertEquals(KillSwitchAction.HOLD_TUN_LOCKED, m.onRunnerError())
        assertTrue(m.snapshot.tunOpen)
        assertTrue(m.snapshot.holdLocked)
        assertEquals(VpnState.ERROR_LOCKED, m.snapshot.state)

        assertEquals(KillSwitchAction.STOP_RUNNER_AND_CLOSE_TUN, m.onRevoked())
        assertFalse(m.snapshot.tunOpen)
        assertFalse(m.snapshot.holdLocked)
        assertEquals(VpnState.REVOKED, m.snapshot.state)
    }

    @Test
    fun stopsWithoutTunWhenEstablishFails() {
        val m = KillSwitchMachine()
        m.onStartRequested()
        assertEquals(KillSwitchAction.STOP_WITHOUT_TUN, m.onTunEstablishFailed())
        assertFalse(m.snapshot.tunOpen)
        assertFalse(m.snapshot.holdLocked)
        assertEquals(VpnState.ERROR_LOCKED, m.snapshot.state)
    }
}
