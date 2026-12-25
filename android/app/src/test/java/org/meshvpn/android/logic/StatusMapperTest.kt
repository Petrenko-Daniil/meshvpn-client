package org.meshvpn.android.logic

import org.junit.Assert.assertEquals
import org.junit.Test

class StatusMapperTest {
    @Test
    fun mapsAllKnownRunnerStates() {
        assertEquals(VpnState.STOPPED, StatusMapper.mapState("stopped", holdLocked = false))
        assertEquals(VpnState.STARTING, StatusMapper.mapState("starting", holdLocked = false))
        assertEquals(VpnState.CONNECTING, StatusMapper.mapState("connecting", holdLocked = false))
        assertEquals(VpnState.CONNECTED, StatusMapper.mapState("connected", holdLocked = false))
        assertEquals(VpnState.DEGRADED, StatusMapper.mapState("degraded", holdLocked = false))
        assertEquals(VpnState.NO_PATH, StatusMapper.mapState("no_path", holdLocked = false))
        assertEquals(VpnState.STOPPING, StatusMapper.mapState("stopping", holdLocked = false))
        assertEquals(VpnState.ERROR_LOCKED, StatusMapper.mapState("error", holdLocked = false))
        assertEquals(VpnState.REVOKED, StatusMapper.mapState("revoked", holdLocked = false))
        assertEquals(VpnState.STOPPED, StatusMapper.mapState("unexpected", holdLocked = false))
    }

    @Test
    fun holdLockedOverridesStoppedOrError() {
        assertEquals(VpnState.ERROR_LOCKED, StatusMapper.mapState("stopped", holdLocked = true))
        assertEquals(VpnState.ERROR_LOCKED, StatusMapper.mapState("error", holdLocked = true))
        assertEquals(VpnState.ERROR_LOCKED, StatusMapper.mapState("", holdLocked = true))
    }

    @Test
    fun sanitizesErrorsAndClampsNegativeCounters() {
        val raw = RawStatus(
            state = "connected",
            running = true,
            lastError = "  line 1\n\n  line\t2  ",
            bundleSeq = -5L,
            uptimeSeconds = -1L,
            droppedEvents = -3L,
        )
        val ui = StatusMapper.map(raw, holdLocked = false, lockdownStatus = LockdownStatus.ACTIVE)
        assertEquals("line 1 line 2", ui.lastError)
        assertEquals(0L, ui.bundleSeq)
        assertEquals(0L, ui.uptimeSeconds)
        assertEquals(0L, ui.droppedEvents)
        assertEquals(LockdownStatus.ACTIVE, ui.lockdownStatus)

        val longErr = "x".repeat(StatusMapper.MAX_ERROR_LEN + 50)
        assertEquals(StatusMapper.MAX_ERROR_LEN, StatusMapper.sanitizeError(longErr).length)
    }

    @Test
    fun formatsUptime() {
        assertEquals("0:00", StatusMapper.formatUptime(-10))
        assertEquals("0:42", StatusMapper.formatUptime(42))
        assertEquals("5:03", StatusMapper.formatUptime(303))
        assertEquals("2:01:09", StatusMapper.formatUptime(7269))
    }
}
