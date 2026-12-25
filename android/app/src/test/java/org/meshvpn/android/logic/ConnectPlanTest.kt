package org.meshvpn.android.logic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectPlanTest {
    private val sampleInvite = ImportValidator.ValidatedInvite(
        normalizedJson = """{"version":1,"network_id":"${"01".repeat(32)}","device_id":"${"ab".repeat(16)}","bundle_token":"secret-tok","authorities":[{"url":"https://192.0.2.10:8443/hidden","pin_key":"${"cd".repeat(32)}"}]}""",
        networkIdPrefix = "010101010101",
        deviceIdPrefix = "abababababab",
        authorityCount = 1,
    )

    @Test
    fun pathsFileTakesPrecedenceOverBundleAndPendingInvite() {
        val plan = planConnect(
            hasPathsFile = true,
            pathsFilePath = "/data/meshvpn/paths.json",
            hasActiveBundle = true,
            pendingInvite = sampleInvite,
            tunAlreadyOpen = true,
            noConfigMessage = "no config",
            tunLockedInviteMessage = "disconnect first",
        )
        assertEquals(ConnectPlan.UsePathsFile("/data/meshvpn/paths.json"), plan)
    }

    @Test
    fun activeBundleSkipsPendingInviteEnrollment() {
        val plan = planConnect(
            hasPathsFile = false,
            pathsFilePath = "",
            hasActiveBundle = true,
            pendingInvite = sampleInvite,
            tunAlreadyOpen = false,
            noConfigMessage = "no config",
            tunLockedInviteMessage = "disconnect first",
        )
        assertEquals(ConnectPlan.UseActiveBundle, plan)
    }

    @Test
    fun pendingInviteEnrollsBeforeTunIsOpen() {
        val plan = planConnect(
            hasPathsFile = false,
            pathsFilePath = "",
            hasActiveBundle = false,
            pendingInvite = sampleInvite,
            tunAlreadyOpen = false,
            noConfigMessage = "no config",
            tunLockedInviteMessage = "disconnect first",
        )
        assertEquals(ConnectPlan.EnrollAndConnect(sampleInvite), plan)
    }

    @Test
    fun pendingInviteRefusesEnrollmentWhenTunAlreadyLocked() {
        val plan = planConnect(
            hasPathsFile = false,
            pathsFilePath = "",
            hasActiveBundle = false,
            pendingInvite = sampleInvite,
            tunAlreadyOpen = true,
            noConfigMessage = "no config",
            tunLockedInviteMessage = "disconnect first",
        )
        assertEquals(ConnectPlan.Fail("disconnect first", holdTunLocked = true), plan)
    }

    @Test
    fun missingConfigFailsAndPreservesTunHold() {
        assertEquals(
            ConnectPlan.Fail("no config", holdTunLocked = false),
            planConnect(
                hasPathsFile = false,
                pathsFilePath = "",
                hasActiveBundle = false,
                pendingInvite = null,
                tunAlreadyOpen = false,
                noConfigMessage = "no config",
                tunLockedInviteMessage = "disconnect first",
            ),
        )
        assertEquals(
            ConnectPlan.Fail("no config", holdTunLocked = true),
            planConnect(
                hasPathsFile = false,
                pathsFilePath = "",
                hasActiveBundle = false,
                pendingInvite = null,
                tunAlreadyOpen = true,
                noConfigMessage = "no config",
                tunLockedInviteMessage = "disconnect first",
            ),
        )
    }

    @Test
    fun canConnectAllowsPendingInvite() {
        assertFalse(canConnectWithConfig(hasActiveBundle = false, hasPathsFile = false, hasPendingInvite = false))
        assertTrue(canConnectWithConfig(hasActiveBundle = false, hasPathsFile = false, hasPendingInvite = true))
        assertTrue(canConnectWithConfig(hasActiveBundle = true, hasPathsFile = false, hasPendingInvite = false))
        assertTrue(canConnectWithConfig(hasActiveBundle = false, hasPathsFile = true, hasPendingInvite = false))
    }

    @Test
    fun sanitizeEnrollErrorRedactsSecretsAndNormalizesWhitespace() {
        val msg = sanitizeEnrollError(
            rawMessage = "failed\nwith ${sampleInvite.normalizedJson} and secret-tok",
            secrets = listOf(sampleInvite.normalizedJson, "secret-tok"),
        )
        assertFalse(msg.contains("secret-tok"))
        assertFalse(msg.contains("192.0.2.10"))
        assertFalse(msg.contains("\n"))
        assertTrue(msg.contains("[REDACTED]"))

        assertEquals("enrollment failed", sanitizeEnrollError("   ", emptyList()))
    }

    @Test
    fun installVerifiedBundleValidatesCallsVerifierAndHandlesFailure() {
        // Empty bytes rejected before calling ensureDirs or verifier.
        var called = false
        val emptyRes = installVerifiedBundle(
            bytes = ByteArray(0),
            ensureDirs = { called = true },
            installer = {
                called = true
                1L
            },
        )
        assertTrue(emptyRes.isFailure)
        assertFalse(called)

        // Valid bundle calls verifier and cleanup callback.
        var installedHook = false
        val okRes = installVerifiedBundle(
            bytes = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ensureDirs = {},
            installer = { 7L },
            onInstalled = { installedHook = true },
        )
        assertTrue(okRes.isSuccess)
        assertEquals(7L, okRes.getOrThrow())
        assertTrue(installedHook)

        // Verifier failure does not invoke onInstalled and sanitizes message.
        installedHook = false
        val failRes = installVerifiedBundle(
            bytes = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ensureDirs = {},
            installer = { throw IllegalStateException("bad\n  signature") },
            onInstalled = { installedHook = true },
        )
        assertTrue(failRes.isFailure)
        assertFalse(installedHook)
        assertEquals("bad signature", failRes.exceptionOrNull()?.message)
    }
}
