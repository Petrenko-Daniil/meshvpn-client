package org.meshvpn.android.logic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UnderlyingNetworkTrackerTest {
    @Test
    fun ignoresVpnAndNoInternetNetworks() {
        val tracker = UnderlyingNetworkTracker<String>()
        assertFalse(
            tracker.onAvailable(
                "vpn",
                UnderlyingNetworkTracker.NetworkMeta(1, isVpn = true, hasInternet = true, isValidated = true, isUnmetered = true)
            )
        )
        assertFalse(
            tracker.onAvailable(
                "local",
                UnderlyingNetworkTracker.NetworkMeta(2, isVpn = false, hasInternet = false, isValidated = false, isUnmetered = true)
            )
        )
        assertEquals(emptyList<String>(), tracker.orderedHandles())
    }

    @Test
    fun ordersValidatedAndUnmeteredFirstAndHandlesHandoff() {
        val tracker = UnderlyingNetworkTracker<String>()
        assertTrue(
            tracker.onAvailable(
                "cell",
                UnderlyingNetworkTracker.NetworkMeta(10, isVpn = false, hasInternet = true, isValidated = true, isUnmetered = false)
            )
        )
        assertTrue(
            tracker.onAvailable(
                "wifi-unvalidated",
                UnderlyingNetworkTracker.NetworkMeta(20, isVpn = false, hasInternet = true, isValidated = false, isUnmetered = true)
            )
        )
        assertEquals(listOf("cell", "wifi-unvalidated"), tracker.orderedHandles())

        // Once Wi-Fi validates, it moves ahead of cellular.
        assertTrue(
            tracker.onCapabilitiesChanged(
                "wifi",
                UnderlyingNetworkTracker.NetworkMeta(20, isVpn = false, hasInternet = true, isValidated = true, isUnmetered = true)
            )
        )
        assertEquals(listOf("wifi", "cell"), tracker.orderedHandles())

        // Losing Wi-Fi falls back cleanly to cellular.
        assertTrue(tracker.onLost(20))
        assertEquals(listOf("cell"), tracker.orderedHandles())

        // Losing cellular leaves an empty list (never null).
        assertTrue(tracker.onLost(10))
        assertEquals(emptyList<String>(), tracker.orderedHandles())
    }

    @Test
    fun removesNetworkIfItBecomesUnusable() {
        val tracker = UnderlyingNetworkTracker<String>()
        tracker.onAvailable(
            "wifi",
            UnderlyingNetworkTracker.NetworkMeta(5, isVpn = false, hasInternet = true, isValidated = true, isUnmetered = true)
        )
        assertTrue(
            tracker.onCapabilitiesChanged(
                "wifi",
                UnderlyingNetworkTracker.NetworkMeta(5, isVpn = false, hasInternet = false, isValidated = false, isUnmetered = true)
            )
        )
        assertEquals(0, tracker.count())
        assertEquals(emptyList<String>(), tracker.orderedHandles())
    }
}
