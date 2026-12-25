package org.meshvpn.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import org.meshvpn.android.logic.UnderlyingNetworkTracker

/**
 * Watches non-VPN physical networks via ConnectivityManager and feeds ordered
 * updates to VpnService.setUnderlyingNetworks so Android routes protected
 * outbound engine sockets across Wi-Fi <-> cellular handoffs.
 *
 * Note: androidvpn.Runner does not yet expose an in-Go network-change callback
 * (engine/platform.go uses a no-op interface monitor), so socket resets and
 * baseline reloads inside Go are not triggered here yet.
 */
class NetworkChangeMonitor(
    context: Context,
    private val onUnderlyingNetworksChanged: (Array<Network>) -> Unit,
) {
    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private val tracker = UnderlyingNetworkTracker<Network>()
    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = cm?.getNetworkCapabilities(network) ?: return
            if (tracker.onAvailable(network, toMeta(network, caps))) {
                emit()
            }
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (tracker.onCapabilitiesChanged(network, toMeta(network, caps))) {
                emit()
            }
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            // Re-emit current ordered list so Android refreshes DNS/MTU metadata on handoff.
            if (tracker.count() > 0) {
                emit()
            }
        }

        override fun onLost(network: Network) {
            if (tracker.onLost(network.networkHandle)) {
                emit()
            }
        }
    }

    fun start() {
        if (registered || cm == null) return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(request, callback)
            registered = true
            // Emit empty array initially until a physical network reports ready.
            emit()
        } catch (_: SecurityException) {
            registered = false
        }
    }

    fun stop() {
        if (!registered || cm == null) return
        try {
            cm.unregisterNetworkCallback(callback)
        } catch (_: IllegalArgumentException) {
            // Already unregistered by the platform.
        } finally {
            registered = false
            tracker.clear()
        }
    }

    private fun toMeta(network: Network, caps: NetworkCapabilities): UnderlyingNetworkTracker.NetworkMeta {
        val isVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        return UnderlyingNetworkTracker.NetworkMeta(
            id = network.networkHandle,
            isVpn = isVpn,
            hasInternet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            isUnmetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
        )
    }

    private fun emit() {
        val ordered = tracker.orderedHandles()
        onUnderlyingNetworksChanged(ordered.toTypedArray())
    }
}
