package org.meshvpn.android.logic

/**
 * Pure Kotlin tracker for non-VPN physical networks reported by Android's
 * ConnectivityManager. Ordered output is passed to
 * VpnService.setUnderlyingNetworks so protected sockets prefer validated,
 * unmetered transports during Wi-Fi <-> cellular handoffs.
 *
 * Returns an empty list (never null) when no non-VPN network is available so
 * the caller can explicitly tell the OS there is no underlying transport.
 */
class UnderlyingNetworkTracker<T : Any> {
    data class NetworkMeta(
        val id: Long,
        val isVpn: Boolean,
        val hasInternet: Boolean,
        val isValidated: Boolean,
        val isUnmetered: Boolean,
    )

    private data class Entry<T>(
        val handle: T,
        val meta: NetworkMeta,
    )

    private val entries = LinkedHashMap<Long, Entry<T>>()

    @Synchronized
    fun onAvailable(handle: T, meta: NetworkMeta): Boolean {
        if (meta.isVpn || !meta.hasInternet) return false
        entries[meta.id] = Entry(handle, meta)
        return true
    }

    @Synchronized
    fun onCapabilitiesChanged(handle: T, meta: NetworkMeta): Boolean {
        if (meta.isVpn || !meta.hasInternet) {
            return entries.remove(meta.id) != null
        }
        val prev = entries.put(meta.id, Entry(handle, meta))
        return prev?.meta != meta
    }

    @Synchronized
    fun onLost(id: Long): Boolean {
        return entries.remove(id) != null
    }

    @Synchronized
    fun clear() {
        entries.clear()
    }

    @Synchronized
    fun orderedHandles(): List<T> {
        return entries.values
            .sortedWith(
                compareByDescending<Entry<T>> { it.meta.isValidated }
                    .thenByDescending { it.meta.isUnmetered }
                    .thenBy { it.meta.id }
            )
            .map { it.handle }
    }

    @Synchronized
    fun count(): Int = entries.size
}
