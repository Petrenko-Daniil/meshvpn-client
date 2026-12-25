package org.meshvpn.android

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.meshvpn.android.logic.UiStatus

/**
 * In-process snapshot store shared between MeshVpnService and MainActivity.
 */
object RuntimeStateStore {
    private val mutableStatus = MutableStateFlow(UiStatus())
    val status: StateFlow<UiStatus> = mutableStatus.asStateFlow()

    fun update(next: UiStatus) {
        mutableStatus.value = next
    }

    fun current(): UiStatus = mutableStatus.value
}
