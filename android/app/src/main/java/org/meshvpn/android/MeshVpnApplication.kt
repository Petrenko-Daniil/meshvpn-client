package org.meshvpn.android

import android.app.Application

class MeshVpnApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        ServiceNotifier.ensureChannel(this)
    }
}
