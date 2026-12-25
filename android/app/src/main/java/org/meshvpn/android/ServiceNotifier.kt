package org.meshvpn.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import org.meshvpn.android.logic.UiStatus
import org.meshvpn.android.logic.VpnState

object ServiceNotifier {
    const val CHANNEL_ID = "meshvpn_status"
    const val NOTIFICATION_ID = 1001

    private const val REQ_OPEN_APP = 1
    private const val REQ_DISCONNECT = 2
    private const val REQ_RETRY = 3

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return
        if (mgr.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.notif_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = context.getString(R.string.notif_channel_desc)
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
        }
        mgr.createNotificationChannel(channel)
    }

    fun build(context: Context, status: UiStatus): Notification {
        ensureChannel(context)

        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            context,
            REQ_OPEN_APP,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val disconnectIntent = Intent(context, MeshVpnService::class.java).apply {
            action = MeshVpnService.ACTION_DISCONNECT
        }
        val disconnectPending = PendingIntent.getService(
            context,
            REQ_DISCONNECT,
            disconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val text = when (status.state) {
            VpnState.CONNECTED -> {
                val target = status.exit.ifEmpty { status.server }.ifEmpty { "—" }
                context.getString(R.string.notif_text_connected, target)
            }
            VpnState.STARTING -> context.getString(R.string.status_starting)
            VpnState.CONNECTING -> context.getString(R.string.status_connecting)
            VpnState.DEGRADED -> context.getString(R.string.status_degraded)
            VpnState.NO_PATH -> context.getString(R.string.status_no_path)
            VpnState.STOPPING -> context.getString(R.string.status_stopping)
            VpnState.ERROR_LOCKED -> context.getString(
                R.string.notif_text_locked,
                status.lastError,
            ).trim()
            VpnState.REVOKED -> context.getString(R.string.status_revoked)
            VpnState.STOPPED -> context.getString(R.string.status_stopped)
        }

        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentTitle(context.getString(R.string.notif_title))
            .setContentText(text)
            .setContentIntent(openPending)
            .setOngoing(status.state != VpnState.STOPPED && status.state != VpnState.REVOKED)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)

        if (status.state == VpnState.ERROR_LOCKED) {
            val retryIntent = Intent(context, MeshVpnService::class.java).apply {
                action = MeshVpnService.ACTION_CONNECT
            }
            val retryPending = PendingIntent.getService(
                context,
                REQ_RETRY,
                retryIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.addAction(0, context.getString(R.string.notif_action_retry), retryPending)
        }

        if (status.state != VpnState.STOPPED && status.state != VpnState.REVOKED) {
            builder.addAction(
                0,
                context.getString(R.string.notif_action_disconnect),
                disconnectPending,
            )
        }

        return builder.build()
    }

    fun update(context: Context, status: UiStatus) {
        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return
        mgr.notify(NOTIFICATION_ID, build(context, status))
    }
}
