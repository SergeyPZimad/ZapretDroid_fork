package com.zapret.droid.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.zapret.droid.MainActivity
import com.zapret.droid.R

class ZapretVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.zapret.droid.START"
        const val ACTION_STOP = "com.zapret.droid.STOP"
        const val EXTRA_STRATEGY_ID = "strategy_id"
        const val EXTRA_TELEGRAM_ENABLED = "telegram_enabled"
        const val EXTRA_ONLY_YOUTUBE = "only_youtube"
        const val EXTRA_PASS_VPN = "pass_vpn"
        const val EXTRA_SELECTED_APPS = "selected_apps"

        private const val CHANNEL_ID = "zapret_vpn"
        private const val NOTIFICATION_ID = 1

        @Volatile var isRunning: Boolean = false
            private set
        @Volatile var currentStrategyId: String = "general"
            private set

        var onStateChanged: ((Boolean) -> Unit)? = null
        var onLogUpdate: ((String) -> Unit)? = null

        val logBuffer = ArrayDeque<String>(200)

        fun log(msg: String) {
            synchronized(logBuffer) {
                logBuffer.addFirst(msg)
                while (logBuffer.size > 200) logBuffer.removeLast()
            }
            onLogUpdate?.invoke(msg)
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var selectedApps: Set<String> = emptySet()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                currentStrategyId = intent.getStringExtra(EXTRA_STRATEGY_ID) ?: "general"
                selectedApps = intent.getStringArrayListExtra(EXTRA_SELECTED_APPS)
                    ?.toSet() ?: emptySet()
                startVpn()
            }
            ACTION_STOP -> stopVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        startForeground(NOTIFICATION_ID, buildNotification())

        val builder = Builder()
            .setSession("ZapretDroid")
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .setBlocking(true)

        // Применяем список выбранных приложений
        if (selectedApps.isNotEmpty()) {
            log("Перехват для ${selectedApps.size} приложений")
            for (pkg in selectedApps) {
                try {
                    builder.addAllowedApplication(pkg)
                } catch (e: Exception) {
                    log("Не удалось добавить пакет $pkg: ${e.message}")
                }
            }
        } else {
            log("Перехват для всех приложений")
        }

        vpnInterface = builder.establish()
        isRunning = true
        onStateChanged?.invoke(true)
        log("VPN запущен")
    }

    private fun stopVpn() {
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
        vpnInterface = null
        isRunning = false
        onStateChanged?.invoke(false)
        log("VPN остановлен")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ZapretDroid VPN",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(channel)
        }

        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ZapretVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("ZapretDroid")
            .setContentText("Обход DPI активен — $currentStrategyId")
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(contentIntent)
            .addAction(0, "Остановить", stopIntent)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        super.onDestroy()
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
        vpnInterface = null
        isRunning = false
        onStateChanged?.invoke(false)
    }
}
