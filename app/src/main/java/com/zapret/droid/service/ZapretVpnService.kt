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
import com.zapret.droid.proxy.*
import com.zapret.droid.strategies.Strategy
import com.zapret.droid.strategies.StrategyPresets
import kotlinx.coroutines.*
import java.io.FileInputStream
import java.io.FileOutputStream
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.currentCoroutineContext

class ZapretVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.zapret.droid.START"
        const val ACTION_STOP = "com.zapret.droid.STOP"
        const val EXTRA_STRATEGY_ID = "strategy_id"
        const val EXTRA_TELEGRAM_ENABLED = "telegram_enabled"
        const val EXTRA_ONLY_YOUTUBE = "only_youtube"
        const val EXTRA_PASS_VPN = "pass_throught"
        private const val CHANNEL_ID = "zapret_vpn"
        private const val NOTIFICATION_ID = 1

        @Volatile var isRunning = false
            private set
        @Volatile var currentStrategyId: String = ""
            private set

        // Перехватывать трафик, но не прогонять через стратегии/handlers — возвращать пакеты в TUN как есть
        @Volatile var passthroughMode: Boolean = false

        val logBuffer = ArrayDeque<String>(500)
        @Volatile var onStateChanged: ((Boolean) -> Unit)? = null
        @Volatile var onLogUpdate: ((String) -> Unit)? = null

        fun log(msg: String) {
            logBuffer.addLast(msg)
            if (logBuffer.size > 500) logBuffer.removeFirst()
            onLogUpdate?.invoke(msg)
        }

        private fun setRunning(value: Boolean) {
            if (isRunning == value) return
            isRunning = value
            onStateChanged?.invoke(value)
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tcpHandler: TcpProxyHandler? = null
    private var udpHandler: UdpProxyHandler? = null
    private var telegramProxy: TelegramWsProxy? = null
    private var tunnelJob: Job? = null
    private var cleanupJob: Job? = null
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    @Volatile private var tunClosed = true

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val strategyId = intent.getStringExtra(EXTRA_STRATEGY_ID) ?: "general"
                val telegramEnabled = intent.getBooleanExtra(EXTRA_TELEGRAM_ENABLED, true)
                val onlyYoutube = intent.getBooleanExtra(EXTRA_ONLY_YOUTUBE, true)
                val passVpn = intent.getBooleanExtra(EXTRA_PASS_VPN, false)
                val strategy = StrategyPresets.ALL.find { it.id == strategyId } ?: StrategyPresets.GENERAL
                startVpn(strategy, telegramEnabled, onlyYoutube, passVpn)
            }
        }
        return START_STICKY
    }

    private fun startVpn(strategy: Strategy, telegramEnabled: Boolean, onlyYoutube: Boolean, passVpn: Boolean) {
        DomainLists.load(this)
        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification(strategy.name))

        val builder = Builder()
            .setSession("ZapretDroid")
            .addAddress("10.0.0.1", 30)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")
            .addRoute("0.0.0.0", 0)
            .setMtu(1400)
            .setBlocking(true)

        if (onlyYoutube) {
            try { builder.addAllowedApplication("com.google.android.youtube") } catch (_: Exception) {
                // Exclude our own app from VPN to prevent loops
                try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
            }
        }
        else {
            // Exclude our own app from VPN to prevent loops
            try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
        }

        vpnInterface = builder.establish() ?: run {
            log("Failed to establish VPN interface")
            stopSelf()
            return
        }

        currentStrategyId = strategy.id
        passthroughMode = passVpn
        setRunning(true)

        tcpHandler = TcpProxyHandler(this, strategy) { log(it) }
        udpHandler = UdpProxyHandler(this, strategy) { log(it) }

        if (telegramEnabled && strategy.telegramEnabled) {
            telegramProxy = TelegramWsProxy(this) { log(it) }
            scope.launch { telegramProxy?.start() }
        }

        log("ZapretDroid started — strategy: ${strategy.name}")
        log("TCP ports: ${strategy.tcpPorts.joinToString()}")
        log("UDP ports: ${strategy.udpPorts.joinToString()}")
        if (passthroughMode) log("Passthrough mode enabled")

        tunnelJob = scope.launch { runTunnel() }
        cleanupJob = scope.launch {
            while (isActive) {
                delay(10_000)
                udpHandler?.cleanup()
            }
        }
    }

    private suspend fun runTunnel() {
        val pfd = vpnInterface ?: return
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)
        val buf = ByteArray(32768)

        val writeTun: (ByteArray) -> Unit = { packet ->
            if (!tunClosed) {
                try {
                    synchronized(outputStream) { outputStream.write(packet) }
                } catch (e: Exception) {
                    if (!tunClosed) log("TUN write error: ${e.message}")
                }
            }
        }

        log("TUN tunnel running")
        while (currentCoroutineContext().isActive) {
            val n = try {
                runInterruptible(Dispatchers.IO) { inputStream.read(buf) }
            } catch (ce: CancellationException) {
                log("TUN read cancelled: ${ce.message}")
                break
            } catch (e: Exception) {
                log("TUN read error: ${e.javaClass.simpleName}: ${e.message}")
                -1
            }
            if (n <= 0) {
                val pfdValid = try { vpnInterface?.fileDescriptor?.valid() } catch (_: Exception) { null }
                log("TUN read returned $n, breaking (tunClosed=$tunClosed, pfd valid=$pfdValid)")
                break
            }

            val packet = buf.copyOf(n)

            if (passthroughMode) {
                writeTun(packet)
                continue
            }

            val version = PacketUtils.parseIpVersion(packet)
            if (version != 4) {
                writeTun(packet)
                continue  // IPv6 not supported yet
            }

            val protocol = PacketUtils.parseIpProtocol(packet)
            val ipHL = PacketUtils.parseIpHeaderLen(packet)
            if (ipHL > n) continue

            when (protocol) {
                6 -> {  // TCP
                    val dstPort = PacketUtils.parseTcpDstPort(packet, ipHL)
                    if (isTargetPort(dstPort, strategy = currentStrategy())) {
                        tcpHandler?.handlePacket(packet, writeTun)
                    } else {
                        writeTun(packet)
                    }
                }
                17 -> {  // UDP
                    val dstPort = PacketUtils.parseUdpDstPort(packet, ipHL)
                    if (isUdpTargetPort(dstPort, strategy = currentStrategy())) {
                        udpHandler?.handlePacket(packet, writeTun)
                    }
                    else {
                        writeTun(packet)
                    }
                }
            }
        }
        log("TUN tunnel stopped")
    }

    private fun isTargetPort(port: Int, strategy: Strategy?): Boolean {
        if (strategy == null) return true
        return port in strategy.tcpPorts
    }

    private fun isUdpTargetPort(port: Int, strategy: Strategy?): Boolean {
        if (strategy == null) return true
        return port in strategy.udpPorts || (port in 19294..19344) || (port in 50000..50100)
    }

    private fun currentStrategy(): Strategy? =
        StrategyPresets.ALL.find { it.id == currentStrategyId }

    private fun stopVpn() {
        if (!isRunning && vpnInterface == null) return
        tunClosed = true
        currentStrategyId = ""
        setRunning(false)
        try { vpnInterface?.close() } catch (_: Exception) {}
        vpnInterface = null
        tunnelJob?.cancel()
        cleanupJob?.cancel()
        tcpHandler?.shutdown()
        udpHandler?.shutdown()
        scope.launch { telegramProxy?.stop() }
        log("ZapretDroid stopped")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        if (isRunning) stopVpn()
        scope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID, "Zapret VPN", NotificationManager.IMPORTANCE_LOW
            ).apply { description = "DPI bypass VPN service" }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(strategyName: String): Notification {
        val stopIntent = PendingIntent.getService(
            this, 0,
            Intent(this, ZapretVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE
        )
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("ZapretDroid активен")
            .setContentText("Стратегия: $strategyName")
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentIntent(openIntent)
            .addAction(R.drawable.ic_stop, "Стоп", stopIntent)
            .setOngoing(true)
            .build()
    }
}
