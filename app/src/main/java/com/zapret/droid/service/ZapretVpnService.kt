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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.currentCoroutineContext

class ZapretVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.zapret.droid.START"
        const val ACTION_STOP = "com.zapret.droid.STOP"
        const val EXTRA_STRATEGY_ID = "strategy_id"
        const val EXTRA_TELEGRAM_ENABLED = "telegram_enabled"
        const val EXTRA_SELECTED_APPS = "selected_apps"
        private const val CHANNEL_ID = "zapret_vpn"
        private const val NOTIFICATION_ID = 1

        @Volatile var isRunning = false
            private set
        @Volatile var currentStrategyId: String = ""
            private set

        // FIX: расширили буфер и пишем в него ВСЁ (даже если UI-колбэк throttle'ится).
        private const val LOG_BUFFER_MAX = 5000
        val logBuffer = ArrayDeque<String>(LOG_BUFFER_MAX)
        @Volatile var onStateChanged: ((Boolean) -> Unit)? = null
        @Volatile var onLogUpdate: ((String) -> Unit)? = null

        private const val LOG_UPDATE_MIN_INTERVAL_MS = 50L
        private val lastLogUpdate = AtomicLong(0)

        fun log(msg: String) {
            synchronized(logBuffer) {
                logBuffer.addLast(msg)
                if (logBuffer.size > LOG_BUFFER_MAX) logBuffer.removeFirst()
            }
            // UI-колбэк — с throttle, чтобы RecyclerView не захлёбывался.
            val now = System.currentTimeMillis()
            val prev = lastLogUpdate.get()
            if (now - prev >= LOG_UPDATE_MIN_INTERVAL_MS &&
                lastLogUpdate.compareAndSet(prev, now)
            ) {
                onLogUpdate?.invoke(msg)
            }
        }

        /** Снимок всего буфера (для экспорта). */
        fun snapshotLogs(): List<String> {
            synchronized(logBuffer) {
                return logBuffer.toList()
            }
        }

        /** Очистить буфер (например, перед воспроизведением бага). */
        fun clearLogs() {
            synchronized(logBuffer) {
                logBuffer.clear()
            }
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
    private var selectedApps: Set<String> = emptySet()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val strategyId = intent.getStringExtra(EXTRA_STRATEGY_ID) ?: "general"
                val telegramEnabled = intent.getBooleanExtra(EXTRA_TELEGRAM_ENABLED, true)
                selectedApps = intent.getStringArrayListExtra(EXTRA_SELECTED_APPS)
                    ?.toSet() ?: emptySet()
                val strategy = StrategyPresets.ALL.find { it.id == strategyId } ?: StrategyPresets.GENERAL
                startVpn(strategy, telegramEnabled)
            }
        }
        return START_STICKY
    }

    private fun startVpn(strategy: Strategy, telegramEnabled: Boolean) {
        DomainLists.load(this)
        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification(strategy.name))

        val ourAppInVpn = false
        log("===== START ${nowStr()} =====")
        log("strategy=${strategy.id} (${strategy.name})")
        log("ourAppInVpn=$ourAppInVpn selectedApps=${selectedApps.size}")
        log("tcpPorts=${strategy.tcpPorts.joinToString()} udpPorts=${strategy.udpPorts.joinToString()}")
        log("dpiDesync=${strategy.dpiDesync.joinToString()} fakeTtl=${strategy.fakeTtl} splitPos=${strategy.splitPos} repeats=${strategy.dpiDesyncRepeats}")

        val builder = Builder()
            .setSession("ZapretDroid")
            .addAddress("10.0.0.1", 30)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")
            .addRoute("0.0.0.0", 0)
            .allowFamily(android.system.OsConstants.AF_INET)
            .setMtu(1400)
            .setBlocking(true)

        if (selectedApps.isNotEmpty()) {
            log("Перехват для ${selectedApps.size} приложений")
            for (pkg in selectedApps) {
                if (pkg == packageName) continue
                try {
                    builder.addAllowedApplication(pkg)
                    log("Добавили пакет $pkg")
                } catch (e: Exception) {
                    log("Не удалось добавить пакет $pkg: ${e.message}")
                }
            }
        } else {
            try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
        }

        vpnInterface = builder.establish() ?: run {
            log("Failed to establish VPN interface")
            stopSelf()
            return
        }

        try { Thread.sleep(150) } catch (_: InterruptedException) { }

        currentStrategyId = strategy.id
        tunClosed = false
        setRunning(true)

        tcpHandler = TcpProxyHandler(this, strategy, ourAppInVpn) { log(it) }
        udpHandler = UdpProxyHandler(this, strategy, ourAppInVpn) { log(it) }

        if (telegramEnabled && strategy.telegramEnabled) {
            telegramProxy = TelegramWsProxy(this, ourAppInVpn) { log(it) }
            scope.launch { telegramProxy?.start() }
        }

        log("ZapretDroid started — strategy: ${strategy.name}")

        tunnelJob = scope.launch { runTunnel() }
        cleanupJob = scope.launch {
            while (isActive) {
                delay(10_000)
                udpHandler?.cleanup()
                tcpHandler?.cleanup()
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

            val version = PacketUtils.parseIpVersion(packet)
            if (version != 4) {
                logDropped("IPv$version unsupported", packet, n)
                continue
            }

            val protocol = PacketUtils.parseIpProtocol(packet)
            val ipHL = PacketUtils.parseIpHeaderLen(packet)
            if (ipHL > n) continue

            when (protocol) {
                6  -> tcpHandler?.handlePacket(packet, writeTun) ?: writeTun(packet)
                17 -> udpHandler?.handlePacket(packet, writeTun) ?: writeTun(packet)
                else -> logDropped("protocol $protocol not handled", packet, n)
            }
        }
        log("TUN tunnel stopped")
    }

    private fun stopVpn() {
        if (!isRunning && vpnInterface == null) return
        log("===== STOP ${nowStr()} =====")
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

    private val droppedLogThrottle = HashMap<String, Long>()
    private val DROPPED_LOG_INTERVAL_MS = 5_000L

    private fun logDropped(reason: String, packet: ByteArray, n: Int) {
        val version = (packet[0].toInt() and 0xFF) shr 4
        val srcIp: String
        val dstIp: String
        val proto: Int
        val sport: Int
        val dport: Int

        if (version == 4 && n >= 20) {
            srcIp = PacketUtils.bytesToIp(PacketUtils.parseIpSrc(packet))
            dstIp = PacketUtils.bytesToIp(PacketUtils.parseIpDst(packet))
            proto = PacketUtils.parseIpProtocol(packet)
            val ipHL = PacketUtils.parseIpHeaderLen(packet)
            if (proto == 6 && n >= ipHL + 4) {
                sport = PacketUtils.parseTcpSrcPort(packet, ipHL)
                dport = PacketUtils.parseTcpDstPort(packet, ipHL)
            } else if (proto == 17 && n >= ipHL + 4) {
                sport = PacketUtils.parseUdpSrcPort(packet, ipHL)
                dport = PacketUtils.parseUdpDstPort(packet, ipHL)
            } else {
                sport = -1; dport = -1
            }
        } else {
            srcIp = if (n >= 24) bytesToIpv6Short(packet, 8) else "?"
            dstIp = if (n >= 40) bytesToIpv6Short(packet, 24) else "?"
            proto = if (n >= 7) packet[6].toInt() and 0xFF else -1
            sport = -1; dport = -1
        }

        val key = "$reason|$srcIp:$sport->$dstIp:$dport|proto=$proto"
        val now = System.currentTimeMillis()
        val prev = droppedLogThrottle[key] ?: 0L
        if (now - prev < DROPPED_LOG_INTERVAL_MS) return
        droppedLogThrottle[key] = now
        if (droppedLogThrottle.size > 200) {
            val cutoff = now - DROPPED_LOG_INTERVAL_MS * 4
            droppedLogThrottle.entries.removeAll { it.value < cutoff }
        }

        log("DROP [$reason] $srcIp:$sport -> $dstIp:$dport proto=$proto len=$n")
    }

    private fun bytesToIpv6Short(buf: ByteArray, offset: Int): String {
        if (offset + 16 > buf.size) return "?"
        val sb = StringBuilder()
        for (i in 0 until 8) {
            if (i > 0) sb.append(':')
            val hi = buf[offset + i * 2].toInt() and 0xFF
            val lo = buf[offset + i * 2 + 1].toInt() and 0xFF
            sb.append(Integer.toHexString((hi shl 8) or lo))
        }
        return sb.toString()
    }

    private fun nowStr(): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
}
