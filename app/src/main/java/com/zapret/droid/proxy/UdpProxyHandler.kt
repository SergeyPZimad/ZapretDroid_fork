package com.zapret.droid.proxy

import android.net.VpnService
import com.zapret.droid.strategies.Strategy
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.*
import java.util.concurrent.ConcurrentHashMap

class UdpProxyHandler(
    private val vpnService: VpnService,
    private val strategy: Strategy,
    private val onLog: (String) -> Unit
) {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val tunWriteMutex = Mutex()

    inner class UdpSession(
        val key: ConnectionKey,
        val socket: DatagramSocket,
        @Volatile var lastActivity: Long = System.currentTimeMillis()
    ) {
        private val lock = Any()
        @Volatile private var closed = false
        @Volatile private var job: Job? = null

        // Логируем отсутствие TTL один раз на сессию, чтобы не спамить
        @Volatile var fakeTtlUnavailableLogged = false

        internal fun attachJob(j: Job) { job = j }
        val isClosed: Boolean get() = closed

        fun withSocket(block: (DatagramSocket) -> Unit): Boolean = synchronized(lock) {
            if (closed) return false
            try { block(socket); return true } catch (e: SocketException) { closed = true; return false }
        }

        fun close() {
            synchronized(lock) {
                if (closed) return
                closed = true
            }
            try { job?.cancel() } catch (_: Exception) {}
            try { socket.close() } catch (_: Exception) {}
        }
    }

    // Сессии с DPI-обходом (перехваченные порты)
    private val sessions = ConcurrentHashMap<ConnectionKey, UdpSession>()
    // Passthrough-сессии (неперехваченные порты + DNS) — переиспользуются
    private val passthroughSessions = ConcurrentHashMap<ConnectionKey, UdpSession>()

    private val SESSION_TIMEOUT_MS = 30_000L
    private val PASSTHROUGH_TIMEOUT_MS = 30_000L

    private suspend fun writeTunSafe(writeTun: (ByteArray) -> Unit, packet: ByteArray) {
        tunWriteMutex.withLock { writeTun(packet) }
    }

    fun handlePacket(buf: ByteArray, writeTun: (ByteArray) -> Unit) {
        val ipHL = PacketUtils.parseIpHeaderLen(buf)
        if (ipHL < 20 || buf.size < ipHL + 8) return

        val dstPort = PacketUtils.parseUdpDstPort(buf, ipHL)

        val srcIp = PacketUtils.parseIpSrc(buf)
        val dstIp = PacketUtils.parseIpDst(buf)
        val srcPort = PacketUtils.parseUdpSrcPort(buf, ipHL)
        val payload = PacketUtils.parseUdpPayload(buf, ipHL)

        // DNS и всё, что не наш target — passthrough без DpiBypass
        if (dstPort == 53 || !isTargetPort(dstPort)) {
            passthroughUdp(srcIp, dstIp, srcPort, dstPort, payload, writeTun)
            return
        }

        val key = ConnectionKey(
            PacketUtils.bytesToIp(srcIp), srcPort,
            PacketUtils.bytesToIp(dstIp), dstPort,
            17
        )

        var session = sessions.getOrPut(key) {
            createSession(key, srcIp, dstIp, srcPort, dstPort, writeTun, useDpi = true)
        }
        if (session.isClosed) {
            sessions.remove(key, session)
            session = sessions.getOrPut(key) {
                createSession(key, srcIp, dstIp, srcPort, dstPort, writeTun, useDpi = true)
            }
        }
        session.lastActivity = System.currentTimeMillis()

        val dstAddr = InetSocketAddress(key.dstIp, key.dstPort)
        val currentSession = session
        val bypass = DpiBypass(strategy)

        scope.launch {
            try {
                var fakeTtlOk = true
                val sent = currentSession.withSocket { sock ->
                    fakeTtlOk = bypass.applyOnUdpSend(sock, dstAddr, payload)
                }
                if (!fakeTtlOk && !currentSession.fakeTtlUnavailableLogged) {
                    currentSession.fakeTtlUnavailableLogged = true
                    onLog("UDP fake disabled (TTL unavailable) ${key.dstIp}:${key.dstPort}")
                }
                if (!sent) {
                    onLog("UDP send skipped (session closed) ${key.dstIp}:${key.dstPort}")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onLog("UDP send error ${key.dstIp}:${key.dstPort} - ${e.message}")
                if (sessions.remove(key, currentSession)) {
                    currentSession.close()
                }
            }
        }
    }

    private fun isTargetPort(port: Int): Boolean {
        if (port == 53) return false
        // Только то, что реально в конфиге стратегии или Discord media-диапазон.
        return port in strategy.udpPorts || (port in 19294..19344)
    }

    // -------- Passthrough с кэшем сессий --------

    private fun passthroughUdp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        writeTun: (ByteArray) -> Unit
    ) {
        val key = ConnectionKey(
            PacketUtils.bytesToIp(srcIp), srcPort,
            PacketUtils.bytesToIp(dstIp), dstPort,
            17
        )

        var session = passthroughSessions.getOrPut(key) {
            createSession(key, srcIp, dstIp, srcPort, dstPort, writeTun, useDpi = false)
        }
        if (session.isClosed) {
            passthroughSessions.remove(key, session)
            session = passthroughSessions.getOrPut(key) {
                createSession(key, srcIp, dstIp, srcPort, dstPort, writeTun, useDpi = false)
            }
        }
        session.lastActivity = System.currentTimeMillis()

        val dstAddr = InetSocketAddress(key.dstIp, key.dstPort)
        val currentSession = session

        scope.launch {
            try {
                val sent = currentSession.withSocket { sock ->
                    sock.send(DatagramPacket(payload, payload.size, dstAddr))
                }
                if (!sent) {
                    onLog("UDP passthrough send skipped ${key.dstIp}:${key.dstPort}")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onLog("UDP passthrough send error ${key.dstIp}:${key.dstPort} - ${e.message}")
                if (passthroughSessions.remove(key, currentSession)) {
                    currentSession.close()
                }
            }
        }
    }

    // -------- Создание сессии (общее для DPI и passthrough) --------

    private fun createSession(
        key: ConnectionKey,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit,
        useDpi: Boolean
    ): UdpSession {
        // FIX protect(): DatagramSocket(null) → protect() → bind(0).
        // MulticastSocket НЕ используем — он биндится в конструкторе и protect() после bind возвращает false.
        val sock = ProtectUtils.createProtectedUdpSocket(vpnService)
            ?: run {
                // protect() не удался (нет underlying-сети, rate-limit, гонка старта).
                // Возвращаем «мёртвую» сессию — handlePacket её увидит как closed
                // и не будет слать пакеты в TUN (никакой петли).
                onLog("UDP protect() failed for ${key.dstIp}:${key.dstPort} — session skipped")
                val dead = DatagramSocket()
                try { dead.close() } catch (_: Exception) {}
                return UdpSession(key, dead).also { it.close() }
            }

        val session = UdpSession(key, sock)
        val map = if (useDpi) sessions else passthroughSessions

        val job = scope.launch {
            val buf = ByteArray(65507)
            while (isActive) {
                val pkt = DatagramPacket(buf, buf.size)
                val data: ByteArray
                try {
                    withContext(Dispatchers.IO) { sock.receive(pkt) }
                    if (!isSameEndpoint(pkt, dstIp, dstPort)) continue
                    data = pkt.data.copyOf(pkt.length)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    break
                }

                try {
                    val respPkt = PacketUtils.buildIpUdpPacket(
                        srcIp = dstIp, dstIp = srcIp,
                        srcPort = dstPort, dstPort = srcPort,
                        payload = data
                    )
                    writeTunSafe(writeTun, respPkt)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    onLog("UDP writeTun error ${key.dstIp}:${key.dstPort} - ${e.message}")
                    break
                }
            }
            if (map.remove(key, session)) session.close()
        }

        session.attachJob(job)
        return session
    }

    private fun isSameEndpoint(pkt: DatagramPacket, expectedIp: ByteArray, expectedPort: Int): Boolean {
        if (pkt.port != expectedPort) return false
        // DNS-серверы (1.1.1.1 → 1.0.0.1 и т.п.) могут отвечать с другого адреса —
        // для 53 принимаем любой IP.
        if (expectedPort == 53) return true
        val addr = pkt.address ?: return false
        return addr.address.contentEquals(expectedIp)
    }

    fun cleanup() {
        val now = System.currentTimeMillis()
        sessions.forEach { (k, s) ->
            if (now - s.lastActivity > SESSION_TIMEOUT_MS) {
                if (sessions.remove(k, s)) s.close()
            }
        }
        passthroughSessions.forEach { (k, s) ->
            if (now - s.lastActivity > PASSTHROUGH_TIMEOUT_MS) {
                if (passthroughSessions.remove(k, s)) s.close()
            }
        }
    }

    fun shutdown() {
        scope.cancel()
        sessions.values.forEach { it.close() }
        sessions.clear()
        passthroughSessions.values.forEach { it.close() }
        passthroughSessions.clear()
    }
}
