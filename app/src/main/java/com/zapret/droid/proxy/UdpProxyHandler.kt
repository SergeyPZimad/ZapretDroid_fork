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

        @Volatile
        private var job: Job? = null

        internal fun attachJob(j: Job) {
            job = j
        }

        val isClosed: Boolean get() = closed

        fun withSocket(block: (DatagramSocket) -> Unit): Boolean = synchronized(lock) {
            if (closed) return false
            try {
                block(socket)
                return true
            } catch (e: SocketException) {
                closed = true
                return false
            }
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

    private val sessions = ConcurrentHashMap<ConnectionKey, UdpSession>()
    private val SESSION_TIMEOUT_MS = 30_000L

    private suspend fun writeTunSafe(writeTun: (ByteArray) -> Unit, packet: ByteArray) {
        tunWriteMutex.withLock { writeTun(packet) }
    }

    fun handlePacket(buf: ByteArray, writeTun: (ByteArray) -> Unit) {
        val ipHL = PacketUtils.parseIpHeaderLen(buf)
        val dstPort = PacketUtils.parseUdpDstPort(buf, ipHL)

        val srcIp = PacketUtils.parseIpSrc(buf)
        val dstIp = PacketUtils.parseIpDst(buf)
        val srcPort = PacketUtils.parseUdpSrcPort(buf, ipHL)
        val payload = PacketUtils.parseUdpPayload(buf, ipHL)

        // Порт не наш — делаем passthrough через реальный сокет, чтобы пакет
        // не умер в TUN (см. разбор проблемы: writeTun(buf) для чужих пакетов — баг).
        if (!isTargetPort(dstPort)) {
            passthroughUdp(srcIp, dstIp, srcPort, dstPort, payload, writeTun)
            return
        }

        val key = ConnectionKey(
            PacketUtils.bytesToIp(srcIp), srcPort,
            PacketUtils.bytesToIp(dstIp), dstPort,
            17
        )

        var session = sessions.getOrPut(key) {
            createSession(key, srcIp, dstIp, srcPort, dstPort, writeTun)
        }
        if (session.isClosed) {
            sessions.remove(key, session)
            session = sessions.getOrPut(key) {
                createSession(key, srcIp, dstIp, srcPort, dstPort, writeTun)
            }
        }
        session.lastActivity = System.currentTimeMillis()

        val dstAddr = InetSocketAddress(key.dstIp, key.dstPort)
        val currentSession = session

        scope.launch {
            try {
                val bypass = DpiBypass(strategy)
                val sent = currentSession.withSocket { sock ->
                    bypass.applyOnUdpSend(sock, dstAddr, payload)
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
        return port in strategy.udpPorts || (port in 19294..19344) || (port in 50000..50100)
    }

    /**
     * Passthrough для UDP-пакетов на неперехваченные порты.
     * Создаём реальный сокет, protect'им его, шлём payload и ждём ответ —
     * ответ отдаём в TUN как пакет от сервера к клиенту.
     * Это одноразовая операция (без сессии), потому что неперехваченные порты
     * обычно не требуют DPI-обхода и не несут длинного состояния.
     */
    private fun passthroughUdp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        writeTun: (ByteArray) -> Unit
    ) {
        scope.launch {
            var sock: DatagramSocket? = null
            try {
                val s = MulticastSocket()
                if (!vpnService.protect(s)) {
                    onLog("UDP passthrough protect() failed ${PacketUtils.bytesToIp(dstIp)}:$dstPort")
                    try { s.close() } catch (_: Exception) {}
                    return@launch
                }
                s.soTimeout = 5_000
                sock = s

                val dstAddr = InetSocketAddress(
                    InetAddress.getByAddress(dstIp),
                    dstPort
                )
                s.send(DatagramPacket(payload, payload.size, dstAddr))

                val respBuf = ByteArray(65507)
                val respPkt = DatagramPacket(respBuf, respBuf.size)
                try {
                    s.receive(respPkt)
                } catch (_: SocketTimeoutException) {
                    return@launch
                } catch (_: Exception) {
                    return@launch
                }

                // Проверяем, что ответ действительно от целевого сервера
                if (!isSameEndpoint(respPkt, dstIp, dstPort)) {
                    return@launch
                }

                val data = respPkt.data.copyOf(respPkt.length)
                val resp = PacketUtils.buildIpUdpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    payload = data
                )
                writeTunSafe(writeTun, resp)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onLog("UDP passthrough error ${PacketUtils.bytesToIp(dstIp)}:$dstPort - ${e.message}")
            } finally {
                try { sock?.close() } catch (_: Exception) {}
            }
        }
    }

    private fun createSession(
        key: ConnectionKey,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ): UdpSession {
        // MulticastSocket вместо DatagramSocket — чтобы applyOnUdpSend мог
        // выставлять timeToLive для fake-пакетов (иначе cast в MulticastSocket всегда null).
        val sock = MulticastSocket()
        vpnService.protect(sock)

        val session = UdpSession(key, sock)

        val job = scope.launch {
            val buf = ByteArray(65507)
            while (isActive) {
                val pkt = DatagramPacket(buf, buf.size)
                val data: ByteArray
                try {
                    withContext(Dispatchers.IO) { sock.receive(pkt) }
                    // ВАЖНО: проверяем, что ответ пришёл именно от целевого сервера,
                    // а не от кого-то другого на этот же локальный порт.
                    if (!isSameEndpoint(pkt, dstIp, dstPort)) {
                        // Чужой пакет — игнорируем (не отдаём клиенту как ответ от dstIp:dstPort).
                        continue
                    }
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
            if (sessions.remove(key, session)) {
                session.close()
            }
        }

        session.attachJob(job)
        return session
    }

    /**
     * Сравнивает отправителя полученного пакета с ожидаемым (dstIp, dstPort).
     */
    private fun isSameEndpoint(pkt: DatagramPacket, expectedIp: ByteArray, expectedPort: Int): Boolean {
        if (pkt.port != expectedPort) return false
        val addr = pkt.address ?: return false
        return addr.address.contentEquals(expectedIp)
    }

    fun cleanup() {
        val now = System.currentTimeMillis()
        sessions.forEach { (k, s) ->
            if (now - s.lastActivity > SESSION_TIMEOUT_MS) {
                if (sessions.remove(k, s)) {
                    s.close()
                }
            }
        }
    }

    fun shutdown() {
        scope.cancel()
        sessions.values.forEach { it.close() }
        sessions.clear()
    }
}
