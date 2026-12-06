package com.zapret.droid.proxy

import android.net.VpnService
import com.zapret.droid.strategies.Strategy
import kotlinx.coroutines.*
import java.net.*
import java.util.concurrent.ConcurrentHashMap

class UdpProxyHandler(
    private val vpnService: VpnService,
    private val strategy: Strategy,
    private val onLog: (String) -> Unit
) {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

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

    fun handlePacket(buf: ByteArray, writeTun: (ByteArray) -> Unit) {
        val ipHL = PacketUtils.parseIpHeaderLen(buf)
        val dstPort = PacketUtils.parseUdpDstPort(buf, ipHL)
    
        // Порт не наш — отдаём пакет обратно в TUN как есть
        if (!isTargetPort(dstPort)) {
            writeTun(buf)
            return
        }
    
        val srcIp = PacketUtils.parseIpSrc(buf)
        val dstIp = PacketUtils.parseIpDst(buf)
        val srcPort = PacketUtils.parseUdpSrcPort(buf, ipHL)
        val payload = PacketUtils.parseUdpPayload(buf, ipHL)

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

    private fun createSession(
        key: ConnectionKey,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ): UdpSession {
        val sock = DatagramSocket()
        vpnService.protect(sock)

        val session = UdpSession(key, sock)

        val job = scope.launch {
            val buf = ByteArray(65507)
            while (isActive) {
                val pkt = DatagramPacket(buf, buf.size)
                val data: ByteArray
                try {
                    withContext(Dispatchers.IO) { sock.receive(pkt) }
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
                    writeTun(respPkt)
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
