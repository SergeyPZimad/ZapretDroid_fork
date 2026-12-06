package com.zapret.droid.proxy

import android.net.VpnService
import com.zapret.droid.strategies.Strategy
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.*
import java.net.*
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

class TcpProxyHandler(
    private val vpnService: VpnService,
    private val strategy: Strategy,
    private val onLog: (String) -> Unit
) {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val activeConnections = ConcurrentHashMap<ConnectionKey, TcpSession>()
    private val tunWriteMutex = Mutex()
    private val secureRandom = SecureRandom()
    private val protectFailLogged = AtomicBoolean(false)

    class TcpSession(
        val key: ConnectionKey,
        @Volatile var clientSeq: Long,
        @Volatile var serverSeq: Long,
        @Volatile var state: State,
        val realSocket: Socket? = null
    ) {
        val clientHelloSent = AtomicBoolean(false)
        val closed = AtomicBoolean(false)
        var job: Job? = null
        val pendingPackets = ArrayDeque<ByteArray>()
        val pendingLock = Any()
    }

    enum class State { SYN_RECEIVED, ESTABLISHED, CLOSING, CLOSED }

    private suspend fun writeTunSafe(writeTun: (ByteArray) -> Unit, packet: ByteArray) {
        tunWriteMutex.withLock { writeTun(packet) }
    }

    fun handlePacket(
        buf: ByteArray,
        writeTun: (ByteArray) -> Unit
    ) {
        val ipHL = PacketUtils.parseIpHeaderLen(buf)
        val dstPort = PacketUtils.parseTcpDstPort(buf, ipHL)
    
        // Порт не наш — отдаём пакет обратно в TUN как есть
        if (dstPort !in strategy.tcpPorts) {
            writeTun(buf)
            return
        }
    
        val srcIp = PacketUtils.parseIpSrc(buf)
        val dstIp = PacketUtils.parseIpDst(buf)
        val srcPort = PacketUtils.parseTcpSrcPort(buf, ipHL)
        val seq = PacketUtils.parseTcpSeq(buf, ipHL)
        val flags = PacketUtils.parseTcpFlags(buf, ipHL)
        val payload = PacketUtils.parseTcpPayload(buf, ipHL)
    
        val key = ConnectionKey(
            PacketUtils.bytesToIp(srcIp), srcPort,
            PacketUtils.bytesToIp(dstIp), dstPort,
            6
        )

        when {
            flags and PacketUtils.FLAG_SYN != 0 && flags and PacketUtils.FLAG_ACK == 0 -> {
                handleSyn(key, seq, srcIp, dstIp, srcPort, dstPort, writeTun)
            }

            flags and PacketUtils.FLAG_ACK != 0 && payload.isNotEmpty() -> {
                val session = activeConnections[key]
                if (session != null) {
                    if (session.state == State.ESTABLISHED) {
                        handleData(session, seq, payload, srcIp, dstIp, srcPort, dstPort, writeTun)
                    } else {
                        synchronized(session.pendingLock) {
                            if (session.state != State.ESTABLISHED) {
                                if (session.pendingPackets.size < 64) {
                                    val copy = ByteArray(payload.size + 8)
                                    System.arraycopy(payload, 0, copy, 0, payload.size)
                                    val bb = java.nio.ByteBuffer.wrap(copy, payload.size, 8)
                                    bb.putLong(seq)
                                    session.pendingPackets.addLast(copy)
                                }
                            } else {
                                handleData(session, seq, payload, srcIp, dstIp, srcPort, dstPort, writeTun)
                            }
                        }
                    }
                }
            }

            flags and PacketUtils.FLAG_ACK != 0 && payload.isEmpty() -> {
            }

            flags and PacketUtils.FLAG_FIN != 0 -> {
                val session = activeConnections.remove(key)
                if (session != null) {
                    closeSession(session, sendFin = false)
                    scope.launch {
                        val finAck = PacketUtils.buildIpTcpPacket(
                            srcIp = dstIp, dstIp = srcIp,
                            srcPort = dstPort, dstPort = srcPort,
                            seq = session.serverSeq,
                            ack = (seq + 1) and 0xFFFFFFFFL,
                            flags = PacketUtils.FLAG_FIN or PacketUtils.FLAG_ACK
                        )
                        writeTunSafe(writeTun, finAck)
                    }
                }
            }

            flags and PacketUtils.FLAG_RST != 0 -> {
                val session = activeConnections.remove(key)
                if (session != null) {
                    closeSession(session, sendFin = false)
                }
            }
        }
    }

    private fun handleData(
        session: TcpSession,
        seq: Long,
        payload: ByteArray,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ) {
        val sock = session.realSocket ?: return
        if (session.closed.get()) return
        scope.launch {
            try {
                val out = sock.getOutputStream()
                if (session.clientHelloSent.compareAndSet(false, true)) {
                    val bypass = DpiBypass(strategy)
                    bypass.applyOnConnect(sock, payload, out)
                } else {
                    out.write(payload)
                    out.flush()
                }
                session.clientSeq = (seq + payload.size) and 0xFFFFFFFFL
                val ackPkt = PacketUtils.buildIpTcpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    seq = session.serverSeq,
                    ack = session.clientSeq,
                    flags = PacketUtils.FLAG_ACK
                )
                writeTunSafe(writeTun, ackPkt)
            } catch (e: Exception) {
                onLog("TCP data error ${session.key.dstIp}:${session.key.dstPort} - ${e.message}")
                closeSession(session, sendFin = false)
            }
        }
    }

    private fun handleSyn(
        key: ConnectionKey,
        clientSeq: Long,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ) {
        scope.launch {
            try {
                val realSocket = Socket()
                try {
                    realSocket.bind(InetSocketAddress(0))
                } catch (_: Exception) {}
                val protected = vpnService.protect(realSocket)
                if (!protected) {
                    if (protectFailLogged.compareAndSet(false, true)) {
                        onLog("protect() failed for ${key.dstIp}:${key.dstPort} (further failures suppressed)")
                    }
                    try { realSocket.close() } catch (_: Exception) {}
                    val rst = PacketUtils.buildIpTcpPacket(
                        srcIp = dstIp, dstIp = srcIp,
                        srcPort = dstPort, dstPort = srcPort,
                        seq = 0, ack = (clientSeq + 1) and 0xFFFFFFFFL,
                        flags = PacketUtils.FLAG_RST or PacketUtils.FLAG_ACK
                    )
                    writeTunSafe(writeTun, rst)
                    return@launch
                }
                realSocket.tcpNoDelay = true
                realSocket.connect(InetSocketAddress(key.dstIp, key.dstPort), 10_000)

                val serverIsn = secureRandom.nextInt().toLong() and 0xFFFFFFFFL
                val session = TcpSession(
                    key = key,
                    clientSeq = (clientSeq + 1) and 0xFFFFFFFFL,
                    serverSeq = (serverIsn + 1) and 0xFFFFFFFFL,
                    state = State.SYN_RECEIVED,
                    realSocket = realSocket
                )
                activeConnections[key] = session

                val synAck = PacketUtils.buildIpTcpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    seq = serverIsn,
                    ack = (clientSeq + 1) and 0xFFFFFFFFL,
                    flags = PacketUtils.FLAG_SYN or PacketUtils.FLAG_ACK,
                    windowSize = 65535
                )
                writeTunSafe(writeTun, synAck)

                synchronized(session.pendingLock) {
                    session.state = State.ESTABLISHED
                    val pending = ArrayList(session.pendingPackets)
                    session.pendingPackets.clear()
                    for (p in pending) {
                        val len = p.size - 8
                        val payload = p.copyOf(len)
                        val seqVal = java.nio.ByteBuffer.wrap(p, len, 8).long
                        handleData(session, seqVal, payload, srcIp, dstIp, srcPort, dstPort, writeTun)
                    }
                }

                session.job = launch {
                    forwardServerToClient(session, srcIp, dstIp, srcPort, dstPort, writeTun)
                }
            } catch (e: Exception) {
                onLog("Connect failed to ${key.dstIp}:${key.dstPort} - ${e.message}")
                val rst = PacketUtils.buildIpTcpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    seq = 0, ack = (clientSeq + 1) and 0xFFFFFFFFL,
                    flags = PacketUtils.FLAG_RST or PacketUtils.FLAG_ACK
                )
                writeTunSafe(writeTun, rst)
            }
        }
    }

    private fun closeSession(session: TcpSession, sendFin: Boolean) {
        if (!session.closed.compareAndSet(false, true)) return
        session.state = State.CLOSED
        activeConnections.remove(session.key)
        try { session.realSocket?.close() } catch (_: Exception) {}
        session.job?.cancel()
        if (sendFin) {
            session.job = null
        }
    }

    private suspend fun forwardServerToClient(
        session: TcpSession,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ) {
        val sock = session.realSocket ?: return
        val bufArray = ByteArray(16384)
        val input = sock.getInputStream()
        try {
            while (true) {
                val n = withContext(Dispatchers.IO) { input.read(bufArray) }
                if (n < 0) break
                if (session.closed.get()) break
                val data = bufArray.copyOf(n)

                val dataPkt = PacketUtils.buildIpTcpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    seq = session.serverSeq,
                    ack = session.clientSeq,
                    flags = PacketUtils.FLAG_PSH or PacketUtils.FLAG_ACK,
                    payload = data
                )
                session.serverSeq = (session.serverSeq + n) and 0xFFFFFFFFL
                writeTunSafe(writeTun, dataPkt)
            }
        } catch (_: Exception) {}

        if (!session.closed.compareAndSet(false, true)) {
            try { sock.close() } catch (_: Exception) {}
            return
        }
        session.state = State.CLOSED
        activeConnections.remove(session.key)
        val finPkt = PacketUtils.buildIpTcpPacket(
            srcIp = dstIp, dstIp = srcIp,
            srcPort = dstPort, dstPort = srcPort,
            seq = session.serverSeq,
            ack = session.clientSeq,
            flags = PacketUtils.FLAG_FIN or PacketUtils.FLAG_ACK
        )
        writeTunSafe(writeTun, finPkt)
        try { sock.close() } catch (_: Exception) {}
    }

    fun shutdown() {
        scope.cancel()
        activeConnections.values.forEach {
            it.closed.set(true)
            it.state = State.CLOSED
            try { it.realSocket?.close() } catch (_: Exception) {}
            it.job?.cancel()
        }
        activeConnections.clear()
    }
}
