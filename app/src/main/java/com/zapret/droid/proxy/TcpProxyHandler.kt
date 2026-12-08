package com.zapret.droid.proxy

import android.net.VpnService
import com.zapret.droid.strategies.DesyncMethod
import com.zapret.droid.strategies.Strategy
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.*
import java.net.*
import java.security.SecureRandom
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.min

class TcpProxyHandler(
    private val vpnService: VpnService,
    private val strategy: Strategy,
    private val ourAppInVpn: Boolean,
    private val onLog: (String) -> Unit
) {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val activeConnections = ConcurrentHashMap<ConnectionKey, TcpSession>()
    private val connectingKeys = ConcurrentHashMap.newKeySet<ConnectionKey>()
    private val tunWriteMutex = Mutex()
    private val secureRandom = SecureRandom()

    private val lastProtectFailLog = AtomicLong(0)
    private val PROTECT_FAIL_LOG_INTERVAL_MS = 10_000L

    private val MAX_UNACKED_SERVER_BYTES = 256 * 1024
    private val MAX_PENDING_CLIENT_BYTES = 256 * 1024
    private val MAX_PENDING_CLIENT_PACKETS = 128
    private val MAX_WRITE_QUEUE_BYTES = 256 * 1024
    private val MAX_PENDING_CH_BYTES = 64 * 1024
    private val RTO_MS = 200L
    private val MAX_RTO_MS = 2_000L
    private val WINDOW_WAIT_MS = 5_000L
    private val SESSION_IDLE_TIMEOUT_MS = 120_000L

    class TcpSession(
        val key: ConnectionKey,
        @Volatile var clientSeq: Long,
        @Volatile var serverSeq: Long,
        @Volatile var serverSeqAcked: Long,
        @Volatile var state: State,
        @Volatile var realSocket: Socket? = null,
        val useDpi: Boolean = true
    ) {
        val closed = AtomicBoolean(false)
        val dpiApplied = AtomicBoolean(false)
        var rxJob: Job? = null
        var rtxJob: Job? = null
        var txJob: Job? = null

        val pendingClient = TreeMap<Long, ByteArray>()
        var pendingClientBytes = 0

        val unackedServer = TreeMap<Long, ByteArray>()
        var unackedServerBytes = 0

        val writeQueue = ArrayDeque<ByteArray>()
        var writeQueueBytes = 0

        var pendingClientHello: ByteArray? = null
        var pendingClientHelloBytes = 0

        @Volatile var lastActivity: Long = System.currentTimeMillis()

        val lock = Any()
    }

    enum class State { SYN_RECEIVED, ESTABLISHED, CLOSING, CLOSED }

    private fun seqLess(a: Long, b: Long): Boolean =
        ((a - b) and 0xFFFFFFFFL) > 0x7FFFFFFFL

    private fun seqLessEq(a: Long, b: Long): Boolean =
        a == b || seqLess(a, b)

    private fun seqAdd(a: Long, n: Int): Long = (a + n) and 0xFFFFFFFFL

    private suspend fun writeTunSafe(writeTun: (ByteArray) -> Unit, packet: ByteArray) {
        tunWriteMutex.withLock { writeTun(packet) }
    }

    private fun logProtectFail(dstIp: String, dstPort: Int) {
        val now = System.currentTimeMillis()
        val prev = lastProtectFailLog.get()
        if (now - prev >= PROTECT_FAIL_LOG_INTERVAL_MS && lastProtectFailLog.compareAndSet(prev, now)) {
            onLog("[TCP] protect() failed for $dstIp:$dstPort (rate-limited)")
        }
    }

    fun handlePacket(buf: ByteArray, writeTun: (ByteArray) -> Unit) {
        val ipHL = PacketUtils.parseIpHeaderLen(buf)
        if (ipHL < 20 || buf.size < ipHL + 20) return

        val dstPort = PacketUtils.parseTcpDstPort(buf, ipHL)

        val srcIp = PacketUtils.parseIpSrc(buf)
        val dstIp = PacketUtils.parseIpDst(buf)
        val srcPort = PacketUtils.parseTcpSrcPort(buf, ipHL)
        val seq = PacketUtils.parseTcpSeq(buf, ipHL)
        val ack = PacketUtils.parseTcpAck(buf, ipHL)
        val flags = PacketUtils.parseTcpFlags(buf, ipHL)
        val payload = PacketUtils.parseTcpPayload(buf, ipHL)

        val key = ConnectionKey(
            PacketUtils.bytesToIp(srcIp), srcPort,
            PacketUtils.bytesToIp(dstIp), dstPort,
            6
        )

        if (dstPort !in strategy.tcpPorts) {
            passthroughTcp(key, srcIp, dstIp, srcPort, dstPort, seq, ack, flags, payload, writeTun)
            return
        }

        when {
            flags and PacketUtils.FLAG_SYN != 0 && flags and PacketUtils.FLAG_ACK == 0 -> {
                handleSyn(key, seq, srcIp, dstIp, srcPort, dstPort, writeTun, useDpi = true)
            }

            flags and PacketUtils.FLAG_RST != 0 -> {
                val session = activeConnections.remove(key)
                if (session != null) {
                    onLog("[TCP] client RST ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort}")
                    closeSession(session)
                }
            }

            flags and PacketUtils.FLAG_FIN != 0 -> {
                val session = activeConnections[key]
                if (session != null) {
                    val clientNext = seqAdd(seq, payload.size + 1)
                    onLog("[TCP] client FIN ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort} (payload=${payload.size})")
                    scope.launch {
                        try {
                            val ackPkt = PacketUtils.buildIpTcpPacket(
                                srcIp = dstIp, dstIp = srcIp,
                                srcPort = dstPort, dstPort = srcPort,
                                seq = session.serverSeqAcked,
                                ack = clientNext,
                                flags = PacketUtils.FLAG_FIN or PacketUtils.FLAG_ACK
                            )
                            writeTunSafe(writeTun, ackPkt)
                        } catch (_: Exception) {}
                    }
                    closeSession(session)
                }
            }

            flags and PacketUtils.FLAG_ACK != 0 -> {
                val session = activeConnections[key] ?: run {
                    onLog("[TCP] DROP [no-session ACK] ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort} payload=${payload.size}")
                    return
                }
                session.lastActivity = System.currentTimeMillis()
                if (session.state == State.ESTABLISHED) {
                    handleClientAck(session, ack)
                }
                if (payload.isNotEmpty()) {
                    handleClientData(session, seq, payload, srcIp, dstIp, srcPort, dstPort, writeTun)
                }
            }
        }
    }

    private fun handleClientAck(session: TcpSession, ack: Long) {
        synchronized(session.lock) {
            if (seqLessEq(ack, session.serverSeqAcked)) return

            if (seqLess(session.serverSeq, ack)) {
                session.unackedServer.clear()
                session.unackedServerBytes = 0
                session.serverSeqAcked = ack
                return
            }

            val toRemove = ArrayList<Long>()
            for ((s, data) in session.unackedServer) {
                val end = seqAdd(s, data.size)
                if (seqLessEq(end, ack)) {
                    toRemove.add(s)
                    session.unackedServerBytes -= data.size
                } else break
            }
            for (s in toRemove) session.unackedServer.remove(s)
            session.serverSeqAcked = ack
        }
    }

    private fun handleClientData(
        session: TcpSession,
        seq: Long,
        payload: ByteArray,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ) {
        onLog("[TCP] client data ${session.key.dstIp}:${session.key.dstPort} " +
          "seq=$seq len=${payload.size} expected=${session.clientSeq} " +
          "closed=${session.closed.get()} state=${session.state} " +
          "dpiApplied=${session.dpiApplied.get()} queueBytes=${session.writeQueueBytes}")
        
        if (session.closed.get()) {
            onLog("[TCP] DROP [client data on closed session] ${session.key.srcIp}:${session.key.srcPort} -> ${session.key.dstIp}:${session.key.dstPort} len=${payload.size}")
            return
        }

        val ackNow: Long
        synchronized(session.lock) {
            when {
                seq == session.clientSeq -> {
                    enqueueWriteLocked(session, payload)
                    session.clientSeq = seqAdd(session.clientSeq, payload.size)
                }
                seqLess(seq, session.clientSeq) -> {
                    val end = seqAdd(seq, payload.size)
                    if (seqLess(session.clientSeq, end)) {
                        val overlap = ((session.clientSeq - seq) and 0xFFFFFFFFL).toInt()
                        if (overlap in 1 until payload.size) {
                            val trimmed = payload.copyOfRange(overlap, payload.size)
                            enqueueWriteLocked(session, trimmed)
                            session.clientSeq = seqAdd(session.clientSeq, trimmed.size)
                        }
                    }
                }
                else -> {
                    val gap = (seq - session.clientSeq) and 0xFFFFFFFFL
                    if (gap in 1 until MAX_PENDING_CLIENT_BYTES.toLong()) {
                        if (session.pendingClientBytes + payload.size <= MAX_PENDING_CLIENT_BYTES &&
                            session.pendingClient.size < MAX_PENDING_CLIENT_PACKETS &&
                            !session.pendingClient.containsKey(seq)
                        ) {
                            session.pendingClient[seq] = payload
                            session.pendingClientBytes += payload.size
                        } else {
                            onLog("[TCP] DROP [pending overflow] ${session.key.dstIp}:${session.key.dstPort} gap=$gap bytes=${session.pendingClientBytes}")
                        }
                    } else if (gap >= MAX_PENDING_CLIENT_BYTES.toLong()) {
                        onLog("[TCP] DROP [gap too large] ${session.key.dstIp}:${session.key.dstPort} gap=$gap")
                    }
                }
            }

            while (true) {
                val entry = session.pendingClient.firstEntry() ?: break
                if (entry.key == session.clientSeq) {
                    val data = entry.value
                    session.pendingClient.remove(entry.key)
                    session.pendingClientBytes -= data.size
                    enqueueWriteLocked(session, data)
                    session.clientSeq = seqAdd(session.clientSeq, data.size)
                } else if (seqLess(entry.key, session.clientSeq)) {
                    session.pendingClient.remove(entry.key)
                    session.pendingClientBytes -= entry.value.size
                } else break
            }

            ackNow = session.clientSeq
        }

        scope.launch {
            try {
                val ackPkt = PacketUtils.buildIpTcpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    seq = session.serverSeqAcked,
                    ack = ackNow,
                    flags = PacketUtils.FLAG_ACK
                )
                writeTunSafe(writeTun, ackPkt)
            } catch (_: Exception) {}
        }
    }

    private fun enqueueWriteLocked(session: TcpSession, data: ByteArray) {
        if (data.isEmpty()) return
        if (session.writeQueueBytes + data.size > MAX_WRITE_QUEUE_BYTES) {
            onLog("[TCP] DROP [writeQueue overflow] ${session.key.dstIp}:${session.key.dstPort} bytes=${session.writeQueueBytes}")
            return
        }
        session.writeQueue.addLast(data)
        session.writeQueueBytes += data.size
    }

    private fun isFullTlsClientHello(data: ByteArray): Boolean {
        if (data.size < 9) return false
        if (data[0] != 0x16.toByte()) return false
        val recordLen = ((data[3].toInt() and 0xFF) shl 8) or (data[4].toInt() and 0xFF)
        if (recordLen <= 0 || recordLen > 16384) return false
        return data.size >= 5 + recordLen
    }

    /** Извлечь SNI (hostname) из TLS ClientHello. Возвращает null, если не найдено. */
    private fun extractSni(hello: ByteArray): String? {
        val off = FakePackets.findSniOffset(hello)
        if (off < 0 || off + 5 > hello.size) return null
        val nameLen = ((hello[off + 3].toInt() and 0xFF) shl 8) or (hello[off + 4].toInt() and 0xFF)
        val nameStart = off + 5
        if (nameStart + nameLen > hello.size || nameLen <= 0) return null
        return try {
            String(hello, nameStart, nameLen, Charsets.US_ASCII)
        } catch (_: Exception) { null }
    }

    /**
     * Отправить fake-пакет через TUN с тем же seq, что у реального ClientHello.
     * TTL=3 → умрёт до сервера, но дойдёт до DPI. TCP seq реального потока НЕ сдвигается,
     * потому что fake идёт через TUN, а не через socket.getOutputStream().
     */
    private suspend fun sendFakeTun(
        writeTun: (ByteArray) -> Unit,
        clientIp: ByteArray,
        serverIp: ByteArray,
        clientPort: Int,
        serverPort: Int,
        seq: Long,
        ack: Long,
        fakePayload: ByteArray,
        fakeTtl: Int
    ) {
        try {
            // От имени клиента к серверу (исходящий fake) — DPI видит «неправильный» ClientHello.
            val pkt = PacketUtils.buildIpTcpPacket(
                srcIp = clientIp, dstIp = serverIp,
                srcPort = clientPort, dstPort = serverPort,
                seq = seq,
                ack = ack,
                flags = PacketUtils.FLAG_PSH or PacketUtils.FLAG_ACK,
                payload = fakePayload,
                ttl = fakeTtl
            )
            writeTunSafe(writeTun, pkt)
        } catch (e: Exception) {
            onLog("[DPI] fake-TUN send error: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private suspend fun writeQueueLoop(
        session: TcpSession,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ) {
        onLog("[TCP] writeQueueLoop started ...")
        var waited = 0L
        while (session.realSocket == null &&
            !session.closed.get() &&
            currentCoroutineContext().isActive &&
            waited < 10_000L
        ) {
            delay(20); waited += 20
        }
        val sock = session.realSocket ?: run {
            onLog("[TCP] writeQueueLoop: no socket after ${waited}ms ${session.key.dstIp}:${session.key.dstPort}")
            return
        }
        val out = try { sock.getOutputStream() } catch (e: Exception) {
            onLog("[TCP] writeQueueLoop: getOutputStream failed ${session.key.dstIp}:${session.key.dstPort} - ${e.message}")
            return
        }

        try {
            while (!session.closed.get() && currentCoroutineContext().isActive) {
                val chunk: ByteArray? = synchronized(session.lock) {
                    if (session.writeQueue.isEmpty()) null
                    else {
                        val c = session.writeQueue.removeFirst()
                        session.writeQueueBytes -= c.size
                        c
                    }
                }
                if (chunk == null) {
                    delay(5)
                    continue
                }
                try {
                    if (!session.useDpi) {
                        out.write(chunk); out.flush(); continue
                    }
                    if (session.dpiApplied.get()) {
                        out.write(chunk); out.flush(); continue
                    }

                    val isTlsStart = chunk.isNotEmpty() && chunk[0] == 0x16.toByte()
                    val accumulated: ByteArray?
                    synchronized(session.lock) {
                        if (session.pendingClientHello == null && isTlsStart) {
                            session.pendingClientHello = chunk
                            session.pendingClientHelloBytes = chunk.size
                        } else if (session.pendingClientHello != null) {
                            val prev = session.pendingClientHello!!
                            if (session.pendingClientHelloBytes + chunk.size > MAX_PENDING_CH_BYTES) {
                                session.pendingClientHello = null
                                session.pendingClientHelloBytes = 0
                            } else {
                                val merged = ByteArray(prev.size + chunk.size)
                                prev.copyInto(merged, 0)
                                chunk.copyInto(merged, prev.size)
                                session.pendingClientHello = merged
                                session.pendingClientHelloBytes = merged.size
                            }
                        }
                        accumulated = session.pendingClientHello
                    }

                    if (accumulated == null) {
                        out.write(chunk); out.flush(); continue
                    }

                    if (!isFullTlsClientHello(accumulated)) {
                        onLog("[TCP] wait-full-CH have=${accumulated.size}")
                        continue
                    }

                    val fullHello = accumulated
                    if (session.dpiApplied.compareAndSet(false, true)) {
                        synchronized(session.lock) {
                            session.pendingClientHello = null
                            session.pendingClientHelloBytes = 0
                        }
                        onLog("[TCP] apply-DPI full-CH=${fullHello.size} first=0x${(fullHello[0].toInt() and 0xFF).toString(16)}")

                        val clientSeqAtSend: Long
                        val serverAck: Long
                        synchronized(session.lock) {
                            clientSeqAtSend = session.clientSeq - fullHello.size  // seq самого ClientHello
                            serverAck = session.serverSeqAcked
                        }

                        // 1) FAKE через TUN (если стратегия требует) — с тем же seq, TTL=fakeTtl.
                        if (strategy.dpiDesync.contains(DesyncMethod.FAKE)) {
                            val sni = extractSni(fullHello)
                            val fakePayload = if (sni != null) {
                                FakePackets.buildTlsClientHello(sni, randomize = strategy.fakeTlsMod == com.zapret.droid.strategies.FakeTlsMod.RND)
                            } else {
                                FakePackets.buildTlsClientHello(strategy.fakeTlsSni, randomize = strategy.fakeTlsMod == com.zapret.droid.strategies.FakeTlsMod.RND)
                            }
                            onLog("[DPI] fake-TUN: sni=${sni ?: strategy.fakeTlsSni} size=${fakePayload.size} ttl=${strategy.fakeTtl} repeats=${strategy.dpiDesyncRepeats}")
                            repeat(strategy.dpiDesyncRepeats) {
                                sendFakeTun(
                                    writeTun, srcIp, dstIp, srcPort, dstPort,
                                    seq = clientSeqAtSend,
                                    ack = serverAck,
                                    fakePayload = fakePayload,
                                    fakeTtl = strategy.fakeTtl
                                )
                            }
                        }

                        // 2) Реальный ClientHello — через сокет, без fake в OutputStream.
                        //    Split — безопасен (не сдвигает seq реального потока).
                        DpiBypass(strategy).applyOnConnect(sock, fullHello, out) { onLog(it) }
                    } else {
                        out.write(fullHello); out.flush()
                    }
                } catch (e: Exception) {
                    val msg = e.message ?: e.javaClass.simpleName
                    if (!session.closed.get()) {
                        onLog("[TCP] write closed ${session.key.dstIp}:${session.key.dstPort} - $msg")
                    }
                    closeSession(session)
                    return
                }
            }

            val leftover: ByteArray?
            synchronized(session.lock) {
                leftover = session.pendingClientHello
                session.pendingClientHello = null
                session.pendingClientHelloBytes = 0
            }
            if (leftover != null && leftover.isNotEmpty() && !session.closed.get()) {
                try { out.write(leftover); out.flush() } catch (_: Exception) {}
            }
        } catch (_: Exception) {}
    }

    private fun handleSyn(
        key: ConnectionKey,
        clientSeq: Long,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit,
        useDpi: Boolean
    ) {
        val existing = activeConnections[key]
        if (existing != null) {
            if (existing.closed.get()) return
            val isn = (existing.serverSeqAcked - 1) and 0xFFFFFFFFL
            onLog("[TCP] SYN retransmit ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort} (resend SYN-ACK)")
            scope.launch {
                try {
                    val synAck = PacketUtils.buildIpTcpPacket(
                        srcIp = dstIp, dstIp = srcIp,
                        srcPort = dstPort, dstPort = srcPort,
                        seq = isn,
                        ack = seqAdd(clientSeq, 1),
                        flags = PacketUtils.FLAG_SYN or PacketUtils.FLAG_ACK,
                        windowSize = 65535
                    )
                    writeTunSafe(writeTun, synAck)
                } catch (_: Exception) {}
            }
            return
        }

        val serverIsn = secureRandom.nextInt().toLong() and 0xFFFFFFFFL
        val session = TcpSession(
            key = key,
            clientSeq = seqAdd(clientSeq, 1),
            serverSeq = seqAdd(serverIsn, 1),
            serverSeqAcked = seqAdd(serverIsn, 1),
            state = State.SYN_RECEIVED,
            realSocket = null,
            useDpi = useDpi
        )
        if (activeConnections.putIfAbsent(key, session) != null) {
            onLog("[TCP] SYN race ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort} (session already added)")
            return
        }
        if (!connectingKeys.add(key)) {
            onLog("[TCP] SYN connectingKeys busy ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort}")
            return
        }

        val synAck = PacketUtils.buildIpTcpPacket(
            srcIp = dstIp, dstIp = srcIp,
            srcPort = dstPort, dstPort = srcPort,
            seq = serverIsn,
            ack = seqAdd(clientSeq, 1),
            flags = PacketUtils.FLAG_SYN or PacketUtils.FLAG_ACK,
            windowSize = 65535
        )
        scope.launch {
            try { writeTunSafe(writeTun, synAck) } catch (_: Exception) {}
        }
        onLog("[TCP] SYN-ACK (early) ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort} useDpi=$useDpi")

        scope.launch {
            var sock: Socket? = null
            try {
                sock = Socket()
                if (ourAppInVpn) {
                    if (!ProtectUtils.protectTcp(vpnService, sock)) {
                        logProtectFail(key.dstIp, key.dstPort)
                        onLog("[TCP] protect fail — proceeding WITHOUT protect ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort}")
                    }
                }
                sock.tcpNoDelay = true
                sock.connect(InetSocketAddress(key.dstIp, key.dstPort), 10_000)

                if (session.closed.get()) {
                    onLog("[TCP] connect finished but session closed ${key.dstIp}:${key.dstPort}")
                    try { sock.close() } catch (_: Exception) {}
                    return@launch
                }

                session.realSocket = sock
                synchronized(session.lock) { session.state = State.ESTABLISHED }

                onLog("[TCP] connect OK ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort}")

                session.txJob = launch { writeQueueLoop(session, srcIp, dstIp, srcPort, dstPort, writeTun) }
                session.rxJob = launch { forwardServerToClient(session, srcIp, dstIp, srcPort, dstPort, writeTun) }
                session.rtxJob = launch { retransmitLoop(session, srcIp, dstIp, srcPort, dstPort, writeTun) }
            } catch (e: Exception) {
                val reason = "connect fail: ${e.message ?: e.javaClass.simpleName}"
                onLog("[TCP] $reason ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort} (sending RST)")
                try { sock?.close() } catch (_: Exception) {}
                if (!session.closed.get()) {
                    abortSessionWithRst(session, srcIp, dstIp, srcPort, dstPort, writeTun, reason)
                }
            } finally {
                connectingKeys.remove(key)
            }
        }
    }

    private fun abortSessionWithRst(
        session: TcpSession,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit,
        reason: String
    ) {
        if (!session.closed.compareAndSet(false, true)) return
        session.state = State.CLOSED
        activeConnections.remove(session.key, session)
        onLog("[TCP] DROP [$reason] ${session.key.srcIp}:${session.key.srcPort} -> ${session.key.dstIp}:${session.key.dstPort} (sending RST)")
        scope.launch {
            try {
                val rst = PacketUtils.buildIpTcpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    seq = session.serverSeqAcked,
                    ack = session.clientSeq,
                    flags = PacketUtils.FLAG_RST or PacketUtils.FLAG_ACK
                )
                writeTunSafe(writeTun, rst)
            } catch (_: Exception) {}
        }
        try { session.realSocket?.close() } catch (_: Exception) {}
        session.txJob?.cancel()
        session.rxJob?.cancel()
        session.rtxJob?.cancel()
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
        val input = try { sock.getInputStream() } catch (e: Exception) {
            onLog("[TCP] getInputStream failed ${session.key.dstIp}:${session.key.dstPort} - ${e.message}")
            return
        }
        try {
            while (currentCoroutineContext().isActive && !session.closed.get()) {
                val n = withContext(Dispatchers.IO) { input.read(bufArray) }
                if (n < 0) break
                if (session.closed.get()) break
                val data = bufArray.copyOf(n)

                val seqToSend: Long
                val ackToUse: Long
                synchronized(session.lock) {
                    seqToSend = session.serverSeq
                    ackToUse = session.clientSeq
                    session.unackedServer[seqToSend] = data
                    session.unackedServerBytes += data.size
                    session.serverSeq = seqAdd(session.serverSeq, data.size)
                }

                val dataPkt = PacketUtils.buildIpTcpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    seq = seqToSend,
                    ack = ackToUse,
                    flags = PacketUtils.FLAG_PSH or PacketUtils.FLAG_ACK,
                    payload = data
                )
                writeTunSafe(writeTun, dataPkt)

                var waited = 0L
                while (!session.closed.get() &&
                    session.unackedServerBytes > MAX_UNACKED_SERVER_BYTES &&
                    waited < WINDOW_WAIT_MS
                ) {
                    delay(20)
                    waited += 20
                }
                if (waited >= WINDOW_WAIT_MS) {
                    onLog("[TCP] window stall ${session.key.dstIp}:${session.key.dstPort} unacked=${session.unackedServerBytes}")
                }
            }
        } catch (_: Exception) {}

        if (!session.closed.compareAndSet(false, true)) {
            try { sock.close() } catch (_: Exception) {}
            return
        }
        session.state = State.CLOSED
        activeConnections.remove(session.key)
        onLog("[TCP] server closed ${session.key.dstIp}:${session.key.dstPort} (send FIN)")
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

    private suspend fun retransmitLoop(
        session: TcpSession,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ) {
        var rto = RTO_MS
        while (currentCoroutineContext().isActive && !session.closed.get()) {
            delay(rto)
            if (session.closed.get()) break
            val toResend: List<Pair<Long, ByteArray>> = synchronized(session.lock) {
                if (session.unackedServer.isEmpty()) {
                    rto = RTO_MS
                    emptyList()
                } else {
                    rto = min(MAX_RTO_MS, rto * 2)
                    session.unackedServer.entries.map { it.key to it.value }
                }
            }
            for ((seq, data) in toResend) {
                if (session.closed.get()) break
                try {
                    val pkt = PacketUtils.buildIpTcpPacket(
                        srcIp = dstIp, dstIp = srcIp,
                        srcPort = dstPort, dstPort = srcPort,
                        seq = seq,
                        ack = session.clientSeq,
                        flags = PacketUtils.FLAG_PSH or PacketUtils.FLAG_ACK,
                        payload = data
                    )
                    writeTunSafe(writeTun, pkt)
                } catch (_: Exception) {}
            }
        }
    }

    private fun passthroughTcp(
        key: ConnectionKey,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray,
        writeTun: (ByteArray) -> Unit
    ) {
        val existing = activeConnections[key]
        if (existing == null) {
            if (flags and PacketUtils.FLAG_SYN != 0 && flags and PacketUtils.FLAG_ACK == 0) {
                handleSyn(key, seq, srcIp, dstIp, srcPort, dstPort, writeTun, useDpi = false)
            } else {
                onLog("[TCP] DROP [no-session ${flagsStr(flags)}] ${key.srcIp}:${key.srcPort} -> ${key.dstIp}:${key.dstPort} payload=${payload.size} (sending RST)")
                scope.launch {
                    try {
                        val rst = PacketUtils.buildIpTcpPacket(
                            srcIp = dstIp, dstIp = srcIp,
                            srcPort = dstPort, dstPort = srcPort,
                            seq = ack, ack = seqAdd(seq, payload.size),
                            flags = PacketUtils.FLAG_RST or PacketUtils.FLAG_ACK
                        )
                        writeTunSafe(writeTun, rst)
                    } catch (_: Exception) {}
                }
            }
            return
        }

        if (flags and PacketUtils.FLAG_RST != 0) {
            activeConnections.remove(key)
            closeSession(existing)
            return
        }
        if (flags and PacketUtils.FLAG_FIN != 0) {
            closeSession(existing)
            return
        }
        if (flags and PacketUtils.FLAG_ACK != 0 && existing.state == State.ESTABLISHED) {
            existing.lastActivity = System.currentTimeMillis()
            handleClientAck(existing, ack)
            if (payload.isNotEmpty()) {
                handleClientData(existing, seq, payload, srcIp, dstIp, srcPort, dstPort, writeTun)
            }
        }
    }

    private fun closeSession(session: TcpSession) {
        if (!session.closed.compareAndSet(false, true)) return
        session.state = State.CLOSED
        activeConnections.remove(session.key)
        try { session.realSocket?.close() } catch (_: Exception) {}
        session.txJob?.cancel()
        session.rxJob?.cancel()
        session.rtxJob?.cancel()
    }

    fun cleanup() {
        val now = System.currentTimeMillis()
        val toClose = ArrayList<TcpSession>()
        for (session in activeConnections.values) {
            if (now - session.lastActivity > SESSION_IDLE_TIMEOUT_MS) {
                toClose.add(session)
            }
        }
        for (s in toClose) {
            onLog("[TCP] idle timeout ${s.key.dstIp}:${s.key.dstPort}")
            closeSession(s)
        }
    }

    fun onVpnRevoked() {
        onLog("[TCP] VPN revoked — closing all TCP sessions (${activeConnections.size})")
        activeConnections.values.forEach { closeSession(it) }
        activeConnections.clear()
        connectingKeys.clear()
    }

    fun shutdown() {
        onLog("[TCP] shutdown — closing ${activeConnections.size} sessions")
        scope.cancel()
        activeConnections.values.forEach {
            it.closed.set(true)
            it.state = State.CLOSED
            try { it.realSocket?.close() } catch (_: Exception) {}
            it.txJob?.cancel()
            it.rxJob?.cancel()
            it.rtxJob?.cancel()
        }
        activeConnections.clear()
        connectingKeys.clear()
    }

    private fun flagsStr(flags: Int): String {
        val sb = StringBuilder()
        if (flags and PacketUtils.FLAG_SYN != 0) sb.append("SYN,")
        if (flags and PacketUtils.FLAG_ACK != 0) sb.append("ACK,")
        if (flags and PacketUtils.FLAG_FIN != 0) sb.append("FIN,")
        if (flags and PacketUtils.FLAG_RST != 0) sb.append("RST,")
        if (flags and PacketUtils.FLAG_PSH != 0) sb.append("PSH,")
        if (sb.isEmpty()) return "0x${Integer.toHexString(flags)}"
        return sb.dropLast(1).toString()
    }
}
