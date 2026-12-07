package com.zapret.droid.proxy

import android.net.VpnService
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
    private val RTO_MS = 200L
    private val MAX_RTO_MS = 2_000L
    private val WINDOW_WAIT_MS = 5_000L

    // FIX: таймаут неактивной TCP-сессии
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
                                seq = session.serverSeq,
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

    /**
     * FIX: если ack > serverSeq (клиент ACK-нул больше, чем мы отправили —
     * гонка/битый ACK), НЕ делаем return, а очищаем всё и подтягиваем
     * serverSeqAcked к ack. Иначе unackedServer не чистится никогда →
     * окно растёт → forwardServerToClient встаёт в window stall.
     */
    private fun handleClientAck(session: TcpSession, ack: Long) {
        synchronized(session.lock) {
            if (seqLessEq(ack, session.serverSeqAcked)) return

            // Если ack «перепрыгнул» serverSeq — считаем, что сервер всё отправил,
            // и клиент ACK-нул всё. Чистим полностью.
            if (seqLess(session.serverSeq, ack)) {
                session.unackedServer.clear()
                session.unackedServerBytes = 0
                session
