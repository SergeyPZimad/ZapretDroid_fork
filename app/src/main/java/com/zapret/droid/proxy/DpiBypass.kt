package com.zapret.droid.proxy

import com.zapret.droid.strategies.*
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket

/**
 * DPI-обход в socket-режиме.
 *
 * ВАЖНО про fake:
 *  - Fake-пакеты в ТОТ ЖЕ OutputStream, что и реальный ClientHello, СДВИГАЮТ TCP seq
 *    реального потока (TCP присваивает seq всем байтам, включая fake). Даже если
 *    fake не долетают до сервера (TTL=3), сервер получает реальный ClientHello
 *    с seq = исходный + N*fakeSize → дыра в seq → out-of-order → TLS ломается
 *    (ERR_CONNECTION_CLOSED / ERR_SSL_VERSION_OR_CIPHER_MISMATCH).
 *  - Корректный fake возможен ТОЛЬКО через TUN (сырой IPv4/TCP с поддельным seq),
 *    не через socket.getOutputStream(). В этой архитектуре такого нет.
 *  - Поэтому fake в socket-режиме ОТКЛЮЧЁН. Все стратегии сводятся к SPLIT
 *    (разные позиции разреза ClientHello). Это безопасно и не ломает TLS.
 *
 * BADSEQ / ipIdZero — no-op в socket-режиме (нужен контроль над seq/IP ID,
 * которого java.net.Socket не даёт).
 */
class DpiBypass(private val strategy: Strategy) {

    fun applyOnConnect(socket: Socket, clientData: ByteArray, out: OutputStream, log: (String) -> Unit = {}) {
        socket.tcpNoDelay = true

        if (strategy.fooling.contains(FoolingMethod.BADSEQ)) {
            log("[DPI] BADSEQ not supported in socket mode — ignored")
        }
        if (strategy.ipIdZero) {
            log("[DPI] ipIdZero not supported in socket mode — ignored")
        }
        if (strategy.dpiDesync.contains(DesyncMethod.FAKE)) {
            log("[DPI] FAKE disabled in socket mode (would shift TCP seq) — using SPLIT only")
        }

        val pos = getSplitPosition(clientData, strategy.splitPos)
        sendSplit(out, clientData, pos, log)
    }

    fun applyOnUdpSend(socket: DatagramSocket, realDst: InetSocketAddress, payload: ByteArray): Boolean {
        // UDP fake безопасен: datagram-сокет не имеет «seq потока», каждый send —
        // отдельный пакет. TTL=3 → fake не долетают до сервера, но до DPI — да.
        var fakeSent = true
        if (strategy.dpiDesync.contains(DesyncMethod.FAKE)) {
            val fakeData = getFakeUdpData()
            val ttlApplied = setUdpTtl(socket, strategy.fakeTtl)
            if (ttlApplied) {
                repeat(strategy.dpiDesyncRepeats) {
                    try {
                        socket.send(DatagramPacket(fakeData, fakeData.size, realDst))
                    } catch (_: Exception) {}
                }
                setUdpTtl(socket, 64)
            } else {
                fakeSent = false
            }
        }
        socket.send(DatagramPacket(payload, payload.size, realDst))
        return fakeSent
    }

    private fun setUdpTtl(socket: DatagramSocket, ttl: Int): Boolean {
        return try {
            val implField = DatagramSocket::class.java.getDeclaredField("impl")
            implField.isAccessible = true
            val impl = implField.get(socket)
            val setOptMethod = impl.javaClass.getMethod(
                "setOption", Int::class.java, Any::class.java
            )
            setOptMethod.invoke(impl, 0x03 /* IP_TTL */, ttl)
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Чистый split: оба куска — реальные данные, TTL=64. Порядок правильный.
     * Без fake — TCP seq не сдвигается, сервер собирает валидный ClientHello.
     */
    private fun sendSplit(out: OutputStream, data: ByteArray, splitAt: Int, log: (String) -> Unit) {
        if (data.size < 2) {
            try { out.write(data); out.flush() } catch (_: Exception) {}
            log("[DPI] split skipped (size=${data.size}) — sent as-is")
            return
        }
        val pos = splitAt.coerceIn(1, data.size - 1)
        try {
            out.write(data, 0, pos)
            out.flush()
            Thread.sleep(1)
            out.write(data, pos, data.size - pos)
            out.flush()
            log("[DPI] split at pos=$pos (sizes: $pos + ${data.size - pos})")
        } catch (e: Exception) {
            log("[DPI] split failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun getSplitPosition(data: ByteArray, pos: SplitPos): Int = when (pos) {
        SplitPos.POS_1 -> 1
        SplitPos.POS_2 -> 2
        SplitPos.MIDSLD -> {
            val mid = FakePackets.findSniMidSld(data)
            if (mid > 0) mid else data.size / 2
        }
        SplitPos.SNIEXT_PLUS_1 -> {
            val off = FakePackets.findSniOffset(data)
            if (off > 0) off + 1 else data.size / 2
        }
    }

    private fun getFakeUdpData(): ByteArray = when (strategy.fakeData) {
        FakeData.QUIC_GOOGLE -> FakePackets.QUIC_INITIAL_GOOGLE
        FakeData.QUIC_DBANK -> FakePackets.QUIC_INITIAL_DBANK
        FakeData.STUN -> FakePackets.STUN_BINDING
        else -> FakePackets.UNKNOWN_UDP
    }
}
