package com.zapret.droid.proxy

import com.zapret.droid.strategies.*
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket

class DpiBypass(private val strategy: Strategy) {

    /**
     * Применяет DPI-обход к первому пакету клиента (обычно TLS ClientHello).
     *
     * ВАЖНО про BADSEQ / ipIdZero:
     *  - Реальные пакеты к серверу мы шлём через java.net.Socket, который НЕ даёт
     *    контроля над TCP seq / IP ID. BADSEQ и ipIdZero физически не реализуемы
     *    в socket-режиме — они имеют смысл только при прямой сборке пакетов в TUN
     *    (как для SYN-ACK/RST в TcpProxyHandler). Поэтому здесь они — no-op,
     *    о чём пишем в лог один раз на стратегию.
     */
    fun applyOnConnect(socket: Socket, clientData: ByteArray, out: OutputStream, log: (String) -> Unit = {}) {
        socket.tcpNoDelay = true

        if (strategy.fooling.contains(FoolingMethod.BADSEQ)) {
            log("[DPI] BADSEQ not supported in socket mode — ignored")
        }
        if (strategy.ipIdZero) {
            log("[DPI] ipIdZero not supported in socket mode — ignored")
        }

        val methods = strategy.dpiDesync

        when {
            methods.contains(DesyncMethod.SYNDATA) ->
                sendSplit(out, clientData, 1)

            methods.contains(DesyncMethod.MULTIDISORDER) ->
                sendDisorder(socket, out, clientData, getSplitPosition(clientData, strategy.splitPos))

            methods.contains(DesyncMethod.HOSTFAKESPLIT) ->
                sendHostFakeSplit(socket, out, clientData, getSplitPosition(clientData, strategy.splitPos))

            methods.contains(DesyncMethod.FAKE) && methods.contains(DesyncMethod.MULTISPLIT) -> {
                sendFakePackets(socket, out, log)
                sendSplitWithSeqovl(socket, out, clientData, getSplitPosition(clientData, strategy.splitPos))
            }

            methods.contains(DesyncMethod.FAKE) && methods.contains(DesyncMethod.FAKEDSPLIT) -> {
                sendFakePackets(socket, out, log)
                // FIX: sendDisorder больше НЕ ставит TTL=8 на реальный второй кусок.
                sendDisorder(socket, out, clientData, getSplitPosition(clientData, strategy.splitPos))
            }

            methods.contains(DesyncMethod.MULTISPLIT) ->
                sendSplitWithSeqovl(socket, out, clientData, getSplitPosition(clientData, strategy.splitPos))

            methods.contains(DesyncMethod.FAKE) -> {
                sendFakePackets(socket, out, log)
                out.write(clientData)
                out.flush()
            }

            else -> {
                out.write(clientData)
                out.flush()
            }
        }
    }

    /**
     * Отправляет UDP payload с DPI-обходом.
     * @return true если fake отправлены (или не требовались), false если fake нужен,
     *         но TTL выставить не удалось — fake НЕ отправлялись.
     */
    fun applyOnUdpSend(socket: DatagramSocket, realDst: InetSocketAddress, payload: ByteArray): Boolean {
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
                // TTL не выставился — fake долетят до сервера и сломают QUIC.
                fakeSent = false
            }
        }

        socket.send(DatagramPacket(payload, payload.size, realDst))
        return fakeSent
    }

    /**
     * @return true если TTL успешно выставлен.
     */
    private fun setTtl(socket: Socket, ttl: Int): Boolean {
        return try {
            val implField = Socket::class.java.getDeclaredField("impl")
            implField.isAccessible = true
            val impl = implField.get(socket)
            val setOptMethod = impl.javaClass.getMethod("setOption", Int::class.java, Any::class.java)
            setOptMethod.invoke(impl, 0x03 /* IP_TTL */, ttl)
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * TTL для UDP через reflection.
     * @return true если TTL успешно выставлен.
     */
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
     * FIX: если TTL не выставился — fake НЕ отправляем.
     * Иначе fake с TTL=64 долетают до реального сервера и ломают handshake.
     */
    private fun sendFakePackets(socket: Socket, out: OutputStream, log: (String) -> Unit) {
        val fakeData = getFakeTcpData()
        var ttlOk = false
        repeat(strategy.dpiDesyncRepeats) {
            try {
                if (!ttlOk) {
                    ttlOk = setTtl(socket, strategy.fakeTtl)
                    if (!ttlOk) return  // TTL не выставился — прекращаем отправку fake
                }
                out.write(fakeData)
                out.flush()
            } catch (_: Exception) {}
        }
        if (ttlOk) {
            setTtl(socket, 64)
        } else {
            log("[DPI] setTtl failed — fake TCP packets NOT sent (would break handshake)")
        }
    }

    private fun sendSplit(out: OutputStream, data: ByteArray, splitAt: Int) {
        val pos = splitAt.coerceIn(1, data.size - 1)
        out.write(data, 0, pos)
        out.flush()
        Thread.sleep(1)
        out.write(data, pos, data.size - pos)
        out.flush()
    }

    private fun sendSplitWithSeqovl(socket: Socket, out: OutputStream, data: ByteArray, splitAt: Int) {
        val fakeChunk = getFakeTcpData().copyOf(splitAt.coerceAtLeast(1))
        try {
            if (setTtl(socket, strategy.fakeTtl)) {
                out.write(fakeChunk)
                out.flush()
                setTtl(socket, 64)
            }
        } catch (_: Exception) {}

        val pos = splitAt.coerceIn(1, data.size - 1)
        out.write(data, 0, pos)
        out.flush()
        Thread.sleep(1)
        out.write(data, pos, data.size - pos)
        out.flush()
    }

    /**
     * FIX: реальные данные (first/second) отправляются с TTL=64 (дефолт).
     * Раньше second уходил с TTL=8 (fakeTtl) — это ломало TLS-хендшейк,
     * т.к. пакет не долетал до сервера (Google дальше 8 хопов).
     */
    private fun sendDisorder(socket: Socket, out: OutputStream, data: ByteArray, splitAt: Int) {
        val pos = splitAt.coerceIn(1, data.size - 1)
        val first = data.copyOfRange(0, pos)
        val second = data.copyOfRange(pos, data.size)

        // Реальные данные — всегда TTL=64.
        setTtl(socket, 64)
        out.write(second)
        out.flush()
        Thread.sleep(1)
        out.write(first)
        out.flush()
        Thread.sleep(1)
        out.write(second)
        out.flush()
    }

    private fun sendHostFakeSplit(socket: Socket, out: OutputStream, data: ByteArray, splitAt: Int) {
        try {
            if (setTtl(socket, strategy.fakeTtl)) {
                out.write("GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n".toByteArray())
                out.flush()
                setTtl(socket, 64)
            }
        } catch (_: Exception) {}
        sendSplit(out, data, splitAt)
    }

    private fun getSplitPosition(data: ByteArray, pos: SplitPos): Int = when (pos) {
        SplitPos.POS_1 -> 1
        SplitPos.POS_2 -> 2
        SplitPos.MIDSLD -> FakePackets.findSniMidSld(data)
        SplitPos.SNIEXT_PLUS_1 -> {
            val off = FakePackets.findSniOffset(data)
            if (off > 0) off + 1 else data.size / 2
        }
    }

    private fun getFakeTcpData(): ByteArray = when (strategy.fakeTlsMod) {
        FakeTlsMod.RND -> FakePackets.buildTlsClientHello(strategy.fakeTlsSni, randomize = true)
        FakeTlsMod.DUPSID -> FakePackets.buildTlsClientHello(strategy.fakeTlsSni, dupSid = true)
        FakeTlsMod.NONE -> when (strategy.fakeData) {
            FakeData.QUIC_GOOGLE -> FakePackets.QUIC_INITIAL_GOOGLE
            FakeData.QUIC_DBANK -> FakePackets.QUIC_INITIAL_DBANK
            FakeData.TLS_GOOGLE -> FakePackets.TLS_CLIENT_HELLO_GOOGLE
            FakeData.TLS_MAX -> FakePackets.TLS_CLIENT_HELLO_MAX
            FakeData.TLS_4PDA -> FakePackets.TLS_CLIENT_HELLO_4PDA
            FakeData.STUN -> FakePackets.STUN_BINDING
            FakeData.UNKNOWN_UDP -> FakePackets.UNKNOWN_UDP
        }
    }

    private fun getFakeUdpData(): ByteArray = when (strategy.fakeData) {
        FakeData.QUIC_GOOGLE -> FakePackets.QUIC_INITIAL_GOOGLE
        FakeData.QUIC_DBANK -> FakePackets.QUIC_INITIAL_DBANK
        FakeData.STUN -> FakePackets.STUN_BINDING
        else -> FakePackets.UNKNOWN_UDP
    }
}
