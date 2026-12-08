package com.zapret.droid.ui

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.zapret.droid.R
import java.util.ArrayDeque

/**
 * FIX: краш "Inconsistency detected. Invalid view holder adapter position".
 *
 * Причина: addLog() дёргал notifyItemInserted(0) на КАЖДОЕ сообщение,
 * а сообщения приходят сотнями в секунду. RecyclerView не успевал
 * синхронизировать ViewHolder'ы → при layout позиция в адаптере
 * не совпадала с позицией вьюхи.
 *
 * Решение:
 *  - копим логи в ArrayDeque (без уведомлений);
 *  - обновляем UI БАТЧЕМ через notifyDataSetChanged() (безопасно);
 *  - ограничиваем буфер ДО уведомления;
 *  - frequency cap: не чаще одного обновления в BATCH_INTERVAL_MS.
 */
class LogAdapter : RecyclerView.Adapter<LogAdapter.VH>() {

    private val logs = ArrayDeque<String>(MAX_LOGS)
    private var lastNotify = 0L

    private val BATCH_INTERVAL_MS = 200L

    inner class VH(view: View) : RecyclerView.ViewHolder(view) {
        val tvLog: TextView = view.findViewById(R.id.tvLogEntry)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_log, parent, false)
        return VH(view)
    }

    override fun onBindViewHolder(holder: VH, position: Int) {
        // Безопасно: position всегда в пределах logs, т.к. обновляем только
        // через notifyDataSetChanged().
        if (position in 0 until logs.size) {
            holder.tvLog.text = logs.elementAt(position)
        }
    }

    override fun getItemCount(): Int = logs.size

    /**
     * Добавить лог. UI обновляется не чаще BATCH_INTERVAL_MS,
     * чтобы RecyclerView не захлёбывался.
     */
    fun addLog(msg: String) {
        logs.addFirst("[${currentTime()}] $msg")
        while (logs.size > MAX_LOGS) logs.removeLast()

        val now = System.currentTimeMillis()
        if (now - lastNotify >= BATCH_INTERVAL_MS) {
            lastNotify = now
            notifyDataSetChanged()
        }
    }

    /** Полная замена списка (при открытии экрана / смене стратегии). */
    fun setLogs(newLogs: List<String>) {
        logs.clear()
        // newLogs уже в порядке «новые сверху» — кладём как есть.
        newLogs.forEach { logs.addLast(it) }
        while (logs.size > MAX_LOGS) logs.removeLast()
        lastNotify = System.currentTimeMillis()
        notifyDataSetChanged()
    }

    fun clear() {
        logs.clear()
        lastNotify = System.currentTimeMillis()
        notifyDataSetChanged()
    }

    private fun currentTime(): String {
        val cal = java.util.Calendar.getInstance()
        return "%02d:%02d:%02d".format(
            cal.get(java.util.Calendar.HOUR_OF_DAY),
            cal.get(java.util.Calendar.MINUTE),
            cal.get(java.util.Calendar.SECOND)
        )
    }

    companion object {
        private const val MAX_LOGS = 200
    }
}
