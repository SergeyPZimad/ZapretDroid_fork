package com.zapret.droid

import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import com.google.android.material.switchmaterial.SwitchMaterial
import com.zapret.droid.service.ZapretVpnService
import com.zapret.droid.strategies.Strategy
import com.zapret.droid.strategies.StrategyPresets
import com.zapret.droid.ui.AppSelectActivity
import com.zapret.droid.ui.LogAdapter
import com.zapret.droid.ui.StrategyAdapter
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var prefs: SharedPreferences
    private lateinit var strategyAdapter: StrategyAdapter
    private lateinit var logAdapter: LogAdapter

    private lateinit var btnToggle: MaterialButton
    private lateinit var btnTelegramConnect: MaterialButton
    private lateinit var btnSelectApps: MaterialButton
    private lateinit var btnExportLogs: MaterialButton
    private lateinit var tvStatus: TextView
    private lateinit var tvSelectedApps: TextView
    private lateinit var switchTelegram: SwitchMaterial
    private lateinit var switchAutostart: SwitchMaterial
    private lateinit var rvStrategies: RecyclerView
    private lateinit var rvLogs: RecyclerView
    private lateinit var statusIndicator: View

    private var selectedStrategy: Strategy = StrategyPresets.GENERAL

    @Volatile private var uiAlive = true

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) startVpnService()
    }

    private val appSelectLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        updateSelectedAppsSummary()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        prefs = getSharedPreferences("zapret_prefs", MODE_PRIVATE)

        initViews()
        loadPreferences()
        setupStrategyList()
        setupLogList()
        setupClickListeners()
        updateSelectedAppsSummary()
        updateStatusUi()

        ZapretVpnService.onStateChanged = { running ->
            runOnUiThread { if (uiAlive) updateStatusUi() }
        }

        ZapretVpnService.onLogUpdate = { msg ->
            runOnUiThread {
                if (!uiAlive) return@runOnUiThread
                logAdapter.addLog(msg)
                if (logAdapter.itemCount > 0) rvLogs.scrollToPosition(0)
            }
        }
    }

    private fun initViews() {
        btnToggle = findViewById(R.id.btnToggle)
        btnTelegramConnect = findViewById(R.id.btnTelegramConnect)
        btnSelectApps = findViewById(R.id.btnSelectApps)
        btnExportLogs = findViewById(R.id.btnExportLogs)
        tvStatus = findViewById(R.id.tvStatus)
        tvSelectedApps = findViewById(R.id.tvSelectedApps)
        switchTelegram = findViewById(R.id.switchTelegram)
        switchAutostart = findViewById(R.id.switchAutostart)
        rvStrategies = findViewById(R.id.rvStrategies)
        rvLogs = findViewById(R.id.rvLogs)
        statusIndicator = findViewById(R.id.statusIndicator)
    }

    private fun loadPreferences() {
        val savedId = prefs.getString("strategy_id", "general") ?: "general"
        selectedStrategy = StrategyPresets.ALL.find { it.id == savedId } ?: StrategyPresets.GENERAL
        switchTelegram.isChecked = prefs.getBoolean("telegram_enabled", true)
        switchAutostart.isChecked = prefs.getBoolean("autostart", false)
    }

    private fun setupStrategyList() {
        strategyAdapter = StrategyAdapter(StrategyPresets.ALL) { strategy ->
            selectedStrategy = strategy
            prefs.edit().putString("strategy_id", strategy.id).apply()
        }
        strategyAdapter.selectedId = selectedStrategy.id
        rvStrategies.layoutManager = LinearLayoutManager(this)
        rvStrategies.adapter = strategyAdapter
    }

    private fun setupLogList() {
        logAdapter = LogAdapter()
        rvLogs.layoutManager = LinearLayoutManager(this)
        rvLogs.adapter = logAdapter

        if (ZapretVpnService.logBuffer.isNotEmpty()) {
            logAdapter.setLogs(ZapretVpnService.snapshotLogs().reversed())
        }
    }

    private fun setupClickListeners() {
        btnToggle.setOnClickListener {
            if (ZapretVpnService.isRunning) stopVpnService() else requestVpnPermission()
        }

        switchTelegram.setOnCheckedChangeListener { _, checked ->
            prefs.edit().putBoolean("telegram_enabled", checked).apply()
            updateStatusUi()
        }

        btnTelegramConnect.setOnClickListener { openTelegramProxy() }

        btnSelectApps.setOnClickListener {
            appSelectLauncher.launch(Intent(this, AppSelectActivity::class.java))
        }

        switchAutostart.setOnCheckedChangeListener { _, checked ->
            prefs.edit().putBoolean("autostart", checked).apply()
        }

        btnExportLogs.setOnClickListener { exportLogs() }
    }

    /** Экспорт всех логов в файл + Share-шит. */
    private fun exportLogs() {
        try {
            val logs = ZapretVpnService.snapshotLogs()
            if (logs.isEmpty()) {
                Toast.makeText(this, "Логов нет", Toast.LENGTH_SHORT).show()
                return
            }
            val dir = getExternalFilesDir("logs") ?: filesDir
            if (!dir.exists()) dir.mkdirs()
            val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val file = File(dir, "zapret_$ts.log")

            val sb = StringBuilder()
            sb.append("# ZapretDroid log export\n")
            sb.append("# generated: ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}\n")
            sb.append("# strategy: ${ZapretVpnService.currentStrategyId}\n")
            sb.append("# running: ${ZapretVpnService.isRunning}\n")
            sb.append("# lines: ${logs.size}\n")
            sb.append("------------------------------------------------------------\n")
            for (line in logs) {
                sb.append(line).append('\n')
            }
            file.writeText(sb.toString())

            val uri: Uri = FileProvider.getUriForFile(
                this,
                "$packageName.fileprovider",
                file
            )

            val share = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, "ZapretDroid logs $ts")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(share, "Отправить лог"))

            Toast.makeText(this, "Сохранено: ${file.absolutePath}", Toast.LENGTH_LONG).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Ошибка экспорта: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun updateSelectedAppsSummary() {
        val saved = prefs.getStringSet("selected_apps", emptySet()) ?: emptySet()
        tvSelectedApps.text = when {
            saved.isEmpty() -> "Все приложения (по умолчанию)"
            saved.size == 1 -> "Выбрано: 1 приложение"
            else -> "Выбрано приложений: ${saved.size}"
        }
    }

    private fun requestVpnPermission() {
        val intent = VpnService.prepare(this)
        if (intent != null) vpnPermissionLauncher.launch(intent) else startVpnService()
    }

    private fun startVpnService() {
        ZapretVpnService.log("Запуск стратегии: ${selectedStrategy.name} (${selectedStrategy.id})")
        val selectedApps = prefs.getStringSet("selected_apps", emptySet()) ?: emptySet()
        val intent = Intent(this, ZapretVpnService::class.java).apply {
            action = ZapretVpnService.ACTION_START
            putExtra(ZapretVpnService.EXTRA_STRATEGY_ID, selectedStrategy.id)
            putExtra(ZapretVpnService.EXTRA_TELEGRAM_ENABLED, switchTelegram.isChecked)
            putStringArrayListExtra(ZapretVpnService.EXTRA_SELECTED_APPS, ArrayList(selectedApps))
        }
        startForegroundService(intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, ZapretVpnService::class.java).apply {
            action = ZapretVpnService.ACTION_STOP
        }
        startService(intent)
    }

    private fun updateStatusUi() {
        if (!uiAlive) return
        val running = ZapretVpnService.isRunning
        btnToggle.text = if (running) "Остановить" else "Запустить"
        tvStatus.text = if (running) "Активен — ${ZapretVpnService.currentStrategyId}" else "Остановлен"
        statusIndicator.setBackgroundResource(
            if (running) R.drawable.indicator_active else R.drawable.indicator_inactive
        )
        rvStrategies.alpha = if (running) 0.5f else 1.0f
        rvStrategies.isEnabled = !running
        btnTelegramConnect.visibility = if (running && switchTelegram.isChecked) View.VISIBLE else View.GONE
        btnSelectApps.isEnabled = !running
        btnSelectApps.alpha = if (running) 0.5f else 1.0f
    }

    private fun openTelegramProxy() {
        val deepLink = "tg://proxy?server=127.0.0.1&port=1443&secret="
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(deepLink)))
        } catch (_: Exception) {
            startActivity(Intent(Intent.ACTION_VIEW,
                Uri.parse("https://t.me/proxy?server=127.0.0.1&port=1443&secret=")))
        }
    }

    override fun onResume() {
        super.onResume()
        uiAlive = true
        updateSelectedAppsSummary()
        updateStatusUi()
    }

    override fun onDestroy() {
        uiAlive = false
        ZapretVpnService.onStateChanged = null
        ZapretVpnService.onLogUpdate = null
        super.onDestroy()
    }
}
