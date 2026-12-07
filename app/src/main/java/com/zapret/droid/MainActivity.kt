package com.zapret.droid

import android.content.Intent
import android.content.SharedPreferences
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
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

class MainActivity : AppCompatActivity() {

    private lateinit var prefs: SharedPreferences
    private lateinit var strategyAdapter: StrategyAdapter
    private lateinit var logAdapter: LogAdapter

    private lateinit var btnToggle: MaterialButton
    private lateinit var btnTelegramConnect: MaterialButton
    private lateinit var btnSelectApps: MaterialButton
    private lateinit var tvStatus: TextView
    private lateinit var tvSelectedApps: TextView
    private lateinit var switchTelegram: SwitchMaterial
    private lateinit var switchAutostart: SwitchMaterial
    private lateinit var switchPassVpn: SwitchMaterial
    private lateinit var onlyYoutubeSwitch: SwitchMaterial
    private lateinit var rvStrategies: RecyclerView
    private lateinit var rvLogs: RecyclerView
    private lateinit var statusIndicator: View

    private var selectedStrategy: Strategy = StrategyPresets.GENERAL
    private var switchPassVpnValue = false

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
            runOnUiThread { updateStatusUi() }
        }

        ZapretVpnService.onLogUpdate = { msg ->
            runOnUiThread {
                logAdapter.addLog(msg)
                rvLogs.scrollToPosition(0)
            }
        }
    }

    private fun initViews() {
        btnToggle = findViewById(R.id.btnToggle)
        btnTelegramConnect = findViewById(R.id.btnTelegramConnect)
        btnSelectApps = findViewById(R.id.btnSelectApps)
        tvStatus = findViewById(R.id.tvStatus)
        tvSelectedApps = findViewById(R.id.tvSelectedApps)
        switchTelegram = findViewById(R.id.switchTelegram)
        switchAutostart = findViewById(R.id.switchAutostart)
        switchPassVpn = findViewById(R.id.switchPassVpn)
        rvStrategies = findViewById(R.id.rvStrategies)
        rvLogs = findViewById(R.id.rvLogs)
        statusIndicator = findViewById(R.id.statusIndicator)
        onlyYoutubeSwitch = findViewById(R.id.switchOnlyYoutube)
    }

    private fun loadPreferences() {
        val savedId = prefs.getString("strategy_id", "general") ?: "general"
        selectedStrategy = StrategyPresets.ALL.find { it.id == savedId } ?: StrategyPresets.GENERAL
        switchTelegram.isChecked = prefs.getBoolean("telegram_enabled", true)
        switchAutostart.isChecked = prefs.getBoolean("autostart", false)
        onlyYoutubeSwitch.isChecked = prefs.getBoolean("only_youtube", false)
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
            logAdapter.setLogs(ZapretVpnService.logBuffer.toList().reversed())
        }
    }

    private fun setupClickListeners() {
        btnToggle.setOnClickListener {
            if (ZapretVpnService.isRunning) {
                stopVpnService()
            } else {
                requestVpnPermission()
            }
        }

        switchPassVpn.setOnCheckedChangeListener { _, checked ->
            switchPassVpnValue = checked
            updateStatusUi()
        }

        switchTelegram.setOnCheckedChangeListener { _, checked ->
            prefs.edit().putBoolean("telegram_enabled", checked).apply()
            updateStatusUi()
        }

        onlyYoutubeSwitch.setOnCheckedChangeListener { _, isChecked ->
            runOnUiThread {
                if (!ZapretVpnService.isRunning) {
                    prefs.edit().putBoolean("only_youtube", isChecked).apply()
                }
                updateStatusUi()
            }
        }

        btnTelegramConnect.setOnClickListener {
            openTelegramProxy()
        }

        btnSelectApps.setOnClickListener {
            appSelectLauncher.launch(Intent(this, AppSelectActivity::class.java))
        }

        switchAutostart.setOnCheckedChangeListener { _, checked ->
            prefs.edit().putBoolean("autostart", checked).apply()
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
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        ZapretVpnService.log("Запуск стратегии: ${selectedStrategy.name} (${selectedStrategy.id})")
        val selectedApps = prefs.getStringSet("selected_apps", emptySet()) ?: emptySet()
        val intent = Intent(this, ZapretVpnService::class.java).apply {
            action = ZapretVpnService.ACTION_START
            putExtra(ZapretVpnService.EXTRA_STRATEGY_ID, selectedStrategy.id)
            putExtra(ZapretVpnService.EXTRA_TELEGRAM_ENABLED, switchTelegram.isChecked)
            putExtra(ZapretVpnService.EXTRA_ONLY_YOUTUBE, onlyYoutubeSwitch.isChecked)
            putExtra(ZapretVpnService.EXTRA_PASS_VPN, switchPassVpn.isChecked)
            putStringArrayListExtra(
                ZapretVpnService.EXTRA_SELECTED_APPS,
                ArrayList(selectedApps)
            )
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
        val running = ZapretVpnService.isRunning
        btnToggle.text = if (running) "Остановить" else "Запустить"
        tvStatus.text = if (running) "Активен — ${ZapretVpnService.currentStrategyId}" else "Остановлен"
        statusIndicator.setBackgroundResource(
            if (running) R.drawable.indicator_active else R.drawable.indicator_inactive
        )
        rvStrategies.alpha = if (running) 0.5f else 1.0f
        rvStrategies.isEnabled = !running
        onlyYoutubeSwitch.isChecked = prefs.getBoolean("only_youtube", false)
        switchPassVpn.isChecked = switchPassVpnValue
        btnTelegramConnect.visibility = if (running && switchTelegram.isChecked)
            View.VISIBLE else View.GONE
        btnSelectApps.isEnabled = !running
        btnSelectApps.alpha = if (running) 0.5f else 1.0f
    }

    private fun openTelegramProxy() {
        val deepLink = "tg://proxy?server=127.0.0.1&port=1443&secret="
        try {
            startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(deepLink)))
        } catch (_: Exception) {
            startActivity(Intent(Intent.ACTION_VIEW,
                android.net.Uri.parse("https://t.me/proxy?server=127.0.0.1&port=1443&secret=")))
        }
    }

    override fun onResume() {
        super.onResume()
        updateSelectedAppsSummary()
        updateStatusUi()
    }

    override fun onDestroy() {
        super.onDestroy()
        ZapretVpnService.onStateChanged = null
        ZapretVpnService.onLogUpdate = null
    }
}
