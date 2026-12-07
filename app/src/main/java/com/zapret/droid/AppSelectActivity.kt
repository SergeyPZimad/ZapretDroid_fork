package com.zapret.droid.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.appbar.MaterialToolbar
import com.google.android.material.button.MaterialButton
import com.google.android.material.switchmaterial.SwitchMaterial
import com.zapret.droid.R
import java.util.Locale

class AppSelectActivity : AppCompatActivity() {

    private lateinit var prefs: android.content.SharedPreferences
    private lateinit var adapter: AppAdapter
    private lateinit var rvApps: RecyclerView
    private lateinit var etSearch: EditText
    private lateinit var switchSystem: SwitchMaterial

    private var allApps: List<AppInfoItem> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_app_select)

        prefs = getSharedPreferences("zapret_prefs", MODE_PRIVATE)

        val toolbar = findViewById<MaterialToolbar>(R.id.toolbar)
        toolbar.setNavigationOnClickListener { finish() }

        rvApps = findViewById(R.id.rvApps)
        etSearch = findViewById(R.id.etSearch)
        switchSystem = findViewById(R.id.switchSystem)

        val selected = prefs.getStringSet("selected_apps", emptySet())?.toMutableSet() ?: mutableSetOf()

        allApps = loadApps(includeSystem = switchSystem.isChecked)
        adapter = AppAdapter(allApps, selected) { }
        rvApps.layoutManager = LinearLayoutManager(this)
        rvApps.adapter = adapter

        switchSystem.setOnCheckedChangeListener { _, checked ->
            allApps = loadApps(includeSystem = checked)
            adapter.updateData(allApps)
            adapter.filter(etSearch.text?.toString() ?: "")
        }

        etSearch.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                adapter.filter(s?.toString() ?: "")
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        findViewById<MaterialButton>(R.id.btnSave).setOnClickListener {
            prefs.edit().putStringSet("selected_apps", adapter.getSelected()).apply()
            finish()
        }

        findViewById<MaterialButton>(R.id.btnClear).setOnClickListener {
            adapter.clearSelection()
        }
    }

    private fun loadApps(includeSystem: Boolean): List<AppInfoItem> {
        val pm = packageManager
        val result = mutableListOf<AppInfoItem>()
        val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        for (app in apps) {
            if (app.packageName == packageName) continue

            val hasActivity = try {
                pm.getPackageInfo(app.packageName, PackageManager.GET_ACTIVITIES)
                    .activities?.isNotEmpty() == true
            } catch (_: Exception) { false }
            if (!hasActivity) continue

            val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (!includeSystem && isSystem) continue

            val label = try {
                pm.getApplicationLabel(app).toString()
            } catch (_: Exception) { app.packageName }

            val icon = try {
                app.loadIcon(pm)
            } catch (_: Exception) {
                pm.defaultActivityIcon
            }

            result.add(AppInfoItem(label, app.packageName, icon))
        }
        return result.sortedBy { it.label.lowercase(Locale.getDefault()) }
    }

    data class AppInfoItem(
        val label: String,
        val packageName: String,
        val icon: android.graphics.drawable.Drawable
    )

    class AppAdapter(
        private var allApps: List<AppInfoItem>,
        private val selected: MutableSet<String>,
        private val onChanged: (Set<String>) -> Unit
    ) : RecyclerView.Adapter<AppAdapter.VH>() {

        private var filtered: List<AppInfoItem> = allApps

        class VH(view: View) : RecyclerView.ViewHolder(view) {
            val icon: ImageView = view.findViewById(R.id.ivIcon)
            val label: TextView = view.findViewById(R.id.tvLabel)
            val pkg: TextView = view.findViewById(R.id.tvPackage)
            val check: CheckBox = view.findViewById(R.id.cbSelect)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val v = LayoutInflater.from(parent.context)
                .inflate(R.layout.item_app_select, parent, false)
            return VH(v)
        }

        override fun getItemCount(): Int = filtered.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = filtered[position]
            holder.icon.setImageDrawable(item.icon)
            holder.label.text = item.label
            holder.pkg.text = item.packageName
            holder.check.setOnCheckedChangeListener(null)
            holder.check.isChecked = selected.contains(item.packageName)
            holder.check.setOnCheckedChangeListener { _, isChecked ->
                if (isChecked) selected.add(item.packageName)
                else selected.remove(item.packageName)
                onChanged(selected)
            }
            holder.itemView.setOnClickListener {
                holder.check.isChecked = !holder.check.isChecked
            }
        }

        fun filter(query: String) {
            filtered = if (query.isBlank()) allApps else allApps.filter {
                it.label.contains(query, ignoreCase = true) ||
                        it.packageName.contains(query, ignoreCase = true)
            }
            notifyDataSetChanged()
        }

        fun updateData(newApps: List<AppInfoItem>) {
            allApps = newApps
            filtered = newApps
            notifyDataSetChanged()
        }

        fun getSelected(): Set<String> = selected.toSet()

        fun clearSelection() {
            selected.clear()
            notifyDataSetChanged()
            onChanged(selected)
        }
    }
}
