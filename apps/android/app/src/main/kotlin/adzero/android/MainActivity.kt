package adzero.android

import adzero.engine.DetectionInfo
import adzero.engine.Engine
import adzero.engine.EngineException
import adzero.engine.ListKind
import adzero.engine.ListSourceInfo
import adzero.engine.ListUpdateResult
import adzero.engine.Statistics
import adzero.engine.version
import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.TextView
import android.widget.Toast
import java.text.DateFormat
import java.util.Date

/**
 * L'écran unique : état, interrupteur, pause, listes, détections récentes,
 * domaines autorisés et mentions des licences. Les appels au moteur se font
 * hors du fil d'interface. Une fois l'écran détruit (rotation, retour), plus
 * rien n'est soumis ni affiché : le processus, qui porte aussi le service VPN,
 * ne doit jamais tomber pour un écran disparu.
 */
class MainActivity : Activity() {
    private lateinit var worker: SerialWorker
    private val handler = Handler(Looper.getMainLooper())
    private val app get() = application as AdzeroApplication

    private lateinit var state: TextView
    private lateinit var warning: TextView
    private lateinit var lockdownWarning: TextView
    private lateinit var toggle: Button
    private lateinit var statistics: TextView
    private lateinit var lists: LinearLayout
    private lateinit var detections: LinearLayout
    private lateinit var allowed: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        worker = SerialWorker()
        state = findViewById(R.id.state)
        warning = findViewById(R.id.private_dns_warning)
        lockdownWarning = findViewById(R.id.lockdown_warning)
        toggle = findViewById(R.id.toggle)
        statistics = findViewById(R.id.statistics)
        lists = findViewById(R.id.lists)
        detections = findViewById(R.id.detections)
        allowed = findViewById(R.id.allowed)

        toggle.setOnClickListener { if (AdzeroVpnService.running) stopProtection() else startProtection() }
        findViewById<Button>(R.id.pause).setOnClickListener { act { it.pause(PAUSE_MINUTES.toUInt()) } }
        findViewById<Button>(R.id.resume).setOnClickListener { act { it.resume() } }
        findViewById<Button>(R.id.add_list).setOnClickListener { addList() }
        findViewById<Button>(R.id.update_lists).setOnClickListener { updateLists() }
        findViewById<Button>(R.id.allow).setOnClickListener { allowDomain() }
        findViewById<Button>(R.id.licenses).setOnClickListener { showLicenses() }
        findViewById<TextView>(R.id.about).text = getString(R.string.about, version())
        lockdownWarning.setOnClickListener { openVpnSettings() }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun onDestroy() {
        // Les rafraîchissements différés ne visent plus un écran vivant.
        handler.removeCallbacksAndMessages(null)
        worker.shutdown()
        super.onDestroy()
    }

    @Deprecated("API du cadre Android, sans AndroidX")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN && resultCode == RESULT_OK) {
            launchService()
        } else if (requestCode == REQUEST_VPN) {
            toast(getString(R.string.vpn_refused))
        }
    }

    private fun startProtection() {
        val consent = VpnService.prepare(this)
        if (consent == null) {
            launchService()
            return
        }
        // Avant la demande d'Android : expliquer que le VPN est celui d'ADZERO, local.
        AlertDialog.Builder(this)
            .setTitle(R.string.vpn_intro_title)
            .setMessage(R.string.vpn_intro)
            .setPositiveButton(R.string.vpn_intro_continue) { _, _ ->
                @Suppress("DEPRECATION")
                startActivityForResult(consent, REQUEST_VPN)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun launchService() {
        startService(Intent(this, AdzeroVpnService::class.java).setAction(AdzeroVpnService.ACTION_START))
        handler.postDelayed({ refresh() }, REFRESH_DELAY_MS)
    }

    private fun stopProtection() {
        startService(Intent(this, AdzeroVpnService::class.java).setAction(AdzeroVpnService.ACTION_STOP))
        handler.postDelayed({ refresh() }, REFRESH_DELAY_MS)
    }

    /** Relit tout l'état du moteur puis met l'écran à jour. */
    private fun refresh() {
        if (isDestroyed) return
        warning.visibility = if (strictPrivateDns()) View.VISIBLE else View.GONE
        worker.submit {
            // Relu à chaque affichage : l'option se coche dans les paramètres, tunnel établi.
            val lockdown = AdzeroVpnService.lockdown
            onScreen { lockdownWarning.visibility = if (lockdown) View.VISIBLE else View.GONE }
            val engine = app.engine()
            if (engine == null) {
                onScreen { state.text = getString(R.string.engine_error, app.engineError ?: "?") }
                return@submit
            }
            val snapshot = runCatching {
                Snapshot(
                    engine.status(),
                    engine.lists(),
                    engine.recentDetections(DETECTIONS.toUInt()),
                    engine.allowedDomains(),
                )
            }
            onScreen {
                snapshot.onSuccess { show(it) }.onFailure { state.text = it.message }
            }
        }
    }

    private fun show(snapshot: Snapshot) {
        val running = AdzeroVpnService.running
        val paused = snapshot.status.pausedUntil
        state.text = when {
            !running -> getString(R.string.state_off)
            paused != null -> getString(R.string.state_paused, time(paused))
            snapshot.status.protectionActive -> getString(R.string.state_on)
            else -> getString(R.string.state_inactive)
        }
        toggle.text = getString(if (running) R.string.disable else R.string.enable)
        findViewById<TextView>(R.id.vpn_hint).visibility = if (running) View.GONE else View.VISIBLE
        statistics.text = statisticsText(snapshot.status.statistics)

        lists.removeAllViews()
        if (snapshot.lists.isEmpty()) lists.addView(line(getString(R.string.no_lists)))
        snapshot.lists.forEach { lists.addView(listRow(it)) }

        detections.removeAllViews()
        if (snapshot.detections.isEmpty()) detections.addView(line(getString(R.string.no_detections)))
        snapshot.detections.forEach { detections.addView(detectionRow(it)) }

        allowed.removeAllViews()
        if (snapshot.allowed.isEmpty()) allowed.addView(line(getString(R.string.no_allowed)))
        snapshot.allowed.forEach { domain ->
            allowed.addView(row(domain, getString(R.string.remove)) { act { it.disallowDomain(domain) } })
        }
    }

    private fun statisticsText(s: Statistics) = getString(
        R.string.statistics,
        s.adsDetected.toLong(),
        s.adsNeutralized.toLong(),
        s.trackersBlocked.toLong(),
        s.failures.toLong(),
        s.timeSavedSeconds.toLong() / 60,
    )

    private fun listRow(list: ListSourceInfo): View {
        val kind = getString(if (list.kind == ListKind.ADS) R.string.kind_ads else R.string.kind_trackers)
        val updated = list.lastUpdated?.let { time(it) } ?: getString(R.string.never)
        var text = getString(R.string.list_line, list.name, kind, rules(list.rules.toLong()), updated)
        if (!list.enabled) text += " — " + getString(R.string.list_disabled)
        list.signingKeyId?.let { text += "\n" + getString(R.string.list_signed, it) }
        if (list.rolledBack) {
            text += "\n" + getString(R.string.list_rolled_back)
        } else {
            list.lastError?.let { text += "\n" + getString(R.string.list_error, it) }
        }
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        box.addView(line(text))
        val buttons = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        buttons.addView(
            button(getString(if (list.enabled) R.string.list_disable else R.string.list_enable)) {
                act { it.setListEnabled(list.name, !list.enabled) }
            },
        )
        buttons.addView(button(getString(R.string.list_rollback)) { act { it.rollbackList(list.name) } })
        buttons.addView(button(getString(R.string.remove)) { act { it.removeList(list.name) } })
        box.addView(buttons)
        return box
    }

    private fun detectionRow(d: DetectionInfo): View {
        var text = getString(R.string.detection_line, time(d.at), d.kindLabel, d.confidence.toInt(), d.action)
        d.blockedHost?.let { text += "\n$it" }
        text += "\n" + d.explanation
        return row(text, getString(R.string.false_positive)) { engine ->
            engine.reportFalsePositive(d.id)?.let { domain -> getString(R.string.allowed_after_report, domain) }
        }
    }

    private fun addList() {
        val name = findViewById<EditText>(R.id.list_name).text.toString().trim()
        val url = findViewById<EditText>(R.id.list_url).text.toString().trim()
        val kind = if (findViewById<RadioButton>(R.id.kind_trackers).isChecked) ListKind.TRACKERS else ListKind.ADS
        if (name.isEmpty() || url.isEmpty()) {
            toast(getString(R.string.list_missing))
            return
        }
        act {
            it.addList(name, url, kind)
            onScreen {
                findViewById<EditText>(R.id.list_name).text.clear()
                findViewById<EditText>(R.id.list_url).text.clear()
            }
            getString(R.string.list_added)
        }
    }

    private fun updateLists() {
        toast(getString(R.string.updating))
        act { engine ->
            engine.updateLists(app.fetcher()).joinToString("\n") { update ->
                val outcome = when (val r = update.result) {
                    is ListUpdateResult.Installed -> getString(R.string.update_installed, rules(r.rules.toLong()))
                    is ListUpdateResult.Unchanged -> getString(R.string.update_unchanged)
                    is ListUpdateResult.Rejected -> getString(R.string.update_rejected, r.reason)
                    is ListUpdateResult.Failed -> getString(R.string.update_failed, r.reason)
                }
                "${update.name} : $outcome"
            }.ifEmpty { getString(R.string.no_lists) }
        }
    }

    private fun allowDomain() {
        val field = findViewById<EditText>(R.id.domain)
        val domain = field.text.toString().trim()
        if (domain.isEmpty()) return
        act {
            it.allowDomain(domain)
            onScreen { field.text.clear() }
            null
        }
    }

    private fun showLicenses() {
        val text = assets.open("licenses.txt").bufferedReader().use { it.readText() }
        val view = TextView(this).apply {
            this.text = text
            textSize = 11f
            setPadding(PADDING, PADDING, PADDING, PADDING)
            setTextIsSelectable(true)
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.licenses)
            .setView(android.widget.ScrollView(this).apply { addView(view) })
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    /**
     * Exécute une action sur le moteur hors du fil d'interface, affiche son
     * message éventuel ou l'erreur, puis rafraîchit l'écran.
     */
    private fun act(action: (Engine) -> Any?) {
        if (isDestroyed) return
        worker.submit {
            val engine = app.engine() ?: return@submit
            val message = try {
                action(engine) as? String
            } catch (e: EngineException) {
                e.message
            }
            onScreen {
                message?.let { toast(it) }
                refresh()
            }
        }
    }

    /** Exécute `block` sur le fil d'interface, seulement si l'écran existe encore. */
    private fun onScreen(block: () -> Unit) = runOnUiThread { if (!isDestroyed) block() }

    /** Ouvre les réglages VPN d'Android, où se décoche « Bloquer les connexions sans VPN ». */
    private fun openVpnSettings() {
        try {
            startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        } catch (_: ActivityNotFoundException) {
            // Certains appareils (téléviseurs) n'ont pas cet écran : le texte suffit.
        }
    }

    /** Le DNS privé en mode strict contourne le tunnel : la protection ne verrait rien. */
    private fun strictPrivateDns(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false
        val connectivity = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val properties = connectivity.getLinkProperties(connectivity.activeNetwork) ?: return false
        return properties.privateDnsServerName != null
    }

    private fun rules(count: Long): String {
        val quantity = count.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        return resources.getQuantityString(R.plurals.rules, quantity, count)
    }

    private fun time(seconds: Long): String =
        DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(seconds * 1000))

    private fun line(text: String) = TextView(this).apply {
        this.text = text
        setPadding(0, PADDING / 2, 0, PADDING / 2)
    }

    private fun button(label: String, onClick: () -> Unit) = Button(this).apply {
        text = label
        setOnClickListener { onClick() }
    }

    private fun row(text: String, label: String, action: (Engine) -> Any?): View {
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        box.addView(line(text))
        box.addView(button(label) { act(action) })
        return box
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()

    private data class Snapshot(
        val status: adzero.engine.EngineStatus,
        val lists: List<ListSourceInfo>,
        val detections: List<DetectionInfo>,
        val allowed: List<String>,
    )

    private companion object {
        const val REQUEST_VPN = 1
        const val PAUSE_MINUTES = 30
        const val DETECTIONS = 20
        const val PADDING = 32
        const val REFRESH_DELAY_MS = 600L
    }
}
