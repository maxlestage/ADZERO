package adzero.android

import adzero.engine.Engine
import adzero.engine.PacketVerdict
import adzero.engine.PendingQuery
import adzero.engine.tunnelMtu
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramSocket
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/**
 * L'adaptateur Android : un VPN local qui ne reçoit que les requêtes DNS
 * (seule l'adresse DNS virtuelle est routée dans le tunnel). Chaque paquet
 * est confié au moteur ; ce qu'il ne bloque pas part vers le résolveur du
 * réseau par une socket hors tunnel. Aucune décision n'est prise ici.
 */
class AdzeroVpnService : VpnService() {
    private var tunnel: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    private var forwarders: ForwardQueue? = null
    private var scheduler: ScheduledExecutorService? = null
    private var updater: ScheduledExecutorService? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private val upstream = UpstreamServers()

    @Volatile
    private var lockdownLogged = false

    @Volatile
    private var network: Network? = null

    private val forwarder = DnsForwarder(prepare = { socket -> guard(socket) })

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        // Démarrage par l'écran, par le système (VPN permanent) ou après un arrêt forcé.
        return if (startTunnel()) START_STICKY else START_NOT_STICKY.also { stopSelf() }
    }

    override fun onRevoke() {
        // L'utilisateur a coupé le VPN, ou un autre VPN a pris la place.
        stopTunnel()
        stopSelf()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    @Synchronized
    private fun startTunnel(): Boolean {
        if (tunnel != null) return true
        val engine = (application as AdzeroApplication).engine() ?: return false
        watchNetwork()
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(tunnelMtu().toInt())
            .addAddress(Tunnel.CLIENT_V4, 32)
            .addRoute(Tunnel.DNS_V4, 32)
            .addDnsServer(Tunnel.DNS_V4)
            .addAddress(Tunnel.CLIENT_V6, 128)
            .addRoute(Tunnel.DNS_V6, 128)
            .addDnsServer(Tunnel.DNS_V6)
            .setBlocking(true)
            .setConfigureIntent(
                PendingIntent.getActivity(
                    this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
                ),
            )
        try {
            // Le trafic d'ADZERO lui-même (téléchargement des listes, transmission) reste hors tunnel.
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            // Le tunnel ne rend pas la connexion « limitée » : c'est le réseau sous-jacent qui décide.
            builder.setMetered(false)
        }
        val descriptor = try {
            builder.establish()
        } catch (e: IllegalStateException) {
            Log.w(TAG, "tunnel refusé", e)
            null
        } ?: run {
            unwatchNetwork()
            return false
        }
        tunnel = descriptor
        running = true
        // « Bloquer les connexions sans VPN » : Android coupe tout ce qui ne
        // passe pas par le tunnel, c'est-à-dire tout sauf le DNS. Le tunnel
        // démarre quand même (sans lui, rien ne passerait non plus) et l'écran
        // demande de désactiver l'option. L'option peut être cochée tunnel
        // établi (Android ne relance pas alors le service) : elle est relue à
        // chaque question, jamais retenue.
        lockdownProbe = { Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isLockdownEnabled }
        lockdownLogged = false
        checkLockdown()
        val queue = ForwardQueue(FORWARDERS, BACKLOG, STALE_MS).also { forwarders = it }
        reader = Thread({ readLoop(engine, descriptor, queue) }, "adzero-tunnel").apply { start() }
        scheduler = Executors.newSingleThreadScheduledExecutor().apply {
            scheduleWithFixedDelay(
                {
                    runCatching { engine.maintain() }.onFailure { Log.w(TAG, "maintenance", it) }
                    checkLockdown()
                },
                Tunnel.MAINTENANCE_SECONDS, Tunnel.MAINTENANCE_SECONDS, TimeUnit.SECONDS,
            )
        }
        // Un fil à part : un téléchargement lent ne retarde jamais la maintenance.
        updater = Executors.newSingleThreadScheduledExecutor().apply {
            scheduleWithFixedDelay(
                { updateLists(engine) },
                1, Tunnel.UPDATE_HOURS * 60, TimeUnit.MINUTES,
            )
        }
        return true
    }

    @Synchronized
    private fun stopTunnel() {
        val descriptor = tunnel ?: return
        running = false
        lockdownProbe = null
        tunnel = null
        scheduler?.shutdownNow()
        updater?.shutdownNow()
        unwatchNetwork()
        try {
            descriptor.close()
        } catch (_: IOException) {
        }
        reader?.join(1_000)
        forwarders?.shutdownNow()
        runCatching { (application as AdzeroApplication).engine()?.flush() }
    }

    /** Journalise « Bloquer les connexions sans VPN » dès qu'il apparaît (au démarrage ou tunnel établi). */
    private fun checkLockdown() {
        val active = lockdown
        if (active && !lockdownLogged) Log.w(TAG, "« Bloquer les connexions sans VPN » est activé : seul le DNS passe")
        lockdownLogged = active
    }

    private fun readLoop(engine: Engine, descriptor: ParcelFileDescriptor, queue: ForwardQueue) {
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val buffer = ByteArray(MAX_PACKET)
        while (running) {
            val n = try {
                input.read(buffer)
            } catch (_: IOException) {
                break
            }
            if (n <= 0) continue
            when (val verdict = engine.handlePacket(buffer.copyOf(n))) {
                is PacketVerdict.Respond -> write(output, verdict.packet)
                is PacketVerdict.Forward -> {
                    val query = verdict.query
                    if (!queue.submit(task = { forward(query, output) }, stale = { query.close() })) {
                        // File pleine (résolveur lent) : SERVFAIL aussitôt plutôt
                        // qu'une attente sans fin ; à l'arrêt, rien.
                        if (queue.isShutdown) {
                            query.close()
                        } else {
                            query.use { q -> q.servfail()?.let { p -> write(output, p) } }
                        }
                    }
                }
                else -> {}
            }
        }
    }

    private fun forward(query: PendingQuery, output: FileOutputStream) = query.use {
        val servers = upstream.servers()
        val packet = if (servers.isEmpty()) null else forwarder.exchange(it.payload(), servers) { r -> it.reply(r) }
        // Résolveur muet ou réseau absent : SERVFAIL, le système réessaie aussitôt.
        (packet ?: it.servfail())?.let { p -> write(output, p) }
    }

    private fun write(output: FileOutputStream, packet: ByteArray) {
        synchronized(output) {
            try {
                output.write(packet)
            } catch (_: IOException) {
                // Tunnel fermé pendant l'arrêt.
            }
        }
    }

    /** La socket de transmission ne passe pas par le tunnel. */
    private fun guard(socket: DatagramSocket) {
        protect(socket)
        try {
            network?.bindSocket(socket)
        } catch (_: IOException) {
        }
    }

    private fun updateLists(engine: Engine) {
        runCatching { engine.updateLists((application as AdzeroApplication).fetcher()) }
            .onFailure { Log.w(TAG, "mise à jour des listes", it) }
            .onSuccess { updates -> updates.forEach { Log.i(TAG, "liste ${it.name} : ${it.result}") } }
    }

    /** Suit le réseau par défaut (hors tunnel, puisque l'application en est exclue) et ses résolveurs. */
    private fun watchNetwork() {
        val connectivity = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val watcher = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
                this@AdzeroVpnService.network = network
                upstream.update(properties.dnsServers)
            }

            override fun onLost(network: Network) {
                if (this@AdzeroVpnService.network == network) {
                    this@AdzeroVpnService.network = null
                    upstream.update(emptyList())
                }
            }
        }
        connectivity.registerDefaultNetworkCallback(watcher)
        callback = watcher
    }

    private fun unwatchNetwork() {
        val watcher = callback ?: return
        callback = null
        val connectivity = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        runCatching { connectivity.unregisterNetworkCallback(watcher) }
    }

    companion object {
        const val ACTION_START = "adzero.android.START"
        const val ACTION_STOP = "adzero.android.STOP"
        private const val TAG = "adzero"
        private const val FORWARDERS = 8

        /** Requêtes en attente de transmission, au plus. */
        private const val BACKLOG = 256

        /** Au-delà, une requête en file n'est plus transmise : son client a déjà réessayé. */
        private const val STALE_MS = 3_000L
        private const val MAX_PACKET = 32_767

        /** Vrai tant que le tunnel est établi. */
        @Volatile
        var running: Boolean = false
            private set

        /** Interroge le service en marche ; nul tant que le tunnel n'est pas établi. */
        @Volatile
        private var lockdownProbe: (() -> Boolean)? = null

        /**
         * Vrai si le tunnel tourne avec « Bloquer les connexions sans VPN »
         * (Android 10 et plus récent). Relu auprès du système à chaque appel,
         * car l'option peut être cochée pendant que le tunnel tourne. Appel au
         * système : à faire hors du fil d'interface.
         */
        val lockdown: Boolean
            get() = lockdownProbe?.let { probe -> runCatching { probe() }.getOrDefault(false) } ?: false
    }
}
