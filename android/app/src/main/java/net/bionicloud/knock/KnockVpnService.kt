package net.bionicloud.knock

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import kotlin.concurrent.thread
import net.bionicloud.knock.core.mobile.Host
import net.bionicloud.knock.core.mobile.Mobile
import net.bionicloud.knock.core.mobile.Session
import org.json.JSONObject

/**
 * Runs the device while the phone is connected. The device itself is the Go
 * code: it verifies the signed log and enforces the rules. This service gives
 * it the one thing only Android can make, the tunnel, and tells it which
 * network the phone is on.
 */
class KnockVpnService : VpnService(), Host {
    companion object {
        private const val DISCONNECT = "net.bionicloud.knock.DISCONNECT"

        /** The running device, for the screens to ask how it is doing. */
        @Volatile
        var session: Session? = null
            private set

        fun connect(context: Context) {
            context.startService(Intent(context, KnockVpnService::class.java))
        }

        fun disconnect(context: Context) {
            context.startService(Intent(context, KnockVpnService::class.java).setAction(DISCONNECT))
        }
    }

    /** Starting and stopping take time and must not overlap. */
    private val worker = Executors.newSingleThreadExecutor()
    private val links = ConcurrentHashMap<Network, LinkProperties>()
    private var watching = false

    private val watcher = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            links[network] = properties
            tell()
        }

        override fun onLost(network: Network) {
            links.remove(network)
            tell()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == DISCONNECT) {
            stop(null)
            return START_NOT_STICKY
        }
        // Also reached when Android starts the service for "Always-on VPN",
        // or again after it had to end the app.
        start()
        return START_STICKY
    }

    private fun start() {
        val phase = Knock.state.value.phase
        if (phase == Knock.Phase.Starting || phase == Knock.Phase.On) return
        Knock.update { copy(phase = Knock.Phase.Starting, problem = null) }
        watch()
        worker.execute {
            try {
                val now = network()
                val s = Mobile.start(Knock.dir(this), this, "android", Build.VERSION.RELEASE ?: "", now.first, now.second)
                session = s
                Knock.update { copy(phase = Knock.Phase.On) }
                tell()
                thread(name = "knock-ended") {
                    val why = s.ended()
                    if (session === s) stop(why.ifEmpty { null })
                }
            } catch (e: Exception) {
                unwatch()
                Knock.update { copy(phase = Knock.Phase.Off, status = null, problem = Knock.sentence(e.message)) }
                stopSelf()
            }
        }
    }

    private fun stop(problem: String?) {
        val s = session
        session = null
        Knock.update { copy(phase = if (phase == Knock.Phase.Off) Knock.Phase.Off else Knock.Phase.Stopping) }
        unwatch()
        worker.execute {
            try {
                s?.stop()
            } catch (_: Exception) {
            }
            Knock.update { copy(phase = Knock.Phase.Off, status = null, problem = problem?.let { Knock.sentence(it) }) }
            stopSelf()
        }
    }

    /** The person turned the VPN off in Android's settings, or another VPN app took over. */
    override fun onRevoke() = stop(null)

    override fun onDestroy() {
        unwatch()
        val s = session
        session = null
        if (s != null) worker.execute { try { s.stop() } catch (_: Exception) {} }
        if (Knock.state.value.phase != Knock.Phase.Off) Knock.update { copy(phase = Knock.Phase.Off, status = null) }
        worker.shutdown()
        super.onDestroy()
    }

    /**
     * Builds the tunnel the device asks for. Android replaces the tunnel
     * before it with this one. The file descriptor then belongs to the Go code.
     */
    override fun establish(config: String): Long {
        val c = JSONObject(config)
        val b = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(c.getInt("mtu"))
            .addAddress(c.getString("address"), 32)
            .addDnsServer(c.getString("dns"))
            .addSearchDomain(c.getString("search"))
            .setConfigureIntent(
                PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE),
            )
        // Only the network's own addresses lead into the tunnel. Everything
        // else on the phone goes where it went before.
        val routes = c.getJSONArray("routes")
        for (i in 0 until routes.length()) {
            val (address, bits) = routes.getString(i).split("/")
            b.addRoute(address, bits.toInt())
        }
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        val tunnel = b.establish() ?: throw IllegalStateException("Android has not allowed this app to be a VPN; open knock-knock and connect from there")
        return tunnel.detachFd().toLong()
    }

    private fun connectivity() = getSystemService(ConnectivityManager::class.java)

    private fun watch() {
        if (watching) return
        watching = true
        links.clear()
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        connectivity().registerNetworkCallback(request, watcher)
    }

    private fun unwatch() {
        if (!watching) return
        watching = false
        try {
            connectivity().unregisterNetworkCallback(watcher)
        } catch (_: Exception) {
        }
    }

    private fun tell() {
        val now = network()
        try {
            session?.setNetwork(now.first, now.second)
        } catch (_: Exception) {
        }
    }

    /**
     * The phone's own addresses, and the DNS servers of the network it would
     * use without the tunnel, each as a list separated by commas. The Go code
     * cannot ask Android for either.
     */
    private fun network(): Pair<String, String> {
        val cm = connectivity()
        val known = HashMap(links)
        // Before the tunnel exists, the network in use is the one to ask;
        // the watcher may not have reported yet.
        cm.activeNetwork?.let { n ->
            val caps = cm.getNetworkCapabilities(n)
            val lp = cm.getLinkProperties(n)
            if (lp != null && caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) known.putIfAbsent(n, lp)
        }
        val addresses = known.values.flatMap { it.linkAddresses }
            .mapNotNull { a -> a.address.hostAddress?.substringBefore('%')?.let { "$it/${a.prefixLength}" } }
        // Wi-Fi and cable come before mobile data, as Android prefers them.
        val best = known.entries.sortedBy { (n, _) ->
            val caps = cm.getNetworkCapabilities(n)
            if (caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))) 0 else 1
        }.firstOrNull()?.value
        val resolvers = best?.dnsServers.orEmpty().mapNotNull { it.hostAddress?.substringBefore('%') }
        return addresses.joinToString(",") to resolvers.joinToString(",")
    }
}
