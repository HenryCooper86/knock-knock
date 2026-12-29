package net.bionicloud.knock

import org.json.JSONArray
import org.json.JSONObject

/** Another device of the network, as this one sees it. */
data class Peer(
    val name: String,
    val ip: String,
    val connected: Boolean,
    /** False when no rule lets either device open anything on the other. */
    val linked: Boolean,
    /** "direct", "through" a device that is a relay, "relay" for a server's, or empty when there is no way to it. */
    val path: String,
    /** The relay that carries, when the path is through one. */
    val through: String,
    val rttMillis: Double,
    /** What this device may open there, and what that one may open here, in the words of the rules. */
    val out: String,
    val into: String,
    /** What the rules require of that device and it does not say it runs. */
    val unmet: List<String>,
    val ahead: Boolean,
    val forked: Boolean,
)

/** A network behind a device. */
data class Route(val name: String, val prefix: String, val via: String, val allow: String, val problem: String)

/** What the running device says about itself: the same as 'knock status' on a computer. */
data class Status(
    val connected: Boolean,
    val server: String,
    val serverError: String,
    /** False until an admin has signed rules; nothing is allowed until then. */
    val policy: Boolean,
    val expires: String,
    val unmet: List<String>,
    val peers: List<Peer>,
    val routes: List<Route>,
    val dnsProblem: String,
    val blocked: Int,
) {
    companion object {
        /** Reads the JSON of the Go code. A status that is only an error gives null. */
        fun parse(json: String): Status? {
            val o = try { JSONObject(json) } catch (_: Exception) { return null }
            if (o.has("error")) return null
            return Status(
                connected = o.optBoolean("connected"),
                server = o.optString("server"),
                serverError = o.optString("server_error"),
                policy = o.optBoolean("policy"),
                expires = o.optString("expires"),
                unmet = strings(o.optJSONArray("unmet")),
                peers = objects(o.optJSONArray("peers")).map {
                    Peer(
                        name = it.optString("name"), ip = it.optString("ip"), connected = it.optBoolean("connected"),
                        linked = it.optBoolean("linked"), path = it.optString("path"), through = it.optString("through"), rttMillis = it.optDouble("rtt_ms", 0.0),
                        out = it.optString("out"), into = it.optString("in"), unmet = strings(it.optJSONArray("unmet")),
                        ahead = it.optBoolean("ahead"), forked = it.optBoolean("forked"),
                    )
                }.sortedBy { it.name },
                routes = objects(o.optJSONArray("routes")).filter { !it.optBoolean("serve") }.map {
                    Route(it.optString("name"), it.optString("prefix"), it.optString("via"), it.optString("allow"), it.optString("problem"))
                },
                dnsProblem = o.optString("dns_problem"),
                blocked = o.optJSONArray("blocked")?.length() ?: 0,
            )
        }

        private fun strings(a: JSONArray?): List<String> = (0 until (a?.length() ?: 0)).map { a!!.optString(it) }
        private fun objects(a: JSONArray?): List<JSONObject> = (0 until (a?.length() ?: 0)).mapNotNull { a!!.optJSONObject(it) }
    }
}
