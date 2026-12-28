package net.bionicloud.knock

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.dp

// Icons from Lucide, https://lucide.dev, under the ISC license: see
// cmd/knock/web/lucide-license.txt in this repository. Each is drawn with a
// round line on a 24 by 24 grid. This file is made from cmd/knock/web/icons.js;
// the name each icon has at Lucide is the name of its vector.

/** A piece of an icon: a line (S) or a filled shape (F). */
private sealed class Piece(val path: String)
private class S(path: String) : Piece(path)
private class F(path: String) : Piece(path)

private fun icon(name: String, vararg pieces: Piece): ImageVector {
    val b = ImageVector.Builder(name = name, defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = 24f, viewportHeight = 24f)
    for (p in pieces) {
        b.addPath(
            pathData = addPathNodes(p.path),
            fill = if (p is F) SolidColor(Color.Black) else null,
            stroke = SolidColor(Color.Black),
            strokeLineWidth = 2f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        )
    }
    return b.build()
}

object Icons {
    val Phone: ImageVector by lazy { icon("smartphone", S("M8.0 2.0h8.0a2.0 2.0 0 0 1 2.0 2.0v16.0a2.0 2.0 0 0 1 -2.0 2.0h-8.0a2.0 2.0 0 0 1 -2.0 -2.0v-16.0a2.0 2.0 0 0 1 2.0 -2.0z"), S("M12 18h.01")) }
    val Computer: ImageVector by lazy { icon("monitor", S("M4.0 3.0h16.0a2.0 2.0 0 0 1 2.0 2.0v10.0a2.0 2.0 0 0 1 -2.0 2.0h-16.0a2.0 2.0 0 0 1 -2.0 -2.0v-10.0a2.0 2.0 0 0 1 2.0 -2.0z"), S("M8 21L16 21"), S("M12 17L12 21")) }
    val Storage: ImageVector by lazy { icon("hard-drive", S("M10 16h.01"), S("M2.212 11.577a2 2 0 0 0-.212.896V18a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-5.527a2 2 0 0 0-.212-.896L18.55 5.11A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"), S("M21.946 12.013H2.054"), S("M6 16h.01")) }
    val Printer: ImageVector by lazy { icon("printer", S("M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"), S("M6 9V3a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v6"), S("M7.0 14.0h10.0a1.0 1.0 0 0 1 1.0 1.0v6.0a1.0 1.0 0 0 1 -1.0 1.0h-10.0a1.0 1.0 0 0 1 -1.0 -1.0v-6.0a1.0 1.0 0 0 1 1.0 -1.0z")) }
    val Tv: ImageVector by lazy { icon("tv", S("m17 2-5 5-5-5"), S("M4.0 7.0h16.0a2.0 2.0 0 0 1 2.0 2.0v11.0a2.0 2.0 0 0 1 -2.0 2.0h-16.0a2.0 2.0 0 0 1 -2.0 -2.0v-11.0a2.0 2.0 0 0 1 2.0 -2.0z")) }
    val Tablet: ImageVector by lazy { icon("tablet", S("M6.0 2.0h12.0a2.0 2.0 0 0 1 2.0 2.0v16.0a2.0 2.0 0 0 1 -2.0 2.0h-12.0a2.0 2.0 0 0 1 -2.0 -2.0v-16.0a2.0 2.0 0 0 1 2.0 -2.0z"), S("M12 18L12.01 18")) }
    val Laptop: ImageVector by lazy { icon("laptop", S("M18 5a2 2 0 0 1 2 2v8.526a2 2 0 0 0 .212.897l1.068 2.127a1 1 0 0 1-.9 1.45H3.62a1 1 0 0 1-.9-1.45l1.068-2.127A2 2 0 0 0 4 15.526V7a2 2 0 0 1 2-2z"), S("M20.054 15.987H3.946")) }
    val Router: ImageVector by lazy { icon("router", S("M4.0 14.0h16.0a2.0 2.0 0 0 1 2.0 2.0v4.0a2.0 2.0 0 0 1 -2.0 2.0h-16.0a2.0 2.0 0 0 1 -2.0 -2.0v-4.0a2.0 2.0 0 0 1 2.0 -2.0z"), S("M6.01 18H6"), S("M10.01 18H10"), S("M15 10v4"), S("M17.84 7.17a4 4 0 0 0-5.66 0"), S("M20.66 4.34a8 8 0 0 0-11.31 0")) }
    val Copy: ImageVector by lazy { icon("copy", S("M10.0 8.0h10.0a2.0 2.0 0 0 1 2.0 2.0v10.0a2.0 2.0 0 0 1 -2.0 2.0h-10.0a2.0 2.0 0 0 1 -2.0 -2.0v-10.0a2.0 2.0 0 0 1 2.0 -2.0z"), S("M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2")) }
    val Power: ImageVector by lazy { icon("power", S("M12 2v10"), S("M18.4 6.6a9 9 0 1 1-12.77.04")) }
    val Info: ImageVector by lazy { icon("info", S("M2.0 12.0a10.0 10.0 0 1 0 20.0 0a10.0 10.0 0 1 0 -20.0 0z"), S("M12 16v-4"), S("M12 8h.01")) }
    val Ok: ImageVector by lazy { icon("circle-check", S("M2.0 12.0a10.0 10.0 0 1 0 20.0 0a10.0 10.0 0 1 0 -20.0 0z"), S("m16 9-5.5 5.5L8 12")) }
    val Bad: ImageVector by lazy { icon("circle-x", S("M2.0 12.0a10.0 10.0 0 1 0 20.0 0a10.0 10.0 0 1 0 -20.0 0z"), S("m15 9-6 6"), S("m9 9 6 6")) }
    val Close: ImageVector by lazy { icon("x", S("M18 6 6 18"), S("m6 6 12 12")) }
    val Settings: ImageVector by lazy { icon("settings", S("M9.671 4.136a2.34 2.34 0 0 1 4.659 0 2.34 2.34 0 0 0 3.319 1.915 2.34 2.34 0 0 1 2.33 4.033 2.34 2.34 0 0 0 0 3.831 2.34 2.34 0 0 1-2.33 4.033 2.34 2.34 0 0 0-3.319 1.915 2.34 2.34 0 0 1-4.659 0 2.34 2.34 0 0 0-3.32-1.915 2.34 2.34 0 0 1-2.33-4.033 2.34 2.34 0 0 0 0-3.831A2.34 2.34 0 0 1 6.35 6.051a2.34 2.34 0 0 0 3.319-1.915"), S("M9.0 12.0a3.0 3.0 0 1 0 6.0 0a3.0 3.0 0 1 0 -6.0 0z")) }
    val Guest: ImageVector by lazy { icon("user-round", S("M7.0 8.0a5.0 5.0 0 1 0 10.0 0a5.0 5.0 0 1 0 -10.0 0z"), S("M20 21a8 8 0 0 0-16 0")) }
    val Lock: ImageVector by lazy { icon("lock-keyhole", S("M11.0 16.0a1.0 1.0 0 1 0 2.0 0a1.0 1.0 0 1 0 -2.0 0z"), S("M5.0 10.0h14.0a2.0 2.0 0 0 1 2.0 2.0v8.0a2.0 2.0 0 0 1 -2.0 2.0h-14.0a2.0 2.0 0 0 1 -2.0 -2.0v-8.0a2.0 2.0 0 0 1 2.0 -2.0z"), S("M7 10V7a5 5 0 0 1 10 0v3")) }
    val Key: ImageVector by lazy { icon("key-round", S("M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"), F("M16.0 7.5a0.5 0.5 0 1 0 1.0 0a0.5 0.5 0 1 0 -1.0 0z")) }
    val Globe: ImageVector by lazy { icon("globe", S("M2.0 12.0a10.0 10.0 0 1 0 20.0 0a10.0 10.0 0 1 0 -20.0 0z"), S("M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"), S("M2 12h20")) }
    val Door: ImageVector by lazy { icon("spline", S("M17.0 5.0a2.0 2.0 0 1 0 4.0 0a2.0 2.0 0 1 0 -4.0 0z"), S("M3.0 19.0a2.0 2.0 0 1 0 4.0 0a2.0 2.0 0 1 0 -4.0 0z"), S("M5 17A12 12 0 0 1 17 5")) }
    val Server: ImageVector by lazy { icon("server", S("M4.0 2.0h16.0a2.0 2.0 0 0 1 2.0 2.0v4.0a2.0 2.0 0 0 1 -2.0 2.0h-16.0a2.0 2.0 0 0 1 -2.0 -2.0v-4.0a2.0 2.0 0 0 1 2.0 -2.0z"), S("M4.0 14.0h16.0a2.0 2.0 0 0 1 2.0 2.0v4.0a2.0 2.0 0 0 1 -2.0 2.0h-16.0a2.0 2.0 0 0 1 -2.0 -2.0v-4.0a2.0 2.0 0 0 1 2.0 -2.0z"), S("M6 6L6.01 6"), S("M6 18L6.01 18")) }
    val Trash: ImageVector by lazy { icon("trash", S("M10 11v6"), S("M14 11v6"), S("M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"), S("M3 6h18"), S("M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2")) }
    val Scan: ImageVector by lazy { icon("scan-qr-code", S("M17 12v4a1 1 0 0 1-1 1h-4"), S("M17 3h2a2 2 0 0 1 2 2v2"), S("M17 8V7"), S("M21 17v2a2 2 0 0 1-2 2h-2"), S("M3 7V5a2 2 0 0 1 2-2h2"), S("M7 17h.01"), S("M7 21H5a2 2 0 0 1-2-2v-2"), S("M8.0 7.0h3.0a1.0 1.0 0 0 1 1.0 1.0v3.0a1.0 1.0 0 0 1 -1.0 1.0h-3.0a1.0 1.0 0 0 1 -1.0 -1.0v-3.0a1.0 1.0 0 0 1 1.0 -1.0z")) }
}
