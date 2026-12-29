
package eu.kanade.tachiyomi.extension.en.murimscan

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Rect
import eu.kanade.tachiyomi.multisrc.zeistmanga.ZeistManga
import eu.kanade.tachiyomi.network.GET
import eu.kanade.tachiyomi.source.model.MangasPage
import eu.kanade.tachiyomi.source.model.Page
import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.util.asJsoup
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.jsoup.nodes.Document
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

class MurimScan :
    ZeistManga(
        "A-Noblesse Translations 2",
        "https://www.zynixxv1.online",
        "es",
    ) {

    override val client = super.client.newBuilder()
        .addInterceptor(LexthorImageInterceptor())
        .build()

    override val popularMangaSelector = ".PopularPosts article"
    override val popularMangaSelectorTitle = ".post-title a"
    override val popularMangaSelectorUrl = ".post-title a"

    override val mangaDetailsSelector = "main"
    override val mangaDetailsSelectorGenres =
        "dl.flex:contains(Genre) a[rel=tag], dl.flex:contains(Type) a[rel=tag]"
    override val mangaDetailsSelectorInfo = "dl.flex"
    override val mangaDetailsSelectorInfoTitle = "dt"
    override val mangaDetailsSelectorInfoDescription = "dd"

    override val hasFilters = true

    private val lexthorBaseUrl = "https://lexthor.zynixxv1.online"

    private val lexthorJson = Json {
        ignoreUnknownKeys = true
    }

    @Serializable
    private data class LexthorToken(
        val expira: Long,
        val firma: String,
        val k: Long,
        val traza: String? = null,
    )

    private val tokenCache = ConcurrentHashMap<String, LexthorToken>()

    override fun popularMangaParse(response: Response): MangasPage = super.popularMangaParse(response).apply {
        mangas.forEach {
            it.url = it.url.substringBefore("?")
        }
    }

    override fun getChapterFeedUrl(doc: Document): String = apiUrl("Chapter")
        .addQueryParameter("orderby", "published")
        .build()
        .toString()

    override fun chapterListParse(response: Response): List<SChapter> {
        val document = response.asJsoup()

        val series = document.selectFirst("#zm-series-chapters")
            ?.attr("data-series")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: throw Exception("No se encontró el nombre de la serie")

        val feedUrl = getChapterFeedUrl(document)
        val chapters = mutableListOf<SChapter>()

        var startIndex = 1

        while (true) {
            val url = feedUrl.toHttpUrl().newBuilder()
                .setQueryParameter("start-index", startIndex.toString())
                .setQueryParameter("max-results", "100")
                .build()

            val result = client.newCall(GET(url, headers)).execute().use {
                if (!it.isSuccessful) {
                    throw Exception("Error en el feed de capítulos: ${it.code}")
                }

                json.decodeFromString<
                    eu.kanade.tachiyomi.multisrc.zeistmanga.ZeistMangaDto,
                    >(it.body.string())
            }

            val entries = result.feed?.entry.orEmpty()

            if (entries.isEmpty()) break

            entries.forEach { entry ->
                val labels = entry.category.orEmpty().map { it.term }

                if ("Chapter" in labels && series in labels) {
                    chapters.add(entry.toSChapter(baseUrl))
                }
            }

            if (entries.size < 100) break

            startIndex += entries.size
        }

        return chapters.distinctBy { it.url }
    }

    override fun pageListParse(response: Response): List<Page> {
        val document = response.asJsoup()

        val reader = document.selectFirst("#lector-manhua")
            ?: throw Exception("No se encontró el lector Lexthor")

        val cap = reader.attr("data-cap")
            .takeIf { it.isNotBlank() }
            ?: throw Exception("No se encontró el identificador del capítulo")

        val pageCount = reader.attr("data-paginas").toIntOrNull()
            ?: throw Exception("Número de páginas inválido")

        if (pageCount <= 0) {
            throw Exception("El capítulo no contiene páginas")
        }

        tokenCache[cap] = fetchLexthorToken(cap)

        return (1..pageCount).map { page ->
            Page(
                page - 1,
                cap,
                "lexthor://$page",
            )
        }
    }

    private fun fetchLexthorToken(cap: String): LexthorToken {
        val url = "$lexthorBaseUrl/token".toHttpUrl()
            .newBuilder()
            .addQueryParameter("cap", cap)
            .build()

        return client.newCall(GET(url, headers)).execute().use { response ->
            if (!response.isSuccessful) {
                throw Exception("Error obteniendo token Lexthor: ${response.code}")
            }

            lexthorJson.decodeFromString<LexthorToken>(
                response.body.string(),
            )
        }
    }

    private fun getValidToken(cap: String): LexthorToken {
        val current = tokenCache[cap]

        if (
            current != null &&
            current.expira > System.currentTimeMillis() / 1000 + 60
        ) {
            return current
        }

        return fetchLexthorToken(cap).also {
            tokenCache[cap] = it
        }
    }

    override fun imageRequest(page: Page): Request {
        val cap = page.url
        val pageNumber = page.imageUrl
            ?.substringAfter("lexthor://")
            ?.toIntOrNull()
            ?: throw Exception("Número de página inválido")

        val token = getValidToken(cap)

        val url = "$lexthorBaseUrl/img".toHttpUrl()
            .newBuilder()
            .addQueryParameter("cap", cap)
            .addQueryParameter(
                "pag",
                "p_${pageNumber.toString().padStart(3, '0')}.webp",
            )
            .addQueryParameter("exp", token.expira.toString())
            .addQueryParameter("sig", token.firma)
            .addQueryParameter("k", token.k.toString())
            .build()

        return GET(url, headers)
    }

    private inner class LexthorImageInterceptor : Interceptor {
        override fun intercept(chain: Interceptor.Chain): Response {
            val request = chain.request()
            val response = chain.proceed(request)

            if (
                !response.isSuccessful ||
                request.url.host != "lexthor.zynixxv1.online" ||
                request.url.encodedPath != "/img"
            ) {
                return response
            }

            val pageName = request.url.queryParameter("pag")
                ?: return response

            val pageNumber = pageName
                .removePrefix("p_")
                .substringBefore(".")
                .toIntOrNull()
                ?: return response

            val expira = request.url.queryParameter("exp")
                ?.toLongOrNull()
                ?: return response

            val key = request.url.queryParameter("k")
                ?.toLongOrNull()
                ?: return response

            val bytes = response.body.bytes()

            val bitmap = BitmapFactory.decodeByteArray(
                bytes,
                0,
                bytes.size,
            ) ?: throw IOException("No se pudo decodificar la imagen WebP")

            val cleanBitmap = try {
                unscrambleImage(
                    bitmap,
                    key,
                    expira,
                    pageNumber,
                )
            } finally {
                bitmap.recycle()
            }

            val output = try {
                java.io.ByteArrayOutputStream().also {
                    cleanBitmap.compress(
                        Bitmap.CompressFormat.JPEG,
                        95,
                        it,
                    )
                }.toByteArray()
            } finally {
                cleanBitmap.recycle()
            }

            return response.newBuilder()
                .body(
                    output.toResponseBody(
                        "image/jpeg".toMediaType(),
                    ),
                )
                .build()
        }
    }

    private fun unscrambleImage(
        source: Bitmap,
        key: Long,
        expira: Long,
        pageNumber: Int,
    ): Bitmap {
        val columns = 10
        val rows = 10
        val tileCount = columns * rows

        var seed = (key xor (expira and 0xffffff)).toInt()
        seed += pageNumber - 1

        fun nextRandom(): Double {
            var value = seed + 0x6d2b79f5
            seed = value

            value = (value xor (value ushr 15)) * (value or 1)
            value = value xor (
                value + (
                    (value xor (value ushr 7)) *
                        (value or 0x3d)
                    )
                )

            val result = value xor (value ushr 14)

            return (result.toLong() and 0xffffffffL).toDouble() /
                4294967296.0
        }

        val permutation = IntArray(tileCount) { it }

        for (i in tileCount - 1 downTo 1) {
            val j = (nextRandom() * (i + 1)).toInt()

            val temp = permutation[i]
            permutation[i] = permutation[j]
            permutation[j] = temp
        }

        val output = Bitmap.createBitmap(
            source.width,
            source.height,
            Bitmap.Config.ARGB_8888,
        )

        val canvas = Canvas(output)
        val paint = Paint().apply {
            isFilterBitmap = false
            isAntiAlias = false
        }

        for (destination in 0 until tileCount) {
            val original = permutation[destination]

            val sourceColumn = original % columns
            val sourceRow = original / columns

            val destinationColumn = destination % columns
            val destinationRow = destination / columns

            val sourceRect = Rect(
                sourceColumn * source.width / columns,
                sourceRow * source.height / rows,
                (sourceColumn + 1) * source.width / columns,
                (sourceRow + 1) * source.height / rows,
            )

            val destinationRect = Rect(
                destinationColumn * output.width / columns,
                destinationRow * output.height / rows,
                (destinationColumn + 1) * output.width / columns,
                (destinationRow + 1) * output.height / rows,
            )

            canvas.drawBitmap(
                source,
                sourceRect,
                destinationRect,
                paint,
            )
        }

        return output
    }
}
