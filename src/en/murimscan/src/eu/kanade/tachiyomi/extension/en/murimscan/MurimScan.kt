
package eu.kanade.tachiyomi.extension.en.murimscan

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Rect
import android.util.Base64
import eu.kanade.tachiyomi.multisrc.zeistmanga.ZeistManga
import eu.kanade.tachiyomi.network.GET
import eu.kanade.tachiyomi.source.model.MangasPage
import eu.kanade.tachiyomi.source.model.Page
import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.util.asJsoup
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.jsoup.nodes.Document
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

class MurimScan :
    ZeistManga(
        "A-Noblesse Translations 2",
        "https://www.zynixxv1.online",
        "es",
    ) {

    private val zeistApiUrl = "https://zeistmanga-api.krausvader93.workers.dev"
    private val lexthorBaseUrl = "https://lexthor.zynixxv1.online"

    override val client = super.client.newBuilder()
        .addInterceptor(LexthorImageInterceptor())
        .addInterceptor(ZeistDatImageInterceptor())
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

    @Serializable
    private data class ZeistManifest(
        val pages: List<ZeistManifestPage>,
    )

    @Serializable
    private data class ZeistManifestPage(
        val file: String,
        val mime: String,
        val iv: String,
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

                if ("Chapter" !in labels || series !in labels) {
                    return@forEach
                }

                val chapterUrl = entry.url.orEmpty()
                    .firstOrNull { it.rel == "alternate" }
                    ?.href
                    ?: return@forEach

                // Conservamos el nombre y la fecha del conversor original.
                val chapter = entry.toSChapter(baseUrl)

                // Asignamos explícitamente el enlace original de Blogger.
                chapter.url = chapterUrl.removePrefix(baseUrl)

                chapters.add(chapter)
            }

            if (entries.size < 100) break

            startIndex += entries.size
        }

        return chapters.distinctBy { it.url }
    }
    override fun pageListParse(response: Response): List<Page> {
        val document = response.asJsoup()

        // Lector ZeistManga v6.2.1.
        document.selectFirst(".zm-chapter[data-id]")
            ?.attr("data-id")
            ?.takeIf { it.isNotBlank() }
            ?.let { return zeistPageList(it) }

        // Lector antiguo: imágenes WebP almacenadas como archivos DAT.
        document.selectFirst("#manhua-canvas-container[data-pages]")
            ?.attr("data-pages")
            ?.takeIf { it.isNotBlank() }
            ?.let { return datPageList(it) }

        // Lector DAT del capítulo 132.
        extractChapter132DatPages(document)
            .takeIf { it.isNotEmpty() }
            ?.let { urls ->
                return urls.mapIndexed { index, url ->
                    Page(index, url, url)
                }
            }

        // Lector DAT ofuscado: reconstruye las URLs sin ejecutar JavaScript.
        extractObfuscatedDatPages(document)
            ?.takeIf { it.isNotEmpty() }
            ?.let { urls ->
                return urls.mapIndexed { index, url ->
                    Page(index, url, url)
                }
            }

        // Lector protegido: imágenes WebP con URLs cifradas.
        extractProtectedReaderPages(document)
            ?.takeIf { it.isNotEmpty() }
            ?.let { urls ->
                return urls.mapIndexed { index, url ->
                    Page(index, url, url)
                }
            }

        // Lector Lexthor.
        document.selectFirst("#lector-manhua[data-cap]")
            ?.let { reader ->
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

        // Lector directo: WebP dentro de content:url().
        val images = document.select(".manga-grid img.manga-page")

        if (images.isNotEmpty()) {
            val pages = images.mapIndexedNotNull { index, image ->
                val style = image.attr("style")
                val imageUrl = CONTENT_URL_REGEX.find(style)
                    ?.groupValues
                    ?.get(1)
                    ?: return@mapIndexedNotNull null

                val position = POSITION_REGEX.find(image.className())
                    ?.groupValues
                    ?.get(1)
                    ?.toIntOrNull()
                    ?: index + 1

                position to imageUrl
            }.sortedBy { it.first }

            if (pages.isNotEmpty()) {
                return pages.mapIndexed { index, (_, url) ->
                    Page(index, url, url)
                }
            }
        }

        throw Exception("No se reconoció el formato del lector")
    }

    private fun extractProtectedReaderPages(document: Document): List<String>? {
        if (document.selectFirst("#lector-real") == null) {
            return null
        }

        val script = document.selectFirst(".check-box script")
            ?: return null

        val scriptContent = script.data().ifBlank {
            script.html()
        }

        val evalMatch = EVAL_REGEX.find(scriptContent)
            ?: return null

        // Recuperamos el contenido de eval() sin ejecutar JavaScript.
        val escapedScript = evalMatch.groupValues[1]
        val normalizedScript = HEX_ESCAPE_REGEX.replace(escapedScript) {
            "\\u00${it.groupValues[1]}"
        }

        val decodedScript = runCatching {
            Json.parseToJsonElement(normalizedScript)
                .jsonPrimitive
                .content
        }.getOrNull() ?: return null

        // La clave cambia entre capítulos.
        val key = CLAVE_REGEX.find(decodedScript)
            ?.groupValues
            ?.get(1)
            ?.toIntOrNull()
            ?: return null

        // Recuperamos el diccionario de imágenes.
        val dataSource = DATA_REGEX.find(decodedScript)
            ?.groupValues
            ?.get(1)
            ?: return null

        val data = runCatching {
            Json.parseToJsonElement(dataSource).jsonObject
        }.getOrNull() ?: return null

        // Recuperamos el orden visual.
        val mapSource = MAP_REGEX.find(decodedScript)
            ?.groupValues
            ?.get(1)
            ?: return null

        val visualMap = runCatching {
            Json.parseToJsonElement(mapSource).jsonArray
        }.getOrNull() ?: return null

        val pages = visualMap.mapNotNull { item ->
            val id = item.jsonObject["id"]
                ?.jsonPrimitive
                ?.content
                ?: return@mapNotNull null

            val position = item.jsonObject["posicionVisual"]
                ?.jsonPrimitive
                ?.content
                ?.toIntOrNull()
                ?: return@mapNotNull null

            val encodedUrl = data[id]
                ?.jsonPrimitive
                ?.content
                ?: return@mapNotNull null

            val decodedUrl = runCatching {
                val bytes = Base64.decode(
                    encodedUrl,
                    Base64.DEFAULT,
                )

                // Equivalente a decodeURIComponent(escape(atob(value))).
                val encrypted = String(bytes, Charsets.UTF_8)

                encrypted.map { character ->
                    (character.code - key).toChar()
                }.joinToString("")
            }.getOrNull() ?: return@mapNotNull null

            if (
                !decodedUrl.startsWith("https://") &&
                !decodedUrl.startsWith("http://")
            ) {
                return@mapNotNull null
            }

            position to decodedUrl
        }.sortedBy { it.first }

        if (pages.isEmpty()) {
            return null
        }

        // Evitamos devolver páginas incompletas si alguna URL no pudo descifrarse.
        if (pages.size != visualMap.size) {
            throw Exception(
                "No se pudieron descifrar todas las imágenes del lector protegido",
            )
        }

        return pages.map { it.second }
    }

    private fun zeistPageList(chapterId: String): List<Page> {
        val url = "$zeistApiUrl/manifest/$chapterId".toHttpUrl()

        val manifest = client.newCall(GET(url, headers)).execute().use {
            if (!it.isSuccessful) {
                throw Exception("Error obteniendo manifiesto ZeistManga: ${it.code}")
            }

            lexthorJson.decodeFromString<ZeistManifest>(it.body.string())
        }

        if (manifest.pages.isEmpty()) {
            throw Exception("El manifiesto ZeistManga no contiene páginas")
        }

        return manifest.pages.mapIndexed { index, _ ->
            val pageNumber = (index + 1).toString().padStart(3, '0')

            Page(
                index,
                "zeistmanga://$chapterId/$pageNumber",
                "zeistmanga-page://$chapterId/$pageNumber",
            )
        }
    }

    private fun datPageList(encodedPages: String): List<Page> {
        val urls = encodedPages.split(",").mapNotNull { encoded ->
            runCatching {
                String(
                    Base64.decode(encoded.trim(), Base64.DEFAULT),
                    Charsets.UTF_8,
                )
            }.getOrNull()?.takeIf { it.startsWith("http") }
        }

        if (urls.isEmpty()) {
            throw Exception("No se encontraron imágenes en el lector DAT")
        }

        return urls.mapIndexed { index, url ->
            Page(index, url, url)
        }
    }

    private fun extractObfuscatedDatPages(document: Document): List<String>? {
        val outerScriptRegex = Regex(
            """var\s+_0x[a-fA-F0-9]+\s*=\s*['"]([A-Za-z0-9+/=]+)['"]""",
        )

        val fragmentArrayRegex = Regex(
            """var\s+(_0x[a-fA-F0-9]+)\s*=\s*(\[(?:"(?:\\.|[^"\\])*"\s*,?\s*)+\])\s*;""",
        )

        document.select("script").forEach { script ->
            val scriptContent = script.data().ifBlank {
                script.html()
            }

            outerScriptRegex.findAll(scriptContent).forEach { outerMatch ->
                val decodedCode = runCatching {
                    String(
                        Base64.decode(
                            outerMatch.groupValues[1],
                            Base64.DEFAULT,
                        ),
                        Charsets.UTF_8,
                    )
                }.getOrNull() ?: return@forEach

                val fragmentMatch = fragmentArrayRegex.find(decodedCode)
                    ?: return@forEach

                val fragmentVariable = fragmentMatch.groupValues[1]
                val fragmentSource = fragmentMatch.groupValues[2]

                val fragments = runCatching {
                    Json.parseToJsonElement(fragmentSource)
                        .jsonArray
                        .map { it.jsonPrimitive.content }
                }.getOrNull() ?: return@forEach

                val groupRegex = Regex(
                    """\[(?:\s*${Regex.escape(fragmentVariable)}\[\d+\]\s*,?)+\]""",
                )

                val referenceRegex = Regex(
                    """${Regex.escape(fragmentVariable)}\[(\d+)\]""",
                )

                val urls = groupRegex.findAll(decodedCode).mapNotNull { group ->
                    val indexes = referenceRegex.findAll(group.value)
                        .map { it.groupValues[1].toInt() }
                        .toList()

                    if (indexes.isEmpty()) {
                        return@mapNotNull null
                    }

                    val encodedUrl = runCatching {
                        indexes.joinToString("") { index ->
                            fragments.getOrElse(index) {
                                throw IndexOutOfBoundsException(
                                    "Fragmento DAT inexistente: $index",
                                )
                            }
                        }
                    }.getOrNull() ?: return@mapNotNull null

                    runCatching {
                        String(
                            Base64.decode(
                                encodedUrl,
                                Base64.DEFAULT,
                            ),
                            Charsets.UTF_8,
                        )
                    }.getOrNull()?.takeIf {
                        it.startsWith("https://") &&
                            it.endsWith(".dat")
                    }
                }.toList()

                if (urls.isNotEmpty()) {
                    return urls
                }
            }
        }

        return null
    }

    private fun extractChapter132DatPages(document: Document): List<String> {
        val script = document.select("script")
            .firstOrNull { it.data().contains("var x=") }
            ?.data()
            ?: return emptyList()

        val array = Regex(
            """var\s+x\s*=\s*\[(.*?)\]\s*,\s*v\s*=""",
            RegexOption.DOT_MATCHES_ALL,
        ).find(script)?.groupValues?.get(1)
            ?: return emptyList()

        val groupRegex = Regex("""\[([^\[\]]*)\]""")
        val fragmentRegex = Regex("""'([^']*)'""")

        return groupRegex.findAll(array).mapNotNull { group ->
            val encoded = fragmentRegex.findAll(group.groupValues[1])
                .map { it.groupValues[1] }
                .joinToString("")

            if (encoded.isBlank()) {
                return@mapNotNull null
            }

            try {
                Base64.decode(encoded, Base64.DEFAULT)
                    .toString(Charsets.UTF_8)
                    .takeIf {
                        it.startsWith("https://") && it.endsWith(".dat")
                    }
            } catch (_: Exception) {
                null
            }
        }.toList()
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
        val imageUrl = page.imageUrl
            ?.takeIf { it.isNotBlank() }
            ?: throw Exception("No se encontró la URL de la imagen")

        if (page.url.startsWith("zeistmanga://")) {
            val pageId = page.url.removePrefix("zeistmanga://")
            val chapterId = pageId.substringBeforeLast("/")
            val pageNumber = pageId.substringAfterLast("/")

            val url = "$zeistApiUrl/image/$chapterId/$pageNumber".toHttpUrl()

            return GET(url, headers)
        }

        if (imageUrl.startsWith("lexthor://")) {
            val cap = page.url
            val pageNumber = imageUrl
                .removePrefix("lexthor://")
                .toIntOrNull()
                ?: throw Exception("Número de página Lexthor inválido")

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

        return GET(imageUrl, headers)
    }

    private inner class ZeistDatImageInterceptor : Interceptor {
        override fun intercept(chain: Interceptor.Chain): Response {
            val request = chain.request()
            val response = chain.proceed(request)

            if (
                !response.isSuccessful ||
                request.url.host != "imv1.zynixxv1.online" ||
                !request.url.encodedPath.endsWith(".dat")
            ) {
                return response
            }

            val contentType = response.body.contentType()
            val bytes = response.body.bytes()

            // Capítulo 132: prefijo calculado a partir del nombre del archivo.
            val calculatedOffset = if (
                request.url.encodedPath.contains("/Nocrip132/")
            ) {
                findNocrip132Offset(request.url.encodedPath)
            } else {
                -1
            }

            // Si el cálculo específico no coincide, se conserva la detección RIFF.
            val offset = if (
                calculatedOffset >= 0 &&
                isWebpAt(bytes, calculatedOffset)
            ) {
                calculatedOffset
            } else {
                findWebpOffset(bytes)
            }

            if (offset < 0) {
                return response.newBuilder()
                    .body(bytes.toResponseBody(contentType))
                    .build()
            }

            val imageBytes = bytes.copyOfRange(offset, bytes.size)

            return response.newBuilder()
                .body(imageBytes.toResponseBody("image/webp".toMediaType()))
                .build()
        }
    }

    private fun findNocrip132Offset(path: String): Int {
        val filename = path.substringAfterLast("/")
        val name = filename.substringBeforeLast(".")

        if (name.isBlank() || name == filename) return -1

        val sum = name.sumOf { it.code }

        return (sum % 30) + 10
    }

    private fun isWebpAt(bytes: ByteArray, offset: Int): Boolean {
        if (offset < 0 || offset + 12 > bytes.size) return false

        return bytes[offset] == 'R'.code.toByte() &&
            bytes[offset + 1] == 'I'.code.toByte() &&
            bytes[offset + 2] == 'F'.code.toByte() &&
            bytes[offset + 3] == 'F'.code.toByte() &&
            bytes[offset + 8] == 'W'.code.toByte() &&
            bytes[offset + 9] == 'E'.code.toByte() &&
            bytes[offset + 10] == 'B'.code.toByte() &&
            bytes[offset + 11] == 'P'.code.toByte()
    }

    private fun findWebpOffset(bytes: ByteArray): Int {
        val limit = minOf(bytes.size - 12, 512)

        for (index in 0..limit) {
            if (isWebpAt(bytes, index)) {
                return index
            }
        }

        return -1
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
                ByteArrayOutputStream().also {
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

    private companion object {
        val CONTENT_URL_REGEX = Regex(
            """content\s*:\s*url\(['"]?(.*?)['"]?\)""",
        )
        val EVAL_REGEX = Regex(
            """eval\s*\(\s*("(?:\\.|[^"\\])*")\s*\)""",
        )

        val HEX_ESCAPE_REGEX = Regex(
            """\\x([0-9a-fA-F]{2})""",
        )

        val CLAVE_REGEX = Regex(
            """var\s+CLAVE\s*=\s*(\d+)""",
        )

        val DATA_REGEX = Regex(
            """var\s+d\s*=\s*(\{[\s\S]*?\})\s*;""",
        )

        val MAP_REGEX = Regex(
            """var\s+mapa\s*=\s*(\[[\s\S]*?\])\s*;""",
        )
        val POSITION_REGEX = Regex("""pos-(\d+)""")
    }
}
