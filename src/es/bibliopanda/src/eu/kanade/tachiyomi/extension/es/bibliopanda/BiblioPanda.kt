package eu.kanade.tachiyomi.extension.es.bibliopanda

import eu.kanade.tachiyomi.network.GET
import eu.kanade.tachiyomi.source.model.Filter
import eu.kanade.tachiyomi.source.model.FilterList
import eu.kanade.tachiyomi.source.model.MangasPage
import eu.kanade.tachiyomi.source.model.Page
import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.source.model.SManga
import eu.kanade.tachiyomi.source.online.HttpSource
import eu.kanade.tachiyomi.util.asJsoup
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import okhttp3.Response
import org.json.JSONArray
import org.json.JSONObject
import org.jsoup.nodes.Document
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

class BiblioPanda : HttpSource() {

    override val name = "ManhwaReel"
    override val lang = "es"
    override val supportsLatest = true
    override val baseUrl = "https://manhwareel.com"
    override val client = network.client

    override fun headersBuilder() = super.headersBuilder()
        .add("Referer", "$baseUrl/")
        .add("Accept-Language", "es-ES,es;q=0.9")

    override fun popularMangaRequest(page: Int): Request = catalogRequest(
        page = page,
        sort = "popular",
    )

    override fun popularMangaParse(response: Response): MangasPage = parseMangaList(response)

    override fun latestUpdatesRequest(page: Int): Request = catalogRequest(
        page = page,
        sort = "recent",
    )

    override fun latestUpdatesParse(response: Response): MangasPage = parseMangaList(response)

    override fun searchMangaRequest(
        page: Int,
        query: String,
        filters: FilterList,
    ): Request {
        val audience = filters.filterIsInstance<AudienceFilter>().firstOrNull()
        val genre = filters.filterIsInstance<GenreFilter>().firstOrNull()
        val type = filters.filterIsInstance<TypeFilter>().firstOrNull()
        val status = filters.filterIsInstance<StatusFilter>().firstOrNull()
        val sort = filters.filterIsInstance<SortFilter>().firstOrNull()

        val url = baseUrl.toHttpUrl().newBuilder()
            .addPathSegments("api/catalog")
            .addQueryParameter("page", page.toString())
            .addQueryParameter("audience", audience?.selectedValue() ?: "all")
            .addQueryParameter("sort", sort?.selectedValue() ?: "recent")
            .addQueryParameter("genreMode", "all")
            .apply {
                if (query.isNotBlank()) {
                    addQueryParameter("q", query)
                }

                genre?.selectedValue()?.let {
                    addQueryParameter("includeGenres", JSONArray().put(it).toString())
                }

                type?.selectedValue()?.let {
                    addQueryParameter("types", JSONArray().put(it).toString())
                }

                status?.selectedValue()?.let {
                    addQueryParameter("status", it)
                }
            }
            .build()

        return GET(url, headers)
    }

    override fun searchMangaParse(response: Response): MangasPage = parseMangaList(response)

    private fun catalogRequest(page: Int, sort: String): Request {
        val url = baseUrl.toHttpUrl().newBuilder()
            .addPathSegments("api/catalog")
            .addQueryParameter("page", page.toString())
            .addQueryParameter("audience", "all")
            .addQueryParameter("sort", sort)
            .addQueryParameter("genreMode", "all")
            .build()

        return GET(url, headers)
    }

    private fun parseMangaList(response: Response): MangasPage {
        val json = JSONObject(response.body!!.string())
        val items = json.optJSONArray("items") ?: JSONArray()

        val mangas = (0 until items.length()).mapNotNull { index ->
            val item = items.optJSONObject(index) ?: return@mapNotNull null
            val slug = item.optString("slug").takeIf { it.isNotBlank() }
                ?: return@mapNotNull null

            SManga.create().apply {
                setUrlWithoutDomain("/manhwa/$slug")
                title = item.optString("title")
                thumbnail_url = item.optString("cover")
                    .takeIf { it.isNotBlank() && it != "null" }
            }
        }

        return MangasPage(
            mangas = mangas,
            hasNextPage = json.optBoolean("hasMore"),
        )
    }

    override fun getFilterList(): FilterList = FilterList(
        Filter.Header("Los filtros se pueden combinar entre sí."),
        Filter.Header("La búsqueda consulta el catálogo de ManhwaReel."),
        AudienceFilter(),
        GenreFilter(),
        TypeFilter(),
        StatusFilter(),
        SortFilter(),
    )

    override fun mangaDetailsRequest(manga: SManga): Request {
        val slug = manga.url.substringAfterLast("/")
        val url = "$baseUrl/api/books/$slug".toHttpUrl()
        return GET(url, headers)
    }

    override fun mangaDetailsParse(response: Response): SManga {
        val json = JSONObject(response.body!!.string())
        val tags = json.optJSONArray("tags") ?: JSONArray()

        val genres = (0 until tags.length()).mapNotNull { index ->
            tags.optJSONObject(index)?.optString("name")
                ?.takeIf { it.isNotBlank() && it != "null" }
        }

        return SManga.create().apply {
            title = json.optString("title")
            thumbnail_url = json.optString("cover")
                .takeIf { it.isNotBlank() && it != "null" }
            description = json.optString("description")
                .takeIf { it.isNotBlank() && it != "null" }
            genre = genres.joinToString()
            status = json.optString("status").toMangaStatus()
            initialized = true
        }
    }

    override fun chapterListRequest(manga: SManga): Request {
        val slug = manga.url.substringAfterLast("/")
        return GET("$baseUrl/api/books/$slug", headers)
    }

    override fun chapterListParse(response: Response): List<SChapter> {
        val json = JSONObject(response.body!!.string())
        val chapters = json.optJSONArray("chapters") ?: JSONArray()
        val slug = json.optString("slug")

        return (0 until chapters.length()).mapNotNull { index ->
            val chapter = chapters.optJSONObject(index) ?: return@mapNotNull null
            val number = chapter.optString("number")
                .takeIf { it.isNotBlank() && it != "null" }
                ?: return@mapNotNull null

            SChapter.create().apply {
                setUrlWithoutDomain("/manhwa/$slug/leer/$number")
                name = chapter.optString("title")
                    .takeIf { it.isNotBlank() && it != "null" }
                    ?: "Capítulo $number"
                date_upload = chapter.optString("publish_at").toUploadDate()
            }
        }.reversed()
    }

    override fun pageListRequest(chapter: SChapter): Request = GET(
        "$baseUrl${chapter.url}",
        headers,
    )

    override fun pageListParse(response: Response): List<Page> {
        val document = response.asJsoup()
        val pageElements = document.select(".reading-canvas > [data-page]")
        if (pageElements.isEmpty()) {
            throw Exception("No se encontraron páginas en el lector.")
        }

        val chapterNumber = response.request.url.pathSegments.lastOrNull()
            ?: throw Exception("No se pudo identificar el capítulo.")

        val mangaId = getMangaId(document)
            ?: throw Exception("No se pudo identificar el ID de la obra.")

        return pageElements.mapNotNull { element ->
            val pageNumber = element.attr("data-page").toIntOrNull()
                ?: return@mapNotNull null

            Page(
                index = pageNumber - 1,
                url = "",
                imageUrl = "https://s2.cdnlxd.xyz/$mangaId/$chapterNumber/$pageNumber.jpg",
            )
        }
    }

    private fun getMangaId(document: Document): String? {
        val imageUrl = document.selectFirst(
            ".reading-canvas img[src*='s2.cdnlxd.xyz']",
        )?.absUrl("src")

        val imageId = IMAGE_ID_REGEX.find(imageUrl.orEmpty())
            ?.groupValues
            ?.getOrNull(1)

        if (imageId != null) {
            return imageId
        }

        val bootstrap = document.selectFirst("script#ms-bootstrap")?.data()
            ?.takeIf { it.isNotBlank() }
            ?: return null

        return runCatching {
            val resources = JSONObject(bootstrap).optJSONObject("resources")
                ?: return@runCatching null

            val keys = resources.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                if (key.startsWith("/books/")) {
                    return@runCatching resources.optJSONObject(key)?.optString("id")
                        ?.takeIf { it.isNotBlank() && it != "null" }
                }
            }
            null
        }.getOrNull()
    }

    override fun imageUrlParse(response: Response): String = throw UnsupportedOperationException()

    private fun String.toMangaStatus(): Int = when (this) {
        "en_emision" -> SManga.ONGOING
        "completado" -> SManga.COMPLETED
        "pausado" -> SManga.ON_HIATUS
        "cancelado" -> SManga.CANCELLED
        else -> SManga.UNKNOWN
    }

    private fun String.toUploadDate(): Long {
        if (isBlank() || this == "null") return 0L

        return runCatching {
            ISO_DATE_FORMAT.parse(this)?.time ?: 0L
        }.getOrDefault(0L)
    }

    private fun Filter.Select<String>.selectedValue(): String? {
        val selected = values.getOrNull(state) ?: return null
        return selected.substringAfter(" | ", selected)
            .takeIf { it.isNotBlank() && it != "Todos" }
    }

    private class AudienceFilter :
        Filter.Select<String>(
            "Contenido",
            arrayOf(
                "Todo el catálogo | all",
                "Solo general | safe",
            ),
        )

    private class GenreFilter :
        Filter.Select<String>(
            "Género",
            arrayOf(
                "Todos",
                "Acción",
                "Aventura",
                "Comedia",
                "Drama",
                "Fantasía",
                "Full Color",
                "Romance",
                "Sobrenatural",
                "Suspenso",
                "Terror",
                "Webtoon",
            ),
        )

    private class TypeFilter :
        Filter.Select<String>(
            "Formato",
            arrayOf(
                "Todos",
                "Manga | manga",
                "Manhwa | manhwa",
                "Manhua | manhua",
                "One shot | one_shot",
                "Doujinshi | doujinshi",
                "Novela | novela",
            ),
        )

    private class StatusFilter :
        Filter.Select<String>(
            "Estado",
            arrayOf(
                "Todos",
                "En emisión | en_emision",
                "Finalizado | completado",
                "En pausa | pausado",
                "Cancelado | cancelado",
            ),
        )

    private class SortFilter :
        Filter.Select<String>(
            "Ordenar por",
            arrayOf(
                "Últimos capítulos publicados | recent",
                "Añadidas al catálogo | new",
                "Más leídas | popular",
                "Mejor valoradas | rating",
                "Más capítulos | chapters",
                "Más lectores activos | reading",
                "Más pendientes | planned",
                "Más completadas | completed",
                "Título A–Z | az",
                "Título Z–A | za",
            ),
        )

    companion object {
        private val IMAGE_ID_REGEX = Regex("""/(\d+)/[^/]+/\d+\.jpg(?:\?.*)?$""")

        private val ISO_DATE_FORMAT = SimpleDateFormat(
            "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'",
            Locale.US,
        ).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
    }
}
