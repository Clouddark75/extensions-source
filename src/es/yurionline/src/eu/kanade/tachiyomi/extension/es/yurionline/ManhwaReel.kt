package eu.kanade.tachiyomi.extension.es.yurionline

import eu.kanade.tachiyomi.source.model.Filter
import eu.kanade.tachiyomi.source.model.FilterList
import keiyoushi.annotation.Source
import keiyoushi.network.Fetch
import keiyoushi.network.get
import keiyoushi.source.KeiSource
import keiyoushi.source.model.MangasPage
import keiyoushi.source.model.Page
import keiyoushi.source.model.SChapter
import keiyoushi.source.model.SManga
import keiyoushi.source.model.SMangaUpdate
import keiyoushi.utils.tryParse
import kotlinx.serialization.json.JsonElement
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import kotlin.time.Instant

@Source
abstract class ManhwaReel : KeiSource() {

    override fun Headers.Builder.configureHeaders() = apply {
        add("Accept-Language", "es-ES,es;q=0.9")
    }

    override suspend fun getPopularMangaList(page: Int): MangasPage =
        parseMangaList(fetchJson(catalogUrl(page, "popular")))

    override suspend fun getLatestMangaList(page: Int): MangasPage =
        parseMangaList(fetchJson(catalogUrl(page, "recent")))

    override suspend fun getSearchMangaList(
        page: Int,
        query: String,
        filters: FilterList,
    ): MangasPage {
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

        return parseMangaList(fetchJson(url.toString()))
    }

    override suspend fun getMangaByUrl(url: HttpUrl): SManga? {
        if (url.host != baseUrl.toHttpUrl().host ||
            url.pathSegments.size < 2 ||
            url.pathSegments[0] != "manhwa"
        ) {
            return null
        }

        val slug = url.pathSegments[1]
        val manga = SManga(
            url = "/manhwa/$slug",
            title = "",
        )

        return fetchMangaDetails(manga).apply { initialized = true }
    }

    override suspend fun getMangaUpdate(
        manga: SManga,
        chapters: List<SChapter>,
        fetchDetails: Boolean,
        fetchChapters: Boolean,
    ): SMangaUpdate {
        // Details and chapters are returned by the same API response.
        val json = fetchJson("$baseUrl/api/books/${manga.url.substringAfterLast("/")}")

        return SMangaUpdate(
            manga = parseMangaDetails(manga, json),
            chapters = parseChapterList(json),
        )
    }

    override suspend fun getPageList(chapter: SChapter): List<Page> {
        val pathSegments = chapter.url.split("/").filter { it.isNotBlank() }
        val slug = pathSegments.getOrNull(1)
            ?: throw Exception("No se pudo identificar la obra del capítulo.")
        val chapterNumber = pathSegments.lastOrNull()
            ?: throw Exception("No se pudo identificar el número del capítulo.")

        val json = fetchJson("$baseUrl/api/reader/$slug/$chapterNumber")
        val chapterData = json.optJSONObject("chapter")
            ?: throw Exception("No se encontró la información del capítulo en la respuesta.")
        val pages = chapterData.optJSONArray("pages") ?: JSONArray()

        if (pages.length() == 0) {
            throw Exception("La API no devolvió páginas para este capítulo.")
        }

        return (0 until pages.length()).mapNotNull { index ->
            val imageUrl = pages.optString(index)
                .takeIf { it.startsWith("https://") || it.startsWith("http://") }
                ?: return@mapNotNull null

            Page(index, imageUrl = imageUrl)
        }.also { pageList ->
            if (pageList.isEmpty()) {
                throw Exception("La API no devolvió URL válidas para las páginas.")
            }
        }
    }

    override fun getFilterList(data: JsonElement?): FilterList = FilterList(
        Filter.Header("Los filtros se pueden combinar entre sí."),
        Filter.Header("La búsqueda consulta el catálogo de ManhwaReel."),
        AudienceFilter(),
        GenreFilter(),
        TypeFilter(),
        StatusFilter(),
        SortFilter(),
    )

    private suspend fun fetchMangaDetails(manga: SManga): SManga {
        val slug = manga.url.substringAfterLast("/")
        val json = fetchJson("$baseUrl/api/books/$slug")
        return parseMangaDetails(manga, json)
    }

    private fun parseMangaDetails(manga: SManga, json: JSONObject): SManga {
        val tags = json.optJSONArray("tags") ?: JSONArray()
        val genres = (0 until tags.length()).mapNotNull { index ->
            tags.optJSONObject(index)?.optString("name")
                ?.takeIf { it.isNotBlank() && it != "null" }
        }
        val type = json.optString("type").toMangaType()

        return SManga(
            url = manga.url,
            title = json.optString("title"),
            thumbnailUrl = json.optString("cover")
                .takeIf { it.isNotBlank() && it != "null" },
            description = json.optString("description")
                .takeIf { it.isNotBlank() && it != "null" },
            genres = (listOf(type) + genres).filter { it.isNotBlank() },
            status = json.optString("status").toMangaStatus(),
        )
    }

    private fun parseMangaList(json: JSONObject): MangasPage {
        val items = json.optJSONArray("items") ?: JSONArray()

        val mangas = (0 until items.length()).mapNotNull { index ->
            val item = items.optJSONObject(index) ?: return@mapNotNull null
            val slug = item.optString("slug").takeIf { it.isNotBlank() }
                ?: return@mapNotNull null
            val type = item.optString("type").toMangaType()

            SManga(
                url = "/manhwa/$slug",
                title = item.optString("title"),
                thumbnailUrl = item.optString("cover")
                    .takeIf { it.isNotBlank() && it != "null" },
                genres = listOfNotNull(type.takeIf { it.isNotBlank() }),
            )
        }

        return MangasPage(
            mangas = mangas,
            hasNextPage = json.optBoolean("hasMore"),
        )
    }

    private fun parseChapterList(json: JSONObject): List<SChapter> {
        val chapters = json.optJSONArray("chapters") ?: JSONArray()
        val slug = json.optString("slug")

        return (0 until chapters.length()).mapNotNull { index ->
            val chapter = chapters.optJSONObject(index) ?: return@mapNotNull null
            val number = chapter.optString("number")
                .takeIf { it.isNotBlank() && it != "null" }
                ?: return@mapNotNull null

            SChapter(
                url = "/manhwa/$slug/leer/$number",
                name = chapter.optString("title")
                    .takeIf { it.isNotBlank() && it != "null" }
                    ?: "Capítulo $number",
                chapterNumber = number.toFloatOrNull() ?: -1f,
                dateUpload = chapter.optString("publish_at").toUploadDate(),
            )
        }.reversed()
    }

    private suspend fun fetchJson(url: String): JSONObject =
        client.get(url, Fetch.XHR).use { response ->
            JSONObject(response.body!!.string())
        }

    private fun catalogUrl(page: Int, sort: String): String =
        baseUrl.toHttpUrl().newBuilder()
            .addPathSegments("api/catalog")
            .addQueryParameter("page", page.toString())
            .addQueryParameter("audience", "all")
            .addQueryParameter("sort", sort)
            .addQueryParameter("genreMode", "all")
            .build()
            .toString()

    private fun String.toMangaType(): String {
        if (isBlank() || this == "null") return ""

        return when (this) {
            "one_shot" -> "One shot"
            "doujinshi" -> "Doujinshi"
            "novela" -> "Novela"
            "comic" -> "Cómic"
            else -> replace('_', ' ').replaceFirstChar { it.titlecase(Locale.ROOT) }
        }
    }

    private fun String.toMangaStatus(): SManga.Status = when (this) {
        "en_emision" -> SManga.Status.ONGOING
        "completado" -> SManga.Status.COMPLETED
        "pausado" -> SManga.Status.ON_HIATUS
        "cancelado" -> SManga.Status.CANCELLED
        else -> SManga.Status.UNKNOWN
    }

    private fun String.toUploadDate(): Long = Instant.tryParse(this)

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
                "Cómic | comic",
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
}
