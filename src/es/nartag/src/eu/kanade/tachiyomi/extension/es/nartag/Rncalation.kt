
package eu.kanade.tachiyomi.extension.es.nartag

import eu.kanade.tachiyomi.network.GET
import eu.kanade.tachiyomi.source.model.FilterList
import eu.kanade.tachiyomi.source.model.MangasPage
import eu.kanade.tachiyomi.source.model.Page
import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.source.model.SManga
import eu.kanade.tachiyomi.source.online.HttpSource
import eu.kanade.tachiyomi.util.asJsoup
import okhttp3.FormBody
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Request
import okhttp3.Response
import org.jsoup.Jsoup
import rx.Observable
import java.io.IOException

class Rncalation : HttpSource() {

    override val name = "Rncalation"
    override val lang = "es"
    override val baseUrl = "https://rncalation.online"
    override val supportsLatest = true
    override val client = network.client

    override fun headersBuilder() = super.headersBuilder().add("Referer", "$baseUrl/")

    override fun popularMangaRequest(page: Int): Request = GET("$baseUrl/library?sort=views&page=$page", headers)

    override fun popularMangaParse(response: Response): MangasPage {
        val document = response.asJsoup()
        val mangas = document.select(".lib-grid a.comic-card").mapNotNull { element ->
            val type = element.selectFirst("span.absolute.top-2.left-2")?.text()
            if (type != null && type.contains("Novel", ignoreCase = true)) {
                return@mapNotNull null
            }
            SManga.create().apply {
                url = element.absUrl("href").toHttpUrl().encodedPath
                title = element.selectFirst("p.leading-snug")!!.text()
                thumbnail_url = element.selectFirst("img")?.attr("abs:src")
            }
        }
        val hasNextPage = document.selectFirst("a.page-btn--nav:not(.page-btn--disabled)[href]") != null
        return MangasPage(mangas, hasNextPage)
    }

    override fun latestUpdatesRequest(page: Int): Request = GET("$baseUrl/library?sort=updated&page=$page", headers)
    override fun latestUpdatesParse(response: Response): MangasPage = popularMangaParse(response)

    override fun searchMangaRequest(page: Int, query: String, filters: FilterList): Request {
        val url = "$baseUrl/library".toHttpUrl().newBuilder().apply {
            addQueryParameter("page", page.toString())
            if (query.isNotEmpty()) addQueryParameter("q", query)
            filters.forEach { filter ->
                when (filter) {
                    is SortFilter -> addQueryParameter("sort", sortOptions[filter.state].value)
                    is TypeFilter -> if (filter.state > 0) addQueryParameter("type", filter.values[filter.state])
                    is StatusFilter -> if (filter.state > 0) addQueryParameter("status", filter.values[filter.state])
                    is GenreFilter -> if (filter.state > 0) addQueryParameter("genre", filter.values[filter.state])
                    else -> {}
                }
            }
        }.build()
        return GET(url, headers)
    }

    override fun searchMangaParse(response: Response): MangasPage = popularMangaParse(response)

    override fun mangaDetailsParse(response: Response): SManga {
        val document = response.asJsoup()
        return SManga.create().apply {
            description = document.selectFirst("p#comic-description")?.text() ?: ""
            val badges = document.select("span.inline-flex.items-center.rounded").map { it.text().trim() }
            status = when {
                badges.any {
                    it.equals("En emisión", ignoreCase = true) ||
                        it.equals("Emisión", ignoreCase = true) ||
                        it.equals("En curso", ignoreCase = true) ||
                        it.equals("Ongoing", ignoreCase = true)
                } -> SManga.ONGOING
                badges.any {
                    it.equals("Completado", ignoreCase = true) ||
                        it.equals("Completed", ignoreCase = true)
                } -> SManga.COMPLETED
                badges.any {
                    it.equals("En pausa", ignoreCase = true) ||
                        it.equals("Pausa", ignoreCase = true) ||
                        it.equals("Hiatus", ignoreCase = true)
                } -> SManga.ON_HIATUS
                badges.any {
                    it.equals("Cancelado", ignoreCase = true) ||
                        it.equals("Cancelled", ignoreCase = true)
                } -> SManga.CANCELLED
                else -> SManga.UNKNOWN
            }
            val excludedBadges = listOf(
                "emisión", "en emisión", "en curso", "ongoing",
                "completado", "completed", "pausa", "en pausa", "hiatus",
                "cancelado", "cancelled",
            )
            genre = badges.filter { it.lowercase() !in excludedBadges }.distinct().joinToString(", ")
            val groupName = document.selectFirst("a[href^='/groups/']")?.text()
            if (!groupName.isNullOrEmpty()) {
                author = groupName
                artist = groupName
            }
            document.select(".flex.items-baseline.justify-between.gap-2").forEach { row ->
                val label = row.selectFirst("span.text-\\[var\\(--color-text3\\)\\]")?.text()
                val value = row.selectFirst("span.text-\\[var\\(--color-text2\\)\\]")?.text()
                if (label == "Autor") author = value
                if (label == "Arte") artist = value
            }
        }
    }

    override fun fetchChapterList(manga: SManga): Observable<List<SChapter>> = Observable.fromCallable {
        val slug = manga.url.removeSuffix("/").substringAfterLast("/")
        val allChapters = mutableListOf<SChapter>()
        var page = 1
        var hasNextPage: Boolean
        do {
            val chapters = client.newCall(chapterListRequest(slug, page)).execute().use { response ->
                val parsed = chapterListParse(response)
                val currentPage = response.header("x-page")?.toIntOrNull() ?: page
                val totalPages = response.header("x-pages")?.toIntOrNull() ?: currentPage
                hasNextPage = currentPage < totalPages
                parsed
            }
            if (chapters.isEmpty()) break
            allChapters.addAll(chapters)
            page++
        } while (hasNextPage)
        allChapters
    }

    private fun chapterListRequest(slug: String, page: Int) = GET("$baseUrl/comics/$slug/chapters?page=$page", headers)

    override fun chapterListParse(response: Response): List<SChapter> {
        val document = response.asJsoup()
        return document.select("a[data-chapter-id][href], button[data-chapter-id]").mapNotNull { link ->
            val chapterNumber = link.attr("data-chapter-num").toFloatOrNull()
                ?: return@mapNotNull null

            val isLocked = link.hasAttr("data-cuty-unlock") || link.hasAttr("data-unlock-modal")
            val chapterId = link.attr("data-chapter-id")
            val chapterHref = link.absUrl("href")

            if (chapterHref.isEmpty() && !isLocked) {
                return@mapNotNull null
            }

            val versionRow = link.parents().firstOrNull { it.hasAttr("data-chgroup-version-row") }
            val groupName = versionRow?.selectFirst("[data-cl-group]")?.text()?.trim().orEmpty()
            val timestamp = versionRow?.selectFirst("[data-ts]")?.attr("data-ts")
                ?: link.selectFirst("[data-ts]")?.attr("data-ts")
                ?: link.parents().firstOrNull { it.hasAttr("data-chapter-group") }
                    ?.selectFirst("[data-ts]")?.attr("data-ts")

            val chapterName = link.attr("data-chapter-label").ifEmpty {
                "Capítulo ${chapterNumber.toInt()}"
            }

            SChapter.create().apply {
                url = if (chapterHref.isNotEmpty()) {
                    chapterHref.toHttpUrl().encodedPath
                } else {
                    "/__locked__/$chapterId"
                }
                name = buildString {
                    append(chapterName)
                    if (groupName.isNotEmpty()) append(" ($groupName)")
                    if (isLocked) append(" 🔒")
                }
                chapter_number = chapterNumber
                date_upload = timestamp?.let {
                    runCatching { java.time.Instant.parse(it).toEpochMilli() }.getOrNull()
                } ?: 0L
            }
        }
    }

    override fun fetchPageList(chapter: SChapter): Observable<List<Page>> = Observable.fromCallable {
        if (chapter.url.startsWith("/__locked__/")) {
            throw IOException("Este capítulo está bloqueado y todavía no se ha implementado su desbloqueo.")
        }

        client.newCall(pageListRequest(chapter)).execute().use { response ->
            if (!response.isSuccessful) {
                throw IOException("Error al cargar el capítulo: HTTP ${response.code}")
            }

            val html = response.peekBody(4L * 1024 * 1024).string()
            val document = Jsoup.parse(html, response.request.url.toString())
            val redirectForm = document.selectFirst("form#rk_redirect[action]")

            if (redirectForm == null) {
                pageListParse(response)
            } else {
                val actionUrl = redirectForm.absUrl("action").toHttpUrl()

                if (actionUrl.host != "rn.consejosdefinanzas.top") {
                    throw IOException("Dominio de redirección no reconocido: ${actionUrl.host}")
                }

                val formFields = redirectForm.select("input[name]").associate {
                    it.attr("name") to it.attr("value")
                }

                val requiredFields = listOf("rt", "chapter_id", "manga_id", "slug", "redirect_url")
                if (requiredFields.any { formFields[it].isNullOrEmpty() }) {
                    throw IOException("El formulario de redirección está incompleto.")
                }

                val formBody = FormBody.Builder().apply {
                    redirectForm.select("input[name]").forEach { input ->
                        add(input.attr("name"), input.attr("value"))
                    }
                }.build()

                val redirectRequest = Request.Builder()
                    .url(actionUrl)
                    .post(formBody)
                    .header("Referer", response.request.url.toString())
                    .header("Origin", "${actionUrl.scheme}://${actionUrl.host}")
                    .build()

                client.newCall(redirectRequest).execute().use { readerResponse ->
                    if (!readerResponse.isSuccessful) {
                        throw IOException("Error al abrir el lector: HTTP ${readerResponse.code}")
                    }
                    pageListParse(readerResponse)
                }
            }
        }
    }

    override fun pageListParse(response: Response): List<Page> {
        val document = response.asJsoup()
        return document.select("img.page-img, .page-wrap img").mapIndexed { index, element ->
            val imageUrl = element.attr("abs:data-src").ifEmpty { element.attr("abs:src") }
            Page(index, imageUrl = removeJetpackProxy(imageUrl))
        }
    }

    private fun removeJetpackProxy(imageUrl: String): String {
        val url = imageUrl.toHttpUrlOrNull() ?: return imageUrl
        if (!url.host.matches(Regex("i[0-3]\\.wp\\.com"))) return imageUrl

        val originalUrl = url.encodedPath.removePrefix("/")
        return if (originalUrl.startsWith("http://") || originalUrl.startsWith("https://")) {
            originalUrl
        } else {
            imageUrl
        }
    }

    override fun imageUrlParse(response: Response): String = throw UnsupportedOperationException()

    override fun getFilterList(): FilterList = FilterList(
        SortFilter(),
        TypeFilter(),
        StatusFilter(),
        GenreFilter(genresList),
    )
}
