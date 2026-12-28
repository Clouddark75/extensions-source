
package eu.kanade.tachiyomi.extension.es.olympusscanlation

import android.content.SharedPreferences
import androidx.preference.PreferenceScreen
import androidx.preference.SwitchPreferenceCompat
import eu.kanade.tachiyomi.network.GET
import eu.kanade.tachiyomi.source.ConfigurableSource
import eu.kanade.tachiyomi.source.model.FilterList
import eu.kanade.tachiyomi.source.model.MangasPage
import eu.kanade.tachiyomi.source.model.Page
import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.source.model.SManga
import eu.kanade.tachiyomi.source.online.HttpSource
import keiyoushi.annotation.Source
import keiyoushi.utils.asJsoup
import keiyoushi.utils.getPreferences
import keiyoushi.utils.parseAs
import keiyoushi.utils.toJsonString
import kotlinx.serialization.SerializationException
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import okhttp3.Response
import rx.Observable
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

@Source
abstract class OlympusScanlation :
    HttpSource(),
    ConfigurableSource {

    private val preferences = getPreferences()

    override val supportsLatest = true

    override val client by lazy {
        fetchedDomainUrl()
        network.client
    }

    override fun headersBuilder() = super.headersBuilder()
        .add("Referer", "$baseUrl/")

    private fun fetchedDomainUrl() {
        if (!preferences.fetchDomainPref()) return

        try {
            val initClient = network.client
            val headers = super.headersBuilder().build()

            val document = initClient.newCall(
                GET("https://olympus.pages.dev", headers),
            ).execute().asJsoup()

            val domain = document.selectFirst("meta[property=og:url]")
                ?.attr("content")
                ?.takeIf { it.isNotBlank() }
                ?: return

            val host = initClient.newCall(
                GET(domain, headers),
            ).execute().request.url.host

            val newDomain = "https://$host"

            preferences.edit()
                .putString(BASE_URL_PREF, newDomain)
                .apply()
        } catch (_: Exception) {
            return
        }
    }

    private val dateFormat = SimpleDateFormat(
        "yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z'",
        Locale.US,
    ).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }

    @Volatile
    private var seriesList: List<MangaDto> = emptyList()

    @Volatile
    private var lastFetchTime: Long = 0L

    @Synchronized
    private fun fetchSeriesList() {
        val now = System.currentTimeMillis()

        if (seriesList.isNotEmpty() &&
            now - lastFetchTime < CACHE_DURATION_MS
        ) {
            return
        }

        val result = client.newCall(
            GET("$baseUrl/api/series/list", headers),
        ).execute()

        if (!result.isSuccessful) {
            throw Exception("Failed to fetch series list: HTTP ${result.code}")
        }

        val series = result.parseAs<PayloadMangaDto>()

        val comics = series.data.filter { it.type == "comic" }

        seriesList = comics
        lastFetchTime = now

        preferences.slugMap += comics.associate { it.id to it.slug }
    }

    // Popular manga

    override fun fetchPopularManga(page: Int): Observable<MangasPage> {
        fetchSeriesList()
        return super.fetchPopularManga(page)
    }

    override fun popularMangaRequest(page: Int): Request =
        GET(
            "$baseUrl/api/rankings?page=$page&period=total_ranking",
            headers,
        )

    override fun popularMangaParse(response: Response): MangasPage {
        val result = response.parseAs<RankingDto>()
        val slugMap = preferences.slugMap.toMutableMap()

        val mangaList = result.data
            .filter { it.type == "comic" }
            .map {
                slugMap[it.id] = it.slug
                it.toSManga()
            }

        preferences.slugMap = slugMap

        return MangasPage(
            mangaList,
            hasNextPage = result.hasNextPage(),
        )
    }

    // Latest updates

    override fun fetchLatestUpdates(page: Int): Observable<MangasPage> {
        fetchSeriesList()
        return super.fetchLatestUpdates(page)
    }

    override fun latestUpdatesRequest(page: Int): Request =
        GET("$baseUrl/api/new-chapters?page=$page", headers)

    override fun latestUpdatesParse(response: Response): MangasPage {
        val result = response.parseAs<NewChaptersDto>()
        val slugMap = preferences.slugMap.toMutableMap()

        val mangaList = result.data
            .filter { it.type == "comic" }
            .map {
                slugMap[it.id] = it.slug
                it.toSManga()
            }

        preferences.slugMap = slugMap

        return MangasPage(mangaList, result.hasNextPage())
    }

    // Search

    override fun fetchSearchManga(
        page: Int,
        query: String,
        filters: FilterList,
    ): Observable<MangasPage> {
        fetchSeriesList()

        if (query.isNotBlank()) {
            return Observable.just(parseSearchManga(page, query))
        }

        return super.fetchSearchManga(page, query, filters)
    }

    private fun parseSearchManga(page: Int, query: String): MangasPage {
        val filteredList = seriesList.filter {
            it.name.contains(query, ignoreCase = true)
        }

        val paginatedList = filteredList
            .drop((page - 1) * 20)
            .take(20)

        val hasNextPage = page * 20 < filteredList.size

        return MangasPage(
            paginatedList.map { it.toSManga() },
            hasNextPage,
        )
    }

    override fun searchMangaRequest(
        page: Int,
        query: String,
        filters: FilterList,
    ): Request {
        val statusId = filters.filterIsInstance<StatusFilter>()
            .firstOrNull()?.id

        val genreId = filters.filterIsInstance<GenreFilter>()
            .firstOrNull()?.id

        val url = "$baseUrl/api/series?page=$page&type=comic"
            .toHttpUrl()
            .newBuilder()
            .apply {
                genreId?.let {
                    addQueryParameter("genres", it.toString())
                }
                statusId?.let {
                    addQueryParameter("status", it.toString())
                }
            }
            .build()

        return GET(url.toString(), headers)
    }

    override fun searchMangaParse(response: Response): MangasPage {
        val result = response.parseAs<PayloadSeriesDto>().data.series

        val slugMap = preferences.slugMap.toMutableMap()

        val mangaList = result.data.map {
            slugMap[it.id] = it.slug
            it.toSManga()
        }

        preferences.slugMap = slugMap

        return MangasPage(
            mangaList,
            result.hasNextPage(),
        )
    }

    // Manga details

    override fun getMangaUrl(manga: SManga): String {
        val slug = preferences.slugMap[manga.url.toInt()]!!
        return "$baseUrl/series/comic-$slug"
    }

    override fun fetchMangaDetails(manga: SManga): Observable<SManga> {
        fetchSeriesList()
        return super.fetchMangaDetails(manga)
    }

    override fun mangaDetailsRequest(manga: SManga): Request {
        val slug = preferences.slugMap[manga.url.toInt()]!!
        val apiUrl = "$baseUrl/api/series/$slug?type=comic"

        return GET(apiUrl, headers)
    }

    override fun mangaDetailsParse(response: Response): SManga {
        val result = response.parseAs<MangaDetailDto>()
        return result.data.toSMangaDetails()
    }

    // Chapters

    override fun getChapterUrl(chapter: SChapter): String {
        val mangaId = chapter.url.substringBefore("/")
        val chapterNumber = chapter.name.removePrefix("Capitulo ")
        val mangaSlug = preferences.slugMap[mangaId.toInt()]!!

        return "$baseUrl/series/comic-$mangaSlug/capitulo/$chapterNumber"
    }

    override fun fetchChapterList(manga: SManga): Observable<List<SChapter>> {
        fetchSeriesList()
        return super.fetchChapterList(manga)
    }

    override fun chapterListRequest(manga: SManga): Request {
        val mangaId = manga.url
        val mangaSlug = preferences.slugMap[mangaId.toInt()]!!

        return paginatedChapterListRequest(mangaSlug, mangaId, 1)
    }

    private fun paginatedChapterListRequest(
        mangaSlug: String,
        mangaId: String,
        page: Int,
    ): Request = GET(
        url = "$baseUrl/api/series/$mangaSlug/chapters?page=$page&direction=desc&type=comic#$mangaId",
        headers = headers,
    )

    override fun chapterListParse(response: Response): List<SChapter> {
        val mangaId = response.request.url.fragment ?: ""

        val slug = response.request.url.toString()
            .substringAfter("/series/")
            .substringBefore("/chapters")

        val data = response.parseAs<PayloadChapterDto>()
        val result = data.data.toMutableList()

        var page = 2

        while (data.meta.total > result.size) {
            val newRequest = paginatedChapterListRequest(
                slug,
                mangaId,
                page,
            )

            val newResponse = client.newCall(newRequest).execute()
            val newData = newResponse.parseAs<PayloadChapterDto>()

            if (newData.data.isEmpty()) break

            result += newData.data
            page++
        }

        return result.map {
            it.toSChapter(mangaId, dateFormat)
        }
    }

    // Pages

    override fun pageListRequest(chapter: SChapter): Request {
        val mangaId = chapter.url.substringBefore("/")
        val mangaSlug = preferences.slugMap[mangaId.toInt()]!!

        val chapterNumber = chapter.name.removePrefix("Capitulo ")

        return GET(
            "$baseUrl/api/capitulo/$mangaSlug/$chapterNumber?type=comic",
            headers,
        )
    }

    override fun pageListParse(response: Response): List<Page> {
        val result = response.parseAs<PayloadPagesDto>()

        return result.chapter.pages.mapIndexed { index, image ->
            Page(index, imageUrl = image)
        }
    }

    override fun imageUrlParse(response: Response): String =
        throw UnsupportedOperationException()

    // Preferences

    override fun setupPreferenceScreen(screen: PreferenceScreen) {
        SwitchPreferenceCompat(screen.context).apply {
            key = FETCH_DOMAIN_PREF
            title = "Buscar dominio automáticamente"
            summary = "Intenta buscar el dominio automáticamente al abrir la fuente."
            setDefaultValue(true)
        }.also {
            screen.addPreference(it)
        }
    }

    private fun SharedPreferences.fetchDomainPref() =
        getBoolean(FETCH_DOMAIN_PREF, true)

    private var slugMapCache: Map<Int, String>? = null

    private var SharedPreferences.slugMap: Map<Int, String>
        get() {
            slugMapCache?.let { return it }

            val json = getString(SLUG_MAP, "{}")!!

            slugMapCache = try {
                json.parseAs<Map<Int, String>>()
            } catch (_: SerializationException) {
                emptyMap()
            }

            return slugMapCache!!
        }
        set(map) {
            slugMapCache = map
            edit().putString(SLUG_MAP, map.toJsonString()).apply()
        }

    companion object {
        private const val BASE_URL_PREF = "overrideBaseUrl"
        private const val FETCH_DOMAIN_PREF = "fetchDomain"

        private const val SLUG_MAP = "slugMap"

        private const val CACHE_DURATION_MS = 60 * 60 * 1000L
    }
}
