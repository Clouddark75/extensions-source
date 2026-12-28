
package eu.kanade.tachiyomi.extension.es.ikigaimangas

import android.content.SharedPreferences
import android.os.Handler
import android.os.Looper
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.preference.PreferenceScreen
import androidx.preference.SwitchPreferenceCompat
import eu.kanade.tachiyomi.network.GET
import eu.kanade.tachiyomi.network.POST
import eu.kanade.tachiyomi.network.asObservableSuccess
import eu.kanade.tachiyomi.source.ConfigurableSource
import eu.kanade.tachiyomi.source.model.Filter
import eu.kanade.tachiyomi.source.model.FilterList
import eu.kanade.tachiyomi.source.model.MangasPage
import eu.kanade.tachiyomi.source.model.Page
import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.source.model.SManga
import eu.kanade.tachiyomi.source.online.HttpSource
import keiyoushi.annotation.Source
import keiyoushi.utils.applicationContext
import keiyoushi.utils.asJsoup
import keiyoushi.utils.getPreferences
import keiyoushi.utils.parseAs
import keiyoushi.utils.tryParse
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.jsoup.nodes.Document
import org.jsoup.nodes.Element
import rx.Observable
import java.io.ByteArrayInputStream
import java.text.Normalizer
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@Source
abstract class IkigaiMangas :
    HttpSource(),
    ConfigurableSource {

    private var shouldFetchDomain = true

    private fun fetchDomainUrl() {
        if (!shouldFetchDomain) return
        shouldFetchDomain = false
        if (!preferences.fetchDomainPref()) return

        try {
            val initClient = network.client
            val headers = super.headersBuilder().build()
            val document = initClient.newCall(
                GET(DOMAIN_URL, headers),
            ).execute().asJsoup()

            val scriptUrl = document
                .selectFirst("button[on:click]:containsOwn(Ir al sitio)")
                ?.attr("on:click")
                ?: return

            val script = initClient.newCall(
                GET("$DOMAIN_URL/build/$scriptUrl", headers),
            ).execute().body.string()

            val domain = script
                .substringAfter("i(\"")
                .substringBefore("\"")

            val host = initClient.newCall(
                GET(domain, headers),
            ).execute().request.url.host

            preferences.edit()
                .putString(BASE_URL_PREF, "https://$host")
                .apply()
        } catch (_: Exception) {
        }
    }

    private val preferences = getPreferences()

    private val imageCdnUrl = "https://image2.ikigaimangas.cloud"

    override val supportsLatest: Boolean = true

    override val client by lazy {
        fetchDomainUrl()
        network.client.newBuilder()
            .addNetworkInterceptor(::nsfwCookieInterceptor)
            .build()
    }

    private fun nsfwCookieInterceptor(chain: Interceptor.Chain): Response {
        val request = chain.request()

        return request.header(ENABLE_NSFW_HEADER)?.let { value ->
            val newRequest = request.newBuilder()
                .removeHeader(ENABLE_NSFW_HEADER)
                .setCookie("is-adult-enabled", value)
                .build()

            chain.proceed(newRequest)
        } ?: chain.proceed(request)
    }

    private fun Request.Builder.setCookie(
        name: String,
        value: String,
    ): Request.Builder {
        val existingHeader = this.build().header("Cookie") ?: ""

        val cookies = existingHeader
            .split(";")
            .mapNotNull {
                val parts = it.trim().split("=", limit = 2)
                if (parts.size == 2) {
                    parts[0].trim() to parts[1].trim()
                } else {
                    null
                }
            }
            .toMap()
            .toMutableMap()

        cookies[name] = value

        val mergedHeader = cookies.entries.joinToString("; ") {
            "${it.key}=${it.value}"
        }

        return this.header("Cookie", mergedHeader)
    }

    override fun headersBuilder() = super.headersBuilder()
        .set("Referer", "$baseUrl/")
        .set("Sec-Fetch-Dest", "document")
        .set("Sec-Fetch-Mode", "navigate")
        .set("Sec-Fetch-Site", "cross-site")
        .set("Sec-Fetch-User", "?1")

    private val dateFormat = SimpleDateFormat(
        "EEE MMM dd yyyy HH:mm:ss 'GMT'Z",
        Locale.ENGLISH,
    )

    override fun popularMangaRequest(page: Int): Request {
        val headers = headersBuilder()
            .enableNsfw(preferences.showNsfwPref)
            .build()

        return GET("$baseUrl/clasificacion/", headers)
    }

    override fun popularMangaParse(response: Response): MangasPage {
        val document = response.asJsoup()

        val mangaList = document.select("main div.grid > div.card").map { element ->
            element.toSManga(
                element.selectFirst(".card-actions > a.btn[href]")!!,
            )
        }

        return MangasPage(mangaList, false)
    }

    override fun latestUpdatesRequest(page: Int): Request {
        val url = "$baseUrl/series/".toHttpUrl().newBuilder()
            .addQueryParameter("tipos[]", "comic")
            .addQueryParameter("ordenar", "last_chapter_date")
            .addQueryParameter("direccion", "desc")
            .addQueryParameter("pagina", page.toString())
            .build()

        val headers = headersBuilder()
            .enableNsfw(preferences.showNsfwPref)
            .build()

        return GET(url, headers)
    }

    override fun latestUpdatesParse(response: Response): MangasPage {
        val document = response.asJsoup()

        val mangaList = document
            .select("section[aria-labelledby=archive-heading] > ul > li > a")
            .map { it.toSManga() }

        return MangasPage(mangaList, document.hasNextPage())
    }

    private fun Element.toSManga(link: Element = this): SManga = SManga.create().apply {
        url = link.absUrl("href").toHttpUrl().pathSegments[1]
        title = selectFirst("h2, h3")!!.text()
        thumbnail_url = selectFirst("img")?.absUrl("src")
    }

    private fun Document.hasNextPage() = selectFirst(
        "nav[aria-label=Paginación] > a:last-child:not([class*=btn-disabled])",
    ) != null

    private val seriesLock = Any()
    private var seriesCache: SeriesCatalogue? = null

    override fun fetchSearchManga(
        page: Int,
        query: String,
        filters: FilterList,
    ): Observable<MangasPage> {
        if (query.isNotEmpty()) {
            val contentFilter = filters
                .filterIsInstance<ContentFilter>()
                .firstOrNull() ?: ContentFilter()

            return Observable.fromCallable {
                val catalogue = getQuerySeriesList()
                qwikDataParse(query, contentFilter, catalogue, page)
            }
        }

        return client.newCall(searchMangaRequest(page, query, filters))
            .asObservableSuccess()
            .map { response -> searchMangaParse(response) }
    }

    override fun searchMangaRequest(
        page: Int,
        query: String,
        filters: FilterList,
    ): Request {
        val url = "$baseUrl/series/".toHttpUrl().newBuilder()
            .addQueryParameter("tipos[]", "comic")

        filters.forEach { filter ->
            when (filter) {
                is GenreFilter -> {
                    filter.state.forEach { genre ->
                        if (genre.state) {
                            url.addQueryParameter("generos[]", genre.id.toString())
                        }
                    }
                }

                is StatusFilter -> {
                    filter.state.forEach { status ->
                        if (status.state) {
                            url.addQueryParameter("estados[]", status.id.toString())
                        }
                    }
                }

                is SortByFilter -> {
                    url.addQueryParameter("ordenar", filter.selected)
                    url.addQueryParameter(
                        "direccion",
                        if (filter.state?.ascending == true) "asc" else "desc",
                    )
                }

                else -> Unit
            }
        }

        url.addQueryParameter("pagina", page.toString())

        val headers = headersBuilder()
            .enableNsfw(preferences.showNsfwPref)
            .build()

        return GET(url.build(), headers)
    }

    private fun getQuerySeriesList(): SeriesCatalogue = synchronized(seriesLock) {
        seriesCache ?: fetchQuerySeriesList().also {
            seriesCache = it
        }
    }

    private fun fetchQuerySeriesList(): SeriesCatalogue {
        val home = client.newCall(
            GET(baseUrl, headers),
        ).execute().asJsoup()

        val coverBaseUrl = home
            .selectFirst("a[href^=/series/] img")!!
            .absUrl("src")
            .toHttpUrl()

        val qfuncUrl = getQfuncUrlFromWebView(home.location(), headers)
        val qfunc = qfuncUrl.queryParameter("qfunc")
            ?: throw Exception("No se pudo obtener el identificador Qwik")

        val payload = """{"_entry":"1","_objs":["\u0002_#s_$qfunc",["0"]]}"""
        val body = payload.toRequestBody()

        val requestHeaders = headersBuilder()
            .set("Origin", "${qfuncUrl.scheme}://${qfuncUrl.host}")
            .set("Referer", home.location())
            .set("X-QRL", qfunc)
            .set("Content-Type", "application/qwik-json")
            .build()

        val series = client.newCall(
            POST(qfuncUrl.toString(), requestHeaders, body),
        ).execute().use { response ->
            val responseBody = response.body.string()

            if (!response.isSuccessful || !responseBody.trimStart().startsWith("{")) {
                throw Exception(
                    "Error en petición Qwik: HTTP ${response.code}, " +
                        "URL: ${response.request.url}, " +
                        "Content-Type: ${response.header("Content-Type")}, " +
                        "Respuesta: ${responseBody.take(500)}",
                )
            }

            responseBody.parseAs<QwikData>().parseAsList<QwikSeriesDto>()
        }

        return SeriesCatalogue(series, coverBaseUrl)
    }

    private fun qwikDataParse(
        query: String,
        contentFilter: ContentFilter,
        catalogue: SeriesCatalogue,
        page: Int,
    ): MangasPage {
        val searchTerm = query.toSearchTerm()

        val filteredSeries = catalogue.series
            .filter {
                it.type == "comic" && contentFilter.matches(it.isMature)
            }
            .filter { series ->
                series.titles.any {
                    it.toSearchTerm().contains(searchTerm)
                }
            }

        val pagedSeries = filteredSeries
            .drop((page - 1) * PAGE_SIZE)
            .take(PAGE_SIZE)
            .map {
                it.toSManga(catalogue.coverBaseUrl)
            }

        return MangasPage(
            pagedSeries,
            filteredSeries.size > page * PAGE_SIZE,
        )
    }

    private fun String.toSearchTerm(): String = Normalizer.normalize(this, Normalizer.Form.NFD)
        .replace(DIACRITICS_REGEX, "")
        .lowercase()

    override fun searchMangaParse(response: Response): MangasPage {
        val document = response.asJsoup()

        val mangaList = document
            .select("section[aria-labelledby=archive-heading] > ul > li > a")
            .map { it.toSManga() }

        return MangasPage(mangaList, document.hasNextPage())
    }

    override fun getMangaUrl(manga: SManga) = "$baseUrl/series/${manga.url}/"

    override fun mangaDetailsRequest(manga: SManga): Request {
        val headers = headersBuilder()
            .enableNsfw(preferences.showNsfwPref)
            .build()

        return GET(getMangaUrl(manga), headers)
    }

    override fun mangaDetailsParse(response: Response): SManga {
        val document = response.asJsoup()
        val mainContent = document.selectFirst("main")!!

        return SManga.create().apply {
            title = mainContent.selectFirst("article h1")!!.text()
            thumbnail_url = mainContent
                .selectFirst("article img[alt^=Portada]")
                ?.absUrl("src")

            description = mainContent.selectFirst("article h1 ~ p")?.text()

            status = parseStatus(
                mainContent.selectFirst("article a[href*=?estados]")?.text(),
            )

            genre = mainContent
                .select("article a[href*=?generos]")
                .joinToString { it.text() }
        }
    }

    private fun parseStatus(status: String?): Int = when (status?.lowercase()) {
        "abandonada" -> SManga.ON_HIATUS
        "cancelada" -> SManga.CANCELLED
        "completa" -> SManga.COMPLETED
        "en curso" -> SManga.ONGOING
        "hiatus" -> SManga.ON_HIATUS
        else -> SManga.UNKNOWN
    }

    override fun getChapterUrl(chapter: SChapter) = baseUrl + chapter.url

    override fun fetchChapterList(manga: SManga): Observable<List<SChapter>> = Observable.fromCallable {
        val chapterList = mutableListOf<SChapter>()
        var page = 1

        do {
            val request = chapterListRequest(manga.url, page)
            val document = client.newCall(request).execute().asJsoup()

            val chapters = document
                .select("section > ul > li > a[href^=/capitulo/]")
                .map(::chapterFromElement)

            if (chapters.isEmpty()) break

            chapterList.addAll(chapters)
            page++
        } while (document.hasNextPage())

        chapterList.toList()
    }

    private fun chapterListRequest(slug: String, page: Int): Request {
        val url = "$baseUrl/series/$slug/".toHttpUrl()
            .newBuilder()
            .addQueryParameter("pagina", page.toString())
            .build()

        val headers = headersBuilder()
            .enableNsfw(preferences.showNsfwPref)
            .build()

        return GET(url, headers)
    }

    private fun chapterFromElement(element: Element): SChapter = SChapter.create().apply {
        setUrlWithoutDomain(element.absUrl("href"))
        name = element.selectFirst("h3")!!.text()

        val dateString = element
            .selectFirst("time")
            ?.attr("datetime")
            ?.substringBefore(" (")
            ?.trim()

        date_upload = dateFormat.tryParse(dateString)
    }

    override fun pageListRequest(chapter: SChapter): Request = GET(
        getChapterUrl(chapter),
        headersBuilder()
            .enableNsfw(preferences.showNsfwPref)
            .build(),
    )

    override fun pageListParse(response: Response): List<Page> {
        var document = response.asJsoup()

        if (document.selectFirst(LOCKED_PAGES_AREA) != null) {
            requestReaderPass(response.request.url.toString())

            document = client.newCall(
                response.request.newBuilder().build(),
            ).execute().asJsoup()

            if (document.selectFirst(LOCKED_PAGES_AREA) != null) {
                throw Exception(LOCKED_PAGES_ERROR)
            }
        }

        return document.select("main img[alt^=Página]")
            .filterNot { element ->
                val imageName = element.attr("abs:src")
                    .substringBefore("?")
                    .substringAfterLast("/")

                imageName.equals("bannerikigai.png", ignoreCase = true) ||
                    imageName.equals("bannermartial.png", ignoreCase = true) ||
                    imageName.equals("chapter-ad-banner.png", ignoreCase = true) ||
                    imageName.equals("BannerConcursoTiktok.jpg", ignoreCase = true) ||
                    imageName.equals("BannerSubs.jpg", ignoreCase = true)
            }
            .mapIndexed { i, element ->
                Page(
                    i,
                    imageUrl = element.absUrl("src"),
                )
            }
    }

    private fun requestReaderPass(url: String) {
        val latch = CountDownLatch(1)
        val handler = Handler(Looper.getMainLooper())
        val result = AtomicReference<Exception?>(null)

        var webView: WebView? = null
        var pollRunnable: Runnable? = null

        handler.post {
            webView = WebView(applicationContext).apply {
                settings.javaScriptEnabled = true
                settings.domStorageEnabled = true
                settings.blockNetworkImage = true
                settings.userAgentString = headers["User-Agent"]

                webViewClient = object : WebViewClient() {
                    override fun shouldInterceptRequest(
                        view: WebView,
                        request: WebResourceRequest,
                    ): WebResourceResponse? {
                        if (request.url.host == AD_HOST) {
                            return WebResourceResponse(null, null, null)
                        }

                        return super.shouldInterceptRequest(view, request)
                    }

                    override fun onPageFinished(
                        view: WebView,
                        loadedUrl: String,
                    ) {
                        super.onPageFinished(view, loadedUrl)

                        val runnable = object : Runnable {
                            override fun run() {
                                view.evaluateJavascript(
                                    """
                                        (() => {
                                            if (document.readyState === "loading") return "loading";
                                            if (!document.querySelector("main")) {
                                                return window._cf_chl_opt ? "challenge" : "loading";
                                            }
                                            const rest = document.querySelector("$LOCKED_PAGES_AREA");
                                            if (!rest) return "unlocked";
                                            return rest.querySelector(".loading-spinner")
                                                ? "loading"
                                                : "check";
                                        })()
                                    """.trimIndent(),
                                ) { state ->
                                    when (state) {
                                        "\"unlocked\"" -> latch.countDown()
                                        "\"challenge\"" -> {
                                            result.set(Exception(LOCKED_PAGES_ERROR))
                                            latch.countDown()
                                        }
                                        "\"check\"" -> {
                                            result.set(Exception(LOCKED_PAGES_ERROR))
                                            latch.countDown()
                                        }
                                        else -> handler.postDelayed(this, 500)
                                    }
                                }
                            }
                        }

                        pollRunnable = runnable
                        handler.post(runnable)
                    }
                }

                loadUrl(url)
            }
        }

        val completed = latch.await(60, TimeUnit.SECONDS)

        handler.post {
            pollRunnable?.let(handler::removeCallbacks)
            webView?.stopLoading()
            webView?.destroy()
            webView = null
        }

        if (!completed) {
            throw Exception(LOCKED_PAGES_ERROR)
        }

        result.get()?.let { throw it }
    }

    override fun imageRequest(page: Page): Request {
        val imageHeaders = super.headersBuilder()
            .set("User-Agent", headers["User-Agent"] ?: "")
            .set(
                "Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9," +
                    "image/avif,image/webp,image/apng,*/*;q=0.8",
            )
            .set("Sec-Fetch-Dest", "document")
            .set("Sec-Fetch-Mode", "navigate")
            .set("Sec-Fetch-Site", "none")
            .set("Sec-Fetch-User", "?1")
            .set("Upgrade-Insecure-Requests", "1")
            .build()

        return GET(page.imageUrl!!, imageHeaders)
    }

    override fun imageUrlParse(response: Response): String = throw UnsupportedOperationException()

    override fun chapterListRequest(manga: SManga): Request = throw UnsupportedOperationException()

    override fun chapterListParse(response: Response): List<SChapter> = throw UnsupportedOperationException()

    override fun getFilterList() = FilterList(
        ContentFilter(),
        Filter.Header("Nota: Al buscar por texto solo se aplica el filtro de contenido."),
        Filter.Separator(),
        SortByFilter("Ordenar por", getSortProperties()),
        StatusFilter("Estados", getStatusFilters()),
        GenreFilter("Géneros", getGenreFilters()),
    )

    override fun setupPreferenceScreen(screen: PreferenceScreen) {
        SwitchPreferenceCompat(screen.context).apply {
            key = SHOW_NSFW_PREF
            title = "Mostrar contenido NSFW"
            setDefaultValue(false)
        }.also {
            screen.addPreference(it)
        }

        SwitchPreferenceCompat(screen.context).apply {
            key = FETCH_DOMAIN_PREF
            title = "Buscar dominio automáticamente"
            summary = "Intenta buscar el dominio automáticamente al abrir la fuente."
            setDefaultValue(true)
        }.also {
            screen.addPreference(it)
        }
    }

    private fun SharedPreferences.fetchDomainPref() = getBoolean(FETCH_DOMAIN_PREF, true)

    private var SharedPreferences.showNsfwPref: Boolean
        get() = getBoolean(SHOW_NSFW_PREF, false)
        set(value) {
            edit().putBoolean(SHOW_NSFW_PREF, value).apply()
        }

    private fun getQfuncUrlFromWebView(
        url: String,
        headers: Headers,
    ): HttpUrl {
        val latch = CountDownLatch(1)
        val handler = Handler(Looper.getMainLooper())
        val qfuncUrl = AtomicReference<HttpUrl?>(null)

        var webView: WebView? = null

        handler.post {
            webView = WebView(applicationContext).apply {
                settings.javaScriptEnabled = true
                settings.domStorageEnabled = true
                settings.blockNetworkImage = true
                settings.userAgentString = headers["User-Agent"]

                webViewClient = object : WebViewClient() {
                    override fun shouldInterceptRequest(
                        view: WebView,
                        request: WebResourceRequest,
                    ): WebResourceResponse? {
                        val requestUrl = request.url.toString()
                            .toHttpUrlOrNull()
                            ?: return null

                        if (requestUrl.queryParameter("qfunc") != null) {
                            qfuncUrl.compareAndSet(null, requestUrl)
                            latch.countDown()

                            return WebResourceResponse(
                                "application/json",
                                "UTF-8",
                                ByteArrayInputStream(ByteArray(0)),
                            )
                        }

                        return null
                    }

                    override fun onPageFinished(
                        view: WebView,
                        loadedUrl: String,
                    ) {
                        super.onPageFinished(view, loadedUrl)
                        clickTargetButton(view)
                    }
                }

                loadUrl(url)
            }
        }

        val completed = latch.await(20, TimeUnit.SECONDS)

        handler.post {
            webView?.stopLoading()
            webView?.destroy()
            webView = null
        }

        if (!completed) {
            throw Exception("No se pudo capturar la URL de Qwik")
        }

        return qfuncUrl.get()
            ?: throw Exception("No se pudo obtener la URL de Qwik")
    }

    private fun clickTargetButton(webView: WebView) {
        val script = """
            (function () {
                let tries = 0;
                const interval = setInterval(() => {
                    const button =
                        document.querySelector('button[aria-label="Buscar"]') ||
                        [...document.querySelectorAll('button')].find(button =>
                            [...button.querySelectorAll('span')].some(span =>
                                span.textContent?.trim().includes('Buscar...')
                            )
                        );

                    if (button) {
                        clearInterval(interval);
                        button.click();
                        return;
                    }

                    tries++;
                    if (tries >= 20) {
                        clearInterval(interval);
                    }
                }, 500);
            })();
        """.trimIndent()

        webView.evaluateJavascript(script, null)
    }

    private fun Headers.Builder.enableNsfw(flag: Boolean) = this.set(ENABLE_NSFW_HEADER, flag.toString())

    private fun Request.Builder.enableNsfw(flag: Boolean) = this.header(ENABLE_NSFW_HEADER, flag.toString())

    companion object {
        private const val DOMAIN_URL = "https://ikigaimangas.com"
        private const val SHOW_NSFW_PREF = "pref_show_nsfw"
        private const val BASE_URL_PREF = "overrideBaseUrl"
        private const val FETCH_DOMAIN_PREF = "fetchDomain"
        private const val PAGE_SIZE = 20
        private const val ENABLE_NSFW_HEADER = "X-Add-Nsfw-Cookie"
        private const val LOCKED_PAGES_AREA = "section[aria-label='Resto del capítulo']"
        private const val AD_HOST = "securepubads.g.doubleclick.net"
        private const val LOCKED_PAGES_ERROR = "Abre la serie en WebView, entra al capítulo y pulsa Continuar"

        private val DIACRITICS_REGEX = Regex("""\p{Mn}+""")
    }
}
