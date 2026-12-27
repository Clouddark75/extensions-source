
package eu.kanade.tachiyomi.extension.es.echomanga

import android.util.Base64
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
import keiyoushi.utils.applicationContext
import keiyoushi.utils.parseAs
import keiyoushi.utils.runWebView
import kotlinx.serialization.json.JsonElement
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.buffer
import okio.source
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.util.UUID
import kotlin.time.Duration.Companion.minutes

@Source
abstract class EchoManga : KeiSource() {

    override fun OkHttpClient.Builder.configureClient() = apply {
        addInterceptor(::base64ImageInterceptor)
    }

    override suspend fun getPopularMangaList(page: Int) = parseLibrary("$baseUrl/api/manga/latest?sort=views&per_page=$PER_PAGE&page=$page")

    override suspend fun getLatestMangaList(page: Int) = parseLibrary("$baseUrl/api/manga/latest?sort=recent&per_page=$PER_PAGE&page=$page")

    override suspend fun getSearchMangaList(page: Int, query: String, filters: FilterList): MangasPage {
        val url = "$baseUrl/api/manga/latest".toHttpUrl().newBuilder()

        url.addQueryParameter("per_page", PER_PAGE.toString())
        url.addQueryParameter("page", page.toString())

        if (query.isNotBlank()) {
            url.addQueryParameter("search", query)
        }

        filters.forEach { filter ->
            when (filter) {
                is GenreFilter -> if (filter.toUriPart().isNotBlank()) url.addQueryParameter("genre", filter.toUriPart())
                is TypeFilter -> if (filter.toUriPart().isNotBlank()) url.addQueryParameter("type", filter.toUriPart())
                is StatusFilter -> if (filter.toUriPart().isNotBlank()) url.addQueryParameter("status", filter.toUriPart())
                is SortByFilter -> if (filter.toUriPart().isNotBlank()) url.addQueryParameter("sort", filter.toUriPart())
                else -> {}
            }
        }

        return parseLibrary(url.build().toString())
    }

    override fun getFilterList(data: JsonElement?) = getFilters()

    private suspend fun parseLibrary(url: String): MangasPage {
        val result = client.get(url, fetch = Fetch.XHR).parseAs<LibraryDto>()
        return MangasPage(result.items.map { it.toSManga(baseUrl) }, result.hasNextPage())
    }

    override fun getMangaUrl(manga: SManga) = "$baseUrl/manga/${manga.url}"

    override suspend fun getMangaUpdate(
        manga: SManga,
        chapters: List<SChapter>,
        fetchDetails: Boolean,
        fetchChapters: Boolean,
    ): SMangaUpdate {
        val result = client.get("$baseUrl/api/manga-detail?slug=${manga.url}", fetch = Fetch.XHR).parseAs<MangaDto>()
        return SMangaUpdate(
            manga = result.toSManga(baseUrl),
            chapters = result.chapters.map { it.toSChapter(manga.url) },
        )
    }

    override fun getChapterUrl(chapter: SChapter) = "$baseUrl/leer/${chapter.url}"

    override suspend fun getPageList(chapter: SChapter): List<Page> {
        val pageFiles = sortedMapOf<Int, String>()
        val streams = mutableMapOf<Int, FileOutputStream>()
        val pool = ('a'..'z') + ('A'..'Z')
        val interfaceName = (1..(10..20).random())
            .map { pool.random() }
            .joinToString("")

        val sessionId = UUID.randomUUID().toString().replace("-", "")
        val sessionDir = File(applicationContext.cacheDir, "echomanga/$sessionId")
        val chapterUrl = getChapterUrl(chapter)

        cleanOldTempFiles()

        if (!sessionDir.mkdirs()) {
            throw IOException("Unable to create temporary directory")
        }

        return try {
            runWebView(timeout = 2.minutes) {
                userAgent = headers["User-Agent"]!!

                webMessageBridge(interfaceName) { message ->
                    when {
                        message.startsWith("PAGE_START:") -> {
                            val page = message.removePrefix("PAGE_START:").toIntOrNull()

                            if (page == null || page < 1) {
                                reject(IOException("Invalid page number"))
                            } else {
                                streams.remove(page)?.close()
                                streams[page] = FileOutputStream(File(sessionDir, "$page.jpg"))
                            }
                        }

                        message.startsWith("CHUNK:") -> {
                            val parts = message.split(":", limit = 3)

                            if (parts.size == 3) {
                                val page = parts[1].toIntOrNull()
                                val output = page?.let { streams[it] }

                                if (output == null) {
                                    reject(IOException("Temporary file not found for page"))
                                } else {
                                    output.write(Base64.decode(parts[2], Base64.DEFAULT))
                                }
                            }
                        }

                        message.startsWith("PAGE_END:") -> {
                            val page = message.removePrefix("PAGE_END:").toIntOrNull()
                            val output = page?.let { streams.remove(it) }

                            if (page == null || output == null) {
                                reject(IOException("Unable to finish page"))
                            } else {
                                output.close()

                                val file = File(sessionDir, "$page.jpg")

                                if (!file.isFile || file.length() == 0L) {
                                    reject(IOException("Page $page is empty"))
                                } else {
                                    pageFiles[page] = "${LOCAL_URL}echomanga/$sessionId/$page.jpg"
                                }
                            }
                        }

                        message == "DONE" -> {
                            if (streams.isNotEmpty()) {
                                reject(IOException("Some pages were not saved completely"))
                            } else if (pageFiles.isEmpty()) {
                                reject(IOException("No pages found in chapter"))
                            } else {
                                pageFiles.map { (number, image) ->
                                    Page(number - 1, imageUrl = image)
                                }.let(::resolve)
                            }
                        }

                        message == "AD_REQUIRED" -> {
                            reject(Exception("Es necesario desbloquear el capítulo en WebView"))
                        }

                        message == "VIP_REQUIRED" -> {
                            reject(Exception("El capítulo requiere acceso VIP"))
                        }

                        message.startsWith("ERROR:") -> {
                            reject(Exception(message.removePrefix("ERROR:")))
                        }
                    }
                }

                onPageStarted { url ->
                    if (url == chapterUrl) {
                        evaluateJs(getInterceptorScript(interfaceName))
                    }
                }

                onPageFinished { url ->
                    if (url != chapterUrl) return@onPageFinished

                    evaluateJs(getInterceptorScript(interfaceName))
                    evaluateJs(getExtractionScript(interfaceName))
                }

                loadUrl(chapterUrl)
            }
        } catch (error: Throwable) {
            streams.values.forEach { stream ->
                runCatching { stream.close() }
            }

            sessionDir.deleteRecursively()
            throw error
        }
    }

    private fun getInterceptorScript(interfaceName: String) = """
        (() => {
            if (window.__pageExtractorInstalled) return;

            const proto = CanvasRenderingContext2D.prototype;
            const original = proto.drawImage;
            const processed = new WeakSet();
            const pending = new Set();

            const send = message =>
                window.$interfaceName.postMessage(message);

            const delay = ms =>
                new Promise(resolve => setTimeout(resolve, ms));

            proto.drawImage = function (source, ...args) {
                const canvas = this.canvas;
                const label = canvas.getAttribute('aria-label');

                if (
                    source instanceof ImageBitmap &&
                    label?.startsWith('Capítulo') &&
                    !processed.has(canvas)
                ) {
                    const match = label.match(/pagina\s+(\d+)/i);

                    if (match) {
                        processed.add(canvas);

                        const page = Number(match[1]);

                        const task = (async () => {
                            const output = new OffscreenCanvas(
                                source.width,
                                source.height
                            );

                            output.getContext('2d').drawImage(source, 0, 0);

                            const blob = await output.convertToBlob({
                                type: 'image/jpeg',
                                quality: 0.95
                            });

                            output.width = 0;
                            output.height = 0;

                            const dataUrl = await new Promise((resolve, reject) => {
                                const reader = new FileReader();
                                reader.onload = () => resolve(reader.result);
                                reader.onerror = reject;
                                reader.readAsDataURL(blob);
                            });

                            const base64 = String(dataUrl).split(',', 2)[1];
                            const chunkSize = 48 * 1024;

                            send('PAGE_START:' + page);
                            await delay(0);

                            for (
                                let offset = 0;
                                offset < base64.length;
                                offset += chunkSize
                            ) {
                                send(
                                    'CHUNK:' + page + ':' +
                                    base64.slice(offset, offset + chunkSize)
                                );

                                await delay(0);
                            }

                            send('PAGE_END:' + page);
                        })().catch(error => {
                            send('ERROR:' + error.message);
                        });

                        pending.add(task);
                        task.finally(() => pending.delete(task));
                    }
                }

                return original.call(this, source, ...args);
            };

            window.__pageExtractorInstalled = true;
            window.__pageExtractorPending = pending;
        })();
    """.trimIndent()

    private fun getExtractionScript(interfaceName: String) = """
        (async () => {
            const delay = ms =>
                new Promise(resolve => setTimeout(resolve, ms));

            const send = message =>
                window.$interfaceName.postMessage(message);

            const getBlockReason = () => {

                if (document.querySelector(
                    '[role="dialog"][aria-labelledby="gate-modal-title"]'
                )) {
                    return 'AD_REQUIRED';
                }

                const isVip = [...document.querySelectorAll('main')]
                    .some(main => {
                        const text = main.innerText || '';

                        return (
                            text.toLowerCase().includes('acceso anticipado vip') &&
                            text.toLowerCase().includes('reservado para miembros vip')
                        );
                    });

                return isVip ? 'VIP_REQUIRED' : null;
            };

            try {
                await delay(1000);

                const initialBlock = getBlockReason();

                if (initialBlock) {
                    send(initialBlock);
                    return;
                }

                let stableRounds = 0;
                let previousHeight = 0;
                let previousCanvasCount = 0;

                for (let step = 0; step < 200; step++) {
                    const canvases = document.querySelectorAll(
                        'canvas[aria-label^="Capítulo"]'
                    );

                    const currentHeight = document.documentElement.scrollHeight;

                    if (
                        currentHeight === previousHeight &&
                        canvases.length === previousCanvasCount
                    ) {
                        stableRounds++;
                    } else {
                        stableRounds = 0;
                    }

                    previousHeight = currentHeight;
                    previousCanvasCount = canvases.length;

                    const atBottom =
                        window.scrollY + window.innerHeight >=
                        document.documentElement.scrollHeight - 10;

                    if (atBottom && stableRounds >= 4) break;

                    window.scrollBy({
                        top: Math.max(300, window.innerHeight * 0.8),
                        behavior: 'instant'
                    });

                    await delay(600);
                }

                const pending = window.__pageExtractorPending;

                while (pending && pending.size > 0) {
                    await Promise.all([...pending]);
                }

                send('DONE');
            } catch (error) {
                send('ERROR:' + error.message);
            }
        })();
    """.trimIndent()

    private fun base64ImageInterceptor(
        chain: Interceptor.Chain,
    ): Response {
        val request = chain.request()
        val path = request.url.encodedPath.removePrefix("/echomanga/")

        if (
            !request.url.toString().startsWith("${LOCAL_URL}echomanga/") ||
            !path.matches(Regex("[a-f0-9]{32}/\\d+\\.jpg"))
        ) {
            return chain.proceed(request)
        }

        val file = File(applicationContext.cacheDir, "echomanga/$path")

        if (!file.isFile) {
            return Response.Builder()
                .request(request)
                .protocol(Protocol.HTTP_1_1)
                .code(404)
                .message("Image not found")
                .body(ByteArray(0).toResponseBody(null))
                .build()
        }

        return Response.Builder()
            .request(request)
            .protocol(Protocol.HTTP_1_1)
            .code(200)
            .message("OK")
            .header("Content-Type", "image/jpeg")
            .body(
                object : ResponseBody() {
                    override fun contentType() = "image/jpeg".toMediaType()

                    override fun contentLength() = file.length()

                    override fun source() = file.source().buffer()
                },
            )
            .build()
    }

    private fun cleanOldTempFiles() {
        val directory = File(applicationContext.cacheDir, "echomanga")
        val expiration = System.currentTimeMillis() - 24 * 60 * 60 * 1000L

        directory.listFiles()?.forEach { file ->
            if (file.lastModified() < expiration) {
                file.deleteRecursively()
            }
        }
    }

    companion object {
        const val PER_PAGE = 60
        const val LOCAL_URL = "http://127.0.0.1/"
    }
}
