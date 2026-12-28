
package eu.kanade.tachiyomi.extension.es.olympusscanlation

import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.source.model.SManga
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import okhttp3.HttpUrl.Companion.toHttpUrl
import java.text.ParseException
import java.text.SimpleDateFormat

@Serializable
class RankingDto(
    val data: List<MangaDto>,
    @SerialName("current_page") private val currentPage: Int,
    @SerialName("last_page") private val lastPage: Int,
) {
    fun hasNextPage() = currentPage < lastPage
}

@Serializable
class PayloadSeriesDto(val data: PayloadSeriesDataDto)

@Serializable
class PayloadSeriesDataDto(
    val series: SeriesDto,
)

@Serializable
class SeriesDto(
    val data: List<MangaDto>,
    @SerialName("current_page") private val currentPage: Int,
    @SerialName("last_page") private val lastPage: Int,
) {
    fun hasNextPage() = currentPage < lastPage
}

@Serializable
class PayloadMangaDto(val data: List<MangaDto>)

@Serializable
class MangaDto(
    val id: Int,
    val name: String,
    val slug: String,
    private val cover: String? = null,
    val type: String? = null,
    private val summary: String? = null,
    private val status: MangaStatusDto? = null,
    private val genres: List<FilterDto>? = null,
) {
    fun toSManga(baseUrl: String) = SManga.create().apply {
        url = id.toString()
        title = this@MangaDto.name
        thumbnail_url = cover?.let { baseUrl.toHttpUrl().resolve(it)?.toString() }
    }

    fun toSMangaDetails(baseUrl: String) = toSManga(baseUrl).apply {
        description = summary
        genre = genres?.map { it.name.trim() }?.joinToString(", ")
        status = parseStatus()
    }

    private fun parseStatus(): Int {
        val mangaStatus = status ?: return SManga.UNKNOWN
        return when (mangaStatus.id) {
            1 -> SManga.ONGOING
            3 -> SManga.ON_HIATUS
            4 -> SManga.COMPLETED
            5 -> SManga.CANCELLED
            else -> SManga.UNKNOWN
        }
    }
}

@Serializable
class NewChaptersDto(
    val data: List<LatestMangaDto>,
    @SerialName("current_page") private val currentPage: Int,
    @SerialName("last_page") private val lastPage: Int,
) {
    fun hasNextPage() = currentPage < lastPage
}

@Serializable
class LatestMangaDto(
    val id: Int,
    private val name: String,
    val slug: String,
    private val cover: String? = null,
    val type: String? = null,
) {
    fun toSManga(baseUrl: String) = SManga.create().apply {
        url = id.toString()
        title = this@LatestMangaDto.name
        thumbnail_url = cover?.let { baseUrl.toHttpUrl().resolve(it)?.toString() }
    }
}

@Serializable
class MangaDetailDto(
    val data: MangaDto,
)

@Serializable
class PayloadChapterDto(
    val data: List<ChapterDto>,
    val meta: MetaDto,
)

@Serializable
class ChapterDto(
    private val id: Int,
    private val name: String,
    @SerialName("published_at") private val date: String?,
) {
    fun toSChapter(mangaId: String, dateFormat: SimpleDateFormat) = SChapter.create().apply {
        name = "Capitulo ${this@ChapterDto.name}"
        url = "$mangaId/$id"
        date_upload = try {
            date?.let { dateFormat.parse(it)?.time } ?: 0L
        } catch (_: ParseException) {
            0L
        }
    }
}

@Serializable
class MetaDto(val total: Int)

@Serializable
class MangaStatusDto(
    val id: Int,
)

@Serializable
class GenresStatusesDto(
    val genres: List<FilterDto>,
    val statuses: List<FilterDto>,
)

@Serializable
class FilterDto(
    val id: Int,
    val name: String,
)

@Serializable
class BookmarksWrapperDto(
    private val data: List<BookmarkDto> = emptyList(),
    val meta: BookmarksMetaDto,
) {
    fun getBookmarks() = data.filter { it.type == "comic" && it.id != null && it.slug != null }
}

@Serializable
class BookmarkDto(
    val id: Int?,
    val slug: String?,
    val type: String?,
)

@Serializable
class BookmarksMetaDto(
    @SerialName("current_page") private val currentPage: Int,
    @SerialName("last_page") private val lastPage: Int,
) {
    fun hasNextPage() = currentPage < lastPage
}
