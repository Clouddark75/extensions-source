package eu.kanade.tachiyomi.extension.es.olympusscanlation

import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.source.model.SManga
import kotlinx.serialization.Serializable
import java.text.ParseException
import java.text.SimpleDateFormat

@Serializable
data class MangaDto(
    val id: String,
    val title: String,
    val slug: String,
    val cover: String? = null,
    val status: String? = null,
    val description: String? = null,
    val genres: List<String>? = null,
) {
    fun toSManga() = SManga.create().apply {
        title = this@MangaDto.title
        url = slug
        thumbnail_url = cover
        genre = genres?.joinToString(", ")
        status = when (this@MangaDto.status?.lowercase()) {
            "ongoing" -> SManga.ONGOING
            "on_hiatus" -> SManga.ON_HIATUS
            "completed" -> SManga.COMPLETED
            "cancelled" -> SManga.CANCELLED
            else -> SManga.UNKNOWN
        }
        description = this@MangaDto.description
    }
}

@Serializable
data class ChapterDto(
    val id: String,
    val title: String? = null,
    val slug: String? = null,
    val chapter_number: String? = null,
    val date: String? = null,
) {
    fun toSChapter(mangaId: String, dateFormat: SimpleDateFormat) = SChapter.create().apply {
        name = title ?: chapter_number ?: ""
        url = id
        date_upload = try {
            date?.let { dateFormat.parse(it)?.time } ?: 0L
        } catch (_: ParseException) {
            0L
        }
    }
}

@Serializable
data class MangaListDto(
    val data: List<MangaDto> = emptyList(),
)

@Serializable
data class ChapterListDto(
    val data: List<ChapterDto> = emptyList(),
)

@Serializable
data class GenresStatusesDto(
    val genres: List<String> = emptyList(),
    val statuses: List<String> = emptyList(),
)

@Serializable
data class BookmarksDto(
    val data: List<BookmarkDto> = emptyList(),
) {
    fun getBookmarks() = data.filter { it.manga != null }
}

@Serializable
data class BookmarkDto(
    val manga: MangaDto? = null,
)
