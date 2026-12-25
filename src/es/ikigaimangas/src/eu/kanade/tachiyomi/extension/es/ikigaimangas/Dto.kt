
package eu.kanade.tachiyomi.extension.es.ikigaimangas

import eu.kanade.tachiyomi.source.model.SManga
import keiyoushi.utils.parseAs
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl

@Serializable
class QwikData(
    @SerialName("_objs") val objects: List<JsonElement>,
) {
    inline fun <reified T> parseAsList(): List<T> = objects
        .filterIsInstance<JsonObject>()
        .map { entry ->
            JsonObject(entry.mapValues { resolve(it.value) }).parseAs<T>()
        }

    // References are base-36 indexes into _objs.
    fun resolve(reference: JsonElement): JsonElement {
        val index = try {
            reference.jsonPrimitive.content.toInt(radix = 36)
        } catch (_: Exception) {
            return reference
        }

        return when (val value = objects.getOrNull(index)) {
            null -> JsonNull
            is JsonArray -> JsonArray(value.map(::resolve))
            else -> value
        }
    }
}

@Serializable
class QwikSeriesDto(
    private val name: String,
    @SerialName("other_names") private val otherNames: List<String>? = null,
    private val slug: String,
    private val cover: String? = null,
    val type: String? = null,
    @SerialName("is_mature") val isMature: Boolean = false,
) {
    val titles: List<String>
        get() = listOf(name) + otherNames.orEmpty()

    fun toSManga(coverBaseUrl: HttpUrl) = SManga.create().apply {
        url = slug
        title = name
        thumbnail_url = cover?.let {
            coverBaseUrl.resolve(it)?.toString()
        }
    }
}

class SeriesCatalogue(
    val series: List<QwikSeriesDto>,
    val coverBaseUrl: HttpUrl,
)
