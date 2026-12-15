package eu.kanade.tachiyomi.extension.en.omegascans

import eu.kanade.tachiyomi.multisrc.heancms.HeanCms
import keiyoushi.annotation.Source
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient

@Source
abstract class OmegaScans : HeanCms() {
    override fun OkHttpClient.Builder.configureClient() = this

    override val enableLogin = true

    override val fetchBadge = true
}
