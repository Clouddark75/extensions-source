
import io.github.keiyoushi.gradle.api.ContentWarning

plugins {
    alias(kei.plugins.extension)
}

keiyoushi {
    name = "ManhwaReel"
    versionCode = 2
    contentWarning = ContentWarning.SAFE

    source {
        lang = "es"
        baseUrl = "https://manhwareel.com"
    }

    deeplink {
        path("/manhwa/..*")
    }
}
