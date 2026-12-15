plugins {
    alias(kei.plugins.extension)
}

keiyoushi {
    name = "ManhwaReel"
    versionCode = 2

    source {
        lang = "es"
        baseUrl = "https://manhwareel.com"
    }

    deeplink {
        path("/manhwa/..*")
    }
}
