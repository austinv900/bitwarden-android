import java.io.FileInputStream
import java.util.Properties

pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

/**
 * Loads local user-specific build properties that are not checked into source control.
 */
val userProperties = Properties().apply {
    val buildPropertiesFile = File(rootDir, "user.properties")
    if (buildPropertiesFile.exists()) {
        FileInputStream(buildPropertiesFile).use { load(it) }
    }
}

@Suppress("UnstableApiUsage")
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven {
            name = "GitHubPackages (Bitwarden)"
            url = uri("https://maven.pkg.github.com/bitwarden/sdk")
            credentials {
                // GitHub Packages rejects an empty username. Actions sets GITHUB_ACTOR, and
                // fork CI also exports GPR_USER. Local builds keep using user.properties.
                username = listOf(
                    userProperties["gitHubUser"] as String?,
                    System.getenv("GPR_USER"),
                    System.getenv("GITHUB_ACTOR"),
                ).firstOrNull { !it.isNullOrBlank() }.orEmpty()
                password = listOf(
                    userProperties["gitHubToken"] as String?,
                    System.getenv("GITHUB_TOKEN"),
                    System.getenv("GPR_TOKEN"),
                ).firstOrNull { !it.isNullOrBlank() }
            }
        }
        if ((userProperties["localSdk"] as String?).toBoolean()) {
            mavenLocal()
        }
    }
}

rootProject.name = "Bitwarden"
include(
    ":annotation",
    ":app",
    ":authenticator",
    ":authenticatorbridge",
    ":core",
    ":cxf",
    ":data",
    ":detekt-rules",
    ":network",
    ":testharness",
    ":ui",
)
