// Compiled with the Android shared model sources, not copies of their serializers.
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.starfall.generative.shared.model.api.ModelApiType
import org.starfall.generative.shared.model.auth.Authorization
import org.starfall.generative.shared.model.language.ModelConfiguration
import org.starfall.generative.shared.model.provider.*

fun main() {
    val provider = ModelProvider(
        id = "kotlin-provider",
        name = "Kotlin Gateway",
        type = ModelApiType.OPENAI,
        auth = Authorization(),
        baseUrl = "https://example.invalid/v1/chat/completions",
        config = ProviderConfiguration(
            headers = mapOf("X-Private" to "private-header-fixture"),
            customEndpoints = mapOf("chat" to "https://example.invalid/custom?tenant=private-query-fixture"),
            modelIds = listOf("model-one", "model-two"),
            modelConfigs = linkedMapOf(
                "model-one" to ModelConfiguration(
                    displayName = "Model One", temperature = 0.7, topP = 0.9,
                    reasoningEffort = "high",
                    modelJson = buildJsonObject {
                        put("id", "model-one")
                        put("context_length", 128000)
                        put("metadata", buildJsonObject { put("description", "Discovered model") })
                    }
                ),
                "model-two" to ModelConfiguration(supportStream = false)
            ),
            multipleApiKeys = true,
            apiKeys = listOf(ProviderApiKey("first", value = "private-first-fixture"),
                             ProviderApiKey("second", "Backup", "private-second-fixture"))
        )
    )
    val json = Json { ignoreUnknownKeys = true; explicitNulls = false; prettyPrint = true }
    println(json.encodeToString(provider))
}
