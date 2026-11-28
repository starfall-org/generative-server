#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
a="${1:-$HOME/generative}/app/src/main/kotlin/org/starfall/generative/shared/model"
cache="$HOME/.gradle/caches/modules-2/files-2.1/org.jetbrains.kotlinx"
json=$(find "$cache/kotlinx-serialization-json-jvm/1.11.0" -name '*.jar' -print -quit)
core=$(find "$cache/kotlinx-serialization-core-jvm/1.11.0" -name '*.jar' -print -quit)
plugin="$(dirname "$(readlink -f "$(command -v kotlinc)")")/../lib/kotlinx-serialization-compiler-plugin.jar"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
kotlinc -cp "$json:$core" -Xplugin="$plugin" \
 "$a"/provider/{ModelProvider,ProviderConfiguration,ProviderApiKey,ProviderOAuthAccount,AnthropicPromptCache}.kt \
 "$a"/auth/{Authorization,AuthMethod,CredentialLoadState}.kt "$a"/api/ModelApiType.kt \
 "$a"/language/{ModelConfiguration,ModelConfigurationConstants,ModelType,SendThinkingContent,DiscoveredModel}.kt \
 "$a"/media/MediaRequestChain.kt ProviderFixture.kt -d "$tmp/fixture.jar"
kotlin -cp "$tmp/fixture.jar:$json:$core" ProviderFixtureKt > "$tmp/provider.json"
cp "$tmp/provider.json" provider.json
