# Android model provider compatibility (negotiation v2)

The Android ModelProvider, ProviderConfiguration, ModelConfiguration,
ProviderApiKey and Authorization serializers are the wire schema. Omitted
default values are valid (including key label, authorization, maxTokens=4000,
and supportStream=true). Import retains model IDs, per-model configuration and
explicit key selection. A null or absent modelIds differs from an empty list.
Server catalog IDs are used independently of Android provider grouping.

## Runtime

Both stored and ephemeral providers resolve through execution.ResolveMobileProvider.
For example (all credentials below are illustrative):

```json
{"source":"mobile_ephemeral","provider":{"id":"local","type":"openai","baseUrl":"https://example.invalid/v1","modelId":"model","auth":{"method":"bearer_token","value":"example"},"config":{"headers":{"X-Project":"demo"},"customEndpoints":{"chat":"https://example.invalid/custom/chat"},"maxTokens":8192},"modelConfig":{"temperature":0.3,"top_p":0.9,"reasoning_effort":"high","thinking_passback":"on","model_json":{"description":"Discovery metadata"}}}}
```

Stored selection: `{"source":"stored","provider_id":"local","model_id":"model","key_id":"key-id"}`.
Supply key_id when multipleApiKeys is enabled. In ephemeral mode pass the selected
credential only, or the key list and explicit provider.keyId. Selected modelConfig
overrides the corresponding entries in config.modelConfigs. Model supportStream
overrides provider supportStream. model_json is discovery metadata, not arbitrary
request-body injection. Non-text model metadata does not enable media generation.

Adapters: openai (Chat Completions), openai_responses (or responsesApi=true for
openai), anthropic, google. Generation endpoint keys are chat, responses,
messages, generate respectively; Gemini supports {model} and {method}.
Catalog/discovery and other endpoint keys are retained, but are not executed by
the text generation runtime. API adapters apply their respective sampling and
reasoning fields. OpenAI top_k is rejected. Anthropic thinking and cache settings
follow the Android model-family rules, including sampling suppression during
thinking where Android suppresses it. Chat Completions supports reasoning
passback; other adapters do not yet implement portable thinking history.
The same adapters accept UTF-8 text attachments and PNG/JPEG images
for models configured with `supportsVision: true`. Native model tools, media
generation and OAuth account import remain outside the generation runtime.

## Credentials and network

Imported credentials and private connection settings (headers, proxy maps,
custom endpoints, URL query values, and arbitrary model_json) use the existing
encrypted secret store. Catalog YAML stores secret references; provider.catalog
is an allowlisted inventory, not a credential export. Ephemeral credentials are
used in memory. Do not place secrets in user-visible model names or identifiers.
An imported Android group is not recreated as a server-side group.

HTTP proxy and SOCKS5 proxy maps accept url (with explicit port), or host and
port, plus optional username/password. Only one proxy can be selected at a time.
Schemes: http/https or socks5/socks5h respectively. Proxy use is disabled unless
the operator starts the server with --allow-provider-proxy. This opt-in trusts
the paired client and configured proxy: a proxy controls destination resolution.
Do not enable it for untrusted paired clients. Direct transport keeps its pinned
DNS/SSRF policy and redirect restrictions. Localhost access also needs the
existing local API opt-in; arbitrary private-network HTTP is not enabled.

## Discovery and errors

capabilities.get -> chat_features.negotiation.version = 2.
The adapters map exposes parameters, custom_headers, custom_endpoints,
model_json=metadata, non_streaming and (Chat only) thinking_passback.
proxy.http and proxy.socks5 reflect operator policy. Global legacy reasoning
history remains false. max_tokens uses the Kotlin Int range; upstream provider
limits remain unknown. Configuration errors include error.code and error.field,
without echoing input values. Catalog models can also return error_code/error_field
when runtime validation rejects the model. Malformed import structures can report
the parent provider field rather than the exact nested member.

Android should negotiate v2, use the effective adapter (responsesApi),
send actual model overrides and applicable provider settings including
anthropicPromptCache and supportsThinking, and keep unsupported execution
options visible with precise errors. Do not send all API keys unless needed.
Legacy clients can continue sending their existing simple payloads.

## Tests

Fixture generator: `bash internal/compat/testdata/kotlin/generate.sh` (requires
the Android checkout, Kotlin compiler and Kotlin serialization dependencies).
The generated provider.json is used by the import/catalog/credential-resolution/
generation integration tests. Run `go test ./...` from the server repository.
