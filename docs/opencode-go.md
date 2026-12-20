# Using OpenCode Go from external harnesses (Scout)

## Summary

OpenCode Go is an OpenCode subscription offering paid access to a curated model catalog. It is **not a single OpenAI vendor endpoint tied to the OpenCode UI** — it is also an API gateway that non-OpenCode harnesses can call directly with an OpenCode Console API key.

The earlier Scout integration called `opencode run ...` for every planner turn. That was the wrong layer for an external harness: every CLI invocation creates a new OpenCode session and runs OpenCode's own agent loop. It produced a new OpenCode session per model request and wasted session history/time.

## Official OpenCode Go guidance (researched 2026-12-20)

Sources:
- https://opencode.ai/docs/console/go/
- https://opencode.ai/docs/console/harnesses/
- https://opencode.ai/docs/console/api/
- https://opencode.ai/docs/console/api/inference/
- https://opencode.ai/docs/console/api/models/

Key requirements for external harnesses:

1. **Use a Console API key** (`oc_sk_...`): a personal API key from Console → Account → API keys, or a service-account key. This is separate from `opencode auth login` local CLI tokens.
2. **Use the Go base URL**, not the pay-as-you-go base URL:
   - Pay-as-you-go: `https://opencode.ai/inference`
   - Go: `https://opencode.ai/inference/go`
3. **Use an API path that the harness speaks.** Every paid/Go text model is served through every supported API family (translated when needed):
   - OpenAI Chat Completions: `https://opencode.ai/inference/go/openai/v1/chat/completions`
   - OpenAI Responses: `/go/openai/v1/responses`
   - Anthropic Messages: `/go/anthropic/v1/messages`
   - Gemini: `/go/google/v1beta/models/<model>:generateContent`
4. **Model IDs are unprefixed** for the API. The Go catalog is at:
   ```bash
   curl https://opencode.ai/inference/go/v1/models
   ```
   Example IDs include `deepseek-v4.1-flash`, `deepseek-v4-pro`, `glm-5.3`, `kimi-k3`, `gpt-5.6-luna` (not `opencode-go/...`; that prefix is OpenCode's internal model reference format).
5. **Send a stable session header** on every request:
   ```text
   x-opencode-session: ses_<stable-conversation-id>
   ```
   Go documentation says this is required for external clients so Console can route consistently and reuse prompt cache.
6. **Identify your client with its own User-Agent**, e.g. `ScoutOSINT/0.2 (+local-research-harness)`, not a generic HTTP library default.
7. **Free-tier models only work inside OpenCode.** Other harnesses get HTTP 403 for free models even with a Console API key. Use paid/Go models for OpenCode Go.
8. **Do not invoke `opencode run` per turn** from another harness. If you must use the CLI, reuse an explicit OpenCode session, but external harnesses should call the inference HTTP API directly.

Example request:

```bash
curl -X POST "https://opencode.ai/inference/go/openai/v1/chat/completions" \
  -H "Authorization: Bearer $OPENCODE_API_KEY" \
  -H "Content-Type: application/json" \
  -H "User-Agent: ScoutOSINT/0.2 (+local-research-harness)" \
  -H "x-opencode-session: ses_case_example" \
  -d '{
    "model": "deepseek-v4.1-flash",
    "messages": [{"role": "user", "content": "Say hi"}]
  }'
```

## What Scout now does

- **Visible provider preset: `OpenCode Go`** in Connect AI:
  - kind: OpenAI-compatible (`openai`)
  - base URL: `https://opencode.ai/inference/go/openai/v1`
  - API key: stored locally write-only, or `OPENCODE_API_KEY` env fallback
  - model list: fetched live from `/api/opencode/go/models` (public Go catalog)
  - model IDs sent to the API are unprefixed Go IDs (`deepseek-v4.1-flash`, etc.).
- **Stable `x-opencode-session` header** is added automatically by the OpenAI-compatible adapter when the base URL is under `opencode.ai/inference/`. Scout derives it from the **case ID**, so all follow-up runs in one chat session reuse one routing/cache session instead of creating OpenCode sessions.
- **User-Agent** is set to `ScoutOSINT/0.2 (+local-research-harness)` on provider requests.
- **Model discovery** special-cases the Go endpoint: `/inference/go/v1/models` instead of appending `/models` to `/openai/v1`.
- **JSON response format workaround:** OpenCode Go's DeepSeek V4.1 Flash gateway returned corrupted tool-call JSON when sent OpenAI's `json_schema` response format. For OpenCode Go endpoints Scout uses `response_format: {"type":"json_object"}` and relies on its local planner action schema validation/repair loop; other OpenAI-compatible providers keep `json_schema` support.
- **Legacy OpenCode CLI bridge** is hidden from the provider menu. It remains in backend code only for existing test/legacy profiles, but it should not be used for new provider setup because each invocation creates an OpenCode CLI session.

## Setup in Scout

1. Create an API key in the OpenCode Console (`API keys` → `Create API key`) for a workspace with an active Go subscription.
2. In Scout → Connect AI → **OpenCode Go**, paste the `oc_sk_...` key, choose a Go model, and save.
3. Optional: set `OPENCODE_API_KEY=oc_sk_...` in the server environment instead of storing the key in Scout.

## If you already have an OpenCode CLI profile

Remove/disable the legacy `kind: "opencode"` profile and recreate it as **OpenCode Go**. Existing OpenCode CLI sessions live in the local OpenCode database (`~/.local/share/opencode/opencode.db`); they are separate from Scout cases and can be managed with OpenCode's own session commands.
