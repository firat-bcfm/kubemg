# The assistant's model

kubemg can ask a language model to [look into an unhealthy workload](investigate.md). It has no model of its own: an administrator connects one under **Settings → AI model**. Until then nothing in the console mentions it and nothing is sent anywhere.

[Assistants that connect from your own machine](../access/assistants.md), such as Claude Code, need none of this. They bring their own model.

## Connecting one

1. Open **Settings → AI model** and pick a **Provider**. That fills in the address and the protocol; parts in braces, like `{region}`, are yours to replace.
2. Enter the model and the key, then **Save model**.
3. Press **Test**. kubemg asks the model to call a tool and to say what the tool answered. A model that cannot call tools cannot read a cluster, so it fails here. A refusal is shown in the provider's own words.

Saving checks the form but contacts nobody. Only the test does.

## Addresses and model names

| Provider | Protocol | Address | Model |
|---|---|---|---|
| Claude API | Anthropic Messages | `https://api.anthropic.com` | The model ID, for example `claude-opus-5-5` |
| Claude on Amazon Bedrock | Anthropic Messages | `https://bedrock-runtime.{region}.amazonaws.com/anthropic` | The inference profile ID, for example `global.anthropic.claude-opus-5-5` |
| Claude on Microsoft Foundry | Anthropic Messages | `https://{resource}.services.ai.azure.com/anthropic` | The name of your deployment |
| Azure OpenAI and other Foundry models | OpenAI Chat Completions | `https://{resource}.openai.azure.com/openai/v1` | The name of your deployment |
| Other Amazon Bedrock models | OpenAI Chat Completions | `https://bedrock-runtime.{region}.amazonaws.com/openai/v1` | The model ID. Its model card must list Chat Completions |
| OpenAI | OpenAI Chat Completions | `https://api.openai.com/v1` | The model ID |
| vLLM, Ollama, LiteLLM, a company gateway | OpenAI Chat Completions | Its address, usually ending in `/v1` | The name it serves the model under |

- **Claude API:** the API credits of a Claude Team plan work here too. Create the key in the Claude Console.
- **Amazon Bedrock:** use an Amazon Bedrock API key, not an access key pair. A `global.` profile may run the request in any region; pick a `us.` or `eu.` profile to keep it in one geography.
- **Azure:** an older Azure OpenAI address, with `/deployments/` in it and an `api-version` at the end, is not accepted. Use the `/openai/v1` one.
- **A model you run yourself:** it has to be started with tool calling on. For vLLM that is `--enable-auto-tool-choice` with a tool call parser.

The address is dialled from the kubemg server, through its `HTTPS_PROXY` if it has one. A redirect is refused, so that the key never follows one.

## The key

The key is stored [encrypted](../install/database.md#credentials-encrypted-at-rest) and never shown again. Leave the field empty to keep it. It belongs to the address it was entered for: change the address to another server and kubemg asks for it again.

Signing in without a key, with an AWS role or a Microsoft Entra identity, is not supported yet.

## An address on your own network

- **A private certificate authority:** paste its certificate under **Private certificate**. Only that authority is then trusted for this address.
- **Plain `http`:** accepted without a question only when the model runs on the kubemg server itself. Anywhere else the console asks you to confirm, because the key, pod logs and manifests would cross the network unencrypted.

## Limits

| Limit | Default | Range |
|---|---|---|
| Questions per person per day | 50 | 1-1000 |
| Tool rounds per question | 12 | 1-40 |
| Output tokens per question | 16000 | 1000-128000 |

A *tool round* is the model asking kubemg for something, such as a log or a list of events, and reading the answer. Output tokens include what a reasoning model thinks before it answers, so a low limit can leave no room for the answer itself.

Your provider's own rate limits and spending caps apply on top.

## Disconnecting

**Disconnect** deletes the connection and its key. Revoke the key at the provider as well if nothing else uses it.
