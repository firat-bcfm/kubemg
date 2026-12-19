import type { AIProtocol } from '../api/types'

/**
 * Where a model can be reached, for filling the form in. Nothing here is stored
 * or sent: the server knows an address, a protocol, a model name and a key, and
 * a provider missing from this list is typed in by hand.
 */
export interface AIPreset {
  id: string
  label: string
  protocol: AIProtocol
  /** Parts in braces are the administrator's own and have to be replaced. */
  address: string
  /** What the Model field asks for at this provider. */
  modelLabel: string
  modelExample: string
  /** Recognises a stored address; the typed preset has none. */
  host?: RegExp
}

export const AI_PRESETS: AIPreset[] = [
  {
    id: 'claude',
    label: 'Claude API',
    protocol: 'anthropic',
    address: 'https://api.anthropic.com',
    modelLabel: 'Model',
    modelExample: 'claude-opus-5-5',
    host: /^api\.anthropic\.com$/,
  },
  {
    id: 'claude-bedrock',
    label: 'Claude on Amazon Bedrock',
    protocol: 'anthropic',
    address: 'https://bedrock-runtime.{region}.amazonaws.com/anthropic',
    modelLabel: 'Inference profile ID',
    modelExample: 'global.anthropic.claude-opus-5-5',
    host: /^bedrock-/,
  },
  {
    id: 'claude-foundry',
    label: 'Claude on Microsoft Foundry',
    protocol: 'anthropic',
    address: 'https://{resource}.services.ai.azure.com/anthropic',
    modelLabel: 'Deployment name',
    modelExample: 'claude-opus-5-5',
    host: /\.azure\.com$/,
  },
  {
    id: 'azure-openai',
    label: 'Azure OpenAI and other Foundry models',
    protocol: 'openai',
    address: 'https://{resource}.openai.azure.com/openai/v1',
    modelLabel: 'Deployment name',
    modelExample: '',
    host: /\.azure\.com$/,
  },
  {
    id: 'bedrock',
    label: 'Other Amazon Bedrock models',
    protocol: 'openai',
    address: 'https://bedrock-runtime.{region}.amazonaws.com/openai/v1',
    modelLabel: 'Model ID',
    modelExample: '',
    host: /^bedrock-/,
  },
  {
    id: 'other',
    label: 'OpenAI, vLLM, Ollama, LiteLLM or a gateway',
    protocol: 'openai',
    address: '',
    modelLabel: 'Model',
    modelExample: '',
  },
]

const OTHER = AI_PRESETS[AI_PRESETS.length - 1]

export const AI_PROTOCOLS: { value: AIProtocol; label: string }[] = [
  { value: 'anthropic', label: 'Anthropic Messages' },
  { value: 'openai', label: 'OpenAI Chat Completions' },
]

export function aiPreset(id: string): AIPreset {
  return AI_PRESETS.find((preset) => preset.id === id) ?? OTHER
}

/** The preset a stored connection reads as. */
export function presetFor(protocol: AIProtocol, address: string): AIPreset {
  const host = parse(address)?.hostname ?? ''
  return (
    AI_PRESETS.find((preset) => preset.protocol === protocol && preset.host?.test(host)) ?? OTHER
  )
}

function parse(address: string): URL | null {
  try {
    return new URL(address.trim())
  } catch {
    return null
  }
}

/** What stops an address from being saved, in a line under the field. */
export function addressProblem(address: string): string | undefined {
  const blank = /\{(\w+)\}/.exec(address)
  if (blank) return `Put your own ${blank[1]} in place of {${blank[1]}}.`
  if (address.trim() === '') return undefined
  const url = parse(address)
  if (!url || (url.protocol !== 'https:' && url.protocol !== 'http:')) {
    return 'Start with https://'
  }
  return undefined
}

/**
 * Whether a key stored for one address may serve another. The server decides
 * this too; asking here puts the answer under the field.
 */
export function sameServer(a: string, b: string): boolean {
  const left = parse(a)
  const right = parse(b)
  return left !== null && right !== null && left.origin === right.origin
}
