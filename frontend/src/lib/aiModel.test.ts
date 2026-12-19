import { describe, expect, it } from 'vitest'

import { addressProblem, AI_PRESETS, presetFor, sameServer } from './aiModel'

describe('AI presets', () => {
  it('reads every address it fills in back as the same preset', () => {
    for (const preset of AI_PRESETS) {
      const address = preset.address.replace('{region}', 'eu-west-1').replace('{resource}', 'acme')
      expect(presetFor(preset.protocol, address).id).toBe(preset.id)
    }
  })

  it('reads an unknown address as one that was typed', () => {
    expect(presetFor('openai', 'http://vllm.ai.svc:8000/v1').id).toBe('other')
    expect(presetFor('anthropic', 'https://gateway.example.com').id).toBe('other')
  })

  it('says which part of an address is still to be filled in', () => {
    expect(addressProblem('https://bedrock-runtime.{region}.amazonaws.com/anthropic')).toContain('region')
    expect(addressProblem('api.openai.com/v1')).toBe('Start with https://')
    expect(addressProblem('https://api.openai.com/v1')).toBeUndefined()
    expect(addressProblem('')).toBeUndefined()
  })

  it('keeps a key for the same server only', () => {
    expect(sameServer('https://api.openai.com/v1', 'https://API.openai.com/v2')).toBe(true)
    expect(sameServer('https://api.openai.com/v1', 'http://api.openai.com/v1')).toBe(false)
    expect(sameServer('https://api.openai.com/v1', 'https://evil.example.com/v1')).toBe(false)
  })
})
