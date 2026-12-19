import { beginKeyCheck, errorMessage } from '../api/client'
import type { FactorProof } from '../api/types'
import { keyErrorText, signWithKey } from './webauthn'

/** Asks one of the account's keys to sign, on the session, for a change that needs a current factor. */
export async function proveWithKey(): Promise<FactorProof> {
  return { webauthn: await signWithKey(await beginKeyCheck()) }
}

export function proofFailure(err: unknown, fallback: string): string {
  return keyErrorText(err) ?? errorMessage(err, fallback)
}
