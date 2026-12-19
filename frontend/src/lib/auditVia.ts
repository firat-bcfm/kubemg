/** What made a call, when it was not the person's own client. The values are
    the server's (bastion.ViaValues). A record without one is a person's. */
export const AUDIT_VIA: readonly { value: string; label: string }[] = [
  { value: 'mcp', label: 'MCP assistant' },
  { value: 'console-assistant', label: 'Console assistant' },
]

/** The words for one value. One this build does not know is shown as written:
    a record an assistant made must never read as a person's. */
export function viaLabel(via: string | undefined): string | undefined {
  if (!via) return undefined
  return AUDIT_VIA.find((entry) => entry.value === via)?.label ?? via
}
