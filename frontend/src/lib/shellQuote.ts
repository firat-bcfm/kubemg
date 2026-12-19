/**
 * A value as one word of a shell command the reader is invited to copy. A
 * cluster's name or a person's is data, and is not ours to trust in a shell.
 */
export function shellQuote(value: string): string {
  return /^[\w./@%+=:,-]+$/.test(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`
}
