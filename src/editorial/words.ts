const SMALL = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten']

export const count = (n: number): string => SMALL[n] ?? n.toLocaleString('en-US')
export const Count = (n: number): string => count(n).replace(/^./, c => c.toUpperCase())
export const plural = (n: number, one: string, many = `${one}s`): string => (n === 1 ? one : many)
export const verb = (n: number, one: string, many: string): string => (n === 1 ? one : many)

export const longDate = (iso: string): string => new Date(`${iso}T00:00:00Z`)
  .toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' })

export const list = (items: string[]): string =>
  items.length < 3 ? items.join(' and ') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`

/** Time since a date in words, rounded down. */
export function age(from: string, today: string): string {
  const days = Math.max(0, Math.floor((Date.parse(today) - Date.parse(from)) / 86_400_000))
  const [a, b] = [new Date(from), new Date(today)]
  const months = (b.getUTCFullYear() - a.getUTCFullYear()) * 12 + b.getUTCMonth() - a.getUTCMonth() - (b.getUTCDate() < a.getUTCDate() ? 1 : 0)
  const [n, unit] = months < 2 ? [days, 'day'] : months < 24 ? [months, 'month'] : [Math.floor(months / 12), 'year']
  return n ? `${n} ${plural(n, unit)} ago` : 'today'
}

/** Stable choice between equivalent phrasings, so a rebuild never rewrites history. */
export function pick<T>(seed: string, options: readonly T[]): T {
  let hash = 7
  for (const char of seed) hash = (hash * 31 + char.codePointAt(0)!) >>> 0
  return options[hash % options.length]!
}

/** Inline code that survives backticks and table pipes in a command line. */
export function code(value: string, max = 110): string {
  const short = value.length > max ? `${value.slice(0, max - 4).trimEnd()} ...` : value
  const fence = short.includes('`') ? '``' : '`'
  const pad = /^`|`$/.test(short) ? ' ' : ''
  return `${fence}${pad}${short}${pad}${fence}`
}

/**
 * A title from a text that has none: its first sentence. A long one ends where a
 * clause does, or else between two words, and dots show that something is missing.
 */
export function titleFrom(value: string, max = 110): string {
  const plain = value.replace(/[`*]/g, '').replace(/\s+/g, ' ').trim()
  const sentence = /^.{20,}?[.?](?=\s+["'(]?[A-Z]|$)/.exec(plain)?.[0].replace(/\.$/, '') ?? plain
  if (sentence.length <= max) return sentence
  const start = sentence.slice(0, max - 3)
  const clause = [...start.matchAll(/\s+[\u2013\u2014-]\s+|[,;:]\s+/g)].map(mark => mark.index).filter(at => at >= max / 2).at(-1)
  return `${start.slice(0, clause ?? Math.max(start.lastIndexOf(' '), 1)).trimEnd()} ...`
}

export const cell = (value: string): string => value.replace(/\|/g, '\\|').replace(/\s+/g, ' ')

export const linkText = (value: string): string => value.replace(/([[\]])/g, '\\$1').replace(/</g, '&lt;')
