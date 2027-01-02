import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parse } from 'yaml'
import { readFile } from 'node:fs/promises'
import type { Artifact, RuleHit, Verdict } from '../src/engine/types.ts'
import { loadAttack, loadHunts, loadKnowledge } from '../src/pipeline/knowledge.ts'
import { missedByProgram, nearest, slug } from '../src/site/views.ts'
import type { Behaviour } from '../src/pipeline/ledger.ts'
import { age, titleFrom } from '../src/editorial/words.ts'
import { commandRow, resultCard, summary, wants } from '../src/site/result.ts'

const hostile = '<img src=x onerror=alert(1)>"\''
const rule: RuleHit = { id: 'a', title: hostile, author: hostile, level: 'high', set: 'core', date: '2025-01-01', path: 'rules/a.yml', techniques: [] }
const verdict = (part: Partial<Verdict>): Verdict => ({ outcome: 'silent', hits: [], depends: [], near: [], underParent: [], ...part }) as Verdict

test('a result card escapes everything it is given', () => {
  const artifact: Artifact = { kind: 'command', platform: 'windows', raw: `cmd /c echo ${hostile}` }
  const near = [{ ...rule, closeness: 2, expected: [{ field: hostile, op: 'contains' as const, values: [hostile], every: false }] }]
  for (const part of [{ outcome: 'fires' as const, hits: [rule, rule] }, { near }, { outcome: 'depends' as const, depends: [{ ...rule, needs: [hostile] }] }]) {
    const html = resultCard(artifact, verdict(part), { commit: 'abc', note: { normal: hostile, odd: hostile, ref: '' } })
    assert.doesNotMatch(html, /<img/)
    assert.match(html, /&lt;img/)
  }
})

test('the summary counts alerting rules only', () => {
  assert.equal(summary(verdict({ outcome: 'fires', hits: [rule, { ...rule, level: 'low' }] })), 'One public Sigma rule would alert on this.')
})

test('Windows and Unix programs of the same name have separate pages', () => {
  assert.notEqual(slug('curl.exe'), slug('curl'))
  assert.equal(slug('certutil.exe'), 'certutil')
})

test('expectations read as a sentence', () => {
  assert.equal(wants({ field: 'CommandLine', op: 'contains', values: ['a', 'b'], every: true }), 'the command line to contain <code>a</code> and <code>b</code>')
  assert.equal(wants({ field: 'Image', op: 'endswith', values: ['a', 'b', 'c', 'd'], every: false }), 'the program path to end with <code>a</code>, <code>b</code>, <code>c</code> or 1 other string')
})

test('hunts name real tactics and valid patterns', async () => {
  const [hunts, attack] = await Promise.all([loadHunts(), loadAttack()])
  const tactics = new Set(attack.tactics.map(([, name]) => name))
  for (const [id, hunt] of Object.entries(hunts)) {
    assert.ok(tactics.has(hunt.tactic), `${id}: ${hunt.tactic}`)
    assert.ok(hunt.steps.length >= 3 && hunt.question.endsWith('?'), id)
    assert.doesNotThrow(() => new RegExp(hunt.match, 'i'), id)
  }
})

test('notes sent to the browser are the notes in the repository', async () => {
  assert.deepEqual((await loadKnowledge()).all.programs, parse(await readFile('knowledge/programs.yml', 'utf8')))
})

test('missed commands are grouped by the program that does the work, oldest first', () => {
  const missed = (raw: string, program: string, firstReported: string, part: Partial<Verdict> = {}) =>
    ({ artifact: { kind: 'command', platform: 'windows', raw, program }, verdict: verdict(part), firstReported }) as Behaviour
  const groups = missedByProgram([
    missed('reg add HKCU\\b', 'reg.exe', '2025-01-01'),
    missed('cmd.exe /c reg add HKCU\\a', 'cmd.exe', '2021-01-01'),
    missed('cmd.exe /c unknown-tool.exe -x', 'cmd.exe', '2022-01-01'),
    missed('reg query HKCU', 'reg.exe', '2020-01-01', { outcome: 'fires' }),
  ], new Map([['reg.exe', 1], ['cmd.exe', 1]]))
  assert.deepEqual(groups.map(([name, items]) => [name, items.map(b => b.firstReported)]), [['reg.exe', ['2021-01-01', '2025-01-01']], ['cmd.exe', ['2022-01-01']]])
})

test('the nearest rule is named only when it is close, and is escaped', () => {
  const near = (closeness: number) => [{ ...rule, closeness, expected: [{ field: 'CommandLine', op: 'contains' as const, values: [hostile], every: false }] }]
  const text = nearest({ verdict: verdict({ near: near(2) }) }, 'abc')
  assert.match(text, /^Nearest rule: .*It needs the command line to contain/)
  assert.doesNotMatch(text, /<img/)
  assert.equal(nearest({ verdict: verdict({ near: near(0.5) }) }, 'abc'), 'No public Sigma rule comes close.')
  assert.match(nearest({ verdict: verdict({ underParent: [rule] }) }, 'abc'), /^Would match only if/)
  const row = commandRow({ id: 'x', raw: 'a', kind: 'command', platform: 'windows', outcome: 'silent', source: 'S', date: '2025-01-01', age: '1 year ago', detail: text }, '')
  assert.doesNotMatch(/data-add="([^"]*)"/.exec(row)![1]!, /Nearest|year/)
})

test('ages read in words', () => {
  assert.deepEqual(['2026-12-27', '2026-12-26', '2026-10-01', '2025-12-27', '2021-10-18'].map(day => age(day, '2026-12-27')), ['today', '1 day ago', '2 months ago', '12 months ago', '5 years ago'])
})

test('a hypothesis of a whole page becomes one short line', () => {
  assert.equal(titleFrom('An adversary is attempting to brute force the admin account.'), 'An adversary is attempting to brute force the admin account')
  assert.equal(titleFrom('A loader starts `winver.exe` as a debug target. It then clones a handle.'), 'A loader starts winver.exe as a debug target')
  assert.equal(titleFrom('The operator did not fight the sensor on the endpoint at all - they looked up where it was missing and worked there instead, on hosts that nobody had enrolled. More.'), 'The operator did not fight the sensor on the endpoint at all ...')
  const long = titleFrom('word '.repeat(400))
  assert.ok(long.length <= 110 && long.endsWith('word ...'), long)
})
