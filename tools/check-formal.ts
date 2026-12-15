import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import assert from 'node:assert/strict'

const file=fileURLToPath(new URL('../formal/continuity.smt2',import.meta.url))
const result=spawnSync('z3',['-smt2',file],{encoding:'utf8', timeout:15000})
if (result.error) throw result.error
assert.equal(result.status,0,result.stderr+result.stdout)
const cases=['restored grant','overlapping authority','overspend','boycott as vacancy']
const answers=result.stdout.trim().split(/\s+/)
assert.equal(answers.length,cases.length*2)
for(const [i,label] of cases.entries()) {
  assert.deepEqual(answers.slice(2*i,2*i+2),['sat','unsat'],label)
  console.log(label+' · weak rule admits counterexample, strengthened rule excludes it')
}
