import {test} from 'bun:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { replay, type Specification } from './execution.ts'

const specification:Specification = JSON.parse(readFileSync('examples/execution-vectors.json','utf8'))
assert.equal(specification.profile,'release-join/1')
assert(specification.cases.length > 0)
for (const {name,expect,events,currentApproval,...inputs} of specification.cases) {
  test('release join · '+name,()=>{
    const actual = replay(specification.initial, specification.commands, inputs)
    assert.deepEqual(actual, {verdicts:expect,events,currentApproval})
  })
}
