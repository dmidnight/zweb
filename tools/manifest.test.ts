import {readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {test} from 'bun:test'
import assert from 'node:assert/strict'
import Ajv from 'ajv/dist/2020.js'

const valid = new Ajv({strict:true}).compile(
  JSON.parse(readFileSync('contracts/verification-manifest.schema.json','utf8')))
const levels = ['standard','enhanced','high','formal']
const methods = [['vectors'],['simulation','solver'],['model-check'],['theorem','refinement']]
// Synthetic ASCII fixture with sorted keys, no numbers or untrusted wire input.
// This checks bindings only. It never treats an artifact as a verified theorem.
function sorted(x:unknown):unknown {
  if (Array.isArray(x)) return x.map(sorted)
  if (x && typeof x==='object')
    return Object.fromEntries(Object.entries(x).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,v])=>[k,sorted(v)]))
  return x
}
const digest = (profile:string,value:unknown) => 'sha256:'+createHash('sha256')
  .update(profile).update('\0').update(JSON.stringify(sorted(value))).digest('hex')
const label = (x:string) => digest('fixture/1',x)
const subject = Object.fromEntries(
  ['source','ir','dependencies','compiler','target','semantics','policy','assumptions']
    .map(key=>[key,label(key)]))
const subjectId = (value:unknown)=>digest('verification-subject/1',value)
const requirements = (level:string)=>methods.slice(0,levels.indexOf(level)+1).flat().map(method=>({
  id:method+'-check',method,statement:label('permit-'+method)
}))

function fixture(level:string) {
  const files=new Map<string,ReturnType<typeof requirements>[number] & {subject:string,artifact:string}>()
  const obligations=requirements(level).map(rule=>{
    const item={...rule,subject:subjectId(subject),artifact:'synthetic-'+rule.id}
    const evidence=digest('evidence/1',item)
    files.set(evidence,item)
    return {...rule,evidence}
  })
  const manifest={profile:'verification-manifest/1',level,subject:{...subject},obligations}
  return {files,manifest,approvedDigest:digest(manifest.profile,manifest)}
}

function inspect({files,manifest:m,approvedDigest}:ReturnType<typeof fixture>,floor:string) {
  if (!valid(m)) return 'malformed'
  if (!levels.includes(floor) || levels.indexOf(m.level)<levels.indexOf(floor))
    return 'downgrade'
  if (subjectId(m.subject)!==subjectId(subject)) return 'wrong subject'
  const required = requirements(m.level)
  const ids = new Set(m.obligations.map(o=>o.id))
  if (ids.size!==m.obligations.length || ids.size!==required.length) return 'wrong set'
  for (const r of required) {
    const o=m.obligations.find(x=>x.id===r.id)
    if (!o || r.method!==o.method || r.statement!==o.statement) return 'wrong claim'
    const item=files.get(o.evidence)
    if (!item) return 'incomplete'
    if (digest('evidence/1',item)!==o.evidence || item.subject!==subjectId(m.subject)
      || item.id!==o.id || item.method!==o.method || item.statement!==o.statement)
      return 'mismatched evidence'
  }
  return digest(m.profile,m)===approvedDigest ? 'bound' : 'changed after approval'
}

test('manifest · stronger floors require cumulative methods',()=>{
  for(const level of levels) assert.equal(inspect(fixture(level),level),'bound')
  assert.equal(inspect(fixture('high'),'formal'),'downgrade')
  assert.equal(inspect(fixture('formal'),'unknown'),'downgrade')
})
test('manifest · omitted refinement, duplicate ID and weaker claim cannot qualify',()=>{
  const example=fixture('formal')
  const rules=example.manifest.obligations
  const last=rules.pop()
  assert(last)
  assert.equal(inspect(example,'formal'),'wrong set')
  rules.push({...last,id:rules[0].id})
  assert.equal(inspect(example,'formal'),'wrong set')
  rules[rules.length-1]={...last,statement:label('easier-theorem')}
  assert.equal(inspect(example,'formal'),'wrong claim')
})
test('manifest · substituted executable, assumptions or predecessor policy fails',()=>{
  for (const key of Object.keys(subject)) {
    const example=fixture('formal')
    example.manifest.subject[key]=label('different')
    assert.equal(inspect(example,'formal'),'wrong subject')
  }
})
test('manifest · swapped proof, missing file and changed packet stay distinct',()=>{
  const example=fixture('formal')
  const rules=example.manifest.obligations
  rules.reverse()
  assert.equal(inspect(example,'formal'),'changed after approval')
  rules[0].evidence=rules[1].evidence
  assert.equal(inspect(example,'formal'),'mismatched evidence')
  example.files.clear()
  assert.equal(inspect(example,'formal'),'incomplete')
})
