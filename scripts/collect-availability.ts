// Private, offline join of verified edge coverage and journal publication records.
import {Database} from 'bun:sqlite'
import {createReadStream, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {createInterface} from 'node:readline'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {evaluateAvailability} from './availability.ts'

const minute=60_000
const digest=/^sha256:[0-9a-f]{64}$/
function check(value:unknown): asserts value {
  if(!value) throw Error('Invalid or inconsistent private collection data')
}
function record(value:unknown,fields:string){
  check(value && typeof value==='object' && !Array.isArray(value))
  const expected=fields.split(' ')
  check(Object.keys(value).length===expected.length && expected.every(k=>Object.hasOwn(value,k)))
  return value as Record<string,unknown>
}
function count(v:unknown){
  check(typeof v==='number' && Number.isSafeInteger(v) && v>=0)
  return v
}
function meets(ms:unknown,deadline:number){
  return ms!==null && count(ms)<=deadline
}
export async function collect(input:unknown,commits:AsyncIterable<string>,now=Date.now()){
  const {deployment,image,coverage,recoveries}=record(input,'deployment image coverage recoveries')
  check(typeof deployment==='string' && digest.test(deployment) && typeof image==='string' && digest.test(image))
  check(Array.isArray(coverage) && coverage.length<=43200)
  const end=Math.floor(now/minute)*minute-5*minute
  const start=end-43200*minute
  const rows=new Map<number,{at:string,commands:number,under750ms:number,definitive5s:number,committed:number,projected5s:number,witnessed5m:number,both:number}>()
  const expected=new Map<number,number>()
  for(const raw of coverage){
    const c=record(raw,'at commands definitive5s under750ms expectedCommits')
    const at=count(c.at)
    check(at%minute===0 && at>=start && at<end && !rows.has(at))
    const commands=count(c.commands), definitive5s=count(c.definitive5s), under750ms=count(c.under750ms)
    check(under750ms<=definitive5s && definitive5s<=commands)
    expected.set(at,count(c.expectedCommits))
    rows.set(at,{at:new Date(at).toISOString(),commands,definitive5s,under750ms,committed:0,projected5s:0,witnessed5m:0,both:0})
  }
  // Bound memory with a private, disposable on-disk replay index.
  const dir=mkdtempSync(join(tmpdir(),'zweb-join-'))
  try{
    const db=new Database(join(dir,'seen.sqlite'))
    try{
      db.exec('CREATE TABLE seen(id BLOB PRIMARY KEY) WITHOUT ROWID; BEGIN')
      const seen=db.prepare('INSERT INTO seen VALUES (?)')
      for await(const line of commits){
        check(line.length>0 && line.length<=1024)
        const event=record(JSON.parse(line),'kind deployment image at id projectedMs witnessedMs')
        check(event.kind==='commit' && event.deployment===deployment && event.image===image)
        check(typeof event.id==='string' && digest.test(event.id))
        const at=count(event.at)
        check(at<=now)
        if(at<start || at>=end)continue
        seen.run(Buffer.from(event.id.slice(7),'hex'))
        const bucket=rows.get(Math.floor(at/minute)*minute)
        if(!bucket)continue
        const projected=meets(event.projectedMs,5000), witnessed=meets(event.witnessedMs,300000)
        bucket.committed++
        if(projected)bucket.projected5s++
        if(witnessed)bucket.witnessed5m++
        if(projected && witnessed)bucket.both++
      }
    }finally{db.close()}
  }finally{rmSync(dir,{recursive:true,force:true})}
  const minutes=[...rows].filter(([at,b])=>b.committed===expected.get(at))
    .sort(([a],[b])=>a-b).map(([,bucket])=>bucket)
  const data={profile:'zweb.availability/1',deployment,image,end:new Date(end).toISOString(),minutes,recoveries}
  return {data,report:evaluateAvailability(data,now)}
}

if(import.meta.main){
  try{
    check(Bun.argv.length===5)
    const [, , inventory, receipts, output]=Bun.argv
    const lines=createInterface({input:createReadStream(receipts),crlfDelay:Infinity})
    const {data,report}=await collect(JSON.parse(readFileSync(inventory,'utf8')),lines)
    writeFileSync(output,JSON.stringify(data)+'\n',{flag:'wx',mode:0o600})
    console.log(JSON.stringify(report))
    if(report.freeze)process.exitCode=report.status==='partial'||report.status==='unknown'?2:1
  }catch{
    console.error('Collection failed. Check inputs and choose a new private output path.')
    process.exitCode=3
  }
}
