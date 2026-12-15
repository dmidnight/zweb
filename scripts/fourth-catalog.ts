import assert from 'node:assert/strict'
import { tmpdir,platform } from 'node:os'
import { mkdtemp,rm,readFile,writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { chromium,type Browser } from 'playwright'
import { Ajv2020 as Ajv } from 'ajv/dist/2020.js'
import definition from '../examples/fourth-catalog.json' with {type:'json'}
import schema from '../contracts/process.schema.json' with {type:'json'}

import {hash as digest,type Fields} from './decisive-client.ts'
import {launchLocal,type LocalService} from './local.ts'
import {browserProof} from './test-device.ts'
import {verifyPasskeys} from '../apps/verifier/passkey.ts'
import {replay} from '../packages/kernel/live.ts'

const validate=new Ajv({strict:true}).compile(schema)
assert(validate(definition),JSON.stringify(validate.errors))
const root=await mkdtemp(join(platform()==='darwin'?'/private/tmp':tmpdir(),'catalog-trial-'))
const dataDir=join(root,'data')
let browser:Browser|undefined,server:LocalService|undefined
type Participant=Awaited<ReturnType<typeof wallet>>
const actors:Record<string,string[]>={}
async function wallet(name:string){
  assert(browser&&server)
  const page=await browser.newPage()
  const dev=await page.context().newCDPSession(page)
  await dev.send('WebAuthn.enable')
  await dev.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  await page.goto(server.url+'/workspace/')
  await page.getByLabel('Display name').fill(name)
  await page.getByRole('button',{name:'Create workspace account'}).click()
  await page.getByText('No organizations yet').waitFor({timeout:8000})
  async function post(path:string,body:Fields){
    const {status,result}=await page.evaluate(async ({path,body})=>{
      const response=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})
      return {status:response.status,result:await response.json()}
    },{path,body})
    if(status!==200)throw Error(path+' '+status+' '+result.error)
    return result
  }
  const {user}=await post('/api/session',{})
  actors[user.id]=user.devices.map((d:{bindingFingerprint:string})=>d.bindingFingerprint)
  return async (action:string,input:Fields)=>{
    const path='/api/org/'+action
    if(action==='read')return post(path,input)
    const bound=action==='join'?{tokenHash:digest(input.token)}:input
    const ticket=await post('/api/auth/approve/options',{digest:digest(['web5.command.v1',path,bound])})
    const response=await page.evaluate(async opts=>(await navigator.credentials.get({
      publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)}) as PublicKeyCredential).toJSON(),ticket.options)
    const proof=await browserProof(page,'approve',ticket.requestId,ticket.options.challenge,response)
    const {approvalId}=await post('/api/auth/approve/verify',{requestId:ticket.requestId,response,...proof})
    return post(path,{...input,approvalId})
  }
}
try{
  server=await launchLocal({port:0,dataDir,reuse:false,build:false,env:{PATH:process.env.PATH}})
  const witness=JSON.parse(await readFile(dataDir+'-witness-ipc/s.client','utf8')).pin
  browser=await chromium.launch()
  const author=await wallet('Catalog author')
  const reader=await wallet('Collection reviewer')
  const editor=await wallet('Editorial publisher')
  let {book}=await author('create',{name:'Catalog trial'})
  const {realm}=book
  const fingerprint=digest(book.publicKey)
  for(const [participant,role] of [[reader,'reviewer'],[editor,'publisher']] as const){
    const {token}=await author('invite',{realm,head:book.head,roles:[role]})
    book=(await participant('join',{token})).book
  }
  const send=async (actor:Participant,cmd:Fields)=>{
    book=(await actor('command',{realm,head:book.head,id:randomUUID(),cmd})).book
  }
  const stage=async (actor:Participant,type:string,fields:Fields={})=>{
    const {revision,packet}=book.state.designer.drafts[0]
    await send(actor,{type:'design.'+type,draftId,revision,packet,...fields})
  }
  const draftId='catalog-article',processId=definition.object,caseId='folio-312'
  await send(author,{type:'design.draft',draftId,definition,process:processId})
  await stage(author,'simulate')
  await stage(reader,'review',{decision:'accept',note:'Checked independence and corrected caption support.'})
  await stage(editor,'approve')
  await stage(editor,'activate')
  await send(author,{type:'case.open',process:processId,title:'Harbor study, accession 312',caseId})
  const item=()=>book.state.cases.items.find((c:Fields)=>c.id===caseId)
  const act=(actor:Participant,action:string,evidence:string)=>send(actor,{type:'case.act',action,caseId,evidence,revision:item().revision})
  await act(author,'caption','Folio 312. Harbour at down.')
  await assert.rejects(act(author,'proofread','Author sign-off'),/independent|separate|controller/i)
  assert.equal((await author('read',{realm})).book.head,book.head)
  await act(reader,'proofread','First caption reviewed')
  await act(reader,'catalog-match','Register 312 matches the accession label')
  await act(editor,'release','Entry approved for internal circulation')
  assert.equal(item().status,'completed')
  const before=item().facts
  await act(author,'caption','Folio 312. Harbour at dawn.')
  assert.equal(item().status,'open')
  assert.deepEqual(item().facts['catalog-match'],before['catalog-match'])
  assert.notEqual(item().facts.caption.id,before.caption.id)
  assert(!item().facts.proofread&&!item().facts.release)
  await assert.rejects(act(editor,'release','Premature release'),/requires|missing|proofread|prerequisite/i)
  await act(reader,'proofread','Corrected spelling reviewed')
  await act(editor,'release','Second editorial release')
  assert.equal(item().status,'completed')
  const exported=(await reader('read',{realm})).book
  const pins={fingerprint,witness,actors,head:book.head}
  const report=await verifyPasskeys(exported,server.url,pins)
  assert(report.approvals)
  assert.equal(report.approvals.length,book.events.length)
  assert.equal(replay(exported,fingerprint,book.head).valid,true)
  const altered=structuredClone(exported)
  altered.events.at(-1).body.command.evidence='Superseded'
  await assert.rejects(verifyPasskeys(altered,server.url,pins))
  if(process.argv.includes('--retain')){
    const output=await mkdtemp(join(tmpdir(),'catalog-evidence-'))
    for(const [name,value] of Object.entries({export:exported,pins,report}))
      await writeFile(join(output,name+'.json'),JSON.stringify(value,null,2),{mode:0o600})
    console.log('Verify with: bun apps/verifier/passkey.ts '+output+'/export.json '+server.url+' '+output+'/pins.json')
  }
  console.log(JSON.stringify({definition:digest(definition),participants:Object.keys(actors).length,
    verifiedApprovals:report.approvals.length,head:book.head,inventoryMatchPreserved:true,alteredExportRejected:true},null,2))
}finally{
  await browser?.close()
  await server?.close()
  await rm(root,{recursive:true,force:true})
}
