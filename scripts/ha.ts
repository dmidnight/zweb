// Each drill is a clean Rust test process. Never inherit an active wallet's service endpoints.
import {mkdtemp, rm} from 'node:fs/promises'
export async function drill(test:'replication'|'recovery'):Promise<void>{
  const root=await mkdtemp('/tmp/web5-drill-')
  try{
    const env={...process.env}
    for(const name of Object.keys(env)){
      if(/^(WEB5_|X402_|PG|DATABASE_|DATA_DIR|OLLAMA_)/.test(name))delete env[name]
    }
    for(const kind of ['CUSTODY','WITNESS']){
      env['WEB5_'+kind+'_DIR']=root+'/'+kind
      env['WEB5_'+kind+'_SOCKET']=root+'/'+kind+'-ipc/s'
    }
    const cmd=['cargo','+1.96.0','test','--release','--locked','--manifest-path','backend/Cargo.toml','--bin','web5','storage::ha::'+test,'--','--ignored','--exact','--nocapture']
    const result=Bun.spawn(cmd,{env,stdin:'ignore',stdout:'pipe',stderr:'inherit'})
    const log=await new Response(result.stdout).text()
    process.stdout.write(log)
    if(await result.exited!==0 || !log.includes('DRILL PASSED '+test))throw Error('Incomplete PostgreSQL drill')
  }finally{await rm(root,{recursive:true,force:true})}
}
if(import.meta.main)await drill('replication')
