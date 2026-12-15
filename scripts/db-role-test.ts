// This test owns its Compose project, volumes, credentials and image tag.
import {randomBytes} from 'node:crypto'
import assert from 'node:assert/strict'
const project='w5db'+randomBytes(10).toString('hex')
const image=project+':test'
const provisionOnly=Bun.argv.includes('--provision-only')
function docker(...args:string[]){
  const result=Bun.spawnSync(['docker',...args],{
    cwd:import.meta.dir+'/..',stdout:'pipe',stderr:'inherit',
    env:{PATH:Bun.env.PATH,HOME:Bun.env.HOME,DOCKER_HOST:Bun.env.DOCKER_HOST,WEB5_IMAGE:image,PORT:'0'}
  })
  if(!result.success)throw Error('Failed Docker command '+args.slice(0,2).join(' '))
  return result.stdout.toString().trim()
}
const run=(...args:string[])=>docker('compose','-p',project,'--env-file','/dev/null','-f','compose.yaml',...args)
const sql=(q:string)=>run('exec','-T','db','psql','-XqAt','-U','web5','-d','web5','-c',q)
function checkObjectAccess(){
  assert.equal(sql(`SELECT has_table_privilege('web5_app','public.web5_dwn_object','TRUNCATE,TRIGGER,MAINTAIN')
    OR has_any_column_privilege('web5_app','public.web5_dwn_object','UPDATE,REFERENCES')`),'f')
  // Exercise both columns as the application role without adding a row to the backup.
  const ref=randomBytes(32).toString('base64url')
  assert.equal(sql(`BEGIN;
    SET LOCAL ROLE web5_app;
    INSERT INTO public.web5_dwn_object(ref,payload) VALUES ('${ref}',decode('abcd','hex'));
    SELECT encode(payload,'hex') FROM public.web5_dwn_object WHERE ref='${ref}';
    DELETE FROM public.web5_dwn_object WHERE ref='${ref}';
    SELECT count(*) FROM public.web5_dwn_object WHERE ref='${ref}';
    ROLLBACK`),'abcd\n0')
}
try{
  if(provisionOnly){
    run('up','--wait','--wait-timeout','90','db')
    run('run','--rm','--no-deps','provision')
  }else run('up','--wait','--wait-timeout','90','--build','web')
  assert.equal(sql(`SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
    OR has_schema_privilege(rolname,'public','CREATE') OR has_database_privilege(rolname,'web5','TEMP')
    OR has_table_privilege(rolname,'web5_realm','TRUNCATE,DELETE')
    OR has_column_privilege(rolname,'web5_realm','slot','UPDATE')
    FROM pg_roles WHERE rolname='web5_app'`),'f')
  checkObjectAccess()
  if(!provisionOnly){
    assert.equal(sql("SELECT count(*)>0 FROM pg_stat_activity WHERE usename='web5_app'"),'t')
    run('exec','-T','web','sh','-ec','test ! -e /run/bootstrap/password && test -r /run/appauth/password')
    run('exec','-T','web','zweb-node','ready')
  }else{
    sql("SET ROLE web5_app; INSERT INTO web5_realm(slot) VALUES (1); UPDATE web5_realm SET snapshot=decode('abcd','hex') WHERE slot=1")
  }
  function capture(){
    if(provisionOnly)return sql("SELECT encode(snapshot,'hex') FROM web5_realm WHERE slot=1")
    const file='/data/'+randomBytes(10).toString('hex')+'.enc'
    const digest=JSON.parse(run('exec','-T','web','zweb-node','backup',file)).digest
    assert.match(digest,/^sha256:[a-f0-9]{64}$/)
    return digest
  }
  const before=capture()
  run('run','--rm','--no-deps','provision')
  checkObjectAccess()
  assert.equal(capture(),before)
  console.log('Database privileges and repeated provisioning passed'+(provisionOnly?'.':' including isolated password and backup checks.'))
}catch(error){
  console.error(run('logs','--tail=10','web','custody','witness','provision'))
  throw error
}finally{
  run('down','--volumes')
  if(!provisionOnly&&docker('image','ls','--quiet',image))docker('image','rm',image)
}
