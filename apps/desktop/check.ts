// Exercise the compiled launcher, outside the project, with no real wallet.
import {mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {strict as assert} from 'node:assert'

const home=mkdtempSync(join(tmpdir(),'web5-desktop-'))
try {
  const cmd=join(import.meta.dir,'dist/Zweb.app/Contents/MacOS/Zweb')
  const run=Bun.spawn([cmd,'--check'],{
    cwd:home,
    env:{HOME:home,PATH:'/usr/bin:/bin:/usr/sbin:/sbin',PORT:'0',TMPDIR:home},
    stderr:'inherit',stdout:'pipe'
  })
  const [status,message]=await Promise.all([run.exited,new Response(run.stdout).text()])
  assert.equal(status,0)
  assert.match(message,/Desktop console is ready at http:\/\/localhost:\d+/)
  console.log('Packaged Rust services and console started under a disposable desktop home.')
} finally {
  rmSync(home,{recursive:true,force:true})
}
