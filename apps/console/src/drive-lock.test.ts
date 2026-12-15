import {expect,test} from 'bun:test'
import {withLocalMutation} from './drive-lock'

test('local transfers and replica pulls serialize per DID and release after failure',async()=>{
  const wallet={did:'did:zweb:solo:first'}
  const entered=Promise.withResolvers<void>(),finish=Promise.withResolvers<void>(),log:string[]=[]
  const upload=withLocalMutation(wallet,async()=>{
    log.push('upload')
    entered.resolve()
    await finish.promise
    throw Error('Stopped')
  })
  await entered.promise
  const pull=withLocalMutation(wallet,async()=>{log.push('pull');return 'done'})
  await withLocalMutation({did:'did:zweb:solo:second'},async()=>{log.push('other')})
  expect(log).toEqual(['upload','other'])
  finish.resolve()
  await expect(upload).rejects.toThrow('Stopped')
  expect(await pull).toBe('done')
  expect(log).toEqual(['upload','other','pull'])
})
