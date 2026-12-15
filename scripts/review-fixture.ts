// Disposable ML-DSA-65 pins for tests only. No disk or release directory access.
import {pub,sign} from '../packages/pq/index.ts'

export function reviewerFixture(){
  const seed=crypto.getRandomValues(new Uint8Array(32))
  const spki=Buffer.concat([Buffer.from('308207b2300b0609608648016503040312038207a100','hex'),pub(seed)])
  const publicKey=['-----BEGIN PUBLIC KEY-----',...spki.toString('base64').match(/.{1,64}/g)!,'-----END PUBLIC KEY-----',''].join('\n')
  return {publicKey,sign:(data:Buffer)=>Buffer.from(sign(seed,data))}
}
