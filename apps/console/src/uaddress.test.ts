import {test} from 'bun:test'
import assert from 'node:assert/strict'
import {validAddress} from './uaddress.ts'

// https://github.com/zcash/zcash-test-vectors/blob/master/test-vectors/json/unified_address.json
const first='u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0'
const second='u1nztelxna9h7w0vtpd2xjhxt4lpu8s9cmdl8n8vcr7actf2ny45nd07cy8cyuhuvw3axcp545y0ktq9cezuzx84jyhex8dk4tdvwhu4dl'
const sapling='u187vrwl4ampyxd5m6aj38n4ndkmj8v6gs97hkt23aps3sn5k89a0gk2smluexgdprcrtm56ezc5c7tjwlrnnl79tjtrxmqd42c5mpyz7g'
test('ZIP 316 accepts canonical Orchard-only receivers',()=>{
  for(const addr of [first,second])assert.equal(validAddress(addr),true)
})
test('ZIP 316 rejects Sapling, transparent, bad checksums and noncanonical encoding',()=>{
  for(const addr of [sapling,'t1HxutHFt2Sejz7fs92wFVAbsFM7NDjsBG6',first.toUpperCase(),
    first.slice(0,-1)+'q',first+' ',first.slice(1),'utest'+first.slice(1),null,{},first.replace('dd','DD')])
    assert.equal(validAddress(addr),false)
})
