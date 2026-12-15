import {test} from 'bun:test'
import assert from 'node:assert/strict'
import { isDeepStrictEqual } from 'node:util'

// One allocation in integer minor units. Provider receipts are synthetic.
// The fixture checks conservation and dependency ordering, not custody or I/O.
type Receipt={id:string,amount:bigint,fill?:string,fee?:bigint}
function allocation(issued:bigint) {
  const b = { available: issued, held: 0n, consumed: 0n, retired: 0n }
  const receipts = new Map<string,Receipt>(), fills = new Map<string,bigint>(), status = new Map<string,string>()
  let closed = false, frozen = false
  function move(from:keyof typeof b, to:keyof typeof b, n:bigint) {
    if (n <= 0n || b[from] < n) return false
    b[from] -= n
    b[to] += n
    assert.equal(b.available + b.held + b.consumed + b.retired, issued)
    return true
  }
  function fail() {
    frozen = true
    return 'disputed'
  }
  function refund({fill, amount}:Receipt) {
    if (!fill) return fail()
    const remaining = fills.get(fill)
    if (remaining === undefined) return 'pending'
    if (amount > remaining || !move('consumed','retired',amount)) return fail()
    fills.set(fill,remaining-amount)
    return 'posted'
  }
  function receive(r:Receipt) {
    if (receipts.has(r.id)) {
      if (!isDeepStrictEqual(receipts.get(r.id),r)) return fail()
      return status.get(r.id) ?? 'posted'
    }
    receipts.set(r.id,{...r})
    const result = r.fill ? refund(r) : settle(r)
    status.set(r.id,result)
    return result
  }
  function settle({id,amount,fee=0n}:Receipt) {
    if (amount <= 0n || fee < 0n || !move('held','consumed',amount+fee)) return fail()
    fills.set(id,amount)
    for (const [key,state] of status) {
      const item = receipts.get(key)
      if (state === 'pending' && item?.fill === id) status.set(key,refund(item))
    }
    return 'posted'
  }
  return {
    reserve: (n:bigint) => !closed && !frozen && move('available','held',n),
    close() { closed=true; move('available','retired',b.available) },
    release: (n:bigint) => move('held',closed?'retired':'available',n),
    read: () => ({...b}), receive
  }
}

test('allocation · partial fill, fee, period close and late refund conserve units',()=>{
  const a=allocation(100n)
  assert(a.reserve(80n))
  assert(!a.reserve(21n))
  const receipt={id:'a',amount:45n,fee:2n}
  assert.equal(a.receive(receipt),'posted')
  assert.equal(a.receive(receipt),'posted')
  a.close()
  assert.deepEqual(a.read(),{available:0n,held:33n,consumed:47n,retired:20n})
  assert(a.release(33n))
  assert.equal(a.receive({id:'b',fill:'a',amount:45n}),'posted')
  assert.deepEqual(a.read(),{available:0n,held:0n,consumed:2n,retired:98n})
  assert(!a.reserve(1n))
})

test('allocation · refunds wait for fills, replay once and cannot exceed principal',()=>{
  const a=allocation(100n)
  assert(a.reserve(75n))
  const refund={id:'r',fill:'x',amount:20n}
  assert.equal(a.receive(refund),'pending')
  assert.equal(a.receive({id:'x',amount:50n}),'posted')
  assert.equal(a.receive(refund),'posted')
  assert.equal(a.receive({id:'s',fill:'x',amount:31n}),'disputed')
  assert(!a.reserve(1n))
  assert.deepEqual(a.read(),{available:25n,held:25n,consumed:30n,retired:20n})
})

test('allocation · conflicting receipt or overcharge freezes spending',()=>{
  for(const conflict of [{id:'x',amount:11n},{id:'y',amount:11n}]) {
    const a=allocation(100n)
    assert(a.reserve(20n))
    assert.equal(a.receive({id:'x',amount:10n}),'posted')
    assert.equal(a.receive(conflict),'disputed')
    assert(!a.reserve(1n))
    assert.deepEqual(a.read(),{available:80n,held:10n,consumed:10n,retired:0n})
  }
})
