// One isolated worker per operation. Only a dedicated copy of the secret crosses
// realms. The caller owns the original seed and must wipe it after use.
function operate(seed:Uint8Array, message?:Uint8Array):Promise<Uint8Array<ArrayBuffer>> {
  if (!(seed instanceof Uint8Array) || seed.byteLength !== 32 || !seed.some(Boolean))
    throw Error('Invalid device signing seed.')
  if (message !== undefined && (!(message instanceof Uint8Array) || !message.length || message.byteLength > 1_048_576))
    throw Error('Invalid device signing request.')
  const length = message === undefined ? 1952 : 3309
  return new Promise((resolve,reject) => {
    const worker = new Worker('/assets/device_worker.js', {type:'module'})
    const timer = setTimeout(fail,30_000)
    function finish() {
      clearTimeout(timer)
      worker.terminate()
    }
    function fail() {
      finish()
      reject(Error('ML-DSA-65 is unavailable. This action was stopped.'))
    }
    worker.onerror = fail
    worker.onmessageerror = fail
    worker.onmessage = ({data}) => {
      if (!(data instanceof Uint8Array) || !(data.buffer instanceof ArrayBuffer) || data.byteLength !== length) {
        fail()
        return
      }
      finish()
      resolve(new Uint8Array(data.buffer,data.byteOffset,length))
    }
    const copy = new Uint8Array(seed)
    const payload = message && new Uint8Array(message)
    try {
      worker.postMessage({seed:copy,message:payload},payload ? [copy.buffer,payload.buffer] : [copy.buffer])
    } catch {
      if (copy.byteLength) copy.fill(0)
      if (payload?.byteLength) payload.fill(0)
      fail()
    }
  })
}

export async function devicePublic(seed:Uint8Array):Promise<Uint8Array<ArrayBuffer>> {
  return operate(seed)
}

// Pure ML-DSA-65 signs exactly these bytes, with no implicit prehash or context.
export async function signDevice(seed:Uint8Array, message:Uint8Array):Promise<Uint8Array<ArrayBuffer>> {
  if (!message) throw Error('Missing device signing request.')
  return operate(seed,message)
}
