// One process per direction and role. This transport carries the original
// authenticated Rust service protocols without parsing the private payload.
import {createServer as unix, connect as local, type Socket} from 'node:net'
import {createServer as tls, connect, type TLSSocket} from 'node:tls'
import {lstatSync, readFileSync, chmodSync} from 'node:fs'
import {dirname,isAbsolute} from 'node:path'
import {X509Certificate} from 'node:crypto'

export type Config = {
  mode:'connect'|'listen'
  socket:string
  host:string
  port:number
  name:string
  ca:string
  cert:string
  key:string
  peer:string
}

export async function relay(c:Config) {
  if (!['connect','listen'].includes(c.mode) || !isAbsolute(c.socket) || !c.host ||
    !Number.isInteger(c.port) || c.port<1 || c.port>65535 || !c.name ||
    !/^([A-F0-9]{2}:){31}[A-F0-9]{2}$/.test(c.peer)) throw Error('Invalid custody relay configuration')
  const dir=lstatSync(dirname(c.socket)), key=lstatSync(c.key)
  if (!dir.isDirectory() || !key.isFile() || (dir.mode|key.mode)&0o077) throw Error('Protect socket directory and private key first')
  const options={
    cert:readFileSync(c.cert),key:readFileSync(c.key),ca:readFileSync(c.ca),
    rejectUnauthorized:true, minVersion:'TLSv1.3' as const
  }
  const valid=(socket:TLSSocket)=>{
    const peer=socket.getPeerCertificate()
    if (!socket.authorized || socket.getProtocol()!=='TLSv1.3' || !peer?.raw) return false
    const leaf=new X509Certificate(peer.raw)
    return leaf.fingerprint256===c.peer && (c.mode==='listen' || !!leaf.checkHost(c.name,{subject:'never'}))
  }
  const sockets=new Set<Socket>()
  function pair(a:Socket,b:Socket) {
    const stop=()=>{a.destroy(); b.destroy()}
    for (const stream of [a,b]) {
      sockets.add(stream)
      stream.on('error',stop)
      stream.on('close',()=>{
        sockets.delete(stream)
        const peer=stream===a?b:a
        // A normal EOF can arrive while pipe() is still flushing a signed
        // response. Destroying the peer here can truncate the final writes.
        if(!stream.readableEnded) peer.destroy()
        else if(!peer.destroyed && !peer.writableEnded) peer.end()
      })
      stream.setTimeout(35000,stop)
    }
  }
  const server=c.mode==='listen'
    ?tls({...options,requestCert:true,handshakeTimeout:5000},remote=>{
      if (!valid(remote)) {remote.destroy(); return}
      const privateSocket=local(c.socket)
      pair(privateSocket,remote)
      privateSocket.pipe(remote).pipe(privateSocket)
    })
    :unix(client=>{
      const remote=connect({...options,host:c.host,port:c.port,servername:c.name},()=>{
        if (!valid(remote)) {remote.destroy(); return}
        client.pipe(remote).pipe(client)
      })
      pair(client,remote)
    })
  server.maxConnections=64
  await new Promise<void>((resolve,reject)=>{
    server.once('error',reject)
    if(c.mode==='listen') server.listen(c.port,c.host,resolve)
    else server.listen(c.socket,resolve)
  })
  if(c.mode==='connect') chmodSync(c.socket,0o600)
  return ()=>new Promise<void>(resolve=>{
    for (const stream of sockets) stream.destroy()
    server.close(()=>resolve())
  })
}

if (import.meta.main) {
  const close=await relay(JSON.parse(readFileSync(process.argv[2],'utf8')))
  const stop=()=>void close().finally(()=>process.exit())
  process.once('SIGINT',stop)
  process.once('SIGTERM',stop)
}
