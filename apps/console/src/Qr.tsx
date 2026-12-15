import {useEffect,useMemo,useRef,useState} from 'react'
import {Camera,ImagePlus} from 'lucide-react'
import {encodeQR} from 'qr'
import {decodeQR,type Image as QrPixels} from 'qr/decode.js'

// Draw only the module geometry. The invitation never becomes a URL, image
// request, data attribute, or accessibility label.
export function Qr({value}:{value:string}) {
  const {size,path}=useMemo(()=>{
    const rows=encodeQR(value,'raw',{ecc:'medium',border:4})
    let path=''
    for(const [y,row] of rows.entries()){
      for(let x=0;x<row.length;){
        if(!row[x]){x++;continue}
        const start=x
        while(row[x])x++
        path+='M'+start+' '+y+'h'+(x-start)+'v1H'+start+'Z'
      }
    }
    return {size:rows.length,path}
  },[value])
  return <svg role="img" aria-label="Device link QR code" viewBox={`0 0 ${size} ${size}`}
    width={360} height={360} style={{display:'block',maxWidth:'100%',height:'auto',margin:'auto'}}
    shapeRendering="crispEdges">
    <rect width={size} height={size} fill="#fff"/>
    <path d={path} fill="#000"/>
  </svg>
}

// Only pass an invitation to the pairing flow. That flow must authenticate
// the full transcript before it trusts any key, identifier or destination.
export function scanInvitation(image:QrPixels):string|undefined {
  let value:string
  try{value=decodeQR(image)}catch{return}
  if(value.length<=800 && new TextEncoder().encode(value).length<=800) {
    try {
      if(JSON.parse(value)?.profile==='zweb.pair/1')return value
    } catch { /* Avoid showing malformed or unrelated QR contents. */ }
  }
  throw Error('This is not a Zweb device invitation. Scan the code on your enrolled device.')
}

function scan(canvas:HTMLCanvasElement,source:HTMLVideoElement|ImageBitmap) {
  const [width,height]='videoWidth' in source ? [source.videoWidth,source.videoHeight] : [source.width,source.height]
  const scale=Math.min(1,('videoWidth' in source?1280:2048)/Math.max(width,height))
  canvas.width=Math.round(width*scale)
  canvas.height=Math.round(height*scale)
  const ctx=canvas.getContext('2d',{willReadFrequently:true})
  if(!ctx||!canvas.width||!canvas.height)throw Error('Cannot read this image. Paste the link code instead.')
  ctx.drawImage(source,0,0,canvas.width,canvas.height)
  const pixels=ctx.getImageData(0,0,canvas.width,canvas.height)
  try{return scanInvitation(pixels)}
  finally{pixels.data.fill(0);ctx.clearRect(0,0,canvas.width,canvas.height)}
}

async function openCamera(video:HTMLVideoElement,signal:AbortSignal,found:(value:string)=>void,failed:(message:string)=>void){
  const stream=await navigator.mediaDevices.getUserMedia({
    audio:false,video:{facingMode:{ideal:'environment'},width:{ideal:1280},height:{ideal:960}}
  })
  let timer:ReturnType<typeof setTimeout>|undefined
  const stop=()=>{
    clearTimeout(timer)
    for(const track of stream.getTracks())track.stop()
    if(video.srcObject===stream)video.srcObject=null
  }
  // A pending OS permission request can resolve after cancel or navigation.
  if(signal.aborted){stop();return}
  signal.addEventListener('abort',stop,{once:true})
  for(const track of stream.getVideoTracks())
    track.addEventListener('ended',()=>failed('The camera stopped. Try again or choose a QR image.'),{signal})
  video.srcObject=stream
  await video.play()
  const canvas=document.createElement('canvas')
  function tick(){
    if(signal.aborted)return
    if(video.readyState>=2 && video.videoWidth && video.videoHeight){
      let value
      try{value=scan(canvas,video)}
      catch(error){failed(error instanceof Error?error.message:'Could not scan this image.');return}
      if(value){found(value);return}
    }
    timer=setTimeout(tick,180)
  }
  tick()
}

type ScannerProps={onScan:(value:string)=>void,disabled?:boolean}
export function QrScanner({onScan,disabled=false}:ScannerProps) {
  const video=useRef<HTMLVideoElement>(null)
  const picker=useRef<HTMLInputElement>(null)
  const active=useRef<AbortController|null>(null)
  const [camera,showCamera]=useState(false)
  const [error,report]=useState('')
  function stop(){
    active.current?.abort()
    active.current=null
    showCamera(false)
  }
  useEffect(()=>{
    const hidden=()=>{if(document.hidden)stop()}
    document.addEventListener('visibilitychange',hidden)
    window.addEventListener('pagehide',stop)
    return ()=>{
      document.removeEventListener('visibilitychange',hidden)
      window.removeEventListener('pagehide',stop)
      active.current?.abort()
    }
  },[])
  useEffect(()=>{if(disabled)stop()},[disabled])
  function begin(){
    stop()
    report('')
    const {signal}=active.current=new AbortController()
    return {
      signal,
      found(value:string){if(!signal.aborted){stop();onScan(value)}},
      failed(message:string){if(!signal.aborted){stop();report(message)}}
    }
  }
  function start(){
    if(disabled||!video.current)return
    const {signal,found,failed}=begin()
    showCamera(true)
    void openCamera(video.current,signal,found,failed).catch(()=>{
      failed('Camera unavailable. Check camera access, choose a QR image or paste the link code.')
    })
  }
  async function read(file:File){
    const {signal,found,failed}=begin()
    if(!['image/png','image/jpeg','image/webp'].includes(file.type)){
      failed('Choose a PNG, JPEG or WebP image of the device link code.')
      return
    }
    let bitmap:ImageBitmap
    try{bitmap=await createImageBitmap(file)}
    catch{failed('Cannot open this image. Try a screenshot of the QR code.');return}
    try{
      if(signal.aborted)return
      const value=scan(document.createElement('canvas'),bitmap)
      if(value)found(value)
      else failed('No QR code found. Try a closer image with the entire code visible.')
    }catch(error){failed(error instanceof Error?error.message:'Could not scan this image.')}
    finally{bitmap.close()}
  }
  return <div className="stack">
    <video ref={video} playsInline muted autoPlay hidden={!camera} aria-label="QR camera preview"
      style={{width:'100%',maxHeight:'40vh',objectFit:'contain',background:'#11262b',borderRadius:10}}/>
    {camera&&<small role="status">Keep the whole QR code in view.</small>}
    <div className="row" style={{flexWrap:'wrap'}}>
      <button type="button" className="btn" disabled={disabled} onClick={camera?stop:start}>
        <Camera size={17}/>{camera?'Stop camera':'Scan QR code'}
      </button>
      <input ref={picker} type="file" accept="image/png,image/jpeg,image/webp" hidden aria-label="Choose QR image" disabled={disabled}
        onChange={event=>{
          const input=event.currentTarget,file=input.files?.[0]
          input.value=''
          if(file&&!disabled)void read(file)
        }}/>
      <button type="button" className="btn" disabled={disabled} onClick={()=>{stop();picker.current?.click()}}>
        <ImagePlus size={17}/>Choose QR image
      </button>
    </div>
    {error&&<div className="lw-error" role="alert">{error}</div>}
  </div>
}
