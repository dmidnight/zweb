import {test,expect} from 'bun:test'
import {renderToStaticMarkup} from 'react-dom/server'
import {encodeQR} from 'qr'
import {Qr,scanInvitation} from './Qr'

// Sample square QR modules as RGBA pixels, including uneven module spacing
// when a narrow phone display rescales the full invitation.
function render(value:string,width=312){
  const rows=encodeQR(value,'raw',{ecc:'medium',border:4})
  const moduleAt=(point:number)=>Math.floor((point+0.5)*rows.length/width)
  const data=new Uint8ClampedArray(width*width*4).fill(255)
  for(let y=0;y<width;y++){
    for(let x=0;x<width;x++){
      if(rows[moduleAt(y)][moduleAt(x)]){
        const offset=(y*width+x)*4
        data.fill(0,offset,offset+3)
      }
    }
  }
  return {width,height:width,data}
}
function invitation(length:number){
  const body={profile:'zweb.pair/1',did:'did:zweb:solo:I'+ 'D'.repeat(43),secret:'',relay:'https://relay.example'}
  body.secret='s'.repeat(length-JSON.stringify(body).length)
  return JSON.stringify(body)
}
test('QR display emits geometry without embedding invitation material in URIs or labels',()=>{
  const value=invitation(425)
  const markup=renderToStaticMarkup(<Qr value={value}/>)
  expect(markup).toContain('aria-label="Device link QR code"')
  expect(markup).toContain('<path d=')
  expect(markup).not.toMatch(/href=|src=|relay\.example|ssssssss|did:zweb/)
})
test('local decoder preserves exact invitation bytes with a quiet zone at small phone widths',()=>{
  for(const size of [425,800]){
    const value=invitation(size)
    for(const width of [238,360])expect(scanInvitation(render(value,width))).toBe(value)
  }
})
test('scanner ignores blank frames and rejects unrelated codes without echoing their contents',()=>{
  const frame=render('unrelated')
  frame.data.fill(255)
  expect(scanInvitation(frame)).toBeUndefined()
  for(const value of [
    'https://invalid.example/', 'javascript:alert(0)', '{"profile":"other"}',
    '{"profile":"zweb.pair/1",', invitation(801), invitation(800).replace('ss','éé')
  ]){
    expect(()=>scanInvitation(render(value))).toThrow(/^This is not a Zweb device invitation\./)
  }
})
