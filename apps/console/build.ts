import {rm,cp} from 'node:fs/promises'
import {resolve,basename} from 'node:path'

const brand=Bun.env.ZWEB_BRAND?.trim() || 'Zweb'
if (!/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,23}$/.test(brand) || /web5/i.test(brand))
  throw Error('Choose a release label of up to 24 letters, numbers, spaces, dots, underscores or dashes.')
const root=import.meta.dir
const outdir=resolve(root,'dist')
const result=await Bun.build({
  entrypoints:[resolve(root,'src/main.tsx')],
  target:'browser',
  format:'esm',
  splitting:true,
  minify:true,
  define:{'process.env.ZWEB_BRAND':JSON.stringify(brand),'process.env.NODE_ENV':'"production"'},
  naming:{entry:'assets/[name]-[hash].[ext]',chunk:'assets/[name]-[hash].[ext]',asset:'assets/[name]-[hash].[ext]'},
  publicPath:'/'
})
const entry=result.outputs.find(a=>a.kind==='entry-point'&&a.path.endsWith('.js'))
const styles=result.outputs.filter(a=>a.path.endsWith('.css'))
if(!entry||!styles.length)throw Error('Missing console entry or styles')

// Bun inlines font URLs by default. Use explicit same-origin files for the wallet CSP.
const fonts=[400,500,600].map(weight=>{
  const font='ibm-plex-sans-latin-'+weight+'-normal.woff2'
  const data=Bun.file(Bun.resolveSync('@fontsource/ibm-plex-sans/files/'+font,root))
  const css='@font-face{font-family:"IBM Plex Sans";font-style:normal;font-display:swap;font-weight:'+weight+';src:url(/assets/'+font+') format("woff2")}'
  return {font,data,css}
})
// Load base rules before component-specific rules, independent of chunk emission order.
const base=(name:string)=>basename(name).startsWith('main-')?0:1
styles.sort((a,b)=>base(a.path)-base(b.path)||(a.path<b.path?-1:1))
const styleText=fonts.map(f=>f.css).join('')+(await Promise.all(styles.map(file=>file.text()))).join('\n')
const cssName='console-'+new Bun.CryptoHasher('sha256').update(styleText).digest('hex').slice(0,16)+'.css'
const script='/assets/'+basename(entry.path)
const css='<link rel="stylesheet" href="/assets/'+cssName+'">'
const html=(await Bun.file(resolve(root,'index.html')).text()).replace('<title>Zweb','<title>'+brand).replace('/src/main.tsx',script).replace('</head>',css+'</head>')
await rm(outdir,{force:true,recursive:true})
await cp(resolve(root,'public'),outdir,{recursive:true})
for(const file of result.outputs)if(!file.path.endsWith('.css'))await Bun.write(resolve(outdir,'assets',basename(file.path)),file)
for(const {font,data} of fonts)await Bun.write(resolve(outdir,'assets',font),data)
await Bun.write(resolve(outdir,'assets',cssName),styleText)
await Bun.write(resolve(outdir,'index.html'),html)
console.log('Built console with Bun at '+outdir)

// The offline client installs only these build artifacts. The desktop
// launcher may add its local node hint to the entry HTML, not to assets.
const staticFiles:Record<string,string>={'/':''}
const paths=Array.from(new Bun.Glob('**/*').scanSync({cwd:outdir,onlyFiles:true})).sort()
for(const path of paths){
 if(path==='index.html')continue
 staticFiles['/'+path]=new Bun.CryptoHasher('sha256').update(await Bun.file(resolve(outdir,path)).arrayBuffer()).digest('base64')
}
const version=new Bun.CryptoHasher('sha256').update(JSON.stringify([staticFiles,html])).digest('hex')
const worker=await Bun.build({
 entrypoints:[resolve(root,'src/offline-worker.ts')],target:'browser',format:'iife',minify:true,
 define:{PRECACHE:JSON.stringify(staticFiles),VERSION:JSON.stringify(version)}
})
if(!worker.success||worker.outputs.length!==1)throw Error('Failed to build the offline wallet worker')
await Bun.write(resolve(outdir,'wallet-worker.js'),worker.outputs[0])
