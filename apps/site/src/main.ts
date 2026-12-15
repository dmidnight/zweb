const get=<T extends HTMLElement>(q:string)=>document.querySelector<T>(q)!
const menu=get('button#menu'),nav=get('#nav')
function toggle(open:boolean){
 nav.classList.toggle('open',open)
 menu.setAttribute('aria-expanded',String(open))
}
menu.onclick=()=>toggle(!nav.classList.contains('open'))
document.addEventListener('click',event=>{if(!menu.contains(event.target as Node))toggle(false)})
document.addEventListener('keydown',event=>{
 if(event.key==='Escape'&&nav.classList.contains('open')){toggle(false);menu.focus()}
})
const film=get<HTMLDialogElement>('#film'),video=get<HTMLVideoElement>('video')
for(const button of document.querySelectorAll<HTMLButtonElement>('[data-film]')){
 button.onclick=()=>{film.showModal(); video.play().catch(()=>{})}
}
get('#film button').onclick=()=>film.close()
film.onclick=event=>{if(event.target===film)film.close()}
film.onclose=()=>{video.pause();video.currentTime=0}
const tabs=document.querySelectorAll<HTMLButtonElement>('[data-view]')
function view(id:boolean){
 tabs.forEach(t=>t.setAttribute('aria-pressed',String((t.dataset.view==='id')===id)))
 get('.demo').classList.toggle('exposed',id)
 document.querySelectorAll('dd').forEach(el=>el.setAttribute('aria-hidden',String(!id)))
 get('#explanation').textContent=id?'An ID image can reveal all these personal details.':'Only eligibility and proof information reach the verifier.'
}
tabs.forEach(t=>t.onclick=()=>view(t.dataset.view==='id'))
view(false)
const copy=get('#copy')
copy.onclick=async()=>{
 try{await navigator.clipboard.writeText(get('#commands').innerText);copy.innerText='Copied'}
 catch{window.getSelection()?.selectAllChildren(get('#commands'));copy.innerText='Selected'}
 setTimeout(()=>copy.innerText='Copy',2000)
}
const draw=(selector:string,markup:string)=>document.querySelector(selector)!.insertAdjacentHTML('beforeend',markup)
for(let i=0;i<17;i++){
 draw('#rings',`<ellipse cx="50" cy="40" rx="14" ry="35" transform="rotate(${i*180/17} 50 40)"/>`)
 const y=4+i*2.35
 draw('#stack',`<path d="M10 ${y+17}l40-17 40 17-40 17Z"/>`)
 draw('#waves',`<path d="M4 ${18+i*2} C33 ${108-i*5},60 ${-71+i*6},96 ${37+i*2}"/>`)
}
export {}

const portrait = get<HTMLImageElement>('.head img')
const reduced = matchMedia('(prefers-reduced-motion: reduce)')
let animation: AbortController | undefined
async function updatePortrait() {
  animation?.abort()
  if (reduced.matches) return
  const controller = animation = new AbortController()
  try {
    await portrait.decode()
    const { animateParticles } = await import('./hair.ts')
    if (!controller.signal.aborted) animateParticles(portrait, film, controller.signal)
  } catch {
    // A blocked module or unavailable graphics device leaves the original intact.
  }
}
reduced.addEventListener('change', updatePortrait)
void updatePortrait()
