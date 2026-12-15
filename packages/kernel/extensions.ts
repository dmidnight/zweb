// Live profile only. Every extension shares the event's clock, principal and transaction.
import * as delegation from './delegation.ts'
import * as links from '../cases/links.ts'
import * as dispatch from '../cases/dispatch.ts'
import * as resources from '../resources/live.ts'
import * as adoption from '../adoption/live.ts'
import * as assurance from '../designer/assurance.ts'
import * as migration from '../designer/migration.ts'
import * as work from '../work/index.ts'

import type {LiveState} from './live.ts'
import type {Actor,Command,User} from './index.ts'
import type {Definition} from '../cases/index.ts'
type Slice<T,K extends keyof T>=Required<Pick<T,K>>
export type ExtensionState=
  Slice<Parameters<typeof delegation.apply>[0],'delegation'> &
  Slice<Parameters<typeof assurance.apply>[0],'assurance'> &
  Slice<Parameters<typeof resources.apply>[0],'resources'> &
  {migrations:migration.MigrationState} &
  Slice<Parameters<typeof adoption.apply>[0],'adoption'> &
  Slice<Parameters<typeof dispatch.apply>[0],'dispatch'>

type Context={id:string,actor?:Actor,actors:Actor[],now:string,hash:(value:unknown)=>string,state:LiveState,realm:string,policy:string}
type Extension={
  init?:(state:LiveState,user:User,options:Command & {realm:string,now:string})=>void
  apply:(state:LiveState,cmd:Command,ctx:Context)=>unknown
  afterApply?:(state:LiveState,cmd:Command,ctx:Context)=>void
}
const extensions:Extension[]=[delegation,assurance,links,resources,migration,adoption,dispatch] as Extension[]
export function initExtensions(state:Omit<LiveState,keyof ExtensionState>,user:User,options:Command&{realm:string,now:string}){
  for(const extension of extensions)extension.init?.(state as LiveState,user,options)
  if(options.selfManaged===true)state.designer.selfManagedOwner=user.id
}
export function extraActors(state:LiveState,now:string){
  return delegation.actors(state,now)
}
export function guard(state:LiveState,cmd:Command,ctx:Context){
  ctx.state=state
  adoption.guard(state,cmd)
  assurance.guard(state,cmd,ctx)
}
export function applyExtension(state:LiveState,cmd:Command,ctx:Context){
  ctx.state=state
  for(const extension of extensions)if(extension.apply(state,cmd,ctx))return true
  return false
}
export function afterApply(state:LiveState,cmd:Command,ctx:Context){
  for(const extension of extensions)extension.afterApply?.(state,cmd,ctx)
  work.fenceWorkers?.(state.work,extraActors(state,ctx.now))
}
export function validateDefinition(state:LiveState,d:Definition|{definition:Definition}){
  dispatch.validateDefinition(state,'definition' in d?d.definition:d)
}
