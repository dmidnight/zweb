export type Json = null | string | number | boolean | Json[] | {[key:string]:Json}
export type JsonObject = {[key:string]:Json}
export type Data = Record<string,unknown>
export type Hash = (value:unknown)=>string
export type Command = Data & {type:string}
export type Actor = {id:string;kind:string;name?:string;roles:string[];controller:string}
