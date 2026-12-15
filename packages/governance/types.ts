import type {Actor} from '../types.ts'
export type {Actor}
export type Charter = {mission:string;threshold:number;quorum:number;minControllers:number;noticeHours:number;actingHours:number}
export type Context = {id:string;actor:{id:string};now:string;hash:(value:unknown)=>string}
export type Options = {formed?:boolean;name?:string;hash?:Context["hash"];nonce?:string;now?:string}
type Stamp = {actor:string;at:string}
type Certificate = Stamp & {evidence:string}
export type End = Stamp & {id:string;reason:string;evidence?:string}
export type Seat = {actor:string;weight:number;duties?:string[];vacant?:boolean;end?:End}
export type Collective = {version:number;delayHours:number;board:Seat[];executives:Seat[]}
export type Assignment = {from:string;to:string;role:string;vacant?:boolean}
export type Choice = 'yes'|'no'|'abstain'
export type Totals = Record<Choice,number> & {distinct:number;needed:number;quorum:number;passed:boolean;total:number}
export type Ballot = {rules:Charter;votes:{actor:string;choice:Choice}[];eligible:string[];
  chambers?:Record<string,{actor:string;weight?:number;controller?:string|null}[]>;dispute?:Stamp}
type Decision = {id:string;digest:string;version:number;author:string;at:string;rules:Charter;status:string;accepted:boolean;acceptance?:Stamp}
export type Proposal = Decision & Partial<Assignment> & Omit<Ballot,'votes'> & {
  votes:(Stamp & {choice:Choice;digest:string})[];kind:string;title:string;activation?:Stamp&{result?:{passed:boolean;chambers:Record<string,Totals>}};charter?:Charter;successors?:string[];
  predecessor?:Collective;electorate?:unknown;dispute?:Certificate;acceptances?:(Stamp & {digest:string})[];delayHours?:number;
  readyAt?:string|null;expiresAt?:string;source?:string|null
}
type Interval = {start:string;end:string}
type Finding = Stamp & {evidence:string|null}
export type Inquiry = Decision & Assignment & {
  reason:string;notices:(Certificate & {channel:string})[];attestations:Certificate[];outages:(Interval&Certificate)[];
  health?:(Interval&Certificate)[];until:string|null;due:string|null;coveredAt?:string;appointment?:Finding;response?:Finding;
  challenge?:Finding;restoration?:Finding;chambers?:never
}
type Petition = {id:string;at:string;digest:string;status:string;authority:string;readyAt:string;expiresAt:string;
  certificates:Certificate[];challenge?:Certificate;activation?:Stamp}
type Consent = Stamp & {digest?:string}
export type Governance = {
  actors:Actor[];name:string;formed:boolean;version:number;charter:Charter;proposals:Proposal[];inquiries:Inquiry[];
  history:(Stamp & {version:number;digest:string|null;charter:Charter;seeded?:boolean;collective?:Collective})[];
  epochs:Record<string,number>;roster:number;cutovers:(Stamp&{id:string;mode:string;role:string;from:string;to:string|null;roster:number})[];
  collective?:Collective;formation:{founders:string[];packet:unknown;consents:Consent[];digest:string|null};
  boardSeats?:Seat[];joint?:boolean;requireHealth?:boolean;
  leave?:(Certificate & {id:string;role:string;until:string;roster:number;version:number;epoch:number;approval?:Stamp})[];
  continuity?:{reviewers:string[];voters:string[];delayHours:number};
  recoveries?:(Petition & {targets:string[];successors:string[];votes:string[];acceptances:string[]})[];
  endings?:(Petition & {from:string;reason:string})[]
}
export type Command = {
  type:string;id?:string;kind?:string;charter?:Charter;choice?:Choice;title?:string;name?:string;digest?:string;
  until?:string;start?:string;end?:string;channel?:string;evidence?:string;delayHours?:number;successors?:string[];
  reason?:string;role?:string;from?:string;to?:string
}
