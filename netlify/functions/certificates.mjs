import { getStore, getDeployStore } from '@netlify/blobs';
import { randomUUID, createHash } from 'node:crypto';
import { validReport, fused, makePDF, persistRecord } from '../../public/core.mjs';
const reply=(body,status=200)=>Response.json(body,{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}});
export default async (req,context)=>{
 try{const url=new URL(req.url);const store=context.deploy?.context==='production'?getStore({name:'trustchain-certificates-v1',consistency:'strong'}):getDeployStore({name:'trustchain-certificates-v1',consistency:'strong'});
 if(req.method==='GET'){if(url.searchParams.get('health')==='1'){await store.get('health-probe',{type:'text',consistency:'strong'});return reply({registry:'online',version:'1.1'});}const id=url.searchParams.get('id')||'';if(!/^TC-[A-F0-9-]{36}$/.test(id))return reply({error:'Invalid certificate ID'},400);const record=await store.get(id,{type:'json'});return record?reply(record):reply({error:'Not registered'},404);}
 if(req.method!=='POST')return reply({error:'Method not allowed'},405);
 if(!req.headers.get('content-type')?.includes('application/json'))return reply({error:'JSON required'},415);const raw=await req.text();if(raw.length>16000)return reply({error:'Request too large'},413);const input=JSON.parse(raw);if(!validReport(input))return reply({error:'Invalid report'},400);
 // Whitelist fields; never persist images, credentials, URL query values or caller-provided IDs.
 const i=input.image,u=input.url;const image=i?{hash:i.hash,dimensions:i.dimensions,aiScore:i.aiScore,editScore:i.editScore,findings:i.findings,limits:i.limits,model:i.model||'Not recorded'}:null;const urlData=u?{subject:u.subject,score:u.score,verdict:u.verdict,findings:u.findings,limits:u.limits}:null;
 const report={image,url:urlData,priority:fused(image,urlData),id:'TC-'+randomUUID().toUpperCase(),created:new Date().toISOString(),registry:'Shared TrustChain registry - client-reported analysis'};const record={report,pdfHash:createHash('sha256').update(makePDF(report)).digest('hex')};return reply(await persistRecord(store,record),201);
 }catch(e){console.error('Registry failure',e?.name,String(e?.message||e).slice(0,300));return reply({error:'Registry storage unavailable; retry or save a local report'},503);}
};
export const config={rateLimit:{action:'rate_limit',aggregateBy:'ip',windowSize:60,windowLimit:30}};
