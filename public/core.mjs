export const VERSION='1.0.0';
export const MODEL='onnx-community/ai-image-detection-ONNX';
export const clamp=(x)=>Math.max(0,Math.min(100,Math.round(x)));
export async function sha256(bytes){return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),x=>x.toString(16).padStart(2,'0')).join('')}
export function scanURL(value){
 let u;try{u=new URL(value.trim())}catch{throw Error('Enter a complete http:// or https:// URL.')}if(!['http:','https:'].includes(u.protocol))throw Error('Only HTTP and HTTPS URLs are supported.');
 const h=u.hostname.toLowerCase(), rules=[];const add=(label,points)=>rules.push({label,points});
 if(u.protocol==='http:')add('Unencrypted HTTP connection',15);
 if(u.username||u.password)add('Embedded credentials / misleading host',30);
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(h)||h.startsWith('['))add('Numeric IP address used as host',20);
 if(h.includes('xn--'))add('Internationalized domain (possible lookalike)',15);
 if(h.split('.').length>4)add('Many subdomain levels',12);
 if(u.href.length>150)add('Unusually long URL',12);
 if((h.match(/-/g)||[]).length>=3)add('Multiple hyphens in hostname',8);
 if(/(?:verify|login|wallet|urgent|password|recover|kyc|reward|claim|signin|otp)/i.test(h+u.pathname))add('Credential / urgency keywords',12);
 if(/%[0-9a-f]{2}/i.test(u.pathname)&& (u.pathname.match(/%[0-9a-f]{2}/gi)||[]).length>4)add('Heavy percent encoding in path',8);
 if(u.port && !['80','443'].includes(u.port))add('Nonstandard port',10);
 if(/\.(exe|scr|msi|apk|bat|cmd)(?:$|[?#])/i.test(u.pathname))add('Executable download path',25);
 if(['bit.ly','tinyurl.com','t.co','is.gd','cutt.ly','rb.gy'].includes(h))add('Shortened URL obscures final destination',15);
 const score=clamp(rules.reduce((a,b)=>a+b.points,0));
 return {type:'URL',subject:u.origin+u.pathname.slice(0,160),score,verdict:score>=50?'High structural risk':score>=25?'Elevated structural risk':'Low observed structural risk',findings:rules.map(x=>`${x.label} (+${x.points})`).concat(rules.length?[]:['No configured structural flags detected.']),limits:'Heuristic points, not a probability of phishing. No page visit, malware scan, domain reputation or AI-written content check. A low score does not prove safety.'};
}
export function inspectMetadata(bytes){const s=new TextDecoder('latin1').decode(bytes.slice(0,Math.min(bytes.byteLength,2_000_000)));const ai=/stable diffusion|midjourney|comfyui|dall[· -]?e|automatic1111|generative fill|adobe firefly|flux\.1/i.exec(s);const edit=/adobe photoshop|gimp|lightroom|snapseed|pixelmator|affinity photo/i.exec(s);const exif=s.includes('Exif\0\0');return {ai:ai?.[0]||null,edit:edit?.[0]||null,exif};}
export function fused(image,url){const risks=[image?.aiScore,image?.editScore,url?.score].filter(Number.isFinite);return risks.length?Math.max(...risks):null;}
export const ascii=s=>String(s??'').normalize('NFKD').replace(/[^\x20-\x7E]/g,'?');
const escapePdf=s=>ascii(s).replace(/([\\()])/g,'\\$1');
function wrap(s,n=87){const out=[];let line='';for(const w of ascii(s).split(/\s+/)){if(w.length>n){if(line)out.push(line);for(let i=0;i<w.length;i+=n)out.push(w.slice(i,i+n));line='';continue;}if(line.length+w.length+1>n){out.push(line);line=w}else line+=(line?' ':'')+w;}if(line)out.push(line);return out.length?out:[''];}
// Deterministic PDF; identical report JSON produces identical bytes in browser and server.
export function makePDF(r){const lines=[['TRUSTCHAIN',26],['DIGITAL AUTHENTICITY ANALYSIS REPORT',13],['',10],['Certificate ID: '+r.id,11],['Issued (UTC): '+r.created,11],['Registry: '+r.registry,11],['Analysis version: '+VERSION,11],['',10]];const add=(s,size=10)=>{for(const l of wrap(s,size>=14?65:87))lines.push([l,size]);};
 if(r.image){add('IMAGE ANALYSIS',15);add('SHA-256: '+r.image.hash);add('Image dimensions: '+r.image.dimensions);add('AI model score: '+(r.image.aiScore===null?'Unavailable':r.image.aiScore+'%'));add('Model real-class score: '+(r.image.aiScore===null?'Unavailable':(100-r.image.aiScore)+'%'));add('Edit-indicator score: '+r.image.editScore+'/100 (heuristic, not altered area)');add('Model: '+(r.image.model||MODEL));if(r.image.model!==undefined)add('Image verdict: '+imageVerdict(r.image.aiScore));for(const f of r.image.findings)add('- '+f);add(r.image.limits);add('');}
 if(r.url){add('URL RISK ANALYSIS',15);add('URL (query and credentials omitted): '+r.url.subject);add('Structural risk: '+r.url.score+'/100 - '+r.url.verdict);for(const f of r.url.findings)add('- '+f);add(r.url.limits);add('');}
 add('CORRELATED REVIEW PRIORITY',15);add(r.priority===null?'Unavailable':r.priority+'/100 (maximum available indicator; not calibrated probability)');add('Registration verifies report identity and exact PDF bytes, not factual truth. Image scores are model estimates; not percentages of pixels edited or generated. Unknown evidence is not proof of authenticity.');add('Client-generated analysis; not a government, academic or legal authenticity certification. No blockchain transaction is claimed.');
 const pages=[];let page=[],y=752;for(const [s,size] of lines){let step=size+7;if(y-step<45){pages.push(page);page=[];y=752;}page.push(`BT /F1 ${size} Tf 0.08 0.14 0.20 rg 46 ${y} Td (${escapePdf(s)}) Tj ET`);y-=step;}if(page.length)pages.push(page);
 const objects=['<< /Type /Catalog /Pages 2 0 R >>','', '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'];const kids=[];for(let i=0;i<pages.length;i++){const pageId=objects.length+1,streamId=pageId+1;kids.push(`${pageId} 0 R`);const stream='0.1 0.55 0.5 RG 2 w 46 775 m 566 775 l S\n'+pages[i].join('\n')+`\nBT /F1 9 Tf 0.3 0.4 0.5 rg 46 28 Td (TrustChain | ${i+1} / ${pages.length}) Tj ET`;objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${streamId} 0 R >>`,`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);}objects[1]=`<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${pages.length} >>`;let pdf='%PDF-1.4\n', offsets=[0];objects.forEach((o,i)=>{offsets.push(pdf.length);pdf+=`${i+1} 0 obj\n${o}\nendobj\n`;});const x=pdf.length;pdf+=`xref\n0 ${offsets.length}\n0000000000 65535 f \n`+offsets.slice(1).map(o=>String(o).padStart(10,'0')+' 00000 n \n').join('')+`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${x}\n%%EOF\n`;return new TextEncoder().encode(pdf);
}
export function validReport(r){if(!r||typeof r!=='object'||(!r.image&&!r.url))return false;const num=x=>Number.isInteger(x)&&x>=0&&x<=100;const str=(x,n)=>typeof x==='string'&&x.length<=n;const findings=x=>Array.isArray(x)&&x.length<=20&&x.every(s=>str(s,300));if(r.image){const i=r.image;if(!/^[a-f0-9]{64}$/.test(i.hash)||!str(i.dimensions,50)||!(i.aiScore===null||num(i.aiScore))||!num(i.editScore)||!findings(i.findings)||!str(i.limits,700)||(i.model!==undefined&&!str(i.model,200)))return false;}if(r.url){const u=r.url;if(!str(u.subject,350)||!num(u.score)||!str(u.verdict,100)||!findings(u.findings)||!str(u.limits,700))return false;}return true;}

export const DETECTORS=['onnx-community/ai-image-detect-distilled-ONNX',MODEL];
export function modelScores(output){
 const rows=Array.isArray(output?.[0])?output[0]:output;
 if(!Array.isArray(rows))throw Error('Invalid classifier output');
 const ai=rows.find(v=>/^(fake|ai|ai.generated|artificial|synthetic|generated)$/i.test(String(v.label).trim()));
 const real=rows.find(v=>/^(real|human|authentic)$/i.test(String(v.label).trim()));
 if(!ai||!real||![ai.score,real.score].every(x=>Number.isFinite(x)&&x>=0&&x<=1)||ai.score+real.score<=0)throw Error('Unsupported classifier output');
 return clamp(100*ai.score/(ai.score+real.score));
}
export function imageVerdict(score){return score===null?'Inconclusive - model unavailable':score>=70?'Likely AI-generated':score<=30?'Likely real image':'Inconclusive - mixed model confidence';}
export async function persistRecord(store,record){
 const result=await store.setJSON(record.report.id,record,{onlyIfNew:true});
 if(result?.modified===false)throw Error('Certificate ID collision');
 const saved=await store.get(record.report.id,{type:'json',consistency:'strong'});
 if(!saved||saved.pdfHash!==record.pdfHash||saved.report?.id!==record.report.id)throw Error('Registry read-back verification failed');
 return saved;
}
