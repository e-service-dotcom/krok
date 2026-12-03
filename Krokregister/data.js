import {initialData} from './initial-data.js';
import {factory} from './factory.js';
export const baseHook=214, maxHook=999999, limit=10000, maxBytes=12*1024*1024;
export const fold=v=>String(v).normalize('NFD').replace(/\p{M}/gu,'').toLocaleLowerCase('nb-NO');
export const compact=v=>fold(v).replace(/[^\p{L}\p{N}]/gu,'');
const fields=['esNr','navn','regNr','krokNr'];
export const hookOK=n=>Number.isSafeInteger(n)&&n>=1&&n<=maxHook;
export function valid(v){
 if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).some(k=>!fields.includes(k)))throw Error('Ugyldige felt i kjøretøyoppføringen.');
 function str(k,title,max,optional=false){const a=v[k];if(a===undefined&&optional)return '';if(typeof a!=='string')throw Error(`${title} må være tekst.`);const b=a.trim().replace(/\s+/gu,' ');if((!b&&!optional)||b.length>max)throw Error(`Sjekk ${title} (maks ${max} tegn).`);return b;}
 const esNr=str('esNr','ES nr.',24),navn=str('navn','Navn/Type',100),regNr=str('regNr','Skiltnr.',24,true).toLocaleUpperCase('nb-NO'),krokNr=v.krokNr;
 if(!compact(esNr))throw Error('Ugyldig ES nr.');if(regNr&&(!compact(regNr)||regNr.length>24))throw Error('Ugyldig skiltnr.');if(!hookOK(krokNr))throw Error('Krok nr. må være et heltall fra 1 til 999 999.');return {esNr,navn,regNr,krokNr};
}
export function openDB(){return new Promise((ok,no)=>{const r=indexedDB.open('krokregister-ipad',1);let cause;r.onupgradeneeded=({oldVersion})=>{if(oldVersion!==0)return;try{const s=r.result.createObjectStore('vehicles',{autoIncrement:true});initialData.map(valid).forEach(v=>s.add(v));r.result.createObjectStore('settings').put(factory,'admin-pin');}catch(e){cause=e;r.transaction.abort();}};r.onerror=()=>no(cause||r.error);r.onblocked=()=>no(Error('Lukk andre vinduer med Krokregister.'));r.onsuccess=()=>{r.result.onversionchange=()=>r.result.close();ok(r.result);};});}
// Keep the v1.1.4 stores, keys and PIN verifier. Box capacity is an optional settings entry.
function tx(db,names,mode,fn){return new Promise((ok,no)=>{const t=db.transaction(names,mode);let value,cause;t.oncomplete=()=>ok(value);t.onabort=()=>no(cause||t.error||Error('Lagring avbrutt.'));try{fn(n=>t.objectStore(n),x=>{value=x;});}catch(e){cause=e;t.abort();}});}
export function list(db){return tx(db,'vehicles','readonly',(s,set)=>{const rows=[],r=s('vehicles').openCursor();r.onsuccess=()=>{const c=r.result;if(!c){set(rows);return;}rows.push({key:c.primaryKey,v:c.value});c.continue();};});}
export const setting=(db,k)=>tx(db,'settings','readonly',(s,set)=>{const r=s('settings').get(k);r.onsuccess=()=>set(r.result);});
export const putSetting=(db,k,v)=>tx(db,'settings','readwrite',s=>s('settings').put(v,k));
export function save(db,v,key,capacity){return tx(db,['vehicles','settings'],'readwrite',s=>{const out=valid(v);if(key===undefined)s('vehicles').add(out);else s('vehicles').put(out,key);s('settings').put(capacity,'hook-max');});}
export const remove=(db,key,capacity)=>tx(db,['vehicles','settings'],'readwrite',s=>{s('vehicles').delete(key);s('settings').put(capacity,'hook-max');});
export function restore(db,rows,capacity){const checked=rows.map(valid);return tx(db,['vehicles','settings'],'readwrite',s=>{const a=s('vehicles');a.clear();checked.forEach(v=>a.add(v));s('settings').put(capacity,'hook-max');});}
export const maxUsed=rows=>rows.reduce((m,r)=>Math.max(m,r.krokNr),0);
export function snapshot(rows,capacity){return {format:'krokregister-backup',version:1,exportedAt:new Date().toISOString(),hookMax:capacity,vehicles:rows.map(r=>r.v)};}
export function parse(text){let b;try{b=JSON.parse(text.replace(/^\uFEFF/u,''));}catch{throw Error('Filen inneholder ikke gyldig JSON.');}if(!b||!['krokregister-backup','kroklista-backup'].includes(b.format)||b.version!==1||typeof b.exportedAt!=='string'||!Number.isFinite(Date.parse(b.exportedAt))||!Array.isArray(b.vehicles)||b.vehicles.length>limit||(b.hookMax!==undefined&&!hookOK(b.hookMax)))throw Error('Ugyldig backupformat, dato, krokrekke eller antall.');const sets=[new Set(),new Set(),new Set()],repeat=[new Set(),new Set(),new Set()];const vehicles=b.vehicles.map((raw,i)=>{try{const v=valid(raw);[v.krokNr,compact(v.esNr),compact(v.regNr)].forEach((value,j)=>{if(value==='')return;if(sets[j].has(value))repeat[j].add(value);sets[j].add(value);});return v;}catch(e){throw Error(`Oppføring ${i+1}: ${e.message}`);}});return {vehicles,date:b.exportedAt,capacity:b.hookMax,duplicates:repeat.map(s=>s.size)};}
export function duplicates(rows,v,key){const others=rows.filter(r=>r.key!==key).map(r=>r.v);return [['Krok nr.',others.filter(x=>x.krokNr===v.krokNr)],['ES nr.',others.filter(x=>compact(x.esNr)===compact(v.esNr))],['Skiltnr.',v.regNr?others.filter(x=>compact(x.regNr)===compact(v.regNr)):[]]].filter(([,a])=>a.length);}
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
async function derive(pin,salt,iterations){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(pin),'PBKDF2',false,['deriveBits']);const bytes=Uint8Array.from(salt.match(/../gu),v=>parseInt(v,16));return hex(new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:bytes,iterations,hash:'SHA-256'},k,256)));}
export async function makePin(pin){const salt=hex(crypto.getRandomValues(new Uint8Array(16))),iterations=210000;return {salt,iterations,hash:await derive(pin,salt,iterations)};}
export const checkPin=async(pin,p)=>/^\d{4}$/u.test(pin)&&!!p&&(await derive(pin,p.salt,p.iterations))===p.hash;
