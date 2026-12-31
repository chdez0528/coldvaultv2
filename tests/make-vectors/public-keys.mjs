import {createRequire} from 'module';import fs from 'fs';import crypto from 'crypto';const require=createRequire(import.meta.url);
const {secp,ed,H}=require('./common.cjs');import {ed25519} from '@noble/curves/ed25519.js';const hx=b=>Buffer.from(b).toString('hex');
const L=fs.readFileSync(new URL('../vectors.txt',import.meta.url),'utf8').split('\n');
const secpIds=new Set([5,8,12,17,19,24,23]);
L.forEach((l,i)=>{const f=l.split(' ');if(!+f[0]||[6,9,10,11,22].includes(+f[0]))return;const p=f[1].split('/').map(x=>+x>=H?+x-H:+x);
 let pub;if(secpIds.has(+f[0]))pub=secp('m/'+f[1].split('/').map(x=>+x>=H?(+x-H)+"'":x).join('/')).publicKey;else pub=ed25519.getPublicKey(ed(p));console.log(i+1,hx(pub));});
{const C=require('@emurgo/cardano-serialization-lib-nodejs');const s=crypto.pbkdf2Sync('abandon '.repeat(11)+'about','mnemonic',2048,64,'sha512');const cat=(...a)=>Buffer.concat(a.map(x=>typeof x==='number'?Buffer.from([x]):x));
 const cc=crypto.createHmac('sha256','ed25519 seed').update(cat(1,s)).digest();let d=s,i;for(;;){i=crypto.createHmac('sha512','ed25519 seed').update(d).digest();if(!(i[31]&0x20))break;d=i;}i[0]&=248;i[31]&=127;i[31]|=64;
 const pay=C.Bip32PrivateKey.from_bytes(cat(i,cc)).derive(1852+H).derive(1815+H).derive(H).derive(0).derive(0);const p=hx(pay.to_public().to_raw_key().as_bytes());L.forEach((l,i)=>{if(l.startsWith('22 '))console.log(i+1,p)});}
{const b=secp;for(const [n,p] of [[14,"m/84'/2'/0'"],[17,"m/44'/3'/0'"],[20,"m/44'/145'/0'"]]){const k=b(p);console.log(n,hx(k.publicKey)+hx(k.chainCode))}}
