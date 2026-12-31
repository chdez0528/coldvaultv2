import {createRequire} from 'module';const require=createRequire(import.meta.url);
const {secp,ed,le,cat,H,emit}=require('./common.cjs');
import {secp256k1,schnorr} from '@noble/curves/secp256k1.js';import {ed25519} from '@noble/curves/ed25519.js';import crypto from 'crypto';
const hx=b=>Buffer.from(b).toString('hex');
const run=async(n,f)=>{try{await f()}catch(e){console.error('!!',n,e.stack.split('\n').slice(0,4).join(' | '))}};
const words='abandon '.repeat(11)+'about';
await run('ton',async()=>{
 const T=await import('@ton/ton');const sk=ed([44,607,0]),pk=ed25519.getPublicKey(sk),full=Buffer.concat([Buffer.from(sk),Buffer.from(pk)]);
 const w=T.WalletContractV4.create({workchain:0,publicKey:Buffer.from(pk)});const me=w.address.toString({bounceable:false});
 console.error('ton code',w.init.code.hash().toString('hex'),w.init.code.toBoc({idx:false,crc32:false}).toString('hex').length,w.walletId, w.init.data.depth(), w.init.code.depth());
 for(const [seq,memo,b,v] of [[0,'',0,1500000000n],[77,'104857',1,2n**60n],[5,'x'.repeat(60),0,1n]]){
  const to=new T.Address(b?-1:0,Buffer.alloc(32,9));
  const inner=T.internal({to,value:v,bounce:!!b,body:memo?T.comment(memo):undefined});
  const c=w.createTransfer({seqno:seq,secretKey:full,sendMode:3,timeout:1900000000,messages:[inner]});
  const s=c.beginParse();const sig=s.loadBuffer(64);const signed=s.asCell();
  // our payment bytes: signed cell data then message cell data then comment text, each as the device writes them
  const msg=signed.refs[0],bits=x=>{const n=x.bits.length,o=Buffer.alloc(Math.ceil(n/8));for(let i=0;i<n;i++)if(x.bits.at(i))o[i>>3]|=128>>(i&7);if(n&7)o[n>>3]|=128>>(n&7);return o};
  emit(21,[44+H,607+H,H],me,cat(b?255:0,Buffer.alloc(32,9),b,le(v,8),le(seq,4),le(1900000000,4),memo.length,Buffer.from(memo)),sig,cat(bits(signed),bits(msg),memo&&msg.refs.length?bits(msg.refs[0]):Buffer.alloc(0)));
  console.error('refs',msg.refs.length,msg.bits.length);}});
await run('ada',async()=>{
 const C=require('@emurgo/cardano-serialization-lib-nodejs');
 const master=(w,pass)=>{const s=crypto.pbkdf2Sync(w,'mnemonic'+pass,2048,64,'sha512'),cc=crypto.createHmac('sha256','ed25519 seed').update(cat(1,s)).digest();
  let d=s,i;for(;;){i=crypto.createHmac('sha512','ed25519 seed').update(d).digest();if(!(i[31]&0x20))break;d=i;}i[0]&=248;i[31]&=127;i[31]|=64;return cat(i,cc);};
 if(hx(master('abandon '.repeat(23)+'art','foo'))!=='f053a1e752de5c26197b60f032a4809f08bb3e5d90484fe42024be31efcba7578d914d3ff992e21652fee6a4d99f6091006938fac2c0c0f9d2de0ba64b754e92a4f3723f23472077aa4cd4dd8a8a175dba07ea1852dad1cf268c61a2679c3890')throw Error('CIP-3 test data');
 const root=C.Bip32PrivateKey.from_bytes(master(words,''));const acc=root.derive(1852+H).derive(1815+H).derive(H);const pay=acc.derive(0).derive(0),st=acc.derive(2).derive(0);
 const cr=k=>C.Credential.from_keyhash(k.to_public().to_raw_key().hash());const A=C.BaseAddress.new(1,cr(pay),cr(st)).to_address();const me=A.to_bech32();
 const others=[C.BaseAddress.new(1,C.Credential.from_keyhash(C.Ed25519KeyHash.from_bytes(Buffer.alloc(28,5))),C.Credential.from_keyhash(C.Ed25519KeyHash.from_bytes(Buffer.alloc(28,6)))).to_address(),C.EnterpriseAddress.new(1,C.Credential.from_keyhash(C.Ed25519KeyHash.from_bytes(Buffer.alloc(28,5)))).to_address()];
 for(const [n,to] of others.entries()){const ins=C.TransactionInputs.new();const cnt=n?1:2;const raw=[];for(let k=0;k<cnt;k++){ins.add(C.TransactionInput.new(C.TransactionHash.from_bytes(Buffer.alloc(32,k+1)),k*300));raw.push(cat(Buffer.alloc(32,k+1),le(k*300,2)));}
  const outs=C.TransactionOutputs.new();outs.add(C.TransactionOutput.new(to,C.Value.new(C.BigNum.from_str('1500000'))));const ch=n?0:5000000000n;if(ch)outs.add(C.TransactionOutput.new(A,C.Value.new(C.BigNum.from_str(String(ch)))));
  const body=C.TransactionBody.new_tx_body(ins,outs,C.BigNum.from_str('170000'));body.set_ttl(C.BigNum.from_str('170000000'));const b=Buffer.from(body.to_bytes());
  const {blake2b}=require('@noble/hashes/blake2.js');const h=blake2b(b,{dkLen:32});const sig=pay.to_raw_key().sign(h).to_bytes();const tb=Buffer.from(to.to_bytes());
  emit(22,[1852+H,1815+H,H],me,cat(tb.length,tb,le(1500000,8),le(170000,8),le(170000000,8),le(ch||0,8),cnt,...raw),sig,b);console.error(hx(b).slice(0,40));}});
await run('kas',async()=>{
 const K=require('@kaspa/core-lib');await K.initRuntime();console.error(Object.keys(K).join(' ').slice(0,500));
 const k=secp("m/44'/111111'/0'/0/0");const kk=new K.PrivateKey(hx(k.privateKey),'kaspa');const addr=kk.toAddress('kaspa').toString();console.error(addr);
 for(const [n,change] of [[0,900000000],[1,0]]){const to=new K.PrivateKey(hx(Buffer.alloc(32,5)),'kaspa').toAddress('kaspa');const script=K.Script.buildPublicKeyHashOut(to).toHex(),mine=K.Script.buildPublicKeyHashOut(kk.toAddress('kaspa')).toHex();
  const amt=1000000000,fee=20000,v=amt-fee-change;
  const tx=new K.Transaction();tx.setVersion(0);tx.addInput(new K.Transaction.Input.PublicKeyHash({prevTxId:hx(Buffer.alloc(32,7)),outputIndex:3,script:'',sequenceNumber:0,output:new K.Transaction.Output({script:mine,satoshis:amt})}));
  tx.addOutput(new K.Transaction.Output({script,satoshis:v}));if(change)tx.addOutput(new K.Transaction.Output({script:mine,satoshis:change}));
  tx.nLockTime=0;const sh=K.Transaction.Sighash.sighash(tx,1,0,new K.Script(mine),K.crypto.BN.fromNumber(amt));console.error('sh',hx(sh),script,mine,to.toString());
  const kind=[[0,K.Script.buildPublicKeyHashOut(to)]];emit(24,[44+H,111111+H,H,0,0],addr,cat(0,Buffer.from(script,'hex').subarray(1,33),Buffer.alloc(32,7),le(3,4),le(amt,8),le(v,8),le(fee,8)),sh,cat(le(v,8),34,Buffer.from(script,'hex'),...(change?[le(change,8),34,Buffer.from(mine,'hex')]:[])));}
});
await run('zec',async()=>{
 const U=require('@bitgo/utxo-lib');const net=U.networks.zcash;const k=secp("m/44'/133'/0'/0/0");const pay=U.payments?U.payments.p2pkh({pubkey:Buffer.from(k.publicKey),network:net}):null;const addr=U.address.fromOutputScript(pay.output,net);
 const {ZcashTransaction}=U.bitgo;
 for(const [cnt,kind,change] of [[1,0,70000000n],[3,1,0n]]){const tx=new ZcashTransaction(net,undefined,'bigint');tx.version=5;tx.overwintered=1;tx.versionGroupId=0x26A7270A;tx.consensusBranchId=0x77190ad9;tx.expiryHeight=3700000;tx.locktime=0;
  const vals=[],raw=[];for(let i=0;i<cnt;i++){const v=100000000n+BigInt(i);vals.push(v);tx.addInput(Buffer.alloc(32,i+1),i+2,0xffffffff);raw.push(cat(Buffer.alloc(32,i+1),le(i+2,4),le(v,8)));}
  const h=Buffer.alloc(20,5);const out=(kind?U.payments.p2sh:U.payments.p2pkh)({hash:h,network:net}).output;const tot=vals.reduce((a,b)=>a+b),fee=15000n,v=tot-fee-change;tx.addOutput(out,v);if(change)tx.addOutput(pay.output,change);
  const os=[[out,v]];if(change)os.push([pay.output,change]);
  // BitGo's hash follows an old draft of ZIP-244, so the hashes come from Zcash's own Rust library (zcash-hashes/)
  const hashes=require('child_process').execFileSync(process.env.ZV,[hx(pay.output),cnt+';'+os.map(([s,x])=>x+':'+hx(s)).join(',')]).toString().trim().split('\n');
  const sigs=hashes.map(h=>secp256k1.sign(Buffer.from(h,'hex'),k.privateKey,{prehash:false,lowS:true}));
  const hd=cat(le(0x80000005n,4),le(0x26A7270An,4),le(0x77190ad9,4),le(0,4),le(3700000,4),os.length,...os.flatMap(([s,x])=>[le(x,8),s.length,s]));
  emit(23,[44+H,133+H,H,0,0],addr,cat(kind,h,le(v,8),le(fee,8),le(0x77190ad9,4),le(3700000,4),cnt,...raw),cat(k.publicKey,...sigs,hd),Buffer.alloc(0));}});
process.exit(0);
