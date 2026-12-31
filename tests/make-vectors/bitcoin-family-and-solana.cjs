const {seed,secp,ed,le,cat,H,emit}=require('./common.cjs');
const W=require('@solana/web3.js'),T=require('@solana/spl-token');
(async()=>{
{ const kp=W.Keypair.fromSeed(ed([44,501,0,0])),to=W.Keypair.fromSeed(Buffer.alloc(32,5)).publicKey;
 const cases=[['EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',6,0,1],['Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',6,0,0],['11111111111111111111111111111115',9,1,1]];
 for(const [mint,dec,prog,open] of cases){
  const m=new W.PublicKey(mint),p=prog?T.TOKEN_2022_PROGRAM_ID:T.TOKEN_PROGRAM_ID;
  const a=T.getAssociatedTokenAddressSync(m,kp.publicKey,false,p),b=T.getAssociatedTokenAddressSync(m,to,false,p),bh=W.Keypair.fromSeed(Buffer.alloc(32,6)).publicKey;
  const keys=[kp.publicKey,a,b,m,p];const idx=open?[...keys,to,W.SystemProgram.programId,T.ASSOCIATED_TOKEN_PROGRAM_ID]:keys;
  // same instructions as the official library, compiled in our account order
  const ixs=[];if(open)ixs.push(T.createAssociatedTokenAccountIdempotentInstruction(kp.publicKey,b,to,m,p));ixs.push(T.createTransferCheckedInstruction(a,m,b,kp.publicKey,1500000n,dec,[],p));
  const f=k=>{const i=idx.findIndex(x=>x.equals(k));if(i<0)throw 1;return i;};
  const msg=new W.Message({header:{numRequiredSignatures:1,numReadonlySignedAccounts:0,numReadonlyUnsignedAccounts:idx.length-3},accountKeys:idx.map(x=>x.toBase58()),recentBlockhash:bh.toBase58(),instructions:ixs.map(i=>({programIdIndex:f(i.programId),accounts:i.keys.map(k=>f(k.pubkey)),data:W.PublicKey?require('bs58').default?require('bs58').default.encode(i.data):require('bs58').encode(i.data):0}))});
  // the library's own compiler must give the same roles
  const own=new W.Transaction({feePayer:kp.publicKey,recentBlockhash:bh.toBase58()}).add(...ixs).compileMessage();
  if(JSON.stringify(own.header)!==JSON.stringify(msg.header)||own.accountKeys.length!==msg.accountKeys.length)throw new Error('roles differ '+JSON.stringify([own.header,msg.header]));
  for(let i=0;i<own.accountKeys.length;i++)if(own.isAccountWritable(i)!==msg.isAccountWritable(idx.findIndex(k=>k.equals(own.accountKeys[i]))))throw new Error('writable differs');
  const raw=msg.serialize(),sig=require('@noble/curves/ed25519.js').ed25519.sign(raw,ed([44,501,0,0]));
  emit(9,[44+H,501+H,H,H],kp.publicKey.toBase58(),cat(prog,open,to.toBuffer(),m.toBuffer(),le(1500000,8),dec,bh.toBuffer()),sig,raw);
 }}
// UTXO coins, against BitGo's library
const U=require('@bitgo/utxo-lib');
const specs=[[6,'litecoin',84,2],[10,'dogecoin',44,3],[11,'bitcoincash',44,145]];
for(const [id,name,purp,slip] of specs){
 const net=U.networks[name],leaf=(c,i)=>secp(`m/${purp}'/${slip}'/0'/${c}/${i}`);
 const pay=k=>purp===84?U.payments.p2wpkh({pubkey:Buffer.from(k.publicKey),network:net}):U.payments.p2pkh({pubkey:Buffer.from(k.publicKey),network:net});
 const k0=leaf(0,5),k1=leaf(1,9),ch=leaf(1,3);
 const prev=new U.Transaction();prev.version=1;prev.addInput(Buffer.alloc(32,9),1,0xffffffff,Buffer.alloc(107,3));prev.addOutput(pay(k0).output,100000000);prev.addOutput(pay(k1).output,50000000);
 const pb=prev.toBuffer(),txid=prev.getHash();
 const dest=purp===84?U.payments.p2sh({hash:Buffer.alloc(20,7),network:net}).output:U.payments.p2pkh({hash:Buffer.alloc(20,8),network:net}).output;
 const tx=id===11?new U.bitgo.UtxoTransaction(net):new U.bitgo.UtxoTransaction(net);tx.version=2;
 tx.addInput(txid,0,0xfffffffd);tx.addInput(txid,1,0xfffffffd);tx.addOutput(dest,120000000);tx.addOutput(pay(ch).output,29900000);
 const secpC=require('@noble/curves/secp256k1.js').secp256k1;let sigs=[];
 [[k0,100000000],[k1,50000000]].forEach(([k,v],i)=>{const code=U.payments.p2pkh({pubkey:Buffer.from(k.publicKey),network:net}).output;
  const ht=id===11?0x41:1;const h=purp===84?tx.hashForWitnessV0(i,code,v,ht):tx.hashForSignatureByNetwork(i,code,v,ht);
  sigs.push(Buffer.from(k.publicKey),Buffer.from(secpC.sign(h,k.privateKey,{prehash:false,lowS:true})));});
 const req=cat(1,2,txid,le(0,4),0,le(5,4),txid,le(1,4),1,le(9,4),2,le(120000000,8),0,dest.length,dest,le(29900000,8),1,le(3,4));
 console.log('prev 0 '+pb.toString('hex'));console.log('prev 1 '+pb.toString('hex'));
 let addr=purp===84?pay(leaf(0,0)).address:U.address.fromOutputScript(pay(leaf(0,0)).output,net);if(id===11)addr=U.addressFormat.toCanonicalFormat?U.addressFormat.fromOutputScriptWithFormat(pay(leaf(0,0)).output,'cashaddr',net):addr;
 emit(id,[purp+H,slip+H,H],addr,req,Buffer.concat(sigs),[]);
}
})().catch(e=>{console.error(e);process.exit(1)});
