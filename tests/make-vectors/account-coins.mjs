import {createRequire} from 'module';const require=createRequire(import.meta.url);
const {secp,ed,le,cat,H,emit}=require('./common.cjs');
import {secp256k1} from '@noble/curves/secp256k1.js';import {ed25519} from '@noble/curves/ed25519.js';import {sha256} from '@noble/hashes/sha2.js';import {keccak_256} from '@noble/hashes/sha3.js';import {blake2b} from '@noble/hashes/blake2.js';
const hx=b=>Buffer.from(b).toString('hex'),S=(h,k)=>secp256k1.sign(h,k,{prehash:false,lowS:true});
const run=async(n,f)=>{try{await f()}catch(e){console.error('!!',n,e.stack.split('\n').slice(0,4).join(' | '))}};
await run('atom',async()=>{
 const {pubkeyToAddress,encodeSecp256k1Pubkey}=require('@cosmjs/amino');const P=require('@cosmjs/proto-signing');const {MsgSend}=require('cosmjs-types/cosmos/bank/v1beta1/tx');
 const k=secp("m/44'/118'/0'/0/0"),pub=encodeSecp256k1Pubkey(k.publicKey),addr=pubkeyToAddress(pub,'cosmos');const {toBech32}=require('@cosmjs/encoding');
 for(const [memo,seq,v] of [['104857',3n,1234567n],['',0n,1n]]){const to=Buffer.alloc(20,7),ta=toBech32('cosmos',to);
  const reg=new P.Registry([['/cosmos.bank.v1beta1.MsgSend',MsgSend]]);
  const body=reg.encode({typeUrl:'/cosmos.tx.v1beta1.TxBody',value:{messages:[{typeUrl:'/cosmos.bank.v1beta1.MsgSend',value:{fromAddress:addr,toAddress:ta,amount:[{denom:'uatom',amount:String(v)}]}}],memo}});
  const auth=P.makeAuthInfoBytes([{pubkey:P.encodePubkey(pub),sequence:Number(seq)}],[{denom:'uatom',amount:'2500'}],100000,undefined,undefined);
  const doc=P.makeSignBytes(P.makeSignDoc(body,auth,'cosmoshub-4',424242));
  emit(12,[44+H,118+H,H,0,0],addr,cat(to,le(v,8),le(2500,8),le(100000,8),le(424242,8),le(seq,8),memo.length,Buffer.from(memo)),S(sha256(doc),k.privateKey),doc);}});
await run('near',async()=>{
 const n=await import('near-api-js');const sk=ed([44,397,0]),pk=ed25519.getPublicKey(sk);const me=hx(pk);
 const kp=n.PublicKey.fromString('ed25519:'+n.baseEncode(pk));const amt=1234567890123456789012345n,bh=Buffer.alloc(32,6);
 const tx=n.createTransaction(me,kp,'alice.near',99n,[n.actions.transfer(amt)],bh);const enc=n.encodeTransaction(tx);
 emit(13,[44+H,397+H,H],me,cat(le(99,8),bh,le(amt,16),10,Buffer.from('alice.near')),ed25519.sign(sha256(enc),sk),enc);});
await run('apt',async()=>{
 const A=await import('@aptos-labs/ts-sdk');const sk=ed([44,637,0,0,0]);const ac=A.Account.fromPrivateKey({privateKey:new A.Ed25519PrivateKey(sk)});
 const to=Buffer.alloc(32,8);const pl=new A.TransactionPayloadEntryFunction(A.EntryFunction.build('0x1::aptos_account','transfer',[],[new A.AccountAddress(to),new A.U64(150000000n)]));
 const raw=new A.RawTransaction(ac.accountAddress,5n,pl,2000n,100n,1900000000n,new A.ChainId(1));const m=A.generateSigningMessageForTransaction({rawTransaction:raw});
 emit(14,[44+H,637+H,H,H,H],ac.accountAddress.toStringLong(),cat(1,to,le(150000000,8),le(5,8),le(2000,8),le(100,8),le(1900000000,8)),ed25519.sign(m,sk),m);});
await run('algo',async()=>{
 const A=await import('algosdk');const a=A.default||A;const sk=ed([44,283,0,0,0]),pk=ed25519.getPublicKey(sk);const addr=new A.Address(pk).toString(),to=Buffer.alloc(32,4);
 for(const [test,note] of [[0,''],[1,'hello']]){const gh=Buffer.from(test?'SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=':'wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=','base64');
 const tx=A.makePaymentTxnWithSuggestedParamsFromObject({sender:addr,receiver:new A.Address(to).toString(),amount:1500000,note:note?new Uint8Array(Buffer.from(note)):undefined,suggestedParams:{fee:1000,flatFee:true,firstValid:50000000,lastValid:50001000,genesisHash:new Uint8Array(gh),minFee:1000}});
 const m=tx.bytesToSign();emit(15,[44+H,283+H,H,H,H],addr,cat(test,to,le(1500000,8),le(1000,8),le(50000000,8),le(50001000,8),note.length,Buffer.from(note)),ed25519.sign(m,sk),m);}});
await run('sui',async()=>{
 const {Transaction}=await import('@mysten/sui/transactions');const {Ed25519Keypair}=await import('@mysten/sui/keypairs/ed25519');const {toBase58}=await import('@mysten/bcs');
 const sk=ed([44,784,0,0,0]);const kp=Ed25519Keypair.fromSecretKey(sk);const me=kp.toSuiAddress(),to=Buffer.alloc(32,3);
 const t=new Transaction();t.setSender(me);const [c]=t.splitCoins(t.gas,[1500000000]);t.transferObjects([c],'0x'+hx(to));t.setGasPrice(750);t.setGasBudget(5000000);
 t.setGasPayment([1,2].map(i=>({objectId:'0x'+hx(Buffer.alloc(32,i)),version:String(400000000+i),digest:toBase58(Buffer.alloc(32,i+10))})));
 const b=await t.build();const m=cat(0,0,0,b);const obs=[1,2].map(i=>cat(Buffer.alloc(32,i),le(400000000+i,8),Buffer.alloc(32,i+10)));
 emit(16,[44+H,784+H,H,H,H],me,cat(to,le(1500000000,8),le(750,8),le(5000000,8),2,...obs),ed25519.sign(blake2b(m,{dkLen:32}),sk),m);
 const sg=await kp.signTransaction(b);if(hx(Buffer.from(sg.signature,'base64').subarray(1,65))!==hx(ed25519.sign(blake2b(m,{dkLen:32}),sk)))throw Error('sig');});
await run('fil',async()=>{
 const M=await import('iso-filecoin/message');const Ad=await import('iso-filecoin/address');const Wa=await import('iso-filecoin/wallet');
 const k=secp("m/44'/461'/0'/0/0");const acc=Wa.accountFromPrivateKey(k.privateKey,'SECP256K1','mainnet');const me=acc.address.toString();
 const f3='f3vvmn62lofvhjd2ugzca6sof2j2ubwok6cj4xxbfzz4yuxfkgobpihhd2thlanmsh3w2ptld2gqkn2jvlss4a';
 const f4=Ad.from('0xd388ab098ed3e84c0d808776440b48f685198498','mainnet').toString();
 for(const to of ['f1abjxfbp274xpdqcpuaykwkfb43omjotacm2p3za',f3,f4]){const a=Ad.from(to,'mainnet');
 const m=new M.Message({version:0,to,from:me,nonce:7,value:'1500000000000000001',gasLimit:2100000,gasFeeCap:'150000',gasPremium:'100000',method:0,params:''});
 const ser=m.serialize();const cid=cat(Buffer.from('0171a0e40220','hex'),blake2b(ser,{dkLen:32}));const tb=Buffer.from(a.toBytes());
 emit(17,[44+H,461+H,H,0,0],me,cat(tb.length,tb,le(7,8),le(1500000000000000001n,16),le(2100000,8),le(150000,8),le(100000,8)),S(blake2b(cid,{dkLen:32}),k.privateKey),ser);
 const s2=Wa.signMessage(k.privateKey,'SECP256K1',m);if(hx(s2.data).slice(0,128)!==hx(S(blake2b(cid,{dkLen:32}),k.privateKey)))throw Error('sig differs');}});
await run('xtz',async()=>{
 const {LocalForger}=require('@taquito/local-forging');const {b58Encode,PrefixV2,encodeKey}=require('@taquito/utils');const U=require('@taquito/utils');
 const sk=ed([44,1729,0,0]),pk=ed25519.getPublicKey(sk);const pkh=U.b58Encode(blake2b(pk,{dkLen:20}),U.PrefixV2.Ed25519PublicKeyHash),pub=U.b58Encode(pk,U.PrefixV2.Ed25519PublicKey);const br=Buffer.alloc(32,2),branch=U.b58Encode(br,U.PrefixV2.BlockHash);
 const dests=[['tz1',U.PrefixV2.Ed25519PublicKeyHash,cat(0,0,Buffer.alloc(20,9))],['KT1',U.PrefixV2.ContractHash,cat(1,Buffer.alloc(20,9),0)],['tz4',U.PrefixV2.BLS12_381PublicKeyHash,cat(0,3,Buffer.alloc(20,9))]];
 for(const [i,[n,p,d]] of dests.entries()){const rev=i===0,store=i===0?257:0;const to=U.b58Encode(Buffer.alloc(20,9),p);
 const contents=[];let c=1000;if(rev)contents.push({kind:'reveal',source:pkh,fee:'400',counter:String(c++),gas_limit:'1100',storage_limit:'0',public_key:pub});
 contents.push({kind:'transaction',source:pkh,fee:'600',counter:String(c),gas_limit:'2200',storage_limit:String(store),amount:'1500000',destination:to});
 const hex=await new LocalForger().forge({branch,contents});const m=cat(3,Buffer.from(hex,'hex'));
 emit(18,[44+H,1729+H,H,H],pkh,cat(br,rev?1:0,le(rev?400:0,8),le(rev?1100:0,8),le(1000,8),le(600,8),le(2200,8),le(store,8),le(1500000,8),d),ed25519.sign(blake2b(m,{dkLen:32}),sk),m);}});
await run('hbar',async()=>{
 const {proto}=require('@hashgraph/proto');const {ethers}=require('ethers');const k=secp("m/44'/3030'/0'/0/0");const L=n=>require('long').fromString(String(n));
 for(const memo of ['','77001']){const b=proto.TransactionBody.encode({transactionID:{transactionValidStart:{seconds:L(1900000000),nanos:123},accountID:{accountNum:L(1234567)}},nodeAccountID:{accountNum:L(5)},transactionFee:L(100000000),transactionValidDuration:{seconds:L(120)},...(memo?{memo}:{}),cryptoTransfer:{transfers:{accountAmounts:[{accountID:{accountNum:L(1234567)},amount:L(-150000000)},{accountID:{accountNum:L(800)},amount:L(150000000)}]}}}).finish();
 emit(19,[44+H,3030+H,H,0,0],ethers.computeAddress('0x'+hx(k.privateKey)),cat(le(1234567,8),le(800,8),le(150000000,8),le(5,8),le(1900000000,8),le(123,4),le(100000000,8),memo.length,Buffer.from(memo)),S(keccak_256(b),k.privateKey),b);}});
await run('dot',async()=>{
 const {TypeRegistry,Metadata,GenericExtrinsicPayload}=require('@polkadot/types');const meta=require('@polkadot/types-support/metadata/v15/asset-hub-polkadot-hex').default,ver=require('@polkadot/types-support/metadata/v15/asset-hub-polkadot-ver').default;const {encodeAddress}=require('@polkadot/util-crypto');const {expandMetadata}=require('@polkadot/types');
 const r=new TypeRegistry();const md=new Metadata(r,'0x'+meta.slice(meta.indexOf('6d657461')));r.setMetadata(md);console.error('dot spec',JSON.stringify(ver).slice(0,160),r.signedExtensions);
 const sk=ed([44,354,0,0,0]),pk=ed25519.getPublicKey(sk),to=Buffer.alloc(32,6),bh=Buffer.alloc(32,2);const {tx}=expandMetadata(r,md);
 for(const v of [15000000000n,20000000000000n]){const call=tx.balances.transferKeepAlive('0x'+hx(to),v);
 const era=r.createType('ExtrinsicEra',{current:12345678,period:64});const p=r.createType('ExtrinsicPayload',{method:call.toHex(),era:era.toHex(),nonce:300,tip:0,assetId:null,mode:0,metadataHash:null,specVersion:2000004,transactionVersion:15,genesisHash:'0x68d56f15f85d3136970ec16946040bc1752654e906147f7e43e9d539d7c3de2f',blockHash:'0x'+hx(bh)},{version:4});
 const m=Buffer.from(p.toU8a({method:true}));emit(20,[44+H,354+H,H,H,H],encodeAddress(pk,0),cat(to,le(v,8),Buffer.from(era.toU8a()),le(300,4),le(2000004,4),le(15,4),bh),ed25519.sign(m,sk),m);}});
process.exit(0);
