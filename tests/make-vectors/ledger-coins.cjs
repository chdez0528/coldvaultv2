const {seed,secp,ed,le,cat,H,emit}=require('./common.cjs');
const xrpl=require('ripple-binary-codec'),rk=require('ripple-keypairs'),X=require('xrpl');
const S=require('@stellar/stellar-base');
(async()=>{
{ // XRP
 const k=secp("m/44'/144'/0'/0/0"),pub=Buffer.from(k.publicKey).toString('hex').toUpperCase(),addr=rk.deriveAddress(pub);
 const to='rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',id=require('ripple-address-codec').decodeAccountID(to);
 for(const [tag,drops,fee] of [[12345,25000000n,12n],[undefined,1n,5000000n],[0,99999999999n,10n]]){
  const tx={TransactionType:'Payment',Account:addr,Destination:to,Amount:String(drops),Fee:String(fee),Sequence:77,LastLedgerSequence:90000000,Flags:0x80000000,SigningPubKey:pub};if(tag!==undefined)tx.DestinationTag=tag;
  const pre=Buffer.from(xrpl.encodeForSigning(tx),'hex');const der=rk.sign(pre.toString('hex'),'00'+Buffer.from(k.privateKey).toString('hex'));
  const d=Buffer.from(der,'hex');const rl=d[3],r=d.subarray(4,4+rl),s=d.subarray(6+rl);const p32=x=>{x=x[0]===0?x.subarray(1):x;return cat(Buffer.alloc(32-x.length),x)};
  emit(5,[44+H,144+H,H,0,0],addr,cat(tag!==undefined?1:0,id,le(tag||0,4),le(drops,8),le(fee,8),le(77,4),le(90000000,4)),cat(p32(r),p32(s)),pre);
 }}
{ // XLM
 const kp=S.Keypair.fromRawEd25519Seed(ed([44,148,0]));const to=S.Keypair.fromRawEd25519Seed(Buffer.alloc(32,9));
 const cases=[[0,0,S.Memo.none(),cat(0)],[0,0,S.Memo.text('invoice 7'),cat(1,9,Buffer.from('invoice 7'))],[1,1,S.Memo.id('18446744073709551615'),cat(2,le(18446744073709551615n,8))]];
 for(const [test,open,memo,mb] of cases){
  const net=test?S.Networks.TESTNET:S.Networks.PUBLIC,acct=new S.Account(kp.publicKey(),'184467440737');
  const tx=new S.TransactionBuilder(acct,{fee:'100',networkPassphrase:net,timebounds:{minTime:0,maxTime:1900000000}}).addMemo(memo).addOperation(open?S.Operation.createAccount({destination:to.publicKey(),startingBalance:'2.5'}):S.Operation.payment({destination:to.publicKey(),asset:S.Asset.native(),amount:'2.5'})).build();
  const sig=kp.sign(tx.hash());const env=tx.toEnvelope().toXDR();
  emit(7,[44+H,148+H,H],kp.publicKey(),cat(test,open,to.rawPublicKey(),le(25000000,8),le(100,4),le(184467440738n,8),le(1900000000,8),mb),sig,env.subarray(0,env.length-4));
 }}
{ // TRX
 const {TronWeb,utils}=require('tronweb');const k=secp("m/44'/195'/0'/0/0"),pk=Buffer.from(k.privateKey).toString('hex');
 const addr=TronWeb.address.fromPrivateKey(pk),me=TronWeb.address.toHex(addr),to='TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8',th=TronWeb.address.toHex(to);
 const base={ref_block_bytes:'a1b2',ref_block_hash:'0102030405060708',expiration:1800000060000,timestamp:1800000000000};
 const head=lim=>cat(Buffer.from('a1b20102030405060708','hex'),le(1800000060000,8),le(1800000000000,8),le(lim,8));
 for(const c of [0,1]){
  const usdt='TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',uh=TronWeb.address.toHex(usdt),amt=1234567890n;
  const data='a9059cbb'+th.slice(2).padStart(64,'0')+amt.toString(16).padStart(64,'0');
  const raw=c?{...base,fee_limit:30000000,contract:[{type:'TriggerSmartContract',parameter:{type_url:'type.googleapis.com/protocol.TriggerSmartContract',value:{owner_address:me,contract_address:uh,data}}}]}:{...base,contract:[{type:'TransferContract',parameter:{type_url:'type.googleapis.com/protocol.TransferContract',value:{owner_address:me,to_address:th,amount:5000001}}}]};
  const pb=utils.transaction.txJsonToPb({raw_data:raw}),hex=utils.transaction.txPbToRawDataHex(pb).toLowerCase().replace(/^0x/,''),id=utils.transaction.txPbToTxID(pb).replace(/^0x/,'');
  const sig=Buffer.from(utils.crypto.ECKeySign(Buffer.from(id,'hex'),Buffer.from(pk,'hex')).replace(/^0x/,''),'hex');
  emit(8,[44+H,195+H,H,0,0],addr,cat(head(c?30000000:0),c,Buffer.from(th.slice(2),'hex'),c?cat(Buffer.from(uh.slice(2),'hex'),Buffer.from(amt.toString(16).padStart(64,'0'),'hex')):le(5000001,8)),sig.subarray(0,64),Buffer.from(hex,'hex'));
 }}
})();
