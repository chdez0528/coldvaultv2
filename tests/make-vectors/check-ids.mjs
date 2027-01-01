// Prints the number each network's own software gives the finished payments in envelopes.txt,
// for the networks where that file has none: app/internal/chain compares its own with these.
//   npm install xrpl @stellar/stellar-base @aptos-labs/ts-sdk @polkadot/util-crypto @bitgo/utxo-lib kaspa-wasm
//   node check-ids.mjs ../vectors.txt ../envelopes.txt > ../ids.txt
import {createRequire} from 'module';import fs from 'fs';import {createHash} from 'crypto';const require=createRequire(process.cwd()+'/');
const hx=b=>Buffer.from(b).toString('hex'),un=h=>Buffer.from(h,'hex');
const V=fs.readFileSync(process.argv[2],'utf8').split('\n').map(l=>l.split(' '));
const C={
 5:e=>require('xrpl').hashes.hashSignedTx(hx(e).toUpperCase()),
 7(e,v){const S=require('@stellar/stellar-base');return hx(new S.Transaction(e.toString('base64'),v[3].startsWith('01')?S.Networks.TESTNET:S.Networks.PUBLIC).hash())},
 12:e=>createHash('sha256').update(e).digest('hex').toUpperCase(),
 14(e){const A=require('@aptos-labs/ts-sdk');const t=A.SignedTransaction.deserialize(new A.Deserializer(e));return A.generateUserTransactionHash({transaction:{rawTransaction:t.raw_txn},senderAuthenticator:new A.AccountAuthenticatorEd25519(t.authenticator.public_key,t.authenticator.signature)})},
 20:e=>require('@polkadot/util-crypto').blake2AsHex(e),
 23(e){const U=require('@bitgo/utxo-lib');return U.bitgo.ZcashTransaction.fromBuffer(e,false,'bigint',U.networks.zcash).getId()},
 24(e){const K=require('kaspa-wasm');const j=JSON.parse(e.toString());
  const t=new K.Transaction({version:0,lockTime:0n,gas:0n,payload:'',subnetworkId:j.subnetworkId,inputs:j.inputs.map(i=>({previousOutpoint:i.previousOutpoint,signatureScript:i.signatureScript,sequence:0n,sigOpCount:1})),
   outputs:j.outputs.map(o=>({value:BigInt(o.amount),scriptPublicKey:new K.ScriptPublicKey(0,o.scriptPublicKey.scriptPublicKey)}))});return t.finalize()},
};
for(const l of fs.readFileSync(process.argv[3],'utf8').trim().split('\n')){const [n,,env]=l.split(' '),v=V[n-1];if(C[v[0]])console.log(n,String(await C[v[0]](un(env),v)))}
