// Zcash's own Rust library: signature hashes for the two payments in make-vectors
use zcash_primitives::transaction::{EffectsOnly,TransactionData,TxVersion,sighash::{PrecomputedSighashData,SignableInput}};
use zcash_protocol::{consensus::{BlockHeight,BranchId},value::Zatoshis};
use zcash_transparent::{address::Script,bundle::{Bundle,EffectsOnly as TE,OutPoint,TxIn,TxOut},sighash::{SighashType,SignableInput as TS,TransparentSigningContext}};
fn main(){
  let a:Vec<String>=std::env::args().skip(1).collect(); // own script, then per payment: inputs; outputs as value:script,...
  let own=Script(zcash_script::script::Code(hex::decode(&a[0]).unwrap()));
  for p in &a[1..]{ let (n,outs)=p.split_once(';').unwrap(); let n:usize=n.parse().unwrap();
    let coins:Vec<_>=(0..n).map(|i|(OutPoint::new([i as u8+1;32],i as u32+2),TxOut::new(Zatoshis::from_u64(100000000+i as u64).unwrap(),own.clone()))).collect();
    let vin:Vec<TxIn<TE>>=coins.iter().map(|(o,_)|TxIn::from_parts(o.clone(),(),0xffffffff)).collect();
    let vout=outs.split(',').map(|o|{let (v,s)=o.split_once(':').unwrap();TxOut::new(Zatoshis::from_u64(v.parse().unwrap()).unwrap(),Script(zcash_script::script::Code(hex::decode(s).unwrap())))}).collect();
    let b=Bundle::from_legacy_parts(vin,vout,TE);
    let tx=TransactionData::<EffectsOnly>::from_parts(TxVersion::V5,BranchId::Nu7,0,BlockHeight::from_u32(3700000),Some(b),None,None,None).unwrap();
    let d=PrecomputedSighashData::new_zip244_with_context(tx,&(),&TransparentSigningContext::new(coins,vec![])).map_err(|_|"digest").unwrap();
    for i in 0..n{let s=TS::from_parts(d.tx().transparent_bundle().unwrap(),SighashType::ALL,i,&own,&own,Zatoshis::from_u64(100000000+i as u64).unwrap()).unwrap();
      println!("{}",hex::encode(d.signature_hash(&SignableInput::Transparent(s)).unwrap().as_ref() as &[u8;32]));}
  }
}
