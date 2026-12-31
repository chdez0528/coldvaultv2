const {mnemonicToSeedSync}=require('@scure/bip39');const {HDKey}=require('@scure/bip32');const {hmac}=require('@noble/hashes/hmac.js');const {sha512}=require('@noble/hashes/sha2.js');
const seed=mnemonicToSeedSync('abandon '.repeat(11)+'about');
const H=0x80000000,enc=s=>Buffer.from(s);
exports.seed=seed;
exports.secp=p=>HDKey.fromMasterSeed(seed).derive(p);
exports.ed=path=>{let I=hmac(sha512,enc('ed25519 seed'),seed);for(const i of path){const b=Buffer.alloc(4);b.writeUInt32BE((i+H)>>>0);I=hmac(sha512,I.slice(32),Buffer.concat([Buffer.from([0]),I.slice(0,32),b]));}return Buffer.from(I.slice(0,32));};
const le=(v,n)=>{const b=Buffer.alloc(n);v=BigInt(v);for(let i=0;i<n;i++){b[i]=Number(v&255n);v>>=8n;}return b;};
exports.le=le;exports.cat=(...a)=>Buffer.concat(a.map(x=>typeof x==='number'?Buffer.from([x]):Buffer.from(x)));
exports.H=H;
// out: id, path (44',slip', ...), address, request, signature, payment
exports.emit=(id,path,addr,req,sig,pay)=>console.log([id,path.map(x=>x>>>0).join('/'),addr,Buffer.from(req).toString('hex'),Buffer.from(sig).toString('hex'),Buffer.from(pay).toString('hex')].join(' '));
