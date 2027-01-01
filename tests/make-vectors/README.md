# Where tests/vectors.txt comes from

Each line is one payment made with the network's own published software, for the wallet
"abandon" (11 times) "about". `tests/run.sh` checks that the device gives the same address,
writes the same payment byte for byte, makes the same signature and shows the expected text.

    npm install @scure/bip32 @scure/bip39 @noble/curves @noble/hashes bs58 xrpl ripple-keypairs ripple-binary-codec \
      ripple-address-codec @stellar/stellar-base tronweb @solana/web3.js @solana/spl-token @bitgo/utxo-lib \
      @cosmjs/amino @cosmjs/encoding @cosmjs/proto-signing cosmjs-types near-api-js @aptos-labs/ts-sdk algosdk @mysten/sui @mysten/bcs \
      iso-filecoin @taquito/utils @taquito/local-forging @hashgraph/proto ethers @polkadot/types @polkadot/types-support \
      @ton/ton @ton/core @ton/crypto @emurgo/cardano-serialization-lib-nodejs @kaspa/core-lib
    (cd zcash-hashes && cargo build)
    ZV=zcash-hashes/target/debug/zv node other-coins.mjs      # and the other scripts

The last column, the text on the screen, was added from the device's own output after reading it.
Kaspa signatures contain randomness, so its line holds the hash that must be signed instead.
Zcash hashes come from the zcash_primitives crate. Cardano's master key follows CIP-3's Ledger
annex; the script first checks itself against that document's test data.

`tests/ids.txt` holds payments with the ID each network's own software gives them, for the apps, which work it out before
sending. `check-ids.mjs` makes it. `phone-core/testdata/ids.txt` is a copy.

`tests/envelopes.txt` holds the finished transactions the app broadcasts for the same payments: line number in
`vectors.txt`, public key (from `public-keys.mjs`), transaction, ID. To renew it:

    COLDVAULT_ENVELOPES=/tmp/envelopes.txt go test ./internal/chain -run Envelopes     # in app/
    node check-envelopes.mjs ../vectors.txt /tmp/envelopes.txt                          # each network's own software reads them

The checker decodes every transaction, compares its ID and verifies the signature where that software can.
