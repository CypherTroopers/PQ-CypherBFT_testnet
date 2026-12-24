# PQ-CypherBFT testnet

**Network and Chain ID 1616666 · BFT · [Explorer](https://exp.funoncypherium.org/)**

## Run a miner on Linux

Use one Debian or Ubuntu x86-64 server per node. You need a reachable public IPv4
and a user with sudo access or root. Install Git and CA certificates first if
needed. Run the following as the same user who will run PM2.

### 1. Build

```bash
git clone --branch PQ-CypherBFTquadruple --single-branch https://github.com/CypherTroopers/PQ-CypherBFT_testnet.git "$HOME/PQ-CypherBFT_testnet" &&
cd "$HOME/PQ-CypherBFT_testnet" &&
./update.sh &&
export PATH="/usr/local/go/bin:/usr/local/bin:${CARGO_HOME:-$HOME/.cargo}/bin:$PATH" &&
make cypher
```

[update.sh](update.sh) installs or updates system packages, Go, Node.js, npm and
PM2. It installs Rust and Cargo for the invoking user. Keep both `build/bin/cypher`
and `build/bin/qc` in place. Run the remaining commands from this repository.

### 2. Choose one PM2 role

| Role | Start once | PM2 name |
| --- | --- | --- |
| Local miner | `./start-miner.sh` | `cypher-miner` |
| Miner with public HTTP RPC | `./start-rpc-miner.sh` | `cypher-rpc-miner` |

- Allow TCP and UDP **30303** for peers and UDP **7012** for QUIC (base 7002 + 10).
  Behind NAT, forward the same ports. Only the RPC role needs TCP **8000**.
- To set your advertised IPv4 yourself, export `NODE_IP` before launch.
  Otherwise the launcher requests it from `https://ifconfig.io`.
- On first start, the launcher initializes `$HOME/chaindb-1616666` from the
  bundled `genesis.json`. To use another directory, export `CYPHER_DATADIR`
  before launch. Use only a database for this exact genesis. The two roles
  share the same data and wallets. `./start-miner.sh --setup-only` prepares
  the directory without starting PM2 or the node.
- Both roles load [bft-peers.toml](bft-peers.toml) with `--config`. Its single
  public P2P node is also the discovery v4/v5 bootstrap node. If the seed is
  offline and you have no saved peers, ask the operator for a reachable enode
  and use `admin.addPeer("enode://…")` over IPC.

**Public RPC** exposes HTTP on all IPv4 interfaces at port 8000 after checking
the chain ID, network ID and both genesis hashes. The gateway allows selected
calls including `eth_BFTsupply`, `eth_sendRawTransaction`, `eth_getTransactionReceipt`
and `eth_getBlockReceipts`. It limits requests
to 1 MiB and responses to 32 MiB. A batch of up to 20 requests shares the
same response limit. Use `eth_getBlockByNumber` with `false` to fetch only
transaction hashes when reading many blocks. The gateway accepts the
advertised IPv4 or a local Host header. Keep the node backend on
`127.0.0.1:18545` and use local IPC for administration. For HTTPS, put a
reverse proxy in front of the gateway and forward the Host `127.0.0.1:8000`.

### 3. Sync and start mining

Check `pm2 status`. Both roles use the same local IPC console. If you set
`CYPHER_DATADIR` at launch, export the same value in this shell before attaching.

```bash
./atach.sh
```

Run these commands one at a time at the IPC prompt.

```javascript
net.peerCount
eth.syncing
eth.blockNumber
eth.keyBlockNumber
```

Wait for at least one peer, `eth.syncing` to return `false` and block heights
to catch up with the explorer. Then run

```javascript
miner.start()
miner.status()
```

Create or select a local ML-DSA-44 mining wallet. Enter a separate EVM reward
address you control and confirm both addresses. Enter the passphrase only at
the hidden prompts. Back up the encrypted `keystore/pq/*.pq` file and keep its
passphrase separately. See [mining and rewards](#newchain-mining-and-rewards)
and [committee eligibility](#trusted-pq-mining-wallets).

Type `exit` to leave IPC. Use `pm2 logs cypher-miner --lines 30 --nostream`
to check logs, or substitute `cypher-rpc-miner`. A PM2 restart restarts the
node with its stored environment. Repeat step 3 with your existing wallet to
resume mining. To change roles, remove the old PM2 entry first with
`pm2 delete cypher-miner` or `pm2 delete cypher-rpc-miner`. This preserves
the database and keys. Check committee availability before stopping a validator.

## Network and toolchain details

The module requires [Go 1.27.5](https://go.dev/dl/) or newer. With
`GOTOOLCHAIN=auto`, run `go version` in the repository to select the required
toolchain before building. By default, the node advertises eth/66–69 and
negotiates the highest version shared with each peer on connection. Restart all
nodes with the updated binary. Use `--networkid 1616666` for Newchain.
Old eth/63–64 peers cannot connect to the default configuration.

From genesis, Newchain requires TLS 1.3 with X25519MLKEM768 for every
inbound and outbound RLPx TCP connection, including static peers. The node
checks the ML-DSA-44 transport certificate against the genesis hash and the
existing secp256k1 enode identity authenticated by RLPx. Upgrade validators
and Common nodes together. Connections to older binaries fail without a
fallback. UDP discovery v4/v5 and migration networks keep their wire formats.

Discovery v4 and v5 share the P2P UDP port by default. Allow inbound
and outbound UDP for discovery and TCP on the same port for peer connections.
When running several nodes, use a unique data directory and P2P port for
each. Check the advertised IP and port with `admin.nodeInfo.enode`.
The `cypher` flags `--discovery.v4=false` and `--discovery.v5=false`
disable individual discovery protocols. `--nodiscover` disables both.

Newchain uses chain ID 1616666 and the native test currency **BFT** (18 decimals).
One BFT equals 10^18 wei. Initialize a fresh data directory with the
bundled [PQ genesis](#prepare-the-pq-genesis). It contains the 7 founding
ML-DSA-44 public keys and their EVM reward addresses.
All scheduled execution upgrades through Osaka,
including EIP-2565 and fixed-price transfers, are active at block 0.
Genesis includes the London base fee and the Prague history contract.
Blob transactions and Amsterdam remain disabled. The old 16166 database
and its checkpoints belong to a different chain.

The new genesis uses `txTimeMillis: true`. The JSON timestamp and signed
transaction headers use Unix milliseconds. Key blocks use seconds from
genesis. The EVM and standard RPC `timestamp` use Unix seconds, including
traces, simulated calls and new-head notifications. Use `timestampMs` for
the precise transaction header time. A trace `blockOverrides.time` is
already in seconds. Use a fresh database for this genesis. Do not mix
nodes initialized with the earlier Newchain genesis.

### EIP-7851 and EIP-8151 at genesis

The execution engine uses [Geth v1.17.12](https://github.com/ethereum/go-ethereum/releases/tag/v1.17.12).
Newchain (1616666) activates both EIPs at transaction block 0. The built-in
schedule and the bundled `genesis.json` both set `selfDelegationBlock` to 0.
Rebuild with `make cypher` and initialize a fresh database on each node.
The node rejects databases initialized with the earlier, unscheduled rules.
Coordinate the reset before connecting to peers. The genesis hashes and fork
ID are unchanged, so the handshake cannot distinguish these rules from the
previous release.

For a new data directory, use `./start-miner.sh --setup-only`. If you already
removed only `cypher/chaindata` and kept `cypher/nodekey`, the launcher will
refuse to overwrite the incomplete directory. Keep the node stopped and run
the following from the updated checkout with the original data directory.
Keep `keystore/` and `cypher/nodekey` in place.

```bash
data=${CYPHER_DATADIR:-"$HOME/chaindb-1616666"}
test -s "$data/cypher/nodekey" && test ! -e "$data/cypher/chaindata" &&
  ./build/bin/cypher --datadir "$data" init ./genesis.json
```

* [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851) adds `SETSELFDELEGATE`
  (`0xa7`). In this release it runs in an already delegated account, typically
  bootstrapped with EIP-7702. A successful transaction installs the selected
  delegation at the same address and permanently disables transactions and
  EIP-7702 authorizations signed by the original ECDSA key. Ensure the target
  implements authorization and recovery before using it. Activation alone
  leaves accounts unchanged and does not register a PQ key.
* [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151) makes `ecrecover` check
  the recovered account. Empty code and EIP-7702 delegations remain eligible.
  Other code needs a matching approval in that account's transient storage for
  this input and transaction. Recovery costs 3,000 gas plus 3,100 (cold) or
  200 (warm) when an address is recovered.

These are the rules in the pinned release. Later draft changes, including
delegation during contract creation and a 2,800 gas base price, are outside
this implementation. Amsterdam stays disabled.

### Keep a MetaMask address and switch to PQ signing on the testnet

The bundled testnet genesis enables Set-key at block 0. A user with a funded, code-free
ECDSA account can register one of the ten PQ keys at the **same address**.
Registration consumes gas and advances the nonce. The account keeps its
balance, tokens and address-based permissions. **Existing token approvals
stay active.** Review them before registering a key.

The [default account in the EIP-8141 draft](https://eips.ethereum.org/EIPS/eip-8141#backwards-compatibility)
has a 23-byte delegation indicator. The trial follows this behavior. Standard
ERC-721 and ERC-1155 safe transfers **to** a migrated address revert because
the account cannot acknowledge receipt. The account can still send NFTs it
already owns. It cannot answer ERC-1271 signature checks. Test contracts
that require an address without code or use ECDSA permits separately.

1. In [PQ Wallet](https://wallet.funoncypherium.org/#set-key), select **Keep my MetaMask address** or open the
   wallet at `#set-key`. Select the test network before connecting the
   account. MetaMask may ask separately for network and site permissions.
2. Select a PQ scheme. Create a new backup password, download the encrypted
   JSON and reopen it to verify the new key. Never enter your MetaMask
   password, private key or recovery phrase on this page.
3. Check the address, scheme, key fingerprint, fee and deadline. Approve
   one `SetAccountKey` request in MetaMask. If MetaMask reports error 4100,
   check the account and network in the site's MetaMask permissions.
   The wallet verifies the receipt and on-chain key before opening the
   account. If confirmation is pending, keep the backup and use
   **Check registration** before signing again.
4. Restore the Set-key backup in PQ Wallet for future BFT transfers and
   contract calls. Only the registered PQ key signs them. The original
   ECDSA key **cannot send transactions or restore access** after registration.
   The trial does not support direct contract creation from a migrated account.

Both `setKeyBlock` and `metaMaskSetKeyBlock` are zero in the testnet
genesis. Every peer must use the same settings. The wallet verifies the
genesis and the Set-key profile on both RPCs. For an isolated trial, use
fresh data directories, a separate browser profile and disposable accounts.
Keep the trial disconnected from the public network.

Build a separate copy of the wallet for a restricted local RPC exposing
the same methods as `start-rpc-miner.sh`. Serve only `build/bin/pq-wallet/`
on `127.0.0.1`. Select that RPC in MetaMask. For example, with RPC on port
8000 and the wallet on 8181, run the commands below in the isolated checkout
and open `http://127.0.0.1:8181/#set-key`. The commands only build and serve
the wallet. Registration requires a funded test account and a trial network
producing blocks.

```sh
BFT_WALLET_TRIAL_RPC=http://127.0.0.1:8000/ make pq-wallet
python3 -m http.server 8181 --bind 127.0.0.1 --directory build/bin/pq-wallet
```

`setKeyBlock` enables a restricted type `0x06` profile of the
[EIP-8141 Set-key operation](https://eips.ethereum.org/EIPS/eip-8141#set-key-operation).
It accepts a current and a new proof for a key change, or a single current
PQ proof for a call. It uses Newchain gas and receipt rules. Full frame
execution, sponsorship and batching are out of scope. The additional
`metaMaskSetKeyBlock` enables a **Newchain-only** EIP-712 verifier for the
first registration. The wallet uses
[`eth_signTypedData_v4`](https://docs.metamask.io/metamask-connect/evm/guides/sign-data/).
Both signatures bind the account, nonce, fee, deadline and new key. The
wallet allows 15 minutes for inclusion, with an 80,000 gas limit. At 1 gwei
the maximum registration fee is 0.00008 BFT. Subsequent simple transfers
use the fixed fee of the PQ key that signs each transfer.

Native PQ testnet accounts
--

Use [PQ Wallet](https://wallet.funoncypherium.org/) to create a spending
account with a single signature. MetaMask is optional. Its existing ECDSA
accounts keep their addresses and signing flow. Each new wallet has a separate
20-byte address, balance and nonce on the same ledger. A transaction uses
the sender's signature. The recipient can use any supported account type.

1. Choose a scheme and a new test-only password. Save the encrypted JSON
   backup and keep its password separately. You can also choose **Reveal
   private key** and copy your BFT testnet key. Test recovery before sending
   funds. Never enter a MetaMask key, recovery phrase or validator password.
2. Select **Receive** and copy the address. Send test BFT to it on network
   1616666 from any compatible wallet. **Connect MetaMask** is a shortcut for
   this step. No registration, bridge or second wallet signature is required.
3. Select **Send**, check the recipient and fee, then sign locally. Keep
   enough test BFT for the amount plus your signing scheme's transfer fee.
   Wait for a receipt before treating a transfer as final.
4. Under **Contracts**, deploy creation bytecode, execute a call or read the
   return data. The sample counter starts at zero. Call it with `0x01` to
   increment it and read it with empty data. Ordinary EVM gas rules apply.
5. Use **Add wallet** to open another account. Choose **Close all** or reload
   to clear the session. The tab locks after five minutes of inactivity or
   30 seconds in the background. Reopen it with your backup or testnet key.
   A newly created encrypted backup can still be saved from the lock screen.

### Recover a testnet wallet

Select **Restore from backup** and choose one of the following options.

- **JSON file** opens an existing encrypted backup with its password.
  To export the key, choose **Private key** under the account card, enter
  the password again, then select **Reveal private key**.
- **Private key** opens a wallet with its BFT key alone. The prefix selects
  one of the ten PQ signature schemes. The checksum catches copying mistakes.
  Verify the recovered address. This tab can sign after you review and
  confirm a transaction. To reveal an imported key or turn it into an
  encrypted JSON backup, enter the same BFT private key again. Choose
  **Backup** and set a new password to require it for signing in this tab.

Anyone with the private key can spend the test BFT even after a password
change. The key contains the original seed in a testnet-specific format.
Keep the full string including its prefix and checksum. The display closes
after 30 seconds or when the window loses focus. Clipboard history and
synced devices may retain copies. Never share the key or paste it into chat.

This is an experimental testnet. Browser signing relies on the code served
by the site and the device. Generate fresh test keys only. The browser
worker encrypts a local backup with PBKDF2-SHA256 and AES-256-GCM. A private
key import uses a temporary non-exportable encryption key in the tab.
The RPC receives public addresses for queries and signed transactions
through `eth_sendRawTransaction`. It never needs a seed, password or key file.

| Sender | Transaction type | Public key bytes | Signature bytes | Reference bytes | Transfer gas | Fee (BFT) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| MetaMask / ECDSA | Existing Ethereum formats | Recovered | Existing encoding | 112 | 21,000 | 0.000021000 |
| ML-DSA-44 | `0x44` | 1,312 | 2,420 | 3,786 | 709,875 | 0.000709875 |
| ML-DSA-65 | `0x4c` | 1,952 | 3,309 | 5,315 | 996,563 | 0.000996563 |
| ML-DSA-87 | `0x4d` | 2,592 | 4,627 | 7,273 | 1,363,688 | 0.001363688 |
| SLH-DSA-SHA2-128s | `0x46` | 32 | 7,856 | 7,940 | 1,488,750 | 0.001488750 |
| LeanSPHINCS (experimental, leanVM v0.26.0) | `0x45` | 40 | 6,772 | 6,864 | 1,287,000 | 0.001287000 |
| Falcon-padded-512 (experimental) | `0x47` | 897 | 666 | 1,617 | 303,188 | 0.000303188 |
| Falcon-padded-1024 (experimental) | `0x48` | 1,793 | 1,280 | 3,127 | 586,313 | 0.000586313 |
| MAYO-1 (experimental, round 3) | `0x49` | 1,456 | 464 | 1,974 | 370,125 | 0.000370125 |
| SQIsign Level I (experimental, v3 p324-3) | `0x4a` | 83 | 200 | 335 | 62,813 | 0.000062813 |
| SQIsign Level V (experimental, v3 p664-17) | `0x4b` | 169 | 406 | 628 | 117,750 | 0.000117750 |

Plain transfers use 1 gwei per gas. The sender pays a fixed amount for their
signature scheme, regardless of the amount sent, recipient scheme or nonce.
For example, sending 1 BFT with ML-DSA-44 costs 1.000709875 BFT in total.
The recipient receives 1 BFT. The same schedule applies after Set-key migration.

[TransferGas](core/types/native_pq.go) pins the results of
`ceil(21000 * referenceBytes / 112)`. Reference bytes count the full signed
native transfer of 1 BFT at nonce 0 with a 21,000 gas field, 1 gwei gas price
and no calldata. The baseline uses two 32-byte ECDSA scalars. The node checks
the gas limit in the pool and at execution. It refunds unused gas. Registration,
rotation, calldata, precompiles, contract calls and creation use execution gas.

Supply the sender's PQ transaction type as `pqType` in the call object for
`eth_estimateGas`, `eth_call` or `debug_traceCall`. For example, use
`"pqType": "0x44"` for ML-DSA-44, including a migrated account. Omitting it
keeps ordinary Ethereum estimation. The node derives the scheme for signed
transactions from the actual envelope and verifies the signature.

The three ML-DSA parameter sets follow [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
SLH-DSA-SHA2-128s follows [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
The wallet uses the fixed-length [Falcon](https://falcon-sign.info/) submission
encodings. [NIST selected Falcon for standardization](https://csrc.nist.gov/projects/post-quantum-cryptography).
[MAYO](https://pqmayo.org/params-times/) and [SQIsign](https://sqisign.org/)
are [round 3 candidates](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures).
These five experimental formats use the portable implementations in
[liboqs 0.17.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0).
Their encodings are version-specific. Use fresh test keys and test funds only.
The WebAssembly build runs in a single browser worker on an experimental
target. SQIsign key generation and signing can take longer on slower devices.

The PQ wire format is `type || RLP([chainId, nonce, gasPrice, gasLimit,
to, value, input, publicKey, signature])`. An empty destination creates a
contract. The signature covers the typed envelope without its final field.
See [native_pq.go](core/types/native_pq.go) and [native_pq_oqs.go](core/types/native_pq_oqs.go)
for the signing contexts and address derivation. RPC transactions expose `pqPublicKey` and
`pqSignature` with null ECDSA fields. A generic Ethereum decoder must support
these extra types to parse raw PQ transactions. All types share each node's
pool and the same block size and gas limits. Each block can contain any mix.

Browser backups store the seed needed to reconstruct the signing key.
ML-DSA and leanSPHINCS use 32 bytes. SLH-DSA-SHA2-128s uses 48 bytes to
recreate the 64-byte private key. The experimental
[leanSPHINCS specification](https://github.com/ethereum/lean-sphincs#parameters)
limits a standard key to 130,687 signing requests, including retries and
requests that produce no signature. This wallet does not track that count
across sessions or restored copies.

For the five liboqs formats, browser backup version 1 stores a 48-byte
seed. A domain-separated SHAKE256 stream recreates the key pair with
the pinned library. Each signature uses fresh Web Crypto randomness.
Keep this derivation stable when updating dependencies. Check the wallet
recovery vectors before upgrading. Committee and miner keys stay on ML-DSA-44.

Upgrade all nodes together before accepting these transactions. This build
activates them at genesis on PQ-enabled Osaka Newchain (1616666). Keep the
validator keys separate. This fee schedule starts with the new genesis.
Use fresh chain data and the bundled genesis on every node. A new genesis
hash distinguishes old blocks, but the chain ID is unchanged. Earlier signed
transactions may still be valid if the nonce, balance and transaction rules match.

### Build and test

The node requires cgo, CMake, curl, tar, flock, patch, sha256sum and a platform supported by the
[leanVM Go bindings](https://pkg.go.dev/leanvm.org/go@v0.26.0).
On Linux use GCC and keep the linker's relaxation disabled. `make cypher`
sets the flag and builds both `cypher` and `qc`. It builds the five extra
signature implementations as a static library under `build/cache/`. The
first build downloads a pinned source archive and checks its SHA-256.
`make geth` verifies the upstream module against `go.sum` and applies
[`build/geth.patch`](build/geth.patch) to a local copy under `build/cache/`.
This keeps the Osaka instruction set for the two additional EIPs and adapts
Geth's WebTransport client to the existing QUIC dependency. The shared Go
module cache stays unmodified. `make cypher` and `make pq-crypto` include
this step. For direct Go tests on Linux, prepare both dependencies first.

```sh
make pq-crypto
CGO_LDFLAGS=-Wl,--no-relax go test -mod=readonly ./core ./core/forkid ./eth -run '^Test(ExecutionSelfDelegation|ExecutionEIP8151|CypheriumSelfDelegation|EIP7851|TraceCallSelfDelegation|MainnetEVMUpgradeConfig)'
CGO_LDFLAGS=-Wl,--no-relax go test -mod=readonly ./rlp ./core/types ./eth ./cmd/cypher -run '^Test(FullReadWithEOF|NativePQ.*|EthPooledTransactions|BFTSupply.*)$'
```

To build the static English wallet, use Rust with the WebAssembly target,
Node.js 22.13 or newer and npm. On Linux x86-64, the wallet build downloads
and checks WASI SDK 35 unless `WASI_SDK_PATH` points to a local SDK.
Serve only `build/bin/pq-wallet/` over HTTPS.
The JS, WebAssembly and fonts are bundled locally. Keep the node, chain
data, source and key files outside the web root.

```sh
rustup target add wasm32-unknown-unknown
make pq-wallet
node wallet/backup.test.mjs
```

`make test-pq` builds the wallet and native library, verifies browser-signed
transfers, deployments and calls in Go, then exercises all 121 sender and
recipient pairs, all 121 caller and contract creator pairs and all 2,047
non-empty signer sets in memory. It requires no live node or funded key.
It also tests the Set-key trial for every PQ scheme with an in-memory
ECDSA signer, including PQ-only transfers and contract calls.

#### Sign and check a public wallet release

After testing, run the commands below from a trusted checkout on Linux
with Python 3 and an ML-DSA-capable OpenSSL (3.5 or later). Choose a fresh
output directory. Keep core dumps disabled.

```sh
ulimit -c 0
python3 -I -B wallet/release.py package build/bin/pq-wallet wallet-release
python3 -I -B wallet/release.py verify wallet-release "$TRUSTED_PUBLIC_PEM_SHA256"
```

The packaging step creates a one-time ML-DSA-87 release key in memory and
prints the SHA-256 fingerprint of the public PEM file. Distribute this
fingerprint separately for each release. Set `TRUSTED_PUBLIC_PEM_SHA256` to
the independently received fingerprint when verifying. The signed
`release.json` lists the size and SHA-384 digest of each asset, including
the signing worker and public key. Serve the verified directory read-only.
Check a fresh copy from the public origin using the same verification
command, including `release.sig`, `release.json` and every listed file.

The browser enforces Subresource Integrity for the main script,
stylesheet and font preload. It does not check the detached release
signature on its own. Serve this site on a separate HTTPS origin, disable
framing, allow connections only to the testnet RPC and restrict the worker
URL to the current `signer-*.js`. Set a separate worker policy with
`default-src 'none'`, `connect-src 'none'` and `script-src 'wasm-unsafe-eval'`.
Update the CSP script hash and worker path with each new build. Keep the
HTML, scripts and policies in sync. A trusted device and an independent
copy of the public fingerprint remain essential.

The CLI also supports a native ML-DSA-44 account. It uses a separate
`keystore/native-pq` directory and its own encrypted `.pq` format. The web
wallet restores browser JSON backups. Supply a password only at the terminal
prompt. A node on the same machine is optional.

```sh
./build/bin/cypher --datadir test-wallet account newpq --native
./build/bin/cypher --datadir test-wallet account pqpublic --native "<address>"
./build/bin/cypher --datadir test-wallet account sendpq --endpoint https://rpc.funoncypherium.org/ "<from>" "<to>" 1
```

For deployment substitute `create` for the destination and append the
hexadecimal creation code after the amount. For contract calls append call
data after the amount. Review the chain, address, data and maximum fee before
confirming. The CLI checks the chain ID and transaction genesis before signing.

### Review upstream signature releases

Use the latest stable versions that pass the checks below. Pin each reviewed
release so every validator and wallet build uses the same inputs.

1. Compare the table with FIPS 204 Table 2, FIPS 205 Table 2 and the linked
   project specifications. Check [leanSPHINCS](https://github.com/ethereum/lean-sphincs#parameters)
   separately from its [leanVM bindings](https://github.com/leanEthereum/leanVM/releases).
   For the five [liboqs](https://github.com/open-quantum-safe/liboqs/releases)
   formats, check the exact parameter set and upstream commit in the release's
   `docs/algorithms/sig/`. Use the padded Falcon lengths for this network.
2. Check [Go](https://go.dev/dl/) for `crypto/mldsa`, [CIRCL](https://github.com/cloudflare/circl/releases)
   for SLH-DSA and [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum/releases)
   for the browser implementations of both standards. Compare the release
   tags with the registries from the repository root.

   ```sh
   go version
   go list -mod=readonly -m github.com/cloudflare/circl leanvm.org/go
   go list -mod=readonly -m github.com/cloudflare/circl@latest leanvm.org/go@latest
   npm view @noble/post-quantum dist-tags.latest
   git ls-remote --tags https://github.com/leanEthereum/leanVM.git 'refs/tags/bindings-v*'
   ```

3. Review release notes and verify checksums. Update the Go module files,
   wallet manifests, lockfiles and notices together. Pin the Rust dependency
   to the commit of the same leanVM bindings tag as the Go module. For liboqs,
   check the archive hash in `build/pq-crypto.sh` and both native and WASM
   builds. Keep address domains, message prefixes and backup derivation
   labels stable. The `0.25.0` in the leanSPHINCS address domain is part of
   the account ID calculation.
4. In separate clean copies of the old and proposed builds, fetch the verified
   dependencies, isolate the tests from the network and run `go mod verify`,
   `make cypher pq-wallet` and `make test-pq`. Check the linked modules with
   `go version -m build/bin/cypher`. Run the upstream known-answer tests.
5. For each build, set `BFT_WALLET_VECTORS` to a separate empty private
   directory and run `node wallet/backup.test.mjs`. Point each Go build at the
   other build's directory and run the command below. Require all three
   tests to pass without skips. Restore disposable native and Set-key
   accounts both ways from encrypted JSON and private-key exports. Compare
   addresses and key bindings. Never use live keys. Investigate any mismatch
   before release and remove the temporary vectors after testing.

   ```sh
   CGO_LDFLAGS=-Wl,--no-relax go test -mod=readonly -count=1 -v \
     -run '^TestNativePQ(WalletInterop|SetKeyProofs|SetKeyWallet)$' ./core/types ./eth
   ```

Tracing a simulated call over IPC
--

On Newchain, `debug.traceCall` runs the call against a temporary state view.
It does not sign, submit, or persist the simulated transaction. In the IPC
console, try the identity precompile with a small input.

```js
debug.traceCall({to: "0x0000000000000000000000000000000000000004", data: "0x1234", gas: 100000}, "latest", {tracer: "callTracer", timeout: "5s"})
```

The JSON-RPC method `debug_traceCall` takes the call, an optional block
selector (default `latest`), and optional trace settings. Omit `tracer`
for opcode logs. `callTracer`, `prestateTracer`, `erc7562Tracer`, and custom
JavaScript tracers use Geth's execution hooks. The call accepts
`stateOverrides`, `blockOverrides`, and a zero-based `txIndex` for the
state before a mined transaction. `pending` uses the same next-block
projection as `eth_call`. Historical replay defaults to at most 128 blocks.
Tracing requires the Berlin execution engine. Keep access restricted to
trusted clients. Never expose the debug namespace on the public RPC.

CypherBFT validator builds
--

`make cypher` also requires a Rust toolchain with Cargo. It builds the locked
Plonky3 worker in `PQ/air`. Keep `build/bin/qc` beside `build/bin/cypher`
on validators and Common nodes that verify proofs. The node only looks in
its executable directory.
The worker receives public QC data and has no access to the validator signer
through its input protocol.

See [PQ validator commands over IPC](#pq-validator-commands-over-ipc) for
wallet creation, mining, status checks and moves.

Newchain sets `PQActivationKeyHeight` and `RNetQUICKeyHeight` to zero in
[params/config.go](params/config.go). The registration heights are unset.
The initial committee and miners use ML-DSA-44 immediately. RNet uses QUIC
from genesis with no dual-signing period. The first rotation at height 1
has the first key certificate to audit. The same protected connection carries both ECDSA and native PQ
transactions. Validator signatures continue to use ML-DSA-44.

On **migration networks only**, register validator keys from `PQRegistrationStartKeyHeight` through
`PQRegistrationEndKeyHeight` inclusive. The next key block requires BLS and
ML-DSA-44 signatures from each voting seat. `PQActivationKeyHeight` must leave
at least one such key block. The activation key block itself uses only
ML-DSA-44. Leaving activation unset continues dual signing. Ordinary blocks
use the rules of their confirmed key parent. Unregistered seats cannot vote
during dual signing and still count toward the quorum denominator.

On those networks set `RNetQUICKeyHeight` after the first enrollment key and no later than
the last one for QUIC proof distribution. Reserve UDP `rnetport + 10` on
each validator. In `eth.pqCommitteeStatus()`, `dualSigning` describes ordinary
blocks and `nextKeyDualSigning` describes the next rotation. Check
`transport.quicReady` before the transport cutover.

After a committed rotation, the new leader immediately starts generating
and verifying the ML-DSA-44 proof in the background. It resolves the latest
signed routes on Newchain and distributes the proof to the other validators
over QUIC. The next two seats start local recovery after 45 and 75 seconds
without a valid proof. Later seats stagger their attempts. Without QUIC,
each member audits locally. The `audit` field reports the local result.
A successful send does not certify peer verification. An audit failure
does not change finality. Restarting rechecks the current key.

On Newchain, Common nodes can verify the current key proof without mining.
Once 5 of 7 distinct validators have signed verification reports for the
same proof hash and byte count, peers offer it over `cyproof/1`. Each Common
node fetches it in 128 KiB chunks, checks it against its own confirmed QC
with `qc`, then offers it to other peers. Common nodes never generate proofs
or sign verification reports. Only the current proof is held in memory.

Each node shares one 500 Mbps outbound payload budget across all QUIC
bulk streams and `cyproof/1` relays. The bucket holds one 128 KiB relay
chunk. QUIC writes bulk data in 8 KiB chunks. Small votes and control
messages bypass this budget. Packet headers, encryption and retransmissions
can increase the actual wire rate. QUIC uses the default congestion control.

Use `eth.pqCommitteeStatus().audit` for local progress. A Common node shows
`source` set to `"p2p"` and `state` set to `"verified"` after its own check.
For historical counts, use `eth.getKeyBlockByNumber(1).audit.proofs` with
the desired key height. The overall `audited` count can include reports for
different proofs of the same QC.

The repository uses a legacy vendor layout. To run checks from the repository root, use

```sh
make pq-crypto
export CGO_LDFLAGS=-Wl,--no-relax
go test -mod=readonly -buildvcs=false ./...
go vet -mod=readonly -buildvcs=false ./...
```

If `GO111MODULE=off` was previously saved globally, remove that override once:

```
go env -u GO111MODULE
```

## Manual node setup

The [PM2 launchers](#run-a-miner-on-linux) perform first-time initialization.
The manual examples below use a separate directory called `chaindbname`.
Use the same [build steps](#1-build) for either workflow.

#### Prepare the PQ genesis

Use the same unchanged `genesis.json` on every Newchain testnet node.
The ordered public keys and EVM payout addresses determine the committee
hash. Its hex string is the transaction genesis `extraData`. The client
checks both genesis hashes against `params/config.go`. Changing the roster
requires a new genesis and matching binaries. Use a fresh data directory
for the seven-seat genesis. Keep any earlier testnet data separate.

Only a founding validator needs its assigned encrypted `.pq` wallet in
`chaindbname/keystore/pq/`. Keep its backup and passphrase separate. You can
check its public key against the corresponding entry in `config.committee`
or create a new mining wallet locally.

```sh
./build/bin/cypher --datadir chaindbname account pqpublic "<PQ address>"
./build/bin/cypher --datadir chaindbname account newpq
```

#### Optional EVM co-signing key

Run the first command once to create an ML-DSA-44 key for use alongside
an ECDSA owner. Use the second command to read its public key again.
Both commands run offline and prompt for the passphrase in the terminal.

```sh
./build/bin/cypher --datadir chaindbname account newpq --evm
./build/bin/cypher --datadir chaindbname account pqpublic --evm "<EVM key ID>"
```

Back up the encrypted file in `chaindbname/keystore/evm-pq/` and keep the
passphrase separately. The key ID is a local file identifier. **Never send
BFT to the key ID.** Creating a key leaves existing account authorization,
mining wallets and reward addresses unchanged.

#### ERC-4337 smart account on Newchain

This testnet wallet creates a **separate contract address**. Existing
MetaMask accounts can continue to use ECDSA as usual. Registering an owner
does not move any balance or change the address that receives mining rewards.
The new account requires both signatures for each transfer or contract call.
Receiving BFT and checking balances require no signature.

The account has an immutable ECDSA owner, ML-DSA-44 key commitment and
EntryPoint. There is no recovery key, upgrade function or single-key
withdrawal. **Losing either key can permanently lock funds.** Back up and
check both keys before funding the account. Use test funds only. This code
has not undergone an independent audit.

##### Build and set up

Use matching binaries on every node before starting the fresh testnet.
The verifier is active from genesis. The snapshot does not predeploy the
wallet EntryPoint or DualAccount. Deploy them on the new chain before
using a smart account. The separate wallet build requires Node.js and npm.

```sh
make cypher
make dual-wallet
```

On the machine running MetaMask, serve only the generated static wallet
directory on loopback. Keep the keystore and signed files outside it.

```sh
python3 -m http.server 8787 --bind 127.0.0.1 --directory ./build/bin/dual
```

1. Generate a dedicated key with `account newpq --evm` as described above.
   Record its local ID and public key hash. Keep the encrypted file on your
   signing device. Never enter a passphrase or private key in the browser.
2. Open `http://127.0.0.1:8787/`. Connect a funded MetaMask account to
   Newchain (chain ID 1616666) using a trusted RPC.
3. In **Account setup**, enter the direct deployment **transaction hash**
   of the shared [EntryPoint v0.8.0](https://github.com/eth-infinitism/account-abstraction/releases/tag/v0.8.0).
   On a fresh network, one operator can use **Deploy EntryPoint** under
   **Create a new account** and share that hash. The client checks the
   creation code and receipt. The account trusts this EntryPoint, so verify
   deployment provenance before funding any account created by other tools.
4. Paste the 1,312-byte public key, select **Deploy smart account** and
   compare the owner and PQ key hash against your records. Confirm deployment
   in MetaMask. Save both deployment transaction hashes and the new address.
   Reopen with the same owner, both hashes and **Open account**.
5. Wait for the confirmed deployment and account checks, then send a small
   amount of test BFT to the smart account. Leave BFT in MetaMask to cover
   outer transaction fees. The wallet shows the account balance and the
   EntryPoint gas deposit separately.

##### Send BFT or call a contract

1. Enter a destination, BFT amount and optional hex data. Leave `0x` for
   a transfer. For a contract call the contract sees the smart account as
   `msg.sender`. Review the operation and sign the EIP-712 message in MetaMask.
2. Save `request.json` and keep the page open. On the signing device run
   the following command using your local key ID and the downloaded file.

   ```sh
   ./build/bin/cypher --datadir chaindbname account signuserop "<EVM key ID>" request.json
   ```

   The offline command rebuilds the digest and checks the owner signature.
   Verify the EntryPoint, account, owner, PQ key hash, destination, amount,
   maximum fee, nonce and complete call data against your intended operation.
   Approve and unlock the EVM key in the terminal. The command creates
   `request.json.sig` and refuses to overwrite an existing signature file.
3. Select that file and approve submission. Keep it private until then.
   Anyone receiving the signed operation can relay it until its nonce is
   used, even if you later dismiss the outer transaction in MetaMask.
   The client sends one operation directly via `handleOps`. MetaMask pays
   the outer fee and receives the EntryPoint reimbursement. Confirm this
   second transaction in MetaMask and check the reported `UserOperationEvent`.
   A failed inner call can still consume the nonce and gas.

##### Verification and integration test

The wallet uses the [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337)
v0.8 packed operation with nonce key zero, one `execute(address,uint256,bytes)`
call, empty init code and no paymaster. It needs no public bundler endpoint.
Both keys sign the same `userOpHash` with the chain and EntryPoint in the
EIP-712 domain. The ML-DSA context is `Cypherium/EVM/dual/ML-DSA-44/v1`.

The Newchain PQ-from-genesis Osaka rules enable `CPH_DUAL_VERIFY` at
`0x0000000000000000000000000000000000000c44` for 25,000 gas. Its input
concatenates the digest (32 bytes), owner (20), Keccak-256 of the public
key (32) and operation signature (3,797). The signature contains canonical
low-S ECDSA (65 bytes with parity 0 or 1), the ML-DSA-44 public key (1,312)
and ML-DSA-44 signature (2,420). The verifier returns a 32-byte word equal
to one on success and zero for invalid input.

After building the wallet, run the focused tests with a temporary in-memory
chain and generated keys.

```sh
go test -mod=readonly -tags dualaccount ./crypto ./cmd/cypher ./core ./eth -run '^TestEVMDual' -count=1
```

#### Initialize the database

```sh
./build/bin/cypher --datadir chaindbname init ./genesis.json
```

#### Run a validator

Use this host's reachable IPv4 address. Open UDP `rnetport + 10` (7012 by
default) for committee QUIC and keep the normal P2P ports available.
Join the same Newchain P2P network as the other validators through a
reachable bootnode, static peer or `admin.addPeer(...)`. A matching
`--networkid` alone cannot establish a connection.

```sh
./build/bin/cypher --datadir chaindbname --networkid 1616666 --syncmode full \
  --config ./bft-peers.toml --bootnodes "" --discovery.dns "" \
  --nat "extip:<local-advertised-IP>" --port 30303 --rnetport 7002
```

After `miner.start()`, a current committee member can discover missing
routes over the `cyrnet/1` P2P capability. Common nodes check signed queries
against the current key block and relay encrypted replies back along the
request path. They see the seat numbers and timing. Only the requesting
validator holds the ephemeral HPKE key (ML-KEM-768 + X25519) that opens
the replies. Each validator verifies a signed route and the owner's identity
in both directions over QUIC before saving an endpoint. Votes stay on QUIC.

If the P2P network is partitioned or still forming, use an optional hint
such as `--rnetpeers "<peer-IP>:7002"` with a reachable validator's **base**
RNet port. Without P2P connectivity or a reachable validator, a fresh node
cannot discover the committee.

#### Manual startup options

Use `./build/bin/cypher --help` for the full list. HTTP and WebSocket servers
are disabled by default. Local IPC supports administrative calls and the
interactive mining prompt.

| Option | Purpose |
| --- | --- |
| `--datadir` | Store the databases and keystore here. |
| `--networkid 1616666` | Join the PQ-CypherBFT testnet. |
| `--syncmode full` | Import full blocks. |
| `--gcmode archive` | Retain historical state. Both PM2 roles use archive mode. |
| `--config` | Read a TOML file, including static peers. |
| `--bootnodes` | Set comma-separated discovery seeds. An empty value clears the built-in list. |
| `--port` | Listen for P2P traffic on TCP and UDP (default 30303). |
| `--nat extip:<IP>` | Advertise a reachable IPv4 address. |
| `--rnetport` | Set the committee base port (default 7002). QUIC listens 10 ports higher. |
| `--rnetpeers` | Supply optional committee hints as a comma-separated list of `IP:rnetport` pairs. |
| `--ipcpath` | Set the IPC socket path (default `cypher.ipc` under the data directory). |
| `--http` | Enable the node HTTP API. The RPC launcher keeps this on loopback behind the gateway. |
| `--http.addr`, `--http.port`, `--http.api` | Set the HTTP listen address, port and modules. |
| `--ws`, `--ws.addr`, `--ws.port`, `--ws.api` | Enable and configure WebSocket RPC. |

With the database up and running, try out these commands
--

#### 1. eth.blockNumber
Check the transaction block height.
#### 2. personal.newAccount()
Enter and confirm a passphrase when prompted.

#### 3. net
Use `net.peerCount` to count connected peers.
#### 4. admin.peers
List peer IDs, endpoints and negotiated protocols for both inbound and outbound connections.
#### 5. eth.accounts
List regular accounts. Use `personal.listPQAccounts()` for PQ validator wallets.
#### 6. eth.getBalance(...)
Get the balance by specify one account.
eth.getBalance("0x2dbde7263aaaf1286b9c41b1138191e178cb2fd4")
   The string of “ 0x2dbde7263aaaf1286b9c41b1138191e178cb2fd4” is your wallet account.
This wallet account string you shoud copy and store it when you executiong comand
 “ personal.newAccount(...) “; also your can using command “ eth.accounts ” to find if from  serveal acccounts.

Txpool
--
#### 1. txpool.status
List count of pending and queued transactions.
#### 2. txpool.content
List all transactions int txpool.


Manual send transaction demonstration
--
#### 1. Guarantee you have two account
Check this through “eth.accounts”.If you do not have,please new two accouts by using comand “ personal.newAccount() “
#### 2. check your account balance
```
 eth.getBalance("0x461f9d24b10edca41c1d9296f971c5c028e6c64c")
 eth.getBalance("0x01482d12a73186e9e0ac1421eb96381bbdcd4557")
```
#### 3. unlock your account
```
personal.unlockAccount("0x461f9d24b10edca41c1d9296f971c5c028e6c64c")
```
#### 4. sendTransaction
```
eth.sendTransaction({from:'461f9d24b10edca41c1d9296f971c5c028e6c64c',to: '01482d12a73186e9e0ac1421eb96381bbdcd4557', value: 1000000000000000000})
```
#### 5. wait several seconds to checkout balance
```
 eth.getBalance("0x461f9d24b10edca41c1d9296f971c5c028e6c64c")
 eth.getBalance("0x01482d12a73186e9e0ac1421eb96381bbdcd4557")
```

PQ validator commands over IPC
--

Use the binary built by `make cypher` for both the node and the console.
From the repository root, attach to the running validator. Replace
`chaindbname` with its data directory or use the socket set by `--ipcpath`.

```sh
./build/bin/cypher attach ipc:./chaindbname/cypher.ipc
```

Run the JavaScript commands one at a time on **each validator**. Replace the
address placeholders with your local `0x` addresses and keep the quotes. Wallet creation, listing and
registration require local IPC. PQ wallets sign CypherBFT messages and are
separate from EVM accounts and reward addresses.

### Newchain mining and rewards

After synchronization, run the following command at the local IPC prompt.

```javascript
miner.start()
```

Select or create a PQ mining wallet. Enter a separate EVM reward address
you control and confirm both addresses. Enter the PQ passphrase only at
the hidden prompt. A new wallet asks for it twice during creation. Back up
the encrypted `.pq` file and keep its passphrase separately.

If you know both addresses, use
`miner.start(1, "<PQ address>", "<EVM reward address>")` and enter the
passphrase at the prompt. After a restart, supply both addresses again.
A new signer starts as a candidate. An elected signer resumes its seat.

Newchain rejects a missing or zero recipient and the signer's own PQ
address. A 20-byte address alone cannot establish control of an EVM key.
Check the recipient carefully before starting. The first candidate uses
this recipient. `miner.setEtherbase("<EVM reward address>")` changes future
work. Existing candidates and committee entries keep their original payouts.

Each key block after genesis adds 5 BFT to the PoW reward, up to 3.2 billion
BFT in total. Only an elected PoW miner receives the accumulated amount, at
the EVM address in the winning candidate. A key block without a winner leaves
its share unissued. After two such blocks, the next winner receives 15 BFT
if the remaining budget permits. Ordinary transaction blocks and uncles earn
no issuance and add nothing to the carry. Transaction fees are unchanged.

The 1.6 billion BFT premint uses the state of chain 16166 at transaction
block 393,884. The six native balance exclusions leave
533,101,957.178163822735874293 BFT across 1,365 funded accounts.
The remaining 1,066,898,042.821836177264125707 BFT goes to
`0xae2c79cAe1027af49795B646c3EdA1a45f615718`. The 8 billion BFT cap
includes the 3.2 billion BFT reserve for AI training, which remains unissued.

Block zero preserves the migrated contract addresses, runtime code,
storage and nonces. Transaction history starts at zero on chain 1616666.
The client also installs the Prague history contract at genesis.
Use a fresh data directory and verify these values before connecting peers.

| Check | Expected value |
| --- | --- |
| Source block hash | `0x1be05d5201f8461d3b164255796ca606e24c4b6bf038f54579a7203f215ee7f9` |
| Source state root | `0x192af3b028d97b0a308ee15af54147cb0cbd2affaf329734a3a77264e11890e9` |
| Transaction genesis | `0x37e47ab6507ce3b92a615a77fee4da0c45c6886ea053780d01d3d8c60218defd` |
| Key genesis | `0x1bd098b5a3a28c81015c6b2965f67524ce675e734623828c124c28ed02206b5c` |
| Genesis state root | `0x78fccd1488b26fdf9eca2585ed9f5802f198e1c3ac1c62f6161645a20727ed7d` |

```javascript
eth.miningAddress
eth.coinbase
miner.status()
eth.pqCommitteeStatus()
```

Check `fromGenesis` and `active` for true, both dual-signing fields for
false, and `transport.active` for `"QUIC"`. An active committee signer
reports `localSignerReady`. Compare `members[].pqAddress` across validators.
Check `transport.quicConnectedPeers` and `transport.quicAuthenticatedPeers`.
`transport.quicReady` reports bidirectional authentication with every other seat.

Newchain committee and candidate information in RPC, IPC and logs omits
network endpoints. The local IPC move confirmation displays this host's
proposed destination. Direct peers still see each other's network addresses
and `admin.peers` shows ordinary P2P connections. The PoW candidate format
and work calculation still include the miner's IP and port. Peers receiving
that candidate can read them and validators still check reachability.

### Read execution receipts

Use `eth_getTransactionReceipt` with a transaction hash for a single transfer
or contract call. Pending and unknown transactions return `null`. A mined
transaction can have a receipt even when execution failed. Check `status`.

Use `eth_getBlockReceipts` to read every receipt in transaction order with
one request. For example, transaction block 48 has hexadecimal height `0x30`.

```json
{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":["0x30"]}
```

In the IPC console, read the block and then inspect a single transaction.

```js
var receipts = eth.getBlockReceipts(48)
if (receipts && receipts.length) eth.getTransactionReceipt(receipts[0].transactionHash)
```

You can also pass a block hash, `"earliest"`, `"latest"`, or an EIP-1898
selector such as `{"blockNumber":"0x30"}`. Use `{"blockHash":hash,"requireCanonical":true}`
to reject a known side block. An empty block returns `[]`. An unknown block
returns `null`. Newchain has no separate pending receipt set or independent
safe and finalized head pointers, so these three tags return `null`.
Missing or inconsistent receipt data for a known nonempty block is an error.

Receipts record execution results. To measure latency, record the pending
notification, block observation and receipt response separately as they occur.

### Newchain supply and PoW activity

Read the property `eth.BFTsupply` in the IPC console. The public JSON-RPC
method has the same case-sensitive spelling and takes no arguments.

```json
{"jsonrpc":"2.0","id":1,"method":"eth_BFTsupply","params":[]}
```

The report uses whole BFT. `totalSupply` is cumulative issuance before
burns (`premint + powPaid + aiPaid`). `powRemaining` includes the unpaid
`powCarry`, which is issued only when a miner wins. The report also includes
the supply limits, AI reserve, current block and key block, genesis hashes,
and committee size.

`accountCounts` groups addresses in that block's state by the last confirmed
signing scheme. Read `eth.BFTsupply.accountCounts` over IPC. All eleven schemes
are present even at zero. Genesis allocations and receive-only accounts stay
`Unknown` until a transaction identifies the sender. A successful Set-key moves
the same address into its new category. A reverted call still identifies the
signer, but a failed key change leaves the previous scheme in place.
Contracts, the zero address and protocol accounting addresses are excluded.
The counts describe on-chain accounts, not people or wallets created offline.

PoW counts cover work on the reported key block hash for the next height.
They reflect the local node's pool and reset when it restarts or the key
parent changes.

| Field | What it counts |
| --- | --- |
| `powSubmissions` | Verified remote submissions, counted once per candidate hash, including those awaiting the endpoint check |
| `powSubmitters` | Distinct PQ public keys among those submissions |
| `powCandidates` | Local and remote candidates that passed the endpoint and admission checks |

### Move a Newchain committee member

1. Run `miner.stop()` on the old host and keep it stopped to prevent
   simultaneous signing. Transfer the encrypted wallet securely.
2. Start the new node with its own advertised IP, RNet base port, the same
   genesis and ordinary Newchain peers. Wait for synchronization.
3. In the new IPC console, run `miner.movePQEndpoint()`. Select the existing
   PQ wallet, check the new RNet endpoint and confirm the old miner is stopped.
4. Choose whether to resume mining now. To resume, enter the separate EVM
   reward address and confirm both wallets. Enter the PQ passphrase once at
   the hidden prompt. Cancelling before the passphrase leaves the route unchanged.
5. If you only saved the endpoint, run `miner.start()` when ready. If the
   endpoint was saved but the start failed, check `miner.status()` before
   retrying. Check `eth.pqCommitteeStatus()` on other validators after restart.

The address form `miner.movePQEndpoint("<PQ address>")` still saves the
endpoint without starting mining. A move requires a current committee seat.

The move saves a signed revision locally. The next mining session announces
it. A normal start reuses a saved binding. In a fresh database a first
announcement has revision zero, which peers with a different saved endpoint
reject. Peers check the signature, chain, current committee and bidirectional
QUIC identity. Keep clocks synchronized.

### Newchain committee rotation

For each confirmed transaction block, the node reads the Prepare signer
mask using the committee identified by that block's key hash. The committee
before a rotation signs the block carrying the new key. Misses follow each
PQ public key across changes of seat, IP and shared EVM reward addresses.
A missing vote in a certificate can also mean the vote arrived late.

- Three consecutive missed certificates exclude a leader until the signer
  participates again. This check spans key changes and includes the ordinary
  transaction leader. A more recent outage still relies on the pacemaker.
- At a key rotation, count misses from the current key's `T_Number + 1`
  through the confirmed transaction head. During the first ten blocks of
  that window, discount one miss per founding key. The highest positive
  score reserves a seat for replacement.
  Ties use current committee order.
- Skip the reserved signer when choosing the next key leader, even if no
  PoW winner is available. The pacemaker also skips the previous timed-out
  leader. A trusted winner replaces the reserved signer, or the usual
  outgoing member if no seat is reserved. Otherwise the leader rotates
  within the existing committee.
- NewView and Prepare each require five distinct votes in a seven-seat
  committee. Offline members still count toward the committee size.

### Trusted PQ mining wallets

Newchain derives the initial trusted set from the public keys in the
authenticated genesis committee. To extend it, add each PQ mining address
as `common.HexToAddress("<PQ address>"),` in `TrustedPQAddressList` in
[params/protocol_params.go](params/protocol_params.go). The list affects
consensus. Deploy the same rules and list to all nodes together. Genesis
stays unchanged. Changing an IP or EVM reward address has no effect on trust.

All eligible miners compete under the same PoW rules. The winner receives
5 BFT plus any carry at the specified EVM address, subject to the issuance
cap. Only a trusted PQ mining wallet can take a committee seat. When an
unlisted miner wins, the key block records the winner and payout in the
incoming fields and leaves both outgoing fields empty.

A displaced member with mining still running automatically resumes PoW
with the same unlocked PQ wallet and EVM payout. It can vote again after
winning a seat and confirming its endpoint. Trust alone never grants a seat
or changes the lowest-nonce selection among eligible candidates.

### Migration networks only

The following registration and cutover instructions apply to networks
with a BLS registration window. Skip them on Newchain.

#### 1. Select the local PQ wallet

```javascript
personal.listPQAccounts()
```

If you already have a wallet, copy its address and skip creation.
To create a wallet, run this command by itself.

```javascript
personal.newPQAccount()
```

Enter the same nonempty passphrase twice. Copy the returned `0x` address
for `<PQ address>` below. If the two entries differ, no wallet is created.
Back up the encrypted `.pq` file in the
keystore's `pq/` subdirectory and keep the passphrase separately. Creating a
wallet does not register it with the committee.

#### 2. Register while BLS mining is running

Use the Ed25519 mining address for this committee member. Enter it explicitly
because `miner.setEtherbase()` can change the value of `eth.coinbase`.

```javascript
miner.status()
eth.miningAddress
eth.pqCommitteeStatus().openForNextKeyBlock
```

If mining is stopped, follow [Miner commands](#miner-commands) first.
Submit a new registration only when `openForNextKeyBlock` is `true`.
The **next key block** must fall within the configured registration window.
With the heights unset, new registrations stay closed.

```javascript
eth.registerPQKey("<Ed25519 mining address>", "<PQ address>")
```

Enter the Ed25519 passphrase first, then the PQ passphrase. A response with
`pending: true` means the request awaits inclusion. `sent` and `failed`
count successful and failed sends to other members. Check confirmation
after the next key block.

#### 3. Check confirmation and readiness

```javascript
eth.getPQKey("<PQ address>")
eth.pqCommitteeStatus()
```

`eth.getPQKey` returns the confirmed ML-DSA-44 public key as a hex string,
or `null` if no matching key is confirmed in the current committee. It also
accepts a committee address or the current validator public key. If an
address matches multiple members, use the validator public key.

Run `eth.pqCommitteeStatus()` again to refresh these fields.

| Field | What to check |
| --- | --- |
| `keyHeight`, `startKeyHeight`, `endKeyHeight` | Compare the confirmed key height with the inclusive registration window. |
| `members`, `registered`, `unregistered`, `committeeSize` | Find this validator's `pqAddress` and check the committee totals. |
| `registrationsComplete`, `localSignerReady` | Check that all members are registered and that each node reports `localSignerReady` as `true` for its own signer. |
| `dualSigning`, `nextKeyDualSigning` | Check whether ordinary blocks and the next key block each require both signatures. |
| `activationKeyHeight`, `active` | Check the scheduled ML-DSA-44 cutover and whether it has been confirmed. |
| `transport` | When QUIC is configured, look for `quicReady` set to `true` on each node before cutover and `active` set to `"QUIC"` afterwards. |
| `audit` | Check `keyHeight` and look for `state` set to `"verified"` after local zk-STARK verification. |

Inspect connectivity and proof verification separately. These fields can be
absent when QUIC is unset or no audit has started, respectively.

```javascript
eth.pqCommitteeStatus().transport
eth.pqCommitteeStatus().audit
```

#### 4. Keep signing through the transition

A running validator with a confirmed binding and an unlocked PQ key switches
automatically. Leave it running. If mining stops or the node restarts, the
unlocked key is cleared. Check `eth.pqCommitteeStatus().active` and use the
**same** wallet from `personal.listPQAccounts()`.

- **Before activation**, including dual signing, start mining with the Ed25519
  account. Repeat the command below to unlock the confirmed pair.
  `eth.registerPQKey("<Ed25519 mining address>", "<PQ address>")`
  This returns `pending: false` even after registration closes. No new
  registration is submitted.
- **After activation**, start mining with the registered PQ address and its
  passphrase. Ed25519 mining is disabled. A new validator can use its own
  PQ wallet to start as a candidate. Only the registered key can resume the
  existing seat.

Miner commands
--

For Newchain, use [Newchain mining and rewards](#newchain-mining-and-rewards).
The two command formats below apply only to migration networks.

Run `miner.start` only if mining is stopped. Replace the placeholders and
run **one** of the commands below in a private IPC console. The passphrase
is visible as you type. Keep the leading space to exclude the line from
console history.

Before activation, including dual signing, use the Ed25519 mining account.

```javascript
 miner.start(1, "<Ed25519 mining address>", "<Ed25519 passphrase>")
```

After activation, use the PQ validator wallet.

```javascript
 miner.start(1, "<PQ address>", "<PQ passphrase>")
```

A successful start returns `"Mining started"`. Use `eth.miningAddress` to check
the signing address and `eth.coinbase` to check the recipient. Reapply any custom reward
address with `miner.setEtherbase("<ECDSA reward address>")` after a restart.
See [PQ validator commands over IPC](#pq-validator-commands-over-ipc) for
registration and signer readiness.

| Command | Purpose |
| --- | --- |
| `miner.status()` | Check the node's current role and whether mining is running. |
| `miner.content()` | List candidates in the local candidate pool. |
| `miner.stop()` | Stop mining and consensus participation on this node. |

More APIs
---
[ref eth apis](https://geth.ethereum.org/docs)

Example scripts to run cypher quickly
---
You can copy the `./build/bin/cypher` to the [cypher-bin](https://github.com/cypherium/cypher-bin.git) repo's corresponding directory such as `linux or darwin`
