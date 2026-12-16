cypher Tutorial
===

Public testnet fork
--

This branch supports chain ID 161666 from transaction block 393885.
The inherited history through block 393884 uses chain ID 16166.
The four validator identities and their endpoints are supplied separately.
See [the fork configuration](params/config.go) and [committee validation](core/testnet.go).

The fork requires a separate data directory with the matching snapshot and
a public committee manifest. This repository does not include operator
configuration. The fork requires network ID 161666. A fresh genesis database
cannot start this fork.

After PQ activation, follow [Join as a common miner](#join-as-a-common-miner)
to compete for a seat with a new validator wallet. See
[Miner commands](#miner-commands) to start mining, set an EVM reward
wallet and verify a payment.

Go version
--
The module requires [Go 1.27.5](https://go.dev/dl/) or newer. With
`GOTOOLCHAIN=auto`, run `go version` in the repository to select the required
toolchain before building. By default, the node advertises eth/66–69 and
negotiates the highest version shared with each peer on connection. Restart all
nodes with the updated binary. The original network uses ID 16166.
Old eth/63–64 peers cannot connect to the default configuration.



On chain 16166, EIP-2565 and fixed-price transfers start at transaction block
400000. The EVM then upgrades every 100 transaction blocks through Berlin
(400100), London (400200), Shanghai (400300), Cancun (400400), Prague (400500)
and Osaka (400600). Blob transactions and Amsterdam remain disabled.
Update all nodes before block 400000. A database using the previous schedule
with Berlin at 420000 can adopt this schedule through head 400099. From 400100
onward, the client rejects that schedule change to protect imported history.

CypherBFT validator builds
--

`make cypher` also requires a Rust toolchain with Cargo. It builds the locked
Plonky3 worker in `PQ/air`. Keep `build/bin/qc` beside `build/bin/cypher`
when installing a validator. The node only looks in its executable directory.
The worker receives public QC data and has no access to the validator signer
through its input protocol.

See [PQ validator commands over IPC](#pq-validator-commands-over-ipc) for
wallet creation, registration, status checks and restarts.

The four PQ key heights in [params/config.go](params/config.go) are unset on
16166. Register validator keys from `PQRegistrationStartKeyHeight` through
`PQRegistrationEndKeyHeight` inclusive. The next key block requires BLS and
ML-DSA-44 signatures from each voting seat. `PQActivationKeyHeight` must leave
at least one such key block. The activation key block itself uses only
ML-DSA-44. Leaving activation unset continues dual signing. Ordinary blocks
use the rules of their confirmed key parent. Unregistered seats cannot vote
during dual signing and still count toward the quorum denominator.

Set `RNetQUICKeyHeight` after the first enrollment key and no later than
the last one for QUIC proof distribution. Reserve UDP `rnetport + 10` on
each validator. In `eth.pqCommitteeStatus()`, `dualSigning` describes ordinary
blocks and `nextKeyDualSigning` describes the next rotation. Check
`transport.quicReady` before the transport cutover.

After a committed rotation, the new leader generates and verifies the
ML-DSA-44 proof and distributes it over QUIC. The next two seats start
local recovery after 45 and 75 seconds without a valid proof. Later seats
stagger their attempts. Without QUIC, each member audits locally. The
`audit` field reports the local result. A successful send does not certify
peer verification. An audit failure does not change finality. Restarting
rechecks the current key.

The repository uses a legacy vendor layout. To run checks from the repository root, use

```sh
go test -mod=readonly -buildvcs=false ./...
go vet -mod=readonly -buildvcs=false ./...
```

If `GO111MODULE=off` was previously saved globally, remove that override once:

```
go env -u GO111MODULE
```

Bls crypto gmplib 
--
 ``` 
apt-get update && apt-get install -y gcc cmake libssl-dev openssl libgmp-dev bzip2 m4 build-essential git curl gcc libc-dev wget texinfo

wget https://ftp.gnu.org/gnu/gmp/gmp-6.1.2.tar.bz2
tar -xjf gmp-6.1.2.tar.bz2
cd gmp-6.1.2
./configure --prefix=/usr --enable-cxx --disable-static --docdir=/usr/share/doc/gmp-6.1.2
sudo make  
sudo make html  
sudo make check  
sudo make install  
sudo make install-html 
sudo cp -rf /usr/lib/libgmp* /usr/local/lib/
 ``` 
Install the openssl
--

for linux
 ```
sudo apt-get install openssl
sudo apt-get install libssl-dev
 ```
for mac:
 ```
git clone https://github.com/openssl/openssl
cd openssl
sudo ./config --prefix=/usr/local/openssl
make
make install
openssl version
 ```
Download repository
---
 We suggest you switch your computer account to root account
 #### 1. Install Git:
   for linux,run follow command:
    ```
   sudo apt-get install git  
    ```

   for mac,visit follow URL to install:
    ```
    http://sourceforge.net/projects/git-osx-installer/
    ```
 #### 2. Open the terminal and clone repository:
 ```
  git clone --branch publicTestNet --single-branch https://github.com/CypherTroopers/PQ-CypherBFT_testnet.git cypher
  cd cypher
  ls
  make cypher
 ```
Tips:according to you system,please copy `./crypto/bls/lib/yoursystem/*` to `./crypto/bls/lib/` for bls library.

Node options
---


    
   The IPC interface is enabled by default and exposes all the APIs supported by `cypher`,
    whereas the HTTP and WS interfaces need to manually be enabled and only expose a
    subset of APIs due to security reasons. These can be turned on/off and configured as
    you'd expect.
    
   HTTP based JSON-RPC API options:
    
   * `--addr` HTTP-RPC server listening interface (default: `localhost`)
   * `--rpcport` HTTP-RPC server listening port (default: `8000`)
   * `--port` P2P listening port (default: `6000`)
   * `--api` API's offered over the HTTP-RPC interface (default: `eth,net,web3`)
   * `--corsdomain` Comma separated list of domains from which to accept cross origin requests (browser enforced)
   * `--ws` Enable the WS-RPC server
   * `--wsaddr` WS-RPC server listening interface (default: `localhost`)
   * `--wsport` WS-RPC server listening port (default: `8000`)
   * `--wsorigins` Origins from which to accept websockets requests
   * `--rpcapi` API's offered over the IPC-RPC interface (default: `admin,debug,eth,miner,net,personal,shh,txpool,web3`)
   * `--ipcpath` Filename for IPC socket/pipe within the datadir (explicit paths escape it)
   * `--nat value`  NAT port mapping mechanism (any|none|upnp|pmp|extip:<IP>) (default: "any")
   * `--rnetport` Committee consensus port(default: `7100`)
   * `--verbosity` Output log level,max value is 6(default: `4`)
   * `--datadir` Data directory for the databases and keystore
   * `--networkid` Network identifier (16166 for mainnet, 161666 for the snapshot fork)
   * `--datadir` Blockchain garbage collection mode ("full", "archive") (default: "full")
   * `--bootnodes`  The first time a node connects to the network it uses one of the predefined bootnodes. Through these bootnodes a node can join the network and find other nodes.
   * `--mine`  Enable mining	
   * `--console` Start an interactive JavaScript environment
    
   You'll need to use your own programming environments' capabilities (libraries, tools, etc) to
   connect via HTTP, WS or IPC to a `cypher` node configured with the above flags. You
   can reuse the same connection for multiple requests!
    
   **Note: Please understand the security implications of opening up an S based
   transport before doing so! Hackers on the internet are actively trying to subvert
   Cypherium nodes with exposed APIs! Further, all browser tabs can access locally
   running web servers, so malicious web pages could try to subvert locally available
   API
    
With the database up and running, try out these commands
--

#### 1. eth.txBlockNumber
Check the transaction block height.
#### 2. personal.newAccount()
Enter and confirm a passphrase when prompted.

#### 3. net
List the peer nodes's detail from  P2P network.
#### 4. admin.peers
List the number of peer nodes from  P2P network.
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

Run the JavaScript commands on **each validator**. Replace the placeholders
with the local addresses, including `0x`. Wallet creation, listing and
registration require local IPC. PQ wallets sign CypherBFT messages and are
separate from EVM accounts and reward addresses.

### 1. Select the local PQ wallet

```javascript
personal.listPQAccounts()
```

If the wallet already exists, set `var pqAddress = "<existing PQ address>"`
using its address from the list. Otherwise, create one wallet and enter a
nonempty passphrase twice.

```javascript
var pqAddress = personal.newPQAccount()
pqAddress
```

Save the returned `0x` address. Back up the encrypted `.pq` file in the
keystore's `pq/` subdirectory and keep the passphrase separately. Creating a
wallet does not register it with the committee.

### 2. Register while BLS mining is running

Use the Ed25519 mining address for this committee member. Enter it explicitly
because `miner.setEtherbase()` can change the value of `eth.coinbase`.

```javascript
var edAddress = "<Ed25519 mining address>"
miner.status()
eth.pqCommitteeStatus().openForNextKeyBlock
```

If mining is stopped, follow [Miner commands](#miner-commands) first.
Submit a new registration only when `openForNextKeyBlock` is `true`.
The **next key block** must fall within the configured registration window.
With the heights unset, new registrations stay closed.

```javascript
eth.registerPQKey(edAddress, pqAddress)
```

Enter the Ed25519 passphrase first, then the PQ passphrase. A response with
`pending: true` means the request awaits inclusion. `sent` and `failed`
count successful and failed sends to other members. Check confirmation
after the next key block.

### 3. Check confirmation and readiness

```javascript
eth.getPQKey(pqAddress)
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

### 4. Keep signing through the transition

A running validator with a confirmed binding and an unlocked PQ key switches
automatically. Leave it running. If mining stops or the node restarts, the
unlocked key is cleared. Check `eth.pqCommitteeStatus().active` and use the
**same** wallet from `personal.listPQAccounts()`.

- **Before activation**, including dual signing, start mining with the Ed25519
  account. Set `edAddress` and `pqAddress` again in the new console, then run
  `eth.registerPQKey(edAddress, pqAddress)` to unlock the confirmed pair.
  This returns `pending: false` even after registration closes. No new
  registration is submitted.
- **After activation**, start mining with the registered PQ address and its
  passphrase. Ed25519 mining is disabled. A new validator can use its own
  PQ wallet to start as a candidate. Only the registered key can resume the
  existing seat.

Join as a common miner
--

On **161666 only**, the limit on members outside the initial roster ends
when key block **374698** is confirmed. The first open rotation is **374699**.
You can start with a new ML-DSA-44 wallet without an entry in
`TrustedAddressList`, an Ed25519 account or `eth.registerPQKey`. The four
seats turn over one at a time. Finding a valid PoW makes you a candidate.
You gain a vote only when a confirmed key block selects your key.

### 1. Start a separate node

Build with `make cypher` and keep `qc` beside `cypher`. Obtain the original
snapshot at transaction block 393884 (key block 374688), its SHA-256
checksum, the public fork committee JSON and a testnet peer's enode URL
from the operator. Use a separate data directory with your own node key
and keystore. Skip `init` and `eth.rescueCommittee`.

Run these commands from the repository root. Replace the example paths
and IPv4 address. Keep the same data directory and manifest on restart.

```sh
DATA="$HOME/cypher-161666"
MANIFEST="/path/to/committee.json"
NODE_IP="192.0.2.10"
```

**First setup only** — place the archive and its checksum file in the
same directory. Check that the last command succeeds before starting.

```sh
(
  cd /path/to/snapshot &&
  sha256sum -c chaindata0-393884.tar.zst.sha256 &&
  mkdir -p "$DATA" && mkdir "$DATA/cypher" &&
  tar -I zstd -xf chaindata0-393884.tar.zst -C "$DATA/cypher" &&
  test -s "$DATA/cypher/chaindata/CURRENT"
)
```

Use an IPv4 address reachable by the committee. The example uses TCP
30303 for ETH and UDP 7100 for RNet with QUIC on UDP 7110
(`rnetport + 10`). Allow the relevant ports through your firewall and NAT.
Keep HTTP and WebSocket RPC disabled.

```sh
./build/bin/cypher --datadir "$DATA" --networkid 161666 \
  --forkcommittee "$MANIFEST" --syncmode full --gcmode archive \
  --cache 512 --miner.threads 1 --nat "extip:$NODE_IP" \
  --port 30303 --rnetport 7100 \
  --nodiscover --bootnodes "" --discovery.dns ""
```

### 2. Connect and check the chain

In another terminal, attach to the same data directory.

```sh
./build/bin/cypher attach "ipc:$HOME/cypher-161666/cypher.ipc"
```

In the IPC console, add the operator's testnet peer. Repeat for other
peers and after restarts if you use manual peering.

```javascript
admin.addPeer("<testnet enode URL>")
Number(eth.chainId())
net.version
net.peerCount
eth.syncing
eth.blockNumber
eth.keyBlockNumber
eth.pqCommitteeStatus().active
```

Check that both IDs are 161666, at least one peer is connected, both
heights match a current testnet peer, `eth.syncing` is `false` and
`active` is `true`. An isolated node can also report `eth.syncing === false`.

### 3. Start PoW and set the reward address

Create a PQ wallet **once** and enter its passphrase at the prompts.

```javascript
var pqAddress = personal.newPQAccount()
pqAddress
```

Back up the encrypted `.pq` file and keep its passphrase separately.
On restart, run `personal.listPQAccounts()` and set
`var pqAddress = "<your PQ address>"` to reuse the same wallet.

Use an ECDSA address you control on the testnet for rewards. If you need
one, [create a reward wallet](#choose-an-evm-reward-wallet) first.
Run each line separately in the private IPC console. The passphrase is
visible as you type. Keep the leading space before `miner.start` to
exclude the line from console history.

```javascript
var rewardAddress = "<your 0x EVM address>"
 miner.start(1, pqAddress, "<PQ passphrase>")
miner.setEtherbase(rewardAddress)
eth.coinbase
miner.status()
miner.content().length
```

Expect `"Mining started"` and then `true`. Each successful `miner.start`
resets both the reward recipient and `eth.coinbase` to the PQ address.
**Run `miner.setEtherbase` after every start to receive EVM rewards.**
The override applies to newly created work. It leaves the PQ signing
key and past rewards unchanged.

Once your node proposes a confirmed block, [verify the reward](#verify-a-block-reward).

### 4. Check selection and voting

The worker builds the Ethash dataset, searches for PoW and submits it
automatically. Initial dataset generation can take several minutes.
`miner.content()` shows the local pool. Other nodes verify the PoW and
probe your RNet endpoint before admitting it to their pools.

```javascript
var s = eth.pqCommitteeStatus()
s.members.filter(function (m) {
  return m.pqAddress && m.pqAddress.toLowerCase() === pqAddress.toLowerCase()
}).length
s.localSignerReady
s.transport.active
miner.status()
```

Refresh `s` after each rotation. A match count of 1 and
`localSignerReady === true` confirm a local signer for a current seat.
The node switches to voting automatically and resumes PoW if replaced.
Use `miner.stop()` to stop mining. Stopping an active validator can
interrupt consensus.

Miner commands
--

Use a private IPC console on the mining node. Check `miner.status()` and
`eth.pqCommitteeStatus().active` before choosing the signing account.

### Choose an EVM reward wallet

Prepare the recipient before starting so you can set it immediately.
If you already control an ECDSA wallet on this network, enter its public
`0x` address. The node only needs the address to pay an external wallet.

```javascript
var rewardAddress = "<your 0x EVM address>"
```

To create a local ECDSA wallet instead, run the following **once**.
Enter and confirm its passphrase, then back up the encrypted keystore
file and store the passphrase separately.

```javascript
var rewardAddress = personal.newAccount()
rewardAddress
```

Check the full address against your wallet. In a new console, set
`rewardAddress` again using the saved address. Receiving a reward
requires no wallet unlock.

### Start mining and set the recipient

If mining is already running, skip `miner.start` and run only
`miner.setEtherbase(rewardAddress)` to change the recipient.
Otherwise, run **one** of the two sequences below, one line at a time.
Use the mining wallet's passphrase. It is visible as you type. Keep the
leading space before `miner.start` to exclude it from console history.

**Before PQ activation** (`active === false`), including dual signing,
use the Ed25519 mining account.

```javascript
 miner.start(1, "<Ed25519 mining address>", "<Ed25519 passphrase>")
miner.setEtherbase(rewardAddress)
```

**After PQ activation** (`active === true`), use the ML-DSA-44 validator
wallet from `personal.listPQAccounts()`.

```javascript
 miner.start(1, "<PQ address>", "<PQ passphrase>")
miner.setEtherbase(rewardAddress)
```

**After every successful `miner.start` (`"Mining started"`), immediately
run `miner.setEtherbase` and check for `true`.** This includes restarting
mining in the same process. Startup resets both the block reward recipient
and `eth.coinbase` to the mining address.
The override applies to newly created work. It leaves the consensus key
and past rewards unchanged.

```javascript
eth.coinbase.toLowerCase() === rewardAddress.toLowerCase()
miner.status()
```

See [PQ validator commands over IPC](#pq-validator-commands-over-ipc) for
registration and how to restore the PQ signer during dual signing.

### Verify a block reward

The proposer earns the block reward. Submitting PoW or holding a seat
alone does not earn it. For a confirmed block your node proposed after
the override, replace `<height>` with its **transaction block number**.

```javascript
var h = Number("<height>")
eth.getBlockByNumber(h, false).miner.toLowerCase() === rewardAddress.toLowerCase()
var delta = eth.getBalance(rewardAddress, h).minus(eth.getBalance(rewardAddress, h - 1))
web3.fromWei(delta, "ether").toFixed(18)
```

The comparison should return `true`. The last line shows the net balance
change in CPH. The Web3 unit `"ether"` divides wei by 10¹⁸. Transaction
fees and other activity at this address can affect the amount.

### Check or stop mining

| Command | Purpose |
| --- | --- |
| `miner.status()` | Check the node's current role and whether mining is running. |
| `miner.content()` | List candidates in the local candidate pool. |
| `miner.stop()` | Stop mining and consensus participation on this node. |

More APIs
---
[ref eth apis](https://geth.ethereum.org/docs)
