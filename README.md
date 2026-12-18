cypher Tutorial
===

Public iP for VPS is needed
--
Your ip of your machine or VPS which used to deploy cypher node  must be `public IP`.such AWS ec2 which has `public IP` to deploy your cypher node!
Please open 8000,6000,9090,7100 ports for UDP and TCP rule for VPS.

Go version
--
The module requires [Go 1.27.5](https://go.dev/dl/) or newer. With
`GOTOOLCHAIN=auto`, run `go version` in the repository to select the required
toolchain before building. By default, the node advertises eth/66–69 and
negotiates the highest version shared with each peer on connection. Restart all
nodes with the updated binary. Keep `--networkid 16166` for this network.
Old eth/63–64 peers cannot connect to the default configuration.

Discovery v4 and v5 share the P2P UDP port by default. Allow inbound
and outbound UDP for discovery and TCP on the same port for peer connections.
When running several nodes, use a unique data directory and P2P port for
each. Check the advertised IP and port with `admin.nodeInfo.enode`.
The `cypher` flags `--discovery.v4=false` and `--discovery.v5=false`
disable individual discovery protocols. `--nodiscover` disables both.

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

The four PQ key heights in [params/config.go](params/config.go) are unset by
default. Register validator keys from `PQRegistrationStartKeyHeight` through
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
  git clone --branch save16166 --single-branch https://github.com/CypherTroopers/PQ-CypherBFT_testnet.git cypher
  cd cypher
  ls
  make cypher
 ```
Tips:according to you system,please copy `./crypto/bls/lib/yoursystem/*` to `./crypto/bls/lib/` for bls library.

 Run the cypher
 ---

 #### init database
 ```
./build/bin/cypher --datadir chaindbname init ./genesis.json
 ```
 #### run node
 ```
./build/bin/cypher --datadir chaindbname --networkid 16166 --syncmode full
 ```
 #### start up parameters help
    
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
   * `--networkid` Network identifier (16166 for mainnet)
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
    
Congratulations! You have started cypherium node successfully!

With the database up and running, try out these commands
--

#### 1. eth.txBlockNumber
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

### 1. Select the local PQ wallet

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

### 2. Register while BLS mining is running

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

### 3. Check confirmation and readiness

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

### 4. Keep signing through the transition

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
