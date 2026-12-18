# PQ-CypherBFT public testnet

| Chain ID / Network ID | Currency | Wallet RPC | Explorer |
| --- | --- | --- | --- |
| `161666` | CPH | `https://rpc.funoncypherium.org/` | [Blocks](https://exp.funoncypherium.org/) · [Consensus](https://exp.funoncypherium.org/consensus) |

Follow steps 1–3 to sync. Continue to step 4 to mine after PQ activation.
You can sync without a wallet or a committee seat.

**Returning from the previous testnet run?** Stop the previous client and
use a fresh data directory for this run, even though the chain ID is still
`161666`. For example, export `CYPHER_DATADIR="$HOME/chaindb-161666-ex"`
before launching. Keep your encrypted wallets backed up. Do not copy the
old chain database or committee file into the new directory.

## 1. Build on Linux

Use Debian or Ubuntu **x86-64** with Bash and sudo access. Install Git and
CA certificates first if needed (`sudo apt-get update && sudo apt-get install -y git ca-certificates`).
[update.sh](update.sh) installs or updates system packages, Go, Rust, Node.js and PM2.

```bash
git clone --branch publicTestNet --single-branch \
  https://github.com/CypherTroopers/PQ-CypherBFT_testnet.git "$HOME/cypher-161666-src" &&
cd "$HOME/cypher-161666-src" &&
./update.sh &&
export PATH="/usr/local/go/bin:/usr/local/bin:$HOME/.cargo/bin:$PATH" &&
make cypher
```

Keep `build/bin/cypher` and the proof worker `build/bin/qc` together.
Run the remaining shell commands from `$HOME/cypher-161666-src` as the same user.

## 2. Start one node with PM2

Run **one** command. Each script registers and starts the node in PM2.
Mining requires a separate IPC command after sync.

| Choose a mode | Run once | PM2 name |
| --- | --- | --- |
| Miner with local IPC | `./start-miner.sh` | `cypher-miner` |
| Miner with local IPC and [public RPC](#public-rpc) | `./start-rpc-miner.sh` | `cypher-rpc-miner` |

Both scripts use [start.sh](start.sh) to download, verify and extract the
[393884 snapshot](https://github.com/CypherTroopers/tarlatest/releases/tag/393884)
on first use. Allow about 540 MiB for the download, 2.4 GiB for extraction
and room for the archive to grow. Restarts reuse `$HOME/chaindb-161666`.
Keep your mainnet data separate.

- Allow TCP/UDP **6000** for peers and UDP **7102** and **7112** for mining.
  Use a reachable public IPv4 address. If behind NAT, forward the same
  port numbers and preserve the source UDP port for QUIC reachability checks.
  Only the RPC mode needs TCP **8000**.
- The scripts look up your public IPv4 address at `https://ifconfig.io`.
  To supply it yourself, export `NODE_IP` before launch.
- Discovery v4 and v5 share the P2P UDP port by default. Allow inbound
  and outbound UDP for discovery and TCP on the same port for peer connections.
  When running several nodes, use a unique data directory and P2P port for
  each. Check the advertised IP and port with `admin.nodeInfo.enode`.
  The `cypher` flags `--discovery.v4=false` and `--discovery.v5=false`
  disable individual discovery protocols. `--nodiscover` disables both.
- Check `pm2 status`. For logs, use `pm2 logs cypher-miner --lines 30 --nostream`
  or substitute `cypher-rpc-miner`.

## 3. Check synchronization over IPC

When the IPC socket appears, attach from the repository directory.

```bash
./build/bin/cypher attach "ipc:${CYPHER_DATADIR:-$HOME/chaindb-161666}/cypher.ipc"
```

Run each command separately in the **IPC console**. Replace each quoted
placeholder with your own value, keeping the quotes.

```javascript
Number(eth.chainId())
net.version
net.peerCount
admin.nodeInfo.enode
admin.peers.filter(function (p) { return !p.network.static && !p.network.trusted }).length
eth.syncing
eth.blockNumber
eth.keyBlockNumber
eth.pqCommitteeStatus().active
```

The filtered count excludes static and trusted peers. It can start at zero
while the node is connected to the initial four peers. It counts connections
in both directions. Both IDs must be `161666`. Wait for peers, `eth.syncing === false` and a
transaction height matching the [explorer](https://exp.funoncypherium.org/).
A disconnected node can also report `false`. [Compare block hashes](#verify-sync)
if unsure. For mining, wait for **key block 374698** or later and `active === true`.

## 4. Start mining and set MetaMask rewards

Use the attached IPC console. After activation, new miners join with an
ML-DSA-44 wallet. They can submit PoW without prior committee registration.

**Choose your PQ signing wallet.** List the wallets on this node first.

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
Back up the encrypted `.pq` file under `keystore/pq/` and store the
passphrase separately.

**Choose the reward recipient.** In MetaMask, use the network settings at
the top of this page and copy your EVM account's public `0x` address.
Verify the full address. You never need to import or unlock this account
on the node. Keep your MetaMask private key and recovery phrase off the server.

**Start mining.** Use the **PQ wallet passphrase**. It is visible while
typing. Keep the leading space before `miner.start` to skip console history.

```javascript
 miner.start(1, "<PQ address>", "<PQ passphrase>")
```

After `"Mining started"`, immediately set and verify the reward address.
If mining is already running, go straight to these commands.

```javascript
miner.setEtherbase("<your MetaMask 0x address>")
eth.coinbase
eth.coinbase.toLowerCase() === "<your MetaMask 0x address>".toLowerCase()
eth.miningAddress
miner.status()
```

The setter and address comparison should both return `true`.
`eth.miningAddress` shows the PQ signing address.
**Repeat the reward setting after every successful `miner.start`.**
Each start resets the recipient to the mining address. The override applies
to new work and leaves the PQ signing key and past rewards unchanged.
Type `exit` to close IPC while PM2 keeps the node running.

## Restart or switch modes

| Mode | Restart the registered node | Stop the node |
| --- | --- | --- |
| Local IPC | `pm2 restart cypher-miner` | `pm2 stop cypher-miner` |
| Public RPC | `pm2 restart cypher-rpc-miner` | `pm2 stop cypher-rpc-miner` |

PM2 restarts the node. To resume mining, repeat steps 3–4 with your
**existing PQ wallet**. Check committee availability before stopping a validator.
To change modes, remove the old PM2 entry with `pm2 delete cypher-miner` or
`pm2 delete cypher-rpc-miner`, then run the other launcher. This keeps your data and keys.

<details>
<summary>Custom data directory and foreground commands</summary>

Export `CYPHER_DATADIR` with an absolute path before launching and use the same
value when attaching. PM2 keeps the chosen paths and IP until you replace its entry.

- `./start.sh --setup-only` prepares the snapshot without starting a node.
- `./start.sh` starts a foreground node with a console.
- `./start.sh --no-console` runs in the foreground without a prompt.

Use only one process per data directory. Both foreground modes leave HTTP
and WebSocket RPC off. Attach over IPC for PQ wallet and mining commands.

</details>

## Public RPC

Only [start-rpc-miner.sh](start-rpc-miner.sh) exposes HTTP on
`http://<NODE_IP>:8000/`. Its gateway checks both IDs before listening.
It permits selected queries and `eth_sendRawTransaction` for transactions
signed by the sender. Each batch item is checked. Node signing, account
unlocking and miner controls are blocked. Both launchers leave WebSocket RPC off.

**Keep `127.0.0.1:18545` private.** Only forward traffic to the gateway on
port 8000. Browser requests from all origins are allowed. For HTTPS, put a
rate-limited TLS proxy in front of `http://127.0.0.1:8000/` with `Host: localhost`
and restrict direct access to the port. The script leaves DNS, TLS and firewall rules to you.

Check the gateway locally after the log shows `Public 161666 RPC listening`.
Expect `0x27782` (161666).

```bash
curl -fsS http://127.0.0.1:8000/ -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
```

## Verify sync

<details>
<summary>Check a block hash against the public RPC or troubleshoot missing peers</summary>

In another terminal, get a recent transaction block number and hash.

```bash
curl -fsS https://rpc.funoncypherium.org/ -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",false]}' |
  python3 -c 'import json,sys; b=json.load(sys.stdin)["result"]; print(int(b["number"],16),b["hash"])'
```

Once your node reaches that height, run `eth.getBlock(Number("<height>")).hash` in IPC
using the printed decimal number. The hashes must match. Also compare
`eth.getBlock(393884).hash` with `parentHash` in the [manifest](#public-committee-and-peers).
If the node stays at the snapshot, check `admin.peers` and outbound TCP to
`77.216.193.77` on ports 31000–31003.

</details>

## Miner commands

<details>
<summary>Check PoW, committee selection, rewards and local accounts</summary>

The worker builds the Ethash dataset and submits PoW automatically.
`miner.content()` shows candidates. The first open rotation is key block
**374699**. A confirmed rotation must select your key before you can vote.
Refresh these checks after each rotation.

```javascript
eth.pqCommitteeStatus().members.filter(function (m) { return m.pqAddress && m.pqAddress.toLowerCase() === "<PQ address>".toLowerCase() }).length
eth.pqCommitteeStatus().localSignerReady
eth.pqCommitteeStatus().transport
eth.pqCommitteeStatus().audit
```

A count of 1 and `localSignerReady === true` indicate a local signer for a
current seat. The node votes automatically and resumes PoW if replaced.
`miner.stop()` stops mining and voting while the node stays online.

### Ex-Committee after PQ activation

After key **374698** is confirmed, check `eth.pqCommitteeStatus().exCommittee`.
The public policy is `oldest-pow`. Starting at **374699**, a normal PoW
replacement puts the outgoing leader on standby for up to five key blocks
with the four-seat committee. A rotation without a replacement adds no standby.

Keep mining and leave the RNet ports reachable while on standby. Standbys
can win a PoW seat again and have no ordinary committee vote. Recovery
selects eligible standbys oldest first. Check `localRole`, `retirements`,
`protected` and `contacts` in the same IPC response. The standby list
starts empty and fills only as leaders leave. With four active seats, the
first four eligible standbys enable protection. Before that, recovery
requires a quorum of the active committee. A heartbeat timeout alone
cannot transfer a seat.

### Check the reward recipient

The proposer earns the block reward. For a confirmed block your node proposed
after setting the recipient, replace every `<height>` with the same decimal
**transaction block number** and use the reward address for that block.

```javascript
eth.getBlockByNumber(Number("<height>"), false).miner.toLowerCase() === "<reward address>".toLowerCase()
web3.fromWei(eth.getBalance("<reward address>", Number("<height>")).minus(eth.getBalance("<reward address>", Number("<height>") - 1)), "ether").toFixed(18)
```

The comparison should return `true`. The balance change in CPH can include
fees and unrelated transfers. For a local ECDSA recipient, create an account
once with `personal.newAccount()` and back up the keystore. `eth.accounts`
lists regular accounts. Use `personal.listPQAccounts()` for validator wallets.

</details>

## PQ validator commands over IPC

<details>
<summary>Initial committee only — registration, dual signing and recovery</summary>

The [testnet schedule](params/config.go) uses **key block heights**.
New miners joining after activation can skip this section.

| Key height | Action |
| --- | --- |
| 374688 | Snapshot with four initial seats |
| 374690–374694 | Confirm PQ registrations while BLS voting continues |
| 374692 | Switch RNet to QUIC after confirmation |
| 374695–374697 | Require both BLS and ML-DSA-44 signatures |
| 374698 | Require ML-DSA-44 alone for the activation key block and subsequent consensus |
| 374699 onward | Allow PoW entry and normal leader retirement under `oldest-pow` |

Before activation, use the committee member's Ed25519 mining address.
Use the PQ and reward addresses from step 4. Skip the start command
if already mining. Keep the leading space before `miner.start`.

```javascript
 miner.start(1, "<Ed25519 mining address>", "<Ed25519 passphrase>")
miner.setEtherbase("<your MetaMask 0x address>")
eth.pqCommitteeStatus().openForNextKeyBlock
```

When the next key block is open for enrollment, register each member over
its own IPC connection. Enter the Ed25519 passphrase first, then the PQ
passphrase. Use the actual mining address even if the payout address changed.

```javascript
eth.registerPQKey("<Ed25519 mining address>", "<PQ address>")
eth.getPQKey("<PQ address>")
eth.pqCommitteeStatus()
```

- `pending: true` means inclusion is still pending. Recheck after the next key
  block. `eth.getPQKey` returns the confirmed public key or `null`.
- Check `registrationsComplete` and each member's `localSignerReady`.
  Check `transport.quicReady` before QUIC activation and `transport.active` afterwards.
- `dualSigning` applies to ordinary blocks. `nextKeyDualSigning` applies to the
  next rotation. After a rotation, `audit.state` becomes `"verified"` when
  local zk-STARK verification succeeds. Auditing runs independently of finality.

A running validator with a confirmed and unlocked key transitions automatically.
After a restart before activation, resume Ed25519 mining and repeat
`eth.registerPQKey("<Ed25519 mining address>", "<PQ address>")` to reopen the same confirmed pair.
After activation, use the registered PQ wallet in step 4 to resume the seat.

</details>

## Public committee and peers

<details>
<summary>Fork history and pinned startup data read by start.sh</summary>

Transaction blocks through **393884** retain chain ID **16166**.
Block **393885** starts chain **161666**. Even after rotations, every new
node starts with the [original snapshot](core/testnet.go) and four ordered
seats. The launcher extracts and verifies both files below automatically.

<!-- 161666 committee.json -->
```json
{
  "block": 393885,
  "parentHash": "0x1be05d5201f8461d3b164255796ca606e24c4b6bf038f54579a7203f215ee7f9",
  "keyNumber": 374688,
  "keyHash": "0x84333b458dc50c9452805f1c6a68a13636e2000ee20f324f9c98f13df2432fca",
  "committeeHash": "0x45e88baa678717dd42cc5f73adb4d3b6231768885b5507a4e64f6447886e05f4",
  "exCommittee": {
    "startKey": 374698,
    "policy": "oldest-pow",
    "public": true
  },
  "committee": [
    {
      "address": "77.216.193.77:32000",
      "coinbase": "0x3C6D5DdCA03E2a6bC20434F6cb67b0c5Da9c1756",
      "public": "ffa3e3b757c2f8efd0692b052f0361750554cc6b0852ea7d276d0a6cdefc2319273b6d09ba79a74677e46cb81b2f4d46ad7127ebd4bd38084fa9d9112198a51b"
    },
    {
      "address": "77.216.193.77:32001",
      "coinbase": "0x6845860825D842eEDf354FAFc7575687f6C8852F",
      "public": "f565f5935cf0ffc197a58883d059d834e6c972b61f08a32c9bb78a7e03a30f1eb649b1e52ff4adb278b75b6ed611d3262d3c4a81519078e151127ec57988d00e"
    },
    {
      "address": "77.216.193.77:32002",
      "coinbase": "0x0a279BF711574eFf383D062486359418301eEf2E",
      "public": "65614720444c3d67dc4df3ae83606161406aec599eb231d04a3756d0afa9ca18d99378c719128816086d627feca321009a489577815893614a2c0cdc63aca685"
    },
    {
      "address": "77.216.193.77:32003",
      "coinbase": "0x350090374312EE8ADdEc2bc1543550653D4f7221",
      "public": "61cdd8f7ab7eea159f3eb7464ac316326f84ed494d0058e9a30fdcd6496e882140b9c229284f2fd8730fab6cf08f80f27379541302c21e5c2a212472999f3a14"
    }
  ]
}
```

<!-- 161666 peers.toml -->
```toml
[Node.P2P]
StaticNodes = [
  "enode://a542c42a364a474457c5e32abaa058db6b13789e5f9d48c4b41686d30d53e2f79f51c1253dcb792dd3e7ff8b22b066ca7375a51a9fb6868aa998f47242681ee4@77.216.193.77:31000",
  "enode://64eb0f6d50f63156b4f72b92517f142a94048f93249a5df1af667090ff26a45857ebf6a9e1cf8de16489daec749d57b339148db8ccbaea72bcf8d4a2a5c3dbe6@77.216.193.77:31001",
  "enode://25cda75eff840d77c1d4e39b35ac4b47f548790ef33d9d2f9ec99bac49c0c42f322cb60b21cf5c3b9cfa648c114296ae3279f7d245f753a765909fd44adb5bf3@77.216.193.77:31002",
  "enode://6230cb3b9d0577a8870f2074b813fb1c8b94f0e1b7fd941e0575f9e7debfdfcc260d98b94722159df9981db1043bb6afbcb36698337520c3d6cadee87aa0f2b0@77.216.193.77:31003",
]
```

</details>
