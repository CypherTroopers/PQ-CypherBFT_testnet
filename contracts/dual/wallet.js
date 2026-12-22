// All private operations stay in MetaMask or the offline cypher command.
// This client builds a one-operation bundle and submits it via MetaMask.
"use strict"
const $ = id => document.getElementById(id)
const {Interface, TypedDataEncoder, getAddress, getCreateAddress, toQuantity, toBeHex,
    formatEther, parseEther, keccak256, concat, dataLength, isHexString, ZeroAddress, ZeroHash} = ethers
const accountABI = new Interface(artifacts.DualAccount.abi)
const epABI = new Interface(artifacts.EntryPoint.abi)
const verifier = "0x0000000000000000000000000000000000000c44"
const chainId = 1616666
const operationTypes = {PackedUserOperation: [
    {name:"sender", type:"address"}, {name:"nonce", type:"uint256"},
    {name:"initCode", type:"bytes"}, {name:"callData", type:"bytes"},
    {name:"accountGasLimits", type:"bytes32"}, {name:"preVerificationGas", type:"uint256"},
    {name:"gasFees", type:"bytes32"}, {name:"paymasterAndData", type:"bytes"}
]}
const rpc = (method, ...params) => window.ethereum.request({method, params})
const pair = (high, low) => concat([toBeHex(high,16), toBeHex(low,16)])
const equal = (a,b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase()
const check = (condition, message) => { if (!condition) throw Error(message) }
let owner, account, entry, pqKeyHash, draft, busy = false
let session = 0

function notice(text, kind = "") {
    $("status").className = "status " + kind
    $("status").textContent = text
    if ($("status").getBoundingClientRect().bottom < 0) $("status").scrollIntoView({block:"center"})
}
function resetDraft() {
    draft = undefined
    $("preview").textContent = $("signed").value = ""
    $("submitFields").disabled = $("download").disabled = true
}
function resetAccount() {
    resetDraft()
    account = entry = pqKeyHash = undefined
    $("sendFields").disabled = $("refresh").disabled = $("copy").disabled = true
    $("balance").textContent = "— BFT"
    $("deposit").textContent = "— BFT"
    $("account").textContent = "No account selected"
    $("fund").hidden = true
    $("setup").open = true
}
function disconnect() {
    session++
    resetAccount()
    owner = undefined
    $("owner").textContent = "Disconnected"
    $("connect").textContent = "Connect MetaMask"
    $("setupFields").disabled = true
    notice("Wallet or network changed. Reconnect and verify your account.")
}
function action(id, task) {
    $(id).onclick = async () => {
        if (busy) return
        busy = true
        const controls = [...document.querySelectorAll("button,input,textarea")]
        for (const c of controls) c.inert = true
        try {
            check(window.ethereum?.request, "Open this page in a browser with MetaMask enabled.")
            await task()
        } catch (e) {
            notice(e.code === 4001 ? "Request cancelled." : String(e.message || e).slice(0,350), "error")
        } finally {
            busy = false
            for (const c of controls) c.inert = false
        }
    }
}
async function checkNetwork() {
    check(BigInt(await rpc("eth_chainId")) === BigInt(chainId), "Switch MetaMask to PQ-CypherBFT testnet, chain ID 1616666.")
    const current = (await rpc("eth_accounts"))[0]
    check(owner && equal(current,owner), "Reconnect the correct MetaMask account.")
}
async function read(abi, to, method, args = []) {
    const data = abi.encodeFunctionData(method,args)
    const result = await rpc("eth_call",{to,data},"latest")
    return abi.decodeFunctionResult(method,result)[0]
}
async function send(to, data, onHash) {
    const active = session
    const tx = {from:owner,data}
    if (to) tx.to = to
    const estimate = BigInt(await rpc("eth_estimateGas",tx))
    tx.gas = toQuantity(estimate * 12n / 10n + 30000n)
    await checkNetwork()
    check(session === active, "Wallet changed before submission.")
    const hash = await rpc("eth_sendTransaction",tx)
    if (session === active) onHash?.(hash)
    notice("Submitted " + hash + "\nWaiting for a receipt…")
    for (let i=0; i<120; i++) {
        check(session === active, "Wallet changed. Check the receipt for " + hash)
        const receipt = await rpc("eth_getTransactionReceipt",hash)
        if (receipt) {
            check(BigInt(receipt.status) === 1n, "Transaction reverted. " + hash)
            return receipt
        }
        await new Promise(resolve => setTimeout(resolve,2000))
    }
    throw Error("Receipt pending. Check the transaction before retrying. " + hash)
}
// Accept direct creations of the exact published creation code. Checking
// getters alone would let a different implementation impersonate the account.
async function deployment(id, artifact) {
    const hash = $(id).value.trim()
    check(isHexString(hash,32), "Enter the 32-byte deployment transaction hash.")
    const tx = await rpc("eth_getTransactionByHash",hash)
    const receipt = await rpc("eth_getTransactionReceipt",hash)
    check(tx && receipt && tx.to == null && BigInt(receipt.status) === 1n &&
        equal(tx.hash,hash) && equal(receipt.transactionHash,hash) &&
        equal(getCreateAddress({from:tx.from,nonce:tx.nonce}),receipt.contractAddress),
        "Expected a confirmed direct contract deployment.")
    const address = getAddress(receipt.contractAddress)
    const init = tx.input || tx.data
    check(init?.toLowerCase().startsWith(artifact.bytecode.toLowerCase()) &&
        await rpc("eth_getCode",address,"latest") !== "0x", "Unexpected deployment code.")
    return {address, init}
}
async function verifiedEntry() {
    const ep = await deployment("entryTx",artifacts.EntryPoint)
    check(equal(ep.init,artifacts.EntryPoint.bytecode), "EntryPoint creation data mismatch.")
    return ep.address
}
async function refresh() {
    await checkNetwork()
    const active = account
    const balance = BigInt(await rpc("eth_getBalance",active,"latest"))
    const deposit = await read(epABI,entry,"balanceOf",[active])
    check(active && account === active,"Account changed. Reconnect and verify it again.")
    const label = formatEther(balance) + " BFT"
    $("balance").style.setProperty("--digits",String(label.length))
    $("balance").textContent = label
    $("deposit").textContent = formatEther(deposit) + " BFT"
    return {balance, deposit}
}
async function openAccount() {
    resetAccount()
    await checkNetwork()
    const ep = await verifiedEntry()
    const a = await deployment("accountTx",artifacts.DualAccount)
    const constructorData = "0x" + a.init.slice(artifacts.DualAccount.bytecode.length)
    const [trusted,signer,pk] = ethers.AbiCoder.defaultAbiCoder().decode(["address","address","bytes"],constructorData)
    check(equal(trusted,ep) && equal(signer,owner) && isHexString(pk,1312) &&
        equal(constructorData,accountABI.encodeDeploy([ep,owner,pk])), "Account owner or EntryPoint mismatch.")
    check(equal(await read(accountABI,a.address,"entryPoint"),ep) &&
        equal(await read(accountABI,a.address,"owner"),owner) &&
        equal(await read(accountABI,a.address,"pqKeyHash"),keccak256(pk)), "Unexpected account configuration.")
    await checkNetwork()
    account = a.address
    entry = ep
    pqKeyHash = keccak256(pk)
    await refresh()
    $("account").textContent = account
    $("fund").hidden = $("sendFields").disabled = $("copy").disabled = $("refresh").disabled = false
    $("setup").open = false
    notice("Account verified. Keep both deployment hashes and back up your keys.", "success")
}
action("connect",async () => {
    resetAccount()
    $("setupFields").disabled = true
    $("owner").textContent = "Disconnected"
    $("connect").textContent = "Connect MetaMask"
    owner = getAddress((await rpc("eth_requestAccounts"))[0])
    await checkNetwork()
    const output = await rpc("eth_call",{to:verifier,data:"0x"},"latest")
    check(equal(output,ZeroHash), "The connected node does not support PQ-CypherBFT testnet dual verification.")
    $("owner").textContent = owner
    $("connect").textContent = "Connected"
    $("setupFields").disabled = false
    notice("Connected. Open an account or expand the setup options to deploy one.","success")
})
window.ethereum?.on?.("chainChanged",disconnect)
window.ethereum?.on?.("accountsChanged",disconnect)
window.ethereum?.on?.("disconnect",disconnect)
$("entryTx").oninput = $("accountTx").oninput = resetAccount
$("sendFields").oninput = resetDraft
action("open",openAccount)
action("refresh",refresh)
action("copy",async () => {
    await navigator.clipboard.writeText(account)
    notice("Smart account address copied.","success")
})
action("deployEP",async () => {
    check(!$("entryTx").value.trim(), "Clear the existing EntryPoint deployment hash first.")
    check(confirm("Deploy EntryPoint v0.8 on PQ-CypherBFT testnet? Reuse an existing verified deployment when available."),"Deployment cancelled.")
    resetAccount()
    await send(null,artifacts.EntryPoint.bytecode,hash => $("entryTx").value = hash)
    const ep = await verifiedEntry()
    notice("EntryPoint deployed at " + ep + ". Save the deployment hash in Account setup.", "success")
})
action("deployAccount",async () => {
    check(!$("accountTx").value.trim(), "Clear the existing account deployment hash first.")
    resetAccount()
    await checkNetwork()
    const ep = await verifiedEntry()
    const pk = $("publicKey").value.trim()
    check(isHexString(pk,1312) && !/^0x0+$/i.test(pk), "Paste the complete ML-DSA-44 public key from account newpq --evm.")
    check(confirm("Deploy a permanent two-key account?\nOwner " + owner + "\nPQ key hash " + keccak256(pk) +
        "\nEntryPoint " + ep + "\nConfirm you have backed up both keys."),"Deployment cancelled.")
    const data = concat([artifacts.DualAccount.bytecode,accountABI.encodeDeploy([ep,owner,pk])])
    await send(null,data,hash => $("accountTx").value = hash)
    await openAccount()
})
async function nonce() {
    return read(epABI,entry,"getNonce",[account,0])
}
action("prepare", async () => {
    resetDraft()
    await checkNetwork()
    const to = getAddress($("to").value.trim())
    const data = $("data").value.trim() || "0x"
    check(to !== ZeroAddress && isHexString(data,true) && dataLength(data) <= 49152,"Check the destination and hex data (up to 48 KiB).")
    const value = parseEther($("amount").value.trim())
    check(value >= 0n && (value > 0n || data !== "0x"),"Enter a positive amount or contract data.")
    const limit = BigInt($("gas").value.trim())
    check(limit >= 21000n && limit <= 12000000n,"Use a call gas limit between 21000 and 12000000.")
    const seq = await nonce()
    const callData = accountABI.encodeFunctionData("execute",[to,value,data])
    const price = BigInt(await rpc("eth_gasPrice"))
    check(price > 0n && price < 2n**119n, "The node returned an invalid gas price.")
    // Include the complete 3797-byte signature and the post-Prague data floor.
    const overhead = 240000n + 40n * BigInt(dataLength(data))
    const validation = 120000n, maxFee = 2n * price
    const total = (overhead + validation + limit) * maxFee
    const {balance,deposit} = await refresh()
    const required = value + (total > deposit ? total - deposit : 0n)
    check(balance >= required, "This operation needs " + formatEther(required) + " BFT in the smart account after applying the gas deposit.")
    const op = {sender:account,nonce:toQuantity(seq),initCode:"0x",callData,
        accountGasLimits:pair(validation,limit),preVerificationGas:toQuantity(overhead),
        gasFees:pair(price,maxFee),paymasterAndData:"0x"}
    const domain = {name:"ERC4337",version:"1",chainId,verifyingContract:entry}
    const userOpHash = TypedDataEncoder.hash(domain,operationTypes,op)
    check(equal(await read(epABI,entry,"getUserOpHash",[{...op,signature:"0x"}]),userOpHash),"EntryPoint hash mismatch.")
    const summary = "From " + account + "\nTo " + to + "\nValue " + formatEther(value) + " BFT" +
        "\nMaximum account fee " + formatEther(total) + " BFT\nNonce " + seq +
        "\nContract data " + dataLength(data) + " bytes"
    check(confirm(summary+"\nConfirm the full data in the offline signing prompt."),"Request cancelled.")
    await checkNetwork()
    const typed = TypedDataEncoder.getPayload(domain,operationTypes,op)
    const ecdsaSignature = await rpc("eth_signTypedData_v4",owner,JSON.stringify(typed))
    check(equal(ethers.verifyTypedData(domain,operationTypes,op,ecdsaSignature),owner),"Owner signature mismatch.")
    const request = {chainId,entryPoint:entry,sender:account,owner,pqKeyHash,nonce:op.nonce,
        to,value:toQuantity(value),data,verificationGasLimit:toQuantity(validation),callGasLimit:toQuantity(limit),
        preVerificationGas:op.preVerificationGas,maxPriorityFeePerGas:toQuantity(price),maxFeePerGas:toQuantity(maxFee),
        userOpHash,ecdsaSignature}
    draft = {op,request,summary}
    $("preview").textContent = summary + "\nOperation " + userOpHash
    $("download").disabled = $("submitFields").disabled = false
    notice("MetaMask signature verified. Save the request and keep this page open while you co-sign.", "success")
})
action("download",() => {
    const file = new Blob([JSON.stringify(draft.request,null,2)],{type:"application/json"})
    const link = document.createElement("a")
    link.href = URL.createObjectURL(file)
    link.download = "request.json"
    link.click()
    setTimeout(() => URL.revokeObjectURL(link.href),30000)
})
action("submit",async () => {
    await checkNetwork()
    const active = draft
    const f = $("signed").files[0]
    check(active && f && f.size < 16384, "Select the .sig file for the pending request.")
    const signed = JSON.parse(await f.text())
    const {userOpHash} = active.request
    check(equal(signed.userOpHash,userOpHash) && isHexString(signed.signature,3797),"Signature file mismatch.")
    const op = {...active.op,signature:signed.signature}
    check(await nonce() === BigInt(op.nonce), "Nonce changed. Prepare a new request.")
    check(equal(await read(epABI,entry,"getUserOpHash",[{...op,signature:"0x"}]),userOpHash),"Signed operation hash changed.")
    check(active === draft && confirm(active.summary+"\nSend the signed operation to your RPC for verification and submission? Once shared, it can be relayed even if you cancel the final MetaMask transaction."),"Submission cancelled.")
    // Keep signed data local until the user explicitly approves submission.
    const input = concat([userOpHash,owner,pqKeyHash,op.signature])
    const result = await rpc("eth_call",{to:verifier,data:input},"latest")
    check(equal(result,toBeHex(1,32)), "Dual signature verification failed.")
    const data = epABI.encodeFunctionData("handleOps",[[op],owner])
    check(active === draft, "Account changed. Prepare a new request.")
    const receipt = await send(entry,data,resetDraft)
    const event = receipt.logs.filter(l=>equal(l.address,entry)).map(l=>epABI.parseLog(l))
        .find(e=>e?.name==="UserOperationEvent" && equal(e.args.userOpHash,userOpHash) && equal(e.args.sender,account))
    check(event,"No matching UserOperationEvent in transaction " + receipt.transactionHash)
    const message = (event.args.success ? "Operation confirmed." : "Execution reverted. The operation consumed its nonce and fees.") +
        "\nTransaction " + receipt.transactionHash + "\nAccount fee " + formatEther(event.args.actualGasCost) + " BFT"
    notice(message,event.args.success ? "success" : "error")
    await refresh().catch(()=>{})
})
