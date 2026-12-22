// Offline compilation after npm ci. Node builds never fetch wallet dependencies.
import {mkdirSync, readFileSync, writeFileSync, copyFileSync} from "node:fs"
import {fileURLToPath} from "node:url"
import {dirname, join} from "node:path"
import {keccak256} from "ethers"
import solc from "solc"

const dir = dirname(fileURLToPath(import.meta.url))
const dest = join(dir, "../../build/bin/dual")
const read = file => readFileSync(join(dir, file), "utf8")
const aa = "node_modules/@account-abstraction/contracts/"
const entry = JSON.parse(read(aa + "artifacts/EntryPoint.json"))
if (keccak256(entry.bytecode) !== "0x2a7c999e10f113d5f71f2abb9069a95091852afbd016309139559b9e47bb59dd") {
    throw Error("Unexpected EntryPoint v0.8.0 creation code")
}
const sources = {"DualAccount.sol": {content: read("DualAccount.sol")}}
for (const name of ["IAccount", "PackedUserOperation"]) {
    const file = "@account-abstraction/contracts/interfaces/" + name + ".sol"
    sources[file] = {content: read("node_modules/" + file)}
}
const result = JSON.parse(solc.compile(JSON.stringify({
    language: "Solidity", sources,
    settings: {
        optimizer: {enabled: true, runs: 200}, evmVersion: "cancun",
        outputSelection: {"*": {"*": ["abi", "evm.bytecode.object"]}}
    }
})))
for (const error of result.errors || []) console.error(error.formattedMessage)
if (result.errors?.some(e => e.severity === "error")) process.exit(1)
const account = result.contracts["DualAccount.sol"].DualAccount
const contracts = {
    EntryPoint: {abi: entry.abi, bytecode: entry.bytecode},
    DualAccount: {abi: account.abi, bytecode: "0x" + account.evm.bytecode.object}
}
mkdirSync(dest, {recursive: true})
for (const [name, artifact] of Object.entries(contracts)) {
    writeFileSync(join(dest, name + ".json"), JSON.stringify(artifact))
    console.log(name, "creation code", keccak256(artifact.bytecode))
}
writeFileSync(join(dest, "contracts.js"), "const artifacts = " + JSON.stringify(contracts) + ";\n")
copyFileSync(join(dir, "node_modules/ethers/dist/ethers.umd.min.js"), join(dest, "ethers.js"))
copyFileSync(join(dir, "node_modules/ethers/LICENSE.md"), join(dest, "ethers-LICENSE.md"))
copyFileSync(join(dir, "../../wallet/mark.png"), join(dest, "mark.png"))
copyFileSync(join(dir, "wallet.html"), join(dest, "index.html"))
copyFileSync(join(dir, "wallet.js"), join(dest, "wallet.js"))
