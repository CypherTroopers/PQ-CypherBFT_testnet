// Copyright 2016 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/accounts"
	"github.com/cypherium/cypher/accounts/keystore"
	"github.com/cypherium/cypher/cmd/utils"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/console/prompt"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rpc"
	"github.com/ethereum/go-ethereum/accounts/abi"
	ethcommon "github.com/ethereum/go-ethereum/common"
	ethparams "github.com/ethereum/go-ethereum/params"
	cli "gopkg.in/urfave/cli.v1"
)

var (
	nativePQFlag = cli.BoolFlag{
		Name:  "native",
		Usage: "Use a native ML-DSA-44 spending account (keystore/native-pq)",
	}
	evmPQFlag = cli.BoolFlag{
		Name:  "evm",
		Usage: "Use the separate EVM co-signing key directory (keystore/evm-pq)",
	}

	walletCommand = cli.Command{
		Name:      "wallet",
		Usage:     "Manage Ethereum presale wallets",
		ArgsUsage: "",
		Category:  "ACCOUNT COMMANDS",
		Description: `
    cypher wallet import /path/to/my/presale.wallet

will prompt for your password and imports your ether presale account.
It can be used non-interactively with the --password option taking a
passwordfile as argument containing the wallet password in plaintext.`,
		Subcommands: []cli.Command{
			{

				Name:      "import",
				Usage:     "Import Ethereum presale wallet",
				ArgsUsage: "<keyFile>",
				Action:    utils.MigrateFlags(importWallet),
				Category:  "ACCOUNT COMMANDS",
				Flags: []cli.Flag{
					utils.DataDirFlag,
					utils.KeyStoreDirFlag,
					utils.PasswordFileFlag,
					utils.LightKDFFlag,
				},
				Description: `
	cypher wallet [options] /path/to/my/presale.wallet

will prompt for your password and imports your ether presale account.
It can be used non-interactively with the --password option taking a
passwordfile as argument containing the wallet password in plaintext.`,
			},
		},
	}

	accountCommand = cli.Command{
		Name:     "account",
		Usage:    "Manage accounts",
		Category: "ACCOUNT COMMANDS",
		Description: `

Manage accounts, list all existing accounts, import a private key into a new
account, create a new account or update an existing account.

It supports interactive mode, when you are prompted for password as well as
non-interactive mode where passwords are supplied via a given password file.
Non-interactive mode is only meant for scripted use on test networks or known
safe environments.

Make sure you remember the password you gave when creating a new account (with
either new or import). Without it you are not able to unlock your account.

Note that exporting your key in unencrypted format is NOT supported.

Keys are stored under <DATADIR>/keystore.
It is safe to transfer the entire directory or the individual keys therein
between ethereum nodes by simply copying.

Make sure you backup your keys regularly.`,
		Subcommands: []cli.Command{
			{
				Name:   "list",
				Usage:  "Print summary of existing accounts",
				Action: utils.MigrateFlags(accountList),
				Flags: []cli.Flag{
					utils.DataDirFlag,
					utils.KeyStoreDirFlag,
				},
				Description: `
Print a short summary of all accounts`,
			},
			{
				Name:   "new",
				Usage:  "Create a new account",
				Action: utils.MigrateFlags(accountCreate),
				Flags: []cli.Flag{
					utils.DataDirFlag,
					utils.KeyStoreDirFlag,
					utils.PasswordFileFlag,
					utils.LightKDFFlag,
				},
				Description: `
    cypher account new

Creates a new account and prints the address.

The account is saved in encrypted format, you are prompted for a password.

You must remember this password to unlock your account in the future.

For non-interactive use the password can be specified with the --password flag:

Note, this is meant to be used for testing only, it is a bad idea to save your
password to file or expose in any other way.
`,
			},
			{
				Name:   "newpq",
				Usage:  "Create an encrypted mining, --native spending or --evm co-signing key",
				Action: utils.MigrateFlags(accountPQ),
				Flags:  []cli.Flag{utils.DataDirFlag, utils.KeyStoreDirFlag, evmPQFlag, nativePQFlag},
			},
			{
				Name:      "pqpublic",
				ArgsUsage: "<PQ wallet address or EVM key ID>",
				Usage:     "Show a mining, --native spending or --evm co-signing public key",
				Action:    utils.MigrateFlags(accountPQ),
				Flags:     []cli.Flag{utils.DataDirFlag, utils.KeyStoreDirFlag, evmPQFlag, nativePQFlag},
			},
			{
				Name:      "sendpq",
				ArgsUsage: "--endpoint <RPC URL or IPC path> <from> <to or create> <BFT> [0xdata]",
				Usage:     "Review, sign locally and send a native ML-DSA-44 transaction",
				Action:    utils.MigrateFlags(sendNativePQ),
				Flags: []cli.Flag{utils.DataDirFlag, utils.KeyStoreDirFlag,
					cli.StringFlag{Name: "endpoint", Usage: "Newchain JSON-RPC endpoint or local IPC path"},
					cli.Uint64Flag{Name: "price-wei", Usage: "Gas price in wei per gas", Value: params.TransferGasPrice},
				},
			},
			{
				Name:      "signuserop",
				ArgsUsage: "<EVM key ID> <request.json>",
				Usage:     "Review a Newchain ERC-4337 operation and add the ML-DSA-44 signature offline",
				Action:    utils.MigrateFlags(signUserOp),
				Flags:     []cli.Flag{utils.DataDirFlag, utils.KeyStoreDirFlag},
			},
			{
				Name:   "new25519",
				Usage:  "Create a new ed25519 account",
				Action: utils.MigrateFlags(accountCreate25519),
				Flags: []cli.Flag{
					utils.DataDirFlag,
					utils.KeyStoreDirFlag,
					utils.PasswordFileFlag,
					utils.LightKDFFlag,
				},
				Description: `
    cypher account new25519

Creates a new ed25519 account and prints the address.

The account is saved in encrypted format, you are prompted for a password.

You must remember this password to unlock your account in the future.

For non-interactive use the password can be specified with the --password flag:

Note, this is meant to be used for testing only, it is a bad idea to save your
password to file or expose in any other way.
`,
			},
			{
				Name:      "unlock",
				Usage:     "unlock a account and print the public key",
				Action:    utils.MigrateFlags(unlockFileAccount),
				ArgsUsage: "<address>",
				Flags: []cli.Flag{
					utils.DataDirFlag,
					utils.KeyStoreDirFlag,
				},
				Description: `
    cypher account list25519

List ed25519 account and prints the address and public.
`,
			},
			{
				Name:      "update",
				Usage:     "Update an existing account",
				Action:    utils.MigrateFlags(accountUpdate),
				ArgsUsage: "<address>",
				Flags: []cli.Flag{
					utils.DataDirFlag,
					utils.KeyStoreDirFlag,
					utils.LightKDFFlag,
				},
				Description: `
    cypher account update <address>

Update an existing account.

The account is saved in the newest version in encrypted format, you are prompted
for a password to unlock the account and another to save the updated file.

This same command can therefore be used to migrate an account of a deprecated
format to the newest format or change the password for an account.

For non-interactive use the password can be specified with the --password flag:

    cypher account update [options] <address>

Since only one password can be given, only format update can be performed,
changing your password is only possible interactively.
`,
			},
			{
				Name:   "import",
				Usage:  "Import a private key into a new account",
				Action: utils.MigrateFlags(accountImport),
				Flags: []cli.Flag{
					utils.DataDirFlag,
					utils.KeyStoreDirFlag,
					utils.PasswordFileFlag,
					utils.LightKDFFlag,
				},
				ArgsUsage: "<keyFile>",
				Description: `
    cypher account import <keyfile>

Imports an unencrypted private key from <keyfile> and creates a new account.
Prints the address.

The keyfile is assumed to contain an unencrypted private key in hexadecimal format.

The account is saved in encrypted format, you are prompted for a password.

You must remember this password to unlock your account in the future.

For non-interactive use the password can be specified with the -password flag:

    cypher account import [options] <keyfile>

Note:
As you can directly copy your encrypted accounts to another ethereum instance,
this import mechanism is not needed when you transfer an account between
nodes.
`,
			},
		},
	}
)

func accountList(ctx *cli.Context) error {
	stack, _ := makeConfigNode(ctx)
	var index int
	for _, wallet := range stack.AccountManager().Wallets() {
		for _, account := range wallet.Accounts() {
			fmt.Printf("Account #%d: {%x} %s\n", index, account.Address, &account.URL)
			index++
		}
	}
	return nil
}

// tries unlocking the specified account a few times.
func unlockAccount(ks *keystore.KeyStore, address string, i int, passwords []string) (accounts.Account, string) {
	account, err := utils.MakeAddress(ks, address)
	if err != nil {
		utils.Fatalf("Could not list accounts: %v", err)
	}
	for trials := 0; trials < 3; trials++ {
		prompt := fmt.Sprintf("Unlocking account %s | Attempt %d/%d", address, trials+1, 3)
		password := utils.GetPassPhraseWithList(prompt, false, i, passwords)
		err = ks.Unlock(account, password)
		if err == nil {
			log.Info("Unlocked account", "address", account.Address.Hex())
			return account, password
		}
		if err, ok := err.(*keystore.AmbiguousAddrError); ok {
			log.Info("Unlocked account", "address", account.Address.Hex())
			return ambiguousAddrRecovery(ks, err, password), password
		}
		if err != keystore.ErrDecrypt {
			// No need to prompt again if the error is not decryption-related.
			break
		}
	}
	// All trials expended to unlock account, bail out
	utils.Fatalf("Failed to unlock account %s (%v)", address, err)

	return accounts.Account{}, ""
}

func ambiguousAddrRecovery(ks *keystore.KeyStore, err *keystore.AmbiguousAddrError, auth string) accounts.Account {
	fmt.Printf("Multiple key files exist for address %x:\n", err.Addr)
	for _, a := range err.Matches {
		fmt.Println("  ", a.URL)
	}
	fmt.Println("Testing your password against all of them...")
	var match *accounts.Account
	for _, a := range err.Matches {
		if err := ks.Unlock(a, auth); err == nil {
			match = &a
			break
		}
	}
	if match == nil {
		utils.Fatalf("None of the listed files could be unlocked.")
	}
	fmt.Printf("Your password unlocked %s\n", match.URL)
	fmt.Println("In order to avoid this warning, you need to remove the following duplicate key files:")
	for _, a := range err.Matches {
		if a != *match {
			fmt.Println("  ", a.URL)
		}
	}
	return *match
}

// accountCreate creates a new account into the keystore defined by the CLI flags.
func accountCreate(ctx *cli.Context) error {
	cfg := gethConfig{Node: defaultNodeConfig()}
	// Load config file.
	if file := ctx.GlobalString(configFileFlag.Name); file != "" {
		if err := loadConfig(file, &cfg); err != nil {
			utils.Fatalf("%v", err)
		}
	}
	utils.SetNodeConfig(ctx, &cfg.Node)
	scryptN, scryptP, keydir, err := cfg.Node.AccountConfig()

	if err != nil {
		utils.Fatalf("Failed to read configuration: %v", err)
	}

	password := utils.GetPassPhraseWithList("Your new account is locked with a password. Please give a password. Do not forget this password.", true, 0, utils.MakePasswordList(ctx))

	account, err := keystore.StoreKey(keydir, password, scryptN, scryptP, "")

	if err != nil {
		utils.Fatalf("Failed to create account: %v", err)
	}
	fmt.Printf("\nYour new key was generated\n\n")
	fmt.Printf("Public address of the key:   %s\n", account.Address.Hex())
	fmt.Printf("Path of the secret key file: %s\n\n", account.URL.Path)
	fmt.Printf("- You can share your public address with anyone. Others need it to interact with you.\n")
	fmt.Printf("- You must NEVER share the secret key with anyone! The key controls access to your funds!\n")
	fmt.Printf("- You must BACKUP your key file! Without the key, it's impossible to access account funds!\n")
	fmt.Printf("- You must REMEMBER your password! Without the password, it's impossible to decrypt the key!\n\n")
	return nil
}

// accountCreate creates a new account into the keystore defined by the CLI flags.
func accountCreate25519(ctx *cli.Context) error {
	cfg := gethConfig{Node: defaultNodeConfig()}
	// Load config file.
	if file := ctx.GlobalString(configFileFlag.Name); file != "" {
		if err := loadConfig(file, &cfg); err != nil {
			utils.Fatalf("%v", err)
		}
	}
	utils.SetNodeConfig(ctx, &cfg.Node)
	scryptN, scryptP, keydir, err := cfg.Node.AccountConfig()

	if err != nil {
		utils.Fatalf("Failed to read configuration: %v", err)
	}

	password := utils.GetPassPhraseWithList("Your new account is locked with a password. Please give a password. Do not forget this password.", true, 0, utils.MakePasswordList(ctx))

	account, err := keystore.StoreKey(keydir, password, scryptN, scryptP, "ed25519")

	if err != nil {
		utils.Fatalf("Failed to create account: %v", err)
	}
	fmt.Printf("\nYour new key was generated\n\n")
	fmt.Printf("Public address of the key:   %s\n", account.Address.Hex())
	fmt.Printf("Path of the secret key file: %s\n\n", account.URL.Path)
	fmt.Printf("- You can share your public address with anyone. Others need it to interact with you.\n")
	fmt.Printf("- You must NEVER share the secret key with anyone! The key controls access to your funds!\n")
	fmt.Printf("- You must BACKUP your key file! Without the key, it's impossible to access account funds!\n")
	fmt.Printf("- You must REMEMBER your password! Without the password, it's impossible to decrypt the key!\n\n")
	return nil
}

// Keep spending and co-signing keys outside the mining wallet list.
func pqKeyDirectory(ctx *cli.Context, purpose string) (string, error) {
	cfg := gethConfig{Node: defaultNodeConfig()}
	if file := ctx.GlobalString(configFileFlag.Name); file != "" {
		if err := loadConfig(file, &cfg); err != nil {
			return "", err
		}
	}
	utils.SetNodeConfig(ctx, &cfg.Node)
	_, _, keydir, err := cfg.Node.AccountConfig()
	if err != nil {
		return "", err
	}
	if keydir == "" {
		return "", errors.New("specify --datadir or --keystore for the PQ wallet")
	}
	return filepath.Join(keydir, purpose), nil
}

func accountPQ(ctx *cli.Context) error {
	create := ctx.Command.Name == "newpq"
	if (create && ctx.NArg() != 0) || (!create && (ctx.NArg() != 1 || !common.IsHexAddress(ctx.Args().First()))) {
		return errors.New("use account newpq [--native|--evm] or account pqpublic [--native|--evm] <key ID>")
	}
	if !prompt.Stdin.SupportsPasswordPrompt() {
		return errors.New("PQ wallet requires a terminal that can hide input")
	}
	evm, native := ctx.Bool(evmPQFlag.Name), ctx.Bool(nativePQFlag.Name)
	purpose, generate, open := "pq", pq.NewAccount, pq.OpenAccount
	switch {
	case evm && native:
		return errors.New("choose only one of --native or --evm")
	case evm:
		purpose = "evm-pq"
	case native:
		purpose, generate, open = "native-pq", pq.NewNativeAccount, pq.OpenNativeAccount
	}
	dir, err := pqKeyDirectory(ctx, purpose)
	if err != nil {
		return err
	}
	pass := utils.GetPassPhrase("Enter the PQ wallet passphrase.", create)
	var addr common.Address
	if create {
		addr, err = generate(dir, pass)
		if err != nil {
			return err
		}
		fmt.Println("Back up the encrypted .pq file and keep its passphrase separately.")
	} else {
		addr = common.HexToAddress(ctx.Args().First())
	}
	key, err := open(dir, addr, pass)
	if err != nil {
		return err
	}
	if native {
		fmt.Println("Native ML-DSA-44 address", addr.Hex())
		fmt.Println("ML-DSA-44 public key", hexutil.Encode(key.PublicKey().Bytes()))
	} else if evm {
		fmt.Println("EVM co-signing key ID (local lookup only)", addr.Hex())
		fmt.Println("ML-DSA-44 public key", "0x"+common.HexString(key.PublicKey().Bytes()))
		fmt.Println("PQ key hash", crypto.Keccak256Hash(key.PublicKey().Bytes()).Hex())
	} else {
		fmt.Println("PQ mining address", addr.Hex())
		fmt.Println("Genesis public key", common.HexString(key.PublicKey().Bytes()))
	}
	return nil
}

// Use exact decimal BFT. No float, exponent, fraction or silent rounding.
func parseNativeAmount(input string) (*big.Int, error) {
	whole, fraction, point := strings.Cut(input, ".")
	bad := errors.New("enter BFT as a non-negative decimal with at most 18 fractional digits")
	if whole == "" || len(whole) > 60 || len(fraction) > 18 || (point && fraction == "") {
		return nil, bad
	}
	digits := whole + fraction
	for _, d := range digits {
		if d < '0' || d > '9' {
			return nil, bad
		}
	}
	amount, ok := new(big.Int).SetString(digits+strings.Repeat("0", 18-len(fraction)), 10)
	if !ok || amount.BitLen() > 256 {
		return nil, bad
	}
	return amount, nil
}

func nativeAddress(text string) (common.Address, error) {
	addr := common.HexToAddress(text)
	digits := strings.TrimPrefix(strings.TrimPrefix(text, "0x"), "0X")
	if !common.IsHexAddress(text) || addr == (common.Address{}) ||
		(digits != strings.ToLower(digits) && digits != strings.ToUpper(digits) && digits != addr.Hex()[2:]) {
		return common.Address{}, errors.New("invalid or zero address, check the address and its checksum")
	}
	return addr, nil
}

// The endpoint supplies the nonce and gas estimate. It never receives the
// wallet, the passphrase or a request to sign on behalf of the user.
func prepareNativePQ(ctx context.Context, client *rpc.Client, from common.Address, to *common.Address, value, price *big.Int, data []byte) (*types.Transaction, error) {
	var chain hexutil.Uint64
	if err := client.CallContext(ctx, &chain, "eth_chainId"); err != nil {
		return nil, err
	}
	if chain != params.NewchainID {
		return nil, types.ErrInvalidChainId
	}
	var genesis struct {
		Hash common.Hash `json:"hash"`
	}
	if err := client.CallContext(ctx, &genesis, "eth_getBlockByNumber", "0x0", false); err != nil {
		return nil, err
	}
	if genesis.Hash != params.MainnetGenesisHash {
		return nil, errors.New("unexpected Newchain genesis")
	}
	var nonce, gas hexutil.Uint64
	if err := client.CallContext(ctx, &nonce, "eth_getTransactionCount", from, "pending"); err != nil {
		return nil, err
	}
	call := map[string]any{"pqType": hexutil.Uint64(types.NativePQTxType), "from": from, "to": to, "value": (*hexutil.Big)(value), "gasPrice": (*hexutil.Big)(price), "data": hexutil.Bytes(data)}
	if err := client.CallContext(ctx, &gas, "eth_estimateGas", call); err != nil {
		return nil, err
	}
	if gas < hexutil.Uint64(params.TxGas) || uint64(gas) > ethparams.MaxTxGas {
		return nil, errors.New("gas estimate outside Newchain limits")
	}
	if to == nil {
		return types.NewContractCreation(uint64(nonce), value, uint64(gas), price, data), nil
	}
	return types.NewTransaction(uint64(nonce), *to, value, uint64(gas), price, data), nil
}

func sendNativePQ(ctx *cli.Context) error {
	endpoint := ctx.String("endpoint")
	if ctx.NArg() < 3 || ctx.NArg() > 4 || endpoint == "" || ctx.Uint64("price-wei") == 0 {
		return errors.New("use account sendpq --endpoint <URL or IPC path> <from> <to or create> <BFT> [0xdata]")
	}
	if !prompt.Stdin.SupportsPasswordPrompt() {
		return errors.New("native PQ signing requires a terminal that can hide input")
	}
	from, err := nativeAddress(ctx.Args().First())
	if err != nil {
		return err
	}
	var to *common.Address
	if dest := ctx.Args().Get(1); dest != "create" {
		addr, err := nativeAddress(dest)
		if err != nil {
			return err
		}
		to = &addr
	}
	value, err := parseNativeAmount(ctx.Args().Get(2))
	if err != nil {
		return err
	}
	var data []byte
	if ctx.NArg() == 4 {
		data, err = hexutil.Decode(ctx.Args().Get(3))
		if err != nil {
			return errors.New("expected 0x-prefixed data")
		}
	}
	if to == nil && len(data) == 0 {
		return errors.New("contract creation requires init code")
	}
	dir, err := pqKeyDirectory(ctx, "native-pq")
	if err != nil {
		return err
	}
	request, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := rpc.DialContext(request, endpoint)
	if err != nil {
		return err
	}
	defer client.Close()
	price := new(big.Int).SetUint64(ctx.Uint64("price-wei"))
	tx, err := prepareNativePQ(request, client, from, to, value, price, data)
	if err != nil {
		return err
	}
	destination := "CREATE " + crypto.CreateAddress(from, tx.Nonce()).Hex()
	if to != nil {
		destination = to.Hex()
	}
	fee := new(big.Int).Mul(price, new(big.Int).SetUint64(tx.Gas()))
	cph := func(v *big.Int) string { return new(big.Rat).SetFrac(v, big.NewInt(params.Ether)).FloatString(18) }
	fmt.Printf("Newchain %d  Native ML-DSA-44\nFrom %s  Nonce %d\nTo %s\nValue %s BFT\nGas %d at %s wei\nMaximum fee %s BFT\nData %s\n",
		params.NewchainID, from.Hex(), tx.Nonce(), destination, cph(value), tx.Gas(), price, cph(fee), hexutil.Encode(data))
	ok, err := prompt.Stdin.PromptConfirm("Verify the destination, value, fee and data. Sign and send?")
	if err != nil || !ok {
		return errors.New("transaction cancelled")
	}
	key, err := pq.OpenNativeAccount(dir, from, utils.GetPassPhrase("Enter the native PQ passphrase.", false))
	if err != nil {
		return err
	}
	chainID := big.NewInt(params.NewchainID)
	signed, err := types.SignNativePQTx(tx, chainID, key)
	if err != nil {
		return err
	}
	if recovered, err := types.Sender(types.NewEIP155Signer(chainID), signed); err != nil || recovered != from {
		return errors.New("local verification of native signature failed")
	}
	raw, err := signed.MarshalBinary()
	if err != nil {
		return err
	}
	send, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	var hash common.Hash
	fmt.Println("Transaction hash", signed.Hash().Hex())
	if err := client.CallContext(send, &hash, "eth_sendRawTransaction", hexutil.Bytes(raw)); err != nil {
		return err
	}
	if hash != signed.Hash() {
		return errors.New("unexpected transaction hash from endpoint")
	}
	fmt.Println("Submitted. Check eth_getTransactionReceipt for confirmation.")
	return nil
}

// The offline signer accepts one explicit execute call on a deployed account.
// Keep the factory and paymaster fields empty. Never accept opaque callData
// or a digest as a substitute for the operation the user reviews.
type dualRequest struct {
	ChainID              uint64         `json:"chainId"`
	EntryPoint           common.Address `json:"entryPoint"`
	Sender               common.Address `json:"sender"`
	Owner                common.Address `json:"owner"`
	PQKeyHash            common.Hash    `json:"pqKeyHash"`
	Nonce                hexutil.Uint64 `json:"nonce"`
	To                   common.Address `json:"to"`
	Value                *hexutil.Big   `json:"value"`
	Data                 hexutil.Bytes  `json:"data"`
	VerificationGasLimit hexutil.Uint64 `json:"verificationGasLimit"`
	CallGasLimit         hexutil.Uint64 `json:"callGasLimit"`
	PreVerificationGas   hexutil.Uint64 `json:"preVerificationGas"`
	MaxPriorityFeePerGas *hexutil.Big   `json:"maxPriorityFeePerGas"`
	MaxFeePerGas         *hexutil.Big   `json:"maxFeePerGas"`
	UserOpHash           common.Hash    `json:"userOpHash"`
	ECDSA                hexutil.Bytes  `json:"ecdsaSignature"`
}

const packedOpType = "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"

// operationHash reconstructs EntryPoint v0.8's EIP-712 hash from local fields.
// The uint64 nonce selects the standard nonce key zero.
func (r *dualRequest) operationHash() (common.Hash, error) {
	var zero common.Hash
	if r.ChainID != params.NewchainID || r.EntryPoint == (common.Address{}) || r.Sender == (common.Address{}) ||
		r.Owner == (common.Address{}) || r.PQKeyHash == zero || r.To == (common.Address{}) {
		return zero, errors.New("expected Newchain, a deployed account, both keys and a nonzero recipient")
	}
	if r.Value == nil || len(r.Data) > 48*1024 || r.MaxFeePerGas == nil || r.MaxPriorityFeePerGas == nil ||
		r.MaxFeePerGas.ToInt().Sign() <= 0 || r.MaxFeePerGas.ToInt().BitLen() > 120 ||
		r.MaxPriorityFeePerGas.ToInt().Cmp(r.MaxFeePerGas.ToInt()) > 0 ||
		r.VerificationGasLimit == 0 || r.CallGasLimit == 0 || r.PreVerificationGas == 0 {
		return zero, errors.New("invalid call, gas limits or fees")
	}
	addr, _ := abi.NewType("address", "", nil)
	amount, _ := abi.NewType("uint256", "", nil)
	data, _ := abi.NewType("bytes", "", nil)
	args, err := (abi.Arguments{{Type: addr}, {Type: amount}, {Type: data}}).Pack(
		ethcommon.Address(r.To), r.Value.ToInt(), []byte(r.Data))
	if err != nil {
		return zero, err
	}
	word := func(v uint64) []byte { return new(big.Int).SetUint64(v).FillBytes(make([]byte, 32)) }
	pair := func(hi, lo *big.Int) []byte {
		buf := make([]byte, 32)
		hi.FillBytes(buf[:16])
		lo.FillBytes(buf[16:])
		return buf
	}
	domain := crypto.Keccak256(
		crypto.Keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")),
		crypto.Keccak256([]byte("ERC4337")), crypto.Keccak256([]byte("1")), word(r.ChainID), r.EntryPoint.Hash().Bytes())
	callHash := crypto.Keccak256(crypto.Keccak256([]byte("execute(address,uint256,bytes)"))[:4], args)
	gas := pair(new(big.Int).SetUint64(uint64(r.VerificationGasLimit)), new(big.Int).SetUint64(uint64(r.CallGasLimit)))
	fees := pair(r.MaxPriorityFeePerGas.ToInt(), r.MaxFeePerGas.ToInt())
	empty := crypto.Keccak256(nil)
	op := crypto.Keccak256(crypto.Keccak256([]byte(packedOpType)), r.Sender.Hash().Bytes(),
		word(uint64(r.Nonce)), empty, callHash, gas, word(uint64(r.PreVerificationGas)), fees, empty)
	return crypto.Keccak256Hash([]byte{0x19, 0x01}, domain, op), nil
}

func readDualRequest(file string) (*dualRequest, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128*1024 {
		return nil, errors.New("expected a regular request file up to 128 KiB")
	}
	var r dualRequest
	dec := json.NewDecoder(io.LimitReader(f, 128*1024+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected one valid dual account request")
	}
	digest, err := r.operationHash()
	if err != nil {
		return nil, err
	}
	if digest != r.UserOpHash || len(r.ECDSA) != crypto.SignatureLength {
		return nil, errors.New("operation hash or ECDSA length mismatch")
	}
	// MetaMask returns 27/28. Only the canonical 0/1 parity goes on chain.
	if v := r.ECDSA[64]; v == 27 || v == 28 {
		r.ECDSA[64] -= 27
	}
	if !crypto.VerifyEVMOwner(digest, r.Owner, r.ECDSA) {
		return nil, errors.New("owner signature mismatch")
	}
	return &r, nil
}

func (r *dualRequest) cosign(key *mldsa.PrivateKey) (hexutil.Bytes, error) {
	digest, err := r.operationHash()
	if err != nil || digest != r.UserOpHash {
		return nil, errors.New("operation changed")
	}
	public := key.PublicKey().Bytes()
	if crypto.Keccak256Hash(public) != r.PQKeyHash {
		return nil, errors.New("selected EVM key does not match the account commitment")
	}
	sig, err := crypto.SignEVMDual(digest, r.Owner, r.ECDSA, key)
	if err != nil {
		return nil, err
	}
	payload := bytes.Join([][]byte{r.ECDSA, public, sig}, nil)
	if !crypto.VerifyEVMDualPayload(digest, r.Owner, r.PQKeyHash, payload) {
		return nil, errors.New("dual signature self-check failed")
	}
	return payload, nil
}

func signUserOp(ctx *cli.Context) error {
	if ctx.NArg() != 2 || !common.IsHexAddress(ctx.Args().First()) {
		return errors.New("use account signuserop <EVM key ID> <request.json>")
	}
	if !prompt.Stdin.SupportsPasswordPrompt() {
		return errors.New("co-signing requires a terminal that can hide input")
	}
	dir, err := pqKeyDirectory(ctx, "evm-pq")
	if err != nil {
		return err
	}
	id, file := common.HexToAddress(ctx.Args().First()), ctx.Args().Get(1)
	r, err := readDualRequest(file)
	if err != nil {
		return err
	}
	gas := new(big.Int)
	for _, limit := range []hexutil.Uint64{r.VerificationGasLimit, r.CallGasLimit, r.PreVerificationGas} {
		gas.Add(gas, new(big.Int).SetUint64(uint64(limit)))
	}
	maximum := new(big.Int).Mul(gas, r.MaxFeePerGas.ToInt())
	cph := func(v *big.Int) string { return new(big.Rat).SetFrac(v, big.NewInt(params.Ether)).FloatString(18) }
	fmt.Printf("Newchain %d  EntryPoint %s\nAccount %s  Nonce %d\nOwner %s  EVM key ID %s\n",
		r.ChainID, r.EntryPoint.Hex(), r.Sender.Hex(), uint64(r.Nonce), r.Owner.Hex(), id.Hex())
	fmt.Println("PQ key hash", r.PQKeyHash.Hex())
	fmt.Printf("To %s\nValue %s BFT\nMaximum account fee %s BFT\nData %s\nUser operation hash %s\n",
		r.To.Hex(), cph(r.Value.ToInt()), cph(maximum), r.Data.String(), r.UserOpHash.Hex())
	ok, err := prompt.Stdin.PromptConfirm("Verify the account, destination, amount, fee and call data. Co-sign?")
	if err != nil || !ok {
		return errors.New("co-signing cancelled")
	}
	key, err := pq.OpenAccount(dir, id, utils.GetPassPhrase("Enter the EVM co-signing passphrase.", false))
	if err != nil {
		return err
	}
	signature, err := r.cosign(key)
	if err != nil {
		return err
	}
	out := file + ".sig"
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(map[string]any{"userOpHash": r.UserOpHash, "signature": signature})
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	fmt.Printf("Signed operation written to %q. Keep it private until submission.\n", out)
	return nil
}

func unlockFileAccount(ctx *cli.Context) error {
	if len(ctx.Args()) == 0 {
		utils.Fatalf("No accounts specified to unlock")
	}
	stack, _ := makeConfigNode(ctx)
	ks := stack.AccountManager().Backends(keystore.KeyStoreType)[0].(*keystore.KeyStore)
	for _, addr := range ctx.Args() {
		address := common.HexToAddress(addr)
		var account accounts.Account

		accs := ks.Accounts()
		for _, acc := range accs {
			if acc.Address == address {
				account = acc
				break
			}
		}
		if account.Address == (common.Address{}) {
			log.Error("unlock account", "not find account:", addr)
			continue
		}
		password := utils.GetPassPhraseWithList(fmt.Sprintf("Unlocking account %s", addr), false, 0, nil)
		pubKey, _, err := ks.GetKeyPair(account, password)
		if err != nil {
			log.Error("unlock account", "error", err)
			continue
		}
		fmt.Println("public key:", common.HexString(pubKey))
	}
	return nil
}

// accountUpdate transitions an account from a previous format to the current
// one, also providing the possibility to change the pass-phrase.
func accountUpdate(ctx *cli.Context) error {
	if len(ctx.Args()) == 0 {
		utils.Fatalf("No accounts specified to update")
	}
	stack, _ := makeConfigNode(ctx)
	ks := stack.AccountManager().Backends(keystore.KeyStoreType)[0].(*keystore.KeyStore)

	for _, addr := range ctx.Args() {
		account, oldPassword := unlockAccount(ks, addr, 0, nil)
		newPassword := utils.GetPassPhraseWithList("Please give a new password. Do not forget this password.", true, 0, nil)
		if err := ks.Update(account, oldPassword, newPassword); err != nil {
			utils.Fatalf("Could not update the account: %v", err)
		}
	}
	return nil
}

func importWallet(ctx *cli.Context) error {
	keyfile := ctx.Args().First()
	if len(keyfile) == 0 {
		utils.Fatalf("keyfile must be given as argument")
	}
	keyJSON, err := ioutil.ReadFile(keyfile)
	if err != nil {
		utils.Fatalf("Could not read wallet file: %v", err)
	}

	stack, _ := makeConfigNode(ctx)
	passphrase := utils.GetPassPhraseWithList("", false, 0, utils.MakePasswordList(ctx))

	ks := stack.AccountManager().Backends(keystore.KeyStoreType)[0].(*keystore.KeyStore)
	acct, err := ks.ImportPreSaleKey(keyJSON, passphrase)
	if err != nil {
		utils.Fatalf("%v", err)
	}
	fmt.Printf("Address: {%x}\n", acct.Address)
	return nil
}

func accountImport(ctx *cli.Context) error {
	keyfile := ctx.Args().First()
	if len(keyfile) == 0 {
		utils.Fatalf("keyfile must be given as argument")
	}
	key, err := crypto.LoadECDSA(keyfile)
	if err != nil {
		utils.Fatalf("Failed to load the private key: %v", err)
	}
	stack, _ := makeConfigNode(ctx)
	passphrase := utils.GetPassPhraseWithList("Your new account is locked with a password. Please give a password. Do not forget this password.", true, 0, utils.MakePasswordList(ctx))

	ks := stack.AccountManager().Backends(keystore.KeyStoreType)[0].(*keystore.KeyStore)
	acct, err := ks.ImportECDSA(key, passphrase)
	if err != nil {
		utils.Fatalf("Could not create the account: %v", err)
	}
	fmt.Printf("Address: {%x}\n", acct.Address)
	return nil
}
