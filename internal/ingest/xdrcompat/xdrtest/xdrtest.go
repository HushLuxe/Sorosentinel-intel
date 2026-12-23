// Package xdrtest builds small synthetic LedgerCloseMeta values for tests.
// Accounts are derived from a single byte, so fixtures hold no real data.
package xdrtest

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Address is the G... strkey of synthetic account n.
func Address(n byte) string {
	var k [32]byte
	for i := range k {
		k[i] = n
	}
	s, err := strkey.Encode(strkey.VersionByteAccountID, k[:])
	if err != nil {
		panic(err)
	}
	return s
}

func accountID(n byte) xdr.AccountId { return xdr.MustAddress(Address(n)) }

func key(n byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = n
	}
	return k
}

// Contract is the C... strkey of synthetic contract n.
func Contract(n byte) string {
	k := key(n)
	s, err := strkey.Encode(strkey.VersionByteContract, k[:])
	if err != nil {
		panic(err)
	}
	return s
}

// MuxedAddress is the M... strkey of synthetic account n under muxed id.
func MuxedAddress(n byte, id uint64) string {
	m := xdr.MuxedAccount{
		Type:     xdr.CryptoKeyTypeKeyTypeMuxedEd25519,
		Med25519: &xdr.MuxedAccountMed25519{Id: xdr.Uint64(id), Ed25519: key(n)},
	}
	return m.Address()
}

// AccountAddress is the ScVal address for synthetic account n.
func AccountAddress(n byte) xdr.ScVal {
	a := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount, AccountId: ptr(accountID(n))}
	return xdr.ScVal{Type: xdr.ScValTypeScvAddress, Address: &a}
}

// MuxedScAddress is the ScVal muxed-account address for synthetic account n.
func MuxedScAddress(n byte, id uint64) xdr.ScVal {
	a := xdr.ScAddress{
		Type:         xdr.ScAddressTypeScAddressTypeMuxedAccount,
		MuxedAccount: &xdr.MuxedEd25519Account{Id: xdr.Uint64(id), Ed25519: key(n)},
	}
	return xdr.ScVal{Type: xdr.ScValTypeScvAddress, Address: &a}
}

// ContractAddress is the ScVal contract address for synthetic contract n.
func ContractAddress(n byte) xdr.ScVal {
	c := xdr.ContractId(key(n))
	a := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &c}
	return xdr.ScVal{Type: xdr.ScValTypeScvAddress, Address: &a}
}

// Void is a void ScVal.
func Void() xdr.ScVal { return xdr.ScVal{Type: xdr.ScValTypeScvVoid} }

// Symbol is a symbol ScVal.
func Symbol(v string) xdr.ScVal {
	s := xdr.ScSymbol(v)
	return xdr.ScVal{Type: xdr.ScValTypeScvSymbol, Sym: &s}
}

// U32 is a u32 ScVal.
func U32(v uint32) xdr.ScVal {
	u := xdr.Uint32(v)
	return xdr.ScVal{Type: xdr.ScValTypeScvU32, U32: &u}
}

// I128 is an i128 ScVal.
func I128(hi int64, lo uint64) xdr.ScVal {
	p := xdr.Int128Parts{Hi: xdr.Int64(hi), Lo: xdr.Uint64(lo)}
	return xdr.ScVal{Type: xdr.ScValTypeScvI128, I128: &p}
}

// SmallI128 is an i128 ScVal for non-negative values below 2^63.
func SmallI128(v uint64) xdr.ScVal { return I128(0, v) }

// Vec is a vec ScVal.
func Vec(vals ...xdr.ScVal) xdr.ScVal {
	v := xdr.ScVec(vals)
	return xdr.ScVal{Type: xdr.ScValTypeScvVec, Vec: ptr(&v)}
}

// MapVal is a map ScVal with the given keys in order. Values pair by index.
func MapVal(keys []string, vals []xdr.ScVal) xdr.ScVal {
	m := xdr.ScMap{}
	for i, k := range keys {
		m = append(m, xdr.ScMapEntry{Key: Symbol(k), Val: vals[i]})
	}
	return xdr.ScVal{Type: xdr.ScValTypeScvMap, Map: ptr(&m)}
}

// RawMap is a map ScVal with caller-chosen entries, for hostile shapes.
func RawMap(entries ...xdr.ScMapEntry) xdr.ScVal {
	m := xdr.ScMap(entries)
	return xdr.ScVal{Type: xdr.ScValTypeScvMap, Map: ptr(&m)}
}

// Event is a contract event emitted by synthetic contract n.
func Event(n byte, topics []xdr.ScVal, data xdr.ScVal) xdr.ContractEvent {
	c := xdr.ContractId(key(n))
	return xdr.ContractEvent{
		ContractId: &c,
		Type:       xdr.ContractEventTypeContract,
		Body:       xdr.ContractEventBody{V: 0, V0: &xdr.ContractEventV0{Topics: topics, Data: data}},
	}
}

// Approve is a synthetic SEP-41 approve event.
type Approve struct {
	Token      byte
	Owner      xdr.ScVal
	Spender    xdr.ScVal
	Amount     xdr.ScVal // i128
	Expiration xdr.ScVal // u32
	AsMap      bool      // map data form instead of vec
}

// Event builds the approve event. Extra topics may be appended by the caller.
func (a Approve) Event(extraTopics ...xdr.ScVal) xdr.ContractEvent {
	topics := append([]xdr.ScVal{Symbol("approve"), a.Owner, a.Spender}, extraTopics...)
	data := Vec(a.Amount, a.Expiration)
	if a.AsMap {
		data = MapVal([]string{"amount", "live_until_ledger"}, []xdr.ScVal{a.Amount, a.Expiration})
	}
	return Event(a.Token, topics, data)
}

func ptr[T any](v T) *T { return &v }

// Account is an account entry for synthetic account n.
func Account(n byte, homeDomain string) xdr.LedgerEntry {
	return xdr.LedgerEntry{Data: xdr.LedgerEntryData{
		Type: xdr.LedgerEntryTypeAccount,
		Account: &xdr.AccountEntry{
			AccountId:  accountID(n),
			Balance:    100_0000000,
			HomeDomain: xdr.String32(homeDomain),
			Thresholds: xdr.Thresholds{1, 0, 0, 0},
		},
	}}
}

// Trustline is holder's trustline to code issued by issuer. Codes of 1-4
// bytes use AlphaNum4, longer ones AlphaNum12; bytes are copied verbatim.
func Trustline(holder byte, code string, issuer byte) xdr.LedgerEntry {
	a := xdr.TrustLineAsset{}
	if len(code) <= 4 {
		var c xdr.AssetCode4
		copy(c[:], code)
		a.Type, a.AlphaNum4 = xdr.AssetTypeAssetTypeCreditAlphanum4, &xdr.AlphaNum4{AssetCode: c, Issuer: accountID(issuer)}
	} else {
		var c xdr.AssetCode12
		copy(c[:], code)
		a.Type, a.AlphaNum12 = xdr.AssetTypeAssetTypeCreditAlphanum12, &xdr.AlphaNum12{AssetCode: c, Issuer: accountID(issuer)}
	}
	return xdr.LedgerEntry{Data: xdr.LedgerEntryData{
		Type:      xdr.LedgerEntryTypeTrustline,
		TrustLine: &xdr.TrustLineEntry{AccountId: accountID(holder), Asset: a, Limit: 1_000_0000000},
	}}
}

// PoolShareTrustline is a liquidity-pool-share trustline (no code/issuer).
func PoolShareTrustline(holder byte) xdr.LedgerEntry {
	return xdr.LedgerEntry{Data: xdr.LedgerEntryData{
		Type: xdr.LedgerEntryTypeTrustline,
		TrustLine: &xdr.TrustLineEntry{
			AccountId: accountID(holder),
			Asset:     xdr.TrustLineAsset{Type: xdr.AssetTypeAssetTypePoolShare, LiquidityPoolId: &xdr.PoolId{1}},
		},
	}}
}

// ContractModule is a ContractCode entry carrying code, hashed the way
// stellar-core stores it.
func ContractModule(code []byte) xdr.LedgerEntry {
	return ContractModuleWith(sha256.Sum256(code), code)
}

// ContractModuleWith is a ContractCode entry with an explicit hash: pass a hash
// that is not sha256(code) to exercise the mismatch path.
func ContractModuleWith(hash xdr.Hash, code []byte) xdr.LedgerEntry {
	return xdr.LedgerEntry{Data: xdr.LedgerEntryData{
		Type:         xdr.LedgerEntryTypeContractCode,
		ContractCode: &xdr.ContractCodeEntry{Hash: hash, Code: code},
	}}
}

func Created(e xdr.LedgerEntry) xdr.LedgerEntryChange {
	return xdr.LedgerEntryChange{Type: xdr.LedgerEntryChangeTypeLedgerEntryCreated, Created: &e}
}

func Updated(e xdr.LedgerEntry) xdr.LedgerEntryChange {
	return xdr.LedgerEntryChange{Type: xdr.LedgerEntryChangeTypeLedgerEntryUpdated, Updated: &e}
}

func State(e xdr.LedgerEntry) xdr.LedgerEntryChange {
	return xdr.LedgerEntryChange{Type: xdr.LedgerEntryChangeTypeLedgerEntryState, State: &e}
}

// Ledger describes one synthetic ledger. Each element of Ops becomes one
// successful transaction with a single operation carrying those changes;
// Events, when present, carries that operation's contract events by index.
type Ledger struct {
	Seq      uint32
	Prev     xdr.Hash
	Protocol uint32
	Ops      []xdr.LedgerEntryChanges
	Events   [][]xdr.ContractEvent
}

// Hash is the synthetic header hash for seq.
func Hash(seq uint32) xdr.Hash {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], seq)
	return sha256.Sum256(b[:])
}

// Meta returns the LedgerCloseMeta (v2, TransactionMeta v4) for l.
func (l Ledger) Meta() xdr.LedgerCloseMeta {
	if l.Protocol == 0 {
		l.Protocol = 29
	}
	n := len(l.Ops)
	if len(l.Events) > n {
		n = len(l.Events)
	}
	var txs []xdr.TransactionResultMetaV1
	for i := 0; i < n; i++ {
		var ch xdr.LedgerEntryChanges
		if i < len(l.Ops) {
			ch = l.Ops[i]
		}
		var evs []xdr.ContractEvent
		if i < len(l.Events) {
			evs = l.Events[i]
		}
		txs = append(txs, xdr.TransactionResultMetaV1{
			Result: xdr.TransactionResultPair{Result: xdr.TransactionResult{
				Result: xdr.TransactionResultResult{Code: xdr.TransactionResultCodeTxSuccess, Results: &[]xdr.OperationResult{}},
			}},
			TxApplyProcessing: xdr.TransactionMeta{V: 4, V4: &xdr.TransactionMetaV4{
				Operations: []xdr.OperationMetaV2{{Changes: ch, Events: evs}},
			}},
		})
	}
	return xdr.LedgerCloseMeta{V: 2, V2: &xdr.LedgerCloseMetaV2{
		LedgerHeader: xdr.LedgerHeaderHistoryEntry{
			Hash: Hash(l.Seq),
			Header: xdr.LedgerHeader{
				LedgerVersion:      xdr.Uint32(l.Protocol),
				PreviousLedgerHash: l.Prev,
				LedgerSeq:          xdr.Uint32(l.Seq),
				ScpValue:           xdr.StellarValue{CloseTime: xdr.TimePoint(1_790_000_000 + uint64(l.Seq)*5)},
			},
		},
		TxSet:        xdr.GeneralizedTransactionSet{V: 1, V1TxSet: &xdr.TransactionSetV1{}},
		TxProcessing: txs,
	}}
}

// MetaV3 returns l's meta with TransactionMeta v3, which records contract
// events per transaction instead of per operation: every event in l.Events is
// attached to the first transaction's SorobanMeta.
func (l Ledger) MetaV3() xdr.LedgerCloseMeta {
	meta := l.Meta()
	var events []xdr.ContractEvent
	for _, evs := range l.Events {
		events = append(events, evs...)
	}
	for i := range meta.V2.TxProcessing {
		t := &meta.V2.TxProcessing[i]
		var evs []xdr.ContractEvent
		if i == 0 {
			evs = events
		}
		t.TxApplyProcessing = xdr.TransactionMeta{V: 3, V3: &xdr.TransactionMetaV3{
			SorobanMeta: &xdr.SorobanTransactionMeta{
				Events:      evs,
				ReturnValue: xdr.ScVal{Type: xdr.ScValTypeScvVoid},
			},
		}}
	}
	return meta
}

// Bytes is the XDR encoding of l.Meta().
func (l Ledger) Bytes() []byte {
	b, err := l.Meta().MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
}

// BytesV3 is the XDR encoding of l.MetaV3().
func (l Ledger) BytesV3() []byte {
	b, err := l.MetaV3().MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
}

// Chain returns ledgers from..to linked by previous-hash, with ops[seq]
// as each ledger's changes.
func Chain(from, to uint32, ops map[uint32][]xdr.LedgerEntryChanges) []Ledger {
	var out []Ledger
	for s := from; s <= to; s++ {
		out = append(out, Ledger{Seq: s, Prev: Hash(s - 1), Ops: ops[s]})
	}
	return out
}

// Operation builders. Each returns one xdr.Operation with no source account
// override, so it is attributed to the transaction source, and fills every
// field the wire format requires. They exist so a test can build any of the
// operation types Intel's callers meet without hand-assembling an
// xdr.OperationBody.

func muxed(n byte) xdr.MuxedAccount {
	id := accountID(n)
	return id.ToMuxedAccount()
}

// credit is the AlphaNum4 or AlphaNum12 asset code issued by synthetic account issuer.
func credit(code string, issuer byte) xdr.Asset {
	return xdr.MustNewCreditAsset(code, Address(issuer))
}

func native() xdr.Asset { return xdr.MustNewNativeAsset() }

func op(body xdr.OperationBody) xdr.Operation { return xdr.Operation{Body: body} }

// Payment pays stroops of the native asset to synthetic account dest.
func Payment(dest byte, stroops int64) xdr.Operation {
	return op(xdr.OperationBody{Type: xdr.OperationTypePayment, PaymentOp: &xdr.PaymentOp{
		Destination: muxed(dest), Asset: native(), Amount: xdr.Int64(stroops),
	}})
}

// PathPaymentStrictReceive sends native stroops, at most sendMax, so that dest
// receives exactly destAmount of code issued by issuer, through one hop.
func PathPaymentStrictReceive(dest byte, sendMax, destAmount int64, code string, issuer byte) xdr.Operation {
	return op(xdr.OperationBody{Type: xdr.OperationTypePathPaymentStrictReceive, PathPaymentStrictReceiveOp: &xdr.PathPaymentStrictReceiveOp{
		SendAsset: native(), SendMax: xdr.Int64(sendMax),
		Destination: muxed(dest),
		DestAsset:   credit(code, issuer), DestAmount: xdr.Int64(destAmount),
		Path: []xdr.Asset{credit(code, issuer)},
	}})
}

// PathPaymentStrictSend sends exactly sendAmount native stroops so that dest
// receives at least destMin of code issued by issuer, through one hop.
func PathPaymentStrictSend(dest byte, sendAmount, destMin int64, code string, issuer byte) xdr.Operation {
	return op(xdr.OperationBody{Type: xdr.OperationTypePathPaymentStrictSend, PathPaymentStrictSendOp: &xdr.PathPaymentStrictSendOp{
		SendAsset: native(), SendAmount: xdr.Int64(sendAmount),
		Destination: muxed(dest),
		DestAsset:   credit(code, issuer), DestMin: xdr.Int64(destMin),
		Path: []xdr.Asset{credit(code, issuer)},
	}})
}

// CreateAccount creates synthetic account dest with a starting balance in stroops.
func CreateAccount(dest byte, startingBalance int64) xdr.Operation {
	return op(xdr.OperationBody{Type: xdr.OperationTypeCreateAccount, CreateAccountOp: &xdr.CreateAccountOp{
		Destination: accountID(dest), StartingBalance: xdr.Int64(startingBalance),
	}})
}

// ChangeTrust sets the trustline limit, in stroops, for code issued by issuer.
func ChangeTrust(code string, issuer byte, limit int64) xdr.Operation {
	return op(xdr.OperationBody{Type: xdr.OperationTypeChangeTrust, ChangeTrustOp: &xdr.ChangeTrustOp{
		Line: credit(code, issuer).ToChangeTrustAsset(), Limit: xdr.Int64(limit),
	}})
}

// SetOptions sets the account's home domain and nothing else.
func SetOptions(homeDomain string) xdr.Operation {
	hd := xdr.String32(homeDomain)
	return op(xdr.OperationBody{Type: xdr.OperationTypeSetOptions, SetOptionsOp: &xdr.SetOptionsOp{HomeDomain: &hd}})
}

// AccountMerge merges the source account into synthetic account dest.
func AccountMerge(dest byte) xdr.Operation {
	d := muxed(dest)
	return op(xdr.OperationBody{Type: xdr.OperationTypeAccountMerge, Destination: &d})
}

// InvokeHostFunction calls function on synthetic contract contract with args.
func InvokeHostFunction(contract byte, function string, args ...xdr.ScVal) xdr.Operation {
	id := xdr.ContractId(key(contract))
	return op(xdr.OperationBody{Type: xdr.OperationTypeInvokeHostFunction, InvokeHostFunctionOp: &xdr.InvokeHostFunctionOp{
		HostFunction: xdr.HostFunction{
			Type: xdr.HostFunctionTypeHostFunctionTypeInvokeContract,
			InvokeContract: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id},
				FunctionName:    xdr.ScSymbol(function),
				Args:            args,
			},
		},
	}})
}

// OperationBase64 is the base64 XDR encoding of o, the form an RPC response
// or a transaction envelope carries it in.
func OperationBase64(o xdr.Operation) string {
	s, err := xdr.MarshalBase64(o)
	if err != nil {
		panic(err)
	}
	return s
}
