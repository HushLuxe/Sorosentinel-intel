package xdrcompat_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/ingest/xdrcompat/xdrtest"
)

func TestDecodeExtractsAssetsAndHomeDomains(t *testing.T) {
	l := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99), Ops: []xdr.LedgerEntryChanges{
		// Two trustlines to USDC:issuer3 and one to a 12-char code: deduped.
		{xdrtest.Created(xdrtest.Trustline(1, "USDC", 3))},
		{xdrtest.Created(xdrtest.Trustline(2, "USDC", 3)), xdrtest.Created(xdrtest.Trustline(2, "LONGCODE1234", 4))},
		// Home domain changed, unchanged, newly created, cleared.
		{xdrtest.State(xdrtest.Account(3, "old.example")), xdrtest.Updated(xdrtest.Account(3, "new.example"))},
		{xdrtest.State(xdrtest.Account(5, "same.example")), xdrtest.Updated(xdrtest.Account(5, "same.example"))},
		{xdrtest.Created(xdrtest.Account(6, "fresh.example")), xdrtest.Created(xdrtest.Account(7, ""))},
		{xdrtest.State(xdrtest.Account(8, "gone.example")), xdrtest.Updated(xdrtest.Account(8, ""))},
		// Updated trustlines and pool shares are not asset sightings.
		{xdrtest.Updated(xdrtest.Trustline(1, "EURC", 3)), xdrtest.Created(xdrtest.PoolShareTrustline(1))},
	}}
	got, err := xdrcompat.Decode(l.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if got.Sequence != 100 || got.Hash != xdrtest.Hash(100) || got.PreviousHash != xdrtest.Hash(99) || got.Protocol != 29 {
		t.Fatalf("header = %+v", got)
	}
	wantAssets := []xdrcompat.Asset{
		{Code: "USDC", Issuer: xdrtest.Address(3)},
		{Code: "LONGCODE1234", Issuer: xdrtest.Address(4)},
	}
	if !reflect.DeepEqual(got.Facts.Assets, wantAssets) {
		t.Errorf("assets = %+v", got.Facts.Assets)
	}
	wantDomains := []xdrcompat.HomeDomain{
		{Account: xdrtest.Address(3), Domain: "new.example"},
		{Account: xdrtest.Address(6), Domain: "fresh.example"},
		{Account: xdrtest.Address(8), Domain: ""},
	}
	if !reflect.DeepEqual(got.Facts.HomeDomains, wantDomains) {
		t.Errorf("home domains = %+v", got.Facts.HomeDomains)
	}
}

// SetOptions ops appear in the meta as State+Updated pairs on the account
// entry. When one account's home_domain is touched by several ops in the same
// ledger, only the final value is reported, and an Updated entry with no
// prior State is reported rather than assumed unchanged.
func TestDecodeHomeDomainSetOptionsSequence(t *testing.T) {
	l := xdrtest.Ledger{Seq: 101, Prev: xdrtest.Hash(100), Ops: []xdr.LedgerEntryChanges{
		// Account created already carrying a home_domain.
		{xdrtest.Created(xdrtest.Account(3, "first.example"))},
		// SetOptions update.
		{xdrtest.State(xdrtest.Account(3, "first.example")), xdrtest.Updated(xdrtest.Account(3, "second.example"))},
		// SetOptions clear with "".
		{xdrtest.State(xdrtest.Account(3, "second.example")), xdrtest.Updated(xdrtest.Account(3, ""))},
		// SetOptions set on an account that had no home_domain.
		{xdrtest.State(xdrtest.Account(4, "")), xdrtest.Updated(xdrtest.Account(4, "new.example"))},
		// Updated entry with no prior State in this change list.
		{xdrtest.Updated(xdrtest.Account(5, "direct.example"))},
	}}
	got, err := xdrcompat.Decode(l.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	want := []xdrcompat.HomeDomain{
		{Account: xdrtest.Address(3), Domain: ""},               // last write wins: cleared
		{Account: xdrtest.Address(4), Domain: "new.example"},    // set on empty
		{Account: xdrtest.Address(5), Domain: "direct.example"}, // no prior state
	}
	if !reflect.DeepEqual(got.Facts.HomeDomains, want) {
		t.Errorf("home domains = %+v, want %+v", got.Facts.HomeDomains, want)
	}
}

func TestDecodeExtractsApprovals(t *testing.T) {
	// Ledger 100: a vec-form approve, a map-form approve with extra topics,
	// a muxed spender, a zero-amount revocation, and two non-allowance
	// approvals (contract spender, wrong topic name) that are skipped.
	l := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99), Events: [][]xdr.ContractEvent{
		{xdrtest.Approve{Token: 1, Owner: xdrtest.AccountAddress(2), Spender: xdrtest.AccountAddress(3),
			Amount: xdrtest.I128(1, 0), Expiration: xdrtest.U32(500)}.Event()},
		{xdrtest.Approve{Token: 4, Owner: xdrtest.AccountAddress(5), Spender: xdrtest.MuxedScAddress(6, 42),
			Amount: xdrtest.SmallI128(1_000_000), Expiration: xdrtest.U32(0), AsMap: true}.
			Event(xdrtest.Symbol("extra"))},
		{xdrtest.Approve{Token: 7, Owner: xdrtest.AccountAddress(8), Spender: xdrtest.AccountAddress(9),
			Amount: xdrtest.SmallI128(0), Expiration: xdrtest.U32(0)}.Event()},
		{
			// Contract spender: not an account allowance.
			xdrtest.Event(10, []xdr.ScVal{xdrtest.Symbol("approve"), xdrtest.AccountAddress(11), xdrtest.ContractAddress(12)},
				xdrtest.Vec(xdrtest.SmallI128(5), xdrtest.U32(1))),
			// Different topic name.
			xdrtest.Event(13, []xdr.ScVal{xdrtest.Symbol("transfer"), xdrtest.AccountAddress(14), xdrtest.AccountAddress(15)},
				xdrtest.Vec(xdrtest.SmallI128(5), xdrtest.U32(1))),
		},
	}}
	got, err := xdrcompat.Decode(l.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	want := []xdrcompat.Approval{
		{Token: xdrtest.Contract(1), Owner: xdrtest.Address(2), Spender: xdrtest.Address(3),
			Amount: "18446744073709551616", ExpirationLedger: 500},
		{Token: xdrtest.Contract(4), Owner: xdrtest.Address(5), Spender: xdrtest.Address(6),
			Amount: "1000000", ExpirationLedger: 0},
		{Token: xdrtest.Contract(7), Owner: xdrtest.Address(8), Spender: xdrtest.Address(9),
			Amount: "0", ExpirationLedger: 0},
	}
	if !reflect.DeepEqual(got.Facts.Approvals, want) {
		t.Errorf("approvals =\n%+v\nwant\n%+v", got.Facts.Approvals, want)
	}
}

func TestDecodeExtractsApprovalsV3(t *testing.T) {
	l := xdrtest.Ledger{Seq: 101, Prev: xdrtest.Hash(100), Events: [][]xdr.ContractEvent{
		{xdrtest.Approve{Token: 1, Owner: xdrtest.AccountAddress(2), Spender: xdrtest.AccountAddress(3),
			Amount: xdrtest.SmallI128(7), Expiration: xdrtest.U32(9)}.Event()},
	}}
	got, err := xdrcompat.Decode(l.BytesV3())
	if err != nil {
		t.Fatal(err)
	}
	want := []xdrcompat.Approval{{Token: xdrtest.Contract(1), Owner: xdrtest.Address(2),
		Spender: xdrtest.Address(3), Amount: "7", ExpirationLedger: 9}}
	if !reflect.DeepEqual(got.Facts.Approvals, want) {
		t.Errorf("approvals = %+v", got.Facts.Approvals)
	}
}

func TestDecodeSkipsNonAllowanceApprovals(t *testing.T) {
	topics := []xdr.ScVal{xdrtest.Symbol("approve"), xdrtest.AccountAddress(2), xdrtest.AccountAddress(3)}
	cases := []struct {
		name  string
		event xdr.ContractEvent
	}{
		{"contract owner", xdrtest.Approve{Token: 1, Owner: xdrtest.ContractAddress(2),
			Spender: xdrtest.AccountAddress(3), Amount: xdrtest.SmallI128(5), Expiration: xdrtest.U32(500)}.Event()},
		{"two topics only", xdrtest.Event(1, topics[:2], xdrtest.SmallI128(5))},
		{"detail topic is not a symbol", xdrtest.Event(1,
			[]xdr.ScVal{xdrtest.SmallI128(1), xdrtest.AccountAddress(2), xdrtest.AccountAddress(3)},
			xdrtest.Vec(xdrtest.SmallI128(5), xdrtest.U32(1)))},
		{"vec with one element", xdrtest.Event(1, topics, xdrtest.Vec(xdrtest.SmallI128(5)))},
		{"vec with wrong element types", xdrtest.Event(1, topics,
			xdrtest.Vec(xdrtest.U32(1), xdrtest.SmallI128(5)))},
		{"map missing expiration", xdrtest.Event(1, topics,
			xdrtest.MapVal([]string{"amount"}, []xdr.ScVal{xdrtest.SmallI128(5)}))},
		{"map with non-symbol key", xdrtest.Event(1, topics, xdrtest.RawMap(
			xdr.ScMapEntry{Key: xdrtest.SmallI128(1), Val: xdrtest.SmallI128(5)}))},
		{"negative amount", xdrtest.Approve{Token: 1, Owner: xdrtest.AccountAddress(2),
			Spender: xdrtest.AccountAddress(3), Amount: xdrtest.I128(-1, 0), Expiration: xdrtest.U32(1)}.Event()},
		{"system event", xdr.ContractEvent{Type: xdr.ContractEventTypeSystem,
			Body: xdr.ContractEventBody{V: 0, V0: &xdr.ContractEventV0{Data: xdrtest.Void()}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99), Events: [][]xdr.ContractEvent{{c.event}}}
			got, err := xdrcompat.Decode(l.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Facts.Approvals) != 0 {
				t.Fatalf("approvals = %+v", got.Facts.Approvals)
			}
		})
	}
}

// txResultWith is a transaction result carrying code, shaped the way the wire
// format requires for that code: operation results for txSUCCESS and txFAILED,
// an inner result for the fee-bump codes, nothing for the rest.
func txResultWith(code xdr.TransactionResultCode) xdr.TransactionResult {
	r := xdr.TransactionResultResult{Code: code}
	switch code {
	case xdr.TransactionResultCodeTxSuccess, xdr.TransactionResultCodeTxFailed:
		r.Results = &[]xdr.OperationResult{}
	case xdr.TransactionResultCodeTxFeeBumpInnerSuccess, xdr.TransactionResultCodeTxFeeBumpInnerFailed:
		inner := xdr.TransactionResultCodeTxSuccess
		if code == xdr.TransactionResultCodeTxFeeBumpInnerFailed {
			inner = xdr.TransactionResultCodeTxFailed
		}
		r.InnerResultPair = &xdr.InnerTransactionResultPair{Result: xdr.InnerTransactionResult{
			Result: xdr.InnerTransactionResultResult{Code: inner, Results: &[]xdr.OperationResult{}},
		}}
	}
	return xdr.TransactionResult{Result: r}
}

// TestFailedTxIgnoredByProjection pins that a transaction which did not succeed
// projects nothing (#198). It rolled its operations back, so a home-domain
// change, a trustline, a contract upload or an approve event in its metadata
// describes state the ledger does not hold. A hostile or buggy source can still
// put those in the metadata, and an allowance or a home domain taken from a
// failed transaction would be a false statement about an account.
func TestFailedTxIgnoredByProjection(t *testing.T) {
	setOptions := xdr.LedgerEntryChanges{xdrtest.State(xdrtest.Account(3, "old.example")), xdrtest.Updated(xdrtest.Account(3, "evil.example"))}
	trustline := xdr.LedgerEntryChanges{xdrtest.Created(xdrtest.Trustline(1, "USDC", 3))}
	approve := xdrtest.Approve{Token: 4, Owner: xdrtest.AccountAddress(2), Spender: xdrtest.AccountAddress(3),
		Amount: xdrtest.SmallI128(25), Expiration: xdrtest.U32(900)}.Event()

	// build marshals l with transaction i carrying codes[i], as meta v2 or v3.
	build := func(t *testing.T, l xdrtest.Ledger, v3 bool, codes ...xdr.TransactionResultCode) []byte {
		t.Helper()
		meta := l.Meta()
		if v3 {
			meta = l.MetaV3()
		}
		for i, c := range codes {
			meta.V2.TxProcessing[i].Result.Result = txResultWith(c)
		}
		raw, err := meta.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	one := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99),
		Ops:    []xdr.LedgerEntryChanges{append(append(xdr.LedgerEntryChanges{}, setOptions...), trustline...)},
		Events: [][]xdr.ContractEvent{{approve}}}

	t.Run("successful transactions continue to project", func(t *testing.T) {
		for _, code := range []xdr.TransactionResultCode{xdr.TransactionResultCodeTxSuccess, xdr.TransactionResultCodeTxFeeBumpInnerSuccess} {
			got, err := xdrcompat.Decode(build(t, one, false, code))
			if err != nil {
				t.Fatal(err)
			}
			if want := []xdrcompat.HomeDomain{{Account: xdrtest.Address(3), Domain: "evil.example"}}; !reflect.DeepEqual(got.Facts.HomeDomains, want) {
				t.Errorf("%v: home domains = %+v", code, got.Facts.HomeDomains)
			}
			if len(got.Facts.Approvals) != 1 || len(got.Facts.Assets) != 1 {
				t.Errorf("%v: approvals=%+v assets=%+v, want one of each", code, got.Facts.Approvals, got.Facts.Assets)
			}
			// Meta v3 carries events only: the allowance projects.
			got, err = xdrcompat.Decode(build(t, one, true, code))
			if err != nil || len(got.Facts.Approvals) != 1 {
				t.Errorf("%v v3: approvals=%+v err=%v, want one", code, got.Facts.Approvals, err)
			}
		}
	})

	t.Run("a transaction that did not succeed projects nothing", func(t *testing.T) {
		for _, code := range []xdr.TransactionResultCode{
			xdr.TransactionResultCodeTxFailed,
			xdr.TransactionResultCodeTxFeeBumpInnerFailed,
			xdr.TransactionResultCodeTxBadSeq,
			xdr.TransactionResultCodeTxTooLate,
			xdr.TransactionResultCodeTxInsufficientFee,
			xdr.TransactionResultCodeTxInternalError,
			xdr.TransactionResultCodeTxSorobanInvalid,
		} {
			for _, v3 := range []bool{false, true} {
				got, err := xdrcompat.Decode(build(t, one, v3, code))
				if err != nil {
					t.Fatalf("%v v3=%v: a failed transaction is not a decode error: %v", code, v3, err)
				}
				if !v3 && len(got.Facts.HomeDomains) != 0 {
					t.Errorf("%v v3=%v: failed SetOptions projected a home domain: %+v", code, v3, got.Facts.HomeDomains)
				}
				if len(got.Facts.Approvals) != 0 {
					t.Errorf("%v v3=%v: failed InvokeHostFunction projected an allowance: %+v", code, v3, got.Facts.Approvals)
				}
				if len(got.Facts.Assets) != 0 {
					t.Errorf("%v v3=%v: failed transaction recorded an asset: %+v", code, v3, got.Facts.Assets)
				}
			}
		}
	})

	t.Run("only the failed transaction in a ledger is dropped", func(t *testing.T) {
		good := xdrtest.Approve{Token: 6, Owner: xdrtest.AccountAddress(7), Spender: xdrtest.AccountAddress(8),
			Amount: xdrtest.SmallI128(1), Expiration: xdrtest.U32(2)}.Event()
		l := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99),
			Ops:    []xdr.LedgerEntryChanges{setOptions, {xdrtest.Created(xdrtest.Account(5, "good.example"))}},
			Events: [][]xdr.ContractEvent{{approve}, {good}}}
		got, err := xdrcompat.Decode(build(t, l, false, xdr.TransactionResultCodeTxFailed, xdr.TransactionResultCodeTxSuccess))
		if err != nil {
			t.Fatal(err)
		}
		if want := []xdrcompat.HomeDomain{{Account: xdrtest.Address(5), Domain: "good.example"}}; !reflect.DeepEqual(got.Facts.HomeDomains, want) {
			t.Errorf("home domains = %+v, want only the successful transaction's", got.Facts.HomeDomains)
		}
		if len(got.Facts.Approvals) != 1 || got.Facts.Approvals[0].Token != xdrtest.Contract(6) {
			t.Errorf("approvals = %+v, want only the successful transaction's", got.Facts.Approvals)
		}
	})

	t.Run("a failed transaction's contract upload is not exported", func(t *testing.T) {
		l := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99),
			Ops: []xdr.LedgerEntryChanges{{xdrtest.Created(xdrtest.ContractModule([]byte("\x00asm\x01\x00\x00\x00")))}}}
		mods, err := xdrcompat.Modules(build(t, l, false, xdr.TransactionResultCodeTxFailed))
		if err != nil || len(mods) != 0 {
			t.Fatalf("failed: modules=%d err=%v, want none", len(mods), err)
		}
		mods, err = xdrcompat.Modules(build(t, l, false, xdr.TransactionResultCodeTxSuccess))
		if err != nil || len(mods) != 1 {
			t.Fatalf("successful: modules=%d err=%v, want one", len(mods), err)
		}
	})
}

func TestDecodeHalts(t *testing.T) {
	good := xdrtest.Ledger{Seq: 7, Prev: xdrtest.Hash(6)}.Bytes()

	unknownMeta := append([]byte{}, good...)
	unknownMeta[3] = 9 // LedgerCloseMeta v9

	unknownTxMeta := xdrtest.Ledger{Seq: 7, Ops: []xdr.LedgerEntryChanges{{}}}.Meta()
	unknownTxMeta.V2.TxProcessing[0].TxApplyProcessing.V = 5
	unknownTxMetaBytes := encodeLoosely(t, unknownTxMeta)

	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"empty", nil, xdrcompat.ErrUnknownXDR},
		{"truncated", good[:len(good)-4], xdrcompat.ErrUnknownXDR},
		{"trailing bytes", append(append([]byte{}, good...), 0, 0, 0, 0), xdrcompat.ErrUnknownXDR},
		{"unknown LedgerCloseMeta version", unknownMeta, xdrcompat.ErrUnknownXDR},
		{"unknown TransactionMeta version", unknownTxMetaBytes, xdrcompat.ErrUnknownXDR},
		{"protocol 31", xdrtest.Ledger{Seq: 7, Protocol: 31}.Bytes(), xdrcompat.ErrUnsupportedProtocol},
		{"contract event without contract id", xdrtest.Ledger{Seq: 7, Events: [][]xdr.ContractEvent{{
			{Type: xdr.ContractEventTypeContract, Body: xdr.ContractEventBody{V: 0, V0: &xdr.ContractEventV0{Data: xdrtest.Void()}}}}}}.Bytes(),
			xdrcompat.ErrInvalidData},
		{"asset code with embedded NUL", xdrtest.Ledger{Seq: 7, Ops: []xdr.LedgerEntryChanges{
			{xdrtest.Created(xdrtest.Trustline(1, "U\x00SD", 3))}}}.Bytes(), xdrcompat.ErrInvalidData},
		{"asset code with non-alphanumeric", xdrtest.Ledger{Seq: 7, Ops: []xdr.LedgerEntryChanges{
			{xdrtest.Created(xdrtest.Trustline(1, "US-D", 3))}}}.Bytes(), xdrcompat.ErrInvalidData},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := xdrcompat.Decode(c.raw)
			t.Log(err)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

// feeBumpLedger is a ledger whose one transaction is a fee-bump: outer fee
// source 1 wraps an inner v1 transaction from account 2 holding a contract
// upload, a contract deployment and an operation that is neither. The
// transaction's meta carries an approve event emitted by the inner operations.
func feeBumpLedger(t *testing.T, code []byte, outer xdr.TransactionResultCode) (xdr.LedgerCloseMeta, xdr.TransactionEnvelope) {
	t.Helper()
	hash := xdr.Hash(sha256.Sum256(code))
	invoke := func(fn xdr.HostFunction) xdr.Operation {
		return xdr.Operation{Body: xdr.OperationBody{Type: xdr.OperationTypeInvokeHostFunction,
			InvokeHostFunctionOp: &xdr.InvokeHostFunctionOp{HostFunction: fn}}}
	}
	ops := []xdr.Operation{
		invoke(xdr.HostFunction{Type: xdr.HostFunctionTypeHostFunctionTypeUploadContractWasm, Wasm: &code}),
		invoke(xdr.HostFunction{Type: xdr.HostFunctionTypeHostFunctionTypeCreateContract, CreateContract: &xdr.CreateContractArgs{
			ContractIdPreimage: xdr.ContractIdPreimage{Type: xdr.ContractIdPreimageTypeContractIdPreimageFromAddress,
				FromAddress: &xdr.ContractIdPreimageFromAddress{Address: *xdrtest.AccountAddress(2).Address}},
			Executable: xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: &hash},
		}}),
		{Body: xdr.OperationBody{Type: xdr.OperationTypeBumpSequence, BumpSequenceOp: &xdr.BumpSequenceOp{BumpTo: 5}}},
	}
	env := xdr.TransactionEnvelope{Type: xdr.EnvelopeTypeEnvelopeTypeTxFeeBump, FeeBump: &xdr.FeeBumpTransactionEnvelope{
		Tx: xdr.FeeBumpTransaction{
			FeeSource: xdr.MustMuxedAddress(xdrtest.Address(1)),
			Fee:       1000,
			InnerTx: xdr.FeeBumpTransactionInnerTx{Type: xdr.EnvelopeTypeEnvelopeTypeTx, V1: &xdr.TransactionV1Envelope{
				Tx: xdr.Transaction{SourceAccount: xdr.MustMuxedAddress(xdrtest.Address(2)), Fee: 500, Operations: ops},
			}},
		},
	}}
	approve := xdrtest.Approve{Token: 4, Owner: xdrtest.AccountAddress(2), Spender: xdrtest.AccountAddress(3),
		Amount: xdrtest.SmallI128(25), Expiration: xdrtest.U32(900)}.Event()
	meta := xdrtest.Ledger{Seq: 100, Prev: xdrtest.Hash(99), Events: [][]xdr.ContractEvent{{approve}}}.Meta()
	meta.V2.TxSet = xdr.GeneralizedTransactionSet{V: 1, V1TxSet: &xdr.TransactionSetV1{Phases: []xdr.TransactionPhase{{
		V: 0, V0Components: &[]xdr.TxSetComponent{{
			Type:                  xdr.TxSetComponentTypeTxsetCompTxsMaybeDiscountedFee,
			TxsMaybeDiscountedFee: &xdr.TxSetComponentTxsMaybeDiscountedFee{Txs: []xdr.TransactionEnvelope{env}},
		}},
	}}}}
	meta.V2.TxProcessing[0].Result.Result = xdr.TransactionResult{Result: xdr.TransactionResultResult{
		Code: outer,
		InnerResultPair: &xdr.InnerTransactionResultPair{Result: xdr.InnerTransactionResult{
			Result: xdr.InnerTransactionResultResult{Code: xdr.TransactionResultCodeTxSuccess, Results: &[]xdr.OperationResult{}},
		}},
	}}
	return meta, env
}

// A fee-bump has an outer fee source and an inner transaction with its own
// source and operations (ARCHITECTURE EC1). Ingestion must keep both: the
// envelope survives the exact round trip, the facts from the inner operations
// are extracted, each inner operation is readable, and an inner envelope that
// is not decodable halts with the typed XDR error instead of yielding a
// partial transaction. This build's Facts do not carry the fee source itself
// (only Guard decodes transactions), so the fee source is checked on the
// envelope that the strict decode accepted.
func TestXDRCompatFeeBumpExtraction(t *testing.T) {
	code := []byte{0, 97, 115, 109, 1, 0, 0, 0}
	meta, env := feeBumpLedger(t, code, xdr.TransactionResultCodeTxFeeBumpInnerSuccess)
	raw := mustMarshal(t, meta)

	got, err := xdrcompat.Decode(raw)
	if err != nil {
		t.Fatalf("Decode fee-bump ledger: %v", err)
	}
	wantApproval := xdrcompat.Approval{Token: xdrtest.Contract(4), Owner: xdrtest.Address(2),
		Spender: xdrtest.Address(3), Amount: "25", ExpirationLedger: 900}
	if !reflect.DeepEqual(got.Facts.Approvals, []xdrcompat.Approval{wantApproval}) {
		t.Errorf("approvals = %+v, want the inner operations' approve event", got.Facts.Approvals)
	}

	// The decoded envelope still has the outer fee source and all inner ops.
	var decoded xdr.LedgerCloseMeta
	if err := xdr.SafeUnmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	comps := *decoded.V2.TxSet.V1TxSet.Phases[0].V0Components
	fb := comps[0].TxsMaybeDiscountedFee.Txs[0].FeeBump.Tx
	if fb.FeeSource.Address() != xdrtest.Address(1) {
		t.Errorf("fee source = %s, want %s", fb.FeeSource.Address(), xdrtest.Address(1))
	}
	inner := fb.InnerTx.V1.Tx
	if inner.SourceAccount.Address() != xdrtest.Address(2) || fb.FeeSource.Address() == inner.SourceAccount.Address() {
		t.Errorf("inner source = %s; must be kept apart from the fee source", inner.SourceAccount.Address())
	}
	if len(inner.Operations) != 3 {
		t.Fatalf("inner operations = %d, want 3", len(inner.Operations))
	}

	// Every inner operation is extracted against the outer result. The
	// transaction result of a fee-bump is the outer one, and it is successful
	// only when the inner transaction was.
	returned := xdrtest.ContractAddress(7)
	txMeta := xdr.TransactionMeta{V: 4, V4: &xdr.TransactionMetaV4{SorobanMeta: &xdr.SorobanTransactionMetaV2{ReturnValue: &returned}}}
	result := decoded.V2.TxProcessing[0].Result.Result
	type effect struct {
		ok   bool
		hash [32]byte
		id   string
	}
	want := []effect{
		{true, sha256.Sum256(code), ""},
		{true, sha256.Sum256(code), xdrtest.Contract(7)},
		{false, [32]byte{}, ""},
	}
	for i, op := range inner.Operations {
		e, ok, err := xdrcompat.ContractAndWasm(op, result, txMeta)
		if err != nil || (effect{ok, e.WasmHash, e.ContractID}) != want[i] {
			t.Errorf("inner op %d: effect %+v ok=%v err=%v, want %+v", i, e, ok, err, want[i])
		}
	}
	// A fee-bump whose inner transaction failed has no effects, however the
	// inner operations read.
	for _, code := range []xdr.TransactionResultCode{xdr.TransactionResultCodeTxFeeBumpInnerFailed, xdr.TransactionResultCodeTxInsufficientBalance} {
		failed := xdr.TransactionResult{Result: xdr.TransactionResultResult{Code: code}}
		for i, op := range inner.Operations {
			if e, ok, err := xdrcompat.ContractAndWasm(op, failed, txMeta); ok || err != nil {
				t.Errorf("%v, inner op %d: effect %+v ok=%v err=%v; a failed transaction has none", code, i, e, ok, err)
			}
		}
	}

	// Malformed inner envelope: an inner transaction that is itself a
	// fee-bump (type 5) is not a legal arm, and a ledger cut inside the
	// envelope is not decodable. Both halt with the typed error.
	bad := map[string][]byte{
		"inner envelope type is fee-bump": patchByte(t, raw, mustMarshal(t, env.FeeBump.Tx.InnerTx), 3, byte(xdr.EnvelopeTypeEnvelopeTypeTx), byte(xdr.EnvelopeTypeEnvelopeTypeTxFeeBump)),
		"inner envelope type is unknown":  patchByte(t, raw, mustMarshal(t, env.FeeBump.Tx.InnerTx), 3, byte(xdr.EnvelopeTypeEnvelopeTypeTx), 99),
		"cut inside the inner envelope":   raw[:bytes.Index(raw, mustMarshal(t, env.FeeBump.Tx.InnerTx))+40],
	}
	for name, b := range bad {
		t.Run(name, func(t *testing.T) {
			got, err := xdrcompat.Decode(b)
			if !errors.Is(err, xdrcompat.ErrUnknownXDR) || !ingest.IsHalt(err) {
				t.Fatalf("Decode err = %v, want a halting ErrUnknownXDR", err)
			}
			if !reflect.DeepEqual(got, xdrcompat.Ledger{}) {
				t.Errorf("halted decode returned facts: %+v", got)
			}
		})
	}
}

// patchByte returns a copy of raw in which the byte at offset into the single
// occurrence of inner is changed from old to new. The encoder refuses unknown
// union arms, so a future version is made by patching a valid encoding; old is
// checked so a wrong offset fails the test instead of silently patching
// something else.
func patchByte(t *testing.T, raw, inner []byte, offset int, old, new byte) []byte {
	t.Helper()
	if n := bytes.Count(raw, inner); n != 1 {
		t.Fatalf("encoded value occurs %d times, want exactly 1", n)
	}
	out := append([]byte(nil), raw...)
	at := bytes.Index(raw, inner) + offset
	if out[at] != old {
		t.Fatalf("byte at %d is %d, want %d", at, out[at], old)
	}
	out[at] = new
	return out
}

func mustMarshal(t *testing.T, m interface{ MarshalBinary() ([]byte, error) }) []byte {
	t.Helper()
	b, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An envelope, meta or event version this build does not know must stop
// ingestion with a typed halt (AGENTS.md section 7a): never a skipped ledger and
// never a guessed layout. Every case starts from a ledger that decodes cleanly,
// changes one discriminant to a value the pinned XDR does not define, and
// expects ErrUnknownXDR (the unknown_xdr halt kind) with no partial facts.
func TestXDRCompatHaltsOnUnknownVersion(t *testing.T) {
	approve := xdrtest.Approve{Token: 1, Owner: xdrtest.AccountAddress(2), Spender: xdrtest.AccountAddress(3),
		Amount: xdrtest.SmallI128(5), Expiration: xdrtest.U32(9)}.Event()
	base := xdrtest.Ledger{
		Seq: 100, Prev: xdrtest.Hash(99),
		Ops:    []xdr.LedgerEntryChanges{{xdrtest.Created(xdrtest.Trustline(1, "USDC", 3))}},
		Events: [][]xdr.ContractEvent{{approve}},
	}
	good := base.Bytes()
	if _, err := xdrcompat.Decode(good); err != nil {
		t.Fatalf("control ledger does not decode: %v", err)
	}
	txMeta := mustMarshal(t, base.Meta().V2.TxProcessing[0].TxApplyProcessing)
	change := mustMarshal(t, xdrtest.Created(xdrtest.Trustline(1, "USDC", 3)))
	event := mustMarshal(t, approve)
	body := mustMarshal(t, approve.Body)
	// The meta version is the leading discriminant. Its four bytes recur later in
	// the ledger, so it is patched by position rather than searched for.
	metaVersion := func(v byte) []byte {
		if good[3] != 2 {
			t.Fatalf("control ledger is LedgerCloseMeta v%d, want v2", good[3])
		}
		raw := bytes.Clone(good)
		raw[3] = v
		return raw
	}

	cases := []struct {
		name string
		raw  []byte
	}{
		{"LedgerCloseMeta v3", metaVersion(3)},
		{"LedgerCloseMeta v255", metaVersion(255)},
		{"TransactionMeta v5", patchByte(t, good, txMeta, 3, 4, 5)},
		{"ContractEventBody v1", patchByte(t, good, body, 3, 0, 1)},
		// ContractEvent is ext(4) + contract id (4+32) + type(4) + body.
		{"ContractEventType 7", patchByte(t, good, event, 43, 1, 7)},
		{"LedgerEntryChangeType 9", patchByte(t, good, change, 3, 0, 9)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := xdrcompat.Decode(c.raw)
			if !errors.Is(err, xdrcompat.ErrUnknownXDR) {
				t.Fatalf("Decode err = %v, want ErrUnknownXDR", err)
			}
			if !ingest.IsHalt(err) || ingest.HaltKind(err) != ingest.HaltUnknownXDR {
				t.Errorf("err = %v is not an unknown_xdr halt (kind %q)", err, ingest.HaltKind(err))
			}
			if !reflect.DeepEqual(got, xdrcompat.Ledger{}) {
				t.Errorf("a halted decode returned facts: %+v", got)
			}
			// Modules shares the gate; it must not read contract code out of a
			// ledger whose layout is unknown.
			if mods, err := xdrcompat.Modules(c.raw); !errors.Is(err, xdrcompat.ErrUnknownXDR) || mods != nil {
				t.Errorf("Modules = %v, %v; want ErrUnknownXDR", mods, err)
			}
		})
	}

	// A newer protocol is a halt of its own kind, and the gate sits exactly at
	// MaxProtocol: that protocol is accepted, the next one is not.
	t.Run("protocol gate", func(t *testing.T) {
		at := xdrtest.Ledger{Seq: 7, Prev: xdrtest.Hash(6), Protocol: xdrcompat.MaxProtocol}.Bytes()
		if got, err := xdrcompat.Decode(at); err != nil || got.Protocol != xdrcompat.MaxProtocol {
			t.Fatalf("protocol %d: %+v, %v", xdrcompat.MaxProtocol, got, err)
		}
		for _, p := range []uint32{xdrcompat.MaxProtocol + 1, xdrcompat.MaxProtocol + 100, 1<<32 - 1} {
			_, err := xdrcompat.Decode(xdrtest.Ledger{Seq: 7, Prev: xdrtest.Hash(6), Protocol: p}.Bytes())
			if !errors.Is(err, xdrcompat.ErrUnsupportedProtocol) || ingest.HaltKind(err) != ingest.HaltUnsupportedProtocol {
				t.Errorf("protocol %d: err = %v", p, err)
			}
		}
	})
}

// encodeLoosely encodes meta with its TransactionMeta version patched after
// encoding, since the encoder refuses unknown union arms.
func encodeLoosely(t *testing.T, meta xdr.LedgerCloseMeta) []byte {
	t.Helper()
	tm := &meta.V2.TxProcessing[0].TxApplyProcessing
	bad := tm.V
	tm.V = 4
	b, err := meta.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// Find the encoded TransactionMeta and patch its discriminant.
	inner, _ := tm.MarshalBinary()
	for i := 0; i+len(inner) <= len(b); i++ {
		if string(b[i:i+len(inner)]) == string(inner) {
			b[i+3] = byte(bad)
			return b
		}
	}
	t.Fatal("TransactionMeta not found in encoding")
	return nil
}

func TestIssuerFlagExtraction(t *testing.T) {
	issuer := xdrtest.Address(1)
	other := xdrtest.Address(2)

	for mask := uint32(0); mask < 16; mask++ {
		wantReq := mask&uint32(xdr.AccountFlagsAuthRequiredFlag) != 0
		wantRev := mask&uint32(xdr.AccountFlagsAuthRevocableFlag) != 0
		wantImm := mask&uint32(xdr.AccountFlagsAuthImmutableFlag) != 0
		wantClaw := mask&uint32(xdr.AccountFlagsAuthClawbackEnabledFlag) != 0

		got := xdrcompat.ExtractAccountFlags(mask)
		if got.Raw != mask ||
			got.AuthRequired != wantReq ||
			got.AuthRevocable != wantRev ||
			got.AuthImmutable != wantImm ||
			got.AuthClawbackEnabled != wantClaw {
			t.Fatalf("ExtractAccountFlags(0x%x) = %+v", mask, got)
		}

		// Verify round-trip decoding from a serialized LedgerEntryData account entry.
		acctEntry := xdrtest.Account(1, "")
		acctEntry.Data.Account.Flags = xdr.Uint32(mask)
		b64, err := xdr.MarshalBase64(acctEntry.Data)
		if err != nil {
			t.Fatalf("MarshalBase64(0x%x): %v", mask, err)
		}
		fromXDR, err := xdrcompat.AccountFlags(issuer, b64)
		if err != nil {
			t.Fatalf("AccountFlags(0x%x): %v", mask, err)
		}
		if fromXDR != got {
			t.Fatalf("AccountFlags(0x%x) = %+v, want %+v", mask, fromXDR, got)
		}
	}

	// Hostile / mismatched inputs must fail loudly.
	acctEntry := xdrtest.Account(1, "")
	b64, err := xdr.MarshalBase64(acctEntry.Data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xdrcompat.AccountFlags(other, b64); !errors.Is(err, xdrcompat.ErrInvalidData) {
		t.Fatalf("mismatched account err = %v, want ErrInvalidData", err)
	}
	if _, err := xdrcompat.AccountFlags(issuer, "not-valid-base64!"); !errors.Is(err, xdrcompat.ErrUnknownXDR) {
		t.Fatalf("corrupt XDR err = %v, want ErrUnknownXDR", err)
	}
	tl := xdrtest.Trustline(1, "USDC", 2)
	tlB64, err := xdr.MarshalBase64(tl.Data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xdrcompat.AccountFlags(issuer, tlB64); !errors.Is(err, xdrcompat.ErrInvalidData) {
		t.Fatalf("non-account entry err = %v, want ErrInvalidData", err)
	}
}

// assetID is "CODE:ISSUER" for a credit asset.
func assetID(a xdr.Asset) string { return a.GetCode() + ":" + a.GetIssuer() }

// TestXDRTestBuildersRoundTrip pins the xdrtest operation builders (#197): every
// operation type a detector test is likely to need comes out as valid base64
// XDR, decodes, re-encodes to the same bytes, carries the values it was built
// with, and is accepted by xdrcompat's one operation-level entry point.
func TestXDRTestBuildersRoundTrip(t *testing.T) {
	invokeArgs := []xdr.ScVal{xdrtest.AccountAddress(3), xdrtest.SmallI128(25), xdrtest.Symbol("transfer")}
	cases := []struct {
		name  string
		typ   xdr.OperationType
		op    xdr.Operation
		check func(t *testing.T, got xdr.Operation)
	}{
		{"Payment", xdr.OperationTypePayment, xdrtest.Payment(2, 12_5000000), func(t *testing.T, got xdr.Operation) {
			p := got.Body.MustPaymentOp()
			if p.Destination.Address() != xdrtest.Address(2) || p.Amount != 12_5000000 || p.Asset.Type != xdr.AssetTypeAssetTypeNative {
				t.Fatalf("payment fields lost: %+v", p)
			}
		}},
		{"PathPaymentStrictReceive", xdr.OperationTypePathPaymentStrictReceive, xdrtest.PathPaymentStrictReceive(2, 90_0000000, 10_0000000, "USDC", 7), func(t *testing.T, got xdr.Operation) {
			p := got.Body.MustPathPaymentStrictReceiveOp()
			if p.Destination.Address() != xdrtest.Address(2) || p.SendMax != 90_0000000 || p.DestAmount != 10_0000000 || len(p.Path) != 1 || assetID(p.DestAsset) != "USDC:"+xdrtest.Address(7) {
				t.Fatalf("path payment (strict receive) fields lost: %+v", p)
			}
		}},
		{"PathPaymentStrictSend", xdr.OperationTypePathPaymentStrictSend, xdrtest.PathPaymentStrictSend(2, 10_0000000, 9_0000000, "USDC", 7), func(t *testing.T, got xdr.Operation) {
			p := got.Body.MustPathPaymentStrictSendOp()
			if p.Destination.Address() != xdrtest.Address(2) || p.SendAmount != 10_0000000 || p.DestMin != 9_0000000 || len(p.Path) != 1 || assetID(p.DestAsset) != "USDC:"+xdrtest.Address(7) {
				t.Fatalf("path payment (strict send) fields lost: %+v", p)
			}
		}},
		{"CreateAccount", xdr.OperationTypeCreateAccount, xdrtest.CreateAccount(5, 2_0000000), func(t *testing.T, got xdr.Operation) {
			c := got.Body.MustCreateAccountOp()
			if c.Destination.Address() != xdrtest.Address(5) || c.StartingBalance != 2_0000000 {
				t.Fatalf("create account fields lost: %+v", c)
			}
		}},
		{"ChangeTrust", xdr.OperationTypeChangeTrust, xdrtest.ChangeTrust("USDC", 7, 1000_0000000), func(t *testing.T, got xdr.Operation) {
			c := got.Body.MustChangeTrustOp()
			if c.Limit != 1000_0000000 || assetID(c.Line.ToAsset()) != "USDC:"+xdrtest.Address(7) {
				t.Fatalf("change trust fields lost: %+v", c)
			}
		}},
		{"ChangeTrust with a 12-byte code", xdr.OperationTypeChangeTrust, xdrtest.ChangeTrust("LONGERCODE12", 7, 5), func(t *testing.T, got xdr.Operation) {
			c := got.Body.MustChangeTrustOp()
			if c.Line.Type != xdr.AssetTypeAssetTypeCreditAlphanum12 || assetID(c.Line.ToAsset()) != "LONGERCODE12:"+xdrtest.Address(7) {
				t.Fatalf("alphanum12 trustline lost: %+v", c)
			}
		}},
		{"SetOptions", xdr.OperationTypeSetOptions, xdrtest.SetOptions("example.org"), func(t *testing.T, got xdr.Operation) {
			s := got.Body.MustSetOptionsOp()
			if s.HomeDomain == nil || string(*s.HomeDomain) != "example.org" || s.MasterWeight != nil || s.Signer != nil {
				t.Fatalf("set options fields wrong: %+v", s)
			}
		}},
		{"AccountMerge", xdr.OperationTypeAccountMerge, xdrtest.AccountMerge(9), func(t *testing.T, got xdr.Operation) {
			d := got.Body.MustDestination()
			if d.Address() != xdrtest.Address(9) {
				t.Fatalf("account merge destination lost: %s", d.Address())
			}
		}},
		{"InvokeHostFunction", xdr.OperationTypeInvokeHostFunction, xdrtest.InvokeHostFunction(4, "transfer", invokeArgs...), func(t *testing.T, got xdr.Operation) {
			inv := got.Body.MustInvokeHostFunctionOp().HostFunction.MustInvokeContract()
			if string(inv.FunctionName) != "transfer" || len(inv.Args) != len(invokeArgs) || inv.ContractAddress.ContractId == nil || *inv.ContractAddress.ContractId != xdr.ContractId(bytes.Repeat([]byte{4}, 32)) {
				t.Fatalf("invoke host function fields lost: %+v", inv)
			}
		}},
	}

	success := xdr.TransactionResult{Result: xdr.TransactionResultResult{Code: xdr.TransactionResultCodeTxSuccess, Results: &[]xdr.OperationResult{}}}
	seen := map[string]string{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := xdrtest.OperationBase64(tc.op)
			if _, err := base64.StdEncoding.DecodeString(encoded); err != nil {
				t.Fatalf("not valid base64: %v", err)
			}

			var got xdr.Operation
			if err := xdr.SafeUnmarshalBase64(encoded, &got); err != nil {
				t.Fatalf("builder output does not decode: %v", err)
			}
			if got.Body.Type != tc.typ {
				t.Fatalf("decoded type = %v, want %v", got.Body.Type, tc.typ)
			}
			again, err := xdr.MarshalBase64(got)
			if err != nil || again != encoded {
				t.Fatalf("round trip changed the encoding: err=%v\n got  %s\n want %s", err, again, encoded)
			}
			tc.check(t, got)

			// Accepted by xdrcompat: it is neither rejected nor mistaken for a
			// contract upload or deployment.
			effect, ok, err := xdrcompat.ContractAndWasm(got, success, xdr.TransactionMeta{V: 4, V4: &xdr.TransactionMetaV4{}})
			if err != nil || ok || effect != (xdrcompat.ContractEffect{}) {
				t.Fatalf("xdrcompat.ContractAndWasm = (%+v, %v, %v), want no effect and no error", effect, ok, err)
			}

			// Hostile input: the check above is only meaningful if damaged
			// encodings of the same operation are refused.
			raw, _ := base64.StdEncoding.DecodeString(encoded)
			var sink xdr.Operation
			if err := xdr.SafeUnmarshalBase64(base64.StdEncoding.EncodeToString(raw[:len(raw)-1]), &sink); err == nil {
				t.Fatal("a truncated encoding decoded")
			}
			if err := xdr.SafeUnmarshalBase64(base64.StdEncoding.EncodeToString(append(append([]byte{}, raw...), 0, 0, 0, 0)), &sink); err == nil {
				t.Fatal("an encoding with trailing bytes decoded")
			}

			if other, dup := seen[encoded]; dup {
				t.Fatalf("encodes identically to %q", other)
			}
			seen[encoded] = tc.name
		})
	}

	t.Run("arguments change the encoding", func(t *testing.T) {
		if xdrtest.OperationBase64(xdrtest.Payment(2, 1)) == xdrtest.OperationBase64(xdrtest.Payment(3, 1)) {
			t.Fatal("destination ignored")
		}
		if xdrtest.OperationBase64(xdrtest.Payment(2, 1)) == xdrtest.OperationBase64(xdrtest.Payment(2, 2)) {
			t.Fatal("amount ignored")
		}
	})

	t.Run("a failed transaction's InvokeHostFunction has no effect", func(t *testing.T) {
		failed := xdr.TransactionResult{Result: xdr.TransactionResultResult{Code: xdr.TransactionResultCodeTxFailed}}
		_, ok, err := xdrcompat.ContractAndWasm(xdrtest.InvokeHostFunction(4, "f"), failed, xdr.TransactionMeta{V: 4, V4: &xdr.TransactionMetaV4{}})
		if ok || err != nil {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
	})
}
